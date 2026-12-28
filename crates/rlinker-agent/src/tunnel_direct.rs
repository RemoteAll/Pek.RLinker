//! TunnelMessenger **直连**消息（agent 侧，对应 C# `TunnelClientMessenger`）的状态与处理。
//!
//! | 消息 | id | 类型 | 行为 |
//! |---|---|---|---|
//! | `RouteLevel` | 2011 | 通知 | 应用 `RouteLevelPlus` / `PortMapWan` / `PortMapLan` / `InIp` / `Mesh` |
//! | `Network` | 2013 | 请求 | 回 `TunnelLocalNetworkInfo`（机 ID + 主机名 + 本机网卡 + 路由） |
//! | `TransportGet` | 2015 | 请求 | 载荷 = `string(machineId)` → 回 `List<TunnelTransportItemInfo>` |
//! | `TransportSet` | 2017 | 请求 | 载荷 = `TunnelTransportItemSetInfo` → 写入表 → 回 `[1]` |
//! | `UpnpGet` | 2019 | 请求 | 回设备上报的 `List<PortMappingInfo>`（去掉本地已删的） |
//! | `UpnpGetLocal` | 2021 | 请求 | 回本地添加的 `List<PortMappingInfo>`（未删的） |
//! | `UpnpAdd` | 2023 | 通知 | 载荷 = `KeyValuePair<string, PortMappingInfo>` → 记入本地表 |
//! | `UpnpDel` | 2025 | 通知 | 载荷 = `KeyValuePair<string, KeyValuePair<int, ProtocolType>>` → 打删除标记 |
//! | `BindIps` | 2028 | 请求 | 回本机 IPv4 的 `List<string>`（`NetworkHelper.GetIPV4`） |
//!
//! 偏差（记录）：C# 的 `RouteLevel` 之后会 `tunnelNetworkTransfer.Refresh()`（重算路由层级/公网信息）、
//! `UpnpAdd/Del` 会真的操作 UPnP 设备；这里只维护内存表（`UpnpAdd/Del` 不落到设备，`Refresh` 未做）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use rlinker_core::memorypack::{MpReader, MpWriter};
use rlinker_core::messenger::tunnel_messenger_ids as tm;
use rlinker_core::tunnel_signal::{
    ip_strings_payload, parse_kvp_port_del, parse_kvp_port_mapping, PortMappingInfo,
    TunnelInterfaceInfo, TunnelLocalNetworkInfo, TunnelMeshInfo, TunnelSetRouteLevelInfo,
    TunnelTransportItemInfo, TunnelTransportItemSetInfo, HELPER_TRUE,
};

/// C# `Helper.GlobalString`：本机默认传输项表的键（`TunnelClientStore` 用 `Helper.GlobalString` 存本机列表）。
pub const GLOBAL_STRING: &str = "snltty";

/// 直连消息的状态（C# `TunnelClientStore` + `PortMappingUtility` 的对应物）。
pub struct TunnelDirectState {
    /// C# `TunnelClientStore.{RouteLevelPlus,PortMapPrivate,PortMapPublic,InIp}` +
    /// `Network.{RouteLevel,RouteIPs,LocalIPs}` + `TunnelUpnpTransfer.{MapInfo,WanIp}`：
    /// 与 `Transfer` 共用同一份（C# 是 DI 里的同一个可变对象；见 `rlinker_rt::transfer::TunnelShare`）
    pub share: std::sync::Arc<std::sync::Mutex<rlinker_rt::transfer::TunnelShare>>,
    /// C# `TunnelClientStore.Relay`（= 配置里的 `Mesh`）
    pub mesh: TunnelMeshInfo,
    /// C# `TunnelClientStore.Network.Net`（`TunnelNetInfo`：City / CountryCode / Lat / Lon / Isp / Nat）。
    /// 由 `rt::net_info::spawn_refresh_net` 的后台循环写入；用 `Arc` 是为了让 `main.rs` 在 AppState
    /// 建好之前就启动刷新任务（C# 是 `TunnelNetworkTransfer` 构造即 `Refresh()`）。
    pub net: std::sync::Arc<std::sync::Mutex<rlinker_core::net_info::TunnelNetInfo>>,
    /// C# `RunningConfig.Data.Tunnel.Transports`：对端机 ID → 传输项（`snltty` = 本机默认表）
    pub transports: HashMap<String, Vec<TunnelTransportItemInfo>>,
    /// C# `PortMappingUtility.localMappings`：`(PublicPort, ProtocolType)` → (info, deleted)
    pub local_mappings: HashMap<(i32, i32), (PortMappingInfo, bool)>,
    /// 第 163 步：C# `TunnelDecenter.Config[机器ID].Mesh`（decenter `"tunnel"` 同步来的对端 mesh 配置）。
    /// `MeshNodeTransfer.GetNodes` 用它填 `NodeName` / `Enabled` / `Bandwidth`。
    pub peer_mesh: HashMap<String, TunnelMeshInfo>,
    /// 第 176 步：C# `TunnelDecenter.Config[机器ID]` **整份** `TunnelRouteLevelInfo`
    /// （`TunnelDecenter.cs:13` 的 `Config.AddOrUpdate(MachineId, info)`）。
    /// 面板「网络」列（C# `tunnel/Tunnel.vue`）要读其中的 `Net`（国家/ISP/NAT%）、`RouteLevel`(+Plus)、
    /// `NeedReboot`、`Mesh.Enabled`，所以不能只留 `Mesh` 那半。
    pub peer_tunnel: HashMap<String, rlinker_core::tunnel_signal::TunnelRouteLevelInfo>,
}

impl Default for TunnelDirectState {
    fn default() -> Self {
        Self {
            share: std::sync::Arc::new(std::sync::Mutex::new(
                rlinker_rt::transfer::TunnelShare::default(),
            )),
            mesh: TunnelMeshInfo::default(),
            net: std::sync::Arc::new(std::sync::Mutex::new(
                rlinker_core::net_info::TunnelNetInfo::default(),
            )),
            transports: default_transports_table(),
            local_mappings: HashMap::new(),
            peer_mesh: HashMap::new(),
            peer_tunnel: HashMap::new(),
        }
    }
}

/// C# `TunnelTransfer.RebuildTransports()`（启动时把已实现的 `ITunnelTransport` 写进 `snltty` 默认表）：
/// `SetTunnelTransports(Helper.GlobalString, transports)` → 每个传输一条 `TunnelTransportItemInfo`。
/// 本项目实现到 4 个传输，字段照各家 C# 类的 `Name` / `Label` / `ProtocolType` / `Order`
/// （`Reverse/SSL/EnableAddr = true`、`BufferSize = 4`、`Addr = Addrs.All`、`TunnelType = P2P`）。
pub fn default_transports_table() -> HashMap<String, Vec<TunnelTransportItemInfo>> {
    let mut m = HashMap::new();
    m.insert(GLOBAL_STRING.to_string(), default_transports());
    m
}

/// C# `Order` 升序：`UdpPortMap`(1) → `TcpPortMap`(2) → `UdpP2PNAT`(3) → `TcpP2PNAT`(4)。
pub fn default_transports() -> Vec<TunnelTransportItemInfo> {
    [
        ("UdpPortMap", "UDP、端口映射", "Udp", 1u8),
        ("TcpPortMap", "TCP、端口映射", "Tcp", 2),
        ("UdpP2PNAT", "UDP、同时打开", "Udp", 3),
        ("TcpP2PNAT", "TCP、同时打开", "Tcp", 4),
    ]
    .iter()
    .map(|(name, label, proto, order)| TunnelTransportItemInfo {
        name: name.to_string(),
        label: label.to_string(),
        protocol_type: proto.to_string(),
        order: *order,
        enable_addr: true,
        ..TunnelTransportItemInfo::default()
    })
    .collect()
}

impl TunnelDirectState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 第 163 步：C# `TunnelDecenter.GetLocalRouteLevel()`（`TunnelDecenter.cs:73`）——
    /// decenter `"tunnel"` 的推送体（`MachineId` / `RouteLevel` / `RouteLevelPlus` / `NeedReboot` /
    /// `PortMapLan` / `PortMapWan` / `Net` / `InIp` / `Mesh`）。
    pub fn own_route_level_info(
        &self,
        machine_id: &str,
        machine_name: &str,
    ) -> rlinker_core::tunnel_signal::TunnelRouteLevelInfo {
        let (route_level, route_level_plus, port_map_wan, port_map_lan, in_ip) = {
            let sh = self.share.lock().unwrap();
            (
                sh.route_level as i32,
                sh.route_level_plus,
                sh.port_map_wan,
                sh.port_map_lan,
                sh.in_ip,
            )
        };
        let net = self.net.lock().unwrap().clone();
        rlinker_core::tunnel_signal::TunnelRouteLevelInfo {
            machine_id: machine_id.to_string(),
            route_level,
            route_level_plus,
            need_reboot: false,
            port_map_wan,
            port_map_lan,
            net,
            in_ip: in_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            // C#：`Enabled = tunnelClientStore.Relay.Enabled`、`Bandwidth = ...Relay.Bandwidth`、
            // `MachineName = signInClientStore.Name`
            mesh: TunnelMeshInfo {
                enabled: self.mesh.enabled,
                bandwidth: self.mesh.bandwidth,
                machine_name: machine_name.to_string(),
            },
        }
    }

    /// 第 163 步：C# `TunnelDecenter.AddData` → `Config.AddOrUpdate(MachineId, info)`；
    /// `GetNodes` 只读其中的 `Mesh` 那半，所以这里只存 `peer_mesh`。
    pub fn apply_route_level_info(&mut self, info: &rlinker_core::tunnel_signal::TunnelRouteLevelInfo) {
        if info.machine_id.is_empty() {
            return;
        }
        self.peer_mesh
            .insert(info.machine_id.clone(), info.mesh.clone());
        // 第 176 步：整份留下（C# `Config.AddOrUpdate(MachineId, info)`），面板「网络」列用
        self.peer_tunnel.insert(info.machine_id.clone(), info.clone());
    }

    /// 通知类消息（2011 / 2023 / 2025）：应用后返回一句中文说明供日志。
    pub fn notify(&mut self, id: u16, payload: &[u8]) -> String {
        match id {
            tm::ROUTE_LEVEL => match TunnelSetRouteLevelInfo::deserialize(payload) {
                Ok(Some(info)) => {
                    // C# `TunnelClientMessenger.RouteLevel`：`SetRouteLevelPlus` / `SetPortMap(Lan,Wan)` /
                    // `SetInIp` / `SetMesh` 依次应用（末尾还会 `tunnelNetworkTransfer.Refresh()`，见 `main.rs` 事件臂）
                    {
                        let mut sh = self.share.lock().unwrap();
                        sh.route_level_plus = info.route_level_plus;
                        sh.port_map_wan = info.port_map_wan;
                        sh.port_map_lan = info.port_map_lan;
                        sh.in_ip = if info.in_ip.is_unspecified() {
                            None
                        } else {
                            Some(info.in_ip)
                        };
                    }
                    // 注：2011 的 `Mesh` 是**本机**的 mesh 配置（C# `TunnelMessenger.RouteLevel` →
                    // `tunnelClientStore.SetMesh`）；对端 mesh 表由 decenter `"tunnel"` 同步（见 `apply_route_level_info`）
                    if let Some(m) = info.mesh {
                        self.mesh = *m;
                    }
                    let (plus, wan, lan, in_ip) = {
                        let sh = self.share.lock().unwrap();
                        (sh.route_level_plus, sh.port_map_wan, sh.port_map_lan, sh.in_ip)
                    };
                    format!(
                        "RouteLevel 已应用：routeLevelPlus={} portMapWan={} portMapLan={} inIp={} mesh(enabled={},bandwidth={},name={})",
                        plus,
                        wan,
                        lan,
                        in_ip
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "0.0.0.0".to_string()),
                        self.mesh.enabled,
                        self.mesh.bandwidth,
                        self.mesh.machine_name
                    )
                }
                Ok(None) => "RouteLevel 载荷为 null".to_string(),
                Err(e) => format!("RouteLevel 载荷解析失败（{} 字节）: {e}", payload.len()),
            },
            tm::UPNP_ADD => match parse_kvp_port_mapping(payload) {
                Ok((_from, info)) => {
                    // C# `PortMappingUtility.Add`：`localMappings[(PublicPort, ProtocolType)] = 新条目`（Deleted=false）
                    let key = (info.public_port, info.protocol_type);
                    let desc = format!(
                        "{}:{}",
                        info.public_port, info.protocol_type
                    );
                    self.local_mappings.insert(key, (info, false));
                    format!("UpnpAdd：本地映射表写入 {desc}")
                }
                Err(e) => format!("UpnpAdd 载荷解析失败（{} 字节）: {e}", payload.len()),
            },
            tm::UPNP_DEL => match parse_kvp_port_del(payload) {
                Ok((_from, port, protocol_type)) => {
                    // C# `PortMappingUtility.Delete`：已有 → `Deleted = true`；没有 → 插一个 tombstone
                    let key = (port, protocol_type);
                    match self.local_mappings.get_mut(&key) {
                        Some(v) => v.1 = true,
                        None => {
                            self.local_mappings.insert(
                                key,
                                (
                                    PortMappingInfo {
                                        public_port: port,
                                        protocol_type,
                                        ..Default::default()
                                    },
                                    true,
                                ),
                            );
                        }
                    }
                    format!("UpnpDel：本地映射表标记删除 {port}/{protocol_type}")
                }
                Err(e) => format!("UpnpDel 载荷解析失败（{} 字节）: {e}", payload.len()),
            },
            other => format!("未知的 Tunnel 直连通知 id={other}（{} 字节）", payload.len()),
        }
    }

    /// 请求类消息（2013 / 2015 / 2017 / 2019 / 2021 / 2028）：返回要回给对端的载荷（`None` → ERROR）。
    /// `device_mappings` = 设备实际映射（C# `PortMappingUtility.mappings`），由调用方从 agent 的端口映射状态转来。
    pub fn request(
        &mut self,
        id: u16,
        payload: &[u8],
        machine_id: &str,
        device_mappings: &[PortMappingInfo],
    ) -> Option<Vec<u8>> {
        match id {
            tm::NETWORK => {
                // C# `TunnelNetworkTransfer.GetNetwork()`：MachineId / HostName / Lans / Routes
                let lans: Vec<TunnelInterfaceInfo> = rlinker_rt::net::local_interfaces()
                    .into_iter()
                    .map(|(name, ips)| TunnelInterfaceInfo {
                        name,
                        // `if-addrs` 拿不到描述与 MAC（偏差见 `net::local_interfaces`）
                        desc: String::new(),
                        mac: String::new(),
                        ips,
                    })
                    .collect();
                let info = TunnelLocalNetworkInfo {
                    machine_id: machine_id.to_string(),
                    host_name: host_name(),
                    lans,
                    // C# 取 `tunnelClientStore.Network.RouteIPs`（`RefreshRouteLevel` 探测的结果）
                    routes: self
                        .share
                        .lock()
                        .unwrap()
                        .route_ips
                        .iter()
                        .map(|ip| std::net::IpAddr::V4(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])))
                        .collect(),
                };
                Some(info.serialize())
            }
            tm::TRANSPORT_GET => {
                // C# `TunnelClientStore.GetTunnelTransports(machineId)`
                let mut r = MpReader::new(payload);
                let mid = match r.string() {
                    Ok(v) => v.unwrap_or_default(),
                    Err(e) => {
                        log::warn!("TransportGet 载荷解析失败（{} 字节）: {e}", payload.len());
                        return None;
                    }
                };
                Some(transport_items_payload(&self.get_tunnel_transports(&mid)))
            }
            tm::TRANSPORT_SET => {
                match TunnelTransportItemSetInfo::deserialize(payload) {
                    Ok(Some(info)) => {
                        // C# `SetTunnelTransports(machineId, list)`：machineId 空白 → 返回 false（但照样回 `[1]`）
                        if info.machine_id.trim().is_empty() {
                            log::warn!("TransportSet：machineId 为空，忽略（C# 同样不写表，回执仍是 [1]）");
                        } else {
                            self.transports.insert(info.machine_id.clone(), info.data);
                        }
                        Some(HELPER_TRUE.to_vec())
                    }
                    Ok(None) => {
                        log::warn!("TransportSet 载荷为 null");
                        None
                    }
                    Err(e) => {
                        log::warn!("TransportSet 载荷解析失败（{} 字节）: {e}", payload.len());
                        None
                    }
                }
            }
            tm::UPNP_GET => {
                // C# `PortMappingUtility.GetRemote()`：设备上报的映射里，去掉本地已标记删除的
                let list: Vec<PortMappingInfo> = device_mappings
                    .iter()
                    .filter(|m| {
                        !matches!(
                            self.local_mappings.get(&(m.public_port, m.protocol_type)),
                            Some((_, true))
                        )
                    })
                    .cloned()
                    .collect();
                Some(port_mappings_payload(&list))
            }
            tm::UPNP_GET_LOCAL => {
                // C# `PortMappingUtility.GetLocal()`：本地表里未删的
                let list: Vec<PortMappingInfo> = self
                    .local_mappings
                    .values()
                    .filter(|(_, deleted)| !*deleted)
                    .map(|(info, _)| info.clone())
                    .collect();
                Some(port_mappings_payload(&list))
            }
            tm::BIND_IPS => {
                // C# `NetworkHelper.GetIPV4()` → `serialize(List<string>)`
                let ips: Vec<String> = rlinker_rt::net::local_ipv4s()
                    .into_iter()
                    .map(|i| i.to_string())
                    .collect();
                Some(ip_strings_payload(&ips))
            }
            other => {
                log::warn!("未知的 Tunnel 直连请求 id={other}（{} 字节）", payload.len());
                None
            }
        }
    }

    /// C# `TunnelClientStore.GetTunnelTransports(machineId)`：查不到 / 空表 → 回落 `snltty` 表 → 再没有就空。
    pub fn get_tunnel_transports(&self, machine_id: &str) -> Vec<TunnelTransportItemInfo> {
        if let Some(list) = self.transports.get(machine_id) {
            if !list.is_empty() {
                return list.clone();
            }
        }
        if let Some(list) = self.transports.get(GLOBAL_STRING) {
            return list.clone();
        }
        Vec::new()
    }
}

/// C# `Dns.GetHostName()`。
fn host_name() -> String {
    for k in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                return v;
            }
        }
    }
    "localhost".to_string()
}

/// `List<TunnelTransportItemInfo>`（MemoryPack 数组：数量 + 元素）。
pub fn transport_items_payload(items: &[TunnelTransportItemInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// `List<PortMappingInfo>`（MemoryPack 数组）。
pub fn port_mappings_payload(items: &[PortMappingInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// agent 端口映射状态（`rlinker_core::portmap::PortMapping`）→ `PortMappingInfo`（C# `PortMappingUtility.mappings`）。
pub fn from_core_mappings(list: &[rlinker_core::portmap::PortMapping]) -> Vec<PortMappingInfo> {
    list.iter()
        .map(|m| PortMappingInfo {
            client_ip: m
                .client_ip
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            public_port: m.public_port as i32,
            private_port: m.private_port as i32,
            protocol_type: match m.protocol {
                rlinker_core::portmap::PortProto::Tcp => {
                    rlinker_core::tunnel_signal::PROTOCOL_TYPE_TCP
                }
                rlinker_core::portmap::PortProto::Udp => {
                    rlinker_core::tunnel_signal::PROTOCOL_TYPE_UDP
                }
            },
            enabled: m.enabled,
            description: m.description.clone(),
            lease_duration: m.lease_duration as i32,
            device_type: rlinker_core::tunnel_signal::DEVICE_TYPE_UPNP,
            deletable: true,
        })
        .collect()
}

// ---- `/api/tunnel/*` 的 JSON 帮手（字段名照 C# PascalCase，便于与 C# 面板/脚本对齐）----

/// `PortMappingInfo` → JSON。
pub fn port_mapping_json(m: &PortMappingInfo) -> serde_json::Value {
    serde_json::json!({
        "ClientIp": m.client_ip.to_string(),
        "PublicPort": m.public_port,
        "PrivatePort": m.private_port,
        "ProtocolType": m.protocol_type,
        "Enabled": m.enabled,
        "Description": m.description,
        "LeaseDuration": m.lease_duration,
        "DeviceType": m.device_type,
        "Deletable": m.deletable,
    })
}

/// JSON → `PortMappingInfo`（缺字段取默认值；`ClientIp` 解析失败 → `0.0.0.0`）。
pub fn port_mapping_from_json(v: &serde_json::Value) -> PortMappingInfo {
    let gi = |k: &str| v.get(k).and_then(|x| x.as_i64()).map(|x| x as i32);
    PortMappingInfo {
        client_ip: v
            .get("ClientIp")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        public_port: gi("PublicPort").unwrap_or(0),
        private_port: gi("PrivatePort").unwrap_or(0),
        protocol_type: gi("ProtocolType").unwrap_or(0),
        enabled: v.get("Enabled").and_then(|x| x.as_bool()).unwrap_or(false),
        description: v
            .get("Description")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        lease_duration: gi("LeaseDuration").unwrap_or(0),
        device_type: v.get("DeviceType").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        deletable: v.get("Deletable").and_then(|x| x.as_bool()).unwrap_or(false),
    }
}

/// `TunnelTransportItemInfo` → JSON（11 字段，含 `Addrs`/`TunnelType` 的数值）。
pub fn transport_item_json(i: &TunnelTransportItemInfo) -> serde_json::Value {
    serde_json::json!({
        "Name": i.name,
        "Label": i.label,
        "ProtocolType": i.protocol_type,
        "Disabled": i.disabled,
        "Reverse": i.reverse,
        "SSL": i.ssl,
        "BufferSize": i.buffer_size,
        "Order": i.order,
        "Addr": i.addr,
        "TunnelType": i.tunnel_type,
        "EnableAddr": i.enable_addr,
    })
}

/// JSON → `TunnelTransportItemInfo`（缺字段用 C# 默认值：Reverse/SSL=true、BufferSize=4、Addr=7）。
pub fn transport_item_from_json(v: &serde_json::Value) -> TunnelTransportItemInfo {
    let d = TunnelTransportItemInfo::default();
    TunnelTransportItemInfo {
        name: v.get("Name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        label: v.get("Label").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        protocol_type: v
            .get("ProtocolType")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        disabled: v.get("Disabled").and_then(|x| x.as_bool()).unwrap_or(false),
        reverse: v.get("Reverse").and_then(|x| x.as_bool()).unwrap_or(d.reverse),
        ssl: v.get("SSL").and_then(|x| x.as_bool()).unwrap_or(d.ssl),
        buffer_size: v
            .get("BufferSize")
            .and_then(|x| x.as_u64())
            .map(|x| x as u8)
            .unwrap_or(d.buffer_size),
        order: v.get("Order").and_then(|x| x.as_u64()).map(|x| x as u8).unwrap_or(0),
        addr: v.get("Addr").and_then(|x| x.as_u64()).map(|x| x as u8).unwrap_or(d.addr),
        tunnel_type: v
            .get("TunnelType")
            .and_then(|x| x.as_u64())
            .map(|x| x as u8)
            .unwrap_or(0),
        enable_addr: v.get("EnableAddr").and_then(|x| x.as_bool()).unwrap_or(false),
    }
}

/// JSON → `TunnelSetRouteLevelInfo`（`InIp` 字符串 → IP；`Mesh` 嵌套对象）。
pub fn set_route_level_from_json(v: &serde_json::Value) -> TunnelSetRouteLevelInfo {
    let gi = |k: &str| v.get(k).and_then(|x| x.as_i64()).map(|x| x as i32);
    let mesh = v.get("Mesh").map(|m| {
        Box::new(TunnelMeshInfo {
            enabled: m.get("Enabled").and_then(|x| x.as_bool()).unwrap_or(false),
            bandwidth: m.get("Bandwidth").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            machine_name: m
                .get("MachineName")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        })
    });
    TunnelSetRouteLevelInfo {
        machine_id: v
            .get("MachineId")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        route_level_plus: gi("RouteLevelPlus").unwrap_or(0),
        port_map_wan: gi("PortMapWan").unwrap_or(0),
        port_map_lan: gi("PortMapLan").unwrap_or(0),
        in_ip: v
            .get("InIp")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        mesh,
    }
}

/// JSON → `TunnelTransportItemSetInfo`（`{"MachineId":"B","Data":[…]}`）。
pub fn transport_item_set_from_json(v: &serde_json::Value) -> TunnelTransportItemSetInfo {
    TunnelTransportItemSetInfo {
        machine_id: v
            .get("MachineId")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        data: v
            .get("Data")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().map(transport_item_from_json).collect())
            .unwrap_or_default(),
    }
}

/// `TunnelLocalNetworkInfo` → JSON。
pub fn network_json(n: &TunnelLocalNetworkInfo) -> serde_json::Value {
    serde_json::json!({
        "MachineId": n.machine_id,
        "HostName": n.host_name,
        "Lans": n.lans.iter().map(|i| serde_json::json!({
            "Name": i.name,
            "Desc": i.desc,
            "Mac": i.mac,
            "Ips": i.ips.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "Routes": n.routes.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
    })
}

/// C# `TunnelSyncTransports.GetData()`：`serialize(GetTunnelTransports(Helper.GlobalString))`。
pub fn sync_transports_data(st: &TunnelDirectState) -> Vec<u8> {
    transport_items_payload(&st.get_tunnel_transports(GLOBAL_STRING))
}

/// C# `TunnelSyncTransports.SetData(data)`：`SetTunnelTransports(Helper.GlobalString, Deserialize(data))`。
pub fn sync_set_transports_data(st: &mut TunnelDirectState, data: &[u8]) -> bool {
    let items = parse_transport_items_payload(data);
    st.transports.insert(GLOBAL_STRING.to_string(), items);
    true
}

/// 解析 `List<TunnelTransportItemInfo>`（配置同步 `TunnelTransports` 的数据）。
pub fn parse_transport_items_payload(data: &[u8]) -> Vec<TunnelTransportItemInfo> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Ok(Some(n)) = r.collection_header() {
        for _ in 0..n {
            match TunnelTransportItemInfo::deserialize_from(&mut r) {
                Ok(Some(v)) => out.push(v),
                _ => break,
            }
        }
    }
    out
}

/// 解析 `List<PortMappingInfo>`（本机分支：`TunnelDirectState::request` 的输出再解回来）。
pub fn parse_port_mappings_payload(data: &[u8]) -> Vec<PortMappingInfo> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Ok(Some(n)) = r.collection_header() {
        for _ in 0..n {
            match PortMappingInfo::deserialize_from(&mut r) {
                Ok(Some(v)) => out.push(v),
                _ => break,
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::tunnel_signal::{
        kvp_port_del_payload, kvp_port_mapping_payload, ADDRS_DEFAULT, PROTOCOL_TYPE_TCP,
        PROTOCOL_TYPE_UDP, TUNNEL_TYPE_P2P,
    };

    fn item(name: &str, order: u8) -> TunnelTransportItemInfo {
        TunnelTransportItemInfo {
            name: name.to_string(),
            label: name.to_uppercase(),
            protocol_type: name.to_string(),
            order,
            ..Default::default()
        }
    }

    /// `/api/tunnel/*` 的 JSON 帮手：字段名 PascalCase、往返相等、缺字段用 C# 默认值。
    #[test]
    fn json_helpers_match_csharp_field_names() {
        let pm = PortMappingInfo {
            client_ip: "192.168.1.20".parse().unwrap(),
            public_port: 8080,
            private_port: 80,
            protocol_type: PROTOCOL_TYPE_TCP,
            enabled: true,
            description: "d".to_string(),
            lease_duration: 3600,
            device_type: rlinker_core::tunnel_signal::DEVICE_TYPE_UPNP,
            deletable: true,
        };
        let j = port_mapping_json(&pm);
        assert_eq!(j["ClientIp"], "192.168.1.20");
        assert_eq!(j["PublicPort"], 8080);
        assert_eq!(j["ProtocolType"], 6);
        assert_eq!(j["DeviceType"], 1);
        assert_eq!(port_mapping_from_json(&j), pm);
        // 空 JSON → 默认值（ClientIp=0.0.0.0）
        let d = port_mapping_from_json(&serde_json::json!({}));
        assert_eq!(d.client_ip.to_string(), "0.0.0.0");
        assert_eq!(d.public_port, 0);

        let item = TunnelTransportItemInfo {
            name: "udp".to_string(),
            label: "UDP".to_string(),
            protocol_type: "udp".to_string(),
            order: 1,
            enable_addr: true,
            ..Default::default()
        };
        let ij = transport_item_json(&item);
        assert_eq!(ij["Name"], "udp");
        assert_eq!(ij["BufferSize"], 4);
        assert_eq!(ij["Addr"], ADDRS_DEFAULT);
        assert_eq!(ij["EnableAddr"], true);
        assert_eq!(transport_item_from_json(&ij), item);
        // 缺字段 → C# 默认（Reverse/SSL=true、BufferSize=4、Addr=7）
        let di = transport_item_from_json(&serde_json::json!({}));
        assert!(di.reverse && di.ssl && di.buffer_size == 4 && di.addr == ADDRS_DEFAULT);

        let set = transport_item_set_from_json(&serde_json::json!({
            "MachineId": "B",
            "Data": [ij.clone()],
        }));
        assert_eq!(set.machine_id, "B");
        assert_eq!(set.data.len(), 1);
        assert_eq!(set.data[0], item);

        let rl = set_route_level_from_json(&serde_json::json!({
            "MachineId": "B",
            "RouteLevelPlus": 2,
            "PortMapWan": 1,
            "PortMapLan": 3,
            "InIp": "192.168.1.10",
            "Mesh": {"Enabled": true, "Bandwidth": 10, "MachineName": "B"},
        }));
        assert_eq!(rl.machine_id, "B");
        assert_eq!(rl.route_level_plus, 2);
        assert_eq!(rl.in_ip.to_string(), "192.168.1.10");
        let mesh = rl.mesh.clone().unwrap();
        assert!(mesh.enabled && mesh.bandwidth == 10 && mesh.machine_name == "B");

        let net = network_json(&TunnelLocalNetworkInfo {
            machine_id: "B".to_string(),
            host_name: "B-pc".to_string(),
            lans: vec![TunnelInterfaceInfo {
                name: "eth0".to_string(),
                desc: String::new(),
                mac: String::new(),
                ips: vec!["192.168.1.10".parse().unwrap()],
            }],
            routes: vec![],
        });
        assert_eq!(net["MachineId"], "B");
        assert_eq!(net["HostName"], "B-pc");
        assert_eq!(net["Lans"][0]["Ips"][0], "192.168.1.10");
        assert_eq!(net["Routes"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn route_level_applies_config_like_csharp() {
        let mut st = TunnelDirectState::new();
        let info = TunnelSetRouteLevelInfo {
            machine_id: "A".to_string(),
            route_level_plus: 2,
            port_map_wan: 1,
            port_map_lan: 3,
            in_ip: "192.168.1.10".parse().unwrap(),
            mesh: Some(Box::new(TunnelMeshInfo {
                enabled: true,
                bandwidth: 10,
                machine_name: "A-pc".to_string(),
            })),
        };
        let msg = st.notify(tm::ROUTE_LEVEL, &info.serialize());
        assert!(msg.starts_with("RouteLevel 已应用"), "{msg}");
        {
            let sh = st.share.lock().unwrap();
            assert_eq!(sh.route_level_plus, 2);
            assert_eq!(sh.port_map_wan, 1);
            assert_eq!(sh.port_map_lan, 3);
            assert_eq!(sh.in_ip.unwrap().to_string(), "192.168.1.10");
        }
        assert!(st.mesh.enabled && st.mesh.bandwidth == 10 && st.mesh.machine_name == "A-pc");
        // null / 坏载荷不炸
        assert_eq!(st.notify(tm::ROUTE_LEVEL, &[0xff]), "RouteLevel 载荷为 null");
        assert!(st.notify(tm::ROUTE_LEVEL, &[0x06]).starts_with("RouteLevel 载荷解析失败"));
        // 未知 id
        assert!(st.notify(9999, &[]).contains("未知的 Tunnel 直连通知"));
    }

    /// 第 163 步：`own_route_level_info`（C# `TunnelDecenter.GetLocalRouteLevel`）+ `apply_route_level_info`
    /// （C# `TunnelDecenter.AddData` → `Config[MachineId]`）与 9 成员线格式往返。
    #[test]
    fn route_level_info_roundtrip_matches_csharp_decenter() {
        let mut st = TunnelDirectState::new();
        st.mesh = TunnelMeshInfo {
            enabled: true,
            bandwidth: 20,
            machine_name: String::new(),
        };
        {
            let mut sh = st.share.lock().unwrap();
            sh.route_level = 3;
            sh.route_level_plus = 1;
            sh.port_map_wan = 2;
            sh.port_map_lan = 4;
            sh.in_ip = Some("192.168.1.10".parse().unwrap());
        }
        {
            let mut net = st.net.lock().unwrap();
            net.city = "SH".to_string();
            net.country_code = "CN".to_string();
            net.nat = "Cone/PP/IPV4-1".to_string();
        }
        let info = st.own_route_level_info("me", "NODE-A");
        assert_eq!(info.machine_id, "me");
        assert_eq!(info.route_level, 3);
        assert_eq!(info.route_level_plus, 1);
        assert!(!info.need_reboot);
        assert_eq!(info.port_map_wan, 2);
        assert_eq!(info.port_map_lan, 4);
        assert_eq!(info.net.city, "SH");
        assert_eq!(info.in_ip.to_string(), "192.168.1.10");
        // C#：`MachineName = signInClientStore.Name`、`Enabled/Bandwidth` 取本机 mesh 配置
        assert_eq!(info.mesh.machine_name, "NODE-A");
        assert!(info.mesh.enabled);
        assert_eq!(info.mesh.bandwidth, 20);
        // 线格式往返（`TunnelRouteLevelInfoFormatter` 9 成员）
        let back = rlinker_core::tunnel_signal::TunnelRouteLevelInfo::deserialize(&info.serialize())
            .unwrap()
            .unwrap();
        assert_eq!(back, info);
        // 对端入表 + 空 MachineId 不入表
        let mut peer = info.clone();
        peer.machine_id = "peer".to_string();
        st.apply_route_level_info(&peer);
        assert_eq!(st.peer_mesh.get("peer").unwrap().machine_name, "NODE-A");
        st.apply_route_level_info(&rlinker_core::tunnel_signal::TunnelRouteLevelInfo::default());
        assert_eq!(st.peer_mesh.len(), 1);
    }

    #[test]
    fn transport_get_set_and_global_fallback() {
        let mut st = TunnelDirectState::new();
        // 第 102 步：启动即有 `snltty` 默认表（C# `RebuildTransports`）→ 查不到的人回落到它（4 项）
        let out = st.request(tm::TRANSPORT_GET, &string_payload("A"), "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        assert_eq!(r.collection_header().unwrap(), Some(4), "默认表 4 个传输");
        assert_eq!(
            TunnelTransportItemInfo::deserialize_from(&mut r).unwrap().unwrap().name,
            "UdpPortMap"
        );

        // Set：写 A 的表（C# machineId 非空白才写）
        let set = TunnelTransportItemSetInfo {
            machine_id: "A".to_string(),
            data: vec![item("udp", 1), item("tcp", 2)],
        };
        let out = st.request(tm::TRANSPORT_SET, &set.serialize(), "me", &[]).unwrap();
        assert_eq!(out, vec![1], "TransportSet 回执固定 [1]");
        // Get A → 两项；Get 别的 → 空（A 不是 snltty）
        let out = st.request(tm::TRANSPORT_GET, &string_payload("A"), "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        assert_eq!(r.collection_header().unwrap(), Some(2));
        let first = TunnelTransportItemInfo::deserialize_from(&mut r).unwrap().unwrap();
        assert_eq!(first.name, "udp");
        assert_eq!(first.order, 1);
        assert_eq!(first.addr, ADDRS_DEFAULT);
        assert_eq!(first.tunnel_type, TUNNEL_TYPE_P2P);
        let out = st.request(tm::TRANSPORT_GET, &string_payload("B"), "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        assert_eq!(r.collection_header().unwrap(), Some(4), "B 没表 → 回落 snltty 默认表（4 项）");

        // snltty 表 = 本机默认表，任何查不到的人都回落到它
        let set_global = TunnelTransportItemSetInfo {
            machine_id: GLOBAL_STRING.to_string(),
            data: vec![item("udp", 7)],
        };
        st.request(tm::TRANSPORT_SET, &set_global.serialize(), "me", &[]).unwrap();
        let out = st.request(tm::TRANSPORT_GET, &string_payload("B"), "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        assert_eq!(r.collection_header().unwrap(), Some(1));
        assert_eq!(
            TunnelTransportItemInfo::deserialize_from(&mut r).unwrap().unwrap().order,
            7
        );
        // 空白 machineId → 不写表，但仍回 [1]
        let bad = TunnelTransportItemSetInfo {
            machine_id: "  ".to_string(),
            data: vec![item("x", 0)],
        };
        assert_eq!(
            st.request(tm::TRANSPORT_SET, &bad.serialize(), "me", &[]).unwrap(),
            vec![1]
        );
        // 坏载荷 → None（回 ERROR）
        assert!(st.request(tm::TRANSPORT_SET, &[0x02], "me", &[]).is_none());
    }

    fn string_payload(s: &str) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.string(Some(s));
        w.into_vec()
    }

    #[test]
    fn upnp_add_get_del_matches_csharp_local_mappings() {
        let mut st = TunnelDirectState::new();
        let pm = PortMappingInfo {
            client_ip: "192.168.1.20".parse().unwrap(),
            public_port: 8080,
            private_port: 80,
            protocol_type: PROTOCOL_TYPE_TCP,
            enabled: true,
            description: "desc".to_string(),
            lease_duration: 3600,
            device_type: rlinker_core::tunnel_signal::DEVICE_TYPE_UPNP,
            deletable: true,
        };
        // Add（KVP 首个字符串 = 来源机 ID，用不上）
        let msg = st.notify(tm::UPNP_ADD, &kvp_port_mapping_payload("A", &pm));
        assert!(msg.starts_with("UpnpAdd"), "{msg}");
        // GetLocal → 一条
        let out = st.request(tm::UPNP_GET_LOCAL, &[], "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        assert_eq!(r.collection_header().unwrap(), Some(1));
        assert_eq!(PortMappingInfo::deserialize_from(&mut r).unwrap().unwrap(), pm);
        // GetRemote（设备上报 1 条）→ 未被本地删除 → 1 条
        let out = st.request(tm::UPNP_GET, &[], "me", &[pm.clone()]).unwrap();
        assert_eq!(&out[..4], &[1, 0, 0, 0], "GetRemote 应回 1 条");
        // Del → 打删除标记；GetLocal 空、GetRemote 也把这条过滤掉
        let msg = st.notify(tm::UPNP_DEL, &kvp_port_del_payload("A", 8080, PROTOCOL_TYPE_TCP));
        assert!(msg.starts_with("UpnpDel"), "{msg}");
        let out = st.request(tm::UPNP_GET_LOCAL, &[], "me", &[]).unwrap();
        assert_eq!(out, vec![0, 0, 0, 0], "删掉后 GetLocal 应空");
        let out = st.request(tm::UPNP_GET, &[], "me", &[pm.clone()]).unwrap();
        assert_eq!(out, vec![0, 0, 0, 0], "已删的从 GetRemote 里过滤");
        // 删一个不存在的 → 插 tombstone（C# 同），之后同端口/协议的 Add 又能恢复
        st.notify(tm::UPNP_DEL, &kvp_port_del_payload("A", 9999, PROTOCOL_TYPE_UDP));
        assert!(st.local_mappings.get(&(9999, PROTOCOL_TYPE_UDP)).unwrap().1);
        st.notify(tm::UPNP_ADD, &kvp_port_mapping_payload("A", &pm));
        let out = st.request(tm::UPNP_GET_LOCAL, &[], "me", &[]).unwrap();
        assert_eq!(&out[..4], &[1, 0, 0, 0], "重新 Add 后 GetLocal 又有 1 条");
    }

    #[test]
    fn network_and_bind_ips_replies_are_well_formed() {
        let mut st = TunnelDirectState::new();
        let out = st.request(tm::NETWORK, &[], "me", &[]).unwrap();
        let info = TunnelLocalNetworkInfo::deserialize(&out).unwrap().unwrap();
        assert_eq!(info.machine_id, "me");
        assert!(!info.host_name.is_empty(), "主机名不应为空");
        assert!(info.routes.is_empty(), "路由层级探测未做 → Routes 空");
        // 本机网卡：不含回环
        for i in &info.lans {
            assert!(!i.ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)), "不应含 127.0.0.1：{}", i.name);
            assert!(!i.ips.is_empty());
        }
        let out = st.request(tm::BIND_IPS, &[], "me", &[]).unwrap();
        let mut r = MpReader::new(&out);
        let n = r.collection_header().unwrap().unwrap();
        assert_eq!(n, rlinker_rt::net::local_ipv4s().len());
        // 未知 id → None
        assert!(st.request(9999, &[], "me", &[]).is_none());
    }

    /// 第 102 步：默认传输表 = C# `RebuildTransports`（`snltty` 键，4 个已实现传输按 `Order` 升序）。
    #[test]
    fn default_transports_table_matches_csharp_rebuild() {
        let st = TunnelDirectState::new();
        let list = st.get_tunnel_transports(GLOBAL_STRING);
        let names: Vec<&str> = list.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["UdpPortMap", "TcpPortMap", "UdpP2PNAT", "TcpP2PNAT"],
            "C# `Order` 1/2/3/4"
        );
        let orders: Vec<u8> = list.iter().map(|i| i.order).collect();
        assert_eq!(orders, vec![1, 2, 3, 4]);
        assert_eq!(list[0].label, "UDP、端口映射");
        assert_eq!(list[1].label, "TCP、端口映射");
        assert_eq!(list[0].protocol_type, "Udp");
        assert_eq!(list[1].protocol_type, "Tcp");
        for i in &list {
            assert!(i.reverse && i.ssl && i.enable_addr, "C# 四个传输都是 Reverse/SSL/EnableAddr=true");
            assert!(!i.disabled);
            assert_eq!(i.buffer_size, 4);
            assert_eq!(i.addr, rlinker_core::tunnel_signal::ADDRS_DEFAULT);
        }
        // 查别的机器（表里没有）也回落 `snltty` 默认表
        assert_eq!(st.get_tunnel_transports("ZZZ").len(), 4);
    }
}
