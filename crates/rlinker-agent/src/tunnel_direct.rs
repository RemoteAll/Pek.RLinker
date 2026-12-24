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
    /// C# `TunnelClientStore.RouteLevelPlus`
    pub route_level_plus: i32,
    /// C# `TunnelClientStore.PortMapPublic`
    pub port_map_wan: i32,
    /// C# `TunnelClientStore.PortMapPrivate`
    pub port_map_lan: i32,
    /// C# `TunnelClientStore.InIp`
    pub in_ip: IpAddr,
    /// C# `TunnelClientStore.Relay`（= 配置里的 `Mesh`）
    pub mesh: TunnelMeshInfo,
    /// C# `RunningConfig.Data.Tunnel.Transports`：对端机 ID → 传输项（`snltty` = 本机默认表）
    pub transports: HashMap<String, Vec<TunnelTransportItemInfo>>,
    /// C# `PortMappingUtility.localMappings`：`(PublicPort, ProtocolType)` → (info, deleted)
    pub local_mappings: HashMap<(i32, i32), (PortMappingInfo, bool)>,
}

impl Default for TunnelDirectState {
    fn default() -> Self {
        Self {
            route_level_plus: 0,
            port_map_wan: 0,
            port_map_lan: 0,
            in_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            mesh: TunnelMeshInfo::default(),
            transports: HashMap::new(),
            local_mappings: HashMap::new(),
        }
    }
}

impl TunnelDirectState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 通知类消息（2011 / 2023 / 2025）：应用后返回一句中文说明供日志。
    pub fn notify(&mut self, id: u16, payload: &[u8]) -> String {
        match id {
            tm::ROUTE_LEVEL => match TunnelSetRouteLevelInfo::deserialize(payload) {
                Ok(Some(info)) => {
                    // C# `TunnelClientMessenger.RouteLevel`：`SetRouteLevelPlus` / `SetPortMap(Lan,Wan)` /
                    // `SetInIp` / `SetMesh` 依次应用（`Refresh()` 未做，见模块注释）
                    self.route_level_plus = info.route_level_plus;
                    self.port_map_wan = info.port_map_wan;
                    self.port_map_lan = info.port_map_lan;
                    self.in_ip = info.in_ip;
                    if let Some(m) = info.mesh {
                        self.mesh = *m;
                    }
                    format!(
                        "RouteLevel 已应用：routeLevelPlus={} portMapWan={} portMapLan={} inIp={} mesh(enabled={},bandwidth={},name={})",
                        self.route_level_plus,
                        self.port_map_wan,
                        self.port_map_lan,
                        self.in_ip,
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
                    // C# 取 `tunnelClientStore.Network.RouteIPs`（路由层级探测的结果）；本项目未做该探测 → 空
                    routes: Vec::new(),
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
        assert_eq!(st.route_level_plus, 2);
        assert_eq!(st.port_map_wan, 1);
        assert_eq!(st.port_map_lan, 3);
        assert_eq!(st.in_ip.to_string(), "192.168.1.10");
        assert!(st.mesh.enabled && st.mesh.bandwidth == 10 && st.mesh.machine_name == "A-pc");
        // null / 坏载荷不炸
        assert_eq!(st.notify(tm::ROUTE_LEVEL, &[0xff]), "RouteLevel 载荷为 null");
        assert!(st.notify(tm::ROUTE_LEVEL, &[0x06]).starts_with("RouteLevel 载荷解析失败"));
        // 未知 id
        assert!(st.notify(9999, &[]).contains("未知的 Tunnel 直连通知"));
    }

    #[test]
    fn transport_get_set_and_global_fallback() {
        let mut st = TunnelDirectState::new();
        // 空表 → 空列表（数量 0）
        let out = st.request(tm::TRANSPORT_GET, &string_payload("A"), "me", &[]).unwrap();
        assert_eq!(out, vec![0, 0, 0, 0], "空表应是 collection_header(0)");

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
        assert_eq!(out, vec![0, 0, 0, 0], "B 没表、也没有 snltty 表 → 空");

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
}
