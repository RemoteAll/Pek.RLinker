//! 打洞编排（对齐 linker `TunnelTransfer`）。
//!
//! 职责：取本端/对端公网端点、生成候选端点、发起/响应 UDP/TCP 同时打开、收发打洞信令。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rlinker_core::candidates::parse_remote_endpoints;
use rlinker_core::model::{
    Addrs, TunnelDirection, TunnelProtocolType, TunnelTransportInfo, WanPortInfo,
    WanPortProtocolType,
};
use rlinker_core::radar::{PublicEndpointSample, RadarAnalyzer, RadarOptions};
use rlinker_core::relay_signal::RelayInfo;
use tokio::sync::mpsc;
use tokio::sync::Mutex as AsyncMutex;

use crate::connection::{start_stream, TunnelConn};
use crate::port_map::{TcpPortMap, UdpPortMap, TCP_PORTMAP_NAME, UDP_PORTMAP_NAME};
use crate::relay_transport::relay_connect_answerer;
use crate::signaling::SignalClient;
use crate::stun_client::{query_binding, StunServer};
use crate::transport::{tcp_p2p_nat, udp_p2p_nat};
use crate::wanport;

/// 默认通道名（`/api/connect` 建的隧道；对齐 C# `Channel.TransactionId` 的命名风格）。
pub const DEFAULT_CHANNEL: &str = "default";
/// 端口转发通道名（对齐 C# `linker.messenger.forward.ForwardProxy.TransactionId`）。
pub const CHANNEL_FORWARD: &str = "forward";
/// SOCKS5 代理通道名（对齐 C# `linker.messenger.socks5.Socks5Proxy` 的独立事务/通道）。
pub const CHANNEL_SOCKS5: &str = "socks5";
/// 虚拟网卡通道名（对齐 C# `linker.messenger.tuntap.client.TuntapProxy.TransactionId => "tuntap"`）。
pub const CHANNEL_TUNTAP: &str = "tuntap";

/// C# `TransportRelay.Name`（`TunnelConnectionTcp.TransportName` = `"TcpRelay"`）。
pub const TRANSPORT_RELAY: &str = "TcpRelay";
/// C# `NetworkHelper.GetEndPoint(host, 1802)` 的默认端口（中继节点）。
pub const RELAY_NODE_DEFAULT_PORT: u16 = 1802;

/// 解析中继节点 `Host`（C# `NetworkHelper.GetEndPoint(host, 1802)`）：`"ip:port"` 或 `"ip"`（补 1802）。
/// 主机名不解析（C# 的 `NetworkHelper` 也只接受 IP/已解析端点；这里返回 `None` 由调用方跳过）。
fn parse_relay_host(host: &str) -> Option<SocketAddr> {
    let s = host.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(SocketAddr::new(ip, RELAY_NODE_DEFAULT_PORT))
}

/// C# `TransportRelay.GetEndpoint(relay)`：`Host` 优先（覆盖 `Node`）→ 否则用 `Node`；
/// **解析失败 / Any / Loopback → 回落 `fallback`**（C#：`relay.Node = signInClientState.Connection.Address`，
/// 即信令服务器 IP + 控制端口；中继节点就监听在这个端口，节点表里自注册的 host 是 `127.0.0.1`）。
fn relay_node_addr(ri: &RelayInfo, fallback: Option<SocketAddr>) -> Option<SocketAddr> {
    let picked = parse_relay_host(&ri.host)
        .or_else(|| ri.node.as_deref().and_then(parse_relay_host));
    if let Some(a) = picked {
        if !a.ip().is_unspecified() && !a.ip().is_loopback() {
            return Some(a);
        }
    }
    fallback
}

/// C# `linker.tunnel.MapInfo`（`TunnelUpnpTransfer.MapInfo/MapInfo1`）：内网端口与外网端口。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MapInfo {
    pub private_port: i32,
    pub public_port: i32,
}

/// C# `TunnelClientStore` + `TunnelTransfer.networkInfo` + `TunnelUpnpTransfer.{MapInfo,WanIp}` 的共享单元。
///
/// C# 里这些是 DI 容器里的**同一个可变对象**：`TunnelClientStore` 被 `TunnelMessenger.RouteLevel` /
/// `TunnelApiController.SetRouteLevel` 写、被 `TunnelMessengerAdapter` 读；本项目 `Transfer` 是 `Clone` 的，
/// 所以放进 `Arc<Mutex<..>>`，agent 的 `TunnelDirectState` 与 `Transfer` 共用同一份。
#[derive(Clone, Debug, Default)]
pub struct TunnelShare {
    /// C# `TunnelClientStore.RouteLevelPlus`
    pub route_level_plus: i32,
    /// C# `TunnelClientStore.PortMapPrivate` / `PortMapPublic`
    pub port_map_lan: i32,
    pub port_map_wan: i32,
    /// C# `TunnelClientStore.InIp`（`IPAddress.Any` → `None`）
    pub in_ip: Option<IpAddr>,
    /// C# `TunnelClientStore.Network.RouteLevel` / `RouteIPs`（`RefreshRouteLevel` 的探测结果）
    pub route_level: u16,
    pub route_ips: Vec<[u8; 4]>,
    /// C# `TunnelClientStore.Network.LocalIPs`（`GetIPV6().Concat(GetIPV4())`）
    pub local_ips: Vec<IpAddr>,
    /// C# `TunnelUpnpTransfer.MapInfo`（`PortMap = MapInfo1 ?? MapInfo`）→ `TunnelTransportWanPortInfo.PortMapLan/Wan`
    pub map_info: Option<MapInfo>,
    /// C# `TunnelUpnpTransfer.WanIp`（PMP 设备的 WAN IP；没有则 `Any`）→ 拼进 `LocalIps`
    pub wan_ip: Option<IpAddr>,
    /// C# `SignInClientStore.Name`（登录名）：跟 `Transfer` 的 clone 共享，`ReSignIn` 改名后各处一起变
    pub machine_name: String,
    /// 本机机 ID（C# `SignInClientStore.Id` / `networkInfo.MachineId`）：配置留空时由服务端
    /// 首次登录分配（`SignInResponseInfo.MachineId`）→ `set_machine_id` 后所有 clone 一起变。
    pub machine_id: String,
    /// 信令服务器 IP + 信标端口（`Transfer::server_ip` / `beacon_port` 的共享副本）：
    /// 面板改「信令服务器地址/端口」后 `set_server` 热切换，clone 共享，不用重启进程。
    pub server_ip: Option<IpAddr>,
    pub beacon_port: Option<u16>,
    /// STUN 服务器（随 `server_ip`/`beacon_port` 一起热更新）
    pub stun_fallback: Option<StunServer>,
    /// 信令控制端口（中继节点地址的回落值用：C# `TransportRelay.GetEndpoint` 的
    /// `signInClientState.Connection.Address` = 信令服务器 IP + **控制端口**；节点自注册的 host 是 `127.0.0.1`，
    /// 远端客户端必须回落到这里才能连上中继节点）
    pub control_port: Option<u16>,
    /// 第 209 步：本机是否**真有**端口映射（UPnP/NAT-PMP 下发成功，或显式配了 PortMapLan/Wan）。
    /// `false` → 对外 `PortMapLan/PortMapWan` 报 0（对端就跳过 `UdpPortMap`/`TcpPortMap`，
    /// 否则双方各白等 5s×多个组合 ≈ 30s 才轮到 `UdpP2PNAT`）；`RLINKER_PORTMAP_FORCE=1` 可按 C# 原样强制报。
    pub map_active: bool,
}

/// C# `TunnelTransfer.RefreshNetwork` 里的局部函数 `GetLocalIP(server)`：
/// TCP 连上 server（1000ms 超时）后发 1 字节 `0xFF`，取 `LocalEndPoint` 的地址；失败 → `None`（C# `Any`）。
async fn local_ip_toward(server: SocketAddr) -> Option<IpAddr> {
    use tokio::io::AsyncWriteExt;
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(server).await.ok()?;
        let ip = stream.local_addr().ok()?.ip();
        let _ = stream.write_all(&[0xFF]).await;
        Some(ip)
    };
    match tokio::time::timeout(std::time::Duration::from_millis(1000), fut).await {
        Ok(v) => v,
        Err(_) => None,
    }
}

/// C# `TunnelTransfer.GetWanPortAsync`：`InIp` 非 `Any` 时把发出去的公网端点地址换成 `InIp`（端口不变）。
fn apply_in_ip(remote: SocketAddr, in_ip: Option<IpAddr>) -> SocketAddr {
    match in_ip {
        Some(ip) if !ip.is_unspecified() => SocketAddr::new(ip, remote.port()),
        _ => remote,
    }
}

/// C# `TunnelDirection` 的线上取值（`Forward = 0`、`Reverse = 1`）。
fn direction_u8(d: TunnelDirection) -> u8 {
    match d {
        TunnelDirection::Forward => 0,
        TunnelDirection::Reverse => 1,
    }
}

/// 从 `share` + 兜底 `local_ip` 算出 `WanPortInfo` 的 4 个字段
/// （`LocalIps` / `RouteLevel` / `PortMapLan` / `PortMapWan`），见 [`Transfer::wan_port_fields`]。
fn wan_port_fields_of(
    s: &TunnelShare,
    fallback_local_ip: Option<IpAddr>,
) -> (Vec<IpAddr>, i32, i32, i32) {
    let mut ips: Vec<IpAddr> = s.local_ips.clone();
    if let Some(w) = s.wan_ip {
        ips.push(w);
    }
    ips.retain(|ip| !ip.is_unspecified());
    if ips.is_empty() {
        if let Some(ip) = fallback_local_ip {
            ips.push(ip);
        }
    }
    let pm = s.map_info.unwrap_or_default();
    // 第 209 步：只有**真有**端口映射才对外报 `PortMapLan/PortMapWan`（否则报 0 → 对端跳过 PortMap 传输）。
    // 想按 C# 原样无条件报：设 `RLINKER_PORTMAP_FORCE=1`。
    let forced = std::env::var("RLINKER_PORTMAP_FORCE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let (lan, wan) = if s.map_active || forced {
        (pm.private_port, pm.public_port)
    } else {
        (0, 0)
    };
    (ips, s.route_level as i32 + s.route_level_plus, lan, wan)
}

/// 第 192 步：C# `OperatingMultipleManager`（`linker.libs\OperatingManager.cs`）——
/// `tunnelTransfer.Operating`（`ConcurrentDictionary<string,bool>`：正在进行中的连接尝试，值恒 `true`）+
/// `OperatingVersion`（`VersionManager`：每次 `StartOperation`/`StopOperation` 各 +1）。
/// `TunnelApiController.Operating` 用它们做「变了才回列表」的增量拉取。
#[derive(Default)]
pub struct OperatingTable {
    map: std::sync::Mutex<std::collections::HashMap<String, bool>>,
    version: std::sync::atomic::AtomicU64,
}

impl OperatingTable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// C# `StartOperation(key)`：`DataVersion.Increment()` + `dicOperating.TryAdd(key, true)`。
    /// 返回 `true` = 本次新建（已在表里 → `false`，C# 同）。
    pub fn start(&self, key: &str) -> bool {
        self.version
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = self.map.lock().unwrap();
        if g.contains_key(key) {
            return false;
        }
        g.insert(key.to_string(), true);
        true
    }

    /// C# `StopOperation(key)`：`DataVersion.Increment()` + `dicOperating.TryRemove(key)`。
    pub fn stop(&self, key: &str) {
        self.version
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.map.lock().unwrap().remove(key);
    }

    /// C# `Operating` + `OperatingVersion` 快照。
    pub fn snapshot(&self) -> (std::collections::HashMap<String, bool>, u64) {
        let g = self.map.lock().unwrap().clone();
        (
            g,
            self.version.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

/// C# `TunnelTransfer.BuildKey(remoteMachineId, transactionId, flag)`：
/// flag 空（或全空白）→ `"{remote}@{txn}"`，否则 `"{remote}@{txn}@{flag}"`。
pub fn operating_key(remote_machine_id: &str, transaction_id: &str, flag: &str) -> String {
    if flag.trim().is_empty() {
        format!("{remote_machine_id}@{transaction_id}")
    } else {
        format!("{remote_machine_id}@{transaction_id}@{flag}")
    }
}

/// `StartOperation(key)` + `Drop` 时 `StopOperation(key)`（= C# `StartOperationAsync(key, autoStop:true)` 的 try/finally）。
pub struct OperatingGuard {
    table: Arc<OperatingTable>,
    key: String,
}

impl OperatingGuard {
    pub fn new(table: Arc<OperatingTable>, key: &str) -> Self {
        table.start(key);
        Self {
            table,
            key: key.to_string(),
        }
    }

    /// 第 205 步：对齐 C# `StartOperationAsync(key, autoStop, hasIn, hasOut: null)` 的**去重语义** ——
    /// `key` 已在「进行中」表里 → 返回 `None`（调用方放弃本次，C# 走 hasOut 直接返回 `null`）。
    ///
    /// 原来 `new()` 丢弃了 `table.start()` 的返回值 → 并发重复调用各自打洞（实测 2026-12-31：
    /// 对端 2 分钟内 8,575 次 Begin / 本机 6,151 次「打洞失败(应答方)」、隧道被反复替换 →
    /// 面板「一会儿通一会儿不通」）。
    pub fn try_new(table: Arc<OperatingTable>, key: &str) -> Option<Self> {
        if !table.start(key) {
            return None;
        }
        Some(Self {
            table,
            key: key.to_string(),
        })
    }
}

impl Drop for OperatingGuard {
    fn drop(&mut self) {
        self.table.stop(&self.key);
    }
}

/// 打洞编排器。
#[derive(Clone)]
pub struct Transfer {
    pub machine_id: String,
    pub signal: SignalClient,
    pub server_ip: IpAddr,
    pub beacon_port: u16,
    pub stun_fallback: Option<StunServer>,
    pub local_ip: Option<IpAddr>,
    pub radar: Arc<AsyncMutex<RadarAnalyzer>>,
    /// UDP 隧道是否走 KCP 可靠层（在 `configure["kcp"]` 中随打洞信息传给对端）
    pub kcp: bool,
    /// UDP 隧道是否走块级 FEC（在 `configure["fec"]` 中随打洞信息传给对端；优先于 kcp）
    pub fec: bool,
    /// P2P 失败时是否回退到服务端中继（TcpRelay）
    pub relay: bool,
    /// 跳过 P2P，直接走服务端中继（验证/受限网络）
    pub relay_only: bool,
    /// C# `TunnelClientStore` + `networkInfo` + `TunnelUpnpTransfer.{MapInfo,WanIp}`（跨 `Clone` 共享，见 [`TunnelShare`]）
    pub share: Arc<std::sync::Mutex<TunnelShare>>,
    /// C# `TransportUdpPortMap`（`Order = 1`）：`SetMap` 里 `Listen`，对端来连固定端口（见 [`crate::port_map`]）
    pub udp_port_map: Arc<UdpPortMap>,
    /// C# `TransportTcpPortMap`（`Order = 2`）
    pub tcp_port_map: Arc<TcpPortMap>,
    /// 第 192 步：C# `tunnelTransfer.Operating` + `OperatingVersion`（`/api/tunnel/operating` 的数据源）
    pub operating: Arc<OperatingTable>,
}

impl Transfer {
    /// C# `SignInClientStore.Name`（登录名 / 隧道报文的 `MachineName`）：存共享的 [`TunnelShare`]，
    /// 因此 `ReSignIn` 改名后**所有 clone 一起变**（空则回落机 ID，等价 C# 末尾默认值）。
    pub fn machine_name(&self) -> String {
        let s = self.share.lock().unwrap().machine_name.clone();
        if s.is_empty() {
            self.machine_id()
        } else {
            s
        }
    }

    /// 设置登录名（登录时 / `ReSignIn` 改名后调）。
    pub fn set_machine_name(&self, name: &str) {
        self.share.lock().unwrap().machine_name = name.to_string();
    }

    /// 本机机 ID（C# `SignInClientStore.Id`）：共享值，服务端首次分配后 `set_machine_id` 更新，
    /// 所有 `Transfer` clone 一起变（未分配时回落构造时的占位值）。
    pub fn machine_id(&self) -> String {
        let s = self.share.lock().unwrap().machine_id.clone();
        if s.is_empty() {
            self.machine_id.clone()
        } else {
            s
        }
    }

    /// 更新本机机 ID（C# `signInClientStore.SetId(signResp.MachineId)`）。
    pub fn set_machine_id(&self, id: &str) {
        if !id.is_empty() {
            self.share.lock().unwrap().machine_id = id.to_string();
        }
    }

    /// 当前信令服务器端点（`ip`, `beacon_port`）：读共享副本（`set_server` 改过就用新值）。
    pub fn server(&self) -> (IpAddr, u16) {
        let s = self.share.lock().unwrap();
        (
            s.server_ip.unwrap_or(self.server_ip),
            s.beacon_port.unwrap_or(self.beacon_port),
        )
    }

    /// 面板改「信令服务器地址/端口」后热切换（不用重启进程）：同步更新 `File`/STUN，所有 clone 一起变。
    /// 信令连接本身由 `SignalClient::resign_in(Some(new_addr), ..)` 重连。
    pub fn set_server(&self, ip: IpAddr, beacon_port: u16) {
        let mut s = self.share.lock().unwrap();
        s.server_ip = Some(ip);
        s.beacon_port = Some(beacon_port);
        s.stun_fallback = Some(StunServer::new(ip.to_string(), beacon_port));
    }

    /// 中继节点地址回落用的信令控制端口（= C# `signInClientState.Connection.Address` 的端口）。
    pub fn set_control_port(&self, port: u16) {
        self.share.lock().unwrap().control_port = Some(port);
    }

    /// 中继节点地址的回落值：**信令服务器 IP + 控制端口**（中继节点监听在控制端口）；
    /// 端口未知时回落 `RELAY_NODE_DEFAULT_PORT`（C# `GetEndPoint(host, 1802)`）。
    fn relay_fallback(&self) -> Option<SocketAddr> {
        let s = self.share.lock().unwrap();
        s.server_ip
            .map(|ip| SocketAddr::new(ip, s.control_port.unwrap_or(RELAY_NODE_DEFAULT_PORT)))
    }

    /// 当前 STUN 服务器（共享；随 `set_server` 热更新）。
    pub fn stun(&self) -> Option<StunServer> {
        self.share
            .lock()
            .unwrap()
            .stun_fallback
            .clone()
            .or_else(|| self.stun_fallback.clone())
    }

    pub fn new(
        machine_id: String,
        signal: SignalClient,
        server_ip: IpAddr,
        beacon_port: u16,
        stun_fallback: Option<StunServer>,
    ) -> Self {
        let udp_port_map = Arc::new(UdpPortMap::new());
        // C# `TransportUdpPortMap` 构造里的 `CleanTask()`：30s 一轮，摘「没绑连接且 15s 没动」/「连接已断」的会话
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let pm = udp_port_map.clone();
            h.spawn(async move {
                loop {
                    tokio::time::sleep(crate::port_map::CLEAN_INTERVAL).await;
                    pm.cleanup();
                }
            });
        }
        let mut share = TunnelShare::default();
        share.machine_id = machine_id.clone();
        share.server_ip = Some(server_ip);
        share.beacon_port = Some(beacon_port);
        share.stun_fallback = stun_fallback.clone();
        Self {
            machine_id,
            signal,
            server_ip,
            beacon_port,
            stun_fallback,
            local_ip: None,
            radar: Arc::new(AsyncMutex::new(RadarAnalyzer::new(RadarOptions::default()))),
            kcp: false,
            fec: false,
            relay: false,
            relay_only: false,
            share: Arc::new(std::sync::Mutex::new(share)),
            udp_port_map,
            tcp_port_map: Arc::new(TcpPortMap::new()),
            operating: OperatingTable::new(),
        }
    }

    /// C# `TunnelTransfer.Refresh()` → `RefreshNetwork()`：
    /// - 端口映射：`PortMapPrivate > 0` → `SetMap(PortMapPrivate, PortMapPublic)`；
    ///   否则 `GetLocalIP(ServerHost)`（TCP 连上后发 1 字节 0xFF，1s 超时）→ `SetMap(18180 + ip[3])`；
    /// - `RouteLevel`（`NetworkHelper.GetRouteLevel(ServerHost)`）+ `LocalIPs`
    ///   （`GetIPV6().Concat(GetIPV4())`）+ `MachineId` → `networkInfo`（即 `share`）。
    pub async fn refresh(&self) {
        let (lan, wan) = {
            let s = self.share.lock().unwrap();
            (s.port_map_lan, s.port_map_wan)
        };
        if lan > 0 {
            self.set_map(lan, wan);
            // 第 209 步：显式配了 PortMapLan/Wan（`/api/tunnel/setroutelevel` 之类）→ 算真端口映射
            self.share.lock().unwrap().map_active = true;
        } else if let Some(IpAddr::V4(v4)) = local_ip_toward(self.beacon_addr()).await {
            // C# `tunnelUpnpTransfer.SetMap(18180 + ip.GetAddressBytes()[3])`（内外网端口相同）。
            // 偏差（见 `default_map_port`）：端口被别的进程占了就顺延，端口空闲时与 C# 完全一致。
            let base = 18180 + v4.octets()[3] as i32;
            // 已经在监听（上次 refresh 挑好的端口）→ 沿用，避免每次 refresh 都顺延一位
            let reuse = match self.udp_port_map.listening_port().await {
                Some(p) if self.tcp_port_map.listening_port().await == Some(p) => Some(p),
                _ => None,
            };
            if let Some(p) = reuse {
                self.set_map_announce(p as i32, p as i32);
                log::debug!("tunnel SetMap：沿用已监听的默认端口 {p}");
            } else {
                match self.pick_default_map_port(base).await {
                    Some((port, udp, tcp)) => {
                        self.set_map_announce(port, port);
                        self.udp_port_map.listen_on(port as u16, udp).await;
                        self.tcp_port_map.listen_on(port as u16, tcp).await;
                    }
                    None => log::warn!(
                        "tunnel SetMap：端口映射默认端口 {base}..{} 都被占用，跳过监听与 UPnP 下发",
                        base + 7
                    ),
                }
            }
        }

        // C# `NetworkHelper.GetRouteLevel(tunnelMessengerAdapter.ServerHost.ToString())`
        let (srv_ip, _) = self.server();
        let host = format!("{srv_ip}");
        let (level, ips) = crate::route_level::get_route_level(&host).await;
        let mut local_ips: Vec<IpAddr> = crate::net::local_ipv6s()
            .into_iter()
            .map(IpAddr::V6)
            .collect();
        local_ips.extend(crate::net::local_ipv4s().into_iter().map(IpAddr::V4));
        log::info!(
            "tunnel route level:{level} route ips:{} local ips:{}",
            ips.iter()
                .map(|ip| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]))
                .collect::<Vec<_>>()
                .join(","),
            local_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut s = self.share.lock().unwrap();
        s.route_level = level;
        s.route_ips = ips;
        s.local_ips = local_ips;
    }

    /// C# `TunnelUpnpTransfer.SetMap(privatePort, publicPort)`（+ `DeleteMap`）。
    ///
    /// 先删旧映射、记 `MapInfo`（→ `TunnelTransportWanPortInfo.PortMapLan/PortMapWan`），
    /// 再给网关加 TCP/UDP 两条映射（`Description = "linker tunnel tcp"` / `"linker tunnel udp"`、
    /// 租期 `7*24*3600` 秒）。
    ///
    /// 偏差（记录）：
    /// - C# `PortMappingUtility.Add` 只是登记到 `localMappings`，由后台发现循环落到设备；
    ///   本项目没有那个后台循环（`/api/portmap` 是手动触发），这里当场 `discover_all()` 后对每台设备下发，
    ///   失败只 warn；
    /// - C# 末尾还有 `transportTcpPortMap.Listen(privatePort)` / `transportUdpPortMap.Listen(privatePort)`
    ///   —— 两种传输已在第 101/102 步移植并在 `SetMap` 末尾 `Listen`（`port_map.rs`）。
    /// C# `RefreshNetwork` 的默认端口分支要用的「挑一个能独占绑上的端口」（UDP + TCP 都要空）。
    ///
    /// 偏差：C# 直接把 `18180 + ip[3]` 用来 `SetMap`，两个 agent 在同一台机器上会算出同一个端口，
    /// 两边都用 `SO_REUSEADDR` 绑上去 —— 实测（Windows）握手包/数据报会被对方的 socket 抢走，
    /// 连接约 2/3 概率建不起来。这里改成**独占绑定**（`SO_REUSEADDR` 关掉），被占就 +1 顺延（最多 8 个）。
    /// 端口空闲时结果与 C# 相同；对端连的是我们公布的 `PortMapWan`，所以互通不受影响。
    async fn pick_default_map_port(
        &self,
        base: i32,
    ) -> Option<(i32, tokio::net::UdpSocket, std::net::TcpListener)> {
        for i in 0..8 {
            let p = base + i;
            if p <= 0 || p > u16::MAX as i32 {
                break;
            }
            let Ok(udp) = crate::net::bind_udp_dual_exclusive(p as u16) else {
                continue;
            };
            let Ok(tcp) = crate::net::bind_tcp_dual_exclusive(p as u16) else {
                continue;
            };
            if i > 0 {
                log::info!(
                    "tunnel SetMap：默认端口映射端口 {base} 被占用，顺延到 {p}（同机多实例避让）"
                );
            }
            return Some((p, udp, tcp));
        }
        None
    }

    /// C# `TunnelUpnpTransfer.SetMap(privatePort, publicPort)`：记账 + 下发 UPnP + 两端 `Listen`。
    fn set_map(&self, private_port: i32, public_port: i32) {
        self.set_map_announce(private_port, public_port);
        if private_port <= 0 || private_port > u16::MAX as i32 {
            return;
        }
        // C# `TunnelUpnpTransfer.SetMap` 末尾：`_ = transportTcpPortMap.Listen(privatePort)` /
        // `_ = transportUdpPortMap.Listen(privatePort)`（对端按 PortMapWan 来连的就是这两个监听）
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            let (tcp_pm, udp_pm) = (self.tcp_port_map.clone(), self.udp_port_map.clone());
            let p = private_port as u16;
            h.spawn(async move {
                tcp_pm.listen(p).await;
                udp_pm.listen(p).await;
            });
        }
    }

    /// `SetMap(private, public)` 的「记账 + 下发 UPnP」部分（不含 `Listen`）。
    fn set_map_announce(&self, private_port: i32, public_port: i32) {
        self.delete_map();
        {
            let mut s = self.share.lock().unwrap();
            s.map_info = Some(MapInfo {
                private_port,
                public_port,
            });
        }
        let (pp, pubp) = (private_port, public_port);
        if pp <= 0 || pp > u16::MAX as i32 || pubp < 0 || pubp > u16::MAX as i32 {
            log::warn!(
                "tunnel SetMap 端口非法（private={private_port} public={public_port}），跳过 UPnP 下发"
            );
            return;
        }
        let share = self.share.clone();
        tokio::spawn(async move {
            let (devs, pmps) = crate::portmap::discover_all().await;
            // C# `TunnelUpnpTransfer.WanIp` = `GetDevices().FirstOrDefault(c => c.Type == DeviceType.Pmp)?.WanIp ?? Any`
            // → 写进 `share.wan_ip`（`GetWanPortAsync` 的 `LocalIps` 会把它拼进去）
            let wan_ip = pmps.iter().find_map(|d| d.wan_ip).map(IpAddr::V4);
            if let Some(w) = wan_ip {
                log::info!("tunnel SetMap：PMP 设备 WAN IP = {w}");
            }
            share.lock().unwrap().wan_ip = wan_ip;
            // 第 209 步：本轮 UPnP/PMP 有没有一个真的成功（→ `map_active`）
            let mut mapped = false;
            for (proto, desc) in [
                (rlinker_core::portmap::PortProto::Tcp, "linker tunnel tcp"),
                (rlinker_core::portmap::PortProto::Udp, "linker tunnel udp"),
            ] {
                let m = rlinker_core::portmap::PortMapping {
                    client_ip: String::new(),
                    public_port: pubp as u16,
                    private_port: pp as u16,
                    protocol: proto,
                    enabled: true,
                    description: desc.to_string(),
                    lease_duration: 7 * 24 * 60 * 60,
                };
                for d in &devs {
                    let ok = crate::portmap::add_upnp(d, &m).await;
                    if ok {
                        mapped = true;
                    }
                    log::info!(
                        "tunnel SetMap：UPnP {desc} {}/{} → 网关 {} = {ok}",
                        pp,
                        pubp,
                        d.gateway
                    );
                }
                for g in &pmps {
                    let r = crate::portmap::pmp_add_mapping(
                        g,
                        proto,
                        pp as u16,
                        pubp as u16,
                        7 * 24 * 60 * 60,
                    )
                    .await;
                    if r.is_some() {
                        mapped = true;
                    }
                    log::info!(
                        "tunnel SetMap：PMP {desc} {}/{} → 网关 {} = {r:?}",
                        pp,
                        pubp,
                        g.gateway
                    );
                }
                if devs.is_empty() && pmps.is_empty() {
                    log::warn!(
                        "tunnel SetMap：没有发现 UPnP/NAT-PMP 网关设备（{desc} {}→{} 未下发）",
                        pp,
                        pubp
                    );
                }
            }
            if mapped {
                share.lock().unwrap().map_active = true;
            }
        });
    }

    /// C# `TunnelUpnpTransfer.DeleteMap()`：把上一次 `SetMap` 记下的映射删掉（这里只清本地记录）。
    fn delete_map(&self) {
        let old = {
            let mut s = self.share.lock().unwrap();
            let old = s.map_info;
            s.map_info = None;
            old
        };
        if let Some(m) = old {
            log::info!(
                "tunnel DeleteMap：清掉旧映射记录（{}→{}）",
                m.private_port,
                m.public_port
            );
        }
    }

    /// 从 `share` 算出 `WanPortInfo` 的 4 个字段（C# `TunnelTransfer.GetWanPortAsync`）：
    /// - `LocalIps` = `networkInfo.LocalIps + tunnelUpnpTransfer.WanIp`（去 `Any`；`Refresh` 还没跑到时
    ///   回落 `self.local_ip`，避免空表）；
    /// - `RouteLevel` = `networkInfo.RouteLevel + tunnelMessengerAdapter.RouteLevelPlus`；
    /// - `PortMapLan/PortMapWan` = `tunnelUpnpTransfer.PortMap`（没有 → 0/0）。
    fn wan_port_fields(&self) -> (Vec<IpAddr>, i32, i32, i32) {
        let s = self.share.lock().unwrap();
        wan_port_fields_of(&s, self.local_ip)
    }

    fn beacon_addr(&self) -> SocketAddr {
        let (ip, beacon) = self.server();
        SocketAddr::new(ip, beacon)
    }

    /// 采集一次 STUN 样本喂给 Radar（用于端口预测）。
    pub async fn radar_probe_once(&self) {
        if let Some(stun) = self.stun() {
            if let Some(out) = query_binding(&stun, std::time::Duration::from_millis(1200)).await {
                let mut r = self.radar.lock().await;
                r.add_sample(PublicEndpointSample {
                    address: out.reflexive.ip(),
                    port: out.reflexive.port(),
                    source: format!("{}:{}", stun.host, stun.port),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                });
            }
        }
    }

    /// 构造本端某协议的公网端点信息（用于回复对端 GetInfo 或自己打洞）。
    pub async fn build_wan_port_info(
        &self,
        protocol: WanPortProtocolType,
    ) -> Option<WanPortInfo> {
        let ep = wanport::get_wan_port(self.beacon_addr(), protocol, self.stun().as_ref())
            .await?;
        let predict_ports = {
            let r = self.radar.lock().await;
            r.predict(ep.remote.port(), 64)
        };
        // C# `TunnelTransfer.GetWanPortAsync`：LocalIps/RouteLevel/PortMapLan/PortMapWan 都取自
        // `networkInfo` + `tunnelUpnpTransfer`（本项目是 `share`，第 97 步接线）
        let (local_ips, route_level, port_map_lan, port_map_wan) = self.wan_port_fields();
        // C# `TunnelTransfer.cs:350-353`：`if (InIp != null && !Any.Equals(InIp)) ip.Remote.Address = InIp`
        let remote = apply_in_ip(ep.remote, self.share.lock().unwrap().in_ip);
        Some(WanPortInfo {
            local: ep.local,
            remote,
            local_ips,
            route_level,
            machine_id: self.machine_id(),
            machine_name: self.machine_name(),
            port_map_lan,
            port_map_wan,
            predict_ports,
        })
    }

    /// 处理对端的 `Info` 请求（C# `TunnelClientMessenger.Info`）：算出本端端点后经 `respond` 回给信令层。
    pub async fn handle_info_request(
        &self,
        from: &str,
        protocol: u8,
        respond: tokio::sync::oneshot::Sender<Option<WanPortInfo>>,
    ) {
        let proto = WanPortProtocolType(protocol);
        let info = self.build_wan_port_info(proto).await;
        log::debug!(
            "回复 {} 的 Info 请求：protocol={} 结果={}",
            from,
            protocol,
            if info.is_some() { "端点" } else { "无（回 ERROR）" }
        );
        let _ = respond.send(info);
    }

    fn build_transport_info(
        &self,
        local: WanPortInfo,
        remote: WanPortInfo,
        protocol: WanPortProtocolType,
        transaction_id: &str,
        configure: &[(String, String)],
    ) -> TunnelTransportInfo {
        let transport_type = if protocol.contains(WanPortProtocolType::TCP) {
            TunnelProtocolType::Tcp
        } else {
            TunnelProtocolType::Udp
        };
        let transport_name = match transport_type {
            TunnelProtocolType::Tcp => "TcpP2PNAT".to_string(),
            TunnelProtocolType::Udp => "UdpP2PNAT".to_string(),
        };
        let mut info = TunnelTransportInfo::default();
        // 通道名（对齐 C# `Channel.TransactionId`："forward" / "socks5" / "tuntap" …）
        info.transaction_id = transaction_id.to_string();
        info.transport_type = transport_type;
        info.transport_name = transport_name;
        info.direction = TunnelDirection::Forward;
        info.ssl = true;
        info.buffer_size = 3;
        info.flow_id = rand::random::<u32>();
        info.remote_endpoints = parse_remote_endpoints(&local, &remote, transport_type, Addrs::ALL, &[]);
        if self.fec {
            // 对齐 C# `TuntapProxy.GetFecProfileInfo(machineId).ToJson()`：
            // configure["fec"] = repair profile 的 JSON 数组
            info.configure.insert(
                "fec".to_string(),
                rlinker_core::fec_linker::profile_to_configure_value(
                    &rlinker_core::fec_linker::default_repair_profile(),
                ),
            );
        } else if self.kcp {
            info.configure.insert("kcp".to_string(), "1".to_string());
        }
        // 第 165 步：调用方额外给的 configure（C# `TunnelTransfer.GetConnection` 的 `Configure = configures`）——
        // 例如 `TransportMesh` 的 `flag=mesh` + `mesh={…}`；同键以调用方为准
        for (k, v) in configure {
            info.configure.insert(k.clone(), v.clone());
        }
        info.local = local;
        info.remote = remote;
        info
    }

    /// 第 165 步：`TransportMesh` 用的「带 configure 的 P2P 连接」——
    /// C# `tunnelTransfer.ConnectAsync(node, "mesh", configures, tunnelTypes:[TunnelType.P2P])`：
    /// 只走 P2P 传输（端口映射 + P2P NAT），**不回退中继**；`configures` 原样进 `TunnelTransportInfo.Configure`
    /// （`flag=mesh` + `mesh={NodeId,Key,TId}`）。
    pub async fn connect_p2p_with_configure(
        &self,
        remote_machine_id: &str,
        transaction_id: &str,
        configure: &[(String, String)],
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        // 第 192 步 + 第 205 步：C# `ConnectAsync` 的
        // `operating.StartOperationAsync(BuildKey(remote, txn, flag), autoStop:true, hasIn, hasOut: null)` ——
        // **key 已在「进行中」表里 → 放弃本次**（C# hasOut 直接返回 null）。
        let flag = configure
            .iter()
            .find(|(k, _)| k == "flag")
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "default".to_string());
        let op_key = operating_key(remote_machine_id, transaction_id, &flag);
        let Some(_op) = OperatingGuard::try_new(self.operating.clone(), &op_key) else {
            log::debug!("{remote_machine_id} 正在打洞（{op_key}），放弃本次重复发起");
            return None;
        };
        for name in [UDP_PORTMAP_NAME, TCP_PORTMAP_NAME] {
            for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
                if let Some(r) = self
                    .connect_portmap(name, remote_machine_id, transaction_id, proto, configure)
                    .await
                {
                    return Some(r);
                }
            }
        }
        for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
            let Some(local) = self.build_wan_port_info(proto).await else {
                continue;
            };
            let Some(remote) = self
                .signal
                .get_remote_wan_port(remote_machine_id, proto.0)
                .await
            else {
                continue;
            };
            let info = self.build_transport_info(local, remote, proto, transaction_id, configure);
            if info.remote_endpoints.is_empty() {
                continue;
            }
            if !self.signal.send_begin(&info).await {
                log::warn!(
                    "BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃该传输 {proto:?}"
                );
                continue;
            }
            let password = info.remote.machine_id.clone();
            let result = match proto {
                p if p.contains(WanPortProtocolType::TCP) => tcp_p2p_nat(&info, password, true).await,
                _ => udp_p2p_nat(&info, password).await,
            };
            match result {
                Some((mut conn, rx)) => {
                    conn.direction = 0;
                    conn.mode = 0;
                    conn.type_ = 0;
                    self.signal.send_success(&info).await;
                    return Some((conn, rx));
                }
                None => {
                    self.signal.send_fail(&info).await;
                }
            }
        }
        None
    }

    /// 主动打洞连接 `remote_machine_id`（默认通道 `default`，供 `/api/connect`、旧 mux / socks5 / 虚拟网卡用）。
    /// P2P（UDP/TCP）失败且开启 `relay`（或 `relay_only`）时回退到服务端中继（TcpRelay）。
    pub async fn connect(
        &self,
        remote_machine_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        self.connect_channel(remote_machine_id, DEFAULT_CHANNEL).await
    }

    /// 按通道名（`transaction_id`）打洞：对齐 C# `Channel.ConnectTunnel(machineId)`（`forward` / `socks5` / `tuntap` …）。
    /// 两端都会在 `TunnelConn.transaction_id` 里看到同一个通道名，宿主机据此把隧道接到对应通道。
    pub async fn connect_channel(
        &self,
        remote_machine_id: &str,
        transaction_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        // 第 192 步 + 第 205 步：C# `ConnectAsync` 的 `operating.StartOperationAsync(key, autoStop:true, hasIn, hasOut: null)`
        // （默认 configure 无 `flag` → C# 取 "default"）—— key 已在进行中就**放弃本次**
        // （原来并发重复调用各自打洞 → 对端 2 分钟 8,575 次 Begin 的风暴）。
        let op_key = operating_key(remote_machine_id, transaction_id, "default");
        let Some(_op) = OperatingGuard::try_new(self.operating.clone(), &op_key) else {
            log::debug!("{remote_machine_id} 正在打洞（{op_key}），放弃本次重复发起");
            return None;
        };
        if !self.relay_only {
        // 端口映射传输：C# `TransportUdpPortMap`（Order 1）/ `TransportTcpPortMap`（Order 2），
        // 两者 `AllowWanPortProtocolType = Tcp | Udp` → 按协议表顺序 UDP → TCP 各试一次，
        // 每个传输内部再 `Forward → Reverse`（C# `TunnelTransfer.GetConnection` 的 `for (i = 0; i <= Reverse; i++)`）
        for name in [UDP_PORTMAP_NAME, TCP_PORTMAP_NAME] {
            for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
                if let Some(r) = self
                    .connect_portmap(name, remote_machine_id, transaction_id, proto, &[])
                    .await
                {
                    return Some(r);
                }
            }
        }
        for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
            let Some(local) = self.build_wan_port_info(proto).await else {
                continue;
            };
            let Some(remote) = self.signal.get_remote_wan_port(remote_machine_id, proto.0).await else {
                continue;
            };
            let info = self.build_transport_info(local, remote, proto, transaction_id, &[]);
            if info.remote_endpoints.is_empty() {
                continue;
            }
            // 通知对端开始（对端会作为应答方同时打洞）
            // 对齐 C# `TransportUdpP2PNAT.ConnectAsync`：`SendConnectBegin == false` → 该传输直接放弃
            if !self.signal.send_begin(&info).await {
                log::warn!(
                    "BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃该传输 {proto:?}"
                );
                continue;
            }
            // 主动方：加密口令 = 应答方机 ID（= remote.machine_id）
            let password = info.remote.machine_id.clone();
            let result = match proto {
                p if p.contains(WanPortProtocolType::TCP) => {
                    tcp_p2p_nat(&info, password, true).await
                }
                _ => udp_p2p_nat(&info, password).await,
            };
            match result {
                Some((mut conn, rx)) => {
                    // C# `TransportTcpP2NAT` / `TransportUdp` 发起方：`Direction=Forward(0)`、`Mode=Client(0)`、
                    // `Type=P2P(0)`
                    conn.direction = 0;
                    conn.mode = 0;
                    conn.type_ = 0;
                    self.signal.send_success(&info).await;
                    return Some((conn, rx));
                }
                None => {
                    self.signal.send_fail(&info).await;
                }
            }
        }
        } // end if !relay_only
        if self.relay || self.relay_only {
            log::info!("P2P 未成功或按要求，尝试服务端中继（TcpRelay）-> {remote_machine_id}");
            if let Some(r) = self.relay_connect(remote_machine_id, transaction_id).await {
                return Some(r);
            }
            log::warn!("服务端中继建立失败（对端 {remote_machine_id}）");
        }
        None
    }

    /// 端口映射传输的 `ConnectForward`（`name` = `UdpPortMap` / `TcpPortMap`）。
    async fn portmap_connect_forward(
        &self,
        name: &str,
        info: &TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        if name == UDP_PORTMAP_NAME {
            let mode = crate::transport::udp_mode_of(info);
            self.udp_port_map
                .connect_forward(info, &info.local.machine_id, info.ssl, mode)
                .await
        } else {
            self.tcp_port_map
                .connect_forward(info, &info.local.machine_id, info.ssl)
                .await
        }
    }

    /// 端口映射传输的发起侧（C# `TransportUdpPortMap.ConnectAsync` / `TransportTcpPortMap.ConnectAsync`）：
    /// - `Forward`：`PortMapWan == 0` 直接跳过；`SendConnectBegin` → 100ms → `ConnectForward` → 成功回 `Success`；
    /// - `Reverse`：先登记 `WaitConnect`（等对方来连**本机**端口映射）→ `SendConnectBegin` → 等结果。
    async fn connect_portmap(
        &self,
        name: &str,
        remote_machine_id: &str,
        transaction_id: &str,
        proto: WanPortProtocolType,
        configure: &[(String, String)],
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let Some(remote) = self
            .signal
            .get_remote_wan_port(remote_machine_id, proto.0)
            .await
        else {
            return None;
        };
        // 第 209 步：本机没有真端口映射（无 UPnP 网关也没显式配）+ 对端也报 PortMapWan=0 →
        // UdpPortMap/TcpPortMap 这一路必失败，连 STUN 都不用打、直接跳过；
        // 不然每次重建都要在这两种传输上白等（Forward 500ms×候选 + Reverse WaitConnect 5s，×4 组合 ≈ 30s）。
        if !self.share.lock().unwrap().map_active && remote.port_map_wan <= 0 {
            log::debug!(
                "{name}（{proto:?}）跳过：本机/对端都没有真实端口映射（远端 PortMapWan={}）",
                remote.port_map_wan
            );
            return None;
        }
        let Some(local) = self.build_wan_port_info(proto).await else {
            return None;
        };
        for direction in [TunnelDirection::Forward, TunnelDirection::Reverse] {
            if direction == TunnelDirection::Forward && remote.port_map_wan <= 0 {
                log::debug!(
                    "{name}（{proto:?}）跳过 Forward：对端 {remote_machine_id} 没配端口映射（PortMapWan=0）"
                );
                continue;
            }
            if direction == TunnelDirection::Reverse && local.port_map_wan <= 0 {
                log::debug!(
                    "{name}（{proto:?}）跳过 Reverse：本端没配端口映射（PortMapWan=0）"
                );
                continue;
            }
            let mut info =
                self.build_transport_info(local.clone(), remote.clone(), proto, transaction_id, configure);
            info.transport_name = name.to_string();
            info.direction = direction;
            if info.remote_endpoints.is_empty() {
                continue;
            }
            let result = match direction {
                TunnelDirection::Forward => {
                    if !self.signal.send_begin(&info).await {
                        log::warn!(
                            "BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃传输 {name}（{proto:?}）"
                        );
                        continue;
                    }
                    // C# `await Task.Delay(100)`（给对方 `WaitConnect` 的登记留时间）
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    self.portmap_connect_forward(name, &info).await
                }
                TunnelDirection::Reverse => {
                    let flow = info.flow_id;
                    let tid = info.transaction_id.clone();
                    let rid = info.remote.machine_id.clone();
                    let ssl = info.ssl;
                    if name == UDP_PORTMAP_NAME {
                        let mode = crate::transport::udp_mode_of(&info);
                        let pm = self.udp_port_map.clone();
                        let local_id = info.local.machine_id.clone();
                        let task = tokio::spawn(async move {
                            pm.wait_connect(&rid, flow, &tid, ssl, local_id, mode).await
                        });
                        if !self.signal.send_begin(&info).await {
                            task.abort();
                            continue;
                        }
                        task.await.ok().flatten()
                    } else {
                        let pm = self.tcp_port_map.clone();
                        let task = tokio::spawn(async move {
                            pm.wait_connect(&rid, flow, &tid, ssl).await
                        });
                        if !self.signal.send_begin(&info).await {
                            task.abort();
                            continue;
                        }
                        task.await.ok().flatten()
                    }
                }
            };
            match result {
                Some((mut conn, rx)) => {
                    // C#：`Direction = info.Direction`、`Mode = Client(0)`、`Type = P2P(0)`
                    conn.direction = direction_u8(direction);
                    conn.mode = 0;
                    conn.type_ = 0;
                    self.signal.send_success(&info).await;
                    log::info!(
                        "{name} 隧道已建立（{direction:?} → {remote_machine_id}，通道 {transaction_id}，{proto:?}）"
                    );
                    return Some((conn, rx));
                }
                None => {
                    self.signal.send_fail(&info).await;
                }
            }
        }
        None
    }

    /// 端口映射传输的应答侧（C# `TransportUdpPortMap.OnBegin` / `TransportTcpPortMap.OnBegin`）：
    /// `Direction == Forward` → 等对方来连（`WaitConnect`）；否则 → 我去连对端（`ConnectForward`）。
    async fn on_begin_portmap(
        &self,
        info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let name = info.transport_name.clone();
        let is_udp = name == UDP_PORTMAP_NAME;
        let ssl = info.ssl;
        let flow = info.flow_id;
        let tid = info.transaction_id.clone();
        let local_id = info.local.machine_id.clone();
        let remote_id = info.remote.machine_id.clone();
        let direction = info.direction;
        let result = match direction {
            TunnelDirection::Forward => {
                if info.local.port_map_wan <= 0 {
                    log::warn!(
                        "{name} OnBegin WaitConnect：本端 {local_id} 没配端口映射（PortMapWan=0），放弃"
                    );
                    self.signal.send_fail(&info).await;
                    return None;
                }
                if is_udp {
                    let mode = crate::transport::udp_mode_of(&info);
                    self.udp_port_map
                        .wait_connect(&remote_id, flow, &tid, ssl, local_id.clone(), mode)
                        .await
                } else {
                    self.tcp_port_map
                        .wait_connect(&remote_id, flow, &tid, ssl)
                        .await
                }
            }
            TunnelDirection::Reverse => {
                if info.remote.port_map_wan <= 0 {
                    log::warn!(
                        "{name} OnBegin ConnectForward：对端 {remote_id} 没配端口映射（PortMapWan=0），放弃"
                    );
                    self.signal.send_fail(&info).await;
                    return None;
                }
                self.portmap_connect_forward(&name, &info).await
            }
        };
        match result {
            Some((mut conn, rx)) => {
                // C#：`Direction = info.Direction`、`Mode = Server(1)`（等对方来连的那一端）、`Type = P2P(0)`
                conn.direction = direction_u8(direction);
                conn.mode = 1;
                conn.type_ = 0;
                // C# `OnBegin` 的 Forward 分支**不**回 `Success`（由发起方 `ConnectAsync` 回）；Reverse 分支要回
                if direction == TunnelDirection::Reverse {
                    self.signal.send_success(&info).await;
                }
                Some((conn, rx))
            }
            None => {
                log::warn!("{name} OnBegin 未建立连接（对端 {remote_id}，通道 {tid}）");
                self.signal.send_fail(&info).await;
                None
            }
        }
    }

    /// 发起服务端中继（对齐 C# `TransportRelay.ConnectAsync`）：
    /// 主控 `Ask`(2103) → 选节点 → `Configure["relay"] = RelayInfo.ToJson()` → `BeginForward` →
    /// 连中继节点（Ask 握手）+ TLS 客户端 → `SuccessForward`。
    async fn relay_connect(
        &self,
        remote_machine_id: &str,
        channel: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let flow_id = rand::random::<u32>();
        let Some(ask) = self
            .signal
            .relay_ask(remote_machine_id, channel, flow_id)
            .await
        else {
            log::warn!(
                "中继 Ask（2103）无响应：对端={remote_machine_id} 通道={channel} flow={flow_id}"
            );
            return None;
        };
        if ask.nodes.is_empty() {
            log::warn!(
                "中继 Ask 被拒或主控无节点：对端={remote_machine_id} 通道={channel} flow={flow_id} master={}",
                ask.master_id
            );
            return None;
        }
        // C#：`Info.NodeId` 匹配的节点优先，其次其它节点；这里没有预置 NodeId，按返回顺序逐个尝试
        let fallback = self.relay_fallback();
        for node in &ask.nodes {
            let ri = RelayInfo {
                node_id: node.node_id.clone(),
                master_id: ask.master_id.clone(),
                node: None,
                host: node.host.clone(),
            };
            let Some(addr) = relay_node_addr(&ri, fallback) else {
                log::warn!(
                    "中继节点地址无法解析：node_id={} host={:?}（对端 {remote_machine_id}）",
                    node.node_id,
                    node.host
                );
                continue;
            };
            let ri = RelayInfo {
                node: Some(addr.to_string()),
                ..ri
            };
            let mut info = TunnelTransportInfo {
                transaction_id: channel.to_string(),
                transport_type: TunnelProtocolType::Tcp,
                transport_name: TRANSPORT_RELAY.to_string(),
                direction: TunnelDirection::Forward,
                ssl: true, // C# `TransportRelay.SSL => true`
                buffer_size: 3,
                flow_id,
                ..TunnelTransportInfo::default()
            };
            info.local.machine_id = self.machine_id();
            info.local.machine_name = self.machine_name();
            info.remote.machine_id = remote_machine_id.to_string();
            info.configure
                .insert("relay".to_string(), ri.to_csharp_json());
            // C# `TransportRelay.ConnectAsync` 的顺序：**先** `ConnectNodeServer`（Ask 握手，
            // 节点在此把 Ask 侧登记进等待表）**再** `SendConnectBegin`（对端据此去做 Answer 握手）。
            // 反过来的话应答方常比 Ask 早到几毫秒 → 节点按 C# 语义直接关连接 → 中继随机失败。
            let sock = match crate::relay_transport::relay_ask_handshake(
                addr,
                flow_id as u64,
                &self.machine_id(),
                remote_machine_id,
                &ask.master_id,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    log::warn!(
                        "中继 Ask 握手失败（连节点 {addr}）：对端={remote_machine_id} 通道={channel} flow={flow_id} 原因={e}"
                    );
                    self.signal.send_fail(&info).await;
                    continue;
                }
            };
            // C#：`SendConnectBegin` 必须成功（对端据此去连同一个中继节点做 Answer 握手）
            if !self.signal.send_begin(&info).await {
                log::warn!(
                    "中继 BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃该节点 {addr}"
                );
                self.signal.send_fail(&info).await;
                continue;
            }
            // 发起方：TLS 客户端，口令不参与（外层 TLS 已加密，C# `TunnelConnectionTcp` 不再叠包加密）
            match crate::relay_transport::relay_tls_client(addr, sock).await {
                Ok(tls) => {
                    let (mut conn, rx) = start_stream(
                        tls,
                        addr,
                        remote_machine_id.to_string(),
                        channel.to_string(),
                        TRANSPORT_RELAY.to_string(),
                        false,
                        None,
                    )
                    .await;
                    // C# `TransportRelay.cs:110-120`：发起方 `Direction=Forward(0)`、`Mode=Client(0)`、`Type=Relay(1)`
                    conn.direction = 0;
                    conn.mode = 0;
                    conn.type_ = 1;
                    self.signal.send_success(&info).await;
                    log::info!(
                        "中继隧道已建立（发起方）：节点={addr} 对端={remote_machine_id} 通道={channel} flow={flow_id}"
                    );
                    return Some((conn, rx));
                }
                Err(e) => {
                    log::warn!(
                        "中继发起握手失败：节点={addr} 对端={remote_machine_id} 通道={channel} flow={flow_id} 原因={e}"
                    );
                    self.signal.send_fail(&info).await;
                }
            }
        }
        None
    }

    /// 收到对端 Begin：作为应答方同时打洞。
    pub async fn on_begin(
        &self,
        mut info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        // 第 192 步 + 第 205 步：C# `OnBegin` 的 `operating.StartOperationAsync(key, autoStop:false, hasIn, hasOut)`：
        // key 用**对端（发起方）机 ID**（= C# `Remote.MachineId`；本项目 swap 前 `info.local` 就是对端）；
        // key 已在处理中 → 走 C# 的 hasOut 分支：`StopOperation(key)` + `SendConnectFail` 后放弃。
        let _op = {
            let flag = info.configure.get("flag").cloned().unwrap_or_default();
            let key = operating_key(&info.local.machine_id, &info.transaction_id, &flag);
            match OperatingGuard::try_new(self.operating.clone(), &key) {
                Some(g) => g,
                None => {
                    self.operating.stop(&key);
                    // swap 后 `info.remote` 才是对端（与下面正常失败分支的 `send_fail` 同方向）
                    std::mem::swap(&mut info.local, &mut info.remote);
                    let _ = self.signal.send_fail(&info).await;
                    log::debug!("OnBegin：已有同 key 的打洞在进行（{key}），回 Fail 并放弃");
                    return None;
                }
            }
        };
        // 交换：本端成为 local，对端成为 remote
        std::mem::swap(&mut info.local, &mut info.remote);
        // 中继（C# `TunnelTransportInfo.Configure["relay"]` 存在 → `TransportRelay.OnBegin`）
        if info.configure.contains_key("relay") {
            return self.on_begin_relay(info).await;
        }
        let transport_type = info.transport_type;
        info.remote_endpoints =
            parse_remote_endpoints(&info.local, &info.remote, transport_type, Addrs::ALL, &[]);
        // 端口映射传输（C# `TransportUdpPortMap.OnBegin` / `TransportTcpPortMap.OnBegin`）
        if info.transport_name == UDP_PORTMAP_NAME || info.transport_name == TCP_PORTMAP_NAME {
            return self.on_begin_portmap(info).await;
        }
        // 应答方：加密口令 = 本端机 ID（= local.machine_id）
        let password = info.local.machine_id.clone();
        let result = match transport_type {
            TunnelProtocolType::Tcp => tcp_p2p_nat(&info, password, false).await,
            TunnelProtocolType::Udp => udp_p2p_nat(&info, password).await,
        };
        match result {
            Some((mut conn, rx)) => {
                // C# `TransportTcpP2NAT` / `TransportUdp` 应答方：`Direction=Reverse(1)`、`Mode=Server(1)`、`Type=P2P(0)`
                conn.direction = 1;
                conn.mode = 1;
                conn.type_ = 0;
                self.signal.send_success(&info).await;
                Some((conn, rx))
            }
            None => {
                self.signal.send_fail(&info).await;
                None
            }
        }
    }

    /// 中继应答侧（对齐 C# `TransportRelay.OnBegin`）：读 `Configure["relay"]` → 解析节点地址 →
    /// 连节点发 Answer 握手（等发起方配对后得到回执）→ TLS 服务端握手 → `SuccessForward`。
    async fn on_begin_relay(
        &self,
        info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let local_id = info.local.machine_id.clone();
        let remote_id = info.remote.machine_id.clone();
        let Some(ri) = info
            .configure
            .get("relay")
            .and_then(|s| RelayInfo::from_csharp_json(s).ok())
        else {
            log::warn!(
                "中继应答：configure[\"relay\"] 解析失败（对端={remote_id} 通道={}）",
                info.transaction_id
            );
            self.signal.send_fail(&info).await;
            return None;
        };
        let fallback = self.relay_fallback();
        let Some(addr) = relay_node_addr(&ri, fallback) else {
            log::warn!(
                "中继应答：节点地址无法解析（host={:?} node={:?} 对端={remote_id} 通道={}）",
                ri.host,
                ri.node,
                info.transaction_id
            );
            self.signal.send_fail(&info).await;
            return None;
        };
        let flow_id = info.flow_id as u64;
        match relay_connect_answerer(addr, flow_id, &local_id, &remote_id, &ri.master_id).await {
            Ok(tls) => {
                let (mut conn, rx) = start_stream(
                    tls,
                    addr,
                    remote_id.clone(),
                    info.transaction_id.clone(),
                    TRANSPORT_RELAY.to_string(),
                    false,
                    None,
                )
                .await;
                // C# `TransportRelay.cs:343-353`：应答方 `Direction=Reverse(1)`、`Mode=Server(1)`、`Type=Relay(1)`
                conn.direction = 1;
                conn.mode = 1;
                conn.type_ = 1;
                self.signal.send_success(&info).await;
                log::info!(
                    "中继隧道已建立（应答方）：节点={addr} 对端={remote_id} 通道={} flow={flow_id}",
                    info.transaction_id
                );
                Some((conn, rx))
            }
            Err(e) => {
                log::warn!(
                    "中继应答握手失败：节点={addr} 对端={remote_id} 通道={} flow={flow_id} 原因={e}",
                    info.transaction_id
                );
                self.signal.send_fail(&info).await;
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 179 步：C# `TransportRelay.GetEndpoint` —— 节点 `Host` 为空 / Any / Loopback 时
    /// 回落成**信令连接地址**（服务器 IP + 控制端口）；中继节点自注册的 host 是 `127.0.0.1`，
    /// 不回落的话远端客户端会去连自己的回环。
    #[test]
    fn relay_node_addr_falls_back_on_loopback_like_csharp() {
        let fallback: SocketAddr = "203.0.113.7:61802".parse().unwrap();
        // 显式可达地址 → 用它
        let ri = RelayInfo {
            host: "198.51.100.9:1802".into(),
            ..Default::default()
        };
        assert_eq!(
            relay_node_addr(&ri, Some(fallback)),
            Some("198.51.100.9:1802".parse().unwrap())
        );
        // 主控把本机节点登记成 127.0.0.1:<control-port> → 回落信令地址
        let ri = RelayInfo {
            host: "127.0.0.1:61802".into(),
            ..Default::default()
        };
        assert_eq!(relay_node_addr(&ri, Some(fallback)), Some(fallback));
        // 0.0.0.0 同理
        let ri = RelayInfo {
            host: "0.0.0.0:61802".into(),
            ..Default::default()
        };
        assert_eq!(relay_node_addr(&ri, Some(fallback)), Some(fallback));
        // host 空、node 有效 → 用 node（应答方读发起方给的 configure["relay"]）
        let ri = RelayInfo {
            host: String::new(),
            node: Some("203.0.113.7:61802".into()),
            ..Default::default()
        };
        assert_eq!(relay_node_addr(&ri, Some(fallback)), Some(fallback));
        // 都没有且没有 fallback → None（调用方跳过该节点）
        let ri = RelayInfo::default();
        assert_eq!(relay_node_addr(&ri, None), None);
    }

    /// 第 97 步：`TunnelShare` → `TunnelTransportWanPortInfo` 的 4 个字段（C# `GetWanPortAsync`）。
    #[test]
    fn wan_port_fields_take_share_values_like_csharp() {
        let s = TunnelShare {
            route_level: 2,
            route_level_plus: 1,
            local_ips: vec![
                "192.168.1.10".parse().unwrap(),
                "2408:8000::1".parse().unwrap(),
            ],
            wan_ip: Some("203.0.113.9".parse().unwrap()),
            map_info: Some(MapInfo {
                private_port: 18180,
                public_port: 18181,
            }),
            map_active: true,
            ..Default::default()
        };
        let (ips, level, lan, wan) = wan_port_fields_of(&s, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(ips.len(), 3, "LocalIps + WanIp：{ips:?}");
        assert_eq!(ips[2].to_string(), "203.0.113.9");
        assert_eq!(level, 3, "RouteLevel + RouteLevelPlus");
        assert_eq!((lan, wan), (18180, 18181));
        // 第 209 步：没有「真实端口映射」（`map_active=false`）→ 对外报 0/0（对端就不会白试 PortMap 传输）
        let mut no_map = s.clone();
        no_map.map_active = false;
        let (_, _, lan, wan) = wan_port_fields_of(&no_map, None);
        assert_eq!((lan, wan), (0, 0), "无真端口映射时不报 PortMapWan");

        // 空 share：0 / 0、LocalIps 回落 local_ip（C# 的 networkInfo 至少由构造时的 Refresh 填上）
        let empty = TunnelShare::default();
        let (ips, level, lan, wan) = wan_port_fields_of(&empty, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(ips, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!((level, lan, wan), (0, 0, 0));
        // 连兜底都没有 → 空表（C# 此时是 `Any` 被 `Where` 掉）
        let (ips, _, _, _) = wan_port_fields_of(&empty, None);
        assert!(ips.is_empty());
        // 第 99 步：`InIp` 非 Any → 只换地址不换端口；`None` / `Any` → 原样
        let r = "203.0.113.5:18181".parse::<SocketAddr>().unwrap();
        assert_eq!(
            apply_in_ip(r, Some("10.0.0.9".parse().unwrap())).to_string(),
            "10.0.0.9:18181"
        );
        assert_eq!(apply_in_ip(r, None), r);
        assert_eq!(apply_in_ip(r, Some("0.0.0.0".parse().unwrap())), r);
        assert_eq!(apply_in_ip(r, Some("::".parse().unwrap())), r);

        // `Any` 会被剔掉
        let with_any = TunnelShare {
            local_ips: vec![IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)],
            wan_ip: Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
            ..Default::default()
        };
        let (ips, _, _, _) = wan_port_fields_of(&with_any, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(ips, vec!["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    /// 第 192 步：C# `TunnelTransfer.BuildKey` + `OperatingMultipleManager`（`/api/tunnel/operating` 的数据源）——
    /// 键格式、Start/Stop 的版本递增、`TryAdd` 语义（已在表里 → `start` 返回 false）、守卫 Drop 自动 stop。
    #[test]
    fn operating_table_and_key_match_csharp() {
        // BuildKey：flag 空/全空白 → `remote@txn`；否则 `remote@txn@flag`
        assert_eq!(operating_key("B", "tuntap", ""), "B@tuntap");
        assert_eq!(operating_key("B", "tuntap", "  "), "B@tuntap");
        assert_eq!(operating_key("B", "tuntap", "mesh"), "B@tuntap@mesh");
        assert_eq!(operating_key("B", "default", "default"), "B@default@default");

        let t = OperatingTable::new();
        let (list, v0) = t.snapshot();
        assert!(list.is_empty());
        // Start：建 key → true，版本 +1
        assert!(t.start("B@tuntap@mesh"));
        let (list, v1) = t.snapshot();
        assert_eq!(list.get("B@tuntap@mesh"), Some(&true), "值恒 true（C# ConcurrentDictionary<string,bool>）");
        assert!(v1 > v0, "StartOperation → DataVersion.Increment");
        // 重复 Start：TryAdd 失败 → false，版本仍 +1（C# 在 TryAdd 之前就 Increment）
        assert!(!t.start("B@tuntap@mesh"));
        let (_, v2) = t.snapshot();
        assert_eq!(v2, v1 + 1);
        // 作用域守卫：进去就 start，离开（Drop）就 stop
        {
            let _g = OperatingGuard::new(t.clone(), "C@default@default");
            let (list, _) = t.snapshot();
            assert!(list.contains_key("C@default@default"));
        }
        let (list, v3) = t.snapshot();
        assert!(!list.contains_key("C@default@default"), "Drop → StopOperation");
        assert!(v3 > v2);
        // Stop 不存在的 key 也 +1（C# 无条件 Increment）
        let (_, v4) = t.snapshot();
        t.stop("no-such-key");
        let (_, v5) = t.snapshot();
        assert_eq!(v5, v4 + 1);
    }

    /// 第 205 步：`OperatingGuard::try_new` 的去重语义（= C# `StartOperationAsync(key, autoStop, hasIn, hasOut: null)`：
    /// key 已在「进行中」→ 返回 null 放弃，不再并发打洞）。
    #[test]
    fn operating_guard_try_new_rejects_duplicate_key() {
        let t = OperatingTable::new();
        let g1 = OperatingGuard::try_new(t.clone(), "B@tuntap@default").expect("第一次应成功");
        assert!(
            OperatingGuard::try_new(t.clone(), "B@tuntap@default").is_none(),
            "同 key 并发必须被拒（否则并发风暴：2 分钟 8,575 次 Begin）"
        );
        assert!(
            OperatingGuard::try_new(t.clone(), "C@tuntap@default").is_some(),
            "不同 key 各自独立"
        );
        drop(g1);
        assert!(
            OperatingGuard::try_new(t.clone(), "B@tuntap@default").is_some(),
            "前一个结束（Drop→Stop）后可再打洞"
        );
    }
}
