//! 局域网发现中继会话（对齐 C# `linker.discovery` 的 `DiscoveryRelayTransfer` / `DiscoveryRelaySession`）。
//!
//! ## 与 C# 的差异（有意为之，已记录）
//! C# 用**一个共享 UDP socket + `IP_PKTINFO`（接收网卡索引）** 区分「包从 TUN 来还是从 LAN 来」；
//! 本项目改用**两个 socket** 区分方向（行为等价，免 `recvmsg` / `WSARecvMsg` 的平台差异）：
//! - `lan_sock`：绑 `0.0.0.0:<协议端口>`（`SO_REUSEADDR` + 广播 + 按 LAN 网卡加入组播组）→ 收 LAN 报文、把重写后的报文发给 LAN；
//! - `tun_sock`：绑 `<tunIp>:<协议端口>`（按 TUN 网卡加入组播组）→ 收虚拟网卡侧报文、把重写后的报文发回 vnet。
//!
//! ## 省流量（用户 2026-12-27：「也要考虑中继省流量哦」）
//! - `sent_to_lan` / `sent_to_tun` 各 **2 秒**同包去重（C# `DiscoveryProtocolRecentPacketCache`）；
//! - LAN 侧应答按 `QueryTracker`（key TTL **30s** / recent **5s**）**单播**回请求方；查不到才发到 tun 目标；
//! - `DiscoveryHandler::PayloadHash`（含 SADP）允许 recent fallback（C# `AllowRecentResponseFallback`）。
//!
//! ## 第 153 步对齐（原「已知简化」两条已清零）
//! - **每个 LAN 网卡各发一次**：`LanIface{ ip, broadcast, target }`，`target` = C# `GetLanTarget`
//!   （广播协议且 `Address` 为 Any/255.255.255.255 → 该网卡子网广播；否则 → `Address`）；
//!   组播且走共享 socket 时**串行**设 `IP_MULTICAST_IF` 再发（C# `_lanSendGate`，否则多网卡可能从错网卡出去）；
//! - **`RequesterResponseSocket`**：`handler.receive_lan_responses_on_forward_sockets()` 为真
//!   （LLMNR / NBNS / SADP / SSDP / WS-Discovery）时，按 `(LAN 网卡, 请求方 endpoint)` 建一条绑 `(lanIp, 0)` 的
//!   应答 socket（组播带 TTL/loopback/接口），查询**从它发出**，它的接收循环把 LAN 应答直接回给该请求方
//!   （C# `boundDestination`）；每 LAN **≤512** 条，超了摘最久未用的，30s 未用即摘。

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rlinker_core::discovery::{
    packet_hash, rewrite_dns_like_addresses, rewrite_http_header_url_hosts,
    rewrite_xml_element_url_hosts, rewrite_xml_ipv4_element_texts, DiscoveryAddressMapEntry,
    DiscoveryEndpoint, DiscoveryHandler, DiscoveryProtocolInfo, DiscoveryProtocolType,
    DiscoveryRewriteContext, QueryTracker, RecentPacketCache,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// C# `DiscoveryRelaySession.QueryTtl`（30s）/ `RecentFallbackTtl`（5s）/ 去重缓存 2s。
pub const QUERY_TTL_MS: u64 = 30_000;
pub const RECENT_FALLBACK_TTL_MS: u64 = 5_000;
pub const SENT_CACHE_TTL_MS: u64 = 2_000;
/// C# `DiscoveryRelaySession.MaxRequesterResponseSocketsPerLan`。
pub const MAX_REQUESTER_RESPONSE_SOCKETS_PER_LAN: usize = 512;

/// C# `DiscoveryRelaySession.CreateSocket`：`SO_REUSEADDR` + 广播 + 非阻塞，绑 `0.0.0.0:<port>`。
fn bind_lan_socket(port: u16, group: Option<Ipv4Addr>, lan_ips: &[Ipv4Addr], ttl: u8) -> std::io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    {
        let _ = sock.set_reuse_port(true);
    }
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    if let Some(group) = group {
        sock.set_multicast_ttl_v4(ttl as u32)?;
        sock.set_multicast_loop_v4(true)?;
        // 第 153 步：`IP_MULTICAST_IF` 改为**每次发送前按目标网卡设**（C# 在 `_lanSendGate` 里设），
        // 这里不再固定成第一个网卡
        let mut joined = false;
        for ip in lan_ips {
            if sock.join_multicast_v4(&group, ip).is_ok() {
                joined = true;
            }
        }
        if !joined {
            // 没有可用的 LAN 网卡（例如只有回环）→ 用默认网卡试一次
            let _ = sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED);
        }
    }
    Ok(sock)
}

/// C# `DiscoveryRelaySession.CreateBoundTunSendSocket`：绑 `<tunIp>:<port>`，按 TUN 网卡加入组播组。
fn bind_tun_socket(tun_ip: Ipv4Addr, port: u16, group: Option<Ipv4Addr>, ttl: u8) -> std::io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(tun_ip, port).into())?;
    if let Some(group) = group {
        sock.set_multicast_ttl_v4(ttl as u32)?;
        sock.set_multicast_loop_v4(true)?;
        let _ = sock.set_multicast_if_v4(&tun_ip);
        let _ = sock.join_multicast_v4(&group, &tun_ip);
    }
    Ok(sock)
}

/// 第 191 步：等 `<tun_ip>` 在系统里真的可用（能 bind 上去），最多等 `timeout`。
///
/// 起因：现场日志 `发现中继：TUN 侧绑定失败（… tun=10.18.18.4）: os error 10049`（`WSAEADDRNOTAVAIL`）——
/// 虚拟网卡刚建好、`configure_address` 返回时地址可能还在 tentative/DAD，立刻绑 `<tunIp>:<port>` 失败，
/// 6 个协议全被跳过 → **局域网发现中继根本不工作**（直到重启 agent）。
/// 这里改成：启动前等到可绑（300ms 一次）再启。
pub async fn wait_tun_ip_ready(tun_ip: Ipv4Addr, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(s) = bind_tun_socket(tun_ip, 0, None, 64) {
            drop(s);
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

/// C# `DiscoveryRelaySession.CreateLanResponseSocket`：绑 `(lanIp, 0)`，按该网卡设组播选项。
fn bind_lan_response_socket(
    protocol: &DiscoveryProtocolInfo,
    lan_ip: Ipv4Addr,
) -> std::io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if protocol.type_ == DiscoveryProtocolType::Broadcast {
        sock.set_broadcast(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(lan_ip, 0).into())?;
    if protocol.type_ == DiscoveryProtocolType::Multicast {
        sock.set_multicast_ttl_v4(protocol.ttl as u32)?;
        sock.set_multicast_loop_v4(true)?;
        let _ = sock.set_multicast_if_v4(&lan_ip);
    }
    Ok(sock)
}

/// C# `DiscoveryRelaySession.LanInterface`：一个 LAN 网卡一份。
#[derive(Clone, Debug, PartialEq, Eq)]
struct LanIface {
    /// 本机该网卡的 IPv4（`lanIps` 之一）
    ip: Ipv4Addr,
    /// `DiscoveryProtocolHelper.GetBroadcastAddress(lanIp)`（`ip | !mask`；查不到 = 255.255.255.255）
    broadcast: Ipv4Addr,
    /// `DiscoveryProtocolHelper.GetLanTarget(protocol, broadcast)`
    target: SocketAddrV4,
}

/// C# `DiscoveryProtocolHelper.GetLanTarget(protocol, broadcastAddress)`：
/// - `Broadcast` 协议且 `Address` 是 Any / 255.255.255.255 → 用**该网卡的子网广播**；
/// - 其余 → `protocol.Address`（组播地址，或 `Broadcast` + `Address` 为 Any 时的 255.255.255.255）。
fn lan_target_for(protocol: &DiscoveryProtocolInfo, broadcast: Ipv4Addr) -> SocketAddrV4 {
    let is_broadcast = protocol.type_ == DiscoveryProtocolType::Broadcast;
    let addr_any =
        rlinker_core::discovery::is_any(protocol.address) || protocol.address == Ipv4Addr::BROADCAST;
    if is_broadcast && addr_any {
        return SocketAddrV4::new(broadcast, protocol.port);
    }
    let target = if is_broadcast && rlinker_core::discovery::is_any(protocol.address) {
        Ipv4Addr::BROADCAST
    } else {
        protocol.address
    };
    SocketAddrV4::new(target, protocol.port)
}

/// C# `DiscoveryRelaySession.RequesterResponseSocket`：绑 `(lanIp, 0)` 的「请求方专用应答 socket」。
struct RequesterSock {
    sock: Arc<UdpSocket>,
    /// C# `RequesterResponseSocket.Requester`：这个 socket 只把应答回给它
    requester: SocketAddr,
    /// C# `LastUsedUtc`（毫秒）
    last_used_ms: AtomicU64,
    /// 应答 socket 的接收任务（摘除时 abort）
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RequesterSock {
    fn touch(&self) {
        self.last_used_ms.store(now_ms(), Ordering::Relaxed);
    }
    fn last_used(&self) -> u64 {
        self.last_used_ms.load(Ordering::Relaxed)
    }
    fn abort(&self) {
        if let Some(h) = self.task.lock().unwrap().take() {
            h.abort();
        }
    }
}

/// 一个协议的运行期会话。
struct Session {
    protocol: DiscoveryProtocolInfo,
    handler: DiscoveryHandler,
    lan_sock: Arc<UdpSocket>,
    tun_sock: Arc<UdpSocket>,
    /// 每个 LAN 网卡一个（`lanIps`）
    lan_ifaces: Vec<LanIface>,
    tun_targets: Vec<SocketAddr>,
    /// C# `_receiveLanResponsesOnForwardSockets`（LLMNR/NBNS/SADP/SSDP/WS = true；mDNS/PayloadHash = false）
    receive_on_forward: bool,
    /// C# `_lanSendGate`：共享 socket 上「设组播接口 + 发」必须串行（否则可能从错网卡发出）
    send_gate: AsyncMutex<()>,
    /// C# `LanInterface.ResponseSockets`：`(网卡下标, 请求方) → 应答 socket`
    resp_socks: Mutex<HashMap<(usize, SocketAddr), Arc<RequesterSock>>>,
    to_tun_maps: Vec<DiscoveryAddressMapEntry>,
    to_lan_maps: Vec<DiscoveryAddressMapEntry>,
    sent_to_lan: Mutex<RecentPacketCache>,
    sent_to_tun: Mutex<RecentPacketCache>,
    tracker: Mutex<QueryTracker>,
    stop: Arc<AtomicBool>,
}

impl Session {
    /// 直接照抄 C# 各 handler 的 `RewritePayload` 选择。
    fn rewrite_inner(&self, to_tun: bool, payload: &[u8]) -> Option<Vec<u8>> {
        let maps: &[DiscoveryAddressMapEntry] = if to_tun {
            &self.to_tun_maps
        } else {
            &self.to_lan_maps
        };
        let ctx = DiscoveryRewriteContext::new(maps);
        match self.handler {
            DiscoveryHandler::Mdns | DiscoveryHandler::Llmnr => {
                rewrite_dns_like_addresses(&ctx, payload, false)
            }
            DiscoveryHandler::Nbns => rewrite_dns_like_addresses(&ctx, payload, true),
            DiscoveryHandler::Ssdp => rewrite_http_header_url_hosts(&ctx, payload, &["LOCATION"]),
            DiscoveryHandler::WsDiscovery => {
                rewrite_xml_element_url_hosts(&ctx, payload, &["XAddrs"])
            }
            DiscoveryHandler::Sadp => {
                rewrite_xml_ipv4_element_texts(&ctx, payload, &["IPv4Address", "IPv4Gateway"])
            }
            DiscoveryHandler::PayloadHash => None,
        }
    }

    /// LAN 侧收到报文 → 重写 → 发给 vnet（按 key 单播回请求方；查不到就发 tun 目标）。
    ///
    /// `bound` = `RequesterResponseSocket` 的情形：C# `TryResolveTunDestinationsForLanResponse`
    /// 的 `boundDestination` 非空时**直接用那个请求方**（不查 `QueryTracker`）。
    async fn lan_to_tun(&self, payload: Vec<u8>, bound: Option<SocketAddr>) {
        let hash = packet_hash(&payload);
        {
            let cache = self.sent_to_tun.lock().unwrap();
            if cache.contains(hash, now_ms()) {
                return;
            }
        }
        let dests: Vec<DiscoveryEndpoint> = match bound {
            Some(b) => match b.ip() {
                std::net::IpAddr::V4(ip) => vec![DiscoveryEndpoint(ip, b.port())],
                _ => Vec::new(),
            },
            None => {
                let mut keys: Vec<String> = Vec::new();
                self.handler.response_keys(&payload, &mut keys);
                let t = self.tracker.lock().unwrap();
                let now = now_ms();
                let mut d = t.get_destinations(&keys, now);
                if d.is_empty() && self.handler.allow_recent_response_fallback() {
                    d = t.get_recent_destinations(now);
                }
                d
            }
        };
        let out = match self.rewrite_inner(true, &payload) {
            Some(v) => v,
            None => payload,
        };
        let out_hash = packet_hash(&out);
        {
            let mut cache = self.sent_to_tun.lock().unwrap();
            cache.add(hash, now_ms());
            cache.add(out_hash, now_ms());
        }
        if dests.is_empty() {
            for target in &self.tun_targets {
                let _ = self.tun_sock.send_to(&out, target).await;
            }
        } else {
            for ep in dests {
                let addr = SocketAddr::new(std::net::IpAddr::V4(ep.0), ep.1);
                let _ = self.tun_sock.send_to(&out, addr).await;
            }
        }
    }

    /// C# `GetOrCreateRequesterResponseSocket`：按 `(网卡, 请求方)` 取或建应答 socket。
    ///
    /// 新建时立刻起接收循环（C# `RunLanResponseReceiveAsync`）；先 `Prune`（30s 未用即摘）再 `EnsureCapacity`（≤512）。
    fn get_or_create_requester_sock(
        self: &Arc<Self>,
        lan_idx: usize,
        requester: SocketAddr,
    ) -> Option<Arc<RequesterSock>> {
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        let iface = self.lan_ifaces.get(lan_idx)?.clone();
        let mut map = self.resp_socks.lock().unwrap();
        // Prune：30s 未用 → 摘（C# `PruneRequesterResponseSockets`）
        let now = now_ms();
        let stale: Vec<(usize, SocketAddr)> = map
            .iter()
            .filter(|((i, _), s)| *i == lan_idx && now.saturating_sub(s.last_used()) > QUERY_TTL_MS)
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            if let Some(s) = map.remove(&k) {
                s.abort();
            }
        }
        let key = (lan_idx, requester);
        if let Some(existing) = map.get(&key) {
            existing.touch();
            return Some(existing.clone());
        }
        // 容量：`while (Count >= 512) 摘最久未用`（C# `EnsureRequesterResponseSocketCapacity`）
        loop {
            let count = map.keys().filter(|(i, _)| *i == lan_idx).count();
            if count < MAX_REQUESTER_RESPONSE_SOCKETS_PER_LAN {
                break;
            }
            let oldest = map
                .iter()
                .filter(|((i, _), _)| *i == lan_idx)
                .min_by_key(|(_, s)| s.last_used())
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => {
                    if let Some(s) = map.remove(&k) {
                        s.abort();
                    }
                }
                None => break,
            }
        }
        let sock = match bind_lan_response_socket(&self.protocol, iface.ip) {
            Ok(s) => match UdpSocket::from_std(s.into()) {
                Ok(u) => Arc::new(u),
                Err(e) => {
                    log::warn!(
                        "发现中继（{}）：请求方应答 socket 注册失败（lan={}）: {e}",
                        self.protocol.name,
                        iface.ip
                    );
                    return None;
                }
            },
            Err(e) => {
                log::warn!(
                    "发现中继（{}）：请求方应答 socket 绑定失败（lan={}）: {e}",
                    self.protocol.name,
                    iface.ip
                );
                return None;
            }
        };
        let rs = Arc::new(RequesterSock {
            sock: sock.clone(),
            requester,
            last_used_ms: AtomicU64::new(now_ms()),
            task: Mutex::new(None),
        });
        // C# `RunLanResponseReceiveAsync`：这个 socket 收到的 LAN 应答直接回给 `requester`
        let me = self.clone();
        let rs2 = rs.clone();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if me.stop.load(Ordering::Relaxed) {
                    break;
                }
                match rs2.sock.recv_from(&mut buf).await {
                    Ok((n, remote)) if n > 0 => {
                        if me.is_own_lan_echo(remote, packet_hash(&buf[..n])) {
                            continue;
                        }
                        rs2.touch();
                        me.lan_to_tun(buf[..n].to_vec(), Some(rs2.requester)).await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        log::debug!("发现中继（{}）应答 socket 接收错误: {e}", me.protocol.name);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });
        *rs.task.lock().unwrap() = Some(handle);
        map.insert(key, rs.clone());
        Some(rs)
    }

    /// C# `IsOwnLanEcho`：本机 LAN 网卡来的、且是自己刚发出去的同包 → 丢掉。
    fn is_own_lan_echo(&self, remote: SocketAddr, hash: u64) -> bool {
        let std::net::IpAddr::V4(ip) = remote.ip() else {
            return false;
        };
        self.lan_ifaces.iter().any(|i| i.ip == ip)
            && self.sent_to_lan.lock().unwrap().contains(hash, now_ms())
    }

    /// C# `IsOwnTunEcho`：TUN 地址来的、且是自己刚发给 vnet 的同包 → 丢掉。
    fn is_own_tun_echo(&self, remote: SocketAddr, hash: u64) -> bool {
        self.tun_sock
            .local_addr()
            .map(|a| a.ip() == remote.ip())
            .unwrap_or(false)
            && self.sent_to_tun.lock().unwrap().contains(hash, now_ms())
    }

    /// vnet 侧收到报文（都是查询）→ 记 QueryTracker → 重写 → **对每个 LAN 网卡各发一次**。
    ///
    /// 走哪条 socket 照 C#：
    /// - `receive_on_forward` → 用 `(该网卡, 请求方)` 的 `RequesterResponseSocket` 发（应答也从它收）；
    /// - 否则：组播协议 → 在 `send_gate` 里设 `IP_MULTICAST_IF=该网卡` 后用 `lan_sock` 发；广播协议 → 直接 `lan_sock` 发。
    async fn tun_to_lan(self: &Arc<Self>, payload: Vec<u8>, remote: SocketAddr) {
        let hash = packet_hash(&payload);
        {
            let cache = self.sent_to_lan.lock().unwrap();
            if cache.contains(hash, now_ms()) {
                return;
            }
        }
        let mut keys: Vec<String> = Vec::new();
        self.handler.query_keys(&payload, &mut keys);
        if let std::net::IpAddr::V4(ip) = remote.ip() {
            let mut t = self.tracker.lock().unwrap();
            t.remember(&keys, DiscoveryEndpoint(ip, remote.port()), now_ms());
        }
        let out = match self.rewrite_inner(false, &payload) {
            Some(v) => v,
            None => payload,
        };
        {
            let mut cache = self.sent_to_lan.lock().unwrap();
            cache.add(hash, now_ms());
            cache.add(packet_hash(&out), now_ms());
        }
        let is_multicast = self.protocol.type_ == DiscoveryProtocolType::Multicast;
        for (idx, iface) in self.lan_ifaces.iter().enumerate() {
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let target = SocketAddr::V4(iface.target);
            if self.receive_on_forward {
                // C# `RelayTunToLanAsync`：`GetOrCreateRequesterResponseSocket` 返回 null → 整个方法 return
                let Some(rs) = self.get_or_create_requester_sock(idx, remote) else {
                    return;
                };
                if let Err(e) = rs.sock.send_to(&out, target).await {
                    log::debug!(
                        "发现中继（{}）：经应答 socket 发往 {target} 失败: {e}",
                        self.protocol.name
                    );
                }
            } else if is_multicast {
                // C# `_lanSendGate`：共享 socket 的 `MulticastInterface` 是 socket 级选项，必须串行设+发
                let _g = self.send_gate.lock().await;
                let sref = socket2::SockRef::from(&*self.lan_sock);
                let _ = sref.set_multicast_if_v4(&iface.ip);
                if let Err(e) = self.lan_sock.send_to(&out, target).await {
                    log::debug!(
                        "发现中继（{}）：组播发往 {target}（网卡 {}）失败: {e}",
                        self.protocol.name,
                        iface.ip
                    );
                }
            } else if let Err(e) = self.lan_sock.send_to(&out, target).await {
                log::debug!(
                    "发现中继（{}）：广播发往 {target}（网卡 {}）失败: {e}",
                    self.protocol.name,
                    iface.ip
                );
            }
        }
    }
}

struct Running {
    stop: Arc<AtomicBool>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

/// C# `DiscoveryRelayTransfer`：按协议拉起一组 `DiscoveryRelaySession`，`stop` 全部收掉。
pub struct DiscoveryRelay {
    inner: Mutex<Option<Running>>,
}

impl Default for DiscoveryRelay {
    fn default() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }
}

/// 计算 vnet 的定向广播地址（`ip | !mask`）。
fn subnet_broadcast(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = prefix.min(32);
    let mask: u32 = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    Ipv4Addr::from(u32::from(ip) | !mask)
}

impl DiscoveryRelay {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap().is_some()
    }

    /// C# `DiscoveryRelayTransfer.StopRelay`。
    pub fn stop(&self) {
        let taken = self.inner.lock().unwrap().take();
        if let Some(r) = taken {
            r.stop.store(true, Ordering::Relaxed);
            for h in r.handles {
                h.abort();
            }
        }
    }

    /// C# `DiscoveryRelayTransfer.StartRelay(tunIp, protocols, maps)`：
    /// 为每个启用的协议建一对 socket（LAN / TUN）并起两个转发循环。返回成功启动的会话数。
    ///
    /// - `protocols`：要启用的协议（已滤掉 `disabled`）；
    /// - `lan_ips`：本机可用的 LAN IPv4（协议自己的 `lan_ips` 为空时用它）；
    /// - `maps`：`MappedNetwork ← RealNetwork` 的地址映射（LAN 真实网段 → vnet 网段）。
    pub fn start(
        &self,
        tun_ip: Ipv4Addr,
        tun_prefix: u8,
        protocols: &[DiscoveryProtocolInfo],
        lan_ips: &[Ipv4Addr],
        maps: &[DiscoveryAddressMapEntry],
    ) -> usize {
        self.stop();
        let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let stop = Arc::new(AtomicBool::new(false));
        let mut started = 0usize;
        // 第 191 步：TUN 侧绑定失败聚合（协议:端口(错误)，末尾一条 warn）
        let mut tun_bind_failures: Vec<String> = Vec::new();

        for protocol in protocols {
            if protocol.disabled {
                continue;
            }
            let handler = DiscoveryHandler::select(protocol);
            let group = if protocol.type_ == DiscoveryProtocolType::Multicast
                && rlinker_core::discovery::is_multicast(protocol.address)
            {
                Some(protocol.address)
            } else {
                None
            };
            let iface_ips: Vec<Ipv4Addr> = if protocol.lan_ips.is_empty() {
                lan_ips.to_vec()
            } else {
                protocol.lan_ips.clone()
            };
            let lan_sock = match bind_lan_socket(protocol.port, group, &iface_ips, protocol.ttl) {
                Ok(s) => match UdpSocket::from_std(s.into()) {
                    Ok(u) => Arc::new(u),
                    Err(e) => {
                        log::warn!(
                            "发现中继：LAN 侧 socket 注册失败（协议 {} port={}）: {e}",
                            protocol.name,
                            protocol.port
                        );
                        continue;
                    }
                },
                Err(e) => {
                    log::warn!(
                        "发现中继：LAN 侧绑定失败（协议 {} port={}）: {e}",
                        protocol.name,
                        protocol.port
                    );
                    continue;
                }
            };
            let tun_sock = match bind_tun_socket(tun_ip, protocol.port, group, protocol.ttl) {
                Ok(s) => match UdpSocket::from_std(s.into()) {
                    Ok(u) => Arc::new(u),
                    Err(e) => {
                        log::warn!(
                            "发现中继：TUN 侧 socket 注册失败（协议 {} port={} tun={tun_ip}）: {e}",
                            protocol.name,
                            protocol.port
                        );
                        continue;
                    }
                },
                Err(e) => {
                    // 第 191 步：聚合成一条（原来每个协议一条 warn，6 条例 10049 看不出根因）；
                    // 真正的修法是在 agent 侧先 `wait_tun_ip_ready`（见那里）
                    tun_bind_failures.push(format!("{}:{}({e})", protocol.name, protocol.port));
                    continue;
                }
            };

            // 每个 LAN 网卡一份（C# `_lanInterfaces`）：广播地址 + 该网卡的目标 endpoint
            let mut lan_ifaces: Vec<LanIface> = Vec::new();
            for ip in &iface_ips {
                if lan_ifaces.iter().any(|i| i.ip == *ip) {
                    continue;
                }
                let broadcast = crate::net::local_broadcast(*ip);
                lan_ifaces.push(LanIface {
                    ip: *ip,
                    broadcast,
                    target: lan_target_for(protocol, broadcast),
                });
            }
            // 没有可用网卡 → 保留一个兜底项（C# 的 `GetBroadcastAddress` 回退 255.255.255.255），
            // 发送时由 `lan_sock` 的默认路由出去
            if lan_ifaces.is_empty() {
                let broadcast = Ipv4Addr::BROADCAST;
                lan_ifaces.push(LanIface {
                    ip: Ipv4Addr::UNSPECIFIED,
                    broadcast,
                    target: lan_target_for(protocol, broadcast),
                });
            }
            // TUN 侧目标：组播 → 同一个组播组（走 TUN 网卡出去）；广播 → vnet 子网广播
            let tun_targets: Vec<SocketAddr> = match protocol.type_ {
                DiscoveryProtocolType::Multicast => vec![SocketAddr::new(
                    std::net::IpAddr::V4(protocol.address),
                    protocol.port,
                )],
                DiscoveryProtocolType::Broadcast => vec![SocketAddr::new(
                    std::net::IpAddr::V4(subnet_broadcast(tun_ip, tun_prefix)),
                    protocol.port,
                )],
            };

            // 两个方向各一张映射表：LAN→TUN 用 real→mapped；TUN→LAN 用反向（mapped→real）
            let to_tun_maps: Vec<DiscoveryAddressMapEntry> = maps.to_vec();
            let to_lan_maps: Vec<DiscoveryAddressMapEntry> = maps
                .iter()
                .filter_map(|m| {
                    DiscoveryAddressMapEntry::create(
                        m.real_network(),
                        m.mapped_network(),
                        m.prefix_length,
                    )
                })
                .collect();

            let session = Arc::new(Session {
                protocol: protocol.clone(),
                handler,
                lan_sock: lan_sock.clone(),
                tun_sock: tun_sock.clone(),
                lan_ifaces: lan_ifaces.clone(),
                tun_targets,
                receive_on_forward: handler.receive_lan_responses_on_forward_sockets(),
                send_gate: AsyncMutex::new(()),
                resp_socks: Mutex::new(HashMap::new()),
                to_tun_maps,
                to_lan_maps,
                sent_to_lan: Mutex::new(RecentPacketCache::new(SENT_CACHE_TTL_MS)),
                sent_to_tun: Mutex::new(RecentPacketCache::new(SENT_CACHE_TTL_MS)),
                tracker: Mutex::new(QueryTracker::new(
                    QUERY_TTL_MS,
                    RECENT_FALLBACK_TTL_MS,
                )),
                stop: stop.clone(),
            });

            // LAN → TUN 循环
            {
                let s = session.clone();
                let stop = stop.clone();
                handles.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        match s.lan_sock.recv_from(&mut buf).await {
                            Ok((n, remote)) if n > 0 => {
                                // C# 接收循环里的 `IsOwnLanEcho`（本机网卡来的自己刚发的包）
                                if s.is_own_lan_echo(remote, packet_hash(&buf[..n])) {
                                    continue;
                                }
                                s.lan_to_tun(buf[..n].to_vec(), None).await;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                log::debug!("发现中继（{}）LAN 接收错误: {e}", s.protocol.name);
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }));
            }
            // TUN → LAN 循环
            {
                let s = session.clone();
                let stop = stop.clone();
                handles.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        match s.tun_sock.recv_from(&mut buf).await {
                            Ok((n, remote)) if n > 0 => {
                                if s.is_own_tun_echo(remote, packet_hash(&buf[..n])) {
                                    continue;
                                }
                                s.tun_to_lan(buf[..n].to_vec(), remote).await;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                log::debug!("发现中继（{}）TUN 接收错误: {e}", s.protocol.name);
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }));
            }
            log::info!(
                "发现中继已启动：{} {}:{}（handler={:?}, lan={:?}, 每网卡目标={:?}, 应答 socket={}, maps={}）",
                protocol.name,
                protocol.address,
                protocol.port,
                handler,
                lan_ifaces
                    .iter()
                    .map(|i| format!("{}/{}", i.ip, i.broadcast))
                    .collect::<Vec<_>>(),
                lan_ifaces
                    .iter()
                    .map(|i| i.target.to_string())
                    .collect::<Vec<_>>(),
                handler.receive_lan_responses_on_forward_sockets(),
                maps.len()
            );
            started += 1;
        }

        if !tun_bind_failures.is_empty() {
            log::warn!(
                "发现中继：TUN 侧绑定失败 {} 个协议（tun={tun_ip}）：{}；已启动 {started} 个会话 —— \
                 多半是虚拟 IP 还没在系统里就绪（agent 启动前会先等 15s），失败协议本轮到下次启动才会重试",
                tun_bind_failures.len(),
                tun_bind_failures.join(", ")
            );
        }
        if started > 0 {
            *self.inner.lock().unwrap() = Some(Running { stop, handles });
        } else {
            for h in handles {
                h.abort();
            }
        }
        started
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// vnet 定向广播地址（`ip | !mask`）。
    #[test]
    fn subnet_broadcast_matches_ipv4_rule() {
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 18, 18, 2), 24),
            Ipv4Addr::new(10, 18, 18, 255)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 18, 18, 2), 16),
            Ipv4Addr::new(10, 18, 255, 255)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 18, 18, 2), 32),
            Ipv4Addr::new(10, 18, 18, 2)
        );
    }

    fn proto(type_: DiscoveryProtocolType, address: Ipv4Addr, port: u16) -> DiscoveryProtocolInfo {
        DiscoveryProtocolInfo {
            name: "T".to_string(),
            address,
            port,
            type_,
            ttl: 1,
            disabled: false,
            lan_ips: Vec::new(),
            remark: String::new(),
        }
    }

    /// 第 153 步：C# `DiscoveryProtocolHelper.GetLanTarget` + `GetBroadcastAddress`（`ip | ~mask`）。
    #[test]
    fn lan_target_for_matches_csharp_get_lan_target() {
        let lan = Ipv4Addr::new(192, 168, 1, 10);
        let bcast = crate::net::broadcast_from_mask(lan, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(bcast, Ipv4Addr::new(192, 168, 1, 255), "ip | ~mask");

        // 广播协议 + Address = Any/255.255.255.255 → 该网卡的子网广播
        let p_any = proto(DiscoveryProtocolType::Broadcast, Ipv4Addr::UNSPECIFIED, 137);
        assert_eq!(
            lan_target_for(&p_any, bcast),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 255), 137)
        );
        let p_all = proto(
            DiscoveryProtocolType::Broadcast,
            Ipv4Addr::BROADCAST,
            137,
        );
        assert_eq!(
            lan_target_for(&p_all, bcast),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 255), 137)
        );
        // 广播协议 + 具体地址 → protocol.Address 本身
        let p_spec = proto(
            DiscoveryProtocolType::Broadcast,
            Ipv4Addr::new(10, 0, 0, 5),
            137,
        );
        assert_eq!(
            lan_target_for(&p_spec, bcast),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 5), 137)
        );
        // 组播协议 → 组播地址（与网卡广播无关）
        let p_mc = proto(
            DiscoveryProtocolType::Multicast,
            Ipv4Addr::new(224, 0, 0, 251),
            5353,
        );
        assert_eq!(
            lan_target_for(&p_mc, bcast),
            SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353)
        );
    }

    /// `start`/`stop` 生命周期：能绑上 LAN/TUN 两侧 socket 并起循环；`disabled` 的协议不起。
    #[tokio::test]
    async fn relay_start_stop_binds_sockets() {
        let relay = DiscoveryRelay::new();
        let p = DiscoveryProtocolInfo {
            name: "TestDiscovery".to_string(),
            address: Ipv4Addr::new(224, 0, 0, 253),
            port: 25353,
            type_: DiscoveryProtocolType::Multicast,
            ttl: 1,
            disabled: false,
            lan_ips: Vec::new(),
            remark: String::new(),
        };
        // disabled 的协议不起（返回 0、不留 running 状态）
        let mut off = p.clone();
        off.disabled = true;
        assert_eq!(
            relay.start(
                Ipv4Addr::new(127, 0, 0, 1),
                24,
                &[off],
                &[Ipv4Addr::new(127, 0, 0, 1)],
                &[]
            ),
            0
        );
        assert!(!relay.is_running());

        // 起 1 个会话（127.0.0.1 当 tun ip；端口用高位以免撞车）
        let n = relay.start(
            Ipv4Addr::new(127, 0, 0, 1),
            24,
            &[p.clone()],
            &[Ipv4Addr::new(127, 0, 0, 1)],
            &[],
        );
        assert_eq!(n, 1, "应成功启动 1 个发现中继会话");
        assert!(relay.is_running());
        relay.stop();
        assert!(!relay.is_running());

        // 再停一次是幂等的
        relay.stop();
    }

    /// 第 191 步：`wait_tun_ip_ready` —— 本机已配的地址（127.0.0.1）立刻为真；
    /// 未配置的地址（TEST-NET-3 `203.0.113.7`）在短超时内为假（对应现场 `os error 10049`）。
    #[tokio::test]
    async fn wait_tun_ip_ready_true_for_assigned_false_for_unassigned() {
        assert!(
            wait_tun_ip_ready(
                Ipv4Addr::new(127, 0, 0, 1),
                std::time::Duration::from_millis(500)
            )
            .await,
            "回环地址可绑 → 立刻就绪"
        );
        let t0 = std::time::Instant::now();
        assert!(
            !wait_tun_ip_ready(
                Ipv4Addr::new(203, 0, 113, 7),
                std::time::Duration::from_millis(600)
            )
            .await,
            "未分配的地址绑不上 → 超时返回 false"
        );
        assert!(t0.elapsed() >= std::time::Duration::from_millis(500), "要等到超时才算失败");
    }
}
