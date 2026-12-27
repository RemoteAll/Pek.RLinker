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
//! ## 已知简化（下一步再对齐）
//! - 组播只发一次（用一个 `lan_sock` + `set_multicast_if_v4(第一个 LAN IP)`）；C# 是每个 LAN 网卡各发一次。
//! - 不实现 C# 的 `RequesterResponseSocket`（每 LAN ≤512 个应答 socket）—— 应答直接从 `lan_sock` 收。

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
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
        if let Some(first) = lan_ips.first() {
            let _ = sock.set_multicast_if_v4(first);
        }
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

/// 一个协议的运行期会话。
struct Session {
    protocol: DiscoveryProtocolInfo,
    handler: DiscoveryHandler,
    lan_sock: Arc<UdpSocket>,
    tun_sock: Arc<UdpSocket>,
    lan_targets: Vec<SocketAddr>,
    tun_targets: Vec<SocketAddr>,
    to_tun_maps: Vec<DiscoveryAddressMapEntry>,
    to_lan_maps: Vec<DiscoveryAddressMapEntry>,
    sent_to_lan: Mutex<RecentPacketCache>,
    sent_to_tun: Mutex<RecentPacketCache>,
    tracker: Mutex<QueryTracker>,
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
    async fn lan_to_tun(&self, payload: Vec<u8>, remote: SocketAddr) {
        let hash = packet_hash(&payload);
        {
            let cache = self.sent_to_tun.lock().unwrap();
            if cache.contains(hash, now_ms()) {
                return;
            }
        }
        let mut keys: Vec<String> = Vec::new();
        self.handler.response_keys(&payload, &mut keys);
        let dests: Vec<DiscoveryEndpoint> = {
            let t = self.tracker.lock().unwrap();
            let now = now_ms();
            let mut d = t.get_destinations(&keys, now);
            if d.is_empty() && self.handler.allow_recent_response_fallback() {
                d = t.get_recent_destinations(now);
            }
            d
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
                let _ = remote; // 单播目标来自 QueryTracker（请求方），不一定是本次 remote
            }
        }
    }

    /// vnet 侧收到报文（都是查询）→ 记 QueryTracker → 重写 → 发给 LAN。
    async fn tun_to_lan(&self, payload: Vec<u8>, remote: SocketAddr) {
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
        for target in &self.lan_targets {
            let _ = self.lan_sock.send_to(&out, target).await;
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
                    log::warn!(
                        "发现中继：TUN 侧绑定失败（协议 {} port={} tun={tun_ip}）: {e}",
                        protocol.name,
                        protocol.port
                    );
                    continue;
                }
            };

            // LAN 侧目标：组播 → 组播组；广播 → 第一个 LAN 网卡的子网广播（拿不到掩码就用 255.255.255.255）
            let lan_targets: Vec<SocketAddr> = match protocol.type_ {
                DiscoveryProtocolType::Multicast => vec![SocketAddr::new(
                    std::net::IpAddr::V4(protocol.address),
                    protocol.port,
                )],
                DiscoveryProtocolType::Broadcast => vec![SocketAddr::new(
                    std::net::IpAddr::V4(Ipv4Addr::BROADCAST),
                    protocol.port,
                )],
            };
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
                lan_targets,
                tun_targets,
                to_tun_maps,
                to_lan_maps,
                sent_to_lan: Mutex::new(RecentPacketCache::new(SENT_CACHE_TTL_MS)),
                sent_to_tun: Mutex::new(RecentPacketCache::new(SENT_CACHE_TTL_MS)),
                tracker: Mutex::new(QueryTracker::new(
                    QUERY_TTL_MS,
                    RECENT_FALLBACK_TTL_MS,
                )),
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
                                s.lan_to_tun(buf[..n].to_vec(), remote).await;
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
                "发现中继已启动：{} {}:{}（handler={:?}, lan_ips={:?}, maps={}）",
                protocol.name,
                protocol.address,
                protocol.port,
                handler,
                iface_ips
                    .iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>(),
                maps.len()
            );
            started += 1;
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
}
