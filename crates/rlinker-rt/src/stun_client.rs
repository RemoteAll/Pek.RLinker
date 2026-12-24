//! STUN 客户端（RFC 5389 / 5780，tokio I/O，编解码用 rlinker-core）。

use std::net::SocketAddr;
use std::time::Duration;

use rlinker_core::stun::message::{
    parse, try_read_mapped_endpoint, write_binding_request, ChangeRequest, StunMessage,
    BINDING_SUCCESS_RESPONSE,
};
use rlinker_core::stun::nat::{
    estimate_p2p, FilteringBehavior, MappingBehavior, P2pEstimate,
};
use tokio::net::UdpSocket;

/// STUN 服务器地址（host + port）。
#[derive(Debug, Clone)]
pub struct StunServer {
    pub host: String,
    pub port: u16,
}

impl StunServer {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }
}

/// 单次 Binding 结果。
#[derive(Debug, Clone, Copy)]
pub struct BindingOutcome {
    pub local: SocketAddr,
    pub reflexive: SocketAddr,
}

/// NAT 行为发现结果（RFC 5780）。
#[derive(Debug, Clone, Copy)]
pub struct NatDiscovery {
    pub local: SocketAddr,
    pub reflexive: Option<SocketAddr>,
    pub mapping: MappingBehavior,
    pub filtering: FilteringBehavior,
    pub estimate: Option<P2pEstimate>,
    /// 是否 UDP 被完全阻断（无响应）
    pub udp_blocked: bool,
}

/// C# `StunAddressFamilyMode`（`linker.stun\StunAddressFamilyMode.cs`）：解析 STUN 服务器地址时按它筛/排序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamilyMode {
    Ipv4Preferred,
    Ipv6Preferred,
    Ipv4Only,
    Ipv6Only,
}

impl AddressFamilyMode {
    /// C# `StunClient.AddressFamilyAllowed`。
    fn allowed(self, v6: bool) -> bool {
        match self {
            AddressFamilyMode::Ipv4Only => !v6,
            AddressFamilyMode::Ipv6Only => v6,
            _ => true,
        }
    }
    /// C# `StunClient.AddressFamilyRank`（小的排前面）。
    fn rank(self, v6: bool) -> u8 {
        match self {
            AddressFamilyMode::Ipv4Preferred => {
                if v6 {
                    1
                } else {
                    0
                }
            }
            AddressFamilyMode::Ipv6Preferred => {
                if v6 {
                    0
                } else {
                    1
                }
            }
            _ => 0,
        }
    }
}

/// C# `StunClient.Resolve`：`Dns.GetHostAddressesAsync(host)` → `Where(AddressFamilyAllowed)`
/// → `OrderBy(AddressFamilyRank)`（`OrderBy` 稳定）→ 取第一个。
async fn resolve_mode(host: &str, port: u16, mode: AddressFamilyMode) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return if mode.allowed(ip.is_ipv6()) {
            Some(SocketAddr::new(ip, port))
        } else {
            None
        };
    }
    let it = tokio::net::lookup_host((host, port)).await.ok()?;
    let mut best: Option<(u8, SocketAddr)> = None;
    for a in it {
        if !mode.allowed(a.is_ipv6()) {
            continue;
        }
        let r = mode.rank(a.is_ipv6());
        // 稳定排序取第一个最小 rank：只有严格更小才替换
        if best.map(|(br, _)| r < br).unwrap_or(true) {
            best = Some((r, a));
        }
    }
    best.map(|(_, a)| a)
}

async fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    resolve_mode(host, port, AddressFamilyMode::Ipv4Preferred).await
}

fn random_tid() -> [u8; 12] {
    use rand::RngCore;
    let mut tid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tid);
    tid
}

/// C# `StunClientOptions.InitialRto` 的默认值：首次重发前的等待。
pub const STUN_INITIAL_RTO: Duration = Duration::from_millis(500);
/// C# `StunClientOptions.MaxAttempts` 的默认值（`GetNat` 传 3，见 `net_info::NAT_MAX_ATTEMPTS`）。
pub const STUN_MAX_ATTEMPTS: u32 = 7;

/// 发送一次 Binding 事务并等待响应（在已绑定的 socket 上）。
///
/// 重试口径照 C# `StunClient`：`timeout = InitialRto(500ms)`，发一次等一个 RTO；没收到匹配响应就**重发**
/// 并把 RTO 翻倍，最多 `max_attempts` 次；整次事务还受 `timeout`（外层 cts）上限约束。
async fn binding_transaction(
    sock: &UdpSocket,
    target: SocketAddr,
    change: ChangeRequest,
    timeout: Duration,
    max_attempts: u32,
) -> Option<StunMessage> {
    let tid = random_tid();
    let req = write_binding_request(&tid, change, None);
    // 双栈 socket 需把 v4 目标映射为 v4-mapped v6，v4 socket 直接发
    let is_v6_sock = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let dest = if is_v6_sock {
        crate::net::v4_to_v6_mapped(target)
    } else {
        target
    };
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;
    let mut rto = STUN_INITIAL_RTO;
    for _ in 0..max_attempts.max(1) {
        let sent_at = tokio::time::Instant::now();
        if sent_at >= deadline {
            return None;
        }
        if sock.send_to(&req, dest).await.is_err() {
            return None;
        }
        let attempt_deadline = std::cmp::min(deadline, sent_at + rto);
        loop {
            let now = tokio::time::Instant::now();
            if now >= attempt_deadline {
                break; // 这次超时 → 重发（RTO 翻倍）
            }
            let remain = attempt_deadline - now;
            match tokio::time::timeout(remain, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if n < 20 {
                        continue;
                    }
                    // 校验 transaction id 一致
                    if buf[8..20] != tid {
                        continue;
                    }
                    match parse(&buf[..n]) {
                        Ok(msg) if msg.message_type == BINDING_SUCCESS_RESPONSE => return Some(msg),
                        _ => continue,
                    }
                }
                _ => break,
            }
        }
        rto *= 2;
    }
    None
}

/// 简单查询：发一次 Binding，取映射端点。
pub async fn query_binding(server: &StunServer, timeout: Duration) -> Option<BindingOutcome> {
    let remote = resolve(&server.host, server.port).await?;
    let bind: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    let local = sock.local_addr().ok()?;
    let tid = random_tid();
    let req = write_binding_request(&tid, ChangeRequest::None, None);
    let dest = if local.is_ipv6() {
        crate::net::v4_to_v6_mapped(remote)
    } else {
        remote
    };
    sock.send_to(&req, dest).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let reflexive = try_read_mapped_endpoint(&buf[..n], &tid)?;
    Some(BindingOutcome { local, reflexive })
}

/// RFC 5780 NAT 行为发现（映射 + 过滤 + 成功概率估算）。
///
/// 地址族按 [`AddressFamilyMode::Ipv4Preferred`]（C# `StunClientOptions.AddressFamilyMode` 的默认值）。
pub async fn discover_nat_behavior(server: &StunServer, timeout: Duration) -> NatDiscovery {
    discover_nat_behavior_mode(server, timeout, AddressFamilyMode::Ipv4Preferred, STUN_MAX_ATTEMPTS).await
}

/// 同 [`discover_nat_behavior`]，但地址族与重试次数按 C# `StunClientOptions` 的
/// `AddressFamilyMode` / `MaxAttempts` 给（`GetNat` 传 `Ipv6Preferred` + `3`）。
pub async fn discover_nat_behavior_mode(
    server: &StunServer,
    timeout: Duration,
    mode: AddressFamilyMode,
    max_attempts: u32,
) -> NatDiscovery {
    let blocked = NatDiscovery {
        local: "0.0.0.0:0".parse().unwrap(),
        reflexive: None,
        mapping: MappingBehavior::Unknown,
        filtering: FilteringBehavior::Unknown,
        estimate: None,
        udp_blocked: true,
    };
    let Some(remote) = resolve_mode(&server.host, server.port, mode).await else {
        return blocked;
    };
    let bind: SocketAddr = if remote.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(_) => return blocked,
    };
    let local = sock.local_addr().unwrap_or("0.0.0.0:0".parse().unwrap());

    // 1. 基础 Binding
    let Some(base) = binding_transaction(&sock, remote, ChangeRequest::None, timeout, max_attempts).await else {
        return NatDiscovery { local, ..blocked };
    };
    let reflexive = base.xor_mapped.or(base.mapped);
    let Some(reflexive) = reflexive else {
        return NatDiscovery { local, ..blocked };
    };

    // 2. 过滤行为（RFC 5780 CHNAGE-REQUEST）
    let filtering = if base.other_address.is_none() {
        // 服务端不支持 RFC 5780：过滤行为未知，映射按是否未 NAT 判定
        let mapping = if reflexive == local {
            MappingBehavior::NotNated
        } else {
            MappingBehavior::Unknown
        };
        let est = estimate_p2p(reflexive.is_ipv6(), mapping, FilteringBehavior::Unknown);
        return NatDiscovery {
            local,
            reflexive: Some(reflexive),
            mapping,
            filtering: FilteringBehavior::Unknown,
            estimate: est,
            udp_blocked: false,
        };
    } else {
        match binding_transaction(&sock, remote, ChangeRequest::ChangeIpAndPort, timeout, max_attempts).await {
            Some(_) => FilteringBehavior::EndpointIndependent,
            None => {
                match binding_transaction(&sock, remote, ChangeRequest::ChangePort, timeout, max_attempts).await {
                    Some(_) => FilteringBehavior::AddressDependent,
                    None => FilteringBehavior::AddressAndPortDependent,
                }
            }
        }
    };

    // 3. 映射行为
    let mapping = if reflexive == local {
        MappingBehavior::NotNated
    } else {
        let other = base.other_address.unwrap();
        let alt_primary = SocketAddr::new(other.ip(), remote.port());
        match binding_transaction(&sock, alt_primary, ChangeRequest::None, timeout, max_attempts).await {
            Some(m2) => {
                let m2ep = m2.xor_mapped.or(m2.mapped);
                if m2ep == Some(reflexive) {
                    MappingBehavior::EndpointIndependent
                } else {
                    match binding_transaction(&sock, other, ChangeRequest::None, timeout, max_attempts).await {
                        Some(m3) => {
                            let m3ep = m3.xor_mapped.or(m3.mapped);
                            if m3ep == Some(reflexive) {
                                MappingBehavior::AddressDependent
                            } else {
                                MappingBehavior::AddressAndPortDependent
                            }
                        }
                        None => MappingBehavior::AddressAndPortDependent,
                    }
                }
            }
            None => MappingBehavior::Unknown,
        }
    };

    let estimate = estimate_p2p(reflexive.is_ipv6(), mapping, filtering);
    NatDiscovery {
        local,
        reflexive: Some(reflexive),
        mapping,
        filtering,
        estimate,
        udp_blocked: false,
    }
}

    /// 第 99 步：C# `StunClient.AddressFamilyAllowed` / `AddressFamilyRank` 的筛选与排序。
    #[test]
    fn address_family_mode_matches_csharp() {
        use AddressFamilyMode::*;
        // 允许：v4/v6 都放；Only 只放一种
        assert!(Ipv4Preferred.allowed(false) && Ipv4Preferred.allowed(true));
        assert!(Ipv6Preferred.allowed(false) && Ipv6Preferred.allowed(true));
        assert!(Ipv4Only.allowed(false) && !Ipv4Only.allowed(true));
        assert!(!Ipv6Only.allowed(false) && Ipv6Only.allowed(true));
        // 排序：Preferred 把对应族排 0（小的在前）
        assert_eq!(Ipv4Preferred.rank(false), 0);
        assert_eq!(Ipv4Preferred.rank(true), 1);
        assert_eq!(Ipv6Preferred.rank(true), 0);
        assert_eq!(Ipv6Preferred.rank(false), 1);
        assert_eq!(Ipv4Only.rank(true), 0);
        assert_eq!(Ipv6Only.rank(false), 0);
    }

    /// 解析按偏好选地址：IP 字面量走 `allowed` 判断，`Only` 不匹配 → None（C# 同）。
    #[tokio::test]
    async fn resolve_mode_prefers_family_and_filters_only() {
        assert_eq!(
            resolve_mode("1.2.3.4", 3478, AddressFamilyMode::Ipv4Preferred)
                .await
                .unwrap()
                .to_string(),
            "1.2.3.4:3478"
        );
        assert_eq!(
            resolve_mode("[::1]", 3478, AddressFamilyMode::Ipv6Preferred)
                .await
                .unwrap()
                .to_string(),
            "[::1]:3478"
        );
        assert!(resolve_mode("1.2.3.4", 3478, AddressFamilyMode::Ipv6Only)
            .await
            .is_none());
        assert!(resolve_mode("[::1]", 3478, AddressFamilyMode::Ipv4Only)
            .await
            .is_none());
        // `localhost` 本机同时有 v4/v6 → 两种偏好各取对应族（没有该族时回落另一种）
        if let Some(a) = resolve_mode("localhost", 3478, AddressFamilyMode::Ipv6Preferred).await {
            assert!(a.is_ipv6(), "Ipv6Preferred 应优先取 IPv6，实际 {a}");
        }
    }
