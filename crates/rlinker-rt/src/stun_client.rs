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

async fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    let mut it = tokio::net::lookup_host((host, port)).await.ok()?;
    it.next()
}

fn random_tid() -> [u8; 12] {
    use rand::RngCore;
    let mut tid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tid);
    tid
}

/// 发送一次 Binding 事务并等待响应（在已绑定的 socket 上）。
async fn binding_transaction(
    sock: &UdpSocket,
    target: SocketAddr,
    change: ChangeRequest,
    timeout: Duration,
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
    if sock.send_to(&req, dest).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let remain = deadline - now;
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
            _ => return None,
        }
    }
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
pub async fn discover_nat_behavior(server: &StunServer, timeout: Duration) -> NatDiscovery {
    let blocked = NatDiscovery {
        local: "0.0.0.0:0".parse().unwrap(),
        reflexive: None,
        mapping: MappingBehavior::Unknown,
        filtering: FilteringBehavior::Unknown,
        estimate: None,
        udp_blocked: true,
    };
    let Some(remote) = resolve(&server.host, server.port).await else {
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
    let Some(base) = binding_transaction(&sock, remote, ChangeRequest::None, timeout).await else {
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
        match binding_transaction(&sock, remote, ChangeRequest::ChangeIpAndPort, timeout).await {
            Some(_) => FilteringBehavior::EndpointIndependent,
            None => {
                match binding_transaction(&sock, remote, ChangeRequest::ChangePort, timeout).await {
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
        match binding_transaction(&sock, alt_primary, ChangeRequest::None, timeout).await {
            Some(m2) => {
                let m2ep = m2.xor_mapped.or(m2.mapped);
                if m2ep == Some(reflexive) {
                    MappingBehavior::EndpointIndependent
                } else {
                    match binding_transaction(&sock, other, ChangeRequest::None, timeout).await {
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
