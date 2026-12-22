//! 候选端点生成（对齐 linker `TunnelTransfer.ParseRemoteEndPoint`）。
//!
//! 顺序：同网段内网 → 外网（UDP 端口预测/扫描，TCP 端口 +0/+1/+2）→ IPv6，
//! 再应用「排除 CIDR / 无 v6 / 回环 / 本机地址 / 未指定地址 / Addrs 掩码」过滤。

use std::net::{IpAddr, SocketAddr};

use crate::model::{Addrs, TunnelProtocolType, WanPortInfo};

/// 判断 `ip` 是否落在 `net/prefix` 网段内。
pub fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 32 { u32::MAX } else { u32::MAX << (32 - prefix) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = if prefix == 128 { u128::MAX } else { u128::MAX << (128 - prefix) };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn add_port(addr: IpAddr, port: i32) -> Option<SocketAddr> {
    if (1..=65535).contains(&port) {
        Some(SocketAddr::new(addr, port as u16))
    } else {
        None
    }
}

/// 生成对端候选端点列表。
pub fn parse_remote_endpoints(
    local: &WanPortInfo,
    remote: &WanPortInfo,
    transport_type: TunnelProtocolType,
    addrs: Addrs,
    exclusions: &[(IpAddr, u8)],
) -> Vec<SocketAddr> {
    let mut eps: Vec<SocketAddr> = Vec::new();

    // 1. 先尝试内网 ipv4（仅当双方外网 IP 相同）
    if local.remote.ip() == remote.remote.ip() {
        for ip in remote.local_ips.iter().filter(|ip| ip.is_ipv4()) {
            eps.push(SocketAddr::new(*ip, remote.local.port()));
        }
    }

    // 2. 再尝试外网 ip
    match transport_type {
        TunnelProtocolType::Udp => {
            let mut added_any = false;
            if !remote.predict_ports.is_empty() {
                if let Some(ep) = add_port(remote.remote.ip(), remote.remote.port() as i32) {
                    eps.push(ep);
                    added_any = true;
                }
                for p in &remote.predict_ports {
                    eps.push(SocketAddr::new(remote.remote.ip(), *p));
                }
            } else {
                let base = remote.remote.port() as i32;
                for i in (base - 200)..(base + 200) {
                    if let Some(ep) = add_port(remote.remote.ip(), i) {
                        eps.push(ep);
                        added_any = true;
                    }
                }
            }
            let _ = added_any;
        }
        TunnelProtocolType::Tcp => {
            let base = remote.remote.port() as i32;
            for delta in 0..3 {
                if let Some(ep) = add_port(remote.remote.ip(), base + delta) {
                    eps.push(ep);
                }
            }
        }
    }

    // 3. 再尝试 IPv6（对端内网列表里的 v6 地址）
    for ip in remote.local_ips.iter().filter(|ip| ip.is_ipv6()) {
        eps.push(SocketAddr::new(*ip, remote.local.port()));
    }

    // 4. 过滤
    let has_v6 = local.local_ips.iter().any(|ip| ip.is_ipv6());
    let mut local_local_ips: Vec<IpAddr> = local.local_ips.clone();
    local_local_ips.push(local.remote.ip());
    let local_port = local.local.port();

    eps.retain(|c| {
        let ip = c.ip();
        // 命中排除 CIDR 的 IPv4 去掉（IPv6 不参与排除）
        if ip.is_ipv4() {
            if exclusions.iter().any(|(net, prefix)| ip_in_cidr(ip, *net, *prefix)) {
                return false;
            }
        }
        // 对方是 v6，本机也得有 v6
        if ip.is_ipv6() && !has_v6 {
            return false;
        }
        // 端口与本机相同则不应是回环地址
        if c.port() == local_port && ip.is_loopback() {
            return false;
        }
        // 端口与本机相同则不应是本机地址
        if c.port() == local_port && local_local_ips.contains(&ip) {
            return false;
        }
        // 未指定地址 / 端口 0 去掉
        if ip.is_unspecified() || c.port() == 0 {
            return false;
        }
        true
    });

    // Addrs 掩码
    if !addrs.contains(Addrs::IPV6) {
        eps.retain(|c| !c.ip().is_ipv6());
    }
    if !addrs.contains(Addrs::IPV4) {
        eps.retain(|c| c.ip() != remote.remote.ip());
    }
    if !addrs.contains(Addrs::LAN) {
        eps.retain(|c| !(remote.local_ips.contains(&c.ip()) && c.ip().is_ipv4()));
    }

    eps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn wan(local: SocketAddr, remote: SocketAddr, ips: Vec<IpAddr>) -> WanPortInfo {
        WanPortInfo {
            local,
            remote,
            local_ips: ips,
            ..Default::default()
        }
    }

    #[test]
    fn cidr_basic() {
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        let net: IpAddr = "192.168.1.0".parse().unwrap();
        assert!(ip_in_cidr(ip, net, 24));
        assert!(!ip_in_cidr("10.0.0.1".parse().unwrap(), net, 24));
    }

    #[test]
    fn udp_predict_ports_used() {
        let local = wan(
            "10.0.0.2:40000".parse().unwrap(),
            "1.1.1.1:40000".parse().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
        );
        let mut remote = wan(
            "10.0.1.2:41000".parse().unwrap(),
            "2.2.2.2:41000".parse().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))],
        );
        remote.predict_ports = vec![41001, 41002];
        let eps = parse_remote_endpoints(
            &local,
            &remote,
            TunnelProtocolType::Udp,
            Addrs::ALL,
            &[],
        );
        assert!(eps.contains(&"2.2.2.2:41000".parse().unwrap()));
        assert!(eps.contains(&"2.2.2.2:41001".parse().unwrap()));
        assert!(eps.contains(&"2.2.2.2:41002".parse().unwrap()));
        // 不同外网网段 → 不应含内网候选
        assert!(!eps.contains(&"10.0.1.2:41000".parse().unwrap()));
    }

    #[test]
    fn tcp_adds_plus_one_two() {
        let local = wan(
            "10.0.0.2:40000".parse().unwrap(),
            "9.9.9.9:40000".parse().unwrap(),
            vec![],
        );
        let remote = wan(
            "10.0.1.2:41000".parse().unwrap(),
            "2.2.2.2:41000".parse().unwrap(),
            vec![],
        );
        let eps = parse_remote_endpoints(
            &local,
            &remote,
            TunnelProtocolType::Tcp,
            Addrs::ALL,
            &[],
        );
        assert!(eps.contains(&"2.2.2.2:41000".parse().unwrap()));
        assert!(eps.contains(&"2.2.2.2:41001".parse().unwrap()));
        assert!(eps.contains(&"2.2.2.2:41002".parse().unwrap()));
    }

    #[test]
    fn exclusion_removes_ipv4() {
        let local = wan(
            "10.0.0.2:40000".parse().unwrap(),
            "9.9.9.9:40000".parse().unwrap(),
            vec![],
        );
        let remote = wan(
            "10.0.1.2:41000".parse().unwrap(),
            "2.2.2.2:41000".parse().unwrap(),
            vec![],
        );
        let excl = vec![("2.2.2.0".parse().unwrap(), 24u8)];
        let eps = parse_remote_endpoints(
            &local,
            &remote,
            TunnelProtocolType::Tcp,
            Addrs::ALL,
            &excl,
        );
        assert!(eps.is_empty());
    }
}
