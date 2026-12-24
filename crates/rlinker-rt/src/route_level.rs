//! 路由层级探测（对齐 C# `NetworkHelper.GetRouteLevel`，`linker.libs\NetworkHelper.cs:137-224`）。
//!
//! 用途：C# `TunnelNetworkTransfer.RefreshRouteLevel()` —— 算出「到信令服务器的路由层级」与沿途私网地址，
//! 写进 `Network.RouteLevel` / `Network.RouteIPs`（后者就是 `TunnelLocalNetworkInfo.Routes`）。
//!
//! - Windows：对目标做 TTL `1..=5` 的 ICMP Echo（`PingOptions{Ttl, DontFragment=true}`），
//!   **只认 `Status == Success`**（TTL 到期那条 `Status != Success` → 跳过），成功时来源是私网地址就记入结果、
//!   否则 `return (ttl, result)`；跑完返回 `(3, result)`。
//! - Linux：`traceroute {server} -4 -m 5 -w 1`，从第 2 行起逐行取 IPv4：私网 → 记录，否则 `return (i, result)`。
//! - 其它平台：`(3, [])`（与 C# 一样）。
//!
//! `IsPrivateIP` 的私网表照抄 C# `IPEndPointExtends.cs:46-59`：
//! `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`100.64.0.0/10`。

use std::net::Ipv4Addr;

/// C# `IPAddress.IsPrivateIP()`（IPv4 部分；IPv6 私有段本项目未用）。
pub fn is_private_ip(ip: [u8; 4]) -> bool {
    ip[0] == 127
        || ip[0] == 10
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
}

/// 取文本里第一个能解析成 IPv4 的片段（C# 用正则；这里按空白切再剥括号/逗号）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn first_ipv4(line: &str) -> Option<[u8; 4]> {
    for tok in line.split_whitespace() {
        let t = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if let Ok(v) = t.parse::<Ipv4Addr>() {
            return Some(v.octets());
        }
    }
    None
}

/// 返回 `(路由层级, 沿途私网地址)`（C# 同名函数 `(ushort, List<IPAddress>)`）。
pub async fn get_route_level(server: &str) -> (u16, Vec<[u8; 4]>) {
    // C#：`server = server.Split(':')[0]`
    let host = server.split(':').next().unwrap_or("").trim().to_string();
    if host.is_empty() {
        return (3, Vec::new());
    }
    imp(&host).await
}

#[cfg(windows)]
async fn imp(host: &str) -> (u16, Vec<[u8; 4]>) {
    let mut result: Vec<[u8; 4]> = Vec::new();
    // C# `Dns.GetHostEntryAsync(server).AddressList.FirstOrDefault(IPv4)`
    let target = match tokio::net::lookup_host((host, 0u16)).await {
        Ok(it) => it
            .filter_map(|a| match a {
                std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                _ => None,
            })
            .next(),
        Err(e) => {
            log::debug!("GetRouteLevel：解析 {host} 失败（{e}）→ (3, [])");
            None
        }
    };
    let Some(target) = target else {
        return (3, result);
    };
    for ttl in 1u8..=5 {
        let Some(reply) = crate::icmp::ping_ttl(target, 100, ttl).await else {
            continue;
        };
        if reply.status != 0 {
            continue;
        }
        if is_private_ip(reply.addr.octets()) {
            result.push(reply.addr.octets());
        } else {
            return (ttl as u16, result);
        }
    }
    (3, result)
}

#[cfg(target_os = "linux")]
async fn imp(host: &str) -> (u16, Vec<[u8; 4]>) {
    let mut result: Vec<[u8; 4]> = Vec::new();
    let out = tokio::process::Command::new("traceroute")
        .args([host, "-4", "-m", "5", "-w", "1"])
        .output()
        .await;
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            log::debug!("GetRouteLevel：跑 traceroute 失败（{e}）→ (3, [])");
            return (3, result);
        }
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate().skip(1) {
        match first_ipv4(line) {
            Some(ip) if is_private_ip(ip) => result.push(ip),
            _ => return (i as u16, result),
        }
    }
    (3, result)
}

#[cfg(not(any(windows, target_os = "linux")))]
async fn imp(_host: &str) -> (u16, Vec<[u8; 4]>) {
    (3, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ip_table_matches_csharp() {
        for ip in [
            [127, 0, 0, 1],
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 1, 1],
            [169, 254, 1, 1],
            [100, 64, 0, 1],
            [100, 127, 255, 254],
        ] {
            assert!(is_private_ip(ip), "{ip:?} 应为私网");
        }
        for ip in [
            [8, 8, 8, 8],
            [172, 15, 0, 1],
            [172, 32, 0, 1],
            [100, 63, 0, 1],
            [100, 128, 0, 1],
            [192, 167, 1, 1],
            [1, 1, 1, 1],
        ] {
            assert!(!is_private_ip(ip), "{ip:?} 应为公网");
        }
    }

    #[test]
    fn first_ipv4_parses_traceroute_line() {
        assert_eq!(
            first_ipv4(" 1  192.168.1.1 (192.168.1.1)  1.234 ms"),
            Some([192, 168, 1, 1])
        );
        assert_eq!(first_ipv4(" 2  * * *"), None);
        assert_eq!(first_ipv4("traceroute to x (8.8.8.8), 5 hops max"), Some([8, 8, 8, 8]));
    }

    #[tokio::test]
    async fn get_route_level_returns_something_sane() {
        // 本机自测：不 panic、层级 <= 5（真实层级取决于本机网络，不做强断言）
        let (level, ips) = get_route_level("127.0.0.1").await;
        assert!(level <= 5, "level={level}");
        assert!(ips.iter().all(|ip| is_private_ip(*ip)));
        let (level2, ips2) = get_route_level("127.0.0.1:18080").await;
        assert!(level2 <= 5);
        assert!(ips2.iter().all(|ip| is_private_ip(*ip)));
        let (level3, _) = get_route_level("").await;
        assert_eq!(level3, 3);
    }
}
