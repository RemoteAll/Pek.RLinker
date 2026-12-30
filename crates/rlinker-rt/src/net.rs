//! 套接字/地址工具（平台相关 I/O）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, UdpSocket};

/// 取「访问 reachable 时本机的出口 IP」（主网卡），用于候选端点 / LAN 探测。
pub async fn egress_local_ip(reachable: SocketAddr) -> Option<IpAddr> {
    let bind: SocketAddr = match reachable {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(reachable).await.ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

/// 把 IPv4 转成 IPv4-mapped IPv6（用于双栈 socket 发送到 v4 地址）。
pub fn v4_to_v6_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => {
            let v6 = v4.ip().to_ipv6_mapped();
            SocketAddr::V6(SocketAddrV6::new(v6, v4.port(), 0, 0))
        }
        SocketAddr::V6(_) => addr,
    }
}

/// 若 socket 为 IPv6（双栈），把 v4 目标转成 v4-mapped v6；否则原样返回。
pub fn v4_to_v6_mapped_if_needed(sock: &UdpSocket, addr: SocketAddr) -> SocketAddr {
    let is_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    if is_v6 {
        v4_to_v6_mapped(addr)
    } else {
        addr
    }
}

/// 把 IPv4-mapped IPv6 归一化回 IPv4（用于比较候选端点）。
pub fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

/// 创建双栈 UDP socket，绑定到 `[::]:port`（IPv4/IPv6 均可用）。
pub fn bind_udp_dual(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(false)?;
    sock.set_reuse_address(true)?;
    let addr: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    ignore_udp_connreset(&std_sock);
    UdpSocket::from_std(std_sock)
}

/// 双栈 UDP 绑定，**不设 `SO_REUSEADDR`**：端口被占会返回错误。
/// 用于端口映射的「默认端口」抢占检测（同机多 agent 时顺延到下一个空闲端口）。
pub fn bind_udp_dual_exclusive(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(false)?;
    let addr: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    ignore_udp_connreset(&std_sock);
    UdpSocket::from_std(std_sock)
}

/// 双栈 TCP 绑定，**不设 `SO_REUSEADDR`**：端口被占会返回错误。
pub fn bind_tcp_dual_exclusive(port: u16) -> io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(false)?;
    let addr: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// 创建普通 UDP socket（按地址族绑定 `0.0.0.0:port` 或 `[::]:port`）。
pub fn bind_udp_family(port: u16, ipv6: bool) -> io::Result<UdpSocket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if ipv6 {
        let _ = sock.set_only_v6(false);
    }
    sock.set_reuse_address(true)?;
    let addr: SocketAddr = if ipv6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0))
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    };
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    ignore_udp_connreset(&std_sock);
    UdpSocket::from_std(std_sock)
}

/// 创建双栈 TCP 监听（绑定 `[::]:port`，`IPV6_V6ONLY=false`，`SO_REUSEADDR`）。
/// C# `TransportTcpPortMap.Listen` / `TransportTcpP2PNAT`：`new Socket(IPv6Any, Stream, Tcp)` +
/// `IPv6Only(false)` + `Bind` + `Listen(int.MaxValue)`。
pub fn bind_tcp_dual(port: u16) -> io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(false)?;
    sock.set_reuse_address(true)?;
    let addr: SocketAddr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// Windows 下关闭「UDP ICMP 端口不可达 → recv_from 返回 10054」行为（对应 linker `WindowsUdpBug`）。
#[cfg(windows)]
pub(crate) fn ignore_udp_connreset(std_sock: &std::net::UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *mut std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let mut enable: u32 = 0; // FALSE = 忽略 CONNRESET
    let mut returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            std_sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            &mut enable as *mut u32 as *mut std::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(windows))]
pub(crate) fn ignore_udp_connreset(_std_sock: &std::net::UdpSocket) {}

/// 创建绑定到指定本地端口的 TCP 客户端 socket（启用 SO_REUSEADDR，用于同时打开）。
pub fn tcp_client_socket_for(bind_port: u16, target: SocketAddr) -> io::Result<TcpSocket> {
    let domain = match target {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    let bind_addr: SocketAddr = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), bind_port),
        SocketAddr::V6(_) => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, bind_port, 0, 0)),
    };
    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(TcpSocket::from_std_stream(sock.into()))
}

/// 本机网卡列表（`(名字, IP 列表)`）。对应 C# `TunnelNetworkTransfer.GetInterfaces()`：
/// `NetworkInterface.GetAllNetworkInterfaces()` → 取 UnicastAddresses（IPv4 全要；IPv6 丢 `fe80::/10` 链路本地）
/// → 过滤掉「没有 IP」与「含 127.0.0.1（回环）」的接口。
/// 偏差：`if-addrs` 拿不到 `Description` 与 MAC，`desc`/`mac` 留空（结构里只回 名字 + IP）。
pub fn local_interfaces() -> Vec<(String, Vec<IpAddr>)> {
    let mut groups: Vec<(String, Vec<IpAddr>)> = Vec::new();
    let Ok(list) = if_addrs::get_if_addrs() else {
        return groups;
    };
    for a in list {
        // `if-addrs 0.13`：`Interface { name, addr: IfAddr }`（`IfAddr::V4/V6` 各有 `ip` 字段）
        let ip = match &a.addr {
            if_addrs::IfAddr::V4(v4) => IpAddr::V4(v4.ip),
            if_addrs::IfAddr::V6(v6) => IpAddr::V6(v6.ip),
        };
        if let IpAddr::V6(v6) = ip {
            // C# 只丢 fe80::/10 链路本地（其它 IPv6 保留）
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                continue;
            }
        }
        let name = a.name.clone();
        match groups.iter_mut().find(|(n, _)| *n == name) {
            Some((_, ips)) => {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            None => groups.push((name, vec![ip])),
        }
    }
    groups
        .into_iter()
        .filter(|(_, ips)| {
            !ips.is_empty() && !ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
        })
        .collect()
}

/// 本机 IPv6。对应 C# `NetworkHelper.GetIPV6()`：丢 `fe80::/64` 前缀、`::1`、`0xFD*`（ULA）与
/// `0xFE80*`/`0xFEC0*`，去重保序。
pub fn local_ipv6s() -> Vec<Ipv6Addr> {
    let mut out: Vec<Ipv6Addr> = Vec::new();
    let Ok(list) = if_addrs::get_if_addrs() else {
        return out;
    };
    for a in list {
        let if_addrs::IfAddr::V6(v6) = &a.addr else {
            continue;
        };
        let ip = v6.ip;
        if ip.is_loopback() {
            continue;
        }
        let b = ip.octets();
        // C# `ipv6LocalBytes`（fe80:: 8 字节前缀）
        if b[..8] == [0xfe, 0x80, 0, 0, 0, 0, 0, 0] {
            continue;
        }
        if b[0] == 0xfd || (b[0] == 0xfe && (b[1] == 0x80 || b[1] == 0xc0)) {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// 纯函数：`ip | !mask`（C# `DiscoveryProtocolHelper.GetBroadcastAddress` 的逐字节算法）。
pub fn broadcast_from_mask(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    let (a, m) = (ip.octets(), mask.octets());
    Ipv4Addr::new(a[0] | !m[0], a[1] | !m[1], a[2] | !m[2], a[3] | !m[3])
}

/// 本机某 IPv4 对应网卡的掩码（`if-addrs` 的 `netmask`）。查不到 → `None`。
///
/// 对齐 C# `DiscoveryProtocolHelper.GetBroadcastAddress` / `GetNetworkRange`（两者都读 `unicast.IPv4Mask`）。
pub fn local_ipv4_mask(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    let list = if_addrs::get_if_addrs().ok()?;
    for a in list {
        if let if_addrs::IfAddr::V4(v4) = &a.addr {
            if v4.ip == ip {
                return Some(v4.netmask);
            }
        }
    }
    None
}

/// C# `DiscoveryProtocolHelper.GetBroadcastAddress(address)`：
/// 找到该地址所在网卡 → `ip | ~mask`；**找不到 → `255.255.255.255`**（照抄回落）。
pub fn local_broadcast(ip: Ipv4Addr) -> Ipv4Addr {
    match local_ipv4_mask(ip) {
        Some(mask) => broadcast_from_mask(ip, mask),
        None => Ipv4Addr::BROADCAST,
    }
}

/// 本机所有非回环 IPv4。对应 C# `NetworkHelper.GetIPV4()`：
/// `InterNetwork` + 去 `IsIPv4MappedToIPv6` + 去 `IPAddress.Loopback` + 去重（保持发现顺序）。
pub fn local_ipv4s() -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let Ok(list) = if_addrs::get_if_addrs() else {
        return out;
    };
    for a in list {
        if let if_addrs::IfAddr::V4(v4) = &a.addr {
            if v4.ip != Ipv4Addr::LOCALHOST && !out.contains(&v4.ip) {
                out.push(v4.ip);
            }
        }
    }
    out
}

/// 纯函数：两个 IPv4 网段是否重叠 —— 任一方的主机地址落在对方的网段内即为重叠（第 194 步）。
///
/// `a`/`a_prefix` 是本虚拟网卡（`10.18.18.2/24`），`b`/`b_prefix` 是另一张网卡（如 C# 版 linker 的
/// `linker` 网卡 `10.18.18.3/24`）。只要 `b` 落在 `a` 的网段里，或 `a` 落在 `b` 的网段里，就是冲突。
pub fn ipv4_subnets_overlap(a: Ipv4Addr, a_prefix: u8, b: Ipv4Addr, b_prefix: u8) -> bool {
    let mask = |p: u8| -> u32 {
        let p = p.min(32);
        if p == 0 {
            0
        } else {
            u32::MAX << (32 - p)
        }
    };
    let ma = mask(a_prefix);
    let mb = mask(b_prefix);
    let (va, vb) = (u32::from(a), u32::from(b));
    (vb & ma) == (va & ma) || (va & mb) == (vb & mb)
}

/// 第 194 步：本机**其它网卡**与本虚拟地址 `(ip, prefix)` 同网段的列表 → `(网卡名, ip, 前缀)`。
///
/// 为什么要这个：本项目的默认虚拟网段 `10.18.18.0/24` 是照 C# 1:1 抄的（C# `TuntapConfigInfo.Name = "linker"`、
/// 租约同样发 `10.18.18.x`）。**同一台机器上同时跑 C# 版 `linker.exe` 与本 agent** → 两张网卡都挂
/// `10.18.18.0/24` → 路由/ARP 冲突 → 对端 ping 全超时（面板「ICMP 不通」）。这里只做检测与告警，
/// 不改任何地址（C# 也没有自动改）。
pub fn local_ipv4_subnet_conflicts(
    ip: Ipv4Addr,
    prefix: u8,
    exclude: &[String],
) -> Vec<(String, Ipv4Addr, u8)> {
    let mut out: Vec<(String, Ipv4Addr, u8)> = Vec::new();
    let Ok(list) = if_addrs::get_if_addrs() else {
        return out;
    };
    for a in list {
        let if_addrs::IfAddr::V4(v4) = &a.addr else {
            continue;
        };
        if v4.ip == Ipv4Addr::LOCALHOST || v4.ip == ip {
            continue;
        }
        if exclude.iter().any(|n| n.eq_ignore_ascii_case(&a.name)) {
            continue;
        }
        let opl = u32::from(v4.netmask).count_ones() as u8;
        if !ipv4_subnets_overlap(ip, prefix, v4.ip, opl) {
            continue;
        }
        out.push((a.name.clone(), v4.ip, opl));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 194 步：网段重叠判定（C# 版 `linker` 网卡 10.18.18.3/24 与 Rust 虚拟网卡 10.18.18.2/24 必须判成冲突）。
    #[test]
    fn ipv4_subnets_overlap_matches_vnet_conflict_cases() {
        // 同 /24、不同主机号 → 冲突（本机 C# linker 10.18.18.3 vs Rust 10.18.18.2 的真实场景）
        assert!(ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            Ipv4Addr::new(10, 18, 18, 3),
            24
        ));
        // 同 IP（冲突更直接）
        assert!(ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 3),
            24,
            Ipv4Addr::new(10, 18, 18, 3),
            24
        ));
        // 一方 /16 包住另一方 /24 → 冲突
        assert!(ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            Ipv4Addr::new(10, 18, 0, 9),
            16
        ));
        assert!(ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 0, 9),
            16,
            Ipv4Addr::new(10, 18, 18, 2),
            24
        ));
        // 普通家宽/办公网段不重叠 → 不冲突
        assert!(!ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            Ipv4Addr::new(192, 168, 2, 75),
            24
        ));
        assert!(!ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            Ipv4Addr::new(10, 18, 19, 2),
            24
        ));
        // 对端是 /32（单主机）：10.18.18.3/32 不在 10.18.18.2/24 内？—— 在。反向：10.18.18.2 不在 10.18.18.3/32 内。
        // 只要任一方包含对方即冲突，所以这里仍是 true。
        assert!(ipv4_subnets_overlap(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            Ipv4Addr::new(10, 18, 18, 3),
            32
        ));
    }

    /// 第 195 步：在本机上看 `local_ipv4_subnet_conflicts(10.18.18.2/24)` 能否认出 C# 版 linker 的 `linker` 网卡
    /// （`10.18.18.3/24`，同机装了 C# 客户端的场景）。依赖本机环境 → `#[ignore]`，手动跑：
    /// `cargo test -p rlinker-rt -- --ignored --nocapture local_ipv4_subnet_conflicts_prints_host_links`
    #[test]
    #[ignore]
    fn local_ipv4_subnet_conflicts_prints_host_links() {
        let list = local_ipv4_subnet_conflicts(
            Ipv4Addr::new(10, 18, 18, 2),
            24,
            &["rlinker".to_string()],
        );
        eprintln!("本机与 10.18.18.2/24 同网段的其它网卡: {list:?}");
        // 本机有 C# linker 的 `linker` 网卡时必须至少认出 1 条（无 C# 客户端的环境下跳过断言）
        let has_linker = list.iter().any(|(n, _, _)| n.eq_ignore_ascii_case("linker"));
        eprintln!("认出 C# linker 网卡: {has_linker}");
    }
}
