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
    UdpSocket::from_std(std_sock)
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
    UdpSocket::from_std(std_sock)
}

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
