//! 信标 WAN 端口探测（对齐 linker `TunnelWanPortProtocolLinker`）。
//! UDP 用信标 UDP、TCP 用信标 TCP；5 次失败回退 STUN。

use std::net::SocketAddr;
use std::time::Duration;

use rlinker_core::beacon;
use rlinker_core::model::{WanPortEndPoint, WanPortProtocolType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::stun_client::{query_binding, StunServer};

const ATTEMPTS: usize = 5;
const TIMEOUT: Duration = Duration::from_millis(1000);

/// 一次 UDP 信标探测。`server` 为信标服务端的 UDP 地址。
pub async fn udp_beacon(server: SocketAddr) -> Option<WanPortEndPoint> {
    for i in 0..ATTEMPTS as u8 {
        let bind: SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let Ok(sock) = UdpSocket::bind(bind).await else {
            continue;
        };
        let local = sock.local_addr().ok()?;
        let req = beacon::build_request(i, 16);
        let dest = if local.is_ipv6() {
            crate::net::v4_to_v6_mapped(server)
        } else {
            server
        };
        if sock.send_to(&req, dest).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        match tokio::time::timeout(TIMEOUT, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) if n > 0 => {
                if let Some(remote) = beacon::decode_response(&buf[..n]) {
                    return Some(WanPortEndPoint { local, remote });
                }
            }
            _ => {}
        }
    }
    None
}

/// 一次 TCP 信标探测。`server` 为信标服务端的 TCP 地址。
pub async fn tcp_beacon(server: SocketAddr) -> Option<WanPortEndPoint> {
    match tokio::time::timeout(Duration::from_millis(5000), tcp_beacon_inner(server)).await {
        Ok(v) => v,
        Err(_) => None,
    }
}

async fn tcp_beacon_inner(server: SocketAddr) -> Option<WanPortEndPoint> {
    let stream = TcpStream::connect(server).await.ok()?;
    let local = stream.local_addr().ok()?;
    let (mut rd, mut wr) = stream.into_split();
    let req = beacon::build_request(rand::random::<u8>(), 16);
    wr.write_all(&req).await.ok()?;
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(TIMEOUT, rd.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let remote = beacon::decode_response(&buf[..n])?;
    Some(WanPortEndPoint { local, remote })
}

/// 按协议类型取公网端点；信标失败回退 STUN。
pub async fn get_wan_port(
    server: SocketAddr,
    protocol: WanPortProtocolType,
    stun_fallback: Option<&StunServer>,
) -> Option<WanPortEndPoint> {
    let primary = if protocol.contains(WanPortProtocolType::TCP) {
        tcp_beacon(server).await
    } else {
        udp_beacon(server).await
    };
    if primary.is_some() {
        return primary;
    }
    if let Some(stun) = stun_fallback {
        if let Some(out) = query_binding(stun, Duration::from_millis(1500)).await {
            return Some(WanPortEndPoint {
                local: out.local,
                remote: out.reflexive,
            });
        }
    }
    None
}
