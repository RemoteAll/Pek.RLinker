//! SOCKS5（无认证、仅 CONNECT）代理：经隧道把本地连接转到对端出口（点对网）。
//!
//! 流程：本地应用连到本 agent 的 SOCKS5 端口 → 握手拿到目标 `host:port` →
//! 通过 `TunnelMux::open_stream` 在隧道上开流，由对端 agent 拨号目标服务。

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 处理 SOCKS5 握手（无认证、仅 CONNECT），成功返回目标 `"host:port"`。
pub async fn handshake(stream: &mut TcpStream) -> Option<String> {
    // 问候：[ver=5][nmethods][methods...]
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.ok()?;
    if head[0] != 5 {
        return None;
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await.ok()?;
    // 选择「无需认证」
    stream.write_all(&[5, 0]).await.ok()?;

    // 请求：[ver=5][cmd][rsv][atyp][addr][port]
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.ok()?;
    if req[0] != 5 {
        return None;
    }
    if req[1] != 1 {
        // 仅支持 CONNECT
        let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return None;
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            stream.read_exact(&mut a).await.ok()?;
            format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
        }
        3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.ok()?;
            let mut d = vec![0u8; l[0] as usize];
            stream.read_exact(&mut d).await.ok()?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            stream.read_exact(&mut a).await.ok()?;
            format!("[{}]", std::net::Ipv6Addr::from(a))
        }
        _ => return None,
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await.ok()?;
    let port = u16::from_be_bytes(p);

    // 回复成功（BND.ADDR 占位 0.0.0.0:0；实际连通由隧道 OPEN 完成）
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
    Some(format!("{host}:{port}"))
}

// 监听循环已移至 `forward::TunnelMux::add_socks5_listener`（与端口转发统一登记/关闭）。
