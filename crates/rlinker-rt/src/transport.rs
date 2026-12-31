//! 打洞传输：UDP / TCP 同时打开（对齐 linker `TransportUdpP2PNAT` / `TransportTcpP2PNAT`）。
//!
//! A 经信令通知 B「开始」，A、B 同时向对方候选端点发起连接；任一方收到对方握手即回 end。
//! 重试 5 轮，每轮收包/连接超时 500ms。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::model::TunnelTransportInfo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::connection::{start_tcp, start_udp, TunnelConn, UdpMode};
use crate::net;

const TAG: &str = "pkrlinker";

/// 打洞握手请求串（与 linker 形状一致）。
pub fn auth_bytes(is_tcp: bool) -> Vec<u8> {
    let suffix = if is_tcp { "tcp" } else { "udp" };
    format!(
        "GET /snltty/tcp/index.html HTTP/1.1\r\nHost: www.snltty.com\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nCookie: {TAG}.{suffix}.ttl1\r\n\r\n"
    )
    .into_bytes()
}

/// 打洞握手应答串。
pub fn end_bytes(is_tcp: bool) -> Vec<u8> {
    let suffix = if is_tcp { "tcp" } else { "udp" };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nContent-Type: text/html\r\nCookie: {TAG}.{suffix}.end1\r\n\r\nOK"
    )
    .into_bytes()
}

async fn recv_timeout(
    sock: &tokio::net::UdpSocket,
    buf: &mut [u8],
    dur: Duration,
) -> Option<(usize, SocketAddr)> {
    match tokio::time::timeout(dur, sock.recv_from(buf)).await {
        Ok(Ok(v)) => Some(v),
        _ => None,
    }
}

/// 第 203 步：`UdpP2PNAT` 打洞 socket 绑定。
///
/// 原实现 `net::bind_udp_dual(local_port).ok()?` 有两个坑（2026-12-31 现场实测）：
/// 1. **应答方**的 `local_port` 是「对端转过来的本机旧 STUN 探测端口」（`WanPortInfo.local`），
///    那个 socket 早关了，端口可能被系统保留（Windows `os error 10013`）或被别的程序占 →
///    `bind` 失败 → `?` 直接 `None`（无日志、不换端口、不重试）→ 现场成千上万条「打洞失败(应答方)」；
/// 2. `bind_udp_dual` 带 `SO_REUSEADDR`：Windows 下同端口再绑一个 socket 会把数据报**抢走**
///    → 隧道「在」却单向（实测 `tx=1018962 / rx=0`）。
///
/// 这里改成：**独占绑定**（不设 `SO_REUSEADDR`）→ 失败顺延 `port+1..=port+8` → 再失败绑随机端口。
/// 端口空闲时结果与 C# 一致（绑首选端口）。返回 `(socket, 实际端口, 首选端口失败的说明)`。
fn bind_p2p_udp(prefer: u16) -> Option<(tokio::net::UdpSocket, u16, Option<String>)> {
    let mut first_err: Option<String> = None;
    if prefer != 0 {
        match net::bind_udp_dual_exclusive(prefer) {
            Ok(s) => return Some((s, prefer, None)),
            Err(e) => first_err = Some(e.to_string()),
        }
        for step in 1..=8u16 {
            let Some(p) = prefer.checked_add(step) else { break };
            if let Ok(s) = net::bind_udp_dual_exclusive(p) {
                return Some((s, p, first_err));
            }
        }
    }
    match net::bind_udp_dual_exclusive(0) {
        Ok(s) => {
            let p = s.local_addr().map(|a| a.port()).unwrap_or(0);
            Some((s, p, first_err))
        }
        Err(e) => {
            log::error!("UdpP2PNAT 打洞 socket 绑定彻底失败（首选端口 {prefer}）：{e}");
            None
        }
    }
}

/// UDP 同时打开打洞。
pub async fn udp_p2p_nat(
    info: &TunnelTransportInfo,
    password: String,
) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
    let local_port = info.local.local.port();
    let (sock, bound_port, bind_warn) = bind_p2p_udp(local_port)?;
    if let Some(why) = bind_warn {
        log::warn!(
            "UdpP2PNAT 打洞绑本地 UDP {local_port} 失败（{why}）→ 改用 {bound_port} 独占绑定（对端按我们发包的源地址回包，不影响打洞）"
        );
    }
    let sock = Arc::new(sock);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let auth = auth_bytes(false);
    let end = end_bytes(false);
    let v4_eps: Vec<SocketAddr> = info
        .remote_endpoints
        .iter()
        .filter(|e| e.is_ipv4())
        .cloned()
        .collect();
    let v6_eps: Vec<SocketAddr> = info
        .remote_endpoints
        .iter()
        .filter(|e| e.is_ipv6())
        .cloned()
        .collect();
    let mut buf = vec![0u8; 4096];

    for _ in 0..5 {
        // 先试 IPv4 候选
        for ep in &v4_eps {
            let _ = sock.send_to(&auth, net::v4_to_v6_mapped(*ep)).await;
        }
        let mut got: Option<SocketAddr> = None;
        if let Some((n, from)) = recv_timeout(&sock, &mut buf, Duration::from_millis(500)).await {
            let dest = net::v4_to_v6_mapped_if_needed(&sock, from);
            let _ = sock.send_to(&end, dest).await;
            if &buf[..n] != end.as_slice() {
                if let Some((_n2, from2)) =
                    recv_timeout(&sock, &mut buf, Duration::from_millis(500)).await
                {
                    got = Some(net::normalize_addr(from2));
                } else {
                    got = Some(net::normalize_addr(from));
                }
            } else {
                got = Some(net::normalize_addr(from));
            }
        } else {
            // 再试 IPv6 候选
            for ep in &v6_eps {
                let _ = sock.send_to(&auth, *ep).await;
            }
            if let Some((n, from)) = recv_timeout(&sock, &mut buf, Duration::from_millis(500)).await {
                let dest = net::v4_to_v6_mapped_if_needed(&sock, from);
                let _ = sock.send_to(&end, dest).await;
                if &buf[..n] != end.as_slice() {
                    let _ = recv_timeout(&sock, &mut buf, Duration::from_millis(500)).await;
                }
                got = Some(net::normalize_addr(from));
            }
        }
        let Some(remote) = got else { continue };

        // 1 秒内持续把对方的 auth 回应为 end
        loop {
            match recv_timeout(&sock, &mut buf, Duration::from_millis(1000)).await {
                Some((n, from)) => {
                    if &buf[..n] == auth.as_slice() {
                        let dest = net::v4_to_v6_mapped_if_needed(&sock, from);
                        let _ = sock.send_to(&end, dest).await;
                    }
                }
                None => break,
            }
        }

        // 数据面模式：configure["fec"]（对齐 C# `TunnelConnectionUdp.InitializeFec`：值是
        // `[{"SourceSymbols":10,"RepairSymbols":4}]` 的 repair profile JSON）优先于 configure["kcp"]
        let mode = udp_mode_of(info);
        let (conn, rx) = start_udp(
            sock,
            remote,
            info.remote.machine_id.clone(),
            info.transaction_id.clone(),
            "UdpP2PNAT".to_string(),
            info.ssl,
            Some(password),
            mode,
        )
        .await;
        return Some((conn, rx));
    }
    None
}

async fn tcp_handshake(
    mut stream: TcpStream,
    auth: &[u8],
    end: &[u8],
    is_client: bool,
) -> Option<TcpStream> {
    let mut buf = [0u8; 2048];
    if is_client {
        stream.write_all(auth).await.ok()?;
        let n = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
    } else {
        let n = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        stream.write_all(end).await.ok()?;
    }
    Some(stream)
}

/// TCP 同时打开打洞。`is_client` = 主动发起方(A)。
pub async fn tcp_p2p_nat(
    info: &TunnelTransportInfo,
    password: String,
    is_client: bool,
) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
    let bind_port = info.local.local.port();
    let auth = auth_bytes(true);
    let end = end_bytes(true);
    let endpoints = info.remote_endpoints.clone();

    for _ in 0..5 {
        // 并发连接所有候选端点
        let mut handles = Vec::new();
        for ep in endpoints.iter().cloned() {
            let bp = bind_port;
            handles.push(tokio::spawn(async move {
                let res = tokio::time::timeout(Duration::from_millis(500), async {
                    let sock = net::tcp_client_socket_for(bp, ep).ok()?;
                    sock.connect(ep).await.ok()
                })
                .await
                .ok()
                .flatten();
                (ep, res)
            }));
        }
        let mut ok_streams: Vec<(SocketAddr, TcpStream)> = Vec::new();
        for h in handles {
            if let Ok((ep, Some(stream))) = h.await {
                ok_streams.push((ep, stream));
            }
        }
        if ok_streams.is_empty() {
            continue;
        }
        let (_ep, stream) = ok_streams.remove(0);
        drop(ok_streams);

        let Some(stream) = tcp_handshake(stream, &auth, &end, is_client).await else {
            continue;
        };
        let (conn, rx) = start_tcp(
            stream,
            info.remote.machine_id.clone(),
            info.transaction_id.clone(),
            "TcpP2PNAT".to_string(),
            info.ssl,
            Some(password),
        )
        .await;
        return Some((conn, rx));
    }
    None
}

/// `configure` → UDP 数据面模式（对齐 C# `TunnelConnectionUdp`：`InitializeFec` **优先于** KCP；
/// `configure["fec"]` 的值是 `[{"SourceSymbols":10,"RepairSymbols":4}]` 的 repair profile JSON，
/// `configure["kcp"] = "1"` 才开 KCP）。端口映射（`UdpPortMap`）与 `UdpP2PNAT` 共用同一套判定。
pub(crate) fn udp_mode_of(info: &TunnelTransportInfo) -> UdpMode {
    let use_kcp = info
        .configure
        .get("kcp")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if let Some(fec) = info.configure.get("fec") {
        match rlinker_core::fec_linker::options_from_configure_value(fec) {
            Some(o) => return UdpMode::Fec(Box::new(o)),
            None => {
                log::warn!(
                    "configure.fec={fec:?} 不是合法的 repair profile JSON（形如 \
                     [{{\"SourceSymbols\":10,\"RepairSymbols\":4}}]，且末点 SourceSymbols 必须为 10），已忽略"
                );
            }
        }
    }
    if use_kcp {
        UdpMode::Kcp
    } else {
        UdpMode::Raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 203 步：首选端口空闲 → 原样独占绑定（与 C# 一致，无告警）。
    #[tokio::test]
    async fn bind_p2p_udp_uses_preferred_port_when_free() {
        let probe = net::bind_udp_dual_exclusive(0).expect("probe bind");
        let free = probe.local_addr().unwrap().port();
        drop(probe);
        let (sock, port, warn) = bind_p2p_udp(free).expect("bind free port");
        assert_eq!(port, free);
        assert!(warn.is_none());
        assert_eq!(sock.local_addr().unwrap().port(), free);
    }

    /// 第 203 步：首选端口被占（=应答方拿到的旧 STUN 端口）→ **不抢同一个端口**（Windows 会抢包），
    /// 顺延到别的空闲端口并带上失败原因（旧实现这里直接 `ok()?` → 整场打洞失败且无日志）。
    #[tokio::test]
    async fn bind_p2p_udp_falls_back_when_port_taken() {
        let holder = net::bind_udp_dual_exclusive(0).expect("holder bind");
        let taken = holder.local_addr().unwrap().port();
        let (sock, port, warn) = bind_p2p_udp(taken).expect("fallback bind");
        assert_ne!(port, taken, "被占端口不能复用（SO_REUSEADDR 会让数据报被抢走）");
        assert_eq!(sock.local_addr().unwrap().port(), port);
        assert!(warn.is_some(), "换端口要带首选端口失败原因");
        drop(holder);
    }
}
