//! 隧道连接数据面（对齐 linker `TunnelConnectionUdp` / `TunnelConnectionTcp`）。
//!
//! - UDP 线格式：未加密 `[flag][rsv][data]`；加密 `[nonce:12][ct][tag:16]`
//!   （其中 ct = AESGCM(flag||rsv||data)）。
//! - TCP 线格式：`[len:2 LE][body]`，`body` 同上（明文为 `[flag][rsv][data]`，密文为加密整体）。
//! - 心跳：空闲 ≥3s 发 PING，对端回 PONG；收到 FIN 关闭。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::crypto::{SymmetricGcm, NONCE_SIZE};
use rlinker_core::model::TunnelProtocolType;
use rlinker_core::packet::*;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// 连接句柄（可克隆，用于发送）。
#[derive(Clone)]
pub struct TunnelConn {
    pub protocol: TunnelProtocolType,
    pub remote_addr: SocketAddr,
    pub remote_machine_id: String,
    pub transaction_id: String,
    pub transport_name: String,
    pub ssl: bool,
    /// UDP 是否走 KCP 可靠层（对齐 linker `TunnelConnectionUdp` 非 tuntap 的 KCP 模式）
    pub kcp: bool,
    /// UDP 是否走块级 FEC（对齐 linker `TunnelConnectionUdp` tuntap 的 FEC 模式）
    pub fec: bool,
    tx: mpsc::Sender<Wire>,
    closed: Arc<AtomicBool>,
}

#[derive(Clone)]
enum Wire {
    /// 应用数据（DATA 帧）
    Data(Vec<u8>),
    /// 控制帧：flag + payload
    Ctrl(u8, Vec<u8>),
}

impl TunnelConn {
    /// 发送应用数据（DATA 帧）。
    pub async fn send(&self, data: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx.send(Wire::Data(data)).await.is_ok()
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

fn new_nonce() -> [u8; NONCE_SIZE] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let r: u32 = rand::random();
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[..8].copy_from_slice(&now.to_le_bytes());
    nonce[8..].copy_from_slice(&r.to_le_bytes());
    nonce
}

/// 构造完整载荷 `body`（含或不含加密）。
fn build_body(crypto: Option<&SymmetricGcm>, flag: u8, rsv: u8, data: &[u8]) -> Vec<u8> {
    let plain = encode_datagram(flag, rsv, data);
    match crypto {
        Some(c) => {
            let nonce = new_nonce();
            c.encode_with_nonce(&nonce, &plain)
        }
        None => plain,
    }
}

/// 由完整载荷 `body` 还原 `(flag, data)`。
fn parse_body(crypto: Option<&SymmetricGcm>, body: &[u8]) -> Option<(u8, Vec<u8>)> {
    let plain: Vec<u8> = match crypto {
        Some(c) => c.decode(body)?,
        None => body.to_vec(),
    };
    if plain.len() < PACKET_FLAG_SIZE {
        return None;
    }
    Some((plain[0], plain[PACKET_FLAG_SIZE..].to_vec()))
}

/// KCP 参数（对齐 linker `new KcpConnection(12138, 1500, 8192, 1, 10, 2, 1, ...)`）。
pub const KCP_CONV: u32 = 12138;
pub const KCP_MTU: i32 = 1500;
pub const KCP_WINDOW: i32 = 8192;
pub const KCP_NODELAY: i32 = 1;
pub const KCP_INTERVAL_MS: u64 = 10;
pub const KCP_RESEND: i32 = 2;
pub const KCP_NC: i32 = 1;

/// 进程启动起的毫秒时间（用于 KCP 相对时间戳，32 位自然回绕）。
fn now_ms() -> u32 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_millis() as u32
}

/// 从 KCP 已就绪的消息里取数据/处理控制帧；返回 (待发送的 KCP 报文, 应用数据列表, 是否 FIN)。
fn kcp_process_ready(
    k: &mut rlinker_core::kcp::Kcp,
    crypto: Option<&SymmetricGcm>,
    now: u32,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, bool) {
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    let mut fin = false;
    loop {
        let size = k.peek_size();
        if size <= 0 {
            break;
        }
        let mut msg = vec![0u8; size as usize];
        let got = k.recv(&mut msg);
        if got <= 0 {
            break;
        }
        msg.truncate(got as usize);
        let Some((flag, data)) = parse_body(crypto, &msg) else {
            continue;
        };
        match flag {
            FLAG_DATA => msgs.push(data),
            FLAG_PING => {
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                let pong = build_body(crypto, FLAG_PONG, 0, &payload);
                if k.send(&pong) == 0 {
                    k.flush_pending(now);
                }
            }
            FLAG_PONG => {}
            FLAG_FIN => fin = true,
            _ => {}
        }
    }
    (k.take_outputs(), msgs, fin)
}

/// FEC 模式下 UDP 数据报的外层包装字节：`[0x00][body]` 未参与 FEC 的原始帧体；`[0x01][fec_frame]` FEC 符号帧。
pub const FEC_WRAP_RAW: u8 = 0;
pub const FEC_WRAP_FRAME: u8 = 1;
/// FEC 未满块的等待超时（毫秒）：超时后编码成块发出。
const FEC_FLUSH_MS: u64 = 20;

/// UDP 数据面模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpMode {
    /// 原始 UDP：每条数据报 = 一个隧道帧体
    Raw,
    /// KCP 可靠层（每条 KCP 消息 = 一个隧道帧体）
    Kcp,
    /// 块级 FEC（抗丢包）
    Fec(rlinker_core::fec::FecOptions),
}

fn fec_wrap_frame(frame: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + frame.len());
    d.push(FEC_WRAP_FRAME);
    d.extend_from_slice(frame);
    d
}

fn fec_wrap_raw(body: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(1 + body.len());
    d.push(FEC_WRAP_RAW);
    d.extend_from_slice(body);
    d
}

/// 启动 UDP 连接。`mode` 选择数据面：原始 / KCP 可靠层 / 块级 FEC。
#[allow(clippy::too_many_arguments)]
pub async fn start_udp(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
    mode: UdpMode,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let use_kcp = mode == UdpMode::Kcp;
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };

    if use_kcp {
        // ---- KCP 模式（对齐 linker TunnelConnectionUdp 非 tuntap 路径） ----
        let kcp = Arc::new(std::sync::Mutex::new(rlinker_core::kcp::Kcp::configured(
            KCP_CONV,
            KCP_MTU,
            KCP_WINDOW,
            KCP_NODELAY,
            KCP_INTERVAL_MS as i32,
            KCP_RESEND,
            KCP_NC,
        )));

        // 发送任务：Wire → KCP 消息（[flag][rsv][data] / 加密体）
        {
            let sock = socket.clone();
            let crypto = crypto.clone();
            let closed = closed.clone();
            let kcp = kcp.clone();
            tokio::spawn(async move {
                while let Some(wire) = rx.recv().await {
                    let (flag, data) = match wire {
                        Wire::Data(d) => (FLAG_DATA, d),
                        Wire::Ctrl(f, d) => (f, d),
                    };
                    let body = build_body(crypto.as_deref(), flag, 0, &data);
                    let now = now_ms();
                    let pkts = {
                        let mut k = kcp.lock().unwrap();
                        let rc = k.send(&body);
                        if rc != 0 {
                            log::warn!("kcp send 失败: rc={rc}（body {} 字节）", body.len());
                        }
                        k.flush_pending(now);
                        k.take_outputs()
                    };
                    for p in pkts {
                        let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                        if let Err(e) = sock.send_to(&p, dest).await {
                            log::warn!("kcp writer send failed: {e}");
                            break;
                        }
                    }
                }
                log::info!(
                    "kcp writer task exit (closed={})",
                    closed.load(Ordering::Relaxed)
                );
                closed.store(true, Ordering::Relaxed);
            });
        }

        // 接收任务：UDP 报文 → KCP.input；就绪消息 → 数据/控制帧
        {
            let sock = socket.clone();
            let crypto = crypto.clone();
            let closed = closed.clone();
            let kcp = kcp.clone();
            let out_tx = out_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    let (n, _from) = match sock.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(e) => {
                            log::warn!("udp recv failed: {e}");
                            break;
                        }
                    };
                    if n == 0 {
                        continue;
                    }
                    let now = now_ms();
                    let (pkts, msgs, fin) = {
                        let mut k = kcp.lock().unwrap();
                        let rc = k.input(&buf[..n], now, false);
                        if rc != 0 {
                            log::debug!("kcp input 非法报文: rc={rc}（{n} 字节）");
                        }
                        kcp_process_ready(&mut k, crypto.as_deref(), now)
                    };
                    for p in pkts {
                        let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                        let _ = sock.send_to(&p, dest).await;
                    }
                    let mut stop = fin;
                    for data in msgs {
                        if out_tx.send(data).await.is_err() {
                            stop = true;
                            break;
                        }
                    }
                    if stop {
                        closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                closed.store(true, Ordering::Relaxed);
            });
        }

        // 定时驱动：每 10ms update（重传 / ACK / 窗口探测）
        {
            let sock = socket.clone();
            let crypto = crypto.clone();
            let closed = closed.clone();
            let kcp = kcp.clone();
            let out_tx = out_tx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(KCP_INTERVAL_MS)).await;
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    let now = now_ms();
                    let (pkts, msgs, fin) = {
                        let mut k = kcp.lock().unwrap();
                        k.update(now);
                        kcp_process_ready(&mut k, crypto.as_deref(), now)
                    };
                    for p in pkts {
                        let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                        let _ = sock.send_to(&p, dest).await;
                    }
                    let mut stop = fin;
                    for data in msgs {
                        if out_tx.send(data).await.is_err() {
                            stop = true;
                            break;
                        }
                    }
                    if stop {
                        closed.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    } else if let UdpMode::Fec(fec_opts) = mode {
    // ---- FEC 模式（块级 Reed-Solomon：UDP 数据报 = [0x00|原始帧体] 或 [0x01|FEC 帧]） ----
    let enc = Arc::new(std::sync::Mutex::new(rlinker_core::fec::FecEncoder::new(fec_opts)));
    let dec = Arc::new(std::sync::Mutex::new(rlinker_core::fec::FecDecoder::new(fec_opts)));

    // 发送任务：Wire → 隧道帧体 → 入 FEC 块（超限体直发）
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        let enc = enc.clone();
        tokio::spawn(async move {
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let now = now_ms();
                let datagrams: Vec<Vec<u8>> = {
                    let mut e = enc.lock().unwrap();
                    if body.len() > e.max_body_len() {
                        vec![fec_wrap_raw(&body)]
                    } else {
                        e.push_body(&body, now)
                            .iter()
                            .map(|f| fec_wrap_frame(f))
                            .collect()
                    }
                };
                for d in datagrams {
                    let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                    if let Err(e) = sock.send_to(&d, dest).await {
                        log::warn!("fec writer send failed: {e}");
                        break;
                    }
                }
            }
            log::info!("fec writer task exit (closed={})", closed.load(Ordering::Relaxed));
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 定时任务：未满块等待超时后编码发出
    {
        let sock = socket.clone();
        let closed = closed.clone();
        let enc = enc.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(FEC_FLUSH_MS)).await;
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let now = now_ms();
                let frames = {
                    let mut e = enc.lock().unwrap();
                    e.flush_due(now, FEC_FLUSH_MS as u32)
                };
                for f in frames {
                    let d = fec_wrap_frame(&f);
                    let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                    let _ = sock.send_to(&d, dest).await;
                }
            }
        });
    }

    // 接收任务：UDP 数据报 → FEC 解码 / 原始体 → 逐条处理（同 raw 的 flag 语义）
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        let enc = enc.clone();
        let dec = dec.clone();
        let out_tx = out_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let (n, _from) = match sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("udp recv failed: {e}");
                        break;
                    }
                };
                if n < 2 {
                    continue;
                }
                let mut bodies: Vec<Vec<u8>> = Vec::new();
                match buf[0] {
                    FEC_WRAP_FRAME => {
                        let mut d = dec.lock().unwrap();
                        for item in d.input(&buf[1..n]) {
                            bodies.push(item.body);
                        }
                    }
                    FEC_WRAP_RAW => bodies.push(buf[1..n].to_vec()),
                    other => {
                        log::debug!("fec recv 未知包装字节 {other}（{n} 字节），忽略");
                        continue;
                    }
                }
                let mut stop = false;
                for body in bodies {
                    let Some((flag, data)) = parse_body(crypto.as_deref(), &body) else {
                        continue;
                    };
                    match flag {
                        FLAG_DATA => {
                            if out_tx.send(data).await.is_err() {
                                stop = true;
                                break;
                            }
                        }
                        FLAG_PING => {
                            let payload = rand::random::<u64>().to_le_bytes().to_vec();
                            let pong = build_body(crypto.as_deref(), FLAG_PONG, 0, &payload);
                            let now = now_ms();
                            let datagrams: Vec<Vec<u8>> = {
                                let mut e = enc.lock().unwrap();
                                if pong.len() > e.max_body_len() {
                                    vec![fec_wrap_raw(&pong)]
                                } else {
                                    e.push_body(&pong, now)
                                        .iter()
                                        .map(|f| fec_wrap_frame(f))
                                        .collect()
                                }
                            };
                            for d in datagrams {
                                let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                                let _ = sock.send_to(&d, dest).await;
                            }
                        }
                        FLAG_PONG => {}
                        FLAG_FIN => {
                            stop = true;
                        }
                        _ => {}
                    }
                }
                if stop {
                    closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }
    } else {
    // 发送任务
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                if let Err(e) = sock.send_to(&body, dest).await {
                    log::warn!("udp writer send failed: {e}");
                    break;
                }
            }
            log::info!("udp writer task exit (closed={})", closed.load(Ordering::Relaxed));
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 接收任务
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let (n, from) = match sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("udp recv failed: {e}");
                        break;
                    }
                };
                if n == 0 {
                    continue;
                }
                let Some((flag, data)) = parse_body(crypto.as_deref(), &buf[..n]) else {
                    continue;
                };
                match flag {
                    FLAG_DATA => {
                        if out_tx.send(data).await.is_err() {
                            break;
                        }
                    }
                    FLAG_PING => {
                        let payload = rand::random::<u64>().to_le_bytes().to_vec();
                        let pong = build_body(crypto.as_deref(), FLAG_PONG, 0, &payload);
                        let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, from);
                        let _ = sock.send_to(&pong, dest).await;
                    }
                    FLAG_PONG => {}
                    FLAG_FIN => {
                        closed.store(true, Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }
    } // end if use_kcp / else (raw UDP)

    // 心跳任务
    {
        let htx = tx.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                if htx.send(Wire::Ctrl(FLAG_PING, payload)).await.is_err() {
                    return;
                }
            }
        });
    }

    let conn = TunnelConn {
        protocol: TunnelProtocolType::Udp,
        remote_addr: remote,
        remote_machine_id,
        transaction_id,
        transport_name,
        ssl,
        kcp: mode == UdpMode::Kcp,
        fec: matches!(mode, UdpMode::Fec(_)),
        tx,
        closed,
    };
    (conn, out_rx)
}

/// 启动 TCP 连接（已建立的 TcpStream）。
pub async fn start_tcp(
    stream: TcpStream,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let remote = stream.peer_addr().unwrap_or("0.0.0.0:0".parse().unwrap());
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };

    // 发送任务：逐条写 `[len:2 LE][body]`
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let mut frame = Vec::with_capacity(2 + body.len());
                frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
                frame.extend_from_slice(&body);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 接收任务：解粘包 + 解载荷
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        let ptx = tx.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut acc: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 16 * 1024];
            'outer: loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let n = match rd.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                acc.extend_from_slice(&tmp[..n]);
                loop {
                    if acc.len() < PACKET_LENGTH_SIZE {
                        break;
                    }
                    let len = u16::from_le_bytes([acc[0], acc[1]]) as usize;
                    if acc.len() < PACKET_LENGTH_SIZE + len {
                        break;
                    }
                    let body = acc[PACKET_LENGTH_SIZE..PACKET_LENGTH_SIZE + len].to_vec();
                    acc.drain(..PACKET_LENGTH_SIZE + len);
                    let Some((flag, data)) = parse_body(crypto.as_deref(), &body) else {
                        continue;
                    };
                    match flag {
                        FLAG_DATA => {
                            if out_tx.send(data).await.is_err() {
                                break 'outer;
                            }
                        }
                        FLAG_PING => {
                            let payload = rand::random::<u64>().to_le_bytes().to_vec();
                            let _ = ptx.send(Wire::Ctrl(FLAG_PONG, payload)).await;
                        }
                        FLAG_PONG => {}
                        FLAG_FIN => {
                            closed.store(true, Ordering::Relaxed);
                            break 'outer;
                        }
                        _ => {}
                    }
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 心跳任务
    {
        let htx = tx.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                if htx.send(Wire::Ctrl(FLAG_PING, payload)).await.is_err() {
                    return;
                }
            }
        });
    }

    let conn = TunnelConn {
        protocol: TunnelProtocolType::Tcp,
        remote_addr: remote,
        remote_machine_id,
        transaction_id,
        transport_name,
        ssl,
        kcp: false,
        fec: false,
        tx,
        closed,
    };
    (conn, out_rx)
}

/// 启动服务端中继连接（`TcpRelay`）：应用帧 `[len:u16 LE][body]` 经信令控制通道转发给对端。
///
/// `relay_rx`：来自信令客户端的入站中继数据（已按 relay_id 分流）；
/// `signal` + `relay_id`：出站经 `SignalClient::send_relay_data` 走服务端中转。
pub async fn start_relay(
    relay_rx: mpsc::Receiver<Vec<u8>>,
    signal: crate::signaling::SignalClient,
    relay_id: u64,
    remote_machine_id: String,
    transaction_id: String,
    ssl: bool,
    password: Option<String>,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let remote: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };

    // 写任务：Wire → `[len:2 LE][body]` → 中继数据
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        let signal = signal.clone();
        tokio::spawn(async move {
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let mut frame = Vec::with_capacity(2 + body.len());
                frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
                frame.extend_from_slice(&body);
                if !signal.send_relay_data(relay_id, &frame).await {
                    log::warn!("relay writer 发送失败（relay_id={relay_id}）");
                    break;
                }
            }
            let _ = signal.relay_close(relay_id).await;
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 接收任务：中继入站数据 → 解粘包 `[len:2][body]` → 解载荷 → 按 flag 分发
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        let signal = signal.clone();
        let mut relay_rx = relay_rx;
        tokio::spawn(async move {
            let mut acc: Vec<u8> = Vec::new();
            'outer: loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let chunk = match relay_rx.recv().await {
                    Some(c) => c,
                    None => break,
                };
                acc.extend_from_slice(&chunk);
                loop {
                    if acc.len() < PACKET_LENGTH_SIZE {
                        break;
                    }
                    let len = u16::from_le_bytes([acc[0], acc[1]]) as usize;
                    if acc.len() < PACKET_LENGTH_SIZE + len {
                        break;
                    }
                    let body = acc[PACKET_LENGTH_SIZE..PACKET_LENGTH_SIZE + len].to_vec();
                    acc.drain(..PACKET_LENGTH_SIZE + len);
                    let Some((flag, data)) = parse_body(crypto.as_deref(), &body) else {
                        continue;
                    };
                    match flag {
                        FLAG_DATA => {
                            if out_tx.send(data).await.is_err() {
                                break 'outer;
                            }
                        }
                        FLAG_PING => {
                            let payload = rand::random::<u64>().to_le_bytes().to_vec();
                            let pong = build_body(crypto.as_deref(), FLAG_PONG, 0, &payload);
                            let mut frame = Vec::with_capacity(2 + pong.len());
                            frame.extend_from_slice(&(pong.len() as u16).to_le_bytes());
                            frame.extend_from_slice(&pong);
                            let _ = signal.send_relay_data(relay_id, &frame).await;
                        }
                        FLAG_PONG => {}
                        FLAG_FIN => {
                            closed.store(true, Ordering::Relaxed);
                            break 'outer;
                        }
                        _ => {}
                    }
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 心跳任务
    {
        let htx = tx.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                if htx.send(Wire::Ctrl(FLAG_PING, payload)).await.is_err() {
                    return;
                }
            }
        });
    }

    let conn = TunnelConn {
        protocol: TunnelProtocolType::Tcp,
        remote_addr: remote,
        remote_machine_id,
        transaction_id,
        transport_name: "TcpRelay".to_string(),
        ssl,
        kcp: false,
        fec: false,
        tx,
        closed,
    };
    (conn, out_rx)
}
