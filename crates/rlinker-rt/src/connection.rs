//! 隧道连接数据面（对齐 linker `TunnelConnectionUdp` / `TunnelConnectionTcp`）。
//!
//! - UDP 线格式：未加密 `[flag][rsv][data]`；加密 `[nonce:12][ct][tag:16]`
//!   （其中 ct = AESGCM(flag||rsv||data)）。
//! - TCP 线格式：`[len:2 LE][body]`，`body` 同上（明文为 `[flag][rsv][data]`，密文为加密整体）。
//! - 心跳：空闲 ≥3s 发 PING，对端回 PONG；收到 FIN 关闭。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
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
    /// C# `ITunnelConnection.Direction`（`TunnelDirection`：0=Forward 发起方 / 1=Reverse 应答方）
    pub direction: u8,
    /// C# `ITunnelConnection.Mode`（`TunnelMode`：0=Client / 1=Server）
    pub mode: u8,
    /// C# `ITunnelConnection.Type`（`TunnelType`：0=P2P / 1=Relay / 2=Mesh）
    pub type_: u8,
    tx: mpsc::Sender<Wire>,
    closed: Arc<AtomicBool>,
    /// C# `ITunnelConnection.Delay`：隧道级 PING/PONG 往返毫秒（-1 = 还没测到）
    delay_ms: Arc<AtomicI32>,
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
    /// 连接关闭标志（共享句柄）：上层拿它过滤已断开的连接（`/api/status` 连接列表）。
    pub fn closed_flag(&self) -> Arc<AtomicBool> {
        self.closed.clone()
    }
    /// C# `ITunnelConnection.Delay`：隧道级 PING/PONG 往返毫秒（-1 = 还没测到）。
    pub fn delay(&self) -> i32 {
        self.delay_ms.load(Ordering::Relaxed)
    }
    /// 延迟句柄（宿主 `ConnInfo` 共享读；每 3s 心跳刷新一次）。
    pub fn delay_handle(&self) -> Arc<AtomicI32> {
        self.delay_ms.clone()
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

/// Unix 毫秒（记录 PING 发出时刻，算往返用）。
/// 第 209 步：UDP 隧道多少毫秒没收到**任何**数据报就判死链（心跳 PING 每 3s 一次 → 5 次无回应）。
/// 依据：实测「隧道在但 ICMP 12 小时不通」（第 679 次防火墙重写都无效），直到信令重连触发重建才恢复。
pub const DEAD_RX_TIMEOUT_MS: u64 = 15_000;

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 收到 PONG：`Delay = now - 上次发 PING 的时刻`（C# `TunnelConnection*.ProcessPong`）。
fn record_pong(ping_at: &Arc<AtomicU64>, delay_ms: &Arc<AtomicI32>) {
    let t = ping_at.load(Ordering::Relaxed);
    if t == 0 {
        return;
    }
    let d = unix_ms().saturating_sub(t) as i32;
    delay_ms.store(d, Ordering::Relaxed);
}

/// 从 KCP 已就绪的消息里取数据/处理控制帧；返回 (待发送的 KCP 报文, 应用数据列表, 是否 FIN)。
fn kcp_process_ready(
    k: &mut rlinker_core::kcp::Kcp,
    crypto: Option<&SymmetricGcm>,
    now: u32,
    ping_at: &Arc<AtomicU64>,
    delay_ms: &Arc<AtomicI32>,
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
            FLAG_PONG => record_pong(ping_at, delay_ms),
            FLAG_FIN => fin = true,
            _ => {}
        }
    }
    (k.take_outputs(), msgs, fin)
}

/// FEC 记录长度前缀（对齐 C# `TunnelPacket.PacketLengthSize` / `LinkerFecOptions.RecordLengthPrefixSize`）。
const FEC_RECORD_PREFIX: usize = 2;
/// FEC 批次聚合窗口（毫秒）：C# `FlushTaskFec` 是「写入唤醒即刷」，这里给一个极小窗口把短时间内的记录凑成一批。
const FEC_COALESCE_MS: u64 = 3;

/// UDP 数据面模式。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UdpMode {
    /// 原始 UDP：每条数据报 = 一个隧道帧体
    Raw,
    /// KCP 可靠层（每条 KCP 消息 = 一个隧道帧体）
    Kcp,
    /// 块级 FEC（对齐 C# `TunnelConnectionUdp.InitializeFec` + `linker.fec` 1:1）
    Fec(Box<rlinker_core::fec_linker::LinkerFecOptions>),
}

/// 把一条隧道帧体包成 FEC 记录 `[u16 len LE][body]`。
fn fec_record(body: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(FEC_RECORD_PREFIX + body.len());
    d.extend_from_slice(&(body.len() as u16).to_le_bytes());
    d.extend_from_slice(body);
    d
}

/// 统计缓冲里完整的记录条数。
fn fec_count_records(buf: &[u8]) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + FEC_RECORD_PREFIX <= buf.len() {
        let len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        if off + FEC_RECORD_PREFIX + len > buf.len() {
            break;
        }
        off += FEC_RECORD_PREFIX + len;
        count += 1;
    }
    count
}

/// 从待发缓冲里取一批完整记录（不超过 `max_count` 条 / `max_bytes` 字节；第一条总是取，避免饿死）。
fn fec_take_batch(pending: &std::sync::Mutex<Vec<u8>>, max_count: usize, max_bytes: usize) -> Vec<u8> {
    let mut guard = pending.lock().unwrap();
    let mut off = 0usize;
    let mut count = 0usize;
    while off + FEC_RECORD_PREFIX <= guard.len() && count < max_count {
        let len = u16::from_le_bytes([guard[off], guard[off + 1]]) as usize;
        if off + FEC_RECORD_PREFIX + len > guard.len() {
            break;
        }
        if count > 0 && off + FEC_RECORD_PREFIX + len > max_bytes {
            break;
        }
        off += FEC_RECORD_PREFIX + len;
        count += 1;
    }
    let batch = guard[..off].to_vec();
    guard.drain(..off);
    batch
}

/// 启动 UDP 连接。`mode` 选择数据面：原始 / KCP 可靠层 / 块级 FEC。
#[allow(clippy::too_many_arguments)]
/// UDP 数据报来源。
///
/// - `Socket`：普通隧道（P2P NAT / relay）自己 `recv_from` 读；
/// - `Inbox`：`UdpPortMap` 这类**服务端**连接（多个对端共用一个监听 socket，C# `TunnelConnectionUdp{ Receive = false }`，
///   由 transport 的 `ReceiveAsync` 解复用后调 `ProcessWrite`）—— 数据报由外部按对端筛好后从 channel 喂进来，
///   来源地址恒为 `remote`。
pub enum UdpRecv {
    Socket,
    Inbox(mpsc::Receiver<Vec<u8>>),
}

/// 读一个 UDP 数据报：`inbox` 有值走 channel，否则 `recv_from`；失败/关闭 → `None`。
async fn next_dgram(
    sock: &UdpSocket,
    inbox: &mut Option<mpsc::Receiver<Vec<u8>>>,
    buf: &mut Vec<u8>,
    remote: SocketAddr,
) -> Option<(usize, SocketAddr)> {
    match inbox {
        Some(rx) => {
            let d = rx.recv().await?;
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            Some((n, remote))
        }
        None => sock.recv_from(buf).await.ok(),
    }
}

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
    start_udp_recv(
        socket,
        remote,
        remote_machine_id,
        transaction_id,
        transport_name,
        ssl,
        password,
        mode,
        UdpRecv::Socket,
    )
    .await
}

/// 同 [`start_udp`]，但数据报来源可指定（`UdpRecv::Inbox` 给 `UdpPortMap` 服务端用）。
#[allow(clippy::too_many_arguments)]
pub async fn start_udp_recv(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
    mode: UdpMode,
    recv: UdpRecv,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let use_kcp = mode == UdpMode::Kcp;
    // FEC 编解码器先建好：`LinkerFecCodec::new` 会 `Validate()`，失败按 C# 同样「FEC 不启用」回退到原始 UDP
    let fec_codecs: Option<(
        rlinker_core::fec_linker::LinkerFecOptions,
        rlinker_core::fec_linker::codec::LinkerFecCodec,
        rlinker_core::fec_linker::codec::LinkerFecCodec,
    )> = match &mode {
        UdpMode::Fec(opts) => {
            let first = rlinker_core::fec_linker::codec::LinkerFecCodec::new((**opts).clone());
            let second = rlinker_core::fec_linker::codec::LinkerFecCodec::new((**opts).clone());
            match (first, second) {
                (Ok(enc), Ok(dec)) => Some(((**opts).clone(), enc, dec)),
                (Err(err), _) | (_, Err(err)) => {
                    log::error!(
                        "FEC 初始化失败（options={opts:?}）：{err}；回退到原始 UDP 数据面"
                    );
                    None
                }
            }
        }
        _ => None,
    };
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };
    // C# `ITunnelConnection.Delay`（隧道级 PING/PONG 往返）：`ping_at` = 上次发 PING 的毫秒时刻
    let delay_ms = Arc::new(AtomicI32::new(-1));
    let ping_at = Arc::new(AtomicU64::new(0));
    // 第 209 步：最近一次收到数据报的毫秒时刻（UDP 死链检测用）；初值 = 建连时刻
    let last_rx_ms = Arc::new(AtomicU64::new(unix_ms()));
    // 数据报来源（三个接收分支各取一次；只有一条分支会执行）
    let inbox: Option<mpsc::Receiver<Vec<u8>>> = match recv {
        UdpRecv::Socket => None,
        UdpRecv::Inbox(rx) => Some(rx),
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
            let ping_at = ping_at.clone();
            let delay_ms = delay_ms.clone();
            let last_rx_ms = last_rx_ms.clone();
            let mut inbox = inbox;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some((n, _from)) = next_dgram(&sock, &mut inbox, &mut buf, remote).await
                    else {
                        log::warn!("udp recv 结束（{}）", if inbox.is_some() { "inbox 关闭" } else { "socket 出错" });
                        break;
                    };
                    last_rx_ms.store(unix_ms(), Ordering::Relaxed);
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
                        kcp_process_ready(&mut k, crypto.as_deref(), now, &ping_at, &delay_ms)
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
            let ping_at = ping_at.clone();
            let delay_ms = delay_ms.clone();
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
                        kcp_process_ready(&mut k, crypto.as_deref(), now, &ping_at, &delay_ms)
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
    } else if let Some((fec_options, fec_enc, fec_dec)) = fec_codecs {
        // ---- FEC 模式（对齐 C# `TunnelConnectionUdp.InitializeFec` + `LinkerFecCodec`） ----
        // 发送：隧道帧体 → 记录 `[u16 len][body]` 入批次 → `TryEncodePacket` → 逐帧一个 UDP 数据报（无包装字节）。
        // 接收：每条数据报直接 `TryDecodeFrame`，解出的记录逐条处理。
        let max_record_payload = fec_options.symbol_size;
        let max_sources = fec_options.source_symbols_per_block;
        let fec_options = Arc::new(fec_options);
        let enc = Arc::new(std::sync::Mutex::new(fec_enc));
        let dec = Arc::new(std::sync::Mutex::new(fec_dec));
        let pending: Arc<std::sync::Mutex<Vec<u8>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let notify = Arc::new(tokio::sync::Notify::new());

        // 发送任务：只入批次并唤醒刷出任务（同 C# `SendAsyncFec` → StickyPacketCodec）
        {
            let crypto = crypto.clone();
            let closed = closed.clone();
            let pending = pending.clone();
            let notify = notify.clone();
            tokio::spawn(async move {
                while let Some(wire) = rx.recv().await {
                    let (flag, data) = match wire {
                        Wire::Data(d) => (FLAG_DATA, d),
                        Wire::Ctrl(f, d) => (f, d),
                    };
                    let body = build_body(crypto.as_deref(), flag, 0, &data);
                    if body.len() > max_record_payload {
                        log::warn!(
                            "FEC 发送跳过：隧道帧体 {} 字节超过单符号容量 {}（flag={flag}），无法装入一个记录",
                            body.len(),
                            max_record_payload
                        );
                        continue;
                    }
                    pending.lock().unwrap().extend_from_slice(&fec_record(&body));
                    notify.notify_one();
                }
                log::info!(
                    "fec writer task exit (closed={})",
                    closed.load(Ordering::Relaxed)
                );
                closed.store(true, Ordering::Relaxed);
            });
        }

        // 刷出任务：聚合一小段时间 → 按一块的上限切批 → `TryEncodePacket` → 逐帧发送
        {
            let sock = socket.clone();
            let closed = closed.clone();
            let enc = enc.clone();
            let fec_options = fec_options.clone();
            let pending = pending.clone();
            let notify = notify.clone();
            tokio::spawn(async move {
                let mut encode_buffer = vec![0u8; fec_options.max_encode_buffer_size()];
                loop {
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    // 等数据（带超时，以便能退出）
                    let _ = tokio::time::timeout(Duration::from_millis(50), notify.notified()).await;
                    if pending.lock().unwrap().is_empty() {
                        continue;
                    }
                    // 聚合窗口：凑满一块或到时间就刷
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(FEC_COALESCE_MS);
                    loop {
                        let enough = {
                            let guard = pending.lock().unwrap();
                            fec_count_records(&guard) >= max_sources
                                || guard.len() + 64 >= encode_buffer.len()
                        };
                        if enough {
                            break;
                        }
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let _ = tokio::time::timeout(deadline - now, notify.notified()).await;
                    }
                    // 逐批编码发送（缓冲区里可能不止一批）
                    loop {
                        let batch = fec_take_batch(&pending, max_sources, encode_buffer.len());
                        if batch.is_empty() {
                            break;
                        }
                        let encoded = {
                            let mut codec = enc.lock().unwrap();
                            codec.try_encode_packet(&batch, &mut encode_buffer, false)
                        };
                        match encoded {
                            Ok(Some(e)) => {
                                let mut off = 0usize;
                                let mut failed = false;
                                while off + FEC_RECORD_PREFIX <= e.bytes_written {
                                    let flen = u16::from_le_bytes([
                                        encode_buffer[off],
                                        encode_buffer[off + 1],
                                    ]) as usize;
                                    let frame = &encode_buffer[off + 2..off + 2 + flen];
                                    let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                                    if let Err(err) = sock.send_to(frame, dest).await {
                                        log::warn!("FEC 发送失败（帧 {flen} 字节）：{err}");
                                        failed = true;
                                        break;
                                    }
                                    off += 2 + flen;
                                }
                                if failed {
                                    break;
                                }
                            }
                            Ok(None) => {
                                log::error!(
                                    "FEC 编码失败：编码缓冲不足（批 {} 字节，缓冲 {} 字节），已丢弃该批",
                                    batch.len(),
                                    encode_buffer.len()
                                );
                            }
                            Err(err) => {
                                log::error!(
                                    "FEC 编码失败：{err}（批 {} 字节，{} 条记录），已丢弃该批",
                                    batch.len(),
                                    fec_count_records(&batch)
                                );
                            }
                        }
                    }
                }
                log::info!(
                    "fec flush task exit (closed={})",
                    closed.load(Ordering::Relaxed)
                );
            });
        }

        // 接收任务：UDP 数据报 = 一个 FEC 帧 → 解出的记录逐条处理（同 raw 的 flag 语义）
        {
            let sock = socket.clone();
            let crypto = crypto.clone();
            let closed = closed.clone();
            let dec = dec.clone();
            let fec_options = fec_options.clone();
            let pending = pending.clone();
            let notify = notify.clone();
            let out_tx = out_tx.clone();
            let ping_at = ping_at.clone();
            let delay_ms = delay_ms.clone();
            let last_rx_ms = last_rx_ms.clone();
            let mut inbox = inbox;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut decode_buffer = vec![0u8; fec_options.max_decode_buffer_size()];
                loop {
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some((n, _from)) = next_dgram(&sock, &mut inbox, &mut buf, remote).await
                    else {
                        log::warn!("udp recv 结束（{}）", if inbox.is_some() { "inbox 关闭" } else { "socket 出错" });
                        break;
                    };
                    last_rx_ms.store(unix_ms(), Ordering::Relaxed);
                    if n == 0 {
                        continue;
                    }
                    let decoded = {
                        let mut codec = dec.lock().unwrap();
                        codec.try_decode_frame(&buf[..n], &mut decode_buffer)
                    };
                    let decoded = match decoded {
                        Ok(v) => v,
                        Err(err) => {
                            log::debug!("FEC 解码忽略非法数据报（{n} 字节）：{err}");
                            continue;
                        }
                    };
                    let Some(d) = decoded else { continue };
                    let mut stop = false;
                    let mut off = 0usize;
                    while off + FEC_RECORD_PREFIX <= d.bytes_written {
                        let plen = u16::from_le_bytes([
                            decode_buffer[off],
                            decode_buffer[off + 1],
                        ]) as usize;
                        let body = decode_buffer[off + 2..off + 2 + plen].to_vec();
                        off += FEC_RECORD_PREFIX + plen;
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
                                if pong.len() <= max_record_payload {
                                    pending.lock().unwrap().extend_from_slice(&fec_record(&pong));
                                    notify.notify_one();
                                } else {
                                    log::warn!(
                                        "FEC 回 PONG 跳过：{} 字节超过单符号容量 {}",
                                        pong.len(),
                                        max_record_payload
                                    );
                                }
                            }
                            FLAG_PONG => record_pong(&ping_at, &delay_ms),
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
        let ping_at = ping_at.clone();
        let delay_ms = delay_ms.clone();
        let last_rx_ms = last_rx_ms.clone();
        let mut inbox = inbox;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let Some((n, from)) = next_dgram(&sock, &mut inbox, &mut buf, remote).await else {
                    log::warn!("udp recv 结束（{}）", if inbox.is_some() { "inbox 关闭" } else { "socket 出错" });
                    break;
                };
                last_rx_ms.store(unix_ms(), Ordering::Relaxed);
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
                    FLAG_PONG => record_pong(&ping_at, &delay_ms),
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
        let ping_at = ping_at.clone();
        let last_rx_ms = last_rx_ms.clone();
        let rid = remote_machine_id.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                // 第 209 步：UDP 隧道**死链检测** —— 每 3s 发一次 PING（对端必回 PONG），
                // 若连续 `DEAD_RX_TIMEOUT_MS` 没收到任何数据报（PONG / 数据 / PING 都算）→
                // 判定这条隧道已死（NAT 映射失效 / 对端重启 / 半开），发 FIN 标 closed 并退出；
                // 上层（`attach_tuntap_channel` 等）收到流出结束会摘掉隧道 → 出包时按需重建。
                // 偏差（自加）：C# 只算 Delay 不判死，实测能「隧道在但 ICMP 12 小时不通」。
                let now = unix_ms();
                let last = last_rx_ms.load(Ordering::Relaxed);
                if now.saturating_sub(last) > DEAD_RX_TIMEOUT_MS {
                    log::warn!(
                        "隧道死链：对端 {rid} 已 {}ms 没收到任何数据报（心跳无回应）→ 关闭隧道，等待自动重建",
                        now.saturating_sub(last)
                    );
                    let _ = htx.send(Wire::Ctrl(FLAG_FIN, Vec::new())).await;
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                ping_at.store(unix_ms(), Ordering::Relaxed);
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
        direction: 0,
        mode: 0,
        type_: 0,
        tx,
        closed,
        delay_ms,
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
    start_stream(stream, remote, remote_machine_id, transaction_id, transport_name, ssl, password).await
}

/// 启动一条**现成流**上的隧道分帧（`[u16 len LE][body]`）：
/// 用于中继节点上做完 TLS 的那条流（C# `TransportRelay` 返回 `TunnelConnectionTcp{Stream = sslStream}`），
/// 也用于测试里的 `tokio::io::duplex`。分帧/心跳/加解密的逻辑与 `start_tcp` 完全共用。
pub async fn start_stream<S>(
    stream: S,
    remote: SocketAddr,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };
    // C# `ITunnelConnection.Delay`（隧道级 PING/PONG 往返）
    let delay_ms = Arc::new(AtomicI32::new(-1));
    let ping_at = Arc::new(AtomicU64::new(0));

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
        let ping_at = ping_at.clone();
        let delay_ms = delay_ms.clone();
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
                        FLAG_PONG => record_pong(&ping_at, &delay_ms),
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
        let ping_at = ping_at.clone();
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
                ping_at.store(unix_ms(), Ordering::Relaxed);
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
        direction: 0,
        mode: 0,
        type_: 0,
        tx,
        closed,
        delay_ms,
    };
    (conn, out_rx)
}

#[cfg(test)]
mod start_stream_tests {
    use super::*;

    /// `start_stream`：任意流（这里用 duplex）都能跑隧道分帧，两个方向各收一条数据。
    #[tokio::test]
    async fn start_stream_roundtrip_over_duplex() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (ca, mut ra) = start_stream(
            a,
            addr,
            "B".to_string(),
            "t".to_string(),
            "TcpRelay".to_string(),
            false,
            None,
        )
        .await;
        let (cb, mut rb) = start_stream(
            b,
            addr,
            "A".to_string(),
            "t".to_string(),
            "TcpRelay".to_string(),
            false,
            None,
        )
        .await;
        assert!(ca.send(b"hello".to_vec()).await);
        assert_eq!(rb.recv().await.unwrap(), b"hello".to_vec());
        assert!(cb.send(b"world".to_vec()).await);
        assert_eq!(ra.recv().await.unwrap(), b"world".to_vec());
    }

    /// 第 187 步：隧道级心跳（3s 一次 PING）会算出 `Delay`（C# `ITunnelConnection.Delay`）——
    /// 初始 -1，收到 PONG 后 ≥ 0。
    #[tokio::test]
    async fn tunnel_delay_records_ping_pong() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (ca, _ra) = start_stream(
            a,
            addr,
            "B".to_string(),
            "t".to_string(),
            "TcpRelay".to_string(),
            false,
            None,
        )
        .await;
        let (_cb, _rb) = start_stream(
            b,
            addr,
            "A".to_string(),
            "t".to_string(),
            "TcpRelay".to_string(),
            false,
            None,
        )
        .await;
        assert_eq!(ca.delay(), -1, "刚建立时还没测到延迟");
        let mut got = -1;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            got = ca.delay();
            if got >= 0 {
                break;
            }
        }
        assert!(got >= 0, "收到 PONG 后 Delay 应为 >= 0，实测 {got}");
        assert!(got < 3000, "本地 duplex 的往返应远小于 3s，实测 {got}");
    }
    /// 第 209 步：UDP 隧道**死链检测** — 对端一个数据报都不回 → `DEAD_RX_TIMEOUT_MS` 后被标 `closed`。
    /// 依据：实测「隧道在但 ICMP 12 小时不通」（NAT 映射失效 / 对端重启后隧道对象还在），
    /// 靠它在 15s 内摘掉隧道（上层 `attach_tuntap_channel` 收流结束 → 摘 peer → 出包按需重建）。
    #[tokio::test]
    async fn udp_tunnel_marks_closed_when_peer_never_answers() {
        let sock = Arc::new(crate::net::bind_udp_dual(0).unwrap());
        // 对端 socket 存在但没有任何东西回包（模拟对端重启 / NAT 映射失效）
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        let (conn, _rx) = start_udp(
            sock,
            remote,
            "PEER".to_string(),
            "tuntap".to_string(),
            "UdpP2PNAT".to_string(),
            false,
            None,
            UdpMode::Raw,
        )
        .await;
        assert!(!conn.is_closed(), "刚建立不该已关闭");
        // 没到死链超时前不能关（否则测不到超时逻辑，比如收发循环直接报错退出）
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!conn.is_closed(), "1s 内不该已关闭（还没到死链超时）");
        let mut closed = false;
        for _ in 0..250 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if conn.is_closed() {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "{}ms 没收到任何数据报应判死链并关闭",
            DEAD_RX_TIMEOUT_MS
        );
    }
}
