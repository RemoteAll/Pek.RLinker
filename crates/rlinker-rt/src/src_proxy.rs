//! 源代理 socket 层（C# `linker.nat\LinkerSrcProxy.cs` 的 `listenSocketTcp` / `AcceptAsync` /
//! `ConnectAsync` / `HandleSyn` / `Sender` / `Rcver` / `SendWindow` / `CallbackPacket`）。
//!
//! 包级状态机（`Read` 改写、`WriteAsync` 分派、`srcMap`、`connections`）在
//! `rlinker_core::nat::LinkerSrcProxy`；本模块只做 C# 里 `await` 的 I/O：
//!
//! - `setup`：bind `0.0.0.0:0` + listen（C# `int.MaxValue`  backlog）→ 记 `proxyPort` → 起 accept 循环；
//! - accept：`SrcKey(local.Address, remote.Port)` 查 `srcMap`（查不到 → 关连接，照 C# `SafeClose`）→
//!   `accepted_task`（C# `ConnectAsync`：发 `Syn` 读包 → 等 `SynAck` 15s → 双向）；
//! - `write` 分派出的 `Dial`（C# `HandleSyn`，fire-and-forget）：5s 拨号 `(dst_ip, dst_port)` →
//!   发 `SynAck` 读包 → 双向；
//! - 双向：`Rcver`（对端 socket → 44 字节头 + 载荷的读包）/ `Sender`（`write` 推进来的载荷 → socket）；
//!   背压照 C#：`NeedPause`（>512K）→ 回 `window = 0` 读包，`NeedResume`（<128K）→ 回 `window = 1`；
//! - 收尾（C# `finally`）：`TryRemove` → 发 `Rst` 读包（`TotalLength = 0`）。
//!
//! 发读包 / 问「对端是否支持源代理」都通过 `set_callbacks` 注入（对应 C# `ILinkerSrcProxyCallback`
//! 的两个重载：`Callback(LinkerSrcProxyReadPacket)` 与 `Callback(uint ip)` = `TuntapProxy.TestIp`）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rlinker_core::nat::{
    LinkerSrcProxy, SrcCacheInfo, SrcConnState, SrcNatKey, SrcReadPacket, SrcWriteAction,
    SRC_FLAG_PSH, SRC_FLAG_RST, SRC_FLAG_SYN, SRC_FLAG_SYN_ACK, SRC_READ_HEADER_SIZE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

/// 等 `SynAck` 的上限（C# `state.Tcs.WithTimeout(15000)`）。
const ACK_TIMEOUT: Duration = Duration::from_millis(15_000);
/// `HandleSyn` 拨号超时（C# `CancellationTokenSource(5000)`）。
const DIAL_TIMEOUT: Duration = Duration::from_millis(5_000);
/// `Sending == false` 时的等待间隔（C# `Task.Delay(10)`）。
const WAIT_TICK: Duration = Duration::from_millis(10);
/// C# `HandlePsh` 的载荷偏移（**硬编码 40**，照抄）。
const PAYLOAD_OFFSET: usize = 40;

/// 把「读包」帧（44 字节头 + 载荷）发给对端隧道
/// （C# `ILinkerSrcProxyCallback.Callback(LinkerSrcProxyReadPacket)`）。返回是否投递成功。
pub type SrcSendFn = Arc<dyn Fn(i32, Vec<u8>) -> bool + Send + Sync>;
/// 对端是否支持源代理：支持 → 返回其连接 `HashCode`；否则 0
/// （C# `ILinkerSrcProxyCallback.Callback(uint ip)` = `TuntapProxy.TestIp`）。
pub type SrcTestIpFn = Arc<dyn Fn(u32) -> i32 + Send + Sync>;

/// 单条连接的 I/O 控制块（`Sender` 的载荷通道 + 关闭信号）。
struct ConnCtl {
    /// `write()` 里 `HandlePsh` 的载荷 → `Sender` 任务（C# `ConnectionState.Pipe` 的写入端）
    payload_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// `HandleRst` / `shutdown` 时丢掉它 → `run_conn` 的 `select!` 立刻收尾
    _close: Option<oneshot::Sender<()>>,
}

/// 进程内单调毫秒（C# `Environment.TickCount64` 的用法：只比差值）。
fn now_ms() -> u64 {
    static START: Mutex<Option<Instant>> = Mutex::new(None);
    let mut g = START.lock().unwrap();
    let s = *g.get_or_insert_with(Instant::now);
    s.elapsed().as_millis() as u64
}

/// C# `NetworkHelper.ApplyNewPort()`：bind 一个 UDP `0.0.0.0:0` 取端口号后关掉。
fn apply_new_port() -> u16 {
    match UdpSocket::bind(("0.0.0.0", 0)) {
        Ok(s) => s.local_addr().map(|a| a.port()).unwrap_or(0),
        Err(e) => {
            log::warn!("源代理取新端口失败（UDP bind 0.0.0.0:0）: {e}");
            0
        }
    }
}

fn ipv4_of(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(v) => v,
        // C# `(socket.RemoteEndPoint as IPEndPoint).Address.MapToIPv4()`
        IpAddr::V6(v) => v.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
    }
}

/// C# `LinkerSrcProxy` 的 socket 层。
pub struct SrcProxy {
    core: Mutex<LinkerSrcProxy>,
    conns: Mutex<HashMap<SrcNatKey, ConnCtl>>,
    accept_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    running: AtomicBool,
    proxy_port: AtomicU16,
    send: Mutex<Option<SrcSendFn>>,
    test_ip: Mutex<Option<SrcTestIpFn>>,
}

impl SrcProxy {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Mutex::new(LinkerSrcProxy::new()),
            conns: Mutex::new(HashMap::new()),
            accept_task: Mutex::new(None),
            running: AtomicBool::new(false),
            proxy_port: AtomicU16::new(0),
            send: Mutex::new(None),
            test_ip: Mutex::new(None),
        })
    }

    /// 注入两个回调（`set_host` 时调用一次即可）。
    pub fn set_callbacks(&self, send: SrcSendFn, test_ip: SrcTestIpFn) {
        *self.send.lock().unwrap() = Some(send);
        *self.test_ip.lock().unwrap() = Some(test_ip);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port.load(Ordering::Relaxed)
    }

    /// 当前连接数（诊断用）。
    pub fn connection_len(&self) -> usize {
        self.core.lock().unwrap().connection_len()
    }

    /// 当前映射数（诊断用）。
    pub fn src_cache_len(&self) -> usize {
        self.core.lock().unwrap().src_cache_len()
    }

    /// C# `Setup(srcAddr, prefixLength, callback, ref error)`：关旧监听 → bind `0.0.0.0:0` + listen →
    /// 记 `proxySrc`/`tunIp`/`proxyPort` → 起 accept 循环。
    pub async fn setup(self: &Arc<Self>, tun_ip: Ipv4Addr, prefix_len: u8) -> bool {
        self.shutdown();
        let listener = match TcpListener::bind(SocketAddr::from(([0u8, 0, 0, 0], 0))).await {
            Ok(l) => l,
            Err(e) => {
                log::warn!("源代理监听失败（TCP bind 0.0.0.0:0）: {e}");
                return false;
            }
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => {
                log::warn!("源代理取监听端口失败: {e}");
                return false;
            }
        };
        if !self.core.lock().unwrap().setup(tun_ip, prefix_len, port) {
            return false;
        }
        self.proxy_port.store(port, Ordering::Relaxed);
        self.running.store(true, Ordering::Relaxed);
        let this = Arc::clone(self);
        let handle = tokio::spawn(async move { accept_loop(this, listener).await });
        *self.accept_task.lock().unwrap() = Some(handle);
        log::info!(
            "源代理已启动：tunIp={tun_ip}/{prefix_len}，监听端口 {port}"
        );
        true
    }

    /// C# `Shutdown()`：关监听、断开所有连接、清两张表。
    pub fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.accept_task.lock().unwrap().take() {
            h.abort();
        }
        // 丢掉 close → 各连接任务收尾退出
        let conns = std::mem::take(&mut *self.conns.lock().unwrap());
        drop(conns);
        self.core.lock().unwrap().shutdown();
        self.proxy_port.store(0, Ordering::Relaxed);
    }

    /// C# `Read(packet)`：**读网卡**时调用。返回 `true` = 不处理（C# 注释「往下走」）；`false` = 已改写。
    pub fn read(&self, packet: &mut [u8]) -> bool {
        if !self.is_running() {
            return true;
        }
        let test = self.test_ip.lock().unwrap().clone();
        let mut hc = move |ip: u32| match &test {
            Some(f) => f(ip),
            None => 0,
        };
        let mut np = apply_new_port as fn() -> u16;
        let mut core = self.core.lock().unwrap();
        core.read(packet, now_ms(), &mut np, &mut hc)
    }

    /// C# `WriteAsync(packet, originDstIp)`：**写网卡前**调用。返回 `true` = 已消费（钩子 `(None, None)`）。
    pub fn write(self: &Arc<Self>, packet: &[u8], origin_dst_ip: u32) -> bool {
        let test = self.test_ip.lock().unwrap().clone();
        let mut hc = move |ip: u32| match &test {
            Some(f) => f(ip),
            None => 0,
        };
        let (consumed, action) = {
            let mut core = self.core.lock().unwrap();
            core.write(packet, origin_dst_ip, &mut hc)
        };
        match action {
            SrcWriteAction::None | SrcWriteAction::Acked { .. } => {}
            SrcWriteAction::Reset { key } => {
                // C# `HandleRst`：摘连接 + `Disponse()`（关 socket）
                self.conns.lock().unwrap().remove(&key);
            }
            SrcWriteAction::Data { key, need_pause, .. } => {
                let payload = if packet.len() > PAYLOAD_OFFSET {
                    packet[PAYLOAD_OFFSET..].to_vec()
                } else {
                    Vec::new()
                };
                let pushed = match self.conns.lock().unwrap().get(&key) {
                    Some(ctl) => ctl.payload_tx.send(payload).is_ok(),
                    None => false,
                };
                if !pushed {
                    log::debug!("源代理收到 Psh 但连接不在（或无 Sender 任务），丢弃载荷");
                }
                if need_pause {
                    // C# `if (state.NeedPause) await SendWindow(state, 0)`
                    self.send_window(&key, 0);
                }
            }
            SrcWriteAction::Dial { key, syn_ack, .. } => {
                // C# `_ = HandleSyn(key, originDstIp).ConfigureAwait(false)`：异步拨号、不等待
                match tokio::runtime::Handle::try_current() {
                    Ok(h) => {
                        let this = Arc::clone(self);
                        h.spawn(async move { dial_task(this, key, syn_ack).await });
                    }
                    Err(_) => log::warn!("源代理 Dial 需要 tokio 运行时（当前不在异步上下文），跳过拨号"),
                }
            }
        }
        consumed
    }

    /// C# `SendWindow(state, window)`：回一个 `WindowSize = window`、`TotalLength = 0` 的读包；
    /// 同时把 `Receiving` 置成 `window > 0`。
    fn send_window(&self, key: &SrcNatKey, window: u16) {
        let st = {
            let mut core = self.core.lock().unwrap();
            match core.connection_mut(key) {
                Some(c) => {
                    c.receiving = window > 0;
                    Some(*c)
                }
                None => None,
            }
        };
        let Some(st) = st else { return };
        let mut pkt = SrcReadPacket::new();
        pkt.apply_conn(&st);
        pkt.set_flags(SRC_FLAG_PSH);
        pkt.set_window_size(window);
        let _ = self.callback_packet(&mut pkt);
    }

    /// C# `CallbackPacket(packet)`：先按 `HashCode` 发；失败 → 用 `test_ip(DstAddr)` 重测，
    /// `> 0` 就改成新的 `HashCode` 再发一次并返回 `true`。
    fn callback_packet(&self, pkt: &mut SrcReadPacket) -> bool {
        let send = self.send.lock().unwrap().clone();
        let Some(send) = send else { return false };
        if send(pkt.hash_code, pkt.as_bytes().to_vec()) {
            return true;
        }
        let hc = match self.test_ip.lock().unwrap().clone() {
            Some(f) => f(pkt.dst_addr()),
            None => 0,
        };
        if hc > 0 {
            pkt.hash_code = hc;
            let _ = send(hc, pkt.as_bytes().to_vec());
            return true;
        }
        false
    }
}

/// accept 循环（C# `AcceptAsync`）：`SrcKey(ToValue(local.Address), remote.Port)` 查 `srcMap`。
async fn accept_loop(this: Arc<SrcProxy>, listener: TcpListener) {
    while this.is_running() {
        let (stream, remote) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::debug!("源代理 accept 失败: {e}");
                if !this.is_running() {
                    break;
                }
                continue;
            }
        };
        let local_ip = match stream.local_addr() {
            Ok(a) => u32::from_be_bytes(ipv4_of(a.ip()).octets()),
            Err(e) => {
                log::debug!("源代理 accept 取本地地址失败: {e}");
                continue;
            }
        };
        let cache = this
            .core
            .lock()
            .unwrap()
            .find_src_cache(local_ip, remote.port());
        let Some(cache) = cache else {
            // C# `if (srcMap.TryGetValue(key, out cache) == false) { source.SafeClose(); continue; }`
            log::debug!(
                "源代理 accept 无映射（local={} / remote 端口 {}）→ 关闭",
                Ipv4Addr::from(local_ip),
                remote.port()
            );
            drop(stream);
            continue;
        };
        let this2 = Arc::clone(&this);
        tokio::spawn(async move { accepted_task(this2, stream, cache).await });
    }
}

/// C# `ConnectAsync(source, cache)`：登记连接 → 发 `Syn` 读包 → 等 `SynAck`（15s）→ 双向。
async fn accepted_task(this: Arc<SrcProxy>, stream: TcpStream, cache: SrcCacheInfo) {
    let key = { this.core.lock().unwrap().add_accepted_connection(&cache) };
    let Some(st) = this.core.lock().unwrap().connection(&key).copied() else {
        return;
    };
    let mut pkt = SrcReadPacket::new();
    pkt.apply_conn(&st);
    pkt.set_flags(SRC_FLAG_SYN);
    let _ = this.callback_packet(&mut pkt);
    if !wait_acked(&this, &key, ACK_TIMEOUT).await {
        log::debug!("源代理（accept 侧）15s 内未收到 SynAck，结束连接");
        finish_conn(&this, &key, &st);
        return;
    }
    run_conn(this, key, stream, st).await;
}

/// 等 `HandleSynAck` 把 `acked` 置位（C# `await state.Tcs.WithTimeout(15000)`）。
async fn wait_acked(this: &Arc<SrcProxy>, key: &SrcNatKey, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if this
            .core
            .lock()
            .unwrap()
            .connection(key)
            .map(|c| c.acked)
            .unwrap_or(false)
        {
            return true;
        }
        if !this.is_running() {
            return false;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(WAIT_TICK).await;
    }
}

/// C# `HandleSyn(key, originDstIp)`：拨号 `(key.dst_ip, key.dst_port)`（5s）→ 发 `SynAck` 读包 → 双向。
async fn dial_task(this: Arc<SrcProxy>, key: SrcNatKey, syn_ack: SrcConnState) {
    let addr = SocketAddr::from((Ipv4Addr::from(key.dst_ip), key.dst_port));
    let stream = match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("源代理拨号 {addr} 失败: {e}");
            finish_conn(&this, &key, &syn_ack);
            return;
        }
        Err(_) => {
            log::debug!("源代理拨号 {addr} 5s 超时");
            finish_conn(&this, &key, &syn_ack);
            return;
        }
    };
    let mut pkt = SrcReadPacket::new();
    pkt.apply_conn(&syn_ack);
    pkt.set_flags(SRC_FLAG_SYN_ACK);
    let _ = this.callback_packet(&mut pkt);
    let st = this
        .core
        .lock()
        .unwrap()
        .connection(&key)
        .copied()
        .unwrap_or(syn_ack);
    run_conn(this, key, stream, st).await;
}

/// 双向转发（C# `Task.WhenAny(Rcver(state, buffer), Sender(state))` + `finally` 收尾）。
async fn run_conn(this: Arc<SrcProxy>, key: SrcNatKey, stream: TcpStream, st: SrcConnState) {
    let (payload_tx, mut payload_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (close_tx, mut close_rx) = oneshot::channel::<()>();
    this.conns.lock().unwrap().insert(
        key,
        ConnCtl {
            payload_tx,
            _close: Some(close_tx),
        },
    );
    let (mut rd, mut wr) = stream.into_split();

    // Rcver：对端 socket → 读包（44 字节头 + 载荷）
    let rcver = {
        let this = Arc::clone(&this);
        async move {
            let mut buf = vec![0u8; 8192];
            loop {
                // C# `Sending == false` 时等（`window == 0` 的停发）
                loop {
                    let sending = this
                        .core
                        .lock()
                        .unwrap()
                        .connection(&key)
                        .map(|c| c.sending)
                        .unwrap_or(false);
                    if sending || !this.is_running() {
                        break;
                    }
                    tokio::time::sleep(WAIT_TICK).await;
                }
                if !this.is_running() {
                    return;
                }
                let n = match rd.read(&mut buf[SRC_READ_HEADER_SIZE..]).await {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(e) => {
                        log::debug!("源代理读对端 socket 失败: {e}");
                        return;
                    }
                };
                let mut pkt = SrcReadPacket::new();
                pkt.apply_conn(&st);
                pkt.set_flags(SRC_FLAG_PSH);
                pkt.set_payload(&buf[SRC_READ_HEADER_SIZE..SRC_READ_HEADER_SIZE + n]);
                if !this.callback_packet(&mut pkt) {
                    // C# `if (await CallbackPacket(state.ReadPacket) == false) break;`
                    return;
                }
            }
        }
    };

    // Sender：`write()` 推进来的载荷 → 对端 socket
    let sender = {
        let this = Arc::clone(&this);
        async move {
            while let Some(data) = payload_rx.recv().await {
                if !this.is_running() {
                    return;
                }
                if let Err(e) = wr.write_all(&data).await {
                    log::debug!("源代理写对端 socket 失败: {e}");
                    return;
                }
                let resume = {
                    let mut core = this.core.lock().unwrap();
                    match core.connection_mut(&key) {
                        Some(c) => {
                            c.add_received(-(data.len() as i64));
                            c.need_resume()
                        }
                        None => false,
                    }
                };
                if resume {
                    // C# `if (state.NeedResume) await SendWindow(state, 1)`
                    this.send_window(&key, 1);
                }
            }
        }
    };

    tokio::select! {
        _ = rcver => {}
        _ = sender => {}
        _ = &mut close_rx => {}
    }

    finish_conn(&this, &key, &st);
}

/// C# `ConnectAsync` / `HandleSyn` 的 `finally`：`connections.TryRemove` → 发 `Rst` 读包
/// （`TotalLength = 0`）→ 释放（这里 `conns` 摘掉即关任务）。
fn finish_conn(this: &Arc<SrcProxy>, key: &SrcNatKey, st: &SrcConnState) {
    this.conns.lock().unwrap().remove(key);
    let removed = this.core.lock().unwrap().remove_connection(key);
    if removed {
        let mut pkt = SrcReadPacket::new();
        pkt.apply_conn(st);
        pkt.set_flags(SRC_FLAG_RST);
        let _ = this.callback_packet(&mut pkt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUN: [u8; 4] = [10, 18, 18, 2];

    fn u(ip: [u8; 4]) -> u32 {
        u32::from_be_bytes(ip)
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        flag: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flag;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        p
    }

    type Sent = Arc<Mutex<Vec<(i32, Vec<u8>)>>>;

    fn dummy_proxy(hash: i32) -> (Arc<SrcProxy>, Sent) {
        let proxy = SrcProxy::new();
        let sent: Sent = Arc::new(Mutex::new(Vec::new()));
        let sent2 = Arc::clone(&sent);
        proxy.set_callbacks(
            Arc::new(move |hc: i32, frame: Vec<u8>| {
                sent2.lock().unwrap().push((hc, frame));
                true
            }),
            Arc::new(move |_ip: u32| hash),
        );
        (proxy, sent)
    }

    #[tokio::test]
    async fn setup_binds_port_and_shutdown_releases_it() {
        let (proxy, _sent) = dummy_proxy(7);
        assert!(!proxy.is_running());
        assert!(proxy.setup(Ipv4Addr::new(10, 18, 18, 2), 24).await);
        assert!(proxy.is_running());
        let port = proxy.proxy_port();
        assert_ne!(port, 0);
        // 端口确实被监听
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        proxy.shutdown();
        assert!(!proxy.is_running());
        assert_eq!(proxy.proxy_port(), 0);
        assert_eq!(proxy.src_cache_len(), 0);
        assert_eq!(proxy.connection_len(), 0);
        // 关掉之后 read 直接放行
        let mut pkt = tcp(TUN, [10, 18, 18, 3], 11111, 5201, SRC_FLAG_SYN, 1, 0, &[]);
        assert!(proxy.read(&mut pkt));
    }

    #[tokio::test]
    async fn read_rewrites_syn_via_socket_layer() {
        let (proxy, _sent) = dummy_proxy(7);
        assert!(proxy.setup(Ipv4Addr::new(10, 18, 18, 2), 24).await);
        let port = proxy.proxy_port();

        let mut syn = tcp(TUN, [10, 18, 18, 3], 11111, 5201, SRC_FLAG_SYN, 1, 0, &[]);
        assert!(!proxy.read(&mut syn));
        // 源改成 proxySrc（10.18.18.0）+ 随机新端口，目的改成 tunIp:proxyPort
        assert_eq!(&syn[12..16], &[10, 18, 18, 0]);
        assert_eq!(&syn[16..20], &TUN);
        assert_eq!(&syn[22..24], &port.to_be_bytes());
        let new_port = u16::from_be_bytes([syn[20], syn[21]]);
        assert_ne!(new_port, 0);
        assert_eq!(proxy.src_cache_len(), 1);

        // 回调给 0（对端不支持）→ 放行
        let (p2, _s2) = dummy_proxy(0);
        assert!(p2.setup(Ipv4Addr::new(10, 18, 18, 2), 24).await);
        let mut syn2 = tcp(TUN, [10, 18, 18, 3], 11112, 5201, SRC_FLAG_SYN, 1, 0, &[]);
        assert!(p2.read(&mut syn2));
        proxy.shutdown();
        p2.shutdown();
    }

    /// 端到端：本机 `write` 收到对端发来的 SYN（seq=ack=0）→ `HandleSyn` 拨号到真实本地 listener →
    /// 发 `SynAck` 读包 → 对端写数据（模拟 socket 收到）→ rcver 发出 `Psh` 读包 →
    /// 反向 `write(PSH)` 推进载荷 → `Sender` 写到 socket。
    #[tokio::test]
    async fn dial_syn_ack_and_bidirectional_forward() {
        // 被测的「对端服务」：127.0.0.1:0
        let server = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let sport = server.local_addr().unwrap().port();

        let (proxy, sent) = dummy_proxy(7);
        assert!(proxy.setup(Ipv4Addr::new(10, 18, 18, 2), 24).await);

        // 1) 造一个「从对端来的」SYN：src=tunIp:11111 → dst=127.0.0.1:sport（seq=0/ack=0）
        let syn = tcp(TUN, [127, 0, 0, 1], 11111, sport, SRC_FLAG_SYN, 0, 0, &[]);
        let consumed = proxy.write(&syn, u([10, 18, 18, 9]));
        assert!(!consumed, "next == true 的 SYN 要继续往下");
        assert_eq!(proxy.connection_len(), 1);

        // 2) 对端服务 accept（说明 HandleSyn 拨号成功）
        let (server_sock, _) = tokio::time::timeout(Duration::from_secs(3), server.accept())
            .await
            .expect("dial_task 应在 5s 内拨号")
            .unwrap();

        // 3) 等 SynAck 读包发出来（44 字节头，TotalLength=0）
        let syn_ack = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some((hc, f)) = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(_, f)| f[4 + 20 + 13] == SRC_FLAG_SYN_ACK)
                    .cloned()
                {
                    return (hc, f);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("应发出 SynAck 读包");
        assert_eq!(syn_ack.0, 7, "HashCode = test_ip(srcIp)");
        assert_eq!(syn_ack.1.len(), SRC_READ_HEADER_SIZE);
        assert_eq!(&syn_ack.1[0..2], &42u16.to_be_bytes());
        assert_eq!(&syn_ack.1[4 + 12..4 + 16], &u([10, 18, 18, 9]).to_be_bytes()); // originDstIp
        assert_eq!(&syn_ack.1[4 + 16..4 + 20], &u(TUN).to_be_bytes()); // key.SrcIp
        assert_eq!(&syn_ack.1[4 + 20..4 + 20 + 2], &sport.to_be_bytes());
        assert_eq!(&syn_ack.1[4 + 20 + 2..4 + 20 + 4], &11111u16.to_be_bytes());

        // 4) 对端服务写数据 → rcver 发 Psh 读包
        let mut server_sock = server_sock;
        server_sock.write_all(b"from-peer").await.unwrap();
        let psh = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some((_, f)) = sent
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(_, f)| f.len() > SRC_READ_HEADER_SIZE && f[4 + 20 + 13] == SRC_FLAG_PSH)
                    .cloned()
                {
                    return f;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("应发出带载荷的 Psh 读包");
        assert_eq!(&psh[SRC_READ_HEADER_SIZE..], b"from-peer");
        // 前缀 / IP 总长 = 载荷 + 基线
        let n = b"from-peer".len();
        assert_eq!(&psh[0..2], &((42u16) + n as u16).to_be_bytes());
        assert_eq!(&psh[6..8], &((40u16) + n as u16).to_be_bytes());

        // 5) 反向：write(PSH) 推进载荷 → Sender 写到 socket
        let psh_in = tcp([127, 0, 0, 1], TUN, sport, 11111, SRC_FLAG_PSH, 0, 0, b"to-peer");
        assert!(!proxy.write(&psh_in, 0));
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(3), server_sock.read(&mut buf))
            .await
            .expect("对端服务应收到字节")
            .unwrap();
        assert_eq!(&buf[..n], b"to-peer");

        // 6) RST → 摘连接 + 关闭任务
        let rst = tcp([127, 0, 0, 1], TUN, sport, 11111, SRC_FLAG_RST, 0, 0, &[]);
        assert!(!proxy.write(&rst, 0));
        assert_eq!(proxy.connection_len(), 0);
        proxy.shutdown();
    }
}
