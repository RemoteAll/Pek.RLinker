//! 端口映射传输（C# `linker.tunnel\transport\TransportUdpPortMap.cs`）。
//!
//! 场景：本机在网关上做了固定端口映射（`TunnelUpnpTransfer.SetMap` / 用户手配 `PortMapLan/PortMapWan`），
//! 对端直接来连这个固定端口。
//!
//! | 环节 | C# | 这里 |
//! |---|---|---|
//! | 监听 | `Listen(localPort)`：双栈 UDP 绑该端口，`ReceiveAsync` 循环 | [`UdpPortMap::listen`] |
//! | 握手包 | 发送方 `GET /snltty/tcp/index.html …` + `Cookie: {本地机ID}-{flowId}` | [`auth_str`] |
//! | 握手应答 | `HTTP/1.1 200 OK … Cookie: {同一个 key} … OK` | [`end_str`] |
//! | 配对 | 监听方 `distDic`（`WaitConnect` 登记的 `key`）→ 取出等待者 | [`UdpPortMap::wait_connect`] |
//! | 建连 | 两端各建一条 `TunnelConnectionUdp`（`TransportName = "UdpPortMap"`） | [`UdpPortMap::connect_forward`] / `wait_connect` |
//! | 清理 | `CleanTask` 每 30s：`Connection == null 且 15s 没动` 或 `Connection 已断` 的摘掉 | [`UdpPortMap::cleanup`] |
//!
//! 注意（与 P2P NAT 的差别）：服务端**多条连接共用一个监听 socket** —— 数据报由监听任务按对端解复用，
//! 再经 channel 喂给对应连接（C# `TunnelConnectionUdp{ Receive = false }` + transport 的 `ProcessWrite`；
//! 这里用 [`crate::connection::UdpRecv::Inbox`]）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::model::TunnelTransportInfo;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};

use crate::connection::{start_stream, start_udp, start_udp_recv, TunnelConn, UdpMode, UdpRecv};

/// C# `TransportUdpPortMap.Name`。
pub const UDP_PORTMAP_NAME: &str = "UdpPortMap";
/// C# `startBytes`：握手包前缀（`GET /snltty/tcp/index.html`）。
const START_BYTES: &[u8] = b"GET /snltty/tcp/index.html";
/// C# `cookieBytes`：`Cookie: `。
const COOKIE_BYTES: &[u8] = b"Cookie: ";
/// C# `WaitConnect` 的超时（`tcs.WithTimeout(5000)`）。
pub const WAIT_TIMEOUT: Duration = Duration::from_millis(5000);
/// C# `ConnectForward` 里每个候选端点的回包等待（`CancellationTokenSource(500)`）。
pub const FORWARD_REPLY_TIMEOUT: Duration = Duration::from_millis(500);
/// C# `CleanTask` 的周期（30000ms）。
pub const CLEAN_INTERVAL: Duration = Duration::from_secs(30);
/// C# `CleanTask` 里「`Connection == null` 且 15s 没动」的阈值。
pub const UNBOUND_TTL_MS: i64 = 15_000;

/// C# `authStr`：发起方的握手请求（`Cookie: {key}`）。
pub fn auth_str(key: &str) -> String {
    format!(
        "GET /snltty/tcp/index.html HTTP/1.1\r\nHost: www.snltty.com\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nCookie: {key}\r\n\r\n"
    )
}

/// C# `endStr`：监听方的握手应答（`Cookie: {key}` + 正文 `OK`）。
pub fn end_str(key: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nContent-Type: text/html\r\nCookie: {key}\r\n\r\nOK"
    )
}

/// C# `TransportUdpPortMap.GetKey`：取 `Cookie: ` 之后到 `\r\n` 之前的那段（找不到 → 空串）。
pub fn get_key(packet: &[u8]) -> String {
    let Some(pos) = find_sub(packet, COOKIE_BYTES) else {
        return String::new();
    };
    let rest = &packet[pos + COOKIE_BYTES.len()..];
    let end = find_sub(rest, b"\r\n").unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).to_string()
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 一条已登记的对端会话（C# `ConnectionCacheInfo`）。
struct ConnSlot {
    /// 入站队列：监听任务把该对端的数据报塞进来 → `UdpRecv::Inbox`
    tx: mpsc::Sender<Vec<u8>>,
    last_ticks: i64,
    /// C# `Connection != null`（已经交给 `WaitConnect` 建好连接）
    bound: bool,
}

/// 握手后交给 `WaitConnect` 的东西。
struct Handshake {
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    inbox: mpsc::Receiver<Vec<u8>>,
}

/// C# `TransportUdpPortMap` 的状态机（监听 socket + `distDic` + `connectionsDic`）。
pub struct UdpPortMap {
    /// 当前监听（`(端口, socket)`）；C# `socket` 字段
    socket: AsyncMutex<Option<(u16, Arc<UdpSocket>)>>,
    running: Arc<AtomicBool>,
    /// C# `distDic`：`key = "{Remote.MachineId}-{FlowId}"` → 等待中的 `WaitConnect`
    dist: Mutex<HashMap<String, oneshot::Sender<Handshake>>>,
    /// C# `connectionsDic`：对端地址 → 会话
    conns: Mutex<HashMap<SocketAddr, ConnSlot>>,
}

impl Default for UdpPortMap {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpPortMap {
    pub fn new() -> Self {
        Self {
            socket: AsyncMutex::new(None),
            running: Arc::new(AtomicBool::new(false)),
            dist: Mutex::new(HashMap::new()),
            conns: Mutex::new(HashMap::new()),
        }
    }

    /// C# `Listen(localPort)`：双栈 UDP 绑该端口并起收包循环。
    ///
    /// 与 C# 一样：端口 0 → 什么都不做；同一个端口已经在监听 → 直接返回；换端口则先关旧的再绑。
    pub async fn listen(self: &Arc<Self>, local_port: u16) {
        if local_port == 0 {
            return;
        }
        {
            let g = self.socket.lock().await;
            if let Some((p, _)) = g.as_ref() {
                if *p == local_port {
                    log::debug!("{UDP_PORTMAP_NAME} UDP {local_port} 已在监听，跳过");
                    return;
                }
            }
        }
        // C# `socket?.SafeClose()`（旧监听让位）
        self.running.store(false, Ordering::Relaxed);
        *self.socket.lock().await = None;

        let sock = match crate::net::bind_udp_dual(local_port) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::warn!("{UDP_PORTMAP_NAME} 监听 UDP {local_port} 失败：{e}");
                return;
            }
        };
        self.start_listening(local_port, sock).await;
    }

    /// 用一个**已经绑好**的 socket 起收包循环（`bind_udp_dual_exclusive` 挑好端口之后用）。
    pub async fn listen_on(self: &Arc<Self>, local_port: u16, sock: UdpSocket) {
        if let Some((_, h)) = self.socket.lock().await.take() {
            let _ = h;
            self.running.store(false, Ordering::Relaxed);
        }
        self.start_listening(local_port, Arc::new(sock)).await;
    }

    /// 记下监听 socket 并起收包任务。
    async fn start_listening(self: &Arc<Self>, local_port: u16, sock: Arc<UdpSocket>) {
        self.running.store(true, Ordering::Relaxed);
        *self.socket.lock().await = Some((local_port, sock.clone()));
        log::info!("{UDP_PORTMAP_NAME} 监听 UDP {local_port}");
        let me = self.clone();
        tokio::spawn(async move { me.receive_loop(sock).await });
    }

    /// 停止监听（关 socket，清空会话表）。
    pub async fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        *self.socket.lock().await = None;
        self.dist.lock().unwrap().clear();
        self.conns.lock().unwrap().clear();
    }

    /// C# `ReceiveAsync`：收包循环 —— 握手包按 Cookie 配对，其它包按对端转发给对应连接的入站队列。
    async fn receive_loop(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            if !self.running.load(Ordering::Relaxed) {
                return;
            }
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("{UDP_PORTMAP_NAME} 监听 socket 收包结束：{e}");
                    return;
                }
            };
            let from = crate::net::normalize_addr(from);
            if n == 0 {
                // C#：`ReceivedBytes == 0` → `await Task.Delay(1000)` 再继续
                tokio::time::sleep(Duration::from_millis(1000)).await;
                continue;
            }
            let pkt = &buf[..n];
            if pkt.len() > START_BYTES.len() && pkt.starts_with(START_BYTES) {
                // ---- 握手包 ----
                if self.conns.lock().unwrap().contains_key(&from) {
                    log::debug!("{UDP_PORTMAP_NAME} {from} 已在连接表里，握手包忽略");
                    continue;
                }
                let key = get_key(pkt);
                let waiter = self.dist.lock().unwrap().remove(&key);
                let Some(tx) = waiter else {
                    log::debug!("{UDP_PORTMAP_NAME} 握手 key={key:?}（来自 {from}）没有等待者，忽略");
                    continue;
                };
                let (dtx, drx) = mpsc::channel::<Vec<u8>>(256);
                self.conns.lock().unwrap().insert(
                    from,
                    ConnSlot {
                        tx: dtx,
                        last_ticks: now_ms(),
                        bound: true,
                    },
                );
                log::debug!("{UDP_PORTMAP_NAME} 握手匹配：key={key} 来自 {from}，回应答");
                let end = end_str(&key);
                // 双栈 socket 发 v4 地址要映成 v4-mapped v6（否则 send_to 报无效参数）
                let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, from);
                match sock.send_to(end.as_bytes(), dest).await {
                    Ok(n) => log::debug!("{UDP_PORTMAP_NAME} 已回握手应答给 {dest}（{n} 字节）"),
                    Err(e) => log::warn!("{UDP_PORTMAP_NAME} 回握手应答给 {from} 失败：{e}"),
                }
                let _ = tx.send(Handshake {
                    socket: sock.clone(),
                    remote: from,
                    inbox: drx,
                });
            } else {
                // ---- 数据包：按对端投给对应连接 ----
                let tx = self.conns.lock().unwrap().get(&from).map(|s| s.tx.clone());
                let Some(tx) = tx else {
                    log::debug!("{UDP_PORTMAP_NAME} 收到未知对端 {from} 的 {} 字节，丢弃", n);
                    continue;
                };
                if tx.send(pkt.to_vec()).await.is_err() {
                    // 对端连接已断 → 摘掉（C# `ProcessWrite` 返回 false → TryRemove）
                    self.conns.lock().unwrap().remove(&from);
                }
            }
        }
    }

    /// C# `WaitConnect(tunnelTransportInfo)`：登记 `distDic[key]` 等对方来连（5s 超时），
    /// 拿到 (socket, remote, inbox) 后建一条 `UdpPortMap` 的 UDP 隧道连接。
    #[allow(clippy::too_many_arguments)]
    pub async fn wait_connect(
        &self,
        remote_machine_id: &str,
        flow_id: u32,
        transaction_id: &str,
        ssl: bool,
        password: String,
        mode: UdpMode,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let key = format!("{remote_machine_id}-{flow_id}");
        let (tx, rx) = oneshot::channel::<Handshake>();
        self.dist.lock().unwrap().insert(key.clone(), tx);
        let res = tokio::time::timeout(WAIT_TIMEOUT, rx).await;
        // C#：`finally { distDic.TryRemove(key, out _); }`
        self.dist.lock().unwrap().remove(&key);
        let hs = match res {
            Ok(Ok(hs)) => hs,
            Ok(Err(_)) => {
                log::warn!("{UDP_PORTMAP_NAME} WaitConnect：key={key} 的等待通道被丢（{WAIT_TIMEOUT:?}）");
                return None;
            }
            Err(_) => {
                log::warn!(
                    "{UDP_PORTMAP_NAME} WaitConnect 超时（{WAIT_TIMEOUT:?}，key={key}，对端 {remote_machine_id} 没来连）"
                );
                return None;
            }
        };
        let (conn, out_rx) = start_udp_recv(
            hs.socket,
            hs.remote,
            remote_machine_id.to_string(),
            transaction_id.to_string(),
            UDP_PORTMAP_NAME.to_string(),
            ssl,
            Some(password),
            mode,
            UdpRecv::Inbox(hs.inbox),
        )
        .await;
        Some((conn, out_rx))
    }

    /// C# `ConnectForward(tunnelTransportInfo)`：对每个候选（`RemoteEndPoints` 的地址 + `Remote.PortMapWan`）
    /// 发握手包 → 500ms 内等 `Cookie` 对得上 key 的应答 → 成立即建 UDP 隧道连接。
    pub async fn connect_forward(
        &self,
        info: &TunnelTransportInfo,
        local_machine_id: &str,
        ssl: bool,
        mode: UdpMode,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let wan = info.remote.port_map_wan;
        if wan <= 0 || wan > u16::MAX as i32 {
            log::warn!(
                "{UDP_PORTMAP_NAME} ConnectForward：对端 {}({}) 没配端口映射（PortMapWan={wan}），无法连",
                info.remote.machine_name,
                info.remote.machine_id
            );
            return None;
        }
        let wan = wan as u16;
        let mut ips: Vec<std::net::IpAddr> = Vec::new();
        for ep in &info.remote_endpoints {
            let ip = ep.ip();
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        {
            let ip = info.remote.remote.ip();
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        let key = format!("{local_machine_id}-{}", info.flow_id);
        let auth = auth_str(&key);
        let local_port = info.local.local.port();
        for ip in ips {
            let ep = SocketAddr::new(ip, wan);
            let sock = match crate::net::bind_udp_dual(local_port) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::warn!("{UDP_PORTMAP_NAME} ConnectForward 绑本地 UDP {local_port} 失败：{e}");
                    continue;
                }
            };
            let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, ep);
            log::debug!(
                "{UDP_PORTMAP_NAME} ConnectForward 候选 {ep}：发握手（本地端口 {local_port}，key={key}，socket={}）",
                sock.local_addr().map(|a| a.to_string()).unwrap_or_default()
            );
            if let Err(e) = sock.send_to(auth.as_bytes(), dest).await {
                log::debug!("{UDP_PORTMAP_NAME} 握手包发往 {ep} 失败：{e}");
                continue;
            }
            let mut buf = [0u8; 1024];
            match tokio::time::timeout(FORWARD_REPLY_TIMEOUT, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    let got_key = get_key(&buf[..n]);
                    if got_key != key {
                        log::debug!(
                            "{UDP_PORTMAP_NAME} {ep} 回的 Cookie 对不上（期望 {key}，收到 {got_key:?}），换下一个候选"
                        );
                        continue;
                    }
                    let from = crate::net::normalize_addr(from);
                    let (conn, rx) = start_udp(
                        sock,
                        from,
                        info.remote.machine_id.clone(),
                        info.transaction_id.clone(),
                        UDP_PORTMAP_NAME.to_string(),
                        ssl,
                        Some(info.remote.machine_id.clone()),
                        mode,
                    )
                    .await;
                    log::info!(
                        "{UDP_PORTMAP_NAME} 握手成功：{local_machine_id} → {ep}（对端 {}，通道 {}）",
                        info.remote.machine_id,
                        info.transaction_id
                    );
                    return Some((conn, rx));
                }
                Ok(Err(e)) => {
                    log::debug!("{UDP_PORTMAP_NAME} 等 {ep} 握手应答收包失败：{e}");
                }
                Err(_) => {
                    log::debug!(
                        "{UDP_PORTMAP_NAME} 等 {ep} 握手应答超时（{FORWARD_REPLY_TIMEOUT:?}）"
                    );
                }
            }
        }
        None
    }

    /// C# `CleanTask`：摘掉「没绑连接且 15s 没动」与「绑了连接但发送端已关」的会话。
    pub fn cleanup(&self) {
        let now = now_ms();
        let mut g = self.conns.lock().unwrap();
        g.retain(|addr, slot| {
            let drop_it =
                (!slot.bound && now - slot.last_ticks > UNBOUND_TTL_MS) || slot.tx.is_closed();
            if drop_it {
                log::debug!("{UDP_PORTMAP_NAME} 清理会话 {addr}（bound={}）", slot.bound);
            }
            !drop_it
        });
    }

    /// 当前监听端口（测试/日志用）。
    pub async fn listening_port(&self) -> Option<u16> {
        self.socket.lock().await.as_ref().map(|(p, _)| *p)
    }
}

// ---------------------------------------------------------------------------
// TcpPortMap（C# `TransportTcpPortMap.cs`）
// ---------------------------------------------------------------------------

/// C# `TransportTcpPortMap.Name`。
pub const TCP_PORTMAP_NAME: &str = "TcpPortMap";
/// C# `TransportTcpPortMap.Listen`：accept 之后读握手包的 3000ms 超时。
const TCP_ACCEPT_READ_TIMEOUT: Duration = Duration::from_millis(3000);
/// C# `TransportTcpPortMap.WaitConnect` 的 TLS 服务端握手超时（`new CancellationTokenSource(5000)`）。
/// 偏差：C# `ConnectForward` 用**同一个 500ms** cts 覆盖 connect + auth + receive + TLS 客户端握手；
/// 这里 TLS 单独给 5s（debug 构建下 `rcgen` 现生成自签证书就可能超过 500ms）。
const TCP_TLS_TIMEOUT: Duration = Duration::from_millis(5000);

/// C# `TransportTcpPortMap`（`Order = 2`）：握手串与 [`UdpPortMap`] 完全相同（`authStr`/`endStr`/`GetKey`），
/// 只是走 TCP；`SSL` 时两端各做一次 TLS（`SslStream`），此后隧道里**不再叠包级 GCM**
/// （C# `TunnelConnectionTcp` 没有 `Crypto` 字段，与 UDP 不同）。
pub struct TcpPortMap {
    /// 当前监听（`(端口, accept 任务句柄)`）；C# `Socket socket` 字段
    listener: AsyncMutex<Option<(u16, tokio::task::AbortHandle)>>,
    /// C# `distDic`：`key = "{MachineId}-{FlowId}"` → 等握手的 `WaitConnect`
    dist: Mutex<HashMap<String, oneshot::Sender<TcpStream>>>,
}

impl Default for TcpPortMap {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpPortMap {
    pub fn new() -> Self {
        Self {
            listener: AsyncMutex::new(None),
            dist: Mutex::new(HashMap::new()),
        }
    }

    /// C# `Listen(localPort)`：双栈 TCP 绑该端口并起 accept 循环。
    /// 与 C# 一样：端口 0 → 什么都不做；同端口已在监听 → 直接返回；换端口则先停旧的再绑。
    pub async fn listen(self: &Arc<Self>, local_port: u16) {
        if local_port == 0 {
            return;
        }
        {
            let g = self.listener.lock().await;
            if let Some((p, _)) = g.as_ref() {
                if *p == local_port {
                    log::debug!("{TCP_PORTMAP_NAME} TCP {local_port} 已在监听，跳过");
                    return;
                }
            }
        }
        if let Some((_, h)) = self.listener.lock().await.take() {
            h.abort();
        }
        let std_listener = match crate::net::bind_tcp_dual(local_port) {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{TCP_PORTMAP_NAME} 监听 TCP {local_port} 失败：{e}");
                return;
            }
        };
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{TCP_PORTMAP_NAME} 监听 TCP {local_port} 失败（转 tokio listener）：{e}");
                return;
            }
        };
        self.start_listening(local_port, listener).await;
    }

    /// 用一个**已经绑好**的 listener 起 accept 循环（`bind_tcp_dual_exclusive` 挑好端口之后用）。
    pub async fn listen_on(self: &Arc<Self>, local_port: u16, std_listener: std::net::TcpListener) {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{TCP_PORTMAP_NAME} 监听 TCP {local_port} 失败（转 tokio listener）：{e}");
                return;
            }
        };
        if let Some((_, h)) = self.listener.lock().await.take() {
            h.abort();
        }
        self.start_listening(local_port, listener).await;
    }

    /// 记下 listener 并起 accept 任务。
    async fn start_listening(self: &Arc<Self>, local_port: u16, listener: TcpListener) {
        log::info!("{TCP_PORTMAP_NAME} 监听 TCP {local_port}");
        let me = self.clone();
        let handle = tokio::spawn(async move { me.accept_loop(listener).await }).abort_handle();
        *self.listener.lock().await = Some((local_port, handle));
    }

    /// 停止监听并清空等待表。
    pub async fn stop(&self) {
        if let Some((_, h)) = self.listener.lock().await.take() {
            h.abort();
        }
        self.dist.lock().unwrap().clear();
    }

    /// 当前监听端口（测试/日志用）。
    pub async fn listening_port(&self) -> Option<u16> {
        self.listener.lock().await.as_ref().map(|(p, _)| *p)
    }

    /// C# `Listen` 里的 accept 循环（每条连接一个任务，互不阻塞）。
    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (stream, from) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("{TCP_PORTMAP_NAME} accept 结束：{e}");
                    return;
                }
            };
            let me = self.clone();
            tokio::spawn(async move { me.handle_conn(stream, from).await });
        }
    }

    /// 每条连接：3s 内读首包 → 取 `Cookie:` 里的 key → 有等待者就回 `endStr` 并把连接交出去，否则关掉。
    async fn handle_conn(&self, mut stream: TcpStream, from: SocketAddr) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 1024];
        let n = match tokio::time::timeout(TCP_ACCEPT_READ_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            Ok(Ok(_)) => {
                log::debug!("{TCP_PORTMAP_NAME} {from} 没发握手包就关了");
                return;
            }
            Ok(Err(e)) => {
                log::debug!("{TCP_PORTMAP_NAME} 读 {from} 的握手包失败：{e}");
                return;
            }
            Err(_) => {
                log::debug!(
                    "{TCP_PORTMAP_NAME} 等 {from} 的握手包超时（{TCP_ACCEPT_READ_TIMEOUT:?}）"
                );
                return;
            }
        };
        let key = get_key(&buf[..n]);
        let waiter = self.dist.lock().unwrap().remove(&key);
        let Some(tx) = waiter else {
            log::debug!("{TCP_PORTMAP_NAME} 握手 key={key:?}（来自 {from}）没有等待者，关闭连接");
            return;
        };
        let end = end_str(&key);
        if let Err(e) = stream.write_all(end.as_bytes()).await {
            log::warn!("{TCP_PORTMAP_NAME} 回握手应答给 {from} 失败：{e}");
            return;
        }
        let _ = tx.send(stream);
    }

    /// C# `WaitConnect`：登记 `distDic[key]` 等对方来连（5s）→ `SSL` 时当 TLS 服务端（5s）→ `start_stream`。
    pub async fn wait_connect(
        &self,
        remote_machine_id: &str,
        flow_id: u32,
        transaction_id: &str,
        ssl: bool,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let key = format!("{remote_machine_id}-{flow_id}");
        let (tx, rx) = oneshot::channel::<TcpStream>();
        self.dist.lock().unwrap().insert(key.clone(), tx);
        let res = tokio::time::timeout(WAIT_TIMEOUT, rx).await;
        // C#：`finally { distDic.TryRemove(key, out _); }`
        self.dist.lock().unwrap().remove(&key);
        let stream = match res {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => {
                log::warn!("{TCP_PORTMAP_NAME} WaitConnect：key={key} 的等待通道被丢（{WAIT_TIMEOUT:?}）");
                return None;
            }
            Err(_) => {
                log::warn!(
                    "{TCP_PORTMAP_NAME} WaitConnect 超时（{WAIT_TIMEOUT:?}，key={key}，对端 {remote_machine_id} 没来连）"
                );
                return None;
            }
        };
        let peer = stream.peer_addr().unwrap_or("0.0.0.0:0".parse().unwrap());
        let _ = stream.set_nodelay(true);
        if ssl {
            let acceptor = match crate::tls::acceptor() {
                Ok(a) => a,
                Err(e) => {
                    log::warn!("{TCP_PORTMAP_NAME} 建 TLS 服务端配置失败：{e}");
                    return None;
                }
            };
            match tokio::time::timeout(TCP_TLS_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    // `ssl` 传 true、`password` 传 None：只打 conn.ssl 标记，**不叠包级 GCM**（C# 同）
                    let (conn, out_rx) = start_stream(
                        tls,
                        peer,
                        remote_machine_id.to_string(),
                        transaction_id.to_string(),
                        TCP_PORTMAP_NAME.to_string(),
                        true,
                        None,
                    )
                    .await;
                    return Some((conn, out_rx));
                }
                Ok(Err(e)) => {
                    log::warn!("{TCP_PORTMAP_NAME} TLS 服务端握手失败（{peer}）：{e}");
                    return None;
                }
                Err(_) => {
                    log::warn!("{TCP_PORTMAP_NAME} TLS 服务端握手超时（{TCP_TLS_TIMEOUT:?}，{peer}）");
                    return None;
                }
            }
        }
        let (conn, out_rx) = start_stream(
            stream,
            peer,
            remote_machine_id.to_string(),
            transaction_id.to_string(),
            TCP_PORTMAP_NAME.to_string(),
            false,
            None,
        )
        .await;
        Some((conn, out_rx))
    }

    /// C# `ConnectForward`：逐候选（`RemoteEndPoints` 地址去重 + `Remote.PortMapWan`）→ 500ms 内
    /// 连上 + 发 `authStr` + 读应答（`Cookie` 对得上 key）→ `SSL` 时当 TLS 客户端 → `start_stream`。
    pub async fn connect_forward(
        &self,
        info: &TunnelTransportInfo,
        local_machine_id: &str,
        ssl: bool,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let wan = info.remote.port_map_wan;
        if wan <= 0 || wan > u16::MAX as i32 {
            log::warn!(
                "{TCP_PORTMAP_NAME} ConnectForward：对端 {}({}) 没配端口映射（PortMapWan={wan}），无法连",
                info.remote.machine_name,
                info.remote.machine_id
            );
            return None;
        }
        let wan = wan as u16;
        let mut ips: Vec<std::net::IpAddr> = Vec::new();
        for ep in &info.remote_endpoints {
            let ip = ep.ip();
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        {
            let ip = info.remote.remote.ip();
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        let key = format!("{local_machine_id}-{}", info.flow_id);
        let auth = auth_str(&key);
        let local_port = info.local.local.port();
        for ip in ips {
            let ep = SocketAddr::new(ip, wan);
            let sock = match crate::net::tcp_client_socket_for(local_port, ep) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!(
                        "{TCP_PORTMAP_NAME} ConnectForward 建 socket（本地端口 {local_port} → {ep}）失败：{e}"
                    );
                    continue;
                }
            };
            // C#：`new CancellationTokenSource(500)` 覆盖 connect + send + receive
            let hs = tokio::time::timeout(FORWARD_REPLY_TIMEOUT, async {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut stream = sock.connect(ep).await.map_err(|e| e.to_string())?;
                stream.write_all(auth.as_bytes()).await.map_err(|e| e.to_string())?;
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
                Ok::<_, String>((stream, n, buf))
            })
            .await;
            let (stream, n, buf) = match hs {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    log::debug!("{TCP_PORTMAP_NAME} 握手 {ep} 失败：{e}");
                    continue;
                }
                Err(_) => {
                    log::debug!("{TCP_PORTMAP_NAME} 握手 {ep} 超时（{FORWARD_REPLY_TIMEOUT:?}）");
                    continue;
                }
            };
            let got_key = get_key(&buf[..n]);
            if got_key != key {
                log::debug!(
                    "{TCP_PORTMAP_NAME} {ep} 回的 Cookie 对不上（期望 {key}，收到 {got_key:?}），换下一个候选"
                );
                continue;
            }
            let _ = stream.set_nodelay(true);
            if ssl {
                let connector = match crate::tls::connector() {
                    Ok(c) => c,
                    Err(e) => {
                        log::warn!("{TCP_PORTMAP_NAME} 建 TLS 客户端配置失败：{e}");
                        return None;
                    }
                };
                match tokio::time::timeout(
                    TCP_TLS_TIMEOUT,
                    connector.connect(crate::tls::server_name(), stream),
                )
                .await
                {
                    Ok(Ok(tls)) => {
                        let (conn, rx) = start_stream(
                            tls,
                            ep,
                            info.remote.machine_id.clone(),
                            info.transaction_id.clone(),
                            TCP_PORTMAP_NAME.to_string(),
                            true,
                            None,
                        )
                        .await;
                        log::info!(
                            "{TCP_PORTMAP_NAME} 握手成功：{local_machine_id} → {ep}（对端 {}，通道 {}）",
                            info.remote.machine_id,
                            info.transaction_id
                        );
                        return Some((conn, rx));
                    }
                    Ok(Err(e)) => {
                        log::warn!("{TCP_PORTMAP_NAME} TLS 客户端握手失败（{ep}）：{e}");
                        continue;
                    }
                    Err(_) => {
                        log::warn!("{TCP_PORTMAP_NAME} TLS 客户端握手超时（{ep}）");
                        continue;
                    }
                }
            }
            let (conn, rx) = start_stream(
                stream,
                ep,
                info.remote.machine_id.clone(),
                info.transaction_id.clone(),
                TCP_PORTMAP_NAME.to_string(),
                false,
                None,
            )
            .await;
            log::info!(
                "{TCP_PORTMAP_NAME} 握手成功（明文）：{local_machine_id} → {ep}（对端 {}，通道 {}）",
                info.remote.machine_id,
                info.transaction_id
            );
            return Some((conn, rx));
        }
        None
    }
}

/// 测试用：造一个最小 `TunnelTransportInfo`（只填 `RemoteEndPoints` / `PortMapWan` / `FlowId`）。
#[cfg(test)]
fn test_info(wan_port: u16, flow_id: u32, local_port: u16) -> TunnelTransportInfo {
    use rlinker_core::model::WanPortInfo;
    let mut info = TunnelTransportInfo {
        transaction_id: "default".to_string(),
        flow_id,
        ..Default::default()
    };
    info.local = WanPortInfo {
        local: SocketAddr::new("127.0.0.1".parse().unwrap(), local_port),
        remote: SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
        machine_id: "A".to_string(),
        machine_name: "A-pc".to_string(),
        ..Default::default()
    };
    info.remote = WanPortInfo {
        local: SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
        remote: SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
        machine_id: "B".to_string(),
        machine_name: "B-pc".to_string(),
        port_map_wan: wan_port as i32,
        ..Default::default()
    };
    info.remote_endpoints = vec![SocketAddr::new("127.0.0.1".parse().unwrap(), wan_port)];
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 握手的三个字符串/解析对齐 C#（`authStr` / `endStr` / `GetKey`）。
    #[test]
    fn handshake_strings_match_csharp() {
        let a = auth_str("A-7");
        assert!(a.starts_with("GET /snltty/tcp/index.html HTTP/1.1\r\nHost: www.snltty.com\r\n"));
        assert!(a.contains("Transfer-Encoding: chunked\r\n"));
        assert!(a.ends_with("Cookie: A-7\r\n\r\n"), "{a:?}");
        let e = end_str("A-7");
        assert!(e.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"));
        assert!(e.ends_with("Cookie: A-7\r\n\r\nOK"), "{e:?}");
        assert_eq!(get_key(a.as_bytes()), "A-7");
        assert_eq!(get_key(e.as_bytes()), "A-7");
        assert_eq!(get_key(b"no cookie here"), "");
        // 只有 `Cookie: ` 没有 `\r\n` → 取到结尾（C# 的 Slice 会越界/为空，这里宽松取尾）
        assert_eq!(get_key(b"Cookie: XYZ"), "XYZ");
    }

    /// 端到端：监听方 `wait_connect` ←→ 发起方 `connect_forward`（Cookie 握手 + 数据双向）。
    #[tokio::test]
    async fn udp_portmap_handshake_and_roundtrip() {
        // 找一个空闲端口当「映射出去的端口」
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let server = Arc::new(UdpPortMap::new());
        server.listen(port).await;
        assert_eq!(server.listening_port().await, Some(port));

        let flow = 0x1122_3344u32;
        let srv = server.clone();
        let waiter = tokio::spawn(async move {
            srv.wait_connect("A", flow, "default", false, "B".to_string(), UdpMode::Raw)
                .await
        });
        // 让 wait_connect 先把 key 登记进 distDic
        tokio::time::sleep(Duration::from_millis(80)).await;

        let client = UdpPortMap::new();
        let info = test_info(port, flow, 0);
        let (conn_c, mut rx_c) = client
            .connect_forward(&info, "A", false, UdpMode::Raw)
            .await
            .expect("发起方应握手成功");
        let (conn_s, mut rx_s) = waiter
            .await
            .unwrap()
            .expect("应答方应拿到连接（WaitConnect 5s 内）");
        assert_eq!(conn_c.transport_name, UDP_PORTMAP_NAME);
        assert_eq!(conn_s.transport_name, UDP_PORTMAP_NAME);
        assert_eq!(conn_s.remote_machine_id, "A");
        assert_eq!(conn_c.remote_machine_id, "B");

        // 发起方 → 应答方
        assert!(conn_c.send(b"hello-portmap".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_s.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"hello-portmap");

        // 应答方 → 发起方
        assert!(conn_s.send(b"pong-portmap".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_c.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"pong-portmap");

        conn_c.close();
        conn_s.close();
        server.stop().await;
    }

    /// 没配端口映射（`PortMapWan == 0`）→ `connect_forward` 直接 `None`。
    #[tokio::test]
    async fn connect_forward_without_port_map_returns_none() {
        let client = UdpPortMap::new();
        let info = test_info(0, 1, 0);
        assert!(client.connect_forward(&info, "A", false, UdpMode::Raw).await.is_none());
    }

    /// `cleanup` 摘掉「发送端已关」的会话。
    #[tokio::test]
    async fn cleanup_drops_closed_sessions() {
        let m = UdpPortMap::new();
        let (tx, rx) = mpsc::channel::<Vec<u8>>(4);
        m.conns.lock().unwrap().insert(
            "127.0.0.1:1".parse().unwrap(),
            ConnSlot {
                tx,
                last_ticks: now_ms(),
                bound: true,
            },
        );
        drop(rx);
        assert_eq!(m.conns.lock().unwrap().len(), 1);
        m.cleanup();
        assert!(m.conns.lock().unwrap().is_empty(), "发送端关了应被摘掉");
        // 未绑连接且没超 15s 的保留
        let (tx2, _rx2) = mpsc::channel::<Vec<u8>>(4);
        m.conns.lock().unwrap().insert(
            "127.0.0.1:2".parse().unwrap(),
            ConnSlot {
                tx: tx2,
                last_ticks: now_ms(),
                bound: false,
            },
        );
        m.cleanup();
        assert_eq!(m.conns.lock().unwrap().len(), 1);
        // 超 15s 的摘掉
        m.conns.lock().unwrap().get_mut(&"127.0.0.1:2".parse().unwrap()).unwrap().last_ticks =
            now_ms() - UNBOUND_TTL_MS - 1;
        m.cleanup();
        assert!(m.conns.lock().unwrap().is_empty(), "未绑定且超 15s 应被摘掉");
    }

    /// C# `TransportTcpPortMap`：监听方 `wait_connect` ←→ 发起方 `connect_forward`（`SSL = false`）。
    #[tokio::test]
    async fn tcp_portmap_handshake_and_roundtrip() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let server = Arc::new(TcpPortMap::new());
        server.listen(port).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let flow = 0x5566_7788u32;
        let srv = server.clone();
        let waiter = tokio::spawn(async move {
            srv.wait_connect("A", flow, "default", false).await
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let client = TcpPortMap::new();
        let info = test_info(port, flow, 0);
        let (conn_c, mut rx_c) = client
            .connect_forward(&info, "A", false)
            .await
            .expect("发起方应握手成功");
        let (conn_s, mut rx_s) = waiter
            .await
            .unwrap()
            .expect("应答方应拿到连接（WaitConnect 5s 内）");
        assert_eq!(conn_c.transport_name, TCP_PORTMAP_NAME);
        assert_eq!(conn_s.transport_name, TCP_PORTMAP_NAME);
        assert_eq!(conn_s.remote_machine_id, "A");
        assert_eq!(conn_c.remote_machine_id, "B");

        assert!(conn_c.send(b"tcp-portmap".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_s.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"tcp-portmap");

        assert!(conn_s.send(b"tcp-pong".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_c.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"tcp-pong");

        conn_c.close();
        conn_s.close();
        server.stop().await;
    }

    /// 同上但 `SSL = true`（C# 默认）：两端 TLS，隧道里不再叠 GCM。
    #[tokio::test]
    async fn tcp_portmap_tls_roundtrip() {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let server = Arc::new(TcpPortMap::new());
        server.listen(port).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let flow = 0x1122_aa55u32;
        let srv = server.clone();
        let waiter = tokio::spawn(async move { srv.wait_connect("A", flow, "default", true).await });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let client = TcpPortMap::new();
        let info = test_info(port, flow, 0);
        let (conn_c, mut rx_c) = client
            .connect_forward(&info, "A", true)
            .await
            .expect("发起方应握手成功（含 TLS）");
        let (conn_s, mut rx_s) = waiter
            .await
            .unwrap()
            .expect("应答方应拿到连接（含 TLS）");
        assert!(conn_c.ssl, "TLS 连接的 conn.ssl 应为 true");
        assert!(conn_s.ssl);

        assert!(conn_c.send(b"tls-hello".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_s.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"tls-hello");

        assert!(conn_s.send(b"tls-world".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), rx_c.recv())
            .await
            .expect("3s 内应收到")
            .expect("通道未关");
        assert_eq!(got, b"tls-world");

        conn_c.close();
        conn_s.close();
        server.stop().await;
    }

    /// 没配端口映射（`PortMapWan == 0`）→ `TcpPortMap::connect_forward` 直接 `None`。
    #[tokio::test]
    async fn tcp_connect_forward_without_port_map_returns_none() {
        let client = TcpPortMap::new();
        let info = test_info(0, 1, 0);
        assert!(client.connect_forward(&info, "A", false).await.is_none());
        assert!(client.connect_forward(&info, "A", true).await.is_none());
    }

}
