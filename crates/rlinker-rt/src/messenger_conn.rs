//! messenger 连接层（C# `MessengerResolver` / `MessengerSender` 的 I/O 侧）。
//!
//! 帧格式见 `rlinker_core::messenger`（`[u32 LE len][body]`；请求/响应 body 见模块注释）。
//! 本模块只做「流 ↔ 帧」与请求/响应配对：
//! - 出站：`send_only`（C# `SendOnly`，`Reply=false`）/ `send_reply`（C# `SendReply`，`Reply=true` 并等响应）；
//! - 入站：`RESPONSE` → 唤醒对应等待者；`REQUEST` → 交给上层（`incoming` 通道），
//!   `Reply=true` 时上层回一个 `MessageResponseWrap`（C# `ReplyOnly`），`Reply=false` 无需回；
//! - 请求 ID：与 C# `MessengerSender` 一致（`NumberSpaceUInt32(0)` 的 `Increment()`，从 1 起、跳过 0）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::messenger::{
    raw_frame, split_frame, MessageRequestWrap, MessageResponseWrap, MESSAGE_TYPE_RESPONSE,
    RESPONSE_CODE_NOT_CONNECT, RESPONSE_CODE_TIMEOUT, TCP_PING_BODY, TCP_PONG_BODY,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// 毫秒时间戳（心跳用）。
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
/// C# `IConnection.ProcessHeart`：`lastTicks.DiffGreater(3000)` 就发 ping，每 3s 检查一次。
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(3);
const HEARTBEAT_IDLE_MS: u64 = 3000;

/// 入站请求（交给上层处理）。
pub struct InboundRequest {
    pub wrap: MessageRequestWrap,
    /// `Reply = true` 时由上层回响应（`MessageResponseWrap`）；`Reply = false` 时为 `None`。
    pub reply: Option<oneshot::Sender<MessageResponseWrap>>,
}

impl InboundRequest {
    /// 回一个响应（C# `connection.Write(payload)`；`code` 见 `RESPONSE_CODE_*`）。
    pub fn respond(self, code: u8, payload: Vec<u8>) {
        if let Some(tx) = self.reply {
            let _ = tx.send(MessageResponseWrap {
                code,
                request_id: self.wrap.request_id,
                payload,
            });
        }
    }
}

/// 等待中的一次 `SendReply`（带上 messenger id 与发送时刻，供 flow 统计用）。
struct PendingReply {
    messenger_id: u16,
    sent_ms: u64,
    tx: oneshot::Sender<MessageResponseWrap>,
}

/// 一条 messenger 连接的发送端（可克隆）。
///
/// 内部状态全在 `Arc` 里，所以**换了连接（C# `SignInClientTransfer.ReSignIn`）之后旧的
/// clone 依旧指着新连接** —— C# 的 `SignInClientState.Connection` 本来就被各处共享，
/// 这里用「共享句柄 + 可替换的写通道」表达同样语义：`attach` 装新连接，`close` 断当前连接。
#[derive(Clone)]
pub struct MessengerConn {
    inner: Arc<ConnInner>,
}

struct ConnInner {
    /// 当前连接的写通道（`None` = 未连接 / 已断开）
    tx: std::sync::Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pending: std::sync::Mutex<HashMap<u32, PendingReply>>,
    next_id: AtomicU32,
    /// 连接代数（每次 `attach` / `close` 递增）：读任务收尾时只在代数未变时才把 pending
    /// 以 `NOT_CONNECT` 结束 —— 否则旧连接的收尾会误伤新连接的等待者。
    generation: AtomicU64,
    /// flow 统计（C# `FlowMessenger` 的 `flows` / `stopwatchs`；宿主通过 `set_flow_stats` 挂上）
    flow: std::sync::Mutex<Option<Arc<rlinker_core::flow_stats::MessengerFlowStats>>>,
    /// 当前连接的读 / 写任务（`close` 或重连时 abort）
    tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl ConnInner {
    /// 把等待中的 `SendReply` 全部以 `NOT_CONNECT` 结束（对齐 C# 断开时的语义）。
    fn drain_pending(&self) {
        let mut map = self.pending.lock().unwrap();
        for (id, w) in map.drain() {
            let _ = w.tx.send(MessageResponseWrap {
                code: RESPONSE_CODE_NOT_CONNECT,
                request_id: id,
                payload: Vec::new(),
            });
        }
    }
}

impl MessengerConn {
    /// 空句柄（还没接上流）：等 `attach` 装第一条连接。
    pub fn new_idle() -> Self {
        Self {
            inner: Arc::new(ConnInner {
                tx: std::sync::Mutex::new(None),
                pending: std::sync::Mutex::new(HashMap::new()),
                next_id: AtomicU32::new(0),
                generation: AtomicU64::new(0),
                flow: std::sync::Mutex::new(None),
                tasks: std::sync::Mutex::new(Vec::new()),
            }),
        }
    }

    /// 启动读写任务（= `new_idle()` + `attach`）。`incoming` 在连接断开时结束。
    pub fn start<S>(stream: S) -> (Self, mpsc::Receiver<InboundRequest>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let conn = Self::new_idle();
        let incoming = conn.attach(stream);
        (conn, incoming)
    }

    /// 把一条已建立的流装到**这个句柄**上（重连用：旧 clone 立刻改用新连接）。
    /// 装之前先 `close()` 掉旧连接。返回的 `incoming` 只属于本次连接。
    pub fn attach<S>(&self, stream: S) -> mpsc::Receiver<InboundRequest>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        self.close();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        let gen = self.inner.generation.fetch_add(1, Ordering::SeqCst) + 1;
        *self.inner.tx.lock().unwrap() = Some(tx.clone());
        let (incoming_tx, incoming_rx) = mpsc::channel::<InboundRequest>(256);
        // 最近一次读写的时间（心跳判空闲，C# `lastTicks`）。
        let last_activity = Arc::new(AtomicU64::new(now_ms()));

        // 写任务（兼心跳：C# `IConnection.ProcessHeart` —— 空闲 ≥ 3s 就发一条 ping 裸帧）
        let w_task = {
            let last_w = last_activity.clone();
            tokio::spawn(async move {
                loop {
                    match tokio::time::timeout(HEARTBEAT_INTERVAL, rx.recv()).await {
                        Ok(Some(frame)) => {
                            if wr.write_all(&frame).await.is_err() {
                                break;
                            }
                            last_w.store(now_ms(), Ordering::Relaxed);
                        }
                        Ok(None) => break, // 所有发送端都已释放
                        Err(_) => {
                            // 3s 内没有要写的东西 → 看是不是空闲够久
                            if now_ms().saturating_sub(last_w.load(Ordering::Relaxed))
                                >= HEARTBEAT_IDLE_MS
                            {
                                if wr.write_all(&raw_frame(TCP_PING_BODY)).await.is_err() {
                                    break;
                                }
                                last_w.store(now_ms(), Ordering::Relaxed);
                            }
                        }
                    }
                }
                let _ = wr.shutdown().await;
            })
        };

        // 读任务
        let r_task = {
            let inner = self.inner.clone();
            let tx_reply = tx.clone();
            let last_r = last_activity.clone();
            tokio::spawn(async move {
                let mut acc: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 16 * 1024];
                'outer: loop {
                    let n = match rd.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) => {
                            log::debug!("messenger 读失败（连接结束）: {e}");
                            break;
                        }
                    };
                    last_r.store(now_ms(), Ordering::Relaxed);
                    acc.extend_from_slice(&tmp[..n]);
                    loop {
                        let frame = match split_frame(&acc) {
                            Ok(Some((body, used))) => {
                                let body = body.to_vec();
                                acc.drain(..used);
                                body
                            }
                            Ok(None) => break,
                            Err(e) => {
                                log::warn!("messenger 帧非法（{} 字节缓冲）: {e}", acc.len());
                                break 'outer;
                            }
                        };
                        // C# `CallbackPacket` 先看裸 body 是不是心跳（`snltty.tcp.ping/pong`）：
                        // 命中 ping → 回 pong；命中 pong → 记延迟（本项目不记）；都不交给上层。
                        if frame.as_slice() == TCP_PING_BODY {
                            let _ = tx_reply.send(raw_frame(TCP_PONG_BODY)).await;
                            continue;
                        }
                        if frame.as_slice() == TCP_PONG_BODY {
                            log::debug!("messenger 收到 pong");
                            continue;
                        }
                        let Some(first) = frame.first().copied() else {
                            continue;
                        };
                        if (first & 0x0f) == MESSAGE_TYPE_RESPONSE {
                            let resp = match MessageResponseWrap::from_array(&frame) {
                                Ok(r) => r,
                                Err(e) => {
                                    log::warn!(
                                        "messenger 响应帧解析失败（{} 字节）: {e}",
                                        frame.len()
                                    );
                                    continue;
                                }
                            };
                            let waiter = inner.pending.lock().unwrap().remove(&resp.request_id);
                            match waiter {
                                Some(w) => {
                                    if let Some(st) = inner.flow.lock().unwrap().clone() {
                                        st.add(w.messenger_id, resp.payload.len() as i64, 0);
                                        st.add_stopwatch(
                                            w.messenger_id,
                                            now_ms().saturating_sub(w.sent_ms) as i64,
                                            true,
                                        );
                                    }
                                    let _ = w.tx.send(resp);
                                }
                                None => log::debug!(
                                    "messenger 收到无等待者的响应 request_id={}",
                                    resp.request_id
                                ),
                            }
                        } else {
                            let wrap = match MessageRequestWrap::from_array(&frame) {
                                Ok(r) => r,
                                Err(e) => {
                                    log::warn!(
                                        "messenger 请求帧解析失败（{} 字节）: {e}",
                                        frame.len()
                                    );
                                    continue;
                                }
                            };
                            if let Some(st) = inner.flow.lock().unwrap().clone() {
                                st.add(wrap.messenger_id, frame.len() as i64, 0);
                            }
                            let reply = if wrap.reply {
                                let (rtx, rrx) = oneshot::channel::<MessageResponseWrap>();
                                let tx2 = tx_reply.clone();
                                let mid = wrap.messenger_id;
                                let inner2 = inner.clone();
                                let t0 = now_ms();
                                tokio::spawn(async move {
                                    if let Ok(resp) = rrx.await {
                                        let bytes = resp.to_array();
                                        let n = bytes.len();
                                        let _ = tx2.send(bytes).await;
                                        // C# `ReplyOnly` 计 sent 长度；请求处理耗时写 stopwatch(REQUEST)
                                        if let Some(st) = inner2.flow.lock().unwrap().clone() {
                                            st.add(mid, 0, n as i64);
                                            st.add_stopwatch(
                                                mid,
                                                now_ms().saturating_sub(t0) as i64,
                                                true,
                                            );
                                        }
                                    }
                                });
                                Some(rtx)
                            } else {
                                None
                            };
                            if incoming_tx
                                .send(InboundRequest { wrap, reply })
                                .await
                                .is_err()
                            {
                                break 'outer;
                            }
                        }
                    }
                }
                // 连接结束（对端关了 / 读失败）：本代连接作废 —— 先清写通道，
                // 让 `is_closed()`（= C# `IConnection.Connected`）**立刻**为 true，
                // 不必等写任务在下一个 3s 心跳里写失败才发现；
                // 仍在等待的请求以 NOT_CONNECT 结束（对齐 C# `SendReply` 的 NOT_CONNECT 语义）。
                // 只有「还是自己这一代」才清 —— 已 `attach` 新连接时不能动新连接的写通道与等待者。
                if inner.generation.load(Ordering::SeqCst) == gen {
                    *inner.tx.lock().unwrap() = None;
                    inner.drain_pending();
                }
            })
        };

        *self.inner.tasks.lock().unwrap() = vec![w_task, r_task];
        incoming_rx
    }

    /// C# `SignInClientTransfer.SignOut()`：关掉当前连接（丢弃写通道 + abort 读写任务），
    /// 等待中的 `SendReply` 立刻以 `NOT_CONNECT` 结束。
    pub fn close(&self) {
        *self.inner.tx.lock().unwrap() = None;
        let tasks = std::mem::take(&mut *self.inner.tasks.lock().unwrap());
        for t in tasks {
            t.abort();
        }
        self.inner.drain_pending();
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
    }

    fn alloc_id(&self) -> u32 {
        loop {
            let id = self
                .inner
                .next_id
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if id != 0 {
                return id;
            }
        }
    }

    /// C# `SendOnly`：`Reply = false`，不等响应。
    pub async fn send_only(&self, messenger_id: u16, payload: Vec<u8>) -> bool {
        let wrap = MessageRequestWrap {
            timeout: 0,
            messenger_id,
            request_id: self.alloc_id(),
            reply: false,
            payload,
        };
        let frame = wrap.to_array();
        let n = frame.len();
        if let Some(st) = self.inner.flow.lock().unwrap().clone() {
            st.add(messenger_id, 0, n as i64);
        }
        let tx = self.inner.tx.lock().unwrap().clone();
        match tx {
            Some(tx) => tx.send(frame).await.is_ok(),
            None => false,
        }
    }

    /// C# `SendReply`：`Reply = true`，等响应（超时返回 `TIMEOUT`，发送失败返回 `NOT_CONNECT`）。
    pub async fn send_reply(
        &self,
        messenger_id: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> MessageResponseWrap {
        let request_id = self.alloc_id();
        let wrap = MessageRequestWrap {
            timeout: 0,
            messenger_id,
            request_id,
            reply: true,
            payload,
        };
        let (otx, orx) = oneshot::channel();
        let sent_ms = now_ms();
        self.inner.pending.lock().unwrap().insert(
            request_id,
            PendingReply {
                messenger_id,
                sent_ms,
                tx: otx,
            },
        );
        let tx = self.inner.tx.lock().unwrap().clone();
        let sent = match tx {
            Some(tx) => tx.send(wrap.to_array()).await.is_ok(),
            None => false,
        };
        if !sent {
            self.inner.pending.lock().unwrap().remove(&request_id);
            return MessageResponseWrap {
                code: RESPONSE_CODE_NOT_CONNECT,
                request_id,
                payload: Vec::new(),
            };
        }
        match tokio::time::timeout(timeout, orx).await {
            Ok(Ok(r)) => r,
            _ => {
                self.inner.pending.lock().unwrap().remove(&request_id);
                // C# `MessengerSender.cs:92`：SendReply 超时也补一条 stopwatch(REQUEST)
                if let Some(st) = self.inner.flow.lock().unwrap().clone() {
                    st.add_stopwatch(messenger_id, now_ms().saturating_sub(sent_ms) as i64, true);
                }
                MessageResponseWrap {
                    code: RESPONSE_CODE_TIMEOUT,
                    request_id,
                    payload: Vec::new(),
                }
            }
        }
    }

    /// 挂 flow 统计器（C# `MessengerResolverFlow` / `MessengerSenderFlow` → `flow.FlowMessenger`）。
    pub fn set_flow_stats(&self, s: Arc<rlinker_core::flow_stats::MessengerFlowStats>) {
        *self.inner.flow.lock().unwrap() = Some(s);
    }

    /// 连接是否已断开（没有写通道，或写通道已封）。
    pub fn is_closed(&self) -> bool {
        match self.inner.tx.lock().unwrap().as_ref() {
            Some(t) => t.is_closed(),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::messenger::{
        RESPONSE_CODE_NOT_CONNECT, RESPONSE_CODE_NOT_FOUND, RESPONSE_CODE_OK,
    };
    use tokio::net::{TcpListener, TcpStream};

    /// 真实 TCP + TLS 回环：验证 `SendReply` 配对、`SendOnly`、未知 id 回 `NOT_FOUND`、
    /// 以及服务端 → 客户端的反向请求（客户端 `respond` 回执）。
    #[tokio::test]
    async fn messenger_conn_roundtrip_over_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = crate::tls::acceptor().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let (conn, mut inbound) = MessengerConn::start(tls);
            let mut got: Vec<Vec<u8>> = Vec::new();
            while let Some(req) = inbound.recv().await {
                match req.wrap.messenger_id {
                    1 => req.respond(RESPONSE_CODE_OK, b"pong".to_vec()),
                    2 => got.push(req.wrap.payload.clone()),
                    3 => {
                        // 服务端反向请求（回执来自客户端）
                        let resp = conn
                            .send_reply(9, b"ask".to_vec(), Duration::from_secs(5))
                            .await;
                        assert_eq!(resp.code, RESPONSE_CODE_OK);
                        assert_eq!(resp.payload, b"answer");
                        break;
                    }
                    _ => req.respond(RESPONSE_CODE_NOT_FOUND, Vec::new()),
                }
            }
            (got, conn)
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let connector = crate::tls::connector().unwrap();
        let tls = connector
            .connect(crate::tls::server_name(), stream)
            .await
            .unwrap();
        let (conn, mut inbound) = MessengerConn::start(tls);

        let resp = conn.send_reply(1, b"ping".to_vec(), Duration::from_secs(5)).await;
        assert_eq!(resp.code, RESPONSE_CODE_OK);
        assert_eq!(resp.payload, b"pong");
        assert!(conn.send_only(2, b"oneway".to_vec()).await);
        let resp = conn.send_reply(0x77, Vec::new(), Duration::from_secs(5)).await;
        assert_eq!(resp.code, RESPONSE_CODE_NOT_FOUND);

        let client_inbound = tokio::spawn(async move {
            while let Some(req) = inbound.recv().await {
                if req.wrap.messenger_id == 9 {
                    req.respond(RESPONSE_CODE_OK, b"answer".to_vec());
                }
            }
        });
        assert!(conn.send_only(3, Vec::new()).await);
        let (got, _server_conn) = server.await.unwrap();
        assert_eq!(got, vec![b"oneway".to_vec()]);
        client_inbound.abort();
    }

    /// 第 104 步：`attach` 换连接（C# `SignInClientTransfer.ReSignIn` 的底层）——
    /// 同一个句柄（含旧 clone）换连接后立刻走新连接；`close()` 断当前连接且等待中的请求 `NOT_CONNECT`。
    #[tokio::test]
    async fn attach_replaces_connection_and_close_fails_pending() {
        use std::net::SocketAddr;

        async fn one_shot_server(tag: &'static str) -> SocketAddr {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (s, _) = l.accept().await.unwrap();
                let (_c, mut inbound) = MessengerConn::start(s);
                while let Some(req) = inbound.recv().await {
                    req.respond(RESPONSE_CODE_OK, tag.as_bytes().to_vec());
                }
            });
            addr
        }

        let a = one_shot_server("conn-a").await;
        let b = one_shot_server("conn-b").await;

        let conn = MessengerConn::new_idle();
        let _in1 = conn.attach(TcpStream::connect(a).await.unwrap());
        let old_clone = conn.clone();
        let r = old_clone
            .send_reply(1, Vec::new(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        assert_eq!(r.payload, b"conn-a");

        // 换连接：句柄与旧 clone 以后都走 b
        let _in2 = conn.attach(TcpStream::connect(b).await.unwrap());
        let r = old_clone
            .send_reply(1, Vec::new(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        assert_eq!(r.payload, b"conn-b");

        // 断开：立刻 NOT_CONNECT
        conn.close();
        assert!(conn.is_closed());
        let r = old_clone
            .send_reply(1, Vec::new(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_NOT_CONNECT);
    }

    /// C# `IConnection.CallbackPacket` 的心跳：对端发裸帧 `snltty.tcp.ping` → 回 `snltty.tcp.pong`，
    /// 且**不**把这条帧当请求交给上层（以前会解析成 messenger_id=11897 / payload "tcp.ping"）。
    #[tokio::test]
    async fn replies_pong_to_csharp_tcp_ping_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (_conn, mut inbound) = MessengerConn::start(stream);
            let got = tokio::time::timeout(Duration::from_millis(400), inbound.recv()).await;
            assert!(got.is_err(), "ping 不应被当成请求交给上层");
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&raw_frame(TCP_PING_BODY)).await.unwrap();
        let mut acc: Vec<u8> = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = client.read(&mut buf).await.unwrap();
            acc.extend_from_slice(&buf[..n]);
            if let Ok(Some((body, _))) = split_frame(&acc) {
                assert_eq!(body, TCP_PONG_BODY);
                break;
            }
        }
        server.await.unwrap();
    }
}
