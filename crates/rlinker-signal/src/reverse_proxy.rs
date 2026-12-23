//! Reverse（内网穿透）**数据面**：C# `linker.messenger.reverse\proxy\ReverseProxyTcp.cs` 的 TCP 部分。
//!
//! 节点侧（本进程）：
//! 1. `start_tcp(port)` 在 `0.0.0.0:port`（优先 `[::]` 双栈，C# `IPv6Only(family,false)`）起监听；
//! 2. 收到连接先 500ms 内读首包：
//!    - 以 `snltty.Reverse` 开头 + 8 字节 id（LE）→ **回连配对**（`pending[id]` 交出 socket）；
//!    - 否则 = 数据连接：`ReverseServerCahing` 按端口查 `(machineId, masterNodeId)` → 分配 id →
//!      经 Master 边 `SendOnly 2353 ProxyForward` → 等客户端回连（5s）→ 把首包已读字节发过去 → 双向泵。
//! 3. `stop(port)` 摘掉监听（C# `StopTcp`）。
//!
//! 未接（下一步）：UDP（`ReverseProxyUdp`）与 HTTP Host 路由（`AddHttp`/`RemoveHttp` 只登记域名）、
//! 客户端侧 `ReverseClientMessenger`（`2352 Proxy` 的 `OnConnectTcp`）。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::reverse_signal::{ReverseProxyInfo, PROTOCOL_TYPE_TCP, PROTOCOL_TYPE_UDP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

use crate::reverse::ReverseMaster;

/// C# `ReverseProxy.flagBytes = UTF8($"{Helper.GlobalString}.Reverse")` → `"snltty.Reverse"`（14 字节）。
pub(crate) const FLAG: &[u8] = b"snltty.Reverse";
/// C# `new NumberSpace(65537)`：连接 id 自增起点。
const NS_START: u64 = 65537;
/// 首包读取超时（C# `CancellationTokenSource(500)`）。
const FIRST_READ_TIMEOUT: Duration = Duration::from_millis(500);
/// 等客户端回连超时（C# `tcs.WithTimeout(TimeSpan.FromMilliseconds(5000))`）。
const PAIR_TIMEOUT: Duration = Duration::from_millis(5000);
/// 首包缓冲大小（C# `(1 << 3) * 1024` = 8KB；这里给 64KB 兜住常见首包）。
const FIRST_BUF: usize = 64 * 1024;

/// C# `ReverseProxy` 的 TCP 数据面（进程内单例，`Clone` 是共享同一份）。
#[derive(Clone)]
pub struct ReverseProxy {
    inner: Arc<ProxyInner>,
}

struct ProxyInner {
    /// C# `NumberSpace ns = new NumberSpace(65537)`
    ns: AtomicU64,
    /// 等回连的等待者：id → 交出 socket 的 oneshot（C# `tcpConnections`）
    pending: Mutex<HashMap<u64, oneshot::Sender<TcpStream>>>,
    /// 已起的端口监听（C# `tcpListens`）：port → 任务 AbortHandle
    listens: Mutex<HashMap<i32, tokio::task::AbortHandle>>,
    /// 已登记的 HTTP 域名（C# `httpCaches`；Host 路由下一步接，这里只记归属）
    http_caches: Mutex<HashSet<String>>,
    /// 已起的 UDP 端口监听（C# `udpListens`）：port → AbortHandle
    udp_listens: Mutex<HashMap<i32, tokio::task::AbortHandle>>,
    /// 等回连的 UDP 等待者：id → 交出「回连源地址」的 oneshot（C# `udptcss`）
    udp_pending: Mutex<HashMap<u64, oneshot::Sender<SocketAddr>>>,
    /// 已配对的 UDP 双向映射（C# `udpConnections`）：source ↔ (remote, last_ticks)（两侧各一条）
    /// `last_ticks` = 最后一次转发时刻（C# `UdpTargetCache.LastTicks`，5 分钟超时）
    udp_conns: Mutex<HashMap<SocketAddr, (SocketAddr, i64)>>,
    /// 正在等回连的源地址（C# `udpConnections.TryAdd(sourceKey, null)` 占位）
    udp_waiting: Mutex<HashSet<SocketAddr>>,
}

impl Default for ReverseProxy {
    fn default() -> Self {
        Self::new()
    }
}

impl ReverseProxy {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ProxyInner {
                ns: AtomicU64::new(NS_START),
                pending: Mutex::new(HashMap::new()),
                listens: Mutex::new(HashMap::new()),
                http_caches: Mutex::new(HashSet::new()),
                udp_listens: Mutex::new(HashMap::new()),
                udp_pending: Mutex::new(HashMap::new()),
                udp_conns: Mutex::new(HashMap::new()),
                udp_waiting: Mutex::new(HashSet::new()),
            }),
        }
    }

    fn next_id(&self) -> u64 {
        self.inner.ns.fetch_add(1, Ordering::Relaxed)
    }

    /// 该端口当前是否在监听（C# `tcpListens.ContainsKey(port)`；当前只在测试里断言）。
    #[allow(dead_code)]
    pub fn is_listening(&self, port: i32) -> bool {
        self.inner.listens.lock().unwrap().contains_key(&port)
    }

    /// 登记一个 HTTP 域名（C# `AddHttp`：不含 `.` 时补 `.{Config.Domain}`；Host 路由下一步接）。
    pub fn add_http(&self, host: &str, config_domain: &str) {
        let h = if host.contains('.') {
            host.to_string()
        } else {
            format!("{host}.{config_domain}")
        };
        self.inner.http_caches.lock().unwrap().insert(h);
    }

    /// 摘掉 HTTP 域名（C# `RemoveHttp`）。
    pub fn remove_http(&self, host: &str, config_domain: &str) {
        let h = if host.contains('.') {
            host.to_string()
        } else {
            format!("{host}.{config_domain}")
        };
        self.inner.http_caches.lock().unwrap().remove(&h);
    }

    /// C# `ReverseProxy.Start(port, bufferSize, groupid, super, bandwidth)` 的 TCP 部分：
    /// 绑定失败 → `Err(ex.Message)`（调用方拼 `port 【x】 add fail : <msg>`）；成功 → `Ok(())`。
    pub async fn start_tcp(&self, master: ReverseMaster, port: i32) -> Result<(), String> {
        if port <= 0 || port > 65535 {
            return Err(format!("port {port} out of range"));
        }
        self.stop_tcp(port);
        // `stop_tcp` 是 abort（旧任务在下一个调度点才释放监听 socket）；紧接着重绑可能 EADDRINUSE →
        // 最多等 500ms（25 × 20ms）再放弃
        let mut listener = match bind_dual(port as u16).await {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                let mut last = e;
                let mut ok = None;
                for _ in 0..25 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    match bind_dual(port as u16).await {
                        Ok(l) => {
                            ok = Some(l);
                            break;
                        }
                        Err(e2) => last = e2,
                    }
                }
                match ok {
                    Some(l) => l,
                    None => return Err(last.to_string()),
                }
            }
            Err(e) => return Err(e.to_string()),
        };
        let _ = &mut listener;
        let me = self.clone();
        let handle = tokio::spawn(async move {
            me.accept_loop(master, port, listener).await;
        });
        self.inner
            .listens
            .lock()
            .unwrap()
            .insert(port, handle.abort_handle());
        log::info!("reverse proxy：TCP 监听已起 0.0.0.0:{port}（flag={}）", String::from_utf8_lossy(FLAG));
        Ok(())
    }

    /// C# `ReverseProxy.Stop(port)` = `StopTcp(port)` + `StopUdp(port)`。
    pub fn stop(&self, port: i32) {
        self.stop_tcp(port);
        self.stop_udp(port);
    }

    /// C# `ReverseProxy.StopTcp(port)`：摘掉 TCP 监听并中止任务。
    pub fn stop_tcp(&self, port: i32) {
        if let Some(h) = self.inner.listens.lock().unwrap().remove(&port) {
            h.abort();
            log::info!("reverse proxy：TCP 监听已停 {port}");
        }
    }

    /// 该端口当前是否有 UDP 监听（C# `udpListens.ContainsKey(port)`；当前只在测试里断言）。
    #[allow(dead_code)]
    pub fn is_listening_udp(&self, port: i32) -> bool {
        self.inner.udp_listens.lock().unwrap().contains_key(&port)
    }

    /// C# `ReverseProxy.Start(port, bufferSize, groupid, super, bandwidth)`：
    /// `StartTcp(port, …)` 然后 `StartUdp(port, …)`；任一失败 → 清掉已起的监听并回 `Err(msg)`（C# catch 后返回 `ex.Message`）。
    pub async fn start_port(&self, master: ReverseMaster, port: i32) -> Result<(), String> {
        self.start_tcp(master.clone(), port).await?;
        if let Err(e) = self.start_udp(master, port).await {
            self.stop_tcp(port);
            return Err(e);
        }
        Ok(())
    }

    /// C# `ReverseProxy.StartUdp(port, bufferSize, groupid, cache)`：`0.0.0.0:port` UDP 监听（`EnableBroadcast` 同开）。
    pub async fn start_udp(&self, master: ReverseMaster, port: i32) -> Result<(), String> {
        if port <= 0 || port > 65535 {
            return Err(format!("port {port} out of range"));
        }
        self.stop_udp(port);
        // 与 TCP 同理：`stop_udp` 是 abort，旧 socket 释放晚一拍 → EADDRINUSE 时重试 25×20ms
        let sock = match UdpSocket::bind(("0.0.0.0", port as u16)).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                let mut last = e;
                let mut ok = None;
                for _ in 0..25 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    match UdpSocket::bind(("0.0.0.0", port as u16)).await {
                        Ok(s) => {
                            ok = Some(s);
                            break;
                        }
                        Err(e2) => last = e2,
                    }
                }
                match ok {
                    Some(s) => s,
                    None => return Err(last.to_string()),
                }
            }
            Err(e) => return Err(e.to_string()),
        };
        let _ = sock.set_broadcast(true);
        let sock = Arc::new(sock);
        let me = self.clone();
        let handle = tokio::spawn(async move {
            me.udp_loop(master, port, sock).await;
        });
        self.inner
            .udp_listens
            .lock()
            .unwrap()
            .insert(port, handle.abort_handle());
        log::info!("reverse proxy：UDP 监听已起 0.0.0.0:{port}");
        Ok(())
    }

    /// C# `ReverseProxyUdp.UdpTask`（60s 一轮）：`UdpTargetCache.Timeout` = `LastTicks.DiffGreater(5 * 60 * 1000)`
    /// 的条目摘掉。返回摘掉的条数。
    #[allow(dead_code)]
    pub fn udp_cleanup_at(&self, now_ms: i64) -> usize {
        let mut c = self.inner.udp_conns.lock().unwrap();
        let before = c.len();
        c.retain(|_, (_, last)| now_ms - *last <= 5 * 60 * 1000);
        before - c.len()
    }

    /// 本进程内起的 UDP 过期清理任务（C# `UdpTask` 的 `TimerHelper.SetIntervalLong(..., 60000)`）。
    /// 说明：C# 还会清客户端侧的 `udpConnecteds`（本项目客户端在 rt，未作期限，见文档）。
    pub fn spawn_udp_cleanup(&self) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let n = me.udp_cleanup_at(crate::control::tick_ms());
                if n > 0 {
                    log::info!("reverse proxy：UDP 过期映射清理 {n} 条（5 分钟无流量）");
                }
            }
        });
    }

    /// C# `ReverseProxy.StopUdp(port)`。
    pub fn stop_udp(&self, port: i32) {
        if let Some(h) = self.inner.udp_listens.lock().unwrap().remove(&port) {
            h.abort();
            log::info!("reverse proxy：UDP 监听已停 {port}");
        }
    }

    /// C# `ReverseProxyUdp.BindReceive` 的收包循环。
    async fn udp_loop(&self, master: ReverseMaster, port: i32, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("reverse proxy UDP 端口 {port} recv 失败: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            if n == 0 {
                continue;
            }
            // 1) 已配对：直接转给对端（C# `udpConnections.TryGetValue(sourceKey, out cache)` → `SendTo`)
            //    顺手刷新 `LastTicks`（C# `cache.LastTicks.Update()`）
            let mapped = {
                let mut c = self.inner.udp_conns.lock().unwrap();
                let now = crate::control::tick_ms();
                c.get_mut(&from).map(|v| {
                    v.1 = now;
                    v.0
                })
            };
            if let Some(target) = mapped {
                if let Err(e) = sock.send_to(&buf[..n], target).await {
                    log::debug!("reverse proxy UDP 端口 {port}：转发给 {target} 失败: {e}");
                }
                continue;
            }
            // 2) 回连包：`flag + id(LE)` → 交给等待者（C# 同分支）
            if n > FLAG.len() && buf[..FLAG.len()] == *FLAG {
                if n < FLAG.len() + 8 {
                    continue;
                }
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[FLAG.len()..FLAG.len() + 8]);
                let id = u64::from_le_bytes(b);
                if let Some(tx) = self.inner.udp_pending.lock().unwrap().remove(&id) {
                    let _ = tx.send(from);
                }
                continue;
            }
            // 3) 新源地址：占位防重入（C# `udpConnections.TryAdd(sourceKey, null)`）→ 发 2353 → 等回连
            if !self.inner.udp_waiting.lock().unwrap().insert(from) {
                continue;
            }
            let me = self.clone();
            let m = master.clone();
            let s = sock.clone();
            let first = buf[..n].to_vec();
            tokio::spawn(async move {
                me.udp_connect(m, port, from, first, s).await;
            });
        }
    }

    /// 新 UDP 源：分配 id → `2353 ProxyForward`（ProtocolType=Udp）→ 等回连（5s）→ 建双向映射 → 补发首包。
    async fn udp_connect(
        &self,
        master: ReverseMaster,
        port: i32,
        source: SocketAddr,
        first: Vec<u8>,
        sock: Arc<UdpSocket>,
    ) {
        let Some((machine_id, node_id)) = master.cahing_get_port(port) else {
            self.inner.udp_waiting.lock().unwrap().remove(&source);
            log::warn!("reverse proxy UDP 端口 {port}：ReverseServerCahing 没有归属（{source}），丢弃");
            return;
        };
        let id = self.next_id();
        let info = ReverseProxyInfo {
            id,
            domain: String::new(),
            remote_port: port,
            buffer_size: 3,
            machine_id: machine_id.clone(),
            node_id: node_id.clone(),
            protocol_type: PROTOCOL_TYPE_UDP,
            addr: None,
        };
        let (tx, rx) = oneshot::channel::<SocketAddr>();
        self.inner.udp_pending.lock().unwrap().insert(id, tx);
        if !master.proxy_forward(&info).await {
            self.inner.udp_pending.lock().unwrap().remove(&id);
            self.inner.udp_waiting.lock().unwrap().remove(&source);
            log::warn!("reverse proxy UDP 端口 {port}：2353 ProxyForward 发不出去，丢弃 {source}");
            return;
        }
        let remote = match tokio::time::timeout(PAIR_TIMEOUT, rx).await {
            Ok(Ok(a)) => a,
            _ => {
                self.inner.udp_pending.lock().unwrap().remove(&id);
                self.inner.udp_waiting.lock().unwrap().remove(&source);
                log::debug!("reverse proxy UDP 端口 {port}：id={id} 5s 内无回连（{source}）");
                return;
            }
        };
        {
            // C#：`udpConnections.AddOrUpdate(sourceKey, remote)` + `AddOrUpdate(remoteKey, source)`
            let now = crate::control::tick_ms();
            let mut c = self.inner.udp_conns.lock().unwrap();
            c.insert(source, (remote, now));
            c.insert(remote, (source, now));
        }
        self.inner.udp_waiting.lock().unwrap().remove(&source);
        if let Err(e) = sock.send_to(&first, remote).await {
            log::debug!("reverse proxy UDP 端口 {port}：首包补发给 {remote} 失败: {e}");
        }
    }

    async fn accept_loop(self, master: ReverseMaster, port: i32, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let me = self.clone();
                    let m = master.clone();
                    tokio::spawn(async move {
                        me.handle_conn(m, port, stream, peer).await;
                    });
                }
                Err(e) => {
                    log::warn!("reverse proxy 端口 {port} accept 失败: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// 一条新连接：先判「回连（flag + id）」还是「数据连接」。
    async fn handle_conn(
        &self,
        master: ReverseMaster,
        port: i32,
        mut stream: TcpStream,
        peer: SocketAddr,
    ) {
        let mut buf = vec![0u8; FIRST_BUF];
        let n = match tokio::time::timeout(FIRST_READ_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(k)) => k,
            Ok(Err(e)) => {
                log::debug!("reverse proxy 端口 {port}：首包读取失败（{peer}）: {e}");
                return;
            }
            // C# 超时后 `length = 0` 继续走数据连接分支
            Err(_) => 0,
        };
        // 回连配对：`length > flagBytes.Length`（严格大于）且前缀是 flag → 取后面 8 字节 id
        if n > FLAG.len() && buf[..FLAG.len()] == *FLAG {
            if n < FLAG.len() + 8 {
                log::debug!("reverse proxy 端口 {port}：回连包不足 8 字节 id（{n} 字节），丢弃");
                return;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[FLAG.len()..FLAG.len() + 8]);
            let id = u64::from_le_bytes(b);
            let tx = self.inner.pending.lock().unwrap().remove(&id);
            match tx {
                Some(tx) => {
                    let _ = tx.send(stream);
                    log::debug!("reverse proxy 端口 {port}：回连配对成功 id={id}（{peer}）");
                }
                None => {
                    log::debug!("reverse proxy 端口 {port}：回连 id={id} 无等待者（{peer}），丢弃");
                }
            }
            return;
        }
        // 数据连接：按端口查归属（C# `TunnelConnect(port, id)` → `ReverseServerCahing.TryGet(port)`）
        let Some((machine_id, node_id)) = master.cahing_get_port(port) else {
            log::warn!(
                "reverse proxy 端口 {port}：ReverseServerCahing 没有归属（{peer} 无法转发），断开"
            );
            return;
        };
        if machine_id.trim().is_empty() || node_id.trim().is_empty() {
            log::warn!(
                "reverse proxy 端口 {port}：归属里 machineId/nodeId 为空（{machine_id:?} / {node_id:?}），断开 {peer}"
            );
            return;
        }
        let id = self.next_id();
        // ★ 先登记等待者再发 2353（C# 是先发后登记，存在竞态；提前登记行为等价且更稳）
        let (tx, rx) = oneshot::channel::<TcpStream>();
        self.inner.pending.lock().unwrap().insert(id, tx);
        let info = ReverseProxyInfo {
            id,
            domain: String::new(),
            remote_port: port,
            // C# `ReverseMessenger.TunnelConnect`：`BufferSize = 3`
            buffer_size: 3,
            machine_id: machine_id.clone(),
            node_id: node_id.clone(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: None,
        };
        if !master.proxy_forward(&info).await {
            self.inner.pending.lock().unwrap().remove(&id);
            log::warn!(
                "reverse proxy 端口 {port}：2353 ProxyForward 发不出去（没有 {node_id} 的 Master 边），断开 {peer}"
            );
            return;
        }
        log::debug!(
            "reverse proxy 端口 {port}：id={id} 已发 2353 ProxyForward（machine={machine_id} node={node_id}），等回连"
        );
        let mut target = match tokio::time::timeout(PAIR_TIMEOUT, rx).await {
            Ok(Ok(s)) => s,
            _ => {
                self.inner.pending.lock().unwrap().remove(&id);
                log::debug!("reverse proxy 端口 {port}：id={id} 5s 内没有回连，断开 {peer}");
                return;
            }
        };
        // C#：`if (length > 0) await token.TargetSocket.SendAsync(buffer1.Memory[..length])`
        if n > 0 {
            if let Err(e) = target.write_all(&buf[..n]).await {
                log::debug!("reverse proxy 端口 {port}：首包转发失败 id={id}: {e}");
                return;
            }
        }
        // C#：`Task.WhenAny(CopyToAsync(...), CopyToAsync(...))` → 用 tokio 的 copy_bidirectional
        match tokio::io::copy_bidirectional(&mut stream, &mut target).await {
            Ok((a, b)) => log::debug!("reverse proxy 端口 {port}：id={id} 结束（c→s {a} 字节 / s→c {b} 字节）"),
            Err(e) => log::debug!("reverse proxy 端口 {port}：id={id} 传输中断: {e}"),
        }
    }
}

/// 绑定监听：先试 `[::]` 双栈（C# `socket.IPv6Only(family, false)`），失败退 `0.0.0.0`。
async fn bind_dual(port: u16) -> std::io::Result<TcpListener> {
    // 双栈（C# `socket.IPv6Only(family, false)`）：tokio 的 TcpSocket 没暴露 IPV6_V6ONLY，
    // 用 socket2 设好再 `TcpListener::from_std`（std 监听默认非阻塞后才能进 tokio）
    if let Ok(sock) = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    ) {
        let _ = sock.set_only_v6(false);
        let addr: SocketAddr = SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 0], port));
        if sock.bind(&addr.into()).is_ok() && sock.listen(1024).is_ok() {
            sock.set_nonblocking(true).ok();
            let std_l: std::net::TcpListener = sock.into();
            if let Ok(l) = TcpListener::from_std(std_l) {
                return Ok(l);
            }
        }
    }
    let addr = SocketAddr::from(([0u8, 0, 0, 0], port));
    TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C# `UdpTargetCache.Timeout`（`DiffGreater(5 * 60 * 1000)`）/ `UdpTask`：
    /// 超过 5 分钟没流量的映射被摘掉，新鲜的保留；正好 5 分钟不算过期。
    #[test]
    fn udp_cleanup_drops_entries_older_than_5_minutes() {
        let proxy = ReverseProxy::new();
        let now = 1_000_000_000i64;
        let a: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:1002".parse().unwrap();
        let stale: SocketAddr = "127.0.0.1:1003".parse().unwrap();
        {
            let mut c = proxy.inner.udp_conns.lock().unwrap();
            c.insert(a, (b, now - 60_000)); // 1 分钟前：新鲜
            c.insert(b, (a, now - 60_000));
            c.insert(stale, (b, now - 301_000)); // 5 分钟 1 秒前：过期
        }
        assert_eq!(proxy.udp_cleanup_at(now), 1, "只摘 1 条过期的");
        {
            let c = proxy.inner.udp_conns.lock().unwrap();
            assert_eq!(c.len(), 2);
            assert!(c.contains_key(&a) && c.contains_key(&b), "新鲜的保留");
            assert!(!c.contains_key(&stale), "过期的摘掉");
        }
        // 边界：正好 5 分钟（300000 ms）不算过期（C# `DiffGreater` 是严格大于）
        proxy
            .inner
            .udp_conns
            .lock()
            .unwrap()
            .insert(stale, (b, now - 300_000));
        assert_eq!(proxy.udp_cleanup_at(now), 0, "正好 5 分钟不算过期");
    }
}
