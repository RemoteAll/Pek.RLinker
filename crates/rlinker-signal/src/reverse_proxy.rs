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
//! 4. **HTTP Host 路由**（C# `ReverseProxyTcp.GetHost`/`Write404` + `ReverseProxy.StartHttp`）：web 监听
//!    解析首包 `Host:` → `ReverseMaster::web_connect`（按域名查归属）→ 其余与 TCP 数据连接相同；
//!    失败写 `web/404.html` / `web/404_default.html` 模板（`{{msg}}` 替换，`HTTP/1.1 200 OK`）。
//!
//! 未接（下一步）：流量统计 / 限速（C# `TrafficCacheInfo` 的 `AddBytes`/`TryLimit`）。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::reverse_signal::{ReverseProxyInfo, PROTOCOL_TYPE_TCP, PROTOCOL_TYPE_UDP};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

use crate::reverse::{ReverseMaster, TrafficCache, WebRoute};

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
    /// 已起的端口监听（C# `tcpListens`）：port → (任务 AbortHandle, 流量缓存)
    listens: Mutex<HashMap<i32, (tokio::task::AbortHandle, Option<TrafficCache>)>>,
    /// 已登记的 HTTP 域名（C# `httpCaches`）：host → 流量缓存（`AddHttp` 建，`RemoveHttp` 摘）
    http_caches: Mutex<HashMap<String, TrafficCache>>,
    /// 已接入的 HTTP 连接（C# `httpConnections`）：id → (Host, 关闭信号)
    /// `remove_http` 会把同 Host 的在途连接关掉（C# `CloseClientSocket`）
    http_conns: Mutex<HashMap<u64, (String, oneshot::Sender<()>)>>,
    /// 已起的 UDP 端口监听（C# `udpListens`）：port → (AbortHandle, 流量缓存)
    udp_listens: Mutex<HashMap<i32, (tokio::task::AbortHandle, Option<TrafficCache>)>>,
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
                http_caches: Mutex::new(HashMap::new()),
                http_conns: Mutex::new(HashMap::new()),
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

    /// 登记一个 HTTP 域名（C# `AddHttp(host, super, bandwidth)`：不含 `.` 时补 `.{Config.Domain}`；
    /// 流量缓存由调用方 `add_traffic_cache` 建好后传进来）。
    pub fn add_http(&self, host: &str, config_domain: &str, cache: TrafficCache) {
        let h = if host.contains('.') {
            host.to_string()
        } else {
            format!("{host}.{config_domain}")
        };
        self.inner.http_caches.lock().unwrap().insert(h, cache);
    }

    /// 摘掉 HTTP 域名并关掉该 Host 的在途连接（C# `RemoveHttp`：`httpCaches.TryRemove(host)` 后
    /// `RemoveTrafficCache(cache.Cache.FlowId)`，再 `foreach (httpConnections.Where(c => c.Value.Host == host))
    /// CloseClientSocket`）。返回被摘掉的流量缓存 `FlowId`（调用方 `remove_traffic_cache`）。
    pub fn remove_http(&self, host: &str, config_domain: &str) -> Option<u64> {
        let h = if host.contains('.') {
            host.to_string()
        } else {
            format!("{host}.{config_domain}")
        };
        let flow_id = self
            .inner
            .http_caches
            .lock()
            .unwrap()
            .remove(&h)
            .map(|c| c.lock().unwrap().flow_id);
        let mut g = self.inner.http_conns.lock().unwrap();
        let ids: Vec<u64> = g
            .iter()
            .filter(|(_, (ch, _))| *ch == h)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some((_, tx)) = g.remove(&id) {
                let _ = tx.send(());
                log::debug!("reverse proxy：remove_http 关掉连接 id={id}（host={h}）");
            }
        }
        flow_id
    }

    /// C# `ReverseProxy.Start(port, bufferSize, groupid, super, bandwidth)` 的 TCP 部分：
    /// 绑定失败 → `Err(ex.Message)`（调用方拼 `port 【x】 add fail : <msg>`）；成功 → `Ok(())`。
    /// 单起一条 TCP 监听（不带流量缓存；`start_port` 走的是带缓存的那条路）。
    #[allow(dead_code)]
    pub async fn start_tcp(&self, master: ReverseMaster, port: i32) -> Result<(), String> {
        self.start_tcp_mode(master, port, false, None).await
    }

    /// C# `ReverseProxy.StartHttp(port, 3)`：`StartTcp(port, isweb: true, bufferSize: 3,
    /// groupid: "3494B7B2-1D9E-4DA2-B4F7-8C439EB03912", cache: null)`——
    /// 只起 TCP（不按端口查归属，改按首包 `Host:` 头路由）。
    pub async fn start_http(&self, master: ReverseMaster, port: i32) -> Result<(), String> {
        self.start_tcp_mode(master, port, true, None).await
    }

    async fn start_tcp_mode(
        &self,
        master: ReverseMaster,
        port: i32,
        is_web: bool,
        cache: Option<TrafficCache>,
    ) -> Result<(), String> {
        if port <= 0 || port > 65535 {
            return Err(format!("port {port} out of range"));
        }
        // C# `StartTcp` 不先 Stop；这里是既有的防重入（顺手摘掉旧监听那条流量缓存，等价 `StopTcp`）
        if let Some(fid) = self.stop_tcp(port) {
            master.remove_traffic_cache(fid);
        }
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
        let accept_cache = cache.clone();
        let handle = tokio::spawn(async move {
            me.accept_loop(master, port, listener, is_web, accept_cache)
                .await;
        });
        self.inner
            .listens
            .lock()
            .unwrap()
            .insert(port, (handle.abort_handle(), cache));
        log::info!(
            "reverse proxy：TCP 监听已起 0.0.0.0:{port}（flag={} isweb={is_web}）",
            String::from_utf8_lossy(FLAG)
        );
        Ok(())
    }

    /// C# `ReverseProxy.Stop(port)` = `StopTcp(port)` + `StopUdp(port)`。
    /// 返回被摘掉的流量缓存 `FlowId`（C# `StopTcp` 里的 `RemoveTrafficCache(userToken.Cache.Cache.FlowId)`，
    /// 由调用方 `remove_traffic_cache`）。
    pub fn stop(&self, port: i32) -> Option<u64> {
        let flow_id = self.stop_tcp(port);
        self.stop_udp(port);
        flow_id
    }

    /// C# `ReverseProxy.StopTcp(port)`：摘掉 TCP 监听、中止任务，并交回它的流量缓存 `FlowId`。
    pub fn stop_tcp(&self, port: i32) -> Option<u64> {
        if let Some((h, cache)) = self.inner.listens.lock().unwrap().remove(&port) {
            h.abort();
            log::info!("reverse proxy：TCP 监听已停 {port}");
            return cache.map(|c| c.lock().unwrap().flow_id);
        }
        None
    }

    /// 该端口当前是否有 UDP 监听（C# `udpListens.ContainsKey(port)`；当前只在测试里断言）。
    #[allow(dead_code)]
    pub fn is_listening_udp(&self, port: i32) -> bool {
        self.inner.udp_listens.lock().unwrap().contains_key(&port)
    }

    /// C# `ReverseProxy.Start(port, bufferSize, groupid, super, bandwidth)`：先 `AddTrafficCache(super, bandwidth)`，
    /// 再 `StartTcp` + `StartUdp`（两条监听共用这一条流量缓存）；任一失败 → 清掉已起的监听与缓存并回 `Err(msg)`。
    pub async fn start_port(
        &self,
        master: ReverseMaster,
        port: i32,
        super_: bool,
        bandwidth: f64,
        group_id: &str,
    ) -> Result<(), String> {
        let cache = master.add_traffic_cache(super_, bandwidth, &port.to_string(), group_id);
        self.start_tcp_mode(master.clone(), port, false, Some(cache.clone()))
            .await?;
        if let Err(e) = self.start_udp(master.clone(), port, Some(cache)).await {
            // C# 这里让 TCP 监听遗留（异常被 catch 掉）；本项目选择清干净（既有行为）
            if let Some(fid) = self.stop_tcp(port) {
                master.remove_traffic_cache(fid);
            }
            return Err(e);
        }
        Ok(())
    }

    /// C# `ReverseProxy.StartUdp(port, bufferSize, groupid, cache)`：`0.0.0.0:port` UDP 监听（`EnableBroadcast` 同开）。
    pub async fn start_udp(
        &self,
        master: ReverseMaster,
        port: i32,
        cache: Option<TrafficCache>,
    ) -> Result<(), String> {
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
        let udp_cache = cache.clone();
        let handle = tokio::spawn(async move {
            me.udp_loop(master, port, sock, udp_cache).await;
        });
        self.inner
            .udp_listens
            .lock()
            .unwrap()
            .insert(port, (handle.abort_handle(), cache));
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

    /// C# `ReverseProxy.StopUdp(port)`（注意：C# 的 `StopUdp` **不**摘流量缓存，摘缓存在 `StopTcp` 里）。
    pub fn stop_udp(&self, port: i32) {
        if let Some((h, _)) = self.inner.udp_listens.lock().unwrap().remove(&port) {
            h.abort();
            log::info!("reverse proxy：UDP 监听已停 {port}");
        }
    }

    /// C# `ReverseProxyUdp.BindReceive` 的收包循环。
    async fn udp_loop(
        &self,
        master: ReverseMaster,
        port: i32,
        sock: Arc<UdpSocket>,
        cache: Option<TrafficCache>,
    ) {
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
                // C# `if (token.Cache != null)`：先扣配额（`AddBytes == false` → 丢包），
                // 再整机限速、单条限速（`TryLimitPacket` 桶不够即丢包）
                if let Some(c) = &cache {
                    if !master.add_bytes(c, n as i64) {
                        log::debug!("reverse proxy UDP 端口 {port}：月度流量配额耗尽，丢包（{n} 字节）");
                        continue;
                    }
                    if master.need_limit_total() && !master.try_limit_total_packet(n as i32) {
                        continue;
                    }
                    if c.lock().unwrap().limit.need_limit()
                        && !c.lock().unwrap().limit.try_limit_packet(n as i32)
                    {
                        continue;
                    }
                }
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

    async fn accept_loop(
        self,
        master: ReverseMaster,
        port: i32,
        listener: TcpListener,
        is_web: bool,
        cache: Option<TrafficCache>,
    ) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let me = self.clone();
                    let m = master.clone();
                    let c = cache.clone();
                    tokio::spawn(async move {
                        me.handle_conn(m, port, stream, peer, is_web, c).await;
                    });
                }
                Err(e) => {
                    log::warn!("reverse proxy 端口 {port} accept 失败: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// 一条新连接：先判「回连（flag + id）」还是「数据连接」（web 监听按首包 `Host:` 路由）。
    async fn handle_conn(
        &self,
        master: ReverseMaster,
        port: i32,
        mut stream: TcpStream,
        peer: SocketAddr,
        is_web: bool,
        cache: Option<TrafficCache>,
    ) {
        // C# `BindReceive` 一进来就 `ulong id = ns.Increment()`（回连包也占号）
        let id = self.next_id();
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
        // 数据连接：web 监听按 `Host:` 头走域名（C# `if (token.IsWeb)`），普通监听按端口走
        // （`TunnelConnect` → `ReverseServerCahing.TryGet(port)`）。
        let mut http_close: Option<oneshot::Receiver<()>> = None;
        let (machine_id, node_id, domain, traffic) = if is_web {
            // C# `httpConnections.TryAdd(id, token)`（Host 先空，解析后回填）
            let (tx, rx) = oneshot::channel::<()>();
            self.inner
                .http_conns
                .lock()
                .unwrap()
                .insert(id, (String::new(), tx));
            http_close = Some(rx);
            let host = match get_host(&buf[..n]) {
                Some(h) => h,
                // C# `GetHost`：首包没有 `\r\n` → `Slice(start, -1)` 抛异常 → 上层 catch → 直接关门
                None => {
                    log::debug!("reverse proxy web 端口 {port}：首包没有 CRLF，断开 {peer}");
                    self.inner.http_conns.lock().unwrap().remove(&id);
                    return;
                }
            };
            if let Some(e) = self.inner.http_conns.lock().unwrap().get_mut(&id) {
                e.0 = host.clone();
            }
            if host.trim().is_empty() {
                // C# `string.IsNullOrWhiteSpace(token.Host)` → `Write404(..., "Http host not found")`
                log::debug!("reverse proxy web 端口 {port}：首包没有 Host 头（{peer}）");
                write_404(&mut stream, &buf[..n], "Http host not found").await;
                self.inner.http_conns.lock().unwrap().remove(&id);
                return;
            }
            match master.web_connect(&host) {
                WebRoute::Ok {
                    machine_id,
                    node_id,
                    domain,
                } => {
                    // C# `httpCaches.TryGetValue(token.Host, out cache)`（没登记 → 不计量不限速）
                    let t = self.inner.http_caches.lock().unwrap().get(&host).cloned();
                    (machine_id, node_id, domain, t)
                }
                WebRoute::Err(err) => {
                    log::debug!(
                        "reverse proxy web 端口 {port}：Host={host} 路由失败：{err}（{peer}）"
                    );
                    write_404(&mut stream, &buf[..n], &err).await;
                    self.inner.http_conns.lock().unwrap().remove(&id);
                    return;
                }
                // C# `host.Substring(0, host.Length - domain.Length - 1)` 越界抛异常 → 直接关门（不写 404）
                WebRoute::Close => {
                    log::debug!(
                        "reverse proxy web 端口 {port}：Host={host} 减去 Config.Domain 越界，断开 {peer}"
                    );
                    self.inner.http_conns.lock().unwrap().remove(&id);
                    return;
                }
            }
        } else {
            // C# `TunnelConnect`：`ReverseServerCahing.TryGet(port, out machineId, out nodeid)`，
            // 未命中时两个变量是空串，**仍然**照发 `ProxyForward`（找不到边 → false → `Proxy node fail`）
            let (machine_id, node_id) = master.cahing_get_port(port).unwrap_or_default();
            if machine_id.trim().is_empty() || node_id.trim().is_empty() {
                log::warn!(
                    "reverse proxy 端口 {port}：ReverseServerCahing 没有归属（machine={machine_id:?} node={node_id:?}，{peer}）"
                );
            }
            (machine_id, node_id, String::new(), cache)
        };
        // ★ 先登记等待者再发 2353（C# 是先发后登记，存在竞态；提前登记行为等价且更稳）
        let (tx, rx) = oneshot::channel::<TcpStream>();
        self.inner.pending.lock().unwrap().insert(id, tx);
        let info = ReverseProxyInfo {
            id,
            domain,
            remote_port: port,
            // C# `TunnelConnect` / `WebConnect`：`BufferSize = 3`
            buffer_size: 3,
            machine_id: machine_id.clone(),
            node_id: node_id.clone(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: None,
        };
        if !master.proxy_forward(&info).await {
            self.inner.pending.lock().unwrap().remove(&id);
            self.inner.http_conns.lock().unwrap().remove(&id);
            log::warn!(
                "reverse proxy 端口 {port}：2353 ProxyForward 发不出去（没有 {node_id} 的 Master 边），写 404 并断开 {peer}"
            );
            write_404(&mut stream, &buf[..n], "Proxy node fail").await;
            return;
        }
        log::debug!(
            "reverse proxy 端口 {port}：id={id} 已发 2353 ProxyForward（machine={machine_id} node={node_id} isweb={is_web}），等回连"
        );
        // 等回连（web 连接还可能被 `remove_http` 关掉 → 一起等）
        let wait_res = {
            let wait = tokio::time::timeout(PAIR_TIMEOUT, rx);
            match http_close.as_mut() {
                Some(c) => tokio::select! {
                    r = wait => r,
                    _ = &mut *c => {
                        self.inner.pending.lock().unwrap().remove(&id);
                        self.inner.http_conns.lock().unwrap().remove(&id);
                        log::debug!("reverse proxy web 端口 {port}：id={id} 等回连时被 remove_http 关闭（{peer}）");
                        return;
                    }
                },
                None => wait.await,
            }
        };
        let mut target = match wait_res {
            Ok(Ok(s)) => s,
            _ => {
                self.inner.pending.lock().unwrap().remove(&id);
                self.inner.http_conns.lock().unwrap().remove(&id);
                log::debug!("reverse proxy 端口 {port}：id={id} 5s 内没有回连，断开 {peer}");
                return;
            }
        };
        // C#：`if (length > 0) await token.TargetSocket.SendAsync(buffer1.Memory[..length])`
        if n > 0 {
            if let Err(e) = target.write_all(&buf[..n]).await {
                self.inner.http_conns.lock().unwrap().remove(&id);
                log::debug!("reverse proxy 端口 {port}：首包转发失败 id={id}: {e}");
                return;
            }
        }
        // C#：`Task.WhenAny(CopyToAsync(...), CopyToAsync(...))`；每个方向每读一块都过
        // `AddBytes`（月度配额）+ 整机 / 单条限速（见 `pump`）
        let copied = match http_close.as_mut() {
            Some(c) => tokio::select! {
                r = pump_both(&master, &traffic, &mut stream, &mut target) => r,
                _ = &mut *c => {
                    self.inner.http_conns.lock().unwrap().remove(&id);
                    log::debug!("reverse proxy web 端口 {port}：id={id} 传输中被 remove_http 关闭");
                    return;
                }
            },
            None => pump_both(&master, &traffic, &mut stream, &mut target).await,
        };
        self.inner.http_conns.lock().unwrap().remove(&id);
        match copied {
            Ok(n) => log::debug!("reverse proxy 端口 {port}：id={id} 结束（先结束方向 {n} 字节）"),
            Err(e) => log::debug!("reverse proxy 端口 {port}：id={id} 传输中断: {e}"),
        }
    }
}

/// C# `ReverseProxyTcp.CopyToAsync` 的单方向循环：读 → `AddBytes`（月度配额耗尽 → 结束本方向）→
/// 整机限速 / 单条限速 pacing（`TryLimit` + 30ms 一轮）→ 写对端。
async fn pump<R, W>(
    master: &ReverseMaster,
    cache: &Option<TrafficCache>,
    src: &mut R,
    dst: &mut W,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // C# `MemoryPool.Rent((1 << token.BufferSize) * 1024)`，BufferSize = 3 → 8KB
    let mut buf = vec![0u8; 8 * 1024];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        if let Some(c) = cache {
            // C# `if (reverseServerNodeTransfer.AddBytes(trafficCacheInfo, bytesRead) == false) break;`
            if !master.add_bytes(c, n as i64) {
                log::debug!("reverse proxy：月度流量配额耗尽，本方向停止转发（已 {total} 字节）");
                return Ok(total);
            }
            // C# 总速度：`TryLimit(ref length)` 后 `while (length > 0) { await Task.Delay(30); ... }`
            if master.need_limit_total() {
                let mut left = n as i32;
                master.try_limit_total(&mut left);
                while left > 0 {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    master.try_limit_total(&mut left);
                }
            }
            // C# 单个速度：`trafficCacheInfo.Limit`
            if c.lock().unwrap().limit.need_limit() {
                let mut left = n as i32;
                c.lock().unwrap().limit.try_limit(&mut left);
                while left > 0 {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    c.lock().unwrap().limit.try_limit(&mut left);
                }
            }
        }
        dst.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

/// C# `Task.WhenAny(CopyToAsync(source→target), CopyToAsync(target→source))`：两方向各跑一遍
/// `pump`，谁先结束（EOF / 配额耗尽 / 出错）就收尾，返回先结束那个方向转发的字节数。
async fn pump_both(
    master: &ReverseMaster,
    cache: &Option<TrafficCache>,
    client: &mut TcpStream,
    target: &mut TcpStream,
) -> std::io::Result<u64> {
    let (mut cr, mut cw) = client.split();
    let (mut tr, mut tw) = target.split();
    let a = pump(master, cache, &mut cr, &mut tw);
    let b = pump(master, cache, &mut tr, &mut cw);
    tokio::pin!(a);
    tokio::pin!(b);
    tokio::select! {
        r = &mut a => r,
        r = &mut b => r,
    }
}

/// C# `ReverseProxyTcp.getBytes = UTF8("GET / HTTP/")`：首包不是它就不写 404 页，直接关门。
const GET_BYTES: &[u8] = b"GET / HTTP/";
/// C# `hostBytes = UTF8("Host: ")`。
const HOST_BYTES: &[u8] = b"Host: ";
/// C# `wrapBytes = UTF8("\r\n")`。
const WRAP_BYTES: &[u8] = b"\r\n";

/// 子串查找（C# `Span.IndexOf`）。
fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// C# `ReverseProxyTcp.GetHost(buffer)`：取 `Host: ` 之后、`\r\n` 之前（再被 `:` 截断）的值。
/// - 没有 `Host: ` → `Some("")`（C# 返回 `string.Empty` → 之后按「没有 Host」走 404）；
/// - 没有 `\r\n` → `None`（C# `Slice(start, -1)` 抛异常 → 上层 catch → 直接关门）。
fn get_host(buf: &[u8]) -> Option<String> {
    let Some(start) = find_sub(buf, HOST_BYTES) else {
        return Some(String::new());
    };
    let rest = &buf[start + HOST_BYTES.len()..];
    let Some(mut length) = find_sub(rest, WRAP_BYTES) else {
        return None;
    };
    if let Some(c) = rest[..length].iter().position(|b| *b == b':') {
        // C# `if (length1 > 0) length = length1;`
        if c > 0 {
            length = c;
        }
    }
    Some(String::from_utf8_lossy(&rest[..length]).into_owned())
}

/// C# `ReverseProxyTcp.Write404(token, buffer, error)`：首包不是 `GET / HTTP/` → `false`；
/// 读 `web/404.html`（无则 `web/404_default.html`；空/读不到 → `false`）→ `{{msg}}` 换成 `error` →
/// 回 `HTTP/1.1 200 OK` + `Content-Length: {f0f.Length}`（C# 用的是**字符串长度**，即 UTF-16 码元数）。
async fn write_404<W>(stream: &mut W, buf: &[u8], error: &str) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    // C# 传整块 8KB 缓冲区（未读部分是池里的旧数据）；这里只比真正读到的字节
    if buf.len() < GET_BYTES.len() || &buf[..GET_BYTES.len()] != GET_BYTES {
        return false;
    }
    let Some(page) = read_404_page() else {
        return false;
    };
    if page.trim().is_empty() {
        return false;
    }
    let page = page.replace("{{msg}}", error);
    // C# `f0f.Length` = UTF-16 码元数
    let content_length: usize = page.chars().map(|c| c.len_utf16()).sum();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nContent-type: text/html\r\nServer: linker\r\nConnection: close\r\n\r\n{page}"
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    true
}

/// C# `Path.Join(Helper.CurrentDirectory, "web", "404.html")` → `web/404_default.html`
/// （C# 启动时 `Directory.SetCurrentDirectory(AppContext.BaseDirectory)`，即 exe 目录）。
fn read_404_page() -> Option<String> {
    let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("./"));
    let exact = dir.join("web").join("404.html");
    if exact.is_file() {
        return std::fs::read_to_string(&exact).ok();
    }
    let dflt = dir.join("web").join("404_default.html");
    if dflt.is_file() {
        return std::fs::read_to_string(&dflt).ok();
    }
    None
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

    /// C# `GetHost(buffer)`：取 `Host: ` 到 `\r\n`（再被 `:` 截断）之间；
    /// 无 `Host: ` → 空串；无 `\r\n` → C# 抛异常（`None`）；大小写敏感（`host:` 不算）。
    #[test]
    fn get_host_matches_csharp() {
        assert_eq!(
            get_host(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"),
            Some("a.example".to_string())
        );
        assert_eq!(
            get_host(b"GET / HTTP/1.1\r\nhost: bad\r\nHost: b.example:8080\r\n\r\n"),
            Some("b.example".to_string()),
            "`Host:` 后的 `:端口` 要截掉；小写 `host:` 不算"
        );
        assert_eq!(
            get_host(b"GET / HTTP/1.1\r\n\r\n"),
            Some(String::new()),
            "没有 Host 头 → 空串（不算异常）"
        );
        assert_eq!(
            get_host(b"GET / HTTP/1.1\r\nHost: a.example"),
            None,
            "没有 CRLF → C# `Slice(start, -1)` 抛异常"
        );
        assert_eq!(get_host(b"hello"), Some(String::new()), "非 HTTP 首包 → 空串");
    }

    /// C# `Write404`：首包不是 `GET / HTTP/` → 不写（`false`）→ 调用方直接关门。
    #[tokio::test]
    async fn write_404_requires_http_get_prefix() {
        let (mut a, _b) = tokio::io::duplex(4096);
        // 没有 `GET / HTTP/` 前缀：直接 false（不读模板）
        assert!(!write_404(&mut a, b"hello world", "x").await);
        assert!(!write_404(&mut a, b"GET / HTT", "x").await, "不足 10 字节也算不匹配");
    }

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
