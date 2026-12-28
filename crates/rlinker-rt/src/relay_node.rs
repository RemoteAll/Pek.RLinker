//! 中继节点（C# `linker.messenger.relay\server\RelayServerResolver.cs`，首字节 `ResolverType.Relay = 2`）。
//!
//! 节点收到首字节 `2` 后：读 `[u32 LE 密文长度][密文]` → `relay_decode` → `RelayMessageInfo`；
//! 用 `{FromId}->{ToId}->{FlowId}`（Ask）或 `{ToId}->{FromId}->{FlowId}`（Answer）查中继许可：
//!
//! - Ask：立刻回 `0x01`，登记等待（15s 超时）；等到 Answer 配对后给 Answer 回 `0x01`，随后**双向透传**字节；
//! - Answer：取走等待的 Ask socket → 交给它回 `0x01` 并透传；没有等待者就直接关；
//! - 解密/解析失败、查不到许可 → 回 `0x00` 并关（C# `Helper.FalseArray`）。
//!
//! 偏差（待下一步接主控）：C# 节点通过 messenger `2112 GetCache` 向主控要 `RelayCacheInfo`（含带宽/用户校验），
//! 这里先由同进程的 `add_cache` 直接登记（`rlinker-signal` 主控 2103 Ask 时登记），带宽/白名单校验未做。
//!
//! 第 172 步：补齐节点侧 C# `RelayServerResolver` + `NodeTransfer` 的「许可校验 + 流量记账 + 限速」：
//! - `Validate(TunnelProtocolType.Tcp)`：节点 `Protocol` 不含 Tcp → 直接关连接（连握手报文都不读）；
//! - `Validate(relayCache)`（仅 Ask）：`Connections == 0 || Connections*2 > ConnectionNum` 且
//!   `DataEachMonth == 0 || (DataEachMonth > 0 && DataRemain > 0)` → 不然回 `0x00` 并关；
//! - 配对后：`AddTrafficCache`（单流限速 = `bandwidth >= 0 ? bandwidth : 节点 Bandwidth`）+ `IncrementConnectionNum`；
//!   每块 `AddBytes`（节点总字节 + 单流 `Sendt`，`DataRemain <= 0` → 关源断开）+ 总限速/单流限速的 30ms 补扣循环；
//!   结束时 `DecrementConnectionNum` + `RemoveTrafficCache`；
//! - `reset_node_bytes()`：把各流 `Sendt` 取走清零（signal 每 3s 据此扣 `DataRemain`）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::relay_signal::{
    relay_handshake_frame, RelayMessageInfo, RELAY_TYPE_ASK, RESOLVER_TYPE_RELAY,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::speed_limit::{limit_bytes_of_bandwidth_mb, SpeedLimit};

/// 中继许可 TTL（C# `RelayServerMasterTransfer.AddRelay` → `relayCaching.TryAdd(key, cache, 15000)`）。
pub const RELAY_CACHE_TTL_MS: u64 = 15_000;

/// 第 172 步：C# `RelayServerConfigInfo`（`IRelayServerConfigStore.cs:37`）里节点限速/配额用的那几个字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayNodeLimits {
    /// C# `TunnelProtocolType Protocol`（位标志：1=Tcp、2=Udp；默认 1）
    pub protocol: u8,
    /// C# `Connections`（并发连接上限；0 = 不限）
    pub connections: i32,
    /// C# `Bandwidth`（节点总带宽 MB/s；0 = 不限）
    pub bandwidth: i32,
    /// C# `DataEachMonth`（每月流量 GB；0 = 不限）
    pub data_each_month: i32,
    /// C# `DataRemain`（本月剩余字节；小于 0 当 0）
    pub data_remain: i64,
}

impl Default for RelayNodeLimits {
    fn default() -> Self {
        Self {
            // C# `RelayServerNodeInfo.Protocol` 默认 `TunnelProtocolType.Tcp`
            protocol: 1,
            connections: 0,
            bandwidth: 0,
            data_each_month: 0,
            data_remain: 0,
        }
    }
}

/// 一条中继流的流量上下文（C# `RelayTrafficCacheInfo` + `TrafficCacheInfo`）。
#[derive(Debug, Clone)]
pub struct RelayTraffic {
    pub key: String,
    /// 生效带宽 MB/s（`0` = 不限；已按 C# `AddTrafficCache(cache)` 将 `< 0` 回退成节点 `Config.Bandwidth`）
    pub bandwidth: f64,
    pub limit: SpeedLimit,
    pub sendt: i64,
}

/// 中继许可条目（第 173 步：C# 节点侧的 `RelayCacheInfo` 副本）。
///
/// C# `RelayCacheInfo : CacheInfo`，`CacheInfo.Bandwidth` 默认 `double.MinValue`（`< 0` → 用节点
/// `Config.Bandwidth`）；主控 `RelayServerMasterTransfer.TryGetRelayCache` 会把它算成
/// 白名单 `Min` / `super ? 0 : -1` 再发给节点。
#[derive(Debug, Clone, Copy)]
struct CacheEntry {
    expire_at: std::time::Instant,
    bandwidth: f64,
}

/// 中继节点处理 `/api`（C# `RelayServerResolver`）：等待表 + 中继许可（键 → 过期时刻）。
#[derive(Clone, Default)]
pub struct RelayNode {
    /// 流程键 → 等待中的 Ask 侧 socket
    waiters: Arc<Mutex<HashMap<String, oneshot::Sender<TcpStream>>>>,
    /// 中继许可（键同上）；C# 里是 `RelayServerMasterTransfer.AddRelay` 下发、节点 `2112 GetCache` 取
    caches: Arc<Mutex<HashMap<String, CacheEntry>>>,
    /// flow 统计（C# `FlowRelay.Add(key, fromName, toName, groupId, bytesRead, bytesRead)`）
    flow: Arc<Mutex<Option<Arc<rlinker_core::flow_stats::FlowStats>>>>,
    /// 中继许可 → `(from_name, to_name, group_id)`（C# `cache1.FromName/ToName/GroupId`）
    names: Arc<Mutex<HashMap<String, (String, String, String)>>>,
    /// 第 172 步：节点限额快照（C# `NodeTransfer.Config`）
    limits: Arc<Mutex<RelayNodeLimits>>,
    /// 第 172 步：当前中继连接数（C# `nodeReportTransfer.ConnectionNum`）
    conn_num: Arc<AtomicI32>,
    /// 第 172 步：节点累计字节（C# `nodeReportTransfer` 的字节累加，上报 `BandwidthRatio` 用）
    node_bytes: Arc<AtomicI64>,
    /// C# `NodeReportTransfer.lastBytes`（`take_ratios` 的上次快照）
    last_bytes: Arc<AtomicI64>,
    /// 第 172 步：总限速（C# `NodeTransfer.limitTotal`；按 `Config.Bandwidth`）
    total_limit: Arc<Mutex<SpeedLimit>>,
    /// 第 172 步：在流量计费的流程（C# `NodeTransfer.trafficDict`，按 `FlowId`）
    traffic: Arc<Mutex<HashMap<u64, Arc<Mutex<RelayTraffic>>>>>,
}

/// C# `RelayServerNodeTransfer.TryGetRelayCache` 的键：Ask 用 `{from}->{to}->{flow}`，Answer 反着写。
/// 注意 Answer 报文的 `FromId`/`ToId` 在 C# 里已经互换（应答方填自己的 Local/Remote），所以两边算出来是同一个键。
pub fn relay_cache_key(mtype: u8, from_id: &str, to_id: &str, flow_id: u64) -> String {
    if mtype == RELAY_TYPE_ASK {
        format!("{from_id}->{to_id}->{flow_id}")
    } else {
        format!("{to_id}->{from_id}->{flow_id}")
    }
}

impl RelayNode {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条中继许可（C# `AddRelay` + `TryGetRelayCache` 命中；TTL 15s，同 C# 缓存）。
    pub fn add_cache(&self, from_id: &str, to_id: &str, flow_id: u64) {
        self.add_cache_ttl(from_id, to_id, flow_id, Duration::from_millis(RELAY_CACHE_TTL_MS));
    }

    /// 带 TTL 登记中继许可（测试用；带宽取 C# 默认 `double.MinValue` → 用节点带宽）。
    pub fn add_cache_ttl(&self, from_id: &str, to_id: &str, flow_id: u64, ttl: Duration) {
        self.add_cache_ttl_bandwidth(from_id, to_id, flow_id, ttl, f64::MIN);
    }

    /// 带 TTL + 许可带宽登记中继许可（第 173 步：C# `RelayCacheInfo.Bandwidth`）。
    pub fn add_cache_ttl_bandwidth(
        &self,
        from_id: &str,
        to_id: &str,
        flow_id: u64,
        ttl: Duration,
        bandwidth: f64,
    ) {
        let now = std::time::Instant::now();
        let mut map = self.caches.lock().unwrap();
        map.retain(|_, e| e.expire_at > now);
        map.insert(
            relay_cache_key(RELAY_TYPE_ASK, from_id, to_id, flow_id),
            CacheEntry {
                expire_at: now + ttl,
                bandwidth,
            },
        );
    }

    /// 带名字 + 许可带宽登记中继许可（C# `AddRelay` 的 `FromName/ToName/GroupId`，供 `FlowRelay` 记账；
    /// `bandwidth` = 主控 `TryGetRelayCache` 算好的 `RelayCacheInfo.Bandwidth`，节点据此做单流限速）。
    pub fn add_cache_named(
        &self,
        from_id: &str,
        to_id: &str,
        flow_id: u64,
        from_name: &str,
        to_name: &str,
        group_id: &str,
        bandwidth: f64,
    ) {
        self.add_cache_ttl_bandwidth(
            from_id,
            to_id,
            flow_id,
            Duration::from_millis(RELAY_CACHE_TTL_MS),
            bandwidth,
        );
        self.names.lock().unwrap().insert(
            relay_cache_key(RELAY_TYPE_ASK, from_id, to_id, flow_id),
            (from_name.to_string(), to_name.to_string(), group_id.to_string()),
        );
    }

    /// 挂 flow 统计器（C# `FlowRelay`）。
    pub fn set_flow_stats(&self, s: Arc<rlinker_core::flow_stats::FlowStats>) {
        *self.flow.lock().unwrap() = Some(s);
    }

    pub fn remove_cache(&self, from_id: &str, to_id: &str, flow_id: u64) {
        self.caches
            .lock()
            .unwrap()
            .remove(&relay_cache_key(RELAY_TYPE_ASK, from_id, to_id, flow_id));
    }

    pub fn cache_len(&self) -> usize {
        self.caches.lock().unwrap().len()
    }

    /// 正在等待应答方的流程数（诊断/测试用）。
    pub fn waiter_len(&self) -> usize {
        self.waiters.lock().unwrap().len()
    }

    // ---- 第 172 步：节点限额（C# `NodeTransfer.Config`）与统计 ----

    /// C# 构造时的 `limitTotal.SetLimit(ceil(Bandwidth*1024*1024/8))` + 写入 `Config` 快照。
    pub fn set_limits(&self, l: RelayNodeLimits) {
        *self.limits.lock().unwrap() = l;
        self.total_limit
            .lock()
            .unwrap()
            .set_limit(limit_bytes_of_bandwidth_mb(l.bandwidth));
    }

    pub fn limits(&self) -> RelayNodeLimits {
        *self.limits.lock().unwrap()
    }

    /// C# `nodeReportTransfer.ConnectionNum`（当前中继连接数）。
    pub fn connection_num(&self) -> i32 {
        self.conn_num.load(Ordering::SeqCst)
    }

    /// C# `nodeReportTransfer` 的节点累计字节（上报 `BandwidthRatio` 用）。
    pub fn node_bytes(&self) -> i64 {
        self.node_bytes.load(Ordering::SeqCst)
    }

    /// 取走节点累计字节并清零（5s 上报算差值，C# `send_reports` 里的 `bytes - lastBytes`）。
    ///
    /// 第 172 步修正：C# 的 `bytes` 是**只增不减**的累计值，`take_ratios` 用 `bytes - lastBytes`
    /// 自己存快照；原实现用 `swap(0)` 会与 3s 的流量结算互相吃掉字节 → 改为非破坏式差值。
    pub fn take_bytes_diff(&self) -> i64 {
        let now = self.node_bytes.load(Ordering::SeqCst);
        let last = self.last_bytes.swap(now, Ordering::SeqCst);
        (now - last).max(0)
    }

    /// 正在计费的中继流数（C# `trafficDict.Count`）。
    pub fn traffic_len(&self) -> usize {
        self.traffic.lock().unwrap().len()
    }

    /// C# `RelayServerNodeTransfer.Validate(TunnelProtocolType.Tcp)`：`(Protocol & Tcp) == Tcp`。
    pub fn validate_protocol(&self, proto: u8) -> bool {
        (self.limits.lock().unwrap().protocol & proto) == proto
    }

    /// C# `RelayServerNodeTransfer.Validate(RelayCacheInfo)`（仅 Ask 调）：
    /// `Connections == 0 || Connections*2 > ConnectionNum` 且
    /// `DataEachMonth == 0 || (DataEachMonth > 0 && DataRemain > 0)`。
    pub fn validate_cache(&self) -> bool {
        let l = *self.limits.lock().unwrap();
        let conn_ok = l.connections == 0 || l.connections * 2 > self.connection_num();
        let bytes_ok = l.data_each_month == 0 || (l.data_each_month > 0 && l.data_remain > 0);
        if !conn_ok {
            log::debug!(
                "relay  validate connection false,{}/{}",
                self.connection_num(),
                l.connections * 2
            );
        }
        if !bytes_ok {
            log::debug!(
                "relay  ValidateBytes false,{}bytes/{}gb",
                l.data_remain,
                l.data_each_month
            );
        }
        conn_ok && bytes_ok
    }

    /// C# `NodeTransfer.AddTrafficCache` + `SetLimit`：
    /// `bandwidth < 0` → 回退节点 `Config.Bandwidth`；否则 `ceil(bandwidth*1024*1024/8)`（`<= 0` → 不限速）。
    pub fn add_traffic_cache(
        &self,
        flow_id: u64,
        key: &str,
        bandwidth: f64,
    ) -> Arc<Mutex<RelayTraffic>> {
        let bw = if bandwidth < 0.0 {
            self.limits.lock().unwrap().bandwidth as f64
        } else {
            bandwidth
        };
        let mut limit = SpeedLimit::new();
        limit.set_limit(if bw <= 0.0 {
            0
        } else {
            ((bw * 1024.0 * 1024.0) / 8.0).ceil() as u64
        });
        let t = Arc::new(Mutex::new(RelayTraffic {
            key: key.to_string(),
            bandwidth: bw,
            limit,
            sendt: 0,
        }));
        self.traffic.lock().unwrap().insert(flow_id, t.clone());
        t
    }

    /// C# `NodeTransfer.RemoveTrafficCache(cache)`。
    pub fn remove_traffic_cache(&self, flow_id: u64) {
        self.traffic.lock().unwrap().remove(&flow_id);
    }

    /// C# `NodeTransfer.AddBytes(cache, length)`：节点字节累加；`DataEachMonth == 0` → 直接 true；
    /// 否则累到单流 `Sendt`，回 `DataRemain > 0`（false → 调用方关源断开）。
    pub fn add_bytes(&self, cache: &Arc<Mutex<RelayTraffic>>, length: i64) -> bool {
        self.node_bytes.fetch_add(length, Ordering::SeqCst);
        let l = *self.limits.lock().unwrap();
        if l.data_each_month == 0 {
            return true;
        }
        cache.lock().unwrap().sendt += length;
        l.data_remain > 0
    }

    /// C# `NodeTransfer.ResetNodeBytes()` 的字节部分：把各流 `Sendt` 取走清零，返回待扣总量。
    pub fn reset_node_bytes(&self) -> i64 {
        let mut total = 0i64;
        for t in self.traffic.lock().unwrap().values() {
            let mut tr = t.lock().unwrap();
            total += tr.sendt;
            tr.sendt = 0;
        }
        total
    }

    /// C# `NodeTransfer.TryLimit(ref length)`（总限速）。
    pub fn try_total_limit(&self, length: &mut usize) {
        self.total_limit.lock().unwrap().try_limit(length);
    }

    /// C# `NodeTransfer.NeedLimit(cache)`：`limitTotal.NeedLimit()`。
    pub fn need_total_limit(&self) -> bool {
        self.total_limit.lock().unwrap().need_limit()
    }

    /// 查许可（C# `TryGetRelayCache`：过期即视为没有）。
    fn has_cache(&self, key: &str) -> bool {
        self.cache_bandwidth(key).is_some()
    }

    /// 第 173 步：取许可里的带宽（C# `RelayCacheInfo.Bandwidth`；过期的顺手摘掉）。
    pub fn cache_bandwidth(&self, key: &str) -> Option<f64> {
        let now = std::time::Instant::now();
        let mut map = self.caches.lock().unwrap();
        match map.get(key) {
            Some(e) if e.expire_at > now => Some(e.bandwidth),
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    /// 第 173 步：正在计费的某条流的生效带宽（诊断/测试用；`None` = 该 flow 不在表里）。
    pub fn traffic_bandwidth(&self, flow_id: u64) -> Option<f64> {
        let map = self.traffic.lock().unwrap();
        map.get(&flow_id).map(|t| t.lock().unwrap().bandwidth)
    }

    /// 起监听（C# `TcpServer` + `RelayServerResolver.Resolve`）：每个连接一个任务。
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((sock, from)) => {
                    let node = self.clone();
                    tokio::spawn(async move {
                        node.handle(sock).await;
                        log::debug!("中继节点连接结束：{from}");
                    });
                }
                Err(e) => {
                    log::warn!("中继节点 accept 失败: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// 处理一条中继连接（自己读首字节 `ResolverType.Relay = 2`，再读 `[len][密文]`）。
    pub async fn handle(self: Arc<Self>, sock: TcpStream) {
        let mut sock = sock;
        let mut first = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(5000), sock.read_exact(&mut first)).await {
            Ok(Ok(_)) if first[0] == RESOLVER_TYPE_RELAY => {}
            Ok(Ok(_)) => {
                log::debug!("中继节点连接首字节不是 ResolverType.Relay(2)：0x{:02x}", first[0]);
                let _ = sock.write_all(&[0]).await;
                return;
            }
            Ok(Err(e)) => {
                log::debug!("中继节点读首字节失败: {e}");
                return;
            }
            Err(_) => {
                log::debug!("中继节点读首字节超时（5s）");
                return;
            }
        }
        self.handle_after_first_byte(sock).await;
    }

    /// 处理一条中继连接，但**首字节已由上层读走**（C# `TcpServer` 行为：中继节点与 messenger
    /// 共用 `ServicePort`，靠首字节 `ResolverType.Relay = 2` 分流到 `RelayServerResolver`）。
    pub async fn handle_after_first_byte(self: Arc<Self>, sock: TcpStream) {
        // 第 172 步：C# `RelayServerResolver.Resolve` 开头 `Validate(TunnelProtocolType.Tcp) == false` →
        // 直接关连接（连握手报文都不读）
        if !self.validate_protocol(1) {
            log::debug!(
                "中继节点 Protocol={} 不含 Tcp → 关连接",
                self.limits().protocol
            );
            return;
        }
        let mut sock = sock;
        // C# `GetMessage`：先读 4 字节长度，再读密文（5s 超时）
        let msg = match read_handshake_rest(&mut sock).await {
            Ok(m) => m,
            Err(e) => {
                log::debug!("中继节点握手解析失败: {e}");
                let _ = sock.write_all(&[0]).await;
                return;
            }
        };
        let key = relay_cache_key(msg.mtype, &msg.from_id, &msg.to_id, msg.flow_id);
        if !self.has_cache(&key) {
            log::debug!(
                "中继节点查不到中继许可：{key}（type={}, flow={}）→ 回 0x00 并关闭",
                msg.mtype,
                msg.flow_id
            );
            let _ = sock.write_all(&[0]).await;
            return;
        }
        // 第 172 步：C# `RelayServerResolver`：`if (relayMessage.Type == Ask && Validate(relayCache) == false)`
        // → 回 `0x00` 并关（连接数 / 月流量配额不够）
        if msg.mtype == RELAY_TYPE_ASK && !self.validate_cache() {
            log::warn!(
                "中继节点许可校验不过（连接数/月流量）：{key} → 回 0x00 并关闭"
            );
            let _ = sock.write_all(&[0]).await;
            return;
        }
        if msg.mtype == RELAY_TYPE_ASK {
            // Ask：先回 0x01，再等应答方（15s）；配对后给应答方回 0x01，然后双向透传
            let (tx, rx) = oneshot::channel();
            self.waiters.lock().unwrap().insert(key.clone(), tx);
            if sock.write_all(&[1]).await.is_err() {
                self.waiters.lock().unwrap().remove(&key);
                return;
            }
            let answer = match tokio::time::timeout(Duration::from_millis(15_000), rx).await {
                Ok(Ok(s)) => s,
                _ => {
                    log::info!("中继节点等待应答方超时（15s）：{key}");
                    self.waiters.lock().unwrap().remove(&key);
                    return;
                }
            };
            let mut answer = answer;
            if answer.write_all(&[1]).await.is_err() {
                return;
            }
            // C# `RelayServerResolver.CopyToAsync`：每块 `flowRelay.Add(key, FromName, ToName, GroupId,
            // bytesRead, bytesRead)` —— 两个方向各记一次、recv/sent 同一份字节数（照抄）
            let (from_name, to_name, group_id) = self
                .names
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .unwrap_or_else(|| (msg.from_id.clone(), msg.to_id.clone(), String::new()));
            let ctx = Arc::new(RelayFlowCtx {
                stats: self.flow.lock().unwrap().clone(),
                from_id: msg.from_id.clone(),
                to_id: msg.to_id.clone(),
                from_name,
                to_name,
                group_id,
            });
            // 第 172 步：C# `RelayServerNodeTransfer.AddTrafficCache(trafficCacheInfo)` +
            // `IncrementConnectionNum()`；第 173 步：带宽取**许可里**的 `RelayCacheInfo.Bandwidth`
            // （主控 `TryGetRelayCache` 算好：白名单 `Min` / `super ? 0 : -1`；`< 0` → 回退节点
            // `Config.Bandwidth`，= C# `NodeTransfer.SetLimit(cache)`）。
            let cache_bw = self.cache_bandwidth(&key).unwrap_or(f64::MIN);
            let traffic = self.add_traffic_cache(msg.flow_id, &key, cache_bw);
            let eff_bw = traffic.lock().unwrap().bandwidth;
            log::info!("中继节点开始转发：{key}（单流带宽={eff_bw} MB/s，0=不限）");
            self.conn_num.fetch_add(1, Ordering::SeqCst);
            let (ar, aw) = sock.into_split();
            let (br, bw) = answer.into_split();
            let c1 = tokio::spawn(relay_pipe(ar, bw, ctx.clone(), self.clone(), traffic.clone()));
            let c2 = tokio::spawn(relay_pipe(br, aw, ctx, self.clone(), traffic));
            let _ = tokio::join!(c1, c2);
            // C#：`DecrementConnectionNum()` + `RemoveTrafficCache(trafficCacheInfo)`
            self.conn_num.fetch_sub(1, Ordering::SeqCst);
            self.remove_traffic_cache(msg.flow_id);
            log::info!("中继节点结束转发：{key}");
        } else {
            // Answer：交给等待中的 Ask 侧（拿不到就关）
            let tx = self.waiters.lock().unwrap().remove(&key);
            match tx {
                Some(tx) => {
                    if tx.send(sock).is_err() {
                        log::debug!("中继节点：Ask 侧已退出（{key}）");
                    }
                }
                None => log::debug!("中继节点：没有等待的 Ask 侧（{key}），关闭"),
            }
        }
    }
}

/// 中继双向透传 + `FlowRelay` 记账上下文。
struct RelayFlowCtx {
    stats: Option<Arc<rlinker_core::flow_stats::FlowStats>>,
    from_id: String,
    to_id: String,
    from_name: String,
    to_name: String,
    group_id: String,
}

async fn relay_pipe(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
    ctx: Arc<RelayFlowCtx>,
    node: Arc<RelayNode>,
    traffic: Arc<Mutex<RelayTraffic>>,
) {
    let mut buf = vec![0u8; 8192];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        // 第 172 步：C# `CopyToAsync` —— `AddBytes(cache, bytesRead) == false`（月流量用完）→ 关源断开
        if !node.add_bytes(&traffic, n as i64) {
            log::warn!("中继节点月流量已用完（DataRemain<=0）→ 断开 {}", ctx.from_id);
            break;
        }
        // 总速度（C# `NeedLimit` + `TryLimit` 每 30ms 补扣直到扣完）
        if node.need_total_limit() {
            let mut length = n;
            node.try_total_limit(&mut length);
            while length > 0 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                node.try_total_limit(&mut length);
            }
        }
        // 单个速度（同上，用本流自己的 `Limit`）
        {
            let mut length = n;
            {
                let mut tr = traffic.lock().unwrap();
                if tr.limit.need_limit() {
                    tr.limit.try_limit(&mut length);
                } else {
                    length = 0;
                }
            }
            while length > 0 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let mut tr = traffic.lock().unwrap();
                tr.limit.try_limit(&mut length);
            }
        }
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
        if let Some(s) = &ctx.stats {
            s.add_relay(
                &ctx.from_id,
                &ctx.to_id,
                &ctx.from_name,
                &ctx.to_name,
                &ctx.group_id,
                n as i64,
                n as i64,
            );
        }
    }
    let _ = w.shutdown().await;
}

/// 从一条连接上读出握手剩余部分（首字节 `ResolverType.Relay(2)` 已读走）：`[len u32 LE][密文]` → `RelayMessageInfo`。
async fn read_handshake_rest(sock: &mut TcpStream) -> Result<RelayMessageInfo, String> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_millis(5000), sock.read_exact(&mut len_buf))
        .await
        .map_err(|_| "读密文长度超时（5s）".to_string())?
        .map_err(|e| format!("读密文长度失败: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 64 * 1024 {
        return Err(format!("密文长度非法：{len}"));
    }
    let mut enc = vec![0u8; len];
    tokio::time::timeout(Duration::from_millis(5000), sock.read_exact(&mut enc))
        .await
        .map_err(|_| "读密文超时（5s）".to_string())?
        .map_err(|e| format!("读密文失败: {e}"))?;
    let plain = rlinker_core::relay_signal::relay_decode(
        rlinker_core::relay_signal::RELAY_PASSWORD,
        &enc,
    )
    .ok_or_else(|| format!("握手报文解密失败（{len} 字节）"))?;
    RelayMessageInfo::deserialize(&plain)?
        .ok_or_else(|| "中继握手报文为 null".to_string())
}

/// 客户端侧握手（C# `TransportRelay.SendMessage`）：连中继节点 → 发 `[2][len][密文]` → 等 1 字节回执。
///
/// `0x01` 才算成功（Ask 方立刻拿到，Answer 方要等配对完成才拿到）；`0x00`/断开/5s 超时 → `Err`。
/// 3s 连接超时同 C# `ConnectServer`。
pub async fn relay_handshake(addr: std::net::SocketAddr, msg: &RelayMessageInfo) -> Result<TcpStream, String> {
    let mut sock = tokio::time::timeout(Duration::from_millis(3000), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("连接中继节点 {addr} 超时（3s）"))?
        .map_err(|e| format!("连接中继节点 {addr} 失败: {e}"))?;
    sock.write_all(&relay_handshake_frame(msg))
        .await
        .map_err(|e| format!("发送中继握手失败（{addr}）: {e}"))?;
    let mut b = [0u8; 1];
    tokio::time::timeout(Duration::from_millis(5000), sock.read_exact(&mut b))
        .await
        .map_err(|_| format!("等待中继节点回执超时（5s，{addr}）"))?
        .map_err(|e| format!("等待中继节点回执失败（{addr}）: {e}"))?;
    if b[0] != 1 {
        return Err(format!("中继节点拒绝（回执 0x{:02x}）", b[0]));
    }
    Ok(sock)
}

/// 首字节是否为中继分流字节（`ResolverType.Relay = 2`）。
pub fn is_relay_resolver(first: u8) -> bool {
    first == RESOLVER_TYPE_RELAY
}

/// 读首包用的常量（测试/文档引用）。
pub const RELAY_HANDSHAKE_TIMEOUT_MS: u64 = 5000;

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::relay_signal::{RELAY_TYPE_ANSWER, RELAY_TYPE_ASK};

    fn msg(mtype: u8, flow: u64) -> RelayMessageInfo {
        RelayMessageInfo {
            mtype,
            flow_id: flow,
            from_id: "A".to_string(),
            to_id: "B".to_string(),
            master_id: "M".to_string(),
        }
    }

    /// 应答方的握手报文：`FromId`/`ToId` 与发起方相反（C# `TransportRelay.OnBegin` 用 `Local`/`Remote` 填）。
    fn msg_answer(flow: u64) -> RelayMessageInfo {
        RelayMessageInfo {
            mtype: RELAY_TYPE_ANSWER,
            flow_id: flow,
            from_id: "B".to_string(),
            to_id: "A".to_string(),
            master_id: "M".to_string(),
        }
    }

    /// 节点 + 两端握手 + 双向透传。
    #[tokio::test]
    async fn relay_node_pairs_and_pipes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        node.add_cache("A", "B", 7);
        tokio::spawn(node.clone().serve(listener));

        // Ask 端：握手立刻拿到 0x01
        let mut ask = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 7)).await.expect("Ask 握手应成功");
        // Answer 端：配对后才拿到 0x01
        let answer_task = tokio::spawn({
            let addr = addr;
            async move { relay_handshake(addr, &msg_answer(7)).await }
        });
        let mut answer = answer_task.await.unwrap().expect("Answer 握手应成功");

        // 双向透传
        ask.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        answer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        answer.write_all(b"world").await.unwrap();
        ask.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        assert_eq!(node.waiter_len(), 0);
    }

    /// 没有中继许可 → 节点回 0x00，客户端报错。
    #[tokio::test]
    async fn relay_node_rejects_unknown_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        tokio::spawn(node.clone().serve(listener));
        let err = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 99)).await.unwrap_err();
        assert!(err.contains("拒绝"), "应被拒：{err}");
        // Answer 没有等待者 → 节点直接关连接，客户端读回执失败
        let err2 = relay_handshake(addr, &msg_answer(99)).await.unwrap_err();
        assert!(!err2.is_empty());
    }

    #[test]
    fn relay_cache_key_swaps_for_answer() {
        assert_eq!(relay_cache_key(RELAY_TYPE_ASK, "A", "B", 7), "A->B->7");
        assert_eq!(relay_cache_key(RELAY_TYPE_ANSWER, "A", "B", 7), "B->A->7");
    }

    #[test]
    fn relay_resolver_byte_is_two() {
        assert!(is_relay_resolver(2));
        assert!(!is_relay_resolver(1));
    }

    /// 许可 TTL：过期后按「查不到许可」处理（C# 15s）。
    #[tokio::test]
    async fn relay_cache_expires_after_ttl() {
        let node = Arc::new(RelayNode::new());
        node.add_cache_ttl("A", "B", 42, Duration::from_millis(30));
        assert!(node.has_cache("A->B->42"));
        assert_eq!(node.cache_len(), 1);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!node.has_cache("A->B->42"), "过期后应查不到许可");
        assert_eq!(node.cache_len(), 0);
    }

    /// 第 172 步：C# `RelayServerNodeTransfer.Validate(TunnelProtocolType.Tcp)` ——
    /// `Protocol` 不含 Tcp → 连握手都不读、直接关连接。
    #[tokio::test]
    async fn relay_node_rejects_when_tcp_protocol_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        // 只开 Udp(2) → 不含 Tcp(1)
        node.set_limits(RelayNodeLimits {
            protocol: 2,
            ..Default::default()
        });
        node.add_cache("A", "B", 7);
        tokio::spawn(node.clone().serve(listener));
        let err = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 7)).await.unwrap_err();
        assert!(!err.is_empty(), "应直接断连（读回执失败）：{err}");
        assert_eq!(node.waiter_len(), 0, "不应建等待项");
    }

    /// 第 172 步：C# `Validate(RelayCacheInfo)`（仅 Ask）——月流量用完 → 回 `0x00` 并关。
    #[tokio::test]
    async fn relay_node_rejects_ask_when_data_remain_zero() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        node.set_limits(RelayNodeLimits {
            data_each_month: 1,
            data_remain: 0,
            ..Default::default()
        });
        node.add_cache("A", "B", 7);
        tokio::spawn(node.clone().serve(listener));
        let err = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 7)).await.unwrap_err();
        assert!(err.contains("拒绝"), "月流量 0 → 回 0x00：{err}");
        // `DataEachMonth == 0`（不限）时同条件通：
        node.set_limits(RelayNodeLimits::default());
        assert!(node.validate_cache());
    }

    /// 第 172 步：C# `ValidateConnection`：`Connections*2 > ConnectionNum` → 第 3 路被拒。
    #[tokio::test]
    async fn relay_node_enforces_connection_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        // Connections = 1 → 容许 2*1 > conn_num，即最多同时 2 路
        node.set_limits(RelayNodeLimits {
            connections: 1,
            ..Default::default()
        });
        tokio::spawn(node.clone().serve(listener));

        // 开两路（各一 Ask + 一 Answer）并保持连接
        let mut flows = Vec::new();
        for flow in 1u64..=2 {
            node.add_cache("A", "B", flow);
            let ask = relay_handshake(addr, &msg(RELAY_TYPE_ASK, flow)).await.expect("Ask ok");
            let ans = relay_handshake(addr, &msg_answer(flow)).await.expect("Answer ok");
            flows.push((ask, ans));
        }
        // 等两路都记上连接数
        let mut waited = 0;
        while node.connection_num() < 2 && waited < 100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            waited += 1;
        }
        assert_eq!(node.connection_num(), 2, "两路在计费");
        assert_eq!(node.traffic_len(), 2);

        // 第 3 路：2*1 > 2 不成立 → 回 0x00
        node.add_cache("A", "B", 3);
        let err = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 3)).await.unwrap_err();
        assert!(err.contains("拒绝"), "第 3 路应被拒：{err}");
        drop(flows);
    }

    /// 第 172 步：`AddBytes` 记账 + `reset_node_bytes` 取走清零；限速值按 `ceil(BW*1024*1024/8)`。
    #[tokio::test]
    async fn relay_node_counts_bytes_and_limits() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        node.set_limits(RelayNodeLimits {
            data_each_month: 1,
            data_remain: 1024 * 1024,
            bandwidth: 0,
            ..Default::default()
        });
        node.add_cache_named("A", "B", 7, "NODE-A", "NODE-B", "g", f64::MIN);
        tokio::spawn(node.clone().serve(listener));

        let mut ask = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 7)).await.unwrap();
        let ans_task = tokio::spawn(async move { relay_handshake(addr, &msg_answer(7)).await });
        let mut answer = ans_task.await.unwrap().unwrap();
        // 发 100 字节 → 两个方向各记一次（Pipe 里每块都 `AddBytes`）
        ask.write_all(&[0xABu8; 100]).await.unwrap();
        let mut buf = [0u8; 100];
        answer.read_exact(&mut buf).await.unwrap();
        let mut waited = 0;
        while node.node_bytes() < 100 && waited < 100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            waited += 1;
        }
        assert!(node.node_bytes() >= 100, "节点字节应累加：{}", node.node_bytes());
        let got = node.reset_node_bytes();
        assert!(got >= 100, "reset 应取走 Sendt：{got}");
        assert_eq!(node.reset_node_bytes(), 0, "取走后再取为 0");
        // 节点带宽 1 MB/s → 单流限速 131072 字节/秒
        let t = node.add_traffic_cache(9, "A->B->9", -1.0);
        assert_eq!(t.lock().unwrap().limit.limit(), 0, "bandwidth=0 → 不限速");
        node.set_limits(RelayNodeLimits {
            bandwidth: 1,
            ..Default::default()
        });
        let t2 = node.add_traffic_cache(10, "A->B->10", -1.0);
        assert_eq!(t2.lock().unwrap().limit.limit(), 131072);
        assert!(node.need_total_limit(), "总限速同样设上了");
        drop(ask);
    }

    /// 第 173 步：单流限速取**许可里**的 `Bandwidth`（C# `RelayCacheInfo.Bandwidth` → `SetLimit(cache)`）——
    /// 白名单给的 3 MB/s → 限速 `ceil(3*1024*1024/8)`；许可里是 `< 0`（C# `double.MinValue`）→ 回退节点 `Bandwidth`。
    #[tokio::test]
    async fn relay_node_uses_cache_bandwidth_for_flow_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = Arc::new(RelayNode::new());
        // 节点带宽 1 MB/s（用作「许可带宽 < 0」的回退）
        node.set_limits(RelayNodeLimits {
            bandwidth: 1,
            ..Default::default()
        });
        // 许可带宽 = 3（白名单命中）
        node.add_cache_named("A", "B", 7, "NODE-A", "NODE-B", "g", 3.0);
        assert_eq!(node.cache_bandwidth("A->B->7"), Some(3.0));
        tokio::spawn(node.clone().serve(listener));

        let _ask = relay_handshake(addr, &msg(RELAY_TYPE_ASK, 7)).await.unwrap();
        let ans_task = tokio::spawn(async move { relay_handshake(addr, &msg_answer(7)).await });
        let answer = ans_task.await.unwrap().unwrap();
        // 配对后节点已建流量条目
        let mut waited = 0;
        while node.traffic_bandwidth(7).is_none() && waited < 100 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            waited += 1;
        }
        assert_eq!(
            node.traffic_bandwidth(7),
            Some(3.0),
            "单流带宽应取许可里的 3.0（而不是节点带宽 1）"
        );
        // 许可带宽 `< 0`：回退节点 `Bandwidth`（= 1 MB/s）
        let t = node.add_traffic_cache(8, "A->B->8", f64::MIN);
        assert_eq!(t.lock().unwrap().bandwidth, 1.0, "< 0 → 回退节点配置带宽");
        assert_eq!(
            t.lock().unwrap().limit.limit(),
            crate::speed_limit::limit_bytes_of_bandwidth_mb(1)
        );
        drop(_ask);
        drop(answer);
    }
}
