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

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::relay_signal::{
    relay_handshake_frame, RelayMessageInfo, RELAY_TYPE_ASK, RESOLVER_TYPE_RELAY,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// 中继许可 TTL（C# `RelayServerMasterTransfer.AddRelay` → `relayCaching.TryAdd(key, cache, 15000)`）。
pub const RELAY_CACHE_TTL_MS: u64 = 15_000;

/// 中继节点处理 `/api`（C# `RelayServerResolver`）：等待表 + 中继许可（键 → 过期时刻）。
#[derive(Clone, Default)]
pub struct RelayNode {
    /// 流程键 → 等待中的 Ask 侧 socket
    waiters: Arc<Mutex<HashMap<String, oneshot::Sender<TcpStream>>>>,
    /// 中继许可（键同上）；C# 里是 `RelayServerMasterTransfer.AddRelay` 下发、节点 `2112 GetCache` 取
    caches: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    /// flow 统计（C# `FlowRelay.Add(key, fromName, toName, groupId, bytesRead, bytesRead)`）
    flow: Arc<Mutex<Option<Arc<rlinker_core::flow_stats::FlowStats>>>>,
    /// 中继许可 → `(from_name, to_name, group_id)`（C# `cache1.FromName/ToName/GroupId`）
    names: Arc<Mutex<HashMap<String, (String, String, String)>>>,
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

    /// 带 TTL 登记中继许可（测试用）。
    pub fn add_cache_ttl(&self, from_id: &str, to_id: &str, flow_id: u64, ttl: Duration) {
        let now = std::time::Instant::now();
        let mut map = self.caches.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        map.insert(
            relay_cache_key(RELAY_TYPE_ASK, from_id, to_id, flow_id),
            now + ttl,
        );
    }

    /// 带名字登记中继许可（C# `AddRelay` 的 `FromName/ToName/GroupId`，供 `FlowRelay` 记账）。
    pub fn add_cache_named(
        &self,
        from_id: &str,
        to_id: &str,
        flow_id: u64,
        from_name: &str,
        to_name: &str,
        group_id: &str,
    ) {
        self.add_cache_ttl(
            from_id,
            to_id,
            flow_id,
            Duration::from_millis(RELAY_CACHE_TTL_MS),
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

    /// 查许可（C# `TryGetRelayCache`：过期即视为没有）。
    fn has_cache(&self, key: &str) -> bool {
        let now = std::time::Instant::now();
        let mut map = self.caches.lock().unwrap();
        match map.get(key) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                map.remove(key);
                false
            }
            None => false,
        }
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
            log::info!("中继节点开始转发：{key}");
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
            let (ar, aw) = sock.into_split();
            let (br, bw) = answer.into_split();
            let c1 = tokio::spawn(relay_pipe(ar, bw, ctx.clone()));
            let c2 = tokio::spawn(relay_pipe(br, aw, ctx));
            let _ = tokio::join!(c1, c2);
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
) {
    let mut buf = vec![0u8; 8192];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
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
}
