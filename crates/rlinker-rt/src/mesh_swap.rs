//! `TransportMesh`（节点中继）的数据面对扣：C# `MeshSwapTransfer` + `SpeedLimit`
//! （`linker.messenger.mesh\MeshSwapTransfer.cs`）与 `TransportMesh.swapDic`（`transport\TransportMesh.cs:70-97`）
//! 的 1:1 移植。
//!
//! C# 中间节点收到两条 `Configure["mesh"]` 的隧道后，`MeshSwapTransfer.Swap(conn1, conn2, limit)`：
//! - 双向 `BeginReceive`，收到即 `dst.SendAsync(TunnelPacket(PacketFlagData))`（我们的 `TunnelConn::send` 已含分帧）；
//! - 整条链路共享一个 `SpeedLimit`（`limit` = 字节/秒，`0` = 不限速）；
//! - 任一侧 `Closed` → `dst.Dispose()`。
//!
//! 限速细节照抄 C#：`SpeedLimit.TryLimit` 能把多少预算扣多少（剩余字节数写回），
//! 调用方（`TunnelCallback.ReceiveWithLimit`）在剩余 > 0 时每 10ms 再扣一次，直到扣完才整包发出（不拆包）。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;

use crate::connection::TunnelConn;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// C# `SpeedLimit`（`MeshSwapTransfer.cs:86`）：每 s 多少字节的令牌桶，`limit = 0` 不限速。
#[derive(Debug, Clone)]
pub struct SpeedLimit {
    limit: u64,
    /// 每 ms 多少字节（C# `limitToken`）
    limit_token: f64,
    /// 桶里还有多少字节（C# `limitBucket`）
    limit_bucket: f64,
    /// 上次结算时间（C# `limitTicks`）
    limit_ticks: i64,
}

impl Default for SpeedLimit {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedLimit {
    pub fn new() -> Self {
        Self {
            limit: 0,
            limit_token: 0.0,
            limit_bucket: 0.0,
            limit_ticks: now_ms(),
        }
    }

    /// C# `SetLimit(uint bytes)`：`limit = bytes; limitToken = limit / 1000.0; limitBucket = limit;`
    pub fn set_limit(&mut self, bytes: u64) {
        self.limit = bytes;
        self.limit_token = bytes as f64 / 1000.0;
        self.limit_bucket = bytes as f64;
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// C# `NeedLimit()`：`limit > 0`
    pub fn need_limit(&self) -> bool {
        self.limit > 0
    }

    /// C# `TryLimit(ref int length)`：扣预算，`length` 写回「还没扣到的字节数」（C# 恒 `return true`）。
    pub fn try_limit(&mut self, length: &mut usize) {
        // 0 不限速
        if self.limit == 0 {
            *length = 0;
            return;
        }
        let now = now_ms();
        let elapsed = now - self.limit_ticks;
        self.limit_ticks = now;
        self.limit_bucket += elapsed as f64 * self.limit_token;
        if self.limit_bucket > self.limit as f64 {
            self.limit_bucket = self.limit as f64;
        }
        let want = *length as f64;
        if self.limit_bucket >= want {
            self.limit_bucket -= want;
            *length = 0;
        } else {
            // 只能消耗一部分
            let consumed = self.limit_bucket;
            *length -= consumed as usize;
            self.limit_bucket = 0.0;
        }
    }

    /// C# `TryLimitPacket(int length)`（注意：C# 这里**不更新** `limitTicks`，照抄）。
    pub fn try_limit_packet(&mut self, length: usize) -> bool {
        if self.limit == 0 {
            return true;
        }
        let now = now_ms();
        let elapsed = now - self.limit_ticks;
        self.limit_bucket += elapsed as f64 * self.limit_token;
        if self.limit_bucket > self.limit as f64 {
            self.limit_bucket = self.limit as f64;
        }
        if self.limit_bucket >= length as f64 {
            self.limit_bucket -= length as f64;
            return true;
        }
        false
    }
}

/// C# `TransportMesh` 的限速值：`(int)Math.Ceiling(Relay.Bandwidth * 1024 * 1024 / 8.0)`（字节/秒）。
/// `bandwidth <= 0` → `0`（不限速，C# `SpeedLimit.SetLimit(0)`）。
pub fn swap_limit_bytes(bandwidth_mb: i32) -> u64 {
    if bandwidth_mb <= 0 {
        return 0;
    }
    ((bandwidth_mb as f64) * 1024.0 * 1024.0 / 8.0).ceil() as u64
}

/// C# `MeshSwapTransfer.Swap(conn1, conn2, limit)`：把两条隧道对扣（双向透传）+ 共享限速。
/// 返回的任务结束即链路断开（任一侧关闭 → 另一侧也被 `close()`）。
pub fn swap(
    a: TunnelConn,
    ra: mpsc::Receiver<Vec<u8>>,
    b: TunnelConn,
    rb: mpsc::Receiver<Vec<u8>>,
    limit: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sl = SpeedLimit::new();
        sl.set_limit(limit);
        let sl = std::sync::Arc::new(tokio::sync::Mutex::new(sl));
        let a2 = a.clone();
        let b2 = b.clone();
        // C#：`conn1.BeginReceive(TunnelCallback(conn2, speedLimit))` + `conn2.BeginReceive(TunnelCallback(conn1, speedLimit))`
        let ab = pump(ra, b, a.clone(), sl.clone());
        let ba = pump(rb, a2, b2, sl);
        tokio::select! {
            _ = ab => {}
            _ = ba => {}
        }
    })
}

/// C# `TunnelCallback.Receive` / `ReceiveWithLimit`：`rx` 收一包 → （可能限速等待）→ 整包写给 `dst`。
/// `rx` 结束（对端关闭）→ 关 `dst`；`dst.send` 失败（`dst` 已关）→ 关 `src`。
async fn pump(
    mut rx: mpsc::Receiver<Vec<u8>>,
    dst: TunnelConn,
    src: TunnelConn,
    sl: std::sync::Arc<tokio::sync::Mutex<SpeedLimit>>,
) {
    while let Some(data) = rx.recv().await {
        // `ReceiveWithLimit`：`int length = data.Length; speedLimit.TryLimit(ref length);`
        // `while (length > 0) { await Task.Delay(10); speedLimit.TryLimit(ref length); }` → 扣完才整包发
        let mut left = data.len();
        {
            let mut g = sl.lock().await;
            if !g.need_limit() {
                left = 0;
            } else {
                g.try_limit(&mut left);
            }
        }
        while left > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut g = sl.lock().await;
            g.try_limit(&mut left);
        }
        if !dst.send(data).await {
            src.close();
            break;
        }
    }
    dst.close();
}

/// C# `TransportMesh.swapDic`（`ConcurrentDictionary<string, ITunnelConnection>`）+ `_OnConnected`：
/// 中间节点把同一 `MeshInfo.Key` 的两条 mesh 隧道对扣（先到的挂在表里，第二条到达即 swap）。
pub struct MeshSwap {
    inner: Mutex<HashMap<String, (TunnelConn, mpsc::Receiver<Vec<u8>>)>>,
}

impl Default for MeshSwap {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshSwap {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// C# `_OnConnected`：
    /// ```text
    /// if (swapDic.TryRemove(tag.Key, out _connection) && _connection.Connected) { swap(...); }
    /// else { swapDic.AddOrUpdate(tag.Key, connection, (k, v) => connection); }
    /// ```
    /// 返回 `true` = 已配对并起了 `swap`；`false` = 这半挂在表里等对面。
    pub fn accept(
        &self,
        key: &str,
        conn: TunnelConn,
        rx: mpsc::Receiver<Vec<u8>>,
        limit_bytes_per_sec: u64,
    ) -> bool {
        let mut g = self.inner.lock().unwrap();
        if let Some((old_conn, old_rx)) = g.remove(key) {
            if !old_conn.is_closed() {
                let handle = swap(old_conn, old_rx, conn, rx, limit_bytes_per_sec);
                let key_owned = key.to_string();
                tokio::spawn(async move {
                    let _ = handle.await;
                    log::info!("mesh swap 结束：key={key_owned}");
                });
                return true;
            }
        }
        g.insert(key.to_string(), (conn, rx));
        false
    }

    /// `swapDic.Count`（表里挂着几半）
    pub fn pending_len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    /// 关闭全部挂着的半边（`stop` 时清理）
    pub fn clear(&self) -> usize {
        let mut g = self.inner.lock().unwrap();
        let n = g.len();
        for (_, (c, _)) in g.drain() {
            c.close();
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn addr() -> SocketAddr {
        "127.0.0.1:18180".parse().unwrap()
    }

    /// 第 164 步：`SpeedLimit` 1:1（`MeshSwapTransfer.cs:86`）——
    /// `SetLimit` 三项、`TryLimit` 扣多少剩多少写回、`TryLimitPacket` 不动 `limitTicks`（照抄 C# 怪癖）。
    #[test]
    fn speed_limit_matches_csharp() {
        let mut sl = SpeedLimit::new();
        assert!(!sl.need_limit(), "默认 limit=0 不限速");
        let mut n = 1234;
        sl.try_limit(&mut n);
        assert_eq!(n, 0, "不限速恒扣完");
        assert!(sl.try_limit_packet(999999));

        // 1000 字节/秒 → 桶初始就是 1000
        sl.set_limit(1000);
        assert!(sl.need_limit());
        assert_eq!(sl.limit(), 1000);
        let mut n = 2000;
        sl.try_limit(&mut n);
        assert_eq!(n, 1000, "桶满 1000 → 扣掉 1000，剩 1000");
        // 桶空了：极短时间内再扣几乎扣不到（elapsed≈0）
        let mut n2 = 1000;
        sl.try_limit(&mut n2);
        assert!(n2 >= 990, "桶空后只能扣到最近几毫秒的量：{n2}");
        // time 推进（人为把 limit_ticks 往回拨 100ms → 补 100 字节）
        sl.limit_ticks -= 100;
        sl.limit_bucket = 0.0;
        let mut n3 = 1000;
        sl.try_limit(&mut n3);
        assert!(
            (895..=900).contains(&n3),
            "100ms × 1 字节/ms = 100 字节预算 → 剩约 900：{n3}"
        );

        // TryLimitPacket：桶不够 → false 且不扣；够了 → true 并扣
        sl.limit_bucket = 500.0;
        sl.limit_ticks = now_ms();
        assert!(!sl.try_limit_packet(800), "桶 500 不够 800");
        assert!(!sl.try_limit_packet(600));
        // 桶里没被扣（C# 只在够的时候扣）
        sl.limit_bucket = 1000.0;
        assert!(sl.try_limit_packet(400));
        assert_eq!(sl.limit_bucket as u64, 600);
    }

    /// C# `(int)Math.Ceiling(Relay.Bandwidth * 1024 * 1024 / 8.0)`
    #[test]
    fn swap_limit_bytes_matches_csharp_ceiling() {
        assert_eq!(swap_limit_bytes(0), 0);
        assert_eq!(swap_limit_bytes(-5), 0);
        assert_eq!(swap_limit_bytes(1), 131072);
        assert_eq!(swap_limit_bytes(10), 1310720);
        // 3 MB → 3*1048576/8 = 393216（整除，无 ceiling 余数）
        assert_eq!(swap_limit_bytes(3), 393216);
    }

    /// 取一条「中间节点侧」的隧道（`duplex` 两端各 `start_stream`，与真实隧道分帧一致）。
    async fn tunnel(
        label: &str,
    ) -> (
        TunnelConn,
        mpsc::Receiver<Vec<u8>>,
        TunnelConn,
        mpsc::Receiver<Vec<u8>>,
    ) {
        let (m, p) = tokio::io::duplex(256 * 1024);
        let (mc, mrx) = crate::connection::start_stream(
            m,
            addr(),
            "peer".to_string(),
            "mesh".to_string(),
            "Mesh".to_string(),
            false,
            None,
        )
        .await;
        let (pc, prx) = crate::connection::start_stream(
            p,
            addr(),
            label.to_string(),
            "mesh".to_string(),
            "Mesh".to_string(),
            false,
            None,
        )
        .await;
        (mc, mrx, pc, prx)
    }

    /// 第 164 步：`MeshSwap` 配对 + `swap` 双向透传（C# `swapDic` + `MeshSwapTransfer.Swap`）。
    #[tokio::test]
    async fn mesh_swap_pairs_two_halves_and_forwards_both_ways() {
        let ms = MeshSwap::new();
        let (mc1, mrx1, pc1, mut prx1) = tunnel("A").await;
        let (mc2, mrx2, pc2, mut prx2) = tunnel("B").await;

        // 第一半挂起
        assert!(!ms.accept("A@B@t1", mc1, mrx1, 0));
        assert_eq!(ms.pending_len(), 1);
        // 第二半到达 → 配对成 swap（表被取走）
        assert!(ms.accept("A@B@t1", mc2, mrx2, 0));
        assert_eq!(ms.pending_len(), 0);

        // A → B
        assert!(pc1.send(b"hello-from-A".to_vec()).await);
        let got = tokio::time::timeout(Duration::from_secs(3), prx2.recv())
            .await
            .expect("A→B 超时")
            .expect("B 端收到数据");
        assert_eq!(got, b"hello-from-A".to_vec());

        // B → A
        assert!(pc2.send(b"hello-from-B".to_vec()).await);
        let got2 = tokio::time::timeout(Duration::from_secs(3), prx1.recv())
            .await
            .expect("B→A 超时")
            .expect("A 端收到数据");
        assert_eq!(got2, b"hello-from-B".to_vec());
    }

    /// 不同 Key 不会配对（C# 按 `MeshInfo.Key` 取表）。
    #[tokio::test]
    async fn mesh_swap_keeps_different_keys_apart() {
        let ms = MeshSwap::new();
        let (mc1, mrx1, _pc1, _prx1) = tunnel("A").await;
        let (mc2, mrx2, _pc2, _prx2) = tunnel("B").await;
        assert!(!ms.accept("k1", mc1, mrx1, 0));
        assert!(!ms.accept("k2", mc2, mrx2, 0));
        assert_eq!(ms.pending_len(), 2);
        assert_eq!(ms.clear(), 2);
        assert_eq!(ms.pending_len(), 0);
    }
}
