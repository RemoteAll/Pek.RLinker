//! 第 172 步：把 C# `SpeedLimit` 令牌桶抽成 rt 共用模块（原来只在 `mesh_swap` 里有一份）。
//!
//! C# 里同一个类出现在两处：`linker.messenger.mesh\MeshSwapTransfer.cs:86`（`TransportMesh` 对扣）
//! 与 `linker.messenger.node\NodeTransfer.cs:176`（中继/穿透节点总限速 + 单流限速），语义完全一样：
//! `limit = 0` 不限速；`TryLimit(ref int length)` 能扣多少扣多少、剩余写回（恒 `return true`）；
//! `TryLimitPacket(int length)` 不够就不扣（**不更新 `limitTicks`**，照抄 C#）；`NeedLimit()` = `limit > 0`。

use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// C# `SpeedLimit`：每 s 多少字节的令牌桶，`limit = 0` 不限速。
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

/// C# `(uint)Math.Ceiling(Bandwidth * 1024 * 1024 / 8.0)`（字节/秒）。
/// `bandwidth <= 0` → `0`（不限速，= C# `SpeedLimit.SetLimit(0)`）。
pub fn limit_bytes_of_bandwidth_mb(bandwidth_mb: i32) -> u64 {
    if bandwidth_mb <= 0 {
        return 0;
    }
    ((bandwidth_mb as f64) * 1024.0 * 1024.0 / 8.0).ceil() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 164 步（原在 `mesh_swap`）→ 第 172 步搬到这里：`SpeedLimit` 1:1（`MeshSwapTransfer.cs:86`）——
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
        assert!(n2 >= 990, "槽空后只能扣到最近几毫秒的量：{n2}");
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

    /// 限速字节数：`ceil(BW*1024*1024/8)`；`<= 0` → 0。
    #[test]
    fn limit_bytes_matches_csharp_ceiling() {
        assert_eq!(limit_bytes_of_bandwidth_mb(0), 0);
        assert_eq!(limit_bytes_of_bandwidth_mb(-5), 0);
        assert_eq!(limit_bytes_of_bandwidth_mb(1), 131072);
        assert_eq!(limit_bytes_of_bandwidth_mb(10), 1310720);
        assert_eq!(limit_bytes_of_bandwidth_mb(50), 6553600);
        // 3 MB → 3*1048576/8 = 393216（整除，无 ceiling 余数）
        assert_eq!(limit_bytes_of_bandwidth_mb(3), 393216);
    }
}
