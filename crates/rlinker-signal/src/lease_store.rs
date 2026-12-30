//! 每分组网段落盘（第 199 步）。
//!
//! C# `LeaseServerTreansfer` 把每个分组的网段配置存在 LiteDB（`leaseServerStore`）→ 服务端重启后网段不丢；
//! 本项目此前只把租约放在内存（`SignalState.lease: Mutex<LeaseServer>`）→ 服务端一重启就全没了：
//! 客户端 `LeaseGetNetwork` 拿到 `0.0.0.0/24` → 当成「本分组还没配过网段」→ 推默认 `10.18.18.1/24` →
//! 用户看到「**网段已经改过的，为什么重启又还原了**」。
//!
//! 这里把每分组的 `LeaseInfo`（网段）落到既有 SQLite（`--db`，与 `signs`/`whiteList` 同一个文件）的
//! `lease_networks` 表：`Key` = 分组 id，`Info` = `LeaseInfo::serialize()` 的十六进制（复用 MemoryPack 线格式，
//! 不另造 JSON；读写都走 `LeaseInfo::{serialize,deserialize}` 已有往返单测）。
//!
//! 只管**网段**不管「谁分了哪个 IP」（用户表）：客户端每次 `LeaseIP` 都带上自己当前 IP，
//! 服务端按静态分配原样给回，重启后会自动补齐 `users`。

use std::sync::{Arc, Mutex};

use pek_rcode::DbValue;
use rlinker_core::tuntap_lease::LeaseServer;
use rlinker_core::tuntap_signal::LeaseInfo;

use crate::db::{open as db_open, Db};

const CREATE_SQL: &str =
    "CREATE TABLE IF NOT EXISTS lease_networks (Key TEXT PRIMARY KEY, Info TEXT)";
const SELECT_SQL: &str = "SELECT Key, Info FROM lease_networks";
const INSERT_SQL: &str = "INSERT INTO lease_networks (Key, Info) VALUES (?,?)";
const DELETE_SQL: &str = "DELETE FROM lease_networks WHERE Key=?";

/// 租约网段存档（`Clone` 共享同一份连接）。
#[derive(Clone)]
pub struct LeaseStore {
    inner: Arc<Mutex<Option<Db>>>,
}

impl Default for LeaseStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LeaseStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    /// 打开（或创建）SQLite：建 `lease_networks` 表 → 读表 → 每行 `LeaseInfo` 塞回 `lease.add_network`。
    /// 失败 → 记 warn 并保持纯内存（返回 `false`）。
    pub fn open_into(&self, path: &str, lease: &Mutex<LeaseServer>) -> bool {
        let mut db = match db_open(path) {
            Ok(d) => d,
            Err(e) => {
                log::warn!("lease store open_db 失败（{path}）：{e}");
                return false;
            }
        };
        if let Err(e) = db.session.execute(CREATE_SQL, &[]) {
            log::warn!("lease store 建表失败（{path}）：{e}");
            return false;
        }
        let rows = match db.session.query(SELECT_SQL, &[]) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("lease store 读表失败（{path}）：{e}");
                return false;
            }
        };
        let now = now_secs();
        let mut n = 0usize;
        {
            let mut l = lease.lock().unwrap();
            for row in rows.rows.iter() {
                let key = row.get(0).and_then(|v| v.as_str()).unwrap_or("").to_string();
                let hex = row.get(1).and_then(|v| v.as_str()).unwrap_or("");
                if key.is_empty() {
                    continue;
                }
                let parsed = match from_hex(hex) {
                    Some(bytes) => match LeaseInfo::deserialize(&bytes) {
                        Ok(Some(info)) => Some(info),
                        Ok(None) => None,
                        Err(e) => {
                            log::warn!("lease store：分组 {key} 的网段行解析失败（{e}），已跳过");
                            None
                        }
                    },
                    None => {
                        log::warn!("lease store：分组 {key} 的网段行十六进制非法，已跳过");
                        None
                    }
                };
                if let Some(info) = parsed {
                    l.add_network(&key, &info, now);
                    n += 1;
                }
            }
        }
        *self.inner.lock().unwrap() = Some(db);
        log::info!("lease store SQLite 已打开：{path}（载入 {n} 个分组网段）");
        true
    }

    /// 某分组网段变更后落盘（`ip` 为空/0.0.0.0 = 删掉该分组网段，照 C# `AddNetwork` 的语义）。
    pub fn save(&self, key: &str, info: &LeaseInfo) {
        let mut g = self.inner.lock().unwrap();
        let Some(db) = g.as_mut() else {
            return;
        };
        if key.trim().is_empty() {
            return;
        }
        let _ = db
            .session
            .execute(DELETE_SQL, &[DbValue::Text(key.to_string())]);
        if info.ip.unwrap_or([0, 0, 0, 0]) == [0, 0, 0, 0] {
            return;
        }
        let hex = to_hex(&info.serialize());
        if let Err(e) = db.session.execute(
            INSERT_SQL,
            &[DbValue::Text(key.to_string()), DbValue::Text(hex)],
        ) {
            log::warn!("lease store 落盘失败（分组 {key}）：{e}");
        }
    }
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 199 步：网段落盘 → 重开库载回 `LeaseServer`（服务端重启后分组网段不丢）。
    #[test]
    fn lease_network_survives_restart() {
        let path = std::env::temp_dir().join(format!(
            "rlinker_lease_net_{}_test.db",
            std::process::id()
        ));
        let ps = path.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);

        // 第一次启动：配 10.18.19.1/24 → 落盘
        let store1 = LeaseStore::new();
        let lease1 = Mutex::new(LeaseServer::new());
        assert!(store1.open_into(&ps, &lease1));
        let mut info = LeaseInfo::default();
        info.ip = Some([10, 18, 19, 1]);
        info.prefix_length = 24;
        info.name = "rlinker".to_string();
        lease1.lock().unwrap().add_network("default", &info, now_secs());
        store1.save("default", &info);

        // 第二次启动（新进程语义）：重开库 → 网段被载回
        let store2 = LeaseStore::new();
        let lease2 = Mutex::new(LeaseServer::new());
        assert!(store2.open_into(&ps, &lease2));
        let got = lease2.lock().unwrap().get_network("default");
        assert_eq!(got.ip, Some([10, 18, 19, 1]));
        assert_eq!(got.prefix_length, 24);
        assert_eq!(got.name, "rlinker");
        // 客户端来租 IP → 分到 10.18.19.2（而不是回退默认 10.18.18.x）
        let mut req = LeaseInfo::default();
        req.ip = Some([0, 0, 0, 0]);
        req.prefix_length = 24;
        let r = lease2.lock().unwrap().lease_ip("m1", "default", &req, now_secs());
        assert_eq!(r.ip, Some([10, 18, 19, 2]));

        // ip=0.0.0.0 = 删网段 → 也落盘（重开后是空的）
        let mut del = LeaseInfo::default();
        del.ip = Some([0, 0, 0, 0]);
        store2.save("default", &del);
        let store3 = LeaseStore::new();
        let lease3 = Mutex::new(LeaseServer::new());
        assert!(store3.open_into(&ps, &lease3));
        assert_eq!(
            lease3.lock().unwrap().get_network("default").ip,
            Some([0, 0, 0, 0])
        );
        let _ = std::fs::remove_file(&path);
    }
}
