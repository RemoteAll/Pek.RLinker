//! 登录记录表（C# `linker.messenger.store.file\signIn\SignInServerStore.cs` +
//! `linker.messenger.signin\SignInServerCaching.cs`）。
//!
//! C# 存 LiteDB 集合 `signs`（`SignCacheInfo`）；本项目用 SQLite（公共库 `pek-rcode`，与白名单同一个文件），
//! 表名 `signs`、列名沿用 C# 字段名。语义照抄 `SignInServerCaching`：
//! - 启动：`Find()` 全部载入，**每项 `Connected = false`**（`ClearTask` 之前先不管）；
//! - `Sign`：机 ID 不在表里 → 新建（`Id = MachineId`、`LastSignIn = DateTime.Now`）后 `Insert`，
//!   之后无论新建与否都 `Update`（改 `MachineName/Version/Args/GroupId/Super/UserId`）；
//! - `TryRemove`：内存移除 + `Delete(cache.Id)`；
//! - `Exp(id)`：`UPDATE signs SET LastSignIn=@now WHERE MachineId=@id`；
//!   `Exp(ids)`：`UpdateMany(LastSignIn=now, c => ids.Contains(c.Id))`（**按 `Id` 匹配**）；
//! - `Get(cache)`：`GroupId` 相同的全部记录；`Offlines` = 其中 `Connected == false` ∩ 请求列表；
//! - `ClearTask`（5 分钟一轮）：先把「60 秒内活跃（`LastTicks`）」的机 `Exp(ids)` 刷库，
//!   再把「整组都离线且 `(now - LastSignIn).TotalDays > CleanDays`」的组整组删除。
//!
//! 未调 `open_db` 时是纯内存表（单测用）；signal 启动时总会 `open_db`。

use std::sync::Mutex;

use rlinker_core::tunnel_signal::IpEndPoint;
use rlinker_core::white_list::{now_utc_ticks, DotNetDateTime};
use pek_rcode::DbValue;

use crate::db::{open as db_open, Db};

/// C# `SignInConfigServerInfo.CleanDays` 默认值。
pub(crate) const DEFAULT_CLEAN_DAYS: i32 = 7;

/// 一行登录记录（C# `SignCacheInfo`；`Connected` / `LastTicks` 只是内存态）。
#[derive(Clone, Debug, PartialEq)]
pub struct SignRecord {
    /// C# `SignCacheInfo.Id`（= `MachineId`，C# 里是 LiteDB 的 `ObjectId` 字符串）。
    pub id: String,
    pub machine_id: String,
    pub machine_name: String,
    /// C# 默认 `"v1.0.0"`。
    pub version: String,
    pub group_id: String,
    /// C# `LastSignIn`（`DateTime.Now`，Local kind）。
    pub last_sign_in: DotNetDateTime,
    /// C# `Args`（`Dictionary<string,string>`，按插入顺序）。
    pub args: Vec<(String, String)>,
    /// C# `Super`（`[JsonIgnore]`，不落库也照样存着）。
    pub super_: bool,
    /// C# `UserId`（登录 args `"userid"`，默认空串）。
    pub user_id: String,
    /// C# `Connected`（落库，但载入后一律 false）。
    pub connected: bool,
    /// C# `Order`（默认 `int.MaxValue`）。
    pub order: u32,
    /// C# `LastTicks`（`Environment.TickCount64`；仅内存，`ClearTask` 用它判「60 秒内活跃」）。
    pub last_ticks: i64,
    /// C# `SignCacheInfo.IP`（连接地址；线上登录时写入，仅内存，不落库 —— `List`/`Ids` 的筛选与回复要用）。
    pub ip: Option<IpEndPoint>,
}

impl Default for SignRecord {
    fn default() -> Self {
        Self {
            id: String::new(),
            machine_id: String::new(),
            machine_name: String::new(),
            version: "v1.0.0".to_string(),
            group_id: String::new(),
            last_sign_in: DotNetDateTime::local(now_utc_ticks()),
            args: Vec::new(),
            super_: false,
            user_id: String::new(),
            connected: false,
            order: u32::MAX,
            last_ticks: 0,
            ip: None,
        }
    }
}

struct Inner {
    /// `MachineId` → 记录（= C# `SignInServerCaching.Clients`）。
    records: Vec<SignRecord>,
    db: Option<Db>,
    /// C# `SignInConfigServerInfo.CleanDays`（默认 7 天）。
    clean_days: i32,
}

/// 登录记录表（`Clone` 共享同一份）。
#[derive(Clone)]
pub struct SignStore {
    inner: std::sync::Arc<Mutex<Inner>>,
}

impl Default for SignStore {
    fn default() -> Self {
        Self::new()
    }
}

/// 进程启动以来的毫秒数（C# `Environment.TickCount64`）。
fn now_ticks_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl SignStore {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(Mutex::new(Inner {
                records: Vec::new(),
                db: None,
                clean_days: DEFAULT_CLEAN_DAYS,
            })),
        }
    }

    /// C# `SignInConfigServerInfo.CleanDays`（`--sign-clean-days`）。
    pub fn set_clean_days(&self, days: i32) {
        self.inner.lock().unwrap().clean_days = days;
    }

    /// 打开（或创建）SQLite，建 `signs` 表并把已有记录载入（**`Connected` 一律置 false**）。
    /// 失败 → 记 warn 并保持纯内存（返回 `false`）。
    pub fn open_db(&self, path: &str) -> bool {
        let mut db = match db_open(path) {
            Ok(d) => d,
            Err(e) => {
                log::warn!("sign store open_db 失败（{path}）：{e}");
                return false;
            }
        };
        if let Err(e) = db.session.execute(SIGNS_CREATE_SQL, &[]) {
            log::warn!("sign store 建表失败（{path}）：{e}");
            return false;
        }
        let rows = match db.session.query(SIGNS_SELECT_SQL, &[]) {
            Ok(r) => r,
            Err(e) => {
                log::warn!("sign store 读表失败（{path}）：{e}");
                return false;
            }
        };
        let mut records: Vec<SignRecord> = Vec::new();
        for row in rows.rows.iter() {
            match row_to_record(row) {
                Some(mut rec) => {
                    // C# `SignInServerCaching` 构造：`item.Connected = false; Clients.TryAdd(...)`
                    rec.connected = false;
                    records.push(rec);
                }
                None => log::warn!("sign store 读表：有一行解析失败，已跳过"),
            }
        }
        let n = records.len();
        let mut g = self.inner.lock().unwrap();
        g.records = records;
        g.db = Some(db);
        log::info!("sign store SQLite 已打开：{path}（{n} 条记录，全部按离线载入）");
        true
    }

    /// C# `SignInServerCaching.Sign` 的落库部分：没有则 `Insert`，有则 `Update`
    /// （改 `MachineName/Version/Args/GroupId/Super/UserId`，并把 `Connected` 置 true）。
    /// 返回是否属于**新**机器（= 之前的 `has == false`）。
    pub fn sign_in(
        &self,
        machine_id: &str,
        machine_name: &str,
        version: &str,
        group_id: &str,
        args: &[(String, String)],
        super_: bool,
        user_id: &str,
        ip: Option<IpEndPoint>,
    ) -> bool {
        let mut g = self.inner.lock().unwrap();
        let ticks = now_ticks_ms();
        let created = match g.records.iter().position(|r| r.machine_id == machine_id) {
            Some(i) => {
                let rec = &mut g.records[i];
                rec.machine_name = machine_name.to_string();
                rec.version = version.to_string();
                rec.group_id = group_id.to_string();
                rec.args = args.to_vec();
                rec.super_ = super_;
                rec.user_id = user_id.to_string();
                rec.connected = true;
                rec.last_ticks = ticks;
                rec.ip = ip.clone();
                false
            }
            None => {
                // C# `cache = new SignCacheInfo(); cache.Id = MachineId; Insert(cache)`
                let rec = SignRecord {
                    id: machine_id.to_string(),
                    machine_id: machine_id.to_string(),
                    machine_name: machine_name.to_string(),
                    version: version.to_string(),
                    group_id: group_id.to_string(),
                    last_sign_in: DotNetDateTime::local(now_utc_ticks()),
                    args: args.to_vec(),
                    super_,
                    user_id: user_id.to_string(),
                    connected: true,
                    order: u32::MAX,
                    last_ticks: ticks,
                    ip: ip.clone(),
                };
                g.records.push(rec);
                true
            }
        };
        let rec = match g.records.iter().find(|r| r.machine_id == machine_id) {
            Some(r) => r.clone(),
            None => return created,
        };
        if let Some(db) = g.db.as_mut() {
            let r = if created {
                db_insert(db, &rec)
            } else {
                db_update(db, &rec)
            };
            if let Err(e) = r {
                log::warn!("sign store 落盘失败（sign_in {machine_id}）：{e}");
            }
        }
        created
    }

    /// C# `SignCacheInfo.Connected` 的内存态（连接断开时置 false）。
    pub fn set_connected(&self, machine_id: &str, connected: bool) {
        let mut g = self.inner.lock().unwrap();
        if let Some(r) = g.records.iter_mut().find(|r| r.machine_id == machine_id) {
            r.connected = connected;
        }
    }

    /// C# `CheckSuper`：`cache.Super = ...`（内存改，不落盘 —— C# 也没 `Update`）。
    pub fn set_super(&self, machine_id: &str, super_: bool) {
        let mut g = self.inner.lock().unwrap();
        if let Some(r) = g.records.iter_mut().find(|r| r.machine_id == machine_id) {
            r.super_ = super_;
        }
    }

    /// C# `SignInServerCaching.TryRemove`：内存移除 + `Delete(cache.Id)`。
    /// （C# 的调用点是 Web API 的「删除机器」；本项目暂无对应入口，保留方法备接线。）
    #[allow(dead_code)]
    pub fn remove(&self, machine_id: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        let Some(i) = g.records.iter().position(|r| r.machine_id == machine_id) else {
            return false;
        };
        let rec = g.records.remove(i);
        if let Some(db) = g.db.as_mut() {
            if let Err(e) = db_delete(db, &rec.id) {
                log::warn!("sign store 落盘失败（remove {}）：{e}", rec.id);
            }
        }
        true
    }

    /// C# `SignInServerCaching.Exp(machineId)`：`cache.LastSignIn = DateTime.Now`、`cache.LastTicks = ...`
    /// + `SignInServerStore.Exp(id)`：`UPDATE signs SET LastSignIn=@0 WHERE MachineId=@1`。
    pub fn exp(&self, machine_id: &str) {
        let mut g = self.inner.lock().unwrap();
        let ticks = now_ticks_ms();
        let now = DotNetDateTime::local(now_utc_ticks());
        let mut hit = false;
        if let Some(r) = g.records.iter_mut().find(|r| r.machine_id == machine_id) {
            r.last_sign_in = now;
            r.last_ticks = ticks;
            hit = true;
        }
        if !hit {
            return;
        }
        if let Some(db) = g.db.as_mut() {
            if let Err(e) = db.session.execute(
                "UPDATE signs SET LastSignIn=? WHERE MachineId=?",
                &[DbValue::Int(now.to_binary()), DbValue::Text(machine_id.to_string())],
            ) {
                log::warn!("sign store 落盘失败（exp {machine_id}）：{e}");
            }
        }
    }

    /// C# `SignInServerStore.Exp(List<string> ids)`：`UpdateMany(LastSignIn=now, c => ids.Contains(c.Id))`
    /// —— **按 `Id`（不是 `MachineId`）匹配**。内存里同步刷新。
    pub fn exp_many(&self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        let now = DotNetDateTime::local(now_utc_ticks());
        for r in g.records.iter_mut() {
            if ids.iter().any(|i| *i == r.id) {
                r.last_sign_in = now;
            }
        }
        // C# 每批 20 个（`ps = 20`，循环 `Skip/Take`）；这里同样分批，避免单条 SQL 参数过多
        if let Some(db) = g.db.as_mut() {
            for chunk in ids.chunks(20) {
                // C# 是 LiteDB `UpdateMany` + `ids.Contains(c.Id)`；SQLite 用 `IN (?,?,…)`
                let mut sql = String::from("UPDATE signs SET LastSignIn=? WHERE Id IN (");
                for i in 0..chunk.len() {
                    if i > 0 {
                        sql.push(',');
                    }
                    sql.push('?');
                }
                sql.push(')');
                let mut params: Vec<DbValue> = Vec::with_capacity(chunk.len() + 1);
                params.push(DbValue::Int(now.to_binary()));
                for id in chunk {
                    params.push(DbValue::Text(id.clone()));
                }
                if let Err(e) = db.session.execute(&sql, &params) {
                    log::warn!("sign store 落盘失败（exp_many {} 条）：{e}", chunk.len());
                }
            }
        }
    }

    /// C# `SignInServerCaching.Get(cache)`：同 `GroupId` 的**全部**记录（含离线的；`List`/`Ids`/`Names`/`Exists` 用）。
    pub fn group_all(&self, group_id: &str) -> Vec<SignRecord> {
        let g = self.inner.lock().unwrap();
        g.records.iter().filter(|r| r.group_id == group_id).cloned().collect()
    }

    /// C# `SignInServerCaching.Get(name, count)`（`20 UserIds` 用）：**不分组的全部**记录里
    /// `MachineName` 或 `MachineId` 包含 `name` 的前 `count` 条。
    pub fn get_by_name(&self, name: &str, count: usize) -> Vec<SignRecord> {
        let g = self.inner.lock().unwrap();
        g.records
            .iter()
            .filter(|r| r.machine_name.contains(name) || r.machine_id.contains(name))
            .take(count)
            .cloned()
            .collect()
    }

    /// C# `SignInServerMessenger.SetOrder`（10）：把同组全部记录的 `Order` 重置成 `uint.MaxValue`，
    /// 再按 `ids` 顺序给命中的记录 `Order = 下标`（内存态，C# 也不落库）。
    pub fn set_order(&self, group_id: &str, ids: &[String]) {
        let mut g = self.inner.lock().unwrap();
        for r in g.records.iter_mut().filter(|r| r.group_id == group_id) {
            r.order = u32::MAX;
        }
        for (i, id) in ids.iter().enumerate() {
            if let Some(r) = g
                .records
                .iter_mut()
                .find(|r| r.group_id == group_id && r.machine_id == *id)
            {
                r.order = i as u32;
            }
        }
    }

    /// C# `SignInServerCaching.Get(cache)`（同组全部）+ `Offlines`：
    /// `Get(cache).Where(c => c.Connected == false).Select(c => c.MachineId).Intersect(ids)`。
    pub fn offlines(&self, group_id: &str, ids: &[String]) -> Vec<String> {
        let g = self.inner.lock().unwrap();
        let mut out: Vec<String> = g
            .records
            .iter()
            .filter(|r| r.group_id == group_id && !r.connected)
            .map(|r| r.machine_id.clone())
            .filter(|m| ids.iter().any(|i| i == m))
            .collect();
        // C# `Intersect` 结果按左边（未连接集合）顺序去重
        let mut seen = std::collections::HashSet::new();
        out.retain(|m| seen.insert(m.clone()));
        out
    }

    /// C# `SignInServerCaching.Get()`（全部记录，含离线的）。
    /// （C# 供 Web API / `GetOnline(out all, out online)` 用；本项目暂无入口。）
    #[allow(dead_code)]
    pub fn all(&self) -> Vec<SignRecord> {
        self.inner.lock().unwrap().records.clone()
    }

    /// C# `SignInServerCaching.TryGet(machineId, out cache)`。
    #[allow(dead_code)]
    pub fn get(&self, machine_id: &str) -> Option<SignRecord> {
        let g = self.inner.lock().unwrap();
        g.records.iter().find(|r| r.machine_id == machine_id).cloned()
    }

    /// C# `SignInServerCaching.ClearTask`（5 分钟一轮）：
    /// ① 把「`LastTicks` 在 60 秒内」的机 `Exp(ids)` 刷库（每批 20）；
    /// ② 把「整组都离线且 `(now - LastSignIn).TotalDays > CleanDays`」的组整组删除（`Clients.TryRemove` + `Delete`）。
    /// 返回被清掉的机 ID 列表（C# 无返回值，这里只为日志/测试）。
    pub fn clean(&self) -> Vec<String> {
        let now_ms = now_ticks_ms();
        let now_ticks = now_utc_ticks();
        // ① 活跃 60 秒内的刷 LastSignIn
        let active: Vec<String> = {
            let g = self.inner.lock().unwrap();
            g.records
                .iter()
                .filter(|r| now_ms - r.last_ticks < 60_000)
                .map(|r| r.id.clone())
                .collect()
        };
        if !active.is_empty() {
            self.exp_many(&active);
        }
        // ② 整组都离线且超过 CleanDays
        let (removed, removed_ids) = {
            let mut g = self.inner.lock().unwrap();
            let clean_days = g.clean_days;
            let mut groups: Vec<String> = g.records.iter().map(|r| r.group_id.clone()).collect();
            groups.sort();
            groups.dedup();
            let mut drop_groups: Vec<String> = Vec::new();
            for grp in &groups {
                let members: Vec<&SignRecord> =
                    g.records.iter().filter(|r| &r.group_id == grp).collect();
                if members.is_empty() {
                    continue;
                }
                let all_offline = members.iter().all(|r| !r.connected);
                let all_old = members.iter().all(|r| {
                    let days =
                        (now_ticks - r.last_sign_in.ticks) as f64 / 86_400_000_000.0;
                    // C# `(now - LastSignIn).TotalDays > CleanDays`（严格大于）
                    days > clean_days as f64
                });
                if all_offline && all_old {
                    drop_groups.push(grp.clone());
                }
            }
            if drop_groups.is_empty() {
                (0usize, Vec::new())
            } else {
                let mut ids: Vec<String> = Vec::new();
                g.records.retain(|r| {
                    if drop_groups.iter().any(|d| *d == r.group_id) {
                        ids.push(r.machine_id.clone());
                        false
                    } else {
                        true
                    }
                });
                if let Some(db) = g.db.as_mut() {
                    for grp in &drop_groups {
                        if let Err(e) = db.session.execute(
                            "DELETE FROM signs WHERE GroupId=?",
                            &[DbValue::Text(grp.clone())],
                        ) {
                            log::warn!("sign store 落盘失败（clean 组 {grp}）：{e}");
                        }
                    }
                }
                (ids.len(), ids)
            }
        };
        if removed > 0 {
            log::info!("sign store 清理过期登录记录 {removed} 条（整组离线超过 CleanDays）");
        }
        removed_ids
    }
}

#[cfg(test)]
impl SignStore {
    /// 测试用：把某机的 `LastSignIn` 往前拨 `days` 天（模拟「很久没登录」）。
    pub(crate) fn backdate(&self, machine_id: &str, days: i64) {
        let mut g = self.inner.lock().unwrap();
        if let Some(r) = g.records.iter_mut().find(|r| r.machine_id == machine_id) {
            r.last_sign_in =
                DotNetDateTime::local(r.last_sign_in.ticks - days * 86_400_000_000);
        }
    }
}

/// 建表：表名/列名与 C# `SignCacheInfo` 字段同名（`Order` 是 SQLite 关键字，加引号）。
const SIGNS_CREATE_SQL: &str = "CREATE TABLE IF NOT EXISTS signs (\
    Id TEXT PRIMARY KEY, \
    MachineId TEXT NOT NULL DEFAULT '', \
    MachineName TEXT NOT NULL DEFAULT '', \
    Version TEXT NOT NULL DEFAULT '', \
    GroupId TEXT NOT NULL DEFAULT '', \
    LastSignIn INTEGER NOT NULL DEFAULT 0, \
    Args TEXT NOT NULL DEFAULT '[]', \
    Super INTEGER NOT NULL DEFAULT 0, \
    UserId TEXT NOT NULL DEFAULT '', \
    Connected INTEGER NOT NULL DEFAULT 0, \
    \"Order\" INTEGER NOT NULL DEFAULT 4294967295)";

const SIGNS_SELECT_SQL: &str = "SELECT Id, MachineId, MachineName, Version, GroupId, LastSignIn, \
    Args, Super, UserId, Connected, \"Order\" FROM signs ORDER BY MachineId";

fn row_to_record(row: &pek_rcode::DbRow) -> Option<SignRecord> {
    let text = |i: usize| -> String { row.get(i).and_then(|v| v.as_str()).unwrap_or("").to_string() };
    let int = |i: usize| -> i64 { row.get(i).and_then(|v| v.as_i64()).unwrap_or(0) };
    let id = row.get(0).and_then(|v| v.as_str())?.to_string();
    let args: Vec<(String, String)> = serde_json::from_str(&text(6)).unwrap_or_default();
    Some(SignRecord {
        id,
        machine_id: text(1),
        machine_name: text(2),
        version: text(3),
        group_id: text(4),
        last_sign_in: DotNetDateTime::from_binary(int(5)),
        args,
        super_: int(7) != 0,
        user_id: text(8),
        connected: int(9) != 0,
        order: int(10) as u32,
        last_ticks: 0,
        ip: None,
    })
}

fn args_to_text(args: &[(String, String)]) -> String {
    serde_json::to_string(args).unwrap_or_else(|_| "[]".to_string())
}

fn db_insert(db: &mut Db, r: &SignRecord) -> pek_rcode::Result<u64> {
    db.session.execute(
        "INSERT INTO signs (Id, MachineId, MachineName, Version, GroupId, LastSignIn, Args, Super, \
         UserId, Connected, \"Order\") VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        &record_params(r),
    )
}

fn db_update(db: &mut Db, r: &SignRecord) -> pek_rcode::Result<u64> {
    db.session.execute(
        "UPDATE signs SET MachineName=?, Version=?, Args=?, GroupId=?, Super=?, UserId=?, Connected=? \
         WHERE Id=?",
        &[
            DbValue::Text(r.machine_name.clone()),
            DbValue::Text(r.version.clone()),
            DbValue::Text(args_to_text(&r.args)),
            DbValue::Text(r.group_id.clone()),
            DbValue::Int(if r.super_ { 1 } else { 0 }),
            DbValue::Text(r.user_id.clone()),
            DbValue::Int(if r.connected { 1 } else { 0 }),
            DbValue::Text(r.id.clone()),
        ],
    )
}

#[allow(dead_code)]
fn db_delete(db: &mut Db, id: &str) -> pek_rcode::Result<u64> {
    db.session
        .execute("DELETE FROM signs WHERE Id=?", &[DbValue::Text(id.to_string())])
}

fn record_params(r: &SignRecord) -> Vec<DbValue> {
    vec![
        DbValue::Text(r.id.clone()),
        DbValue::Text(r.machine_id.clone()),
        DbValue::Text(r.machine_name.clone()),
        DbValue::Text(r.version.clone()),
        DbValue::Text(r.group_id.clone()),
        DbValue::Int(r.last_sign_in.to_binary()),
        DbValue::Text(args_to_text(&r.args)),
        DbValue::Int(if r.super_ { 1 } else { 0 }),
        DbValue::Text(r.user_id.clone()),
        DbValue::Int(if r.connected { 1 } else { 0 }),
        DbValue::Int(r.order as i64),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_db(tag: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rlinker-signs-{}-{tag}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("signal.db");
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().to_string()
    }

    /// 登录记录落 SQLite（C# LiteDB `signs` 集合）：
    /// 登录 → 重开读回 12 字段 → `Offlines`（同组离线 ∩ 请求列表）→ `Exp`/`Exp(ids)` 刷 `LastSignIn`
    /// → `remove` 删库 → `clean` 整组过期清理。
    #[test]
    fn sign_store_persists_offlines_and_clean_like_csharp() {
        let ps = tmp_db("main");

        let a = SignStore::new();
        assert!(a.open_db(&ps), "open_db 失败：{ps}");
        // 两台机登录同组（m1 非 super 带 userid；m2 super）
        assert!(a.sign_in(
            "m1",
            "A",
            "v2.0.22",
            "g1",
            &[("userid".to_string(), "u1".to_string())],
            false,
            "u1",
            None
        ));
        assert!(a.sign_in("m2", "B", "v2.0.22", "g1", &[], true, "", None));
        // 同机再次登录：不是新机（C# `has == true` 走 Update）
        assert!(!a.sign_in("m1", "A2", "v2.0.23", "g1", &[], false, "u1", None));
        // 组内另一个组
        assert!(a.sign_in("m3", "C", "v2.0.23", "g2", &[], false, "", None));
        // m2 断开 → 离线；m1 在线
        a.set_connected("m2", false);
        a.set_connected("m3", false);
        let ids = vec!["m1".to_string(), "m2".to_string(), "m9".to_string()];
        assert_eq!(a.offlines("g1", &ids), vec!["m2".to_string()], "只算同组离线 ∩ 请求列表");
        assert!(a.offlines("g2", &ids).is_empty(), "m3 不在请求列表里");
        drop(a);

        // 重启：全部按离线载入（C# `SignInServerCaching` 构造里 `item.Connected = false`）
        let b = SignStore::new();
        assert!(b.open_db(&ps));
        let all = b.all();
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|r| !r.connected), "载入后 Connected 一律 false");
        let m1 = b.get("m1").expect("m1 应在表里");
        assert_eq!(m1.id, "m1", "Id = MachineId");
        assert_eq!(m1.machine_name, "A2", "Update 改过 MachineName");
        assert_eq!(m1.version, "v2.0.23");
        assert_eq!(m1.group_id, "g1");
        assert!(!m1.super_);
        assert_eq!(m1.args, Vec::<(String, String)>::new(), "Update 覆盖过 Args（最后一次登录是空）");
        let m2 = b.get("m2").expect("m2 应在表里");
        assert!(m2.super_);
        assert_eq!(m2.order, u32::MAX, "Order 默认 int.MaxValue");

        // Exp(machineId)：刷新 LastSignIn（内存 + 落库）
        let before = b.get("m1").unwrap().last_sign_in.ticks;
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.exp("m1");
        assert!(b.get("m1").unwrap().last_sign_in.ticks > before, "Exp 应刷新 LastSignIn");
        // Exp(ids)：按 Id 匹配（C# `ids.Contains(c.Id)`），同样刷 LastSignIn
        let before2 = b.get("m2").unwrap().last_sign_in.ticks;
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.exp_many(&["m2".to_string(), "不存在".to_string()]);
        assert!(b.get("m2").unwrap().last_sign_in.ticks > before2);

        // remove：内存 + 删库
        assert!(b.remove("m1"));
        assert!(!b.remove("m1"), "删过再删返回 false");
        drop(b);

        let c = SignStore::new();
        assert!(c.open_db(&ps));
        assert_eq!(c.all().len(), 2, "m1 已从库里删掉");
        assert!(c.get("m1").is_none());

        // clean：g1 只有 m2（离线、LastSignIn 刚刷过→不过期）→ 不清；
        // 把 m2 拨到 8 天前（> CleanDays 默认 7）→ 整组清掉
        c.set_clean_days(7);
        assert!(c.clean().is_empty(), "刚登录过的不应被清");
        c.backdate("m2", 8);
        let gone = c.clean();
        assert_eq!(gone, vec!["m2".to_string()], "整组离线超 7 天应被清");
        assert!(c.get("m2").is_none());
        assert!(c.get("m3").is_some(), "g2 的 LastSignIn 是刚登录的，不受影响");
        drop(c);

        let d = SignStore::new();
        assert!(d.open_db(&ps));
        assert!(d.get("m2").is_none(), "clean 的删除应已落盘");
        assert!(d.get("m3").is_some());
    }
}
