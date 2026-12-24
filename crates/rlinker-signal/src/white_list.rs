//! 白名单存储（C# `linker.messenger.store.file\wlist\WhiteListServerStore.cs` +
//! `linker.messenger.store.file\node\NodeWhiteListStore.cs` + `reverse\ReverseNodeWhiteListStore.cs` /
//! `relay\RelayNodeWhiteListStore.cs`）。
//!
//! C# 存 LiteDB（`whiteList` 集合）；本项目是进程内表（**无持久化**，重启清空 —— 偏差，见决策记录）。
//! 语义照抄：
//! - `add`：`Id == 0` → `AddTime = DateTime.Now` + 分配自增 Id 后插入；`Id != 0` → 按 Id 只改
//!   `Name/Remark/Nodes/Bandwidth/UseTime/EndTime/UserId/MachineId`（`Type`/`TradeNo`/`AddTime` 不变）；
//! - `del`：按 Id 删（删到返回 true）；
//! - `get(type, userids, machineIds)`：`type` 空 → 空；否则只算
//!   **活跃**（`UseTime <= now && EndTime > now`，= C# `LoadList`）且
//!   `Type == type && (userids 含 UserId || machineIds 含 MachineId)` 的；
//! - `page`：**不按时间过滤**（C# 直接查 `liteCollection`），按 `Type` / `MachineId` / `Name` 包含 /
//!   `Remark` 包含过滤，`Id` 降序，`Skip((Page-1)*Size).Take(Size)`；
//! - `node_get_nodes(type, userid, machineid)` = `NodeWhiteListStore.GetNodes`；
//! - `node_get_bandwidth(type, userid, from, to, nodeid)` = `NodeWhiteListStore.GetBandwidth`
//!   （`Nodes` 含 `nodeid` 或 `*` 的带宽列表）。

use std::sync::Mutex;

use rlinker_core::white_list::{
    now_utc_ticks, DotNetDateTime, NodeWhiteListInfo, WhiteListInfo, WhiteListPageRequestInfo,
    WhiteListPageResultInfo,
};

/// C# `RelayNodeWhiteListStore.TypeName`。
pub const TYPE_RELAY: &str = "Relay";
/// C# `ReverseNodeWhiteListStore.TypeName`。
pub const TYPE_REVERSE: &str = "Reverse";

struct Inner {
    items: Vec<WhiteListInfo>,
    next_id: i32,
    /// C# `WhiteListConfigServerInfo{ Type = "ifdian", Value = string.Empty }`
    config_type: String,
    config_value: String,
}

/// 白名单表（进程内；`Clone` 共享同一份）。
#[derive(Clone)]
pub struct WhiteListStore {
    inner: std::sync::Arc<Mutex<Inner>>,
}

impl Default for WhiteListStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WhiteListStore {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(Mutex::new(Inner {
                items: Vec::new(),
                next_id: 1,
                config_type: "ifdian".to_string(),
                config_value: String::new(),
            })),
        }
    }

    /// C# `WhiteListServerStore.Config`（`WhiteListConfigServerInfo`）。
    pub fn config(&self) -> (String, String) {
        let g = self.inner.lock().unwrap();
        (g.config_type.clone(), g.config_value.clone())
    }

    /// 设定 `WhiteListConfigServerInfo`（C# `server.json` 的 `WhiteList{Type,Value}`）。
    pub fn set_config(&self, type_: &str, value: &str) {
        let mut g = self.inner.lock().unwrap();
        g.config_type = type_.to_string();
        g.config_value = value.to_string();
    }

    /// C# `WhiteListServerStore.Get(tradeNo)`：按 `TradeNo` 找一项（**不看时间窗口**：C# 是 `liteCollection.FindOne`）。
    pub fn get_by_trade_no(&self, trade_no: &str) -> Option<WhiteListInfo> {
        let g = self.inner.lock().unwrap();
        g.items.iter().find(|c| c.trade_no == trade_no).cloned()
    }

    /// C# `WhiteListServerStore.Add`：返回 `true`（C# 恒 `true`）。
    pub fn add(&self, info: &WhiteListInfo) -> bool {
        let mut g = self.inner.lock().unwrap();
        if info.id == 0 {
            let mut v = info.clone();
            // C# `info.AddTime = DateTime.Now;`（Local kind）
            v.add_time = DotNetDateTime::local(now_utc_ticks());
            v.id = g.next_id;
            g.next_id += 1;
            g.items.push(v);
        } else {
            let id = info.id;
            if let Some(it) = g.items.iter_mut().find(|c| c.id == id) {
                // C# `UpdateMany(p => new WhiteListInfo{...}, c => c.Id == info.Id)`：只改这 8 个字段
                it.name = info.name.clone();
                it.remark = info.remark.clone();
                it.nodes = info.nodes.clone();
                it.bandwidth = info.bandwidth;
                it.use_time = info.use_time;
                it.end_time = info.end_time;
                it.user_id = info.user_id.clone();
                it.machine_id = info.machine_id.clone();
            } else {
                log::warn!("white list Add：Id={id} 不存在，未更新（C# `UpdateMany` 也是空操作）");
            }
        }
        true
    }

    /// C# `WhiteListServerStore.Del`：`liteCollection.Delete(id)` 的返回值（删到才 true）。
    pub fn del(&self, id: i32) -> bool {
        let mut g = self.inner.lock().unwrap();
        let before = g.items.len();
        g.items.retain(|c| c.id != id);
        let deleted = g.items.len() != before;
        if !deleted {
            log::warn!("white list Del：Id={id} 不存在（C# `Delete` 返回 false）");
        }
        deleted
    }

    /// C# `WhiteListServerStore.LoadList()` + `Get(type, userids, machineIds)`：
    /// `type` 空 → 空；否则活跃项里 `Type == type && (userids 含 UserId || machineIds 含 MachineId)`。
    pub fn get(&self, type_: &str, userids: &[String], machine_ids: &[String]) -> Vec<WhiteListInfo> {
        if type_.trim().is_empty() {
            return Vec::new();
        }
        let now = now_utc_ticks();
        let g = self.inner.lock().unwrap();
        g.items
            .iter()
            .filter(|c| c.active_at(now))
            .filter(|c| c.r#type == type_)
            .filter(|c| {
                userids.iter().any(|u| *u == c.user_id)
                    || machine_ids.iter().any(|m| *m == c.machine_id)
            })
            .cloned()
            .collect()
    }

    /// C# `WhiteListServerStore.Page`：`type` 空 → 空页（回显 Page/Size，Count=0/List 空）；
    /// 否则按 `Type` / `MachineId`（等值）/ `Name`（包含）/ `Remark`（包含）过滤，`Id` 降序，分页。
    pub fn page(&self, req: &WhiteListPageRequestInfo) -> WhiteListPageResultInfo {
        if req.r#type.trim().is_empty() {
            return WhiteListPageResultInfo {
                page: req.page,
                size: req.size,
                count: 0,
                list: Vec::new(),
            };
        }
        let g = self.inner.lock().unwrap();
        let mut list: Vec<WhiteListInfo> = g
            .items
            .iter()
            .filter(|c| c.r#type == req.r#type)
            .filter(|c| req.machine_id.trim().is_empty() || c.machine_id == req.machine_id)
            .filter(|c| req.name.trim().is_empty() || c.name.contains(&req.name))
            .filter(|c| req.remark.trim().is_empty() || c.remark.contains(&req.remark))
            .cloned()
            .collect();
        list.sort_by(|a, b| b.id.cmp(&a.id));
        let count = list.len() as i32;
        let page = req.page.max(1) as usize;
        let size = req.size.max(0) as usize;
        let skip = (page - 1) * size;
        let out: Vec<WhiteListInfo> = list.into_iter().skip(skip).take(size).collect();
        WhiteListPageResultInfo {
            page: req.page,
            size: req.size,
            count,
            list: out,
        }
    }

    /// C# `NodeWhiteListStore.GetNodes(userid, machineid)` → `[NodeWhiteListInfo{Nodes, Bandwidth}]`。
    pub fn node_get_nodes(&self, type_: &str, userid: &str, machineid: &str) -> Vec<NodeWhiteListInfo> {
        self.get(type_, &[userid.to_string()], &[machineid.to_string()])
            .into_iter()
            .map(|c| NodeWhiteListInfo {
                nodes: c.nodes,
                bandwidth: c.bandwidth,
            })
            .collect()
    }

    /// C# `NodeWhiteListStore.GetBandwidth(userid, fromMachineId, toMachineId, nodeid)`：
    /// `Get(TypeName, [userid], [from, to])` → `Nodes` 含 `nodeid` 或 `*` → 取 `Bandwidth`。
    pub fn node_get_bandwidth(
        &self,
        type_: &str,
        userid: &str,
        from: &str,
        to: &str,
        nodeid: &str,
    ) -> Vec<f64> {
        self.get(type_, &[userid.to_string()], &[from.to_string(), to.to_string()])
            .into_iter()
            .filter(|c| {
                c.nodes.iter().any(|n| n == nodeid || n == "*")
            })
            .map(|c| c.bandwidth)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::white_list::{DOTNET_EPOCH_TICKS, DATETIME_KIND_LOCAL};

    fn info(ty: &str, user: &str, machine: &str, nodes: &[&str], bw: f64) -> WhiteListInfo {
        let now = now_utc_ticks();
        WhiteListInfo {
            id: 0,
            r#type: ty.to_string(),
            user_id: user.to_string(),
            machine_id: machine.to_string(),
            name: "nm".to_string(),
            remark: "rm".to_string(),
            add_time: DotNetDateTime::default(),
            use_time: DotNetDateTime::utc(now - 10_000_000), // 1s 前
            end_time: DotNetDateTime::utc(now + 10_000_000_000), // 1000s 后
            trade_no: String::new(),
            nodes: nodes.iter().map(|s| s.to_string()).collect(),
            bandwidth: bw,
        }
    }

    /// `add`：`Id == 0` 分配自增 Id（1 起）并写 `AddTime`（Local kind）；`Id != 0` 只改 8 个字段。
    #[test]
    fn add_assigns_id_and_updates_selected_fields() {
        let s = WhiteListStore::new();
        let mut a = info("Reverse", "u1", "m1", &["NODE-A"], 4.0);
        assert!(s.add(&a));
        let got = s.get("Reverse", &["u1".to_string()], &[]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, 1, "第一个自增 Id = 1");
        assert_eq!(got[0].add_time.kind, DATETIME_KIND_LOCAL, "C# `AddTime = DateTime.Now`");
        assert!(got[0].add_time.ticks >= DOTNET_EPOCH_TICKS);
        // 第二个 → Id 2
        let b = info("Relay", "u2", "m2", &["*"], 8.0);
        s.add(&b);
        assert_eq!(s.get("Relay", &["u2".to_string()], &[])[0].id, 2);

        // 按 Id 更新：只改 Name/Remark/Nodes/Bandwidth/UseTime/EndTime/UserId/MachineId
        a.id = 1;
        a.name = "nm2".to_string();
        a.r#type = "Other".to_string(); // 不改
        a.trade_no = "t9".to_string(); // 不改
        a.bandwidth = 16.0;
        a.nodes = vec!["*".to_string()];
        s.add(&a);
        let g = s.get("Reverse", &["u1".to_string()], &[]);
        assert_eq!(g.len(), 1, "Type 不改 → 仍在 Reverse 下");
        assert_eq!(g[0].name, "nm2");
        assert_eq!(g[0].bandwidth, 16.0);
        assert_eq!(g[0].nodes, vec!["*".to_string()]);
        assert_eq!(g[0].trade_no, "", "TradeNo 不改");
        // 不存在的 Id → 无操作
        let mut ghost = info("Reverse", "u9", "m9", &["X"], 1.0);
        ghost.id = 99;
        assert!(s.add(&ghost));
        assert!(s.get("Reverse", &[], &["m9".to_string()]).is_empty());
    }

    /// `del`：删到才 true；`get` 的 `type` 空 → 空；非活跃（UseTime/EndTime）不算。
    #[test]
    fn del_and_active_window_and_blank_type() {
        let s = WhiteListStore::new();
        let a = info("Reverse", "u1", "m1", &["NODE-A"], 4.0);
        s.add(&a);
        assert!(s.del(1));
        assert!(!s.del(1), "已删掉 → false");
        s.add(&a);
        assert!(s.get("", &["u1".to_string()], &["m1".to_string()]).is_empty(), "type 空 → 空");

        // 过期项：EndTime = now - 1 → LoadList 不收录
        let now = now_utc_ticks();
        let mut expired = info("Reverse", "u2", "m2", &["NODE-B"], 2.0);
        expired.end_time = DotNetDateTime::utc(now - 1);
        s.add(&expired);
        assert!(s.get("Reverse", &["u2".to_string()], &[]).is_empty(), "EndTime 过期不算");
        // 未来项：UseTime = now + 1000s
        let mut future = info("Reverse", "u3", "m3", &["NODE-C"], 2.0);
        future.use_time = DotNetDateTime::utc(now + 10_000_000_000);
        s.add(&future);
        assert!(s.get("Reverse", &["u3".to_string()], &[]).is_empty(), "UseTime 未到不算");
        // 活跃项仍在
        assert_eq!(s.get("Reverse", &["u1".to_string()], &[]).len(), 1);
    }

    /// `page`：不按时间过滤；type 空 → 空页；按 machineId/name/remark 过滤；Id 降序 + 分页。
    #[test]
    fn page_filters_and_pages_like_csharp() {
        let s = WhiteListStore::new();
        for i in 0..5 {
            let mut v = info("Reverse", "u1", &format!("m{i}"), &["NODE-A"], i as f64);
            v.name = format!("name-{i}");
            v.remark = if i % 2 == 0 { "even".to_string() } else { "odd".to_string() };
            s.add(&v);
        }
        let mut expired = info("Reverse", "u1", "mX", &["NODE-A"], 1.0);
        expired.end_time = DotNetDateTime::utc(now_utc_ticks() - 1);
        s.add(&expired);

        // type 空 → 空页（Count=0）
        let p = s.page(&WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: String::new(),
            ..Default::default()
        });
        assert_eq!(p.count, 0);
        assert!(p.list.is_empty());

        // 不按时间过滤：过期项也在 Page 里（C# 查 liteCollection）
        let p = s.page(&WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: "Reverse".to_string(),
            ..Default::default()
        });
        assert_eq!(p.count, 6, "5 个活跃 + 1 个过期（Page 不看时间窗口）");
        assert_eq!(p.list[0].id, 6, "Id 降序");
        assert_eq!(p.list[5].id, 1);

        // 分页：page=2,size=2 → 第 3、4 条（id 4,3）
        let p = s.page(&WhiteListPageRequestInfo {
            page: 2,
            size: 2,
            r#type: "Reverse".to_string(),
            ..Default::default()
        });
        assert_eq!(p.count, 6);
        assert_eq!(p.list.len(), 2);
        assert_eq!((p.list[0].id, p.list[1].id), (4, 3));

        // MachineId 等值
        let p = s.page(&WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: "Reverse".to_string(),
            machine_id: "m2".to_string(),
            ..Default::default()
        });
        assert_eq!(p.count, 1);
        assert_eq!(p.list[0].name, "name-2");

        // Name 包含 / Remark 包含
        let p = s.page(&WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: "Reverse".to_string(),
            name: "name-3".to_string(),
            ..Default::default()
        });
        assert_eq!(p.count, 1);
        let p = s.page(&WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: "Reverse".to_string(),
            remark: "odd".to_string(),
            ..Default::default()
        });
        assert_eq!(p.count, 2, "m1/m3 的 remark=odd");
    }

    /// `node_get_nodes` / `node_get_bandwidth`：`Nodes` 含 `nodeid` 或 `*`。
    #[test]
    fn node_white_list_lookups_match_csharp() {
        let s = WhiteListStore::new();
        let mut a = info("Reverse", "u1", "m1", &["NODE-A", "*"], 4.0);
        a.name = "a".to_string();
        s.add(&a);
        let mut b = info("Reverse", "u1", "m1", &["NODE-B"], 8.0);
        b.name = "b".to_string();
        s.add(&b);
        let mut c = info("Reverse", "u9", "m9", &["NODE-A"], 16.0);
        c.name = "c".to_string();
        s.add(&c);

        // GetNodes(userid=u1, machineid=m1) → 两条（userids 命中 u1）
        let v = s.node_get_nodes("Reverse", "u1", "m1");
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].bandwidth, 4.0);
        assert!(v[0].nodes.contains(&"*".to_string()));
        // 别的 type 查不到
        assert!(s.node_get_nodes("Relay", "u1", "m1").is_empty());

        // GetBandwidth(u1, from=m1, to=m1, nodeid=NODE-A) → 含 NODE-A 或 * → 4.0
        let bw = s.node_get_bandwidth("Reverse", "u1", "m1", "m1", "NODE-A");
        assert_eq!(bw, vec![4.0]);
        // nodeid=NODE-B → 只有 b（8.0），a 的 `*` 也算 → 4.0 在前
        let bw = s.node_get_bandwidth("Reverse", "u1", "m1", "m1", "NODE-B");
        assert_eq!(bw, vec![4.0, 8.0]);
        // nodeid=NODE-Z → 只有 `*` 的 a
        let bw = s.node_get_bandwidth("Reverse", "u1", "m1", "m1", "NODE-Z");
        assert_eq!(bw, vec![4.0]);
        // to = m9（c 的 machine）→ 也能命中 c（userid 不同但 machineIds 命中）
        let bw = s.node_get_bandwidth("Reverse", "u1", "m1", "m9", "NODE-A");
        assert_eq!(bw, vec![4.0, 16.0]);
    }
}
