//! C# `linker.messenger.flow` 的**统计器**（纯内存、无 I/O、1:1 照抄）：
//! `FlowRelay` / `FlowReverse` / `FlowForward` / `FlowSocks5` / `FlowTunnel` / `messenger.FlowMessenger`（flows + stopwatchs）
//! 以及 `FlowResolver`（各服务器上报的城市汇总）。
//!
//! 关键 C# 语义（照抄，勿「修正」）：
//! - **Diff 字段交叉**：`DiffReceiveBytes = SendtBytes - OldSendtBytes`、`DiffSendtBytes = ReceiveBytes - OldReceiveBytes`
//!   （`FlowRelay.cs:57-58` / `FlowReverse.cs:43-44` / `FlowForward.cs:55-56` / `FlowSocks5.cs:57-58`）。
//! - Diff 刷新是「双条件」：定时器周期 `5s 内活跃 ? 1000 : 30000`，动作内**再判** `now - lastTicks <= 5000`。
//! - `GetFlows` 的 `Count` = **整张表条目数**（不是过滤后、不是分页后）。
//! - `FlowTunnel.ReceiveBytes` 是**连接计数**（`+= 1`，`SendtBytes` 恒 0）。
//! - `stopwatch` 位布局：高 32 位 = 见过的最大耗时，低 32 位 = 最近一次耗时；
//!   `REQUEST(0)` 写 `SendtBytes`、`RESPONSE(1)` 写 `ReceiveBytes`。

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use crate::flow_signal::{FlowItemInfo, FlowReportNetInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowKind {
    Relay,
    Reverse,
    Forward,
    Socks5,
    Tunnel,
    /// C# `RelayReportFlow`（`FlowName = "RelayReport"`：`ResolverType.RelayReport` 的收发字节）
    RelayReport,
    /// C# `FlowExternal`（`FlowName = "External"`：`ResolverType.Wan` 的收发字节）
    External,
}

impl FlowKind {
    /// C# `IFlow.FlowName`（`FlowTransfer.GetFlows()` 的字典 key）。
    pub fn name(self) -> &'static str {
        match self {
            FlowKind::Relay => "Relay",
            FlowKind::Reverse => "Reverse",
            FlowKind::Forward => "Forward",
            FlowKind::Socks5 => "Socks5",
            FlowKind::Tunnel => "Tunnel",
            FlowKind::RelayReport => "RelayReport",
            FlowKind::External => "External",
        }
    }
}

/// 一行统计（Relay/Reverse/Forward/Socks5/Tunnel 共用；用不到的字段留默认）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowStatsItem {
    /// 字典 key（内部用：Relay = `{FromId}->{ToId}`、Forward/Socks5 = 机器+端点、Tunnel = 机器+事务+枚举）
    pub id_key: String,
    /// 上线字段 `Key`（Reverse = key、Forward/Socks5 = machineId、Tunnel = RemoteMachineId）
    pub key: String,
    pub from_name: String,
    pub to_name: String,
    pub group_id: String,
    pub target: Option<([u8; 4], u16)>,
    pub transition_id: String,
    pub direction: u8,
    pub type_: u8,
    pub mode: u8,
    pub receive_bytes: i64,
    pub sendt_bytes: i64,
    pub diff_receive_bytes: i64,
    pub diff_sendt_bytes: i64,
    pub old_receive_bytes: i64,
    pub old_sendt_bytes: i64,
}

#[derive(Debug, Default)]
struct Inner {
    items: Vec<FlowStatsItem>,
    receive_bytes: i64,
    sendt_bytes: i64,
    /// C# `lastTicksManager`（`Update()` 刷成 now）
    last_ticks: i64,
}

/// 一个 flow 的统计器（C# `FlowRelay` / `FlowReverse` / `FlowForward` / `FlowSocks5` / `FlowTunnel`）。
#[derive(Debug)]
pub struct FlowStats {
    kind: FlowKind,
    inner: Mutex<Inner>,
}

/// `GetFlows(requestInfo)` 的查询参数（各 RequestInfo 的公共部分）。
#[derive(Clone, Debug, Default)]
pub struct FlowQuery {
    pub key: String,
    pub group_id: String,
    pub page: i32,
    pub page_size: i32,
    pub order: u8,
    pub order_type: u8,
}

/// `GetFlows` 的分页结果（`count` = 整表条目数，照 C#）。
#[derive(Clone, Debug, Default)]
pub struct FlowPage {
    pub page: i32,
    pub page_size: i32,
    pub count: i32,
    pub items: Vec<FlowStatsItem>,
}

fn find_or_push<'a>(items: &'a mut Vec<FlowStatsItem>, id_key: &str) -> &'a mut FlowStatsItem {
    if let Some(pos) = items.iter().position(|i| i.id_key == id_key) {
        return &mut items[pos];
    }
    items.push(FlowStatsItem {
        id_key: id_key.to_string(),
        ..Default::default()
    });
    items.last_mut().unwrap()
}

impl FlowStats {
    pub fn new(kind: FlowKind) -> Self {
        Self {
            kind,
            inner: Mutex::new(Inner::default()),
        }
    }

    pub fn kind(&self) -> FlowKind {
        self.kind
    }

    /// `IFlow.ReceiveBytes` / `SendtBytes`（各 flow 的汇总）。
    pub fn totals(&self) -> (i64, i64) {
        let g = self.inner.lock().unwrap();
        (g.receive_bytes, g.sendt_bytes)
    }

    /// C# `FlowXxx.Update()` → `lastTicksManager.Update()`（`GetFlows` 入口先调它）。
    pub fn update(&self, now_ms: i64) {
        let mut g = self.inner.lock().unwrap();
        g.last_ticks = now_ms;
    }

    /// C# 的 Diff 定时器动作：`now - lastTicks <= 5000` 才刷新（照抄双条件）。
    pub fn tick(&self, now_ms: i64) {
        let mut g = self.inner.lock().unwrap();
        if now_ms - g.last_ticks > 5000 {
            return;
        }
        for it in g.items.iter_mut() {
            it.diff_receive_bytes = it.sendt_bytes - it.old_sendt_bytes;
            it.diff_sendt_bytes = it.receive_bytes - it.old_receive_bytes;
            it.old_sendt_bytes = it.sendt_bytes;
            it.old_receive_bytes = it.receive_bytes;
        }
    }

    /// `FlowRelay.Add(key, from, to, groupid, receiveBytes, sendtByts)`（`FlowRelay.cs:84-100`）：
    /// 每次**覆盖** `FromName/ToName/GroupId`。
    pub fn add_relay(
        &self,
        from_id: &str,
        to_id: &str,
        from_name: &str,
        to_name: &str,
        group_id: &str,
        recv: i64,
        sent: i64,
    ) {
        let id_key = format!("{from_id}->{to_id}");
        let mut g = self.inner.lock().unwrap();
        g.receive_bytes += recv;
        g.sendt_bytes += sent;
        let it = find_or_push(&mut g.items, &id_key);
        it.from_name = from_name.to_string();
        it.to_name = to_name.to_string();
        it.group_id = group_id.to_string();
        it.receive_bytes += recv;
        it.sendt_bytes += sent;
    }

    /// `FlowReverse.Add(key, groupid, recvBytes, sentBytes)`（`FlowReverse.cs:70-81`）：
    /// **只在首次**写 `Key`/`GroupId`。
    pub fn add_reverse(&self, key: &str, group_id: &str, recv: i64, sent: i64) {
        let mut g = self.inner.lock().unwrap();
        g.receive_bytes += recv;
        g.sendt_bytes += sent;
        let it = find_or_push(&mut g.items, key);
        if it.key.is_empty() && it.group_id.is_empty() {
            it.key = key.to_string();
            it.group_id = group_id.to_string();
        }
        it.receive_bytes += recv;
        it.sendt_bytes += sent;
    }

    /// `FlowForward.Add(key, target, recvBytes, sendtBytes)` / `FlowSocks5` 同构（`FlowForward.cs:81-93`）。
    pub fn add_endpoint(&self, machine_id: &str, ip: [u8; 4], port: u16, recv: i64, sent: i64) {
        let id_key = format!("{machine_id}|{}.{}.{}.{}:{port}", ip[0], ip[1], ip[2], ip[3]);
        let mut g = self.inner.lock().unwrap();
        g.receive_bytes += recv;
        g.sendt_bytes += sent;
        let it = find_or_push(&mut g.items, &id_key);
        if it.key.is_empty() {
            it.key = machine_id.to_string();
            it.target = Some((ip, port));
        }
        it.receive_bytes += recv;
        it.sendt_bytes += sent;
    }

    /// `FlowTunnel.Add(ITunnelConnection)`（`FlowTunnel.cs:63-80`）：**连接计数**，`ReceiveBytes += 1`。
    pub fn add_tunnel(
        &self,
        machine_id: &str,
        transition_id: &str,
        direction: u8,
        type_: u8,
        mode: u8,
    ) {
        let id_key = format!("{machine_id}|{transition_id}|{direction}|{type_}|{mode}");
        let mut g = self.inner.lock().unwrap();
        g.receive_bytes += 1;
        let it = find_or_push(&mut g.items, &id_key);
        if it.key.is_empty() {
            it.key = machine_id.to_string();
            it.transition_id = transition_id.to_string();
            it.direction = direction;
            it.type_ = type_;
            it.mode = mode;
        }
        it.receive_bytes += 1;
    }

    /// C# `FlowExternal.Add` / `RelayReportFlow.Add`：只有汇总收发，**没有明细项**
    /// （`GetItems() => string.Empty`）。
    pub fn add_bytes(&self, recv: i64, sent: i64) {
        let mut g = self.inner.lock().unwrap();
        g.receive_bytes += recv;
        g.sendt_bytes += sent;
    }

    /// C# `FlowXxx.GetFlows(requestInfo)`：过滤 + 排序 + `Skip((Page-1)*PageSize).Take(PageSize)`；
    /// **`count` 恒为整表条目数**。
    pub fn get_flows(&self, q: &FlowQuery) -> FlowPage {
        let g = self.inner.lock().unwrap();
        let kind = self.kind;
        let key = q.key.as_str();
        let key_blank = key.trim().is_empty();
        let group_blank = q.group_id.trim().is_empty();
        let mut list: Vec<&FlowStatsItem> = g
            .items
            .iter()
            .filter(|i| match kind {
                // `FlowRelay.cs:117-121`
                FlowKind::Relay => {
                    (key_blank || i.from_name.contains(key) || i.to_name.contains(key))
                        && (group_blank || i.group_id == q.group_id)
                }
                // `FlowReverse.cs:85-90`
                FlowKind::Reverse => i.key.contains(key) && (group_blank || i.group_id == q.group_id),
                // `FlowForward.cs:97` / `FlowSocks5.cs:99` / `FlowTunnel.cs:84`：无过滤
                _ => true,
            })
            .collect();
        // 排序：Order 1=Sendt 2=DiffSendt 3=Receive 4=DiffRecive（Tunnel 只有 1=Sendt / 2=Receive）
        let field = |i: &FlowStatsItem| -> i64 {
            match (kind, q.order) {
                (FlowKind::Tunnel, 1) => i.sendt_bytes,
                (FlowKind::Tunnel, 2) => i.receive_bytes,
                (FlowKind::Tunnel, _) => 0,
                (_, 1) => i.sendt_bytes,
                (_, 2) => i.diff_sendt_bytes,
                (_, 3) => i.receive_bytes,
                (_, 4) => i.diff_receive_bytes,
                _ => 0,
            }
        };
        if q.order != 0 {
            if q.order_type == 0 {
                // Desc（`ConcurrentDictionary` 枚举序是 C# 的不稳定基数，这里用插入序，等价于稳定降序）
                list.sort_by(|a, b| field(b).cmp(&field(a)));
            } else {
                list.sort_by(|a, b| field(a).cmp(&field(b)));
            }
        }
        let page = q.page;
        let page_size = q.page_size;
        let skip = ((page - 1) as i64 * page_size as i64).max(0) as usize;
        let take = page_size.max(0) as usize;
        let items = list.iter().skip(skip).take(take).map(|i| (*i).clone()).collect();
        FlowPage {
            page,
            page_size,
            count: g.items.len() as i32,
            items,
        }
    }
}

/// C# `messenger.FlowMessenger`（`messenger/FlowMessenger.cs`）：按 messenger id 记收发字节 + 秒表。
#[derive(Debug, Default)]
pub struct MessengerFlowStats {
    flows: Mutex<HashMap<u16, FlowItemInfo>>,
    stopwatchs: Mutex<HashMap<u16, FlowItemInfo>>,
    receive_bytes: AtomicI64,
    sendt_bytes: AtomicI64,
}

impl MessengerFlowStats {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Add(ushort id, long receiveBytes, long sendtBytes)`（`FlowMessenger.cs:63-75`）。
    pub fn add(&self, id: u16, recv: i64, sent: i64) {
        self.receive_bytes.fetch_add(recv, Ordering::Relaxed);
        self.sendt_bytes.fetch_add(sent, Ordering::Relaxed);
        let mut g = self.flows.lock().unwrap();
        let it = g.entry(id).or_default();
        it.receive_bytes += recv;
        it.sendt_bytes += sent;
    }

    /// `AddStopwatch(ushort id, long time, MessageTypes type)`（`FlowMessenger.cs:81-103`）。
    /// `is_request`：`true` = `MessageTypes.REQUEST(0)` → 写 `SendtBytes`；`false` = `RESPONSE(1)` → 写 `ReceiveBytes`。
    pub fn add_stopwatch(&self, id: u16, time_ms: i64, is_request: bool) {
        let mut g = self.stopwatchs.lock().unwrap();
        let it = g.entry(id).or_default();
        let v = if is_request {
            &mut it.sendt_bytes
        } else {
            &mut it.receive_bytes
        };
        // 高 32 = 见过的最大 time，低 32 = 最近一次 time（照 C# 位运算）
        if time_ms >= (*v >> 32) {
            *v = (*v & 0xffff_ffff) | ((time_ms & 0xffff_ffff) << 32);
        }
        *v = (*v & !0xffff_ffffi64) | (time_ms & 0xffff_ffff);
        // 修正：`*v & !0xffff_ffffi64` 会保留高 32 位（= mask 语义，与 C# `mask = -1L << 32` 一致）
    }

    pub fn flows(&self) -> Vec<(u16, FlowItemInfo)> {
        let g = self.flows.lock().unwrap();
        let mut out: Vec<(u16, FlowItemInfo)> = g.iter().map(|(k, v)| (*k, v.clone())).collect();
        out.sort_by_key(|(k, _)| *k);
        out
    }

    pub fn stopwatch(&self) -> Vec<(u16, FlowItemInfo)> {
        let g = self.stopwatchs.lock().unwrap();
        let mut out: Vec<(u16, FlowItemInfo)> = g.iter().map(|(k, v)| (*k, v.clone())).collect();
        out.sort_by_key(|(k, _)| *k);
        out
    }

    pub fn totals(&self) -> (i64, i64) {
        (
            self.receive_bytes.load(Ordering::Relaxed),
            self.sendt_bytes.load(Ordering::Relaxed),
        )
    }
}

/// 一台上报服务器的缓存（C# `FlowResolver.OnlineFlowInfo`）。
#[derive(Clone, Debug, Default)]
struct OnlineServer {
    time: i64,
    online: i32,
    total: i32,
    nets: Vec<FlowReportNetInfo>,
    systems: Vec<FlowReportNetInfo>,
}

/// C# `FlowResolver`（服务端，城市汇总）：
/// 收其它服务器上报的 `[online i32][total i32][MemoryPack List<FlowReportNetInfo>]`，
/// 5s 一批落表并按 15s 活跃窗口算出 `ReceiveBytes = online<<32 | total`、`SendtBytes = 活跃服务器数`；
/// `GetCitys()` 把各服务器的 `nets` 按 `City` 聚合成 `{City, Count=求和, Lat/Lon=单条取值否则平均}`。
#[derive(Debug, Default)]
pub struct FlowResolverStats {
    servers: Mutex<HashMap<[u8; 4], OnlineServer>>,
    queue: Mutex<Vec<([u8; 4], i32, i32, Vec<FlowReportNetInfo>)>>,
    receive_bytes: AtomicI64,
    sendt_bytes: AtomicI64,
}

impl FlowResolverStats {
    pub fn new() -> Self {
        Self::default()
    }

    /// UDP 收到首字节 `ResolverType.FlowReport(6)` 的包（已剥掉类型字节）。
    pub fn on_report(&self, ip: [u8; 4], online: i32, total: i32, nets: Vec<FlowReportNetInfo>) {
        self.queue.lock().unwrap().push((ip, online, total, nets));
    }

    /// 5s 定时器：出队落表 + 重算汇总（`FlowResolver.cs:142-174`）。
    pub fn tick(&self, now_ms: i64) {
        let batch: Vec<_> = {
            let mut q = self.queue.lock().unwrap();
            std::mem::take(&mut *q)
        };
        {
            let mut servers = self.servers.lock().unwrap();
            for (ip, online, total, nets) in batch {
                let e = servers.entry(ip).or_default();
                e.time = now_ms;
                e.online = online;
                e.total = total;
                if !nets.is_empty() {
                    // `FlowResolver.cs:154-158`：nets / systems 拆分
                    e.nets = nets
                        .iter()
                        .filter(|c| {
                            c.lon > 0.0
                                && c.lat > 0.0
                                && (c.city.trim().is_empty() || !c.city.contains('-'))
                        })
                        .cloned()
                        .collect();
                    e.systems = nets
                        .iter()
                        .filter(|c| {
                            c.lon == 0.0
                                && c.lat == 0.0
                                && !c.city.trim().is_empty()
                                && c.city.contains('-')
                        })
                        .cloned()
                        .collect();
                }
            }
            let active: Vec<&OnlineServer> = servers
                .values()
                .filter(|s| now_ms - s.time < 15000)
                .collect();
            let online_sum: i64 = active.iter().map(|s| s.online as i64).sum();
            let total_sum: i64 = active.iter().map(|s| s.total as i64).sum();
            self.receive_bytes
                .store((online_sum << 32) | (total_sum & 0xffff_ffff), Ordering::Relaxed);
            self.sendt_bytes
                .store(active.len() as i64, Ordering::Relaxed);
        }
    }

    pub fn totals(&self) -> (i64, i64) {
        (
            self.receive_bytes.load(Ordering::Relaxed),
            self.sendt_bytes.load(Ordering::Relaxed),
        )
    }

    /// `FlowResolver.GetCitys()`（`:80-88`）。
    pub fn citys(&self) -> Vec<FlowReportNetInfo> {
        let servers = self.servers.lock().unwrap();
        let mut order: Vec<String> = Vec::new();
        let mut map: HashMap<String, (i32, f64, f64, i32)> = HashMap::new();
        for s in servers.values() {
            for n in &s.nets {
                let e = map.entry(n.city.clone()).or_insert_with(|| {
                    order.push(n.city.clone());
                    (0, 0.0, 0.0, 0)
                });
                e.0 += n.count;
                e.1 += n.lat;
                e.2 += n.lon;
                e.3 += 1;
            }
        }
        order
            .into_iter()
            .map(|city| {
                let (count, lat_sum, lon_sum, n) = map[&city];
                FlowReportNetInfo {
                    city,
                    lat: if n == 1 { lat_sum } else { lat_sum / n as f64 },
                    lon: if n == 1 { lon_sum } else { lon_sum / n as f64 },
                    count,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(order: u8, order_type: u8) -> FlowQuery {
        FlowQuery {
            key: String::new(),
            group_id: String::new(),
            page: 1,
            page_size: 15,
            order,
            order_type,
        }
    }

    /// 第 106 步：`FlowKind::RelayReport` / `External`（C# `RelayReportFlow` / `FlowExternal`）——
    /// FlowName 就是 `GetFlows()` 的 key；`add_bytes` 只累汇总、不出明细项（C# `GetItems() => ""`）。
    #[test]
    fn external_and_relay_report_flow_kinds_match_csharp() {
        assert_eq!(FlowKind::RelayReport.name(), "RelayReport");
        assert_eq!(FlowKind::External.name(), "External");
        let f = FlowStats::new(FlowKind::External);
        f.add_bytes(10, 3);
        f.add_bytes(5, 0);
        assert_eq!(f.totals(), (15, 3));
        let page = f.get_flows(&FlowQuery::default());
        assert_eq!(page.count, 0, "这两个 flow 没有明细项（C# GetItems 为空串）");
    }

    #[test]
    fn relay_stats_filter_sort_page_like_csharp() {
        let s = FlowStats::new(FlowKind::Relay);
        s.add_relay("A", "B", "alice", "bob", "g1", 10, 20);
        s.add_relay("A", "C", "alice", "carol", "g2", 5, 50);
        s.add_relay("A", "B", "alice", "bob", "g1", 1, 2); // 覆盖 From/To/Group 并累加
        assert_eq!(s.totals(), (16, 72));

        // Diff 定时器：5s 内活跃才刷新，且**交叉**（DiffReceive 用 Sendt）
        s.tick(1_000_000); // lastTicks 还是 0 → 差 > 5000，不刷新
        assert!(s.get_flows(&q(0, 0)).items.iter().all(|i| i.diff_receive_bytes == 0));
        s.update(1_000_000);
        s.tick(1_002_000); // now - last = 2000 <= 5000 → 刷新
        let it = s.get_flows(&q(0, 0)).items.iter().find(|i| i.to_name == "bob").unwrap().clone();
        assert_eq!(it.diff_receive_bytes, 22); // SendtBytes
        assert_eq!(it.diff_sendt_bytes, 11); // ReceiveBytes
        s.tick(1_020_000); // now - last = 20000 > 5000 → 不动
        let it2 = s.get_flows(&q(0, 0)).items.iter().find(|i| i.to_name == "bob").unwrap().clone();
        assert_eq!(it2.diff_receive_bytes, 22);

        // 排序：Order=Sendt(1) Desc(0)
        let p = s.get_flows(&q(1, 0));
        assert_eq!(p.count, 2); // 整表条目数
        assert_eq!(p.items[0].to_name, "carol"); // 50 > 22
        let p = s.get_flows(&q(1, 1));
        assert_eq!(p.items[0].to_name, "bob");

        // Key 过滤：FromName 或 ToName 含 key
        let mut qk = q(0, 0);
        qk.key = "car".to_string();
        assert_eq!(s.get_flows(&qk).items.len(), 1);
        // GroupId 过滤
        let mut qg = q(0, 0);
        qg.group_id = "g2".to_string();
        assert_eq!(s.get_flows(&qg).items.len(), 1);
        assert_eq!(s.get_flows(&qg).items[0].to_name, "carol");
        // 分页：count 仍是整表数
        let mut qp = q(0, 0);
        qp.page = 2;
        qp.page_size = 1;
        let p = s.get_flows(&qp);
        assert_eq!((p.page, p.page_size, p.count, p.items.len()), (2, 1, 2, 1));
    }

    #[test]
    fn reverse_forward_socks5_tunnel_stats_like_csharp() {
        // Reverse：首次写 Key/GroupId，之后不覆盖
        let r = FlowStats::new(FlowKind::Reverse);
        r.add_reverse("10001", "g1", 3, 4);
        r.add_reverse("10001", "g2", 5, 6);
        let p = r.get_flows(&FlowQuery { key: "100".to_string(), ..q(0, 0) });
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].group_id, "g1"); // 首次的组
        assert_eq!((p.items[0].receive_bytes, p.items[0].sendt_bytes), (8, 10));
        let p = r.get_flows(&FlowQuery { key: "999".to_string(), ..q(0, 0) });
        assert_eq!(p.items.len(), 0);
        assert_eq!(p.count, 1); // 过滤后 count 仍是整表

        // Forward：无过滤，key=机器、target=端点
        let f = FlowStats::new(FlowKind::Forward);
        f.add_endpoint("B", [1, 2, 3, 4], 80, 7, 0);
        f.add_endpoint("B", [1, 2, 3, 4], 80, 0, 8);
        f.add_endpoint("B", [1, 2, 3, 4], 81, 0, 1);
        let p = f.get_flows(&FlowQuery { key: "zzz".to_string(), ..q(0, 0) });
        assert_eq!(p.items.len(), 2); // 无过滤
        let it = p.items.iter().find(|i| i.target == Some(([1, 2, 3, 4], 80))).unwrap();
        assert_eq!((it.key.as_str(), it.receive_bytes, it.sendt_bytes), ("B", 7, 8));

        // Socks5：同构
        let s5 = FlowStats::new(FlowKind::Socks5);
        s5.add_endpoint("B", [9, 9, 9, 9], 443, 1, 2);
        assert_eq!(s5.get_flows(&q(0, 0)).items.len(), 1);

        // Tunnel：ReceiveBytes 是连接计数；排序只认 1=Sendt / 2=Receive
        let t = FlowStats::new(FlowKind::Tunnel);
        t.add_tunnel("B", "tuntap", 0, 0, 0);
        t.add_tunnel("B", "tuntap", 0, 0, 0); // tuntap 双记 → 2
        t.add_tunnel("C", "forward", 0, 1, 1);
        let p = t.get_flows(&q(2, 0)); // Receive Desc
        assert_eq!(p.count, 2);
        assert_eq!(p.items[0].receive_bytes, 2);
        assert_eq!(p.items[0].key, "B");
        assert_eq!(p.items[1].receive_bytes, 1);
        assert_eq!(t.totals(), (3, 0));
        assert_eq!(t.get_flows(&q(1, 1)).items[0].key, "B"); // Sendt 恒 0 → 保持插入序（稳定排序）
    }

    #[test]
    fn messenger_stats_and_stopwatch_bits_like_csharp() {
        let m = MessengerFlowStats::new();
        m.add(2701, 100, 0);
        m.add(2701, 0, 40);
        m.add(2702, 5, 6);
        assert_eq!(m.totals(), (105, 46));
        let f = m.flows();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0], (2701, FlowItemInfo { receive_bytes: 100, sendt_bytes: 40 }));

        // stopwatch：高 32 = 最大耗时，低 32 = 最近耗时；REQUEST→SendtBytes，RESPONSE→ReceiveBytes
        m.add_stopwatch(2701, 300, true);
        m.add_stopwatch(2701, 120, true);
        m.add_stopwatch(2701, 900, false);
        let sw = m.stopwatch();
        let it = sw.iter().find(|(id, _)| *id == 2701).unwrap().1.clone();
        assert_eq!(it.sendt_bytes >> 32, 300);
        assert_eq!(it.sendt_bytes & 0xffff_ffff, 120);
        assert_eq!(it.receive_bytes >> 32, 900);
        assert_eq!(it.receive_bytes & 0xffff_ffff, 900);
        m.add_stopwatch(2701, 1000, true);
        let sw = m.stopwatch();
        let it = sw.iter().find(|(id, _)| *id == 2701).unwrap().1.clone();
        assert_eq!((it.sendt_bytes >> 32, it.sendt_bytes & 0xffff_ffff), (1000, 1000));
    }

    #[test]
    fn resolver_stats_aggregates_citys_like_csharp() {
        let r = FlowResolverStats::new();
        r.on_report(
            [1, 1, 1, 1],
            5,
            9,
            vec![
                FlowReportNetInfo { city: "Beijing".into(), lat: 40.0, lon: 116.0, count: 2 },
                FlowReportNetInfo { city: "windows-11-any".into(), lat: 0.0, lon: 0.0, count: 3 },
            ],
        );
        r.on_report(
            [2, 2, 2, 2],
            1,
            4,
            vec![FlowReportNetInfo { city: "Beijing".into(), lat: 42.0, lon: 118.0, count: 1 }],
        );
        r.tick(1000);
        assert_eq!(r.totals(), ((6i64 << 32) | 13, 2));
        let c = r.citys();
        let bj = c.iter().find(|x| x.city == "Beijing").unwrap();
        assert_eq!(bj.count, 3);
        assert_eq!(bj.lat, 41.0); // 两条 → 平均
        assert_eq!(bj.lon, 117.0);
        // 15s 过期只是「过滤不算」，不删表
        r.tick(16_500);
        assert_eq!(r.totals(), (0, 0));
    }
}
