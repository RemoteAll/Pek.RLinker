//! Reverse（内网穿透）服务端侧状态：C# `linker.messenger.reverse` 的
//! `NodeReportTransfer<ReverseServerConfigInfo, ReverseServerNodeStoreInfo, ReverseServerNodeReportInfo>`
//! 实例（`ReverseServerNodeReportTransfer`）+ `ReverseServerNodeStore` + `ReverseServerMasterDenyStore`。
//!
//! - 线格式（消息 id / DTO）在 `rlinker_core::reverse_signal`；共用的 `NodeShareInfo` /
//!   `MastersRequestInfo` / `MasterDeny*Info` / `(serverId, masterKey, shareKey)` 三串直接复用
//!   `rlinker_core::relay_signal`（C# 里它们都在 `linker.messenger.node`，relay 与 reverse 共用）。
//! - 与中继（`control.rs` 的 `RelayMaster`）是**两份独立状态**（C# 也是两个 transfer 实例，
//!   节点表/边/deny 各一份）。
//! - 存储：C# 是 LiteDB（`sforward_server_master` 集合 + `db.db`），本项目进程内（重启丢失）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::messenger::MessageResponseWrap;
use rlinker_core::relay_signal::{
    MasterConnInfo, MasterDenyAddInfo, MasterDenyDelInfo, MasterDenyStoreInfo,
    MasterDenyStoreRequestInfo, MasterDenyStoreResponseInfo, MastersRequestInfo,
    MastersResponseInfo, NodeShareInfo,
};
use rlinker_core::reverse_signal::{
    reverse_messenger_ids as rev, ReverseAddInfo, ReverseAddResultInfo, ReverseProxyInfo,
    ReverseServerNodeReportInfo, ReverseServerNodeStoreInfo,
};
use rlinker_core::messenger::{RESPONSE_CODE_OK};
use rlinker_core::tunnel_signal::IpEndPoint;
use rlinker_rt::messenger_conn::MessengerConn;

use crate::control::{
    parse_deny_cidr, rand_u32, tick_ms, unescape_share_key, NodeConn, NodeEdge, NODE_VERSION,
    SIGNAL_TIMEOUT,
};
use crate::reverse_proxy::ReverseProxy;

/// C# `ReverseServerNodeInfo` / `ReverseServerConfigInfo` 的类默认值。
const DEFAULT_NAME: &str = "default";
const DEFAULT_TUNNEL_PORTS: &str = "1024-65535";
const DEFAULT_URL: &str = "https://linker.snltty.com";
const DEFAULT_LOGO: &str = "https://linker.snltty.com/img/logo.png";
/// C# `ReverseServerNodeStoreInfo.BandwidthEach` 类默认值。
const DEFAULT_BANDWIDTH_EACH: i32 = 50;

/// Reverse 主控/节点状态（`Clone` 共享同一份 inner）。
#[derive(Clone)]
pub struct ReverseMaster {
    pub(crate) inner: Arc<Mutex<Inner>>,
    /// 数据面（C# `ReverseProxy`，TCP 监听 + `snltty.Reverse` 回连配对）
    pub(crate) proxy: Arc<ReverseProxy>,
    /// C# `ReverseServerWhiteListStore`（`ReverseNodeWhiteListStore`，`TypeName = "Reverse"`）
    pub(crate) wl: crate::white_list::WhiteListStore,
    /// flow 统计（C# `FlowReverse`；`SignalState::new` 里挂上）
    pub(crate) flow: Arc<Mutex<Option<Arc<rlinker_core::flow_stats::FlowStats>>>>,
}

/// `ReverseMaster::web_connect` 的三种出口（对应 C# `WebConnect` 的返回值 / 抛异常）。
pub(crate) enum WebRoute {
    /// 命中归属：`domain` 是去掉 `.{Config.Domain}` 之后那个
    Ok {
        machine_id: String,
        node_id: String,
        domain: String,
    },
    /// 失败文案（C# 返回非空 error → 调用方 `Write404`）
    Err(String),
    /// C# 抛异常（`Substring` 越界）→ 连接直接关，不写 404
    Close,
}

/// C# `SpeedLimit`（`linker.messenger.node\NodeTransfer.cs`）：令牌桶限速（`limit` = 字节/秒，0 = 不限速）。
pub(crate) struct SpeedLimit {
    /// 每秒多少字节（C# `limit`）
    limit: u32,
    /// 每 ms 多少字节（C# `limitToken = limit / 1000.0`）
    limit_token: f64,
    /// 桶里现有多少字节（C# `limitBucket`，封顶 `limit`）
    limit_bucket: f64,
    /// 上次结算时刻 ms（C# `limitTicks = Environment.TickCount64`）
    limit_ticks: i64,
}

impl SpeedLimit {
    pub(crate) fn new() -> Self {
        Self {
            limit: 0,
            limit_token: 0.0,
            limit_bucket: 0.0,
            limit_ticks: tick_ms(),
        }
    }

    /// C# `NeedLimit()`：`limit > 0` 才限速。
    pub(crate) fn need_limit(&self) -> bool {
        self.limit > 0
    }

    /// C# `SetLimit(bytes)`：`limit = bytes`、`limitToken = limit / 1000.0`、`limitBucket = limit`。
    pub(crate) fn set_limit(&mut self, bytes: u32) {
        self.limit = bytes;
        self.limit_token = bytes as f64 / 1000.0;
        self.limit_bucket = bytes as f64;
    }

    /// 按流逝毫秒补水并封顶（C# `TryLimit`/`TryLimitPacket` 的前半段）。
    fn refill(&mut self, now_ms: i64) {
        let diff = now_ms - self.limit_ticks;
        self.limit_ticks = now_ms;
        self.limit_bucket += diff as f64 * self.limit_token;
        if self.limit_bucket > self.limit as f64 {
            self.limit_bucket = self.limit as f64;
        }
    }

    /// C# `TryLimit(ref int length)`：桶够就全消耗（`length = 0`），不够就消耗桶里全部
    /// （`length -= (int)limitBucket`，桶清 0）；调用方在 `length > 0` 时 sleep 30ms 再来。
    pub(crate) fn try_limit(&mut self, length: &mut i32) -> bool {
        self.try_limit_at(tick_ms(), length)
    }

    /// `TryLimit` 的可注入时刻版本（测试用）。
    pub(crate) fn try_limit_at(&mut self, now_ms: i64, length: &mut i32) -> bool {
        // C# `if (limit == 0) return true;`（不动 length）
        if self.limit == 0 {
            return true;
        }
        self.refill(now_ms);
        if self.limit_bucket >= *length as f64 {
            self.limit_bucket -= *length as f64;
            *length = 0;
        } else {
            *length -= self.limit_bucket as i32;
            self.limit_bucket = 0.0;
        }
        true
    }

    /// C# `TryLimitPacket(int length)`：桶够才放行（不够返回 `false` 且不扣桶）—— UDP 用它丢包。
    pub(crate) fn try_limit_packet(&mut self, length: i32) -> bool {
        self.try_limit_packet_at(tick_ms(), length)
    }

    /// `TryLimitPacket` 的可注入时刻版本（测试用）。
    pub(crate) fn try_limit_packet_at(&mut self, now_ms: i64, length: i32) -> bool {
        if self.limit == 0 {
            return true;
        }
        self.refill(now_ms);
        if self.limit_bucket >= length as f64 {
            self.limit_bucket -= length as f64;
            return true;
        }
        false
    }
}

/// C# `TrafficCacheInfo` + `CacheInfo`（`NodeTransfer.cs`）：一条监听（端口 / 域名）的流量与限速。
/// `super_` / `bandwidth` / `sendt_cache` 是 C# 里存着但数据面不读的字段（白名单 / `AddTrafficCache(cache)` 重载
/// 未移植），照抄保留。
pub(crate) struct TrafficCacheInfo {
    /// C# `Cache.FlowId`（`NumberSpace(65537).Increment()` → 首值 65538）
    pub(crate) flow_id: u64,
    /// C# `Cache.Super`（C# 的 `NodeTransfer` 也不读它）
    #[allow(dead_code)]
    pub(crate) super_: bool,
    /// C# `Cache.Bandwidth`（`< 0` 时取 `Config.Bandwidth`）
    #[allow(dead_code)]
    pub(crate) bandwidth: f64,
    /// C# `Limit`：这一条自己的限速
    pub(crate) limit: SpeedLimit,
    /// C# `Sendt`：本周期已用字节（`ResetNodeBytes` 每 3s 累减到 `Config.DataRemain` 并清零）
    pub(crate) sendt: i64,
    /// C# `SendtCache`：C# 里未用，照抄字段
    #[allow(dead_code)]
    pub(crate) sendt_cache: i64,
    /// C# `Cache.Key`（`FlowReverse` 用：TCP = 监听端口串、HTTP = Host 域名）
    pub(crate) flow_key: String,
    /// C# `Cache.GroupId`（`FlowReverse` 用；服务端 `GetFlows` 按它过滤）
    pub(crate) group_id: String,
}

/// 数据面共享的流量缓存句柄（`Arc<Mutex<…>>`，克隆即共享）。
pub(crate) type TrafficCache = Arc<Mutex<TrafficCacheInfo>>;

/// C# `(uint)Math.Ceiling(带宽MB * 1024 * 1024 / 8.0)`（字节/秒）。
/// 负值（`Config.Bandwidth < 0`）在 C# 是未定义转换 → 这里当 `0`（不限速）。
fn limit_from_bandwidth(mbps: f64) -> u32 {
    let c = (mbps * 1024.0 * 1024.0 / 8.0).ceil();
    if !(c > 0.0) {
        0
    } else if c >= u32::MAX as f64 {
        u32::MAX
    } else {
        c as u32
    }
}

/// C# `Math.Round(v, 2)`：银行家舍入（.5 进偶数）。
pub(crate) fn round2(v: f64) -> f64 {
    (v * 100.0).round_ties_even() / 100.0
}

/// C# `DateTime.Now.Month`（**本地时间**月）。
///
/// 第 152 步：之前按 UTC 算（偏差已登记）；现加本机时区偏移（`rt::tz::local_tz_offset_seconds`），
/// 与 C# 的 `DateTime.Now.Month` 同口径。
pub(crate) fn current_month() -> i32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    month_of_utc_secs(secs, rlinker_rt::tz::local_tz_offset_seconds())
}

/// UTC 秒 + 时区偏移（秒）→ 本地月份 1..12（抽出来为了能单测）。
fn month_of_utc_secs(secs: i64, tz_offset_secs: i64) -> i32 {
    month_from_days((secs + tz_offset_secs).div_euclid(86_400))
}

/// 1970-01-01 起的天数 → 月份 1..12（Howard Hinnant `civil_from_days`）。
fn month_from_days(days: i64) -> i32 {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    m as i32
}

/// C# `NodeReportTransfer.ReportTask` 的两个比值（每次上报算一次并推进 `lastBytes`）：
/// `ConnectionsRatio = connectionNum`；
/// `BandwidthRatio = Math.Round((bytes - lastBytes) * 8 / 1024.0 / 1024.0 / 5, 2)`。
fn take_ratios(g: &mut Inner) -> (i32, f64) {
    let diff = (g.bytes - g.last_bytes) as f64 * 8.0 / 1024.0 / 1024.0;
    g.last_bytes = g.bytes;
    (g.connection_num, round2(diff / 5.0))
}

pub(crate) struct Inner {
    /// C# `Config.NodeId`（`Guid.NewGuid().ToString().ToUpper()`）
    pub(crate) node_id: String,
    /// C# `Config.Name`（默认 `"default"`；`2343 Update` 会覆盖）
    pub(crate) name: String,
    /// C# `Config.Host`（`set_host` 后是 ip；`2343 Update` 只取 `info.Host.Split(':')[0]`）
    pub(crate) host: String,
    /// `set_host` 收到的 `ip:port`（`BuildShareKey` 用；`Config.Host` 只存 ip 部分）
    pub(crate) service_host_port: String,
    pub(crate) domain: String,
    pub(crate) web_port: i32,
    pub(crate) tunnel_ports: String,
    pub(crate) connections: i32,
    pub(crate) bandwidth: i32,
    pub(crate) data_each_month: i32,
    pub(crate) data_remain: i64,
    pub(crate) url: String,
    pub(crate) logo: String,
    /// C# `Config.MasterKey`（`Guid.NewGuid().ToString().Md5()`）
    pub(crate) master_key: String,
    /// C# `BuildShareKey` 的两把分享钥匙
    pub(crate) share_key: String,
    pub(crate) share_key_manager: String,
    /// 节点表（C# `ReverseServerNodeStore`，LiteDB `sforward_server_master`；本项目进程内）
    pub(crate) nodes: HashMap<String, ReverseServerNodeStoreInfo>,
    /// 本机作为**节点**时，主控拨进来的 Master 边（C# `ConnectionSideType.Master`）
    pub(crate) node_conns: HashMap<u64, NodeConn>,
    /// 本机作为**主控**时拨出去的 Node 边（C# `ConnectionSideType.Node`）
    pub(crate) node_edges: HashMap<String, NodeEdge>,
    /// C# `ReverseServerMasterDenyStore`（进程内 Vec）
    pub(crate) denys: Vec<MasterDenyStoreInfo>,
    /// C# LiteDB 自增 `Id`
    pub(crate) deny_next_id: i32,
    /// C# `ReverseServerCahing`：端口/域名 → (machineId, masterNodeId)
    pub(crate) cahing: ReverseServerCahing,
    /// C# `ReverseServerConfigInfo.DataMonth`（`ResetNodeBytes` 跨月重置用；默认 0）
    pub(crate) data_month: i32,
    /// C# `NodeTransfer.trafficDict`：flow_id → 流量 / 限速（端口监听与 HTTP 域名共用）
    pub(crate) traffic: HashMap<u64, TrafficCache>,
    /// C# `NodeTransfer.ns = new NumberSpace(65537)`：`AddTrafficCache` 的 flow_id 自增
    pub(crate) traffic_ns: u64,
    /// C# `NodeTransfer.limitTotal`：整机总限速
    pub(crate) limit_total: SpeedLimit,
    /// C# `NodeReportTransfer.connectionNum`（上报的 `ConnectionsRatio`；C# 里没人改它 → 恒 0）
    pub(crate) connection_num: i32,
    /// C# `NodeReportTransfer.bytes`（`AddBytes` 累加，算 `BandwidthRatio`）
    pub(crate) bytes: u64,
    /// C# `NodeReportTransfer.lastBytes`
    pub(crate) last_bytes: u64,
}

impl Default for ReverseMaster {
    fn default() -> Self {
        Self::new()
    }
}

impl ReverseMaster {
    pub fn new() -> Self {
        Self::new_with_white_list(crate::white_list::WhiteListStore::new())
    }

    /// 带白名单表（C# `ReverseNodeWhiteListStore`，`TypeName = "Reverse"`）：`SignalState` 用它把表共享进来。
    pub fn new_with_white_list(wl: crate::white_list::WhiteListStore) -> Self {
        // C# `Guid.NewGuid().ToString().ToUpper()`：本项目用大写十六进制形（不要求全局唯一）
        let a = rand_u32();
        let b = rand_u32();
        let c = rand_u32();
        let d = rand_u32();
        let node_id = format!(
            "{:08X}-{:04X}-{:04X}-{:04X}-{:04X}{:08X}",
            a,
            b >> 16,
            b & 0xffff,
            c >> 16,
            c & 0xffff,
            d
        );
        // C# `Guid.NewGuid().ToString().Md5()` = 32 位小写十六进制
        let master_key = format!(
            "{:08x}{:08x}{:08x}{:08x}",
            rand_u32(),
            rand_u32(),
            rand_u32(),
            rand_u32()
        );
        Self {
            proxy: Arc::new(ReverseProxy::new()),
            wl,
            flow: Arc::new(Mutex::new(None)),
            inner: Arc::new(Mutex::new(Inner {
                node_id,
                name: DEFAULT_NAME.to_string(),
                host: String::new(),
                service_host_port: String::new(),
                domain: String::new(),
                web_port: 0,
                tunnel_ports: DEFAULT_TUNNEL_PORTS.to_string(),
                connections: 0,
                bandwidth: 0,
                data_each_month: 0,
                data_remain: 0,
                url: DEFAULT_URL.to_string(),
                logo: DEFAULT_LOGO.to_string(),
                master_key,
                share_key: String::new(),
                share_key_manager: String::new(),
                nodes: HashMap::new(),
                node_conns: HashMap::new(),
                node_edges: HashMap::new(),
                denys: Vec::new(),
                deny_next_id: 0,
                cahing: ReverseServerCahing::default(),
                data_month: 0,
                traffic: HashMap::new(),
                traffic_ns: 65537,
                limit_total: SpeedLimit::new(),
                connection_num: 0,
                bytes: 0,
                last_bytes: 0,
            })),
        }
    }

    pub fn node_id(&self) -> String {
        self.inner.lock().unwrap().node_id.clone()
    }

    /// C# `NodeReportTransfer.BuildShareKey`（reverse 实例，`Name` = `"Reverse"`）：
    /// 生成 `ShareKey`（不含 MasterKey）/`ShareKeyManager`（含 MasterKey），
    /// 再把本机节点放进节点表（Host 固定 `127.0.0.1:{ServicePort}`，Manageable=true）。
    pub fn set_host(&self, host: &str) {
        let mut g = self.inner.lock().unwrap();
        g.service_host_port = host.to_string();
        let Some((ip, port_s)) = host.rsplit_once(':') else {
            log::warn!("Reverse 节点 host={host:?} 不是 ip:port，跳过 shareKey 构建（C# BuildShareKey）");
            return;
        };
        let Ok(port) = port_s.parse::<u16>() else {
            log::warn!("Reverse 节点 host={host:?} 端口非法，跳过 shareKey 构建");
            return;
        };
        g.host = ip.to_string();
        // C#：NodeShareInfo{ NodeId = Config.NodeId, Host = $"{Config.Host}:{ServicePort}", Name = Config.Name }
        let mut info = NodeShareInfo {
            node_id: g.node_id.clone(),
            name: g.name.clone(),
            host: format!("{ip}:{port}"),
            master_key: String::new(),
        };
        let share_key = rlinker_core::relay_signal::node_share_key(&info);
        info.master_key = g.master_key.clone();
        let share_key_manager = rlinker_core::relay_signal::node_share_key(&info);
        g.share_key = share_key;
        g.share_key_manager = share_key_manager.clone();
        // C#：`host = $"{IPAddress.Loopback}:{ServicePort}"`；节点表里没有/不一致 → Delete + Add
        let local_host = format!("127.0.0.1:{port}");
        let node_id = g.node_id.clone();
        let need = match g.nodes.get(&node_id) {
            Some(n) => n.share_key != share_key_manager || n.name != g.name || n.host != local_host,
            None => true,
        };
        if need {
            g.nodes.remove(&node_id);
            let master_key = g.master_key.clone();
            let name = g.name.clone();
            g.nodes.insert(
                node_id.clone(),
                ReverseServerNodeStoreInfo {
                    node_id: node_id.clone(),
                    // C# `Add` 里 Name 硬编码 "default"
                    name: "default".to_string(),
                    host: local_host,
                    share_key: share_key_manager,
                    master_key,
                    manageable: true,
                    tunnel_ports: DEFAULT_TUNNEL_PORTS.to_string(),
                    url: DEFAULT_URL.to_string(),
                    logo: DEFAULT_LOGO.to_string(),
                    bandwidth_each: DEFAULT_BANDWIDTH_EACH,
                    ..Default::default()
                },
            );
            log::debug!("Reverse 本机节点入表：name={name} node_id={node_id}");
        }
        // C# 同格式日志（`Name` = "Reverse"）
        log::info!("build Reverse share key : {}", g.share_key);
        log::info!("build Reverse share key manager: {}", g.share_key_manager);
        log::info!("Reverse 节点 shareKey 已构建：node_id={node_id} host={ip}:{port}（节点表已放本机节点）");
        // C# `NodeTransfer` 构造函数：`limitTotal.SetLimit(ceil(Config.Bandwidth * 1024 * 1024 / 8.0))`
        // （C# 只在构造时读一次配置；本项目对齐到启动时的 `set_host`，默认 Bandwidth 0 → 不限速）
        let bw = g.bandwidth as f64;
        g.limit_total.set_limit(limit_from_bandwidth(bw));
    }

    /// C# `ReverseServerNodeReportTransfer.GetNodes(super, userid, machineId)`（`2328 Nodes`）：
    /// 白名单 `Reverse = GetNodes(userid, machineId).Where(c => c.Bandwidth >= 0).SelectMany(c => c.Nodes)`；
    /// 过滤 `super || (now - LastTicks < 15000)` → `super || (Public && (Reverse 含 nodeId || Reverse 含 "*"))`；
    /// 排序 `LastTicks` 降 → `BandwidthRatio` 升 → `BandwidthEach`/`Bandwidth`/`DataEachMonth`/`DataRemain` 各降
    /// （`0` 当最大值）；输出前清 `ShareKey`/`MasterKey`，`LastTicks = |now - LastTicks|`。
    pub fn get_nodes(
        &self,
        is_super: bool,
        userid: &str,
        machine_id: &str,
    ) -> Vec<ReverseServerNodeStoreInfo> {
        fn key_f(v: i32) -> f64 {
            if v == 0 {
                f64::MAX
            } else {
                v as f64
            }
        }
        fn key_l(v: i64) -> i64 {
            if v == 0 {
                i64::MAX
            } else {
                v
            }
        }
        let now = tick_ms();
        // C# `ReverseServerWhiteListStore.GetNodes(userid, machineId)` 的白名单节点表（`Bandwidth >= 0` 才生效）
        let wl_nodes: Vec<String> = self
            .wl
            .node_get_nodes(crate::white_list::TYPE_REVERSE, userid, machine_id)
            .into_iter()
            .filter(|c| c.bandwidth >= 0.0)
            .flat_map(|c| c.nodes)
            .collect();
        let g = self.inner.lock().unwrap();
        let mut list: Vec<ReverseServerNodeStoreInfo> = g
            .nodes
            .values()
            .filter(|c| is_super || now - c.last_ticks < 15000)
            .filter(|c| {
                is_super
                    || (c.public && wl_nodes.iter().any(|n| n == &c.node_id || n == "*"))
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.last_ticks
                .cmp(&a.last_ticks)
                .then(
                    a.bandwidth_ratio
                        .partial_cmp(&b.bandwidth_ratio)
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(
                    key_f(b.bandwidth_each)
                        .partial_cmp(&key_f(a.bandwidth_each))
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(
                    key_f(b.bandwidth)
                        .partial_cmp(&key_f(a.bandwidth))
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(
                    key_f(b.data_each_month)
                        .partial_cmp(&key_f(a.data_each_month))
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(key_l(b.data_remain).cmp(&key_l(a.data_remain)))
        });
        for c in list.iter_mut() {
            c.share_key.clear();
            c.master_key.clear();
            c.last_ticks = (now - c.last_ticks).abs();
        }
        list
    }

    /// C# `NodeReportTransfer.SignIn`（`2336`，**节点侧**处理，主控拨号连到节点后发来）：
    /// `loopback || masterKey == Config.MasterKey || (shareKey == ShareKey/ShareKeyManager && !denied)`
    /// → 记 Master 边（`Manageable = masterKey == MasterKey || shareKey == ShareKeyManager`）。
    pub fn node_sign_in(
        &self,
        conn_id: u64,
        server_id: &str,
        master_key: &str,
        share_key: &str,
        is_loopback: bool,
        addr: SocketAddr,
        conn: Option<&MessengerConn>,
    ) -> bool {
        let denied = match addr.ip() {
            std::net::IpAddr::V4(v4) => self.deny_contains(u32::from_be_bytes(v4.octets())),
            // C# `NetworkHelper.ToValue` 只认 IPv4
            std::net::IpAddr::V6(_) => false,
        };
        let mut g = self.inner.lock().unwrap();
        // 偏差：空的 shareKey 视为不匹配（C# 启动即 BuildShareKey 使 ShareKey 非空）
        let share_ok = !share_key.is_empty()
            && (share_key == g.share_key || share_key == g.share_key_manager)
            && !denied;
        let result = is_loopback || master_key == g.master_key || share_ok;
        if !result {
            log::warn!(
                "Reverse SignIn 被拒：server_id={server_id} conn_id={conn_id} loopback={is_loopback}（MasterKey/ShareKey 不匹配）"
            );
            return false;
        }
        let manageable = master_key == g.master_key
            || (!share_key.is_empty() && share_key == g.share_key_manager);
        g.node_conns.insert(
            conn_id,
            NodeConn {
                server_id: server_id.to_string(),
                manageable,
                addr,
                conn: conn.cloned(),
            },
        );
        log::info!(
            "Reverse SignIn 成功：server_id={server_id} conn_id={conn_id} manageable={manageable} addr={addr}"
        );
        true
    }

    /// C# `NodeReportTransfer.Masters`（`2355`，**节点侧**）：`conn_id` 必须是可管理 Master 边连接。
    pub fn masters(&self, conn_id: u64, info: &MastersRequestInfo) -> MastersResponseInfo {
        let g = self.inner.lock().unwrap();
        match g.node_conns.get(&conn_id) {
            Some(nc) if nc.manageable => {}
            _ => {
                log::warn!(
                    "Reverse Masters 被拒：conn_id={conn_id} 不是可管理的 Master 边连接（C# 回空 MastersResponseInfo）"
                );
                return MastersResponseInfo::default();
            }
        }
        let all: Vec<&NodeConn> = g.node_conns.values().collect();
        let skip = ((info.page - 1) as i64 * info.size as i64).max(0) as usize;
        let take = info.size.max(0) as usize;
        let list = all
            .iter()
            .skip(skip)
            .take(take)
            .map(|nc| MasterConnInfo {
                node_id: nc.server_id.clone(),
                addr: Some(IpEndPoint {
                    addr: nc.addr.ip(),
                    port: nc.addr.port(),
                }),
            })
            .collect();
        MastersResponseInfo {
            page: info.page,
            size: info.size,
            count: all.len() as i32,
            list,
        }
    }

    /// C# `NodeReportTransfer.Report(conn, info)`（`2337`，**主控侧**，Node 边收到节点上报）：
    /// 校验 Node 边 + `conn.Id == info.NodeId` → 更新节点表 15 个字段；返回是否更新成功。
    pub fn node_report_edge(&self, conn_id: u64, info: &ReverseServerNodeReportInfo) -> bool {
        let mut g = self.inner.lock().unwrap();
        let nid = g
            .node_edges
            .iter()
            .find(|(_, e)| e.conn_id == conn_id)
            .map(|(k, _)| k.clone());
        match nid {
            Some(n) if n == info.node_id => {}
            _ => {
                log::warn!(
                    "Reverse Report 被拒：conn_id={conn_id} 不是 Node 边或 conn.Id != info.NodeId（node_id={}）",
                    info.node_id
                );
                return false;
            }
        }
        apply_report(&mut g, info)
    }

    /// 主控侧「Forward」类消息的公共取连接：节点在表里 + 有 Node 边 + `manageable`（C# 三连判断）。
    fn edge_conn_manageable(&self, node_id: &str) -> Option<MessengerConn> {
        let g = self.inner.lock().unwrap();
        if !g.nodes.contains_key(node_id) {
            return None;
        }
        match g.node_edges.get(node_id) {
            Some(e) if e.manageable => Some(e.conn.clone()),
            _ => None,
        }
    }

    /// 通过 Node 边发一条要求回执的请求（C# `messengerSender.SendReply`）。
    pub async fn node_edge_request(
        &self,
        node_id: &str,
        messenger_id: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Option<MessageResponseWrap> {
        let Some(conn) = self.edge_conn_manageable(node_id) else {
            log::debug!("Reverse Node 边请求 {messenger_id}：节点 {node_id} 不在表里或无可用 Node 边，不转发");
            return None;
        };
        Some(conn.send_reply(messenger_id, payload, timeout).await)
    }

    /// 通过 Node 边发一条 SendOnly（C# `messengerSender.SendOnly`）。
    pub async fn node_edge_send_only(
        &self,
        node_id: &str,
        messenger_id: u16,
        payload: Vec<u8>,
    ) -> bool {
        let Some(conn) = self.edge_conn_manageable(node_id) else {
            log::debug!("Reverse Node 边 SendOnly {messenger_id}：节点 {node_id} 不在表里或无可用 Node 边，不转发");
            return false;
        };
        conn.send_only(messenger_id, payload).await
    }

    /// C# `NodeReportTransfer.UpdateForward(info)`（`2342`，主控侧）：节点在表里 + 可管理 Node 边 →
    /// SendOnly `2343 Update`；再更新主控节点表（C# `ReverseServerNodeStore.Update`：只改 3 个字段
    /// `BandwidthEach`/`Public`/`Host`；节点不在表里 → false）。
    pub async fn update_forward(&self, info: &ReverseServerNodeStoreInfo) -> bool {
        let payload = info.serialize();
        let _ = self
            .node_edge_send_only(&info.node_id, rev::UPDATE, payload)
            .await;
        let mut g = self.inner.lock().unwrap();
        let Some(n) = g.nodes.get_mut(&info.node_id) else {
            log::warn!(
                "Reverse UpdateForward：节点表里没有 node_id={}（C# nodeStore.Update → false）",
                info.node_id
            );
            return false;
        };
        n.bandwidth_each = info.bandwidth_each;
        n.public = info.public;
        n.host = info.host.clone();
        true
    }

    /// C# `ReverseServerNodeReportTransfer.Update(conn, info)`（`2343`，**节点侧**，来自主控的 SendOnly）：
    /// 可管理 Master 边才生效；写 `Config` 的 11 个字段（`Host` 只取 `ip` 部分）。
    pub fn apply_node_config(&self, conn_id: u64, info: &ReverseServerNodeStoreInfo) -> bool {
        if !self.master_conn_manageable(conn_id) {
            log::warn!("Reverse Update 被拒：conn_id={conn_id} 不是可管理 Master 边");
            return false;
        }
        let mut g = self.inner.lock().unwrap();
        g.connections = info.connections;
        g.bandwidth = info.bandwidth;
        g.data_each_month = info.data_each_month;
        g.data_remain = info.data_remain;
        g.logo = info.logo.clone();
        g.name = info.name.clone();
        g.url = info.url.clone();
        // C# `Config.Host = info.Host.Split(':')[0]`
        let ip = info.host.split(':').next().unwrap_or("").to_string();
        if !ip.is_empty() {
            g.host = ip;
        }
        g.domain = info.domain.clone();
        g.web_port = info.web_port;
        g.tunnel_ports = info.tunnel_ports.clone();
        log::info!(
            "Reverse Update：本机节点配置已更新（Name={} Domain={} WebPort={} TunnelPorts={}）",
            info.name,
            info.domain,
            info.web_port,
            info.tunnel_ports
        );
        true
    }

    /// C# `NodeReportTransfer.SignInTask`：待拨号节点（节点表里排除本机 + 无存活 Node 边）。
    pub fn dial_candidates(&self) -> Vec<(String, String, String, String, bool)> {
        let g = self.inner.lock().unwrap();
        g.nodes
            .values()
            .filter(|n| n.node_id != g.node_id)
            .filter(|n| {
                !g.node_edges
                    .get(&n.node_id)
                    .map(|e| !e.conn.is_closed())
                    .unwrap_or(false)
            })
            .map(|n| {
                (
                    n.node_id.clone(),
                    n.host.clone(),
                    n.master_key.clone(),
                    n.share_key.clone(),
                    n.manageable,
                )
            })
            .collect()
    }

    /// 记一条 Node 边（拨号 SignIn 成功后）。
    pub fn record_node_edge(&self, node_id: &str, conn_id: u64, conn: MessengerConn, manageable: bool) {
        self.inner.lock().unwrap().node_edges.insert(
            node_id.to_string(),
            NodeEdge {
                conn_id,
                conn,
                manageable,
            },
        );
    }

    /// 摘掉一条 Node 边（连接断开）；只摘 `conn_id` 对得上的那条。
    pub fn remove_node_edge(&self, node_id: &str, conn_id: u64) {
        let mut g = self.inner.lock().unwrap();
        if g.node_edges
            .get(node_id)
            .map(|e| e.conn_id == conn_id)
            .unwrap_or(false)
        {
            g.node_edges.remove(node_id);
        }
    }

    /// C# `NodeReportTransfer.ReportTask`（每 5s）：有 Master 边时给每条 Master 边 `SendOnly 2337 Report`。
    /// `BuildReport` 覆写里只补 `Domain`/`TunnelPorts`/`WebPort`（取自 `Config`）。
    pub async fn send_reports(&self) {
        let (targets, payload) = {
            let mut g = self.inner.lock().unwrap();
            if g.node_conns.is_empty() {
                return;
            }
            // C# `ReportTask`：`double diff = (bytes - lastBytes) * 8 / 1024.0 / 1024.0; lastBytes = bytes;`
            // `ConnectionsRatio = connectionNum`、`BandwidthRatio = Math.Round(diff / 5, 2)`
            let (connections_ratio, bandwidth_ratio) = take_ratios(&mut g);
            let info = ReverseServerNodeReportInfo {
                node_id: g.node_id.clone(),
                name: g.name.clone(),
                // C# `ReportTask` 没给 `Host` 赋值（默认空串）；store.Report 也不更新 Host
                host: String::new(),
                domain: g.domain.clone(),
                web_port: g.web_port,
                tunnel_ports: g.tunnel_ports.clone(),
                connections: g.connections,
                bandwidth: g.bandwidth,
                data_each_month: g.data_each_month,
                data_remain: g.data_remain,
                url: g.url.clone(),
                logo: g.logo.clone(),
                master_key: String::new(),
                version: NODE_VERSION.to_string(),
                connections_ratio,
                bandwidth_ratio,
                master_count: g.node_conns.len() as i32,
            };
            let targets: Vec<MessengerConn> = g
                .node_conns
                .values()
                .filter_map(|c| c.conn.clone())
                .collect();
            (targets, info.serialize())
        };
        for c in targets {
            if !c.send_only(rev::REPORT, payload.clone()).await {
                log::debug!("reverse Report 发送失败（连接已断）");
            }
        }
    }

    /// C# `NodeReportTransfer.GetShareKey(conn)`（`2338`，**节点侧**）：可管理 Master 边 → `Config.ShareKey`。
    pub fn share_key_for_conn(&self, conn_id: u64) -> String {
        let g = self.inner.lock().unwrap();
        match g.node_conns.get(&conn_id) {
            Some(nc) if nc.manageable => g.share_key.clone(),
            _ => {
                log::debug!("Reverse Share：conn_id={conn_id} 不是可管理 Master 边，回空");
                String::new()
            }
        }
    }

    /// C# `NodeReportTransfer.Import(shareKey)`（`2340`，**主控侧**，需 super）：
    /// 去 `\uXXXX` 转义 → base64+AES+MemoryPack 解 `NodeShareInfo` → 节点表 `Add`；
    /// 已在表里 → `"Reverse node already exists"`；成功 → `""`。
    pub fn import_share_key(&self, share_key: &str) -> String {
        let sk = if share_key.contains("\\u") {
            unescape_share_key(share_key)
        } else {
            share_key.to_string()
        };
        let Some(info) = rlinker_core::relay_signal::parse_node_share_key(&sk) else {
            return "shareKey 解析失败（base64/AES/MemoryPack）".to_string();
        };
        let mut g = self.inner.lock().unwrap();
        if g.nodes.contains_key(&info.node_id) {
            return "Reverse node already exists".to_string();
        }
        let manageable = !info.master_key.trim().is_empty();
        log::info!(
            "Reverse Import：node_id={} name={} host={} manageable={manageable}",
            info.node_id,
            info.name,
            info.host
        );
        g.nodes.insert(
            info.node_id.clone(),
            ReverseServerNodeStoreInfo {
                node_id: info.node_id.clone(),
                name: info.name.clone(),
                host: info.host.clone(),
                last_ticks: tick_ms(),
                share_key: sk,
                master_key: info.master_key.clone(),
                manageable,
                tunnel_ports: DEFAULT_TUNNEL_PORTS.to_string(),
                url: DEFAULT_URL.to_string(),
                logo: DEFAULT_LOGO.to_string(),
                bandwidth_each: DEFAULT_BANDWIDTH_EACH,
                ..Default::default()
            },
        );
        String::new()
    }

    /// C# `NodeReportTransfer.Remove(nodeId)`（`2341`）。
    pub fn remove_node(&self, node_id: &str) -> bool {
        self.inner.lock().unwrap().nodes.remove(node_id).is_some()
    }

    /// C# `NodeReportTransfer.Report(id, name, host)`（`2321 NodeReport` 旧上报）：
    /// `nodeStore.Add(new TStore { NodeId, Name, Host })` —— **只 Add**，已存在 → false（不刷新任何字段）。
    pub fn add_legacy_node(&self, id: &str, name: &str, host: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.nodes.contains_key(id) {
            return false;
        }
        g.nodes.insert(
            id.to_string(),
            ReverseServerNodeStoreInfo {
                node_id: id.to_string(),
                name: name.to_string(),
                host: host.to_string(),
                tunnel_ports: DEFAULT_TUNNEL_PORTS.to_string(),
                url: DEFAULT_URL.to_string(),
                logo: DEFAULT_LOGO.to_string(),
                bandwidth_each: DEFAULT_BANDWIDTH_EACH,
                ..Default::default()
            },
        );
        true
    }

    /// `conn_id` 是否为「可管理的 Master 边」连接（C# `TryGet(Master, conn.Id) && Manageable`）。
    pub fn master_conn_manageable(&self, conn_id: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .node_conns
            .get(&conn_id)
            .map(|nc| nc.manageable)
            .unwrap_or(false)
    }

    /// C# `NodeMasterDenyStore.Get(uint ip, int plus)`：`Ip <= ip <= Ip + Plus`。
    pub fn deny_contains(&self, ip: u32) -> bool {
        self.inner
            .lock()
            .unwrap()
            .denys
            .iter()
            .any(|c| ip >= c.ip && ip <= c.ip.wrapping_add(c.plus))
    }

    /// C# `NodeMasterDenyStore.Add(MasterDenyAddInfo)`。
    pub fn deny_add(&self, info: &MasterDenyAddInfo) -> bool {
        let Some((ip, prefix)) = parse_deny_cidr(&info.str_) else {
            log::warn!(
                "Reverse deny Add：Str={:?} 不是合法 IP/CIDR，忽略（C# IPAddress.Parse 会抛异常）",
                info.str_
            );
            return false;
        };
        let prefix_value: u32 = if prefix == 0 {
            0
        } else {
            0xffff_ffffu32 << (32 - prefix)
        };
        let network = ip & prefix_value;
        let broadcast = ip | !prefix_value;
        let plus = broadcast.wrapping_sub(network);
        let mut g = self.inner.lock().unwrap();
        g.deny_next_id += 1;
        let id = g.deny_next_id;
        g.denys.push(MasterDenyStoreInfo {
            id,
            ip,
            plus,
            str_: info.str_.clone(),
            remark: info.remark.clone(),
        });
        log::info!("Reverse deny Add：id={id} str={} ip={ip:#010x} plus={plus}", info.str_);
        true
    }

    /// C# `NodeMasterDenyStore.Delete(MasterDenyDelInfo)`：按 `Id` 删。
    pub fn deny_del(&self, info: &MasterDenyDelInfo) -> bool {
        let mut g = self.inner.lock().unwrap();
        let before = g.denys.len();
        g.denys.retain(|d| d.id != info.id);
        let ok = g.denys.len() != before;
        log::info!("Reverse deny Del：id={} 结果={ok}", info.id);
        ok
    }

    /// C# `NodeMasterDenyStore.Get(MasterDenyStoreRequestInfo)`：`Str` 非空时按 `Str`/`Remark` 包含过滤 + 分页。
    pub fn deny_get(&self, info: &MasterDenyStoreRequestInfo) -> MasterDenyStoreResponseInfo {
        let g = self.inner.lock().unwrap();
        let needle = info.str_.trim().to_string();
        let q: Vec<MasterDenyStoreInfo> = g
            .denys
            .iter()
            .filter(|c| {
                if needle.is_empty() {
                    true
                } else {
                    (!c.str_.trim().is_empty() && c.str_.contains(&needle))
                        || (!c.remark.trim().is_empty() && c.remark.contains(&needle))
                }
            })
            .cloned()
            .collect();
        let skip = ((info.page - 1) as i64 * info.size as i64).max(0) as usize;
        let take = info.size.max(0) as usize;
        MasterDenyStoreResponseInfo {
            page: info.page,
            size: info.size,
            count: q.len() as i32,
            list: q.into_iter().skip(skip).take(take).collect(),
        }
    }
}

/// C# `CacheInfo`（`IReverseServerCahing.cs`）：端口/域名归属。
#[derive(Clone, Debug)]
pub(crate) struct CacheInfo {
    pub(crate) machine_id: String,
    pub(crate) master_node_id: String,
    pub(crate) last_time: i64,
}

/// C# `ReverseServerCahing`：端口 / 域名 → (machineId, masterNodeId)；
/// `TryAdd` 遇到已存在：`同一 machineId || 超过 60s` 视为可接管（返回 true，并刷新归属）。
#[derive(Default)]
pub(crate) struct ReverseServerCahing {
    domains: HashMap<String, CacheInfo>,
    ports: HashMap<i32, CacheInfo>,
}

impl ReverseServerCahing {
    fn try_add_domain(&mut self, domain: &str, machine_id: &str, master_node_id: &str) -> bool {
        let now = tick_ms();
        if let Some(c) = self.domains.get_mut(domain) {
            let result = c.machine_id == machine_id || now - c.last_time > 60000;
            c.machine_id = machine_id.to_string();
            c.master_node_id = master_node_id.to_string();
            c.last_time = now;
            return result;
        }
        self.domains.insert(
            domain.to_string(),
            CacheInfo {
                machine_id: machine_id.to_string(),
                master_node_id: master_node_id.to_string(),
                last_time: now,
            },
        );
        true
    }

    fn try_add_port(&mut self, port: i32, machine_id: &str, master_node_id: &str) -> bool {
        let now = tick_ms();
        if let Some(c) = self.ports.get_mut(&port) {
            let result = c.machine_id == machine_id || now - c.last_time > 60000;
            c.machine_id = machine_id.to_string();
            c.master_node_id = master_node_id.to_string();
            c.last_time = now;
            return result;
        }
        self.ports.insert(
            port,
            CacheInfo {
                machine_id: machine_id.to_string(),
                master_node_id: master_node_id.to_string(),
                last_time: now,
            },
        );
        true
    }

    /// C# `TryRemove(port/domain, operMachineId, masterNodeId, out _)`（4 参）：两字段都匹配才摘。
    fn try_remove_port(&mut self, port: i32, oper_machine_id: &str, master_node_id: &str) -> bool {
        match self.ports.get(&port) {
            Some(c) if c.machine_id == oper_machine_id && c.master_node_id == master_node_id => {
                self.ports.remove(&port).is_some()
            }
            _ => false,
        }
    }

    fn try_remove_domain(&mut self, domain: &str, oper_machine_id: &str, master_node_id: &str) -> bool {
        match self.domains.get(domain) {
            Some(c) if c.machine_id == oper_machine_id && c.master_node_id == master_node_id => {
                self.domains.remove(domain).is_some()
            }
            _ => false,
        }
    }

    /// C# `TryRemove(port/domain, masterNodeId, out _)`（3 参）：只比 `MasterNodeId`。
    fn try_remove_port_by_master(&mut self, port: i32, master_node_id: &str) -> bool {
        match self.ports.get(&port) {
            Some(c) if c.master_node_id == master_node_id => self.ports.remove(&port).is_some(),
            _ => false,
        }
    }

    /// 数据面（第 54 步）与单测用；当前只在测试里被调用。
    #[allow(dead_code)]
    pub(crate) fn try_get_port(&self, port: i32) -> Option<(String, String)> {
        self.ports.get(&port).map(|c| (c.machine_id.clone(), c.master_node_id.clone()))
    }

    #[allow(dead_code)]
    pub(crate) fn try_get_domain(&self, domain: &str) -> Option<(String, String)> {
        self.domains.get(domain).map(|c| (c.machine_id.clone(), c.master_node_id.clone()))
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.ports.len() + self.domains.len()
    }
}

/// C# `ReverseMessenger.PortRange`：`域名` 字段可能是 `"min/max"` 端口范围（两段都能解析成 int 才算）。
fn port_range(s: &str) -> Option<(i32, i32)> {
    let mut it = s.split('/');
    let a = it.next()?;
    let b = it.next()?;
    if it.next().is_some() {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// C# `ReverseValidator.ValidatePort`：端口在 `Config.TunnelPorts`（逗号分隔，支持 `a-b` 区间）里才算合法。
fn validate_port(tunnel_ports: &str, port: i32) -> bool {
    if port <= 0 {
        return true;
    }
    let ports = tunnel_ports.trim();
    if ports.is_empty() {
        return true;
    }
    if format!(",{ports},").contains(&format!(",{port},")) {
        return true;
    }
    ports.split(',').filter(|c| c.contains('-')).any(|c| {
        let mut it = c.split('-');
        match (
            it.next().and_then(|v| v.trim().parse::<i32>().ok()),
            it.next().and_then(|v| v.trim().parse::<i32>().ok()),
            it.next(),
        ) {
            (Some(a), Some(b), None) => port >= a && port <= b,
            _ => false,
        }
    })
}

impl ReverseMaster {
    /// C# `ReverseServerNodeReportTransfer.GetNode(nodeId)`：节点表里取一条。
    pub fn get_node(&self, node_id: &str) -> Option<ReverseServerNodeStoreInfo> {
        self.inner.lock().unwrap().nodes.get(node_id).cloned()
    }

    /// C# `nodeConnectionTransfer.TryGet(Node, nodeId)`（**不看** `Manageable`）：
    /// Start/Stop 的转发就是用它（`ReverseServerMasterTransfer.Start/Stop`）。
    fn edge_conn_any(&self, node_id: &str) -> Option<MessengerConn> {
        self.inner
            .lock()
            .unwrap()
            .node_edges
            .get(node_id)
            .map(|e| e.conn.clone())
    }

    /// C# `ReverseServerMasterTransfer.Start`（`2349 StartForward`，主控侧）：
    /// `NodeId` 空 → `GetNodes()[0]`；节点不在表 → `"node not found"`；
    /// 白名单 `bandwidth = Reverse.Where(含 "sfp->{target}"||"sfp->*" 且 含 NodeId||"*")`：
    /// 任一 `Bandwidth < 0` → `"white list deny"`（`BufferSize = 1`），否则
    /// `Bandwidth = bandwidth 非空 ? (含 0 → 0 : Max) : Super ? 0 : node.Bandwidth`；
    /// 有 Node 边 → `info.NodeId = Config.NodeId` 后 SendReply `2348 Start` → 原样回 `ReverseAddResultInfo`；
    /// 否则 `"node connection not found"`。
    pub async fn master_start(
        &self,
        mut info: ReverseAddInfo,
        from_super: bool,
        from_userid: &str,
        from_machine_id: &str,
    ) -> ReverseAddResultInfo {
        if info.node_id.trim().is_empty() {
            if let Some(n) = self
                .get_nodes(from_super, from_userid, from_machine_id)
                .first()
            {
                info.node_id = n.node_id.clone();
            }
        }
        let Some(node) = self.get_node(&info.node_id) else {
            return ReverseAddResultInfo {
                success: false,
                message: "node not found".to_string(),
                buffer_size: 1,
            };
        };
        // C# `string target = string.IsNullOrWhiteSpace(info.Domain) ? info.RemotePort.ToString() : info.Domain;`
        info.super_ = from_super;
        let target = if info.domain.trim().is_empty() {
            info.remote_port.to_string()
        } else {
            info.domain.clone()
        };
        let sfp_target = format!("sfp->{target}");
        let bw_list: Vec<f64> = self
            .wl
            .node_get_nodes(crate::white_list::TYPE_REVERSE, from_userid, from_machine_id)
            .into_iter()
            .filter(|c| {
                c.nodes
                    .iter()
                    .any(|n| n == &sfp_target || n == "sfp->*")
                    && c.nodes.iter().any(|n| n == &info.node_id || n == "*")
            })
            .map(|c| c.bandwidth)
            .collect();
        if bw_list.iter().any(|b| *b < 0.0) {
            log::info!(
                "Reverse Start：白名单拒绝（userid={from_userid} machine={from_machine_id} node={} target={target}）",
                info.node_id
            );
            return ReverseAddResultInfo {
                success: false,
                message: "white list deny".to_string(),
                buffer_size: 1,
            };
        }
        info.bandwidth = if !bw_list.is_empty() {
            if bw_list.iter().any(|b| *b == 0.0) {
                0.0
            } else {
                bw_list.iter().cloned().fold(f64::MIN, f64::max)
            }
        } else if from_super {
            0.0
        } else {
            node.bandwidth as f64
        };
        if let Some(conn) = self.edge_conn_any(&info.node_id) {
            info.node_id = self.node_id();
            let resp = conn
                .send_reply(rev::START, info.serialize(), SIGNAL_TIMEOUT)
                .await;
            if resp.code == RESPONSE_CODE_OK {
                if let Ok(Some(r)) = ReverseAddResultInfo::deserialize(&resp.payload) {
                    return r;
                }
            }
        }
        ReverseAddResultInfo {
            success: false,
            message: "node connection not found".to_string(),
            buffer_size: 1,
        }
    }

    /// C# `ReverseServerMasterTransfer.Stop`（`2351 StopForward`，主控侧）：有 Node 边 → SendReply `2350 Stop`。
    pub async fn master_stop(&self, mut info: ReverseAddInfo) -> ReverseAddResultInfo {
        if let Some(conn) = self.edge_conn_any(&info.node_id) {
            info.node_id = self.node_id();
            let resp = conn
                .send_reply(rev::STOP, info.serialize(), SIGNAL_TIMEOUT)
                .await;
            if resp.code == RESPONSE_CODE_OK {
                if let Ok(Some(r)) = ReverseAddResultInfo::deserialize(&resp.payload) {
                    return r;
                }
            }
        }
        ReverseAddResultInfo {
            success: false,
            message: "node connection not found".to_string(),
            buffer_size: 1,
        }
    }

    /// C# `ReverseValidator.Validate`（`ReverseValidator.ValidatePort`）：端口不在 `Config.TunnelPorts` → `"port out of range"`。
    pub fn validate_start(&self, info: &ReverseAddInfo) -> String {
        let ports = self.inner.lock().unwrap().tunnel_ports.clone();
        if !validate_port(&ports, info.remote_port) {
            return "port out of range".to_string();
        }
        String::new()
    }

    /// C# `ReverseMessenger.Start`（`2348 Start`，**节点侧**）→ `Add`：
    /// - `Domain` 非空：`"min/max"` 端口范围（逐个 `TryAdd` + 起监听）或域名（`TryAdd` 失败 → `already exists`）；
    /// - `RemotePort > 0`：`TryAdd` 失败 → `port 【x】 already exists`；起监听失败 → `add fail : <msg>`。
    ///
    /// 监听走 `ReverseProxy::start_tcp`（真实 TCP 监听；UDP 与 HTTP Host 路由下一步）。
    pub async fn node_start(&self, info: &ReverseAddInfo) -> ReverseAddResultInfo {
        let mut result = ReverseAddResultInfo {
            success: true,
            message: String::new(),
            buffer_size: 3,
        };
        let machine_id = info.machine_id.clone();
        let node_id = info.node_id.clone();
        if !info.domain.trim().is_empty() {
            if let Some((min, max)) = port_range(&info.domain) {
                for port in min..=max {
                    let added = {
                        let mut g = self.inner.lock().unwrap();
                        g.cahing.try_add_port(port, &machine_id, &node_id)
                    };
                    if added {
                        // C# `proxy.Stop(port); result.Message = proxy.Start(port, 3, groupid, super, bandwidth);`
                        self.stop_port(port);
                        match self
                            .proxy
                            .start_port(self.clone(), port, info.super_, info.bandwidth, &info.group_id)
                            .await
                        {
                            Ok(()) => result.message = String::new(),
                            Err(msg) => {
                                result.message = msg.clone();
                                log::error!("reverse {msg}");
                                // C# 这里是 3 参 `TryRemove(port, machineId, out _)`（只比 MasterNodeId）
                                self.inner
                                    .lock()
                                    .unwrap()
                                    .cahing
                                    .try_remove_port_by_master(port, &machine_id);
                            }
                        }
                    }
                }
            } else {
                let added = {
                    let mut g = self.inner.lock().unwrap();
                    g.cahing.try_add_domain(&info.domain, &machine_id, &node_id)
                };
                if !added {
                    result.success = false;
                    result.message = format!("domain 【{}】 already exists", info.domain);
                    log::error!("reverse {}", result.message);
                } else {
                    // C# `proxy.RemoveHttp(domain); proxy.AddHttp(domain, super, bandwidth);`
                    // （`RemoveHttp` 顺手摘掉旧域名那条流量缓存；`AddHttp` 新建一条）
                    let cfg_domain = self.inner.lock().unwrap().domain.clone();
                    if let Some(fid) = self.proxy.remove_http(&info.domain, &cfg_domain) {
                        self.remove_traffic_cache(fid);
                    }
                    let cache = self.add_traffic_cache(info.super_, info.bandwidth, &info.domain, &info.group_id);
                    self.proxy.add_http(&info.domain, &cfg_domain, cache);
                    result.message = format!("domain 【{}】 add success", info.domain);
                }
            }
            return result;
        }
        if info.remote_port > 0 {
            let added = {
                let mut g = self.inner.lock().unwrap();
                g.cahing
                    .try_add_port(info.remote_port, &machine_id, &node_id)
            };
            if !added {
                result.success = false;
                result.message = format!("port 【{}】 already exists", info.remote_port);
                log::error!("reverse {}", result.message);
            } else {
                // C# `proxy.Stop(port)` 然后 `proxy.Start(...)`
                self.stop_port(info.remote_port);
                match self
                    .proxy
                    .start_port(self.clone(), info.remote_port, info.super_, info.bandwidth, &info.group_id)
                    .await
                {
                    Ok(()) => {
                        result.message = format!("port 【{}】 add success", info.remote_port);
                    }
                    Err(msg) => {
                        result.success = false;
                        result.message = format!("port 【{}】 add fail : {msg}", info.remote_port);
                        // C# 3 参 `TryRemove(port, machineId, out _)`
                        self.inner
                            .lock()
                            .unwrap()
                            .cahing
                            .try_remove_port_by_master(info.remote_port, &machine_id);
                        log::error!("reverse {}", result.message);
                    }
                }
            }
            return result;
        }
        result
    }

    /// C# `ReverseMessenger.Stop`（`2350 Stop`，**节点侧**）→ `Remove`（`BufferSize` 保持 0）：
    /// 摘登记 + `proxy.Stop(port)`（停监听）。
    pub async fn node_stop(&self, info: &ReverseAddInfo) -> ReverseAddResultInfo {
        let mut result = ReverseAddResultInfo {
            success: true,
            message: String::new(),
            buffer_size: 0,
        };
        let machine_id = info.machine_id.clone();
        let node_id = info.node_id.clone();
        if !info.domain.trim().is_empty() {
            if let Some((min, max)) = port_range(&info.domain) {
                for port in min..=max {
                    // C# 4 参 `TryRemove(port, machineId, nodeId, out _)`
                    let removed = self
                        .inner
                        .lock()
                        .unwrap()
                        .cahing
                        .try_remove_port(port, &machine_id, &node_id);
                    if removed {
                        self.stop_port(port);
                    }
                }
            } else {
                let cfg_domain = self.inner.lock().unwrap().domain.clone();
                self.inner
                    .lock()
                    .unwrap()
                    .cahing
                    .try_remove_domain(&info.domain, &machine_id, &node_id);
                if let Some(fid) = self.proxy.remove_http(&info.domain, &cfg_domain) {
                    self.remove_traffic_cache(fid);
                }
                result.message = format!("domain 【{}】 remove success", info.domain);
            }
            return result;
        }
        if info.remote_port > 0 {
            self.inner
                .lock()
                .unwrap()
                .cahing
                .try_remove_port(info.remote_port, &machine_id, &node_id);
            self.stop_port(info.remote_port);
            result.message = format!("port 【{}】 remove success", info.remote_port);
            return result;
        }
        result
    }

    /// UDP 过期清理任务（C# `UdpTask`）：由 `main.rs` 起一次。
    pub fn spawn_proxy_udp_cleanup(&self) {
        self.proxy.spawn_udp_cleanup();
    }

    /// C# `ReverseProxy.Stop(port)` + `NodeTransfer.RemoveTrafficCache`（C# 在 `StopTcp` 里摘）。
    pub(crate) fn stop_port(&self, port: i32) {
        if let Some(fid) = self.proxy.stop(port) {
            self.remove_traffic_cache(fid);
        }
    }

    /// C# `NodeTransfer.AddTrafficCache(super, bandwidth)`：发 flow_id（`NumberSpace(65537)` 首值 65538）→
    /// `Bandwidth < 0` 用 `Config.Bandwidth` → `SetLimit`（`>= 0` 用自己带宽，否则用 `Config.Bandwidth`）→ 入表。
    /// 挂 flow 统计器（C# `FlowReverse`）。
    pub fn set_flow_stats(&self, s: Arc<rlinker_core::flow_stats::FlowStats>) {
        *self.flow.lock().unwrap() = Some(s);
    }

    pub(crate) fn add_traffic_cache(
        &self,
        super_: bool,
        bandwidth: f64,
        flow_key: &str,
        group_id: &str,
    ) -> TrafficCache {
        let mut g = self.inner.lock().unwrap();
        g.traffic_ns += 1;
        let flow_id = g.traffic_ns;
        let cfg_bw = g.bandwidth as f64;
        let bw = if bandwidth < 0.0 { cfg_bw } else { bandwidth };
        let mut limit = SpeedLimit::new();
        // C# `SetLimit(cache)`：`Cache.Bandwidth >= 0` → 用它，否则 `Config.Bandwidth`
        limit.set_limit(limit_from_bandwidth(if bw >= 0.0 { bw } else { cfg_bw }));
        let cache = Arc::new(Mutex::new(TrafficCacheInfo {
            flow_id,
            super_,
            bandwidth: bw,
            limit,
            sendt: 0,
            sendt_cache: 0,
            flow_key: flow_key.to_string(),
            group_id: group_id.to_string(),
        }));
        g.traffic.insert(flow_id, cache.clone());
        log::debug!(
            "reverse 流量缓存：flow_id={flow_id} super={super_} bandwidth={bw}（整机限速见 limit_total）"
        );
        cache
    }

    /// C# `NodeTransfer.RemoveTrafficCache(flowId)`。
    pub(crate) fn remove_traffic_cache(&self, flow_id: u64) {
        if self
            .inner
            .lock()
            .unwrap()
            .traffic
            .remove(&flow_id)
            .is_some()
        {
            log::debug!("reverse 流量缓存：已摘 flow_id={flow_id}");
        }
    }

    /// C# `NodeTransfer.AddBytes(cache, length)`：先记节点总字节（`BandwidthRatio` 用）；
    /// `Config.DataEachMonth == 0`（没配月配额）→ 恒 `true`；
    /// 否则累到 `cache.Sendt` 并返回 `Config.DataRemain > 0`（`false` = 数据面停止转发）。
    pub(crate) fn add_bytes(&self, cache: &TrafficCache, length: i64) -> bool {
        // C# `ReverseProxyTcp.Add(key, groupid, bytesRead, bytesRead)`：每个转发块双向各记一次
        if let Some(f) = self.flow.lock().unwrap().clone() {
            let (k, g) = {
                let c = cache.lock().unwrap();
                (c.flow_key.clone(), c.group_id.clone())
            };
            if !k.is_empty() {
                f.add_reverse(&k, &g, length, length);
            }
        }
        let (data_each_month, data_remain) = {
            let mut g = self.inner.lock().unwrap();
            g.bytes = g.bytes.wrapping_add(length as u64);
            (g.data_each_month, g.data_remain)
        };
        if data_each_month == 0 {
            return true;
        }
        cache.lock().unwrap().sendt += length;
        data_remain > 0
    }

    /// C# `NodeTransfer.NeedLimit(cache)`：看的是**整机** `limitTotal`。
    pub(crate) fn need_limit_total(&self) -> bool {
        self.inner.lock().unwrap().limit_total.need_limit()
    }

    /// C# `NodeTransfer.TryLimit(ref length)`：整机限速扣桶。
    pub(crate) fn try_limit_total(&self, length: &mut i32) -> bool {
        self.inner.lock().unwrap().limit_total.try_limit(length)
    }

    /// C# `NodeTransfer.TryLimitPacket(length)`：整机限速（UDP 用，桶不够即丢包）。
    pub(crate) fn try_limit_total_packet(&self, length: i32) -> bool {
        self.inner.lock().unwrap().limit_total.try_limit_packet(length)
    }

    /// C# `NodeTransfer.ResetNodeBytes`（`TrafficTask` 每 3s）：把每条缓存的 `Sendt` 累减到
    /// `Config.DataRemain`；`Config.DataMonth != 当前月` → 月份与 `DataRemain = DataEachMonth * 1024^3`。
    pub fn reset_node_bytes(&self, now_month: i32) {
        let mut g = self.inner.lock().unwrap();
        if g.data_each_month == 0 {
            return;
        }
        let caches: Vec<TrafficCache> = g.traffic.values().cloned().collect();
        for c in caches {
            let length = {
                let mut cc = c.lock().unwrap();
                std::mem::replace(&mut cc.sendt, 0)
            };
            if g.data_remain >= length {
                g.data_remain -= length;
            } else {
                g.data_remain = 0;
            }
        }
        if g.data_month != now_month {
            g.data_month = now_month;
            g.data_remain = g.data_each_month as i64 * 1024 * 1024 * 1024;
        }
    }

    /// 本进程内的流量结算任务（C# `NodeTransfer.TrafficTask`，3000ms）：由 `main.rs` 起一次。
    pub fn spawn_traffic_task(&self) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(3000)).await;
                me.reset_node_bytes(current_month());
            }
        });
    }

    /// `ReverseServerCahing.TryGet(port)`（数据面查归属用）。
    pub(crate) fn cahing_get_port(&self, port: i32) -> Option<(String, String)> {
        self.inner.lock().unwrap().cahing.try_get_port(port)
    }

    /// C# `ReverseMessenger.WebConnect(host, port, id)`（**节点侧** HTTP Host 路由）：
    /// `ReverseServerCahing.TryGet(host)` 命中 → 直接用；
    /// 未命中 → `Config.Domain` 空 → `Err("Node domain not found")`；
    /// 去掉 `.{Config.Domain}` 再查 → 未命中 → `Err("Host to machine not found")`；
    /// 命中 → 交回 `(machineId, masterNodeId, host)`（`host` 是**去掉后缀后**那个，C# 里
    /// `ReverseProxyInfo.Domain` 就是它）。`ProxyForward` 失败由调用方回 `Proxy node fail`
    /// （C# 里也是同一句文案）。`WebRoute::Close` = C# `Substring` 越界抛异常。
    pub(crate) fn web_connect(&self, host: &str) -> WebRoute {
        let g = self.inner.lock().unwrap();
        if let Some((machine_id, node_id)) = g.cahing.try_get_domain(host) {
            return WebRoute::Ok {
                machine_id,
                node_id,
                domain: host.to_string(),
            };
        }
        if g.domain.trim().is_empty() {
            return WebRoute::Err("Node domain not found".to_string());
        }
        // C#：`host = host.Substring(0, host.Length - Config.Domain.Length - 1)`（越界 → 异常）
        let Some(cut) = host.len().checked_sub(g.domain.len() + 1) else {
            return WebRoute::Close;
        };
        if !host.is_char_boundary(cut) {
            return WebRoute::Close;
        }
        let host = &host[..cut];
        match g.cahing.try_get_domain(host) {
            Some((machine_id, node_id)) => WebRoute::Ok {
                machine_id,
                node_id,
                domain: host.to_string(),
            },
            None => WebRoute::Err("Host to machine not found".to_string()),
        }
    }

    /// C# `ReverseProxy.StartHttp(port, 3)`：节点启动时 `Config.WebPort > 0` 调用（只起 TCP web 监听）。
    pub async fn start_http(&self, port: i32) -> Result<(), String> {
        self.proxy.start_http(self.clone(), port).await
    }

    /// C# `ReverseServerNodeTransfer.ProxyForward(info)`（`2353`，**节点侧发出**）：
    /// `TryGet(ConnectionSideType.Master, info.NodeId)`（`NodeId` 是主控的 node_id）→ `SendOnly 2353`。
    pub async fn proxy_forward(&self, info: &ReverseProxyInfo) -> bool {
        let conn = {
            let g = self.inner.lock().unwrap();
            g.node_conns
                .values()
                .find(|c| c.server_id == info.node_id)
                .and_then(|c| c.conn.clone())
        };
        let Some(conn) = conn else {
            log::debug!(
                "reverse ProxyForward：没有 server_id={} 的 Master 边连接",
                info.node_id
            );
            return false;
        };
        conn.send_only(rev::PROXY_FORWARD, info.serialize()).await
    }
}

/// C# `ReverseServerNodeStore.Report`：按 `NodeId` 更新 15 个字段 + `LastTicks`（节点表里没有 → false）。
fn apply_report(g: &mut Inner, info: &ReverseServerNodeReportInfo) -> bool {
    let now = tick_ms();
    let Some(node) = g.nodes.get_mut(&info.node_id) else {
        log::warn!(
            "reverse Report：节点表里没有 node_id={}（C# LiteDB UpdateMany 0 行 → false）",
            info.node_id
        );
        return false;
    };
    node.last_ticks = now;
    node.bandwidth = info.bandwidth;
    node.connections = info.connections;
    node.version = info.version.clone();
    node.connections_ratio = info.connections_ratio;
    node.bandwidth_ratio = info.bandwidth_ratio;
    node.url = info.url.clone();
    node.logo = info.logo.clone();
    node.data_each_month = info.data_each_month;
    node.data_remain = info.data_remain;
    node.name = info.name.clone();
    node.master_count = info.master_count;
    node.domain = info.domain.clone();
    node.web_port = info.web_port;
    node.tunnel_ports = info.tunnel_ports.clone();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(node: &str, last: i64, ratio: f64, bw_each: i32, bw: i32, public: bool) -> ReverseServerNodeStoreInfo {
        ReverseServerNodeStoreInfo {
            node_id: node.to_string(),
            bandwidth_ratio: ratio,
            bandwidth_each: bw_each,
            bandwidth: bw,
            data_each_month: 1,
            data_remain: 1,
            public,
            last_ticks: last,
            share_key: "SHARE".to_string(),
            master_key: "MASTER".to_string(),
            ..Default::default()
        }
    }

    fn with_nodes(st: &ReverseMaster, list: Vec<ReverseServerNodeStoreInfo>) {
        let mut g = st.inner.lock().unwrap();
        g.nodes.clear();
        for n in list {
            g.nodes.insert(n.node_id.clone(), n);
        }
    }

    /// `2328 Nodes` 的服务端取数（C# `ReverseServerNodeReportTransfer.GetNodes`）：
    /// `LastTicks` 降 → `BandwidthRatio` 升 → `BandwidthEach`/`Bandwidth`/`DataEachMonth`/`DataRemain` 各降
    /// （`0` 当最大值）；清 `ShareKey`/`MasterKey`；`LastTicks = |now - LastTicks|`；非 super 只留白名单内的节点。
    #[test]
    fn reverse_nodes_sort_filter_and_scrub_like_csharp() {
        let st = ReverseMaster::new();
        let now = tick_ms();
        with_nodes(
            &st,
            vec![
                mk("A", now - 1000, 0.5, 10, 10, true),
                mk("B", now - 2000, 0.1, 10, 10, true),
                mk("C", now - 500, 0.9, 10, 10, true),
            ],
        );
        assert!(st.get_nodes(false, "", "").is_empty(), "非 super 且白名单空 → 空表");
        let all = st.get_nodes(true, "", "");
        let ids: Vec<&str> = all.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(ids, vec!["C", "A", "B"], "按 LastTicks 降序");
        assert!(all.iter().all(|n| n.share_key.is_empty() && n.master_key.is_empty()));
        assert!((all[0].last_ticks - 500).abs() < 300, "C ≈ 500（实测 {}）", all[0].last_ticks);
        assert!((all[2].last_ticks - 2000).abs() < 300, "B ≈ 2000（实测 {}）", all[2].last_ticks);
        // LastTicks 同 → BandwidthRatio 升序
        with_nodes(
            &st,
            vec![
                mk("X", now - 1000, 0.8, 10, 10, true),
                mk("Y", now - 1000, 0.2, 10, 10, true),
            ],
        );
        let ids: Vec<String> = st.get_nodes(true, "", "").into_iter().map(|n| n.node_id).collect();
        assert_eq!(ids, vec!["Y", "X"], "LastTicks 同 → BandwidthRatio 升序");
        // BandwidthRatio 同 → BandwidthEach=0 当最大值 → 降序排前
        with_nodes(
            &st,
            vec![
                mk("P", now - 1000, 0.5, 10, 10, true),
                mk("Q", now - 1000, 0.5, 0, 10, true),
            ],
        );
        let ids: Vec<String> = st.get_nodes(true, "", "").into_iter().map(|n| n.node_id).collect();
        assert_eq!(ids, vec!["Q", "P"], "BandwidthEach=0 当最大值 → 降序排前");
    }

    /// 白名单（C# `ReverseNodeWhiteListStore`，`TypeName = "Reverse"`）：
    /// 1) `2328 Nodes` 非 super 只留 `Public && (白名单 Nodes 含 nodeId || 含 "*")`；
    /// 2) `2349 StartForward`：`Nodes` 含 `sfp->{target}`/`sfp->*` 且含 `NodeId`/`*` → 任一 `Bandwidth < 0`
    ///    → `white list deny`（`BufferSize = 1`）。
    #[tokio::test]
    async fn reverse_whitelist_filters_nodes_and_denies_start_like_csharp() {
        use rlinker_core::white_list::{now_utc_ticks, DotNetDateTime, WhiteListInfo};
        let mk_wl = |nodes: Vec<&str>, bw: f64| WhiteListInfo {
            id: 0,
            r#type: "Reverse".to_string(),
            user_id: "u1".to_string(),
            machine_id: "m1".to_string(),
            name: String::new(),
            remark: String::new(),
            add_time: DotNetDateTime::default(),
            use_time: DotNetDateTime::utc(now_utc_ticks() - 10_000_000),
            end_time: DotNetDateTime::utc(now_utc_ticks() + 10_000_000_000),
            trade_no: String::new(),
            nodes: nodes.into_iter().map(|s| s.to_string()).collect(),
            bandwidth: bw,
        };
        let wl = crate::white_list::WhiteListStore::new();
        let st = ReverseMaster::new_with_white_list(wl.clone());
        let now = tick_ms();
        with_nodes(
            &st,
            vec![
                mk("A", now, 0.1, 10, 10, true),
                mk("B", now, 0.1, 10, 10, true),
            ],
        );
        // 白名单空 → 非 super 空表（与老行为一致）
        assert!(st.get_nodes(false, "u1", "m1").is_empty());
        // 只放 A
        wl.add(&mk_wl(vec!["A"], 5.0));
        let ids: Vec<String> = st
            .get_nodes(false, "u1", "m1")
            .into_iter()
            .map(|n| n.node_id)
            .collect();
        assert_eq!(ids, vec!["A"], "非 super 只留白名单里的节点");
        assert!(
            st.get_nodes(false, "u-other", "m-other").is_empty(),
            "别人的 userid / machine 查不到"
        );
        assert_eq!(
            st.get_nodes(true, "u-other", "m-other").len(),
            2,
            "super 不看白名单"
        );
        // `"*"` 通配
        wl.add(&mk_wl(vec!["*"], 5.0));
        assert_eq!(st.get_nodes(false, "u1", "m1").len(), 2, "`*` 命中全部 Public 节点");
        // `Bandwidth < 0` 的白名单条目 = 不放行（C# `.Where(c => c.Bandwidth >= 0)`）
        let wl2 = crate::white_list::WhiteListStore::new();
        let st2 = ReverseMaster::new_with_white_list(wl2.clone());
        with_nodes(&st2, vec![mk("C", now, 0.1, 10, 10, true)]);
        wl2.add(&mk_wl(vec!["C"], -1.0));
        assert!(
            st2.get_nodes(false, "u1", "m1").is_empty(),
            "Bandwidth<0 的条目不算白名单"
        );

        // ---- master_start 的 `white list deny` ----
        // `sfp->8080`（Domain 空 → target = RemotePort.ToString()）+ 节点 A → Bandwidth = -1 → 拒绝
        let mk_add = || ReverseAddInfo {
            machine_id: "m1".to_string(),
            node_id: "A".to_string(),
            remote_port: 8080,
            ..Default::default()
        };
        let wl3 = crate::white_list::WhiteListStore::new();
        let st3 = ReverseMaster::new_with_white_list(wl3.clone());
        with_nodes(&st3, vec![mk("A", now, 0.1, 10, 10, true)]);
        wl3.add(&mk_wl(vec!["sfp->8080", "A"], -1.0));
        let r = st3.master_start(mk_add(), false, "u1", "m1").await;
        assert!(!r.success);
        assert_eq!(r.message, "white list deny", "C# `Message = \"white list deny\"`");
        assert_eq!(r.buffer_size, 1, "C# `BufferSize = 1`");

        // 白名单放行（Bandwidth = 5）→ 不再 deny，走到「没有 Node 边」分支
        let wl4 = crate::white_list::WhiteListStore::new();
        let st4 = ReverseMaster::new_with_white_list(wl4.clone());
        with_nodes(&st4, vec![mk("A", now, 0.1, 10, 10, true)]);
        wl4.add(&mk_wl(vec!["sfp->*", "A"], 5.0));
        let r = st4.master_start(mk_add(), false, "u1", "m1").await;
        assert!(!r.success);
        assert_eq!(
            r.message, "node connection not found",
            "白名单放行后走到 Node 边分支（此处无 Node 边）"
        );
        // 白名单里没有 `sfp->8080` 也没有 `sfp->*` → 不算命中 → 同样放行（不是 deny）
        let wl5 = crate::white_list::WhiteListStore::new();
        let st5 = ReverseMaster::new_with_white_list(wl5.clone());
        with_nodes(&st5, vec![mk("A", now, 0.1, 10, 10, true)]);
        wl5.add(&mk_wl(vec!["A"], 5.0));
        let r = st5.master_start(mk_add(), false, "u1", "m1").await;
        assert_eq!(r.message, "node connection not found", "未命中 sfp 规则不去 deny");
    }

    /// C# `BuildShareKey` + `SignIn`（2336）+ `Import`（2340）/`Remove`（2341）+ `2321 NodeReport`（Add 语义）：
    /// loopback / MasterKey / ShareKeyManager 三路放行，`Manageable` 只在「MasterKey 或 ShareKeyManager」时 true。
    #[test]
    fn reverse_share_key_signin_import_remove_like_csharp() {
        let st = ReverseMaster::new();
        st.set_host("127.0.0.1:18080");
        let (sk, skm, mk, nid) = {
            let g = st.inner.lock().unwrap();
            (
                g.share_key.clone(),
                g.share_key_manager.clone(),
                g.master_key.clone(),
                g.node_id.clone(),
            )
        };
        assert!(!sk.is_empty() && !skm.is_empty(), "shareKey/shareKeyManager 应已生成");
        assert_ne!(sk, skm, "manager 版含 MasterKey");
        // 本机节点已入表（Host=127.0.0.1:port，Manageable=true）
        {
            let g = st.inner.lock().unwrap();
            let me = g.nodes.get(&nid).expect("本机节点应在表里");
            assert_eq!(me.host, "127.0.0.1:18080");
            assert!(me.manageable);
        }
        // SignIn：loopback 放行但 manageable=false
        let addr: SocketAddr = "10.0.0.9:5000".parse().unwrap();
        assert!(st.node_sign_in(1, "S1", "", "", true, addr, None));
        assert!(!st.master_conn_manageable(1), "loopback 分支 manageable=false");
        // MasterKey 放行且 manageable=true
        assert!(st.node_sign_in(2, "S2", &mk, "", false, addr, None));
        assert!(st.master_conn_manageable(2));
        // ShareKeyManager 放行且 manageable=true
        assert!(st.node_sign_in(3, "S3", "", &skm, false, addr, None));
        assert!(st.master_conn_manageable(3));
        // ShareKey（非 manager）放行但 manageable=false
        assert!(st.node_sign_in(4, "S4", "", &sk, false, addr, None));
        assert!(!st.master_conn_manageable(4));
        // 全不匹配 → 拒
        assert!(!st.node_sign_in(5, "S5", "bad", "bad", false, addr, None));

        // 2321 NodeReport：`nodeStore.Add`（第一次 true、已存在 false，且不刷新任何字段）
        assert!(st.add_legacy_node("OLD1", "old", "1.2.3.4"));
        assert!(!st.add_legacy_node("OLD1", "old2", "5.6.7.8"));
        {
            let g = st.inner.lock().unwrap();
            let old = g.nodes.get("OLD1").unwrap();
            assert_eq!(old.name, "old");
            assert_eq!(old.host, "1.2.3.4");
            assert_eq!(old.last_ticks, 0, "C# Add 不写 LastTicks");
        }

        // 2340 Import / 2341 Remove
        let other = ReverseMaster::new();
        other.set_host("127.0.0.1:18081");
        let other_skm = other.inner.lock().unwrap().share_key_manager.clone();
        assert_eq!(st.import_share_key(&other_skm), "", "导入应成功");
        assert_eq!(st.import_share_key(&other_skm), "Reverse node already exists");
        assert_eq!(st.import_share_key("not-a-share-key"), "shareKey 解析失败（base64/AES/MemoryPack）");
        let other_nid = other.node_id();
        assert!(st.remove_node(&other_nid));
        assert!(!st.remove_node(&other_nid));
    }

    /// C# `ReverseServerNodeReportTransfer.Update`（2343，节点侧）：可管理 Master 边才生效，
    /// 写 Config 11 字段（`Host` 只取 `ip` 部分）；Master 边拒绝时不动 Config。
    #[test]
    fn reverse_update_applies_config_only_for_manageable_master() {
        let st = ReverseMaster::new();
        let mk = st.inner.lock().unwrap().master_key.clone();
        let addr: SocketAddr = "10.0.0.9:5000".parse().unwrap();
        // conn 1：loopback（可放行但不可管理）；conn 2：MasterKey（可管理）
        assert!(st.node_sign_in(1, "S1", "", "", true, addr, None));
        assert!(st.node_sign_in(2, "S2", &mk, "", false, addr, None));
        let info = ReverseServerNodeStoreInfo {
            connections: 7,
            bandwidth: 100,
            data_each_month: 30,
            data_remain: 40,
            logo: "https://l".to_string(),
            name: "nm".to_string(),
            url: "https://u".to_string(),
            host: "9.9.9.9:9999".to_string(),
            domain: "dd".to_string(),
            web_port: 8080,
            tunnel_ports: "2000-3000".to_string(),
            ..Default::default()
        };
        assert!(!st.apply_node_config(1, &info), "loopback Master 边不可管理 → 拒");
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.name, "default", "被拒时 Config 不变");
            assert_eq!(g.connections, 0);
        }
        assert!(st.apply_node_config(2, &info));
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.connections, 7);
            assert_eq!(g.bandwidth, 100);
            assert_eq!(g.data_each_month, 30);
            assert_eq!(g.data_remain, 40);
            assert_eq!(g.name, "nm");
            assert_eq!(g.domain, "dd");
            assert_eq!(g.web_port, 8080);
            assert_eq!(g.tunnel_ports, "2000-3000");
            assert_eq!(g.host, "9.9.9.9", "C# Config.Host = info.Host.Split(':')[0]（只要 ip）");
        }
        // ReportTask 的载荷带 BuildReport 的三个字段（Domain/TunnelPorts/WebPort）
        let g = st.inner.lock().unwrap();
        assert_eq!(g.domain, "dd");
        assert_eq!(g.tunnel_ports, "2000-3000");
        assert_eq!(g.web_port, 8080);
    }

    /// C# `NodeMasterDenyStore`（reverse 自己那份）：Add（CIDR→Ip/Plus=broadcast-network）→ Get 分页/包含过滤 → Del。
    #[test]
    fn reverse_deny_store_matches_csharp() {
        let st = ReverseMaster::new();
        assert!(!st.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "not-an-ip".to_string(),
            remark: String::new(),
        }));
        assert!(st.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "1.2.3.0/24".to_string(),
            remark: "办公室".to_string(),
        }));
        assert!(st.deny_contains(u32::from_be_bytes([1, 2, 3, 4])));
        assert!(!st.deny_contains(u32::from_be_bytes([1, 2, 4, 4])));
        let r = st.deny_get(&MasterDenyStoreRequestInfo {
            node_id: String::new(),
            str_: "办公室".to_string(),
            page: 1,
            size: 10,
        });
        assert_eq!(r.count, 1);
        assert_eq!(r.list.len(), 1);
        assert_eq!(r.list[0].id, 1);
        assert!(st.deny_del(&MasterDenyDelInfo { node_id: String::new(), id: 1 }));
        assert!(!st.deny_del(&MasterDenyDelInfo { node_id: String::new(), id: 1 }));
        assert!(!st.deny_contains(u32::from_be_bytes([1, 2, 3, 4])));
    }

    /// C# `ReverseMessenger.Add`/`Remove`（`2348 Start` / `2350 Stop`）+ `PortRange` + `ReverseServerCahing`：
    /// 端口/域名登记、重复 → `already exists`、端口范围 `"min/max"`、移除文案、`ValidatePort` 范围校验。
    #[tokio::test]
    async fn reverse_node_start_stop_matches_csharp() {
        let st = ReverseMaster::new();
        let mk = |domain: &str, port: i32| ReverseAddInfo {
            domain: domain.to_string(),
            remote_port: port,
            node_id: "MN".to_string(),
            machine_id: "C1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        // 端口：第一次成功；同一个 machine 再 Start 仍成功（C# `TryAdd`：`machineId == cache.MachineId` → true）
        let r = st.node_start(&mk("", 39501)).await;
        assert!(r.success);
        assert_eq!(r.buffer_size, 3, "Start 的 BufferSize 固定 3");
        assert_eq!(r.message, "port 【39501】 add success");
        assert!(st.proxy.is_listening(39501), "Start 后应真起 TCP 监听");
        let r = st.node_start(&mk("", 39501)).await;
        assert!(r.success, "同一 machineId 重新 Start 应成功");
        assert_eq!(r.message, "port 【39501】 add success");
        assert!(st.proxy.is_listening(39501), "Start 后应真起 TCP 监听");
        // 另一个 machine 60s 内抢不到 → `already exists`（注意：C# `TryAdd` 即使返回 false 也会改写归属）
        let mut other = mk("", 39501);
        other.machine_id = "C2".to_string();
        let r = st.node_start(&other).await;
        assert!(!r.success);
        assert_eq!(r.message, "port 【39501】 already exists");
        // 归属已被改写成 C2 → C1 的 4 参 `TryRemove` 摘不掉（C# 语义）
        let r = st.node_stop(&mk("", 39501)).await;
        assert_eq!(r.message, "port 【39501】 remove success");
        assert_eq!(st.inner.lock().unwrap().cahing.len(), 1, "C1 的 Stop 摘不掉 C2 的登记");
        // C2 自己 Stop 才行（BufferSize 0）
        let r = st.node_stop(&other).await;
        assert!(r.success);
        assert_eq!(r.buffer_size, 0);
        assert_eq!(r.message, "port 【39501】 remove success");
        assert!(!st.proxy.is_listening(39501), "Stop 后监听应已停");
        assert_eq!(st.inner.lock().unwrap().cahing.len(), 0);
        // 另一个 machine 现在可以占用
        let r = st.node_start(&other).await;
        assert!(r.success);
        // 域名：成功 / already exists / remove
        let r = st.node_start(&mk("a.example", 0)).await;
        assert_eq!(r.message, "domain 【a.example】 add success");
        // 同一个 machine 再登记 → `TryAdd` 返回 true → 仍 add success
        let r = st.node_start(&mk("a.example", 0)).await;
        assert!(r.success);
        assert_eq!(r.message, "domain 【a.example】 add success");
        // 别的 machine 抢 → domain 已存在
        let mut other_dom = mk("a.example", 0);
        other_dom.machine_id = "C9".to_string();
        let r = st.node_start(&other_dom).await;
        assert!(!r.success);
        assert_eq!(r.message, "domain 【a.example】 already exists");
        // 归属已变成 C9 → 用 C9 摘
        let r = st.node_stop(&other_dom).await;
        assert_eq!(r.message, "domain 【a.example】 remove success");
        // `"min/max"` 端口范围：逐个登记
        let r = st.node_start(&mk("39510/39512", 0)).await;
        assert!(r.success);
        {
            let g = st.inner.lock().unwrap();
            for p in 39510..=39512 {
                assert!(g.cahing.try_get_port(p).is_some(), "端口 {p} 应已登记（并起了监听）");
            }
        }
        let r = st.node_stop(&mk("39510/39512", 0)).await;
        assert!(r.success);
        {
            let g = st.inner.lock().unwrap();
            for p in 39510..=39512 {
                assert!(g.cahing.try_get_port(p).is_none(), "端口 {p} 应已摘掉");
            }
        }
        // `ValidatePort`：`Config.TunnelPorts` 默认 "1024-65535"
        let v = |port: i32| ReverseAddInfo {
            remote_port: port,
            ..Default::default()
        };
        assert_eq!(st.validate_start(&v(8080)), "", "区间内合法");
        assert_eq!(st.validate_start(&v(80)), "port out of range");
        assert_eq!(st.validate_start(&v(0)), "", "port<=0 视为合法（C# 同）");
    }

    /// Reverse **TCP 数据面**端到端（Rust↔Rust，无真主控/客户端）：
    /// 节点起监听 → 外来连接首包 `hello` → 经 Master 边发 `2353 ProxyForward`（id/端口/machine 正确）→
    /// 模拟客户端用 `snltty.Reverse` + id 回连 → 配对后 `hello` 先补发过去 → 双向透传（client→target 与 target→client）。
    #[tokio::test]
    async fn tcp_proxy_forwards_after_flag_pairing() {
        use rlinker_rt::messenger_conn::MessengerConn;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PORT: i32 = 39601;
        let node = ReverseMaster::new();
        node.set_host("127.0.0.1:18080");
        // 假 Master 边：duplex 一对；节点侧 conn 进 `node_conns`（server_id = 主控 node_id）
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (node_side_conn, _node_inbound) = MessengerConn::start(a);
        let (_master_conn, mut master_inbound) = MessengerConn::start(b);
        const MASTER_ID: &str = "MASTER-NODE-ID";
        node.inner.lock().unwrap().node_conns.insert(
            1,
            NodeConn {
                server_id: MASTER_ID.to_string(),
                manageable: true,
                addr: "127.0.0.1:5000".parse().unwrap(),
                conn: Some(node_side_conn),
            },
        );
        // 节点侧 Start（2348 内核）：登记端口 + 真起监听
        let add = ReverseAddInfo {
            domain: String::new(),
            remote_port: PORT,
            node_id: MASTER_ID.to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        let r = node.node_start(&add).await;
        assert!(r.success, "node_start 应成功（msg={}）", r.message);
        assert_eq!(r.message, format!("port 【{PORT}】 add success"));
        assert!(node.proxy.is_listening(PORT), "应真起 TCP 监听");

        // 1) 外来客户端连上节点监听端口，发首包 hello
        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
            .await
            .expect("应能连上节点监听端口");
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();

        // 2) 节点的 2353 ProxyForward 应出现在「主控」侧
        let req = tokio::time::timeout(std::time::Duration::from_secs(3), master_inbound.recv())
            .await
            .expect("3s 内应收到 2353")
            .expect("inbound 不应关闭");
        assert_eq!(req.wrap.messenger_id, rev::PROXY_FORWARD, "应是 2353 ProxyForward");
        let info = rlinker_core::reverse_signal::ReverseProxyInfo::deserialize(&req.wrap.payload)
            .unwrap()
            .expect("ReverseProxyInfo 应能解析");
        assert_eq!(info.machine_id, "M1");
        assert_eq!(info.node_id, MASTER_ID, "NodeId 是发起方（主控）的 node_id");
        assert_eq!(info.remote_port, PORT);
        assert_eq!(info.protocol_type, rlinker_core::reverse_signal::PROTOCOL_TYPE_TCP);
        assert_eq!(info.buffer_size, 3);
        assert!(info.id >= 65537, "id 从 NumberSpace(65537) 自增（实测 {}）", info.id);

        // 3) 模拟客户端回连：发 `snltty.Reverse` + id(LE)
        let mut back = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
            .await
            .unwrap();
        let mut flag = Vec::from(crate::reverse_proxy::FLAG);
        flag.extend_from_slice(&info.id.to_le_bytes());
        back.write_all(&flag).await.unwrap();
        back.flush().await.unwrap();

        // 4) 配对后：首包 hello 应先被补发到回连端
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), back.read(&mut buf))
            .await
            .expect("3s 内应收到补发的首包")
            .unwrap();
        assert_eq!(&buf[..n], b"hello", "首包应原样补发给回连端");

        // 5) 反向：回连端写 world → 原客户端应收到（双向泵）
        back.write_all(b"world").await.unwrap();
        back.flush().await.unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("3s 内应收到反向数据")
            .unwrap();
        assert_eq!(&buf[..n], b"world", "回连端 → 客户端 应透传");

        // 6) 正向：客户端再写 → 回连端应收到
        client.write_all(b"again").await.unwrap();
        client.flush().await.unwrap();
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), back.read(&mut buf))
            .await
            .expect("3s 内应收到正向数据")
            .unwrap();
        assert_eq!(&buf[..n], b"again", "客户端 → 回连端 应透传");

        // 7) Stop（2350 内核）：监听摘掉
        let r = node.node_stop(&add).await;
        assert_eq!(r.message, format!("port 【{PORT}】 remove success"));
        assert!(!node.proxy.is_listening(PORT), "Stop 后监听应已停");
    }

    /// Reverse **UDP 数据面**端到端（Rust↔Rust，无真主控/客户端）：
    /// 节点 UDP 监听（+ TCP 同端口）→ 客户端 UDP 包 `ping` → 2353 ProxyForward（ProtocolType=Udp、新 id）→
    /// 模拟客户端 UDP 回连（`snltty.Reverse` + id）→ 首包 `ping` 补发过去 →
    /// 回连端发 `pong` 客户端收到（双向映射）→ 客户端再发 `ping2` 回连端收到 → Stop 后监听全停。
    #[tokio::test]
    async fn udp_proxy_forwards_after_flag_pairing() {
        use rlinker_rt::messenger_conn::MessengerConn;
        use tokio::net::UdpSocket;

        const PORT: i32 = 39602;
        let node = ReverseMaster::new();
        node.set_host("127.0.0.1:18080");
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (node_side_conn, _node_inbound) = MessengerConn::start(a);
        let (_master_conn, mut master_inbound) = MessengerConn::start(b);
        const MASTER_ID: &str = "MASTER-NODE-ID";
        node.inner.lock().unwrap().node_conns.insert(
            1,
            NodeConn {
                server_id: MASTER_ID.to_string(),
                manageable: true,
                addr: "127.0.0.1:5000".parse().unwrap(),
                conn: Some(node_side_conn),
            },
        );
        let add = ReverseAddInfo {
            domain: String::new(),
            remote_port: PORT,
            node_id: MASTER_ID.to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        let r = node.node_start(&add).await;
        assert!(r.success, "node_start 应成功（msg={}）", r.message);
        assert!(node.proxy.is_listening(PORT), "TCP 监听应已起");
        assert!(node.proxy.is_listening_udp(PORT), "UDP 监听应已起（C# Start = StartTcp + StartUdp）");

        // 1) 「外部客户端」UDP 包
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_addr: std::net::SocketAddr = format!("127.0.0.1:{PORT}").parse().unwrap();
        client.send_to(b"ping", node_addr).await.unwrap();

        // 2) 节点应发 2353 ProxyForward（ProtocolType = Udp）
        let req = tokio::time::timeout(std::time::Duration::from_secs(3), master_inbound.recv())
            .await
            .expect("3s 内应收到 2353")
            .expect("inbound 不应关闭");
        assert_eq!(req.wrap.messenger_id, rev::PROXY_FORWARD);
        let info = rlinker_core::reverse_signal::ReverseProxyInfo::deserialize(&req.wrap.payload)
            .unwrap()
            .expect("ReverseProxyInfo 应能解析");
        assert_eq!(
            info.protocol_type,
            rlinker_core::reverse_signal::PROTOCOL_TYPE_UDP,
            "应标 Udp"
        );
        assert_eq!(info.remote_port, PORT);
        assert_eq!(info.machine_id, "M1");
        assert!(info.id >= 65537, "id 从 65537 起（实测 {}）", info.id);

        // 3) 模拟客户端 UDP 回连：flag + id
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut flag = Vec::from(crate::reverse_proxy::FLAG);
        flag.extend_from_slice(&info.id.to_le_bytes());
        back.send_to(&flag, node_addr).await.unwrap();

        // 4) 配对后：首包 ping 应补发给回连端
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), back.recv_from(&mut buf))
            .await
            .expect("3s 内应收到补发的首包 UDP 数据")
            .unwrap();
        assert_eq!(&buf[..n], b"ping", "首包应原样补发给回连端");

        // 5) 反向：回连端 → 节点 → 客户端
        back.send_to(b"pong", node_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), client.recv_from(&mut buf))
            .await
            .expect("3s 内客户端应收到 pong")
            .unwrap();
        assert_eq!(&buf[..n], b"pong", "回连端 → 客户端 应透传");

        // 6) 正向（已建映射）：客户端 → 节点 → 回连端
        client.send_to(b"ping2", node_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(3), back.recv_from(&mut buf))
            .await
            .expect("3s 内回连端应收到 ping2")
            .unwrap();
        assert_eq!(&buf[..n], b"ping2", "客户端 → 回连端 应透传");

        // 7) Stop：TCP 与 UDP 监听都停
        let r = node.node_stop(&add).await;
        assert_eq!(r.message, format!("port 【{PORT}】 remove success"));
        assert!(!node.proxy.is_listening(PORT), "Stop 后 TCP 监听应已停");
        assert!(!node.proxy.is_listening_udp(PORT), "Stop 后 UDP 监听应已停");
    }

    /// Reverse **HTTP Host 路由**端到端（C# `StartHttp` / `GetHost` / `WebConnect` / `Write404`）：
    /// web 监听到来请求 → `Host: a.example`：
    /// - `Config.Domain` 空 → 404 页 `Node domain not found`；
    /// - `Config.Domain = "example"` 且登记 `a` → 去掉后缀命中归属 → 2353 `ProxyForward` 带 `Domain="a"`；
    /// - 未知 host → 404 `Host to machine not found`；无 Host 头 → 404 `Http host not found`；
    /// - 首包不是 `GET / HTTP/` → 不写 404 直接关门。
    #[tokio::test]
    async fn http_host_routes_and_404s_like_csharp() {
        use rlinker_rt::messenger_conn::MessengerConn;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PORT: i32 = 39611;
        let node = ReverseMaster::new();
        node.set_host("127.0.0.1:18080");
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (node_side_conn, _node_inbound) = MessengerConn::start(a);
        let (_master_conn, mut master_inbound) = MessengerConn::start(b);
        const MASTER_ID: &str = "MASTER-NODE-ID";
        node.inner.lock().unwrap().node_conns.insert(
            1,
            NodeConn {
                server_id: MASTER_ID.to_string(),
                manageable: true,
                addr: "127.0.0.1:5000".parse().unwrap(),
                conn: Some(node_side_conn),
            },
        );

        // C# `UseReverseServer`：`Config.WebPort > 0` → `ReverseProxy.StartHttp(WebPort, 3)`
        node.start_http(PORT).await.expect("start_http 应成功");
        assert!(node.proxy.is_listening(PORT), "HTTP 监听应已起（C# tcpListens）");

        // 发一条请求、读回全部响应（写 404 或回连端关闭后读到 EOF）
        let ask = |req: &'static str| async move {
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
                .await
                .expect("应能连上 web 监听端口");
            c.write_all(req.as_bytes()).await.unwrap();
            c.flush().await.unwrap();
            let mut out = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                c.read_to_end(&mut out),
            )
            .await;
            String::from_utf8_lossy(&out).into_owned()
        };

        // 1) `Config.Domain` 空 → `Node domain not found`
        let resp = ask("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "404 页用 200（实测 {resp:?}）");
        assert!(resp.contains("Server: linker"), "应有 Server: linker 头");
        assert!(resp.contains("Node domain not found"), "Configure.Domain 空时文案（实测 {resp:?}）");
        // Content-Length 按 C# `f0f.Length`（UTF-16 码元数）算
        {
            let (head, body) = resp.split_once("\r\n\r\n").expect("应有头体分隔");
            let cl = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .expect("应有 Content-Length");
            let expect: usize = body.chars().map(|c| c.len_utf16()).sum();
            assert_eq!(cl, expect.to_string(), "Content-Length 应是 UTF-16 码元数（C# f0f.Length）");
        }

        // 2) 配好 `Config.Domain` + 登记域名（`AddHttp` 补 `.example`，归属表记原始 `a`）
        node.inner.lock().unwrap().domain = "example".to_string();
        let add = ReverseAddInfo {
            domain: "a".to_string(),
            remote_port: 0,
            node_id: MASTER_ID.to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        let r = node.node_start(&add).await;
        assert_eq!(r.message, "domain 【a】 add success");

        // 请求 `Host: a.example` → 去掉 `.example` 命中 `a` → 2353 ProxyForward（Domain="a"）
        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
                .await
                .unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").await.unwrap();
            c.flush().await.unwrap();
            let mut out = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                c.read_to_end(&mut out),
            )
            .await;
            String::from_utf8_lossy(&out).into_owned()
        });
        let req = tokio::time::timeout(std::time::Duration::from_secs(3), master_inbound.recv())
            .await
            .expect("3s 内应收到 2353")
            .expect("inbound 不应关闭");
        assert_eq!(req.wrap.messenger_id, rev::PROXY_FORWARD);
        let info = ReverseProxyInfo::deserialize(&req.wrap.payload)
            .unwrap()
            .expect("ReverseProxyInfo 应能解析");
        assert_eq!(info.domain, "a", "ProxyForward.Domain 是去掉 Config.Domain 后的那个");
        assert_eq!(info.remote_port, PORT, "RemotePort 是 web 监听端口");
        assert_eq!(info.buffer_size, 3);
        assert_eq!(info.machine_id, "M1");
        assert_eq!(info.node_id, MASTER_ID);
        assert_eq!(info.protocol_type, rlinker_core::reverse_signal::PROTOCOL_TYPE_TCP);
        // 客户端（回连）用 flag + id 回连，应收到首包（HTTP 请求）→ 回响应
        let mut back = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
            .await
            .unwrap();
        let mut flag = Vec::from(crate::reverse_proxy::FLAG);
        flag.extend_from_slice(&info.id.to_le_bytes());
        back.write_all(&flag).await.unwrap();
        back.flush().await.unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), back.read(&mut buf))
            .await
            .expect("3s 内应收到补发的首包")
            .unwrap();
        assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n", "首包应原样补发");
        back.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .await
            .unwrap();
        back.flush().await.unwrap();
        let resp = client.await.unwrap();
        assert!(resp.ends_with("hi"), "回连端响应应回到客户端（实测 {resp:?}）");
        drop(back);

        // 3) 未知 host → `Host to machine not found`（去掉 `.example` 后查不到）
        let resp = ask("GET / HTTP/1.1\r\nHost: zzz.example\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "应写 404 页（实测 {resp:?}）");
        assert!(resp.contains("Host to machine not found"), "未知 host 文案（实测 {resp:?}）");
        // 4) 没有 Host 头 → `Http host not found`
        let resp = ask("GET / HTTP/1.1\r\n\r\n").await;
        assert!(resp.contains("Http host not found"), "无 Host 文案（实测 {resp:?}）");
        // 5) 首包不是 `GET / HTTP/` → 不写 404 直接关门（读到 0 字节）
        let resp = ask("hello").await;
        assert!(resp.is_empty(), "非 HTTP 首包应直接关门（实测 {resp:?}）");

        // 6) Stop：web 监听摘掉
        node.stop_port(PORT);
        assert!(!node.proxy.is_listening(PORT), "stop 后监听应已停");
    }

    /// C# `SpeedLimit`（`linker.messenger.node\NodeTransfer.cs`）：令牌桶。
    /// `SetLimit(bytes)` → 桶 = limit、每 ms 补水 `limit/1000`；`TryLimit` 够就清 0、不够扣空桶；
    /// `TryLimitPacket` 不够返回 `false` 且不扣桶；桶封顶 `limit`。
    #[test]
    fn speed_limit_bucket_matches_csharp() {
        let mut l = SpeedLimit::new();
        assert!(!l.need_limit(), "limit=0 → 不限速");
        let mut n = 1234;
        assert!(l.try_limit(&mut n));
        assert_eq!(n, 1234, "不限速时不动 length");

        l.set_limit(8000); // 8KB/s → 每 ms 8 字节
        assert!(l.need_limit());
        let t0 = l.limit_ticks;
        // 桶满 8000 → 要 3000 全消耗
        let mut len = 3000;
        assert!(l.try_limit_at(t0, &mut len));
        assert_eq!(len, 0);
        assert_eq!(l.limit_bucket, 5000.0);
        // 100ms 后补水 800 → 5800，再要 3000 够
        let mut len = 3000;
        assert!(l.try_limit_at(t0 + 100, &mut len));
        assert_eq!(len, 0);
        assert_eq!(l.limit_bucket, 2800.0);
        // 要 5000 只够 2800 → 剩 2200、桶清 0（C# `length -= (int)limitBucket; limitBucket = 0`）
        let mut len = 5000;
        assert!(l.try_limit_at(t0 + 100, &mut len));
        assert_eq!(len, 2200);
        assert_eq!(l.limit_bucket, 0.0);
        // Packet 版：桶 0 → false 且不扣桶
        assert!(!l.try_limit_packet_at(t0 + 100, 100));
        assert_eq!(l.limit_bucket, 0.0);
        // 10ms 后补水 80 → 要 50 够（剩 30）
        assert!(l.try_limit_packet_at(t0 + 110, 50));
        assert_eq!(l.limit_bucket, 30.0);
        // 久等之后桶封顶在 limit（8000）
        let mut len = 0;
        assert!(l.try_limit_at(t0 + 1_000_000, &mut len));
        assert_eq!(l.limit_bucket, 8000.0, "桶封顶 limit");
    }

    /// 月份换算（C# `DateTime.Now.Month` 的 UTC 版）：1970-01-01→1、2020-02-29→2、2026-12-24→12。
    #[test]
    fn month_from_days_matches_calendar() {
        assert_eq!(month_from_days(0), 1, "1970-01-01");
        assert_eq!(month_from_days(18_321), 2, "2020-02-29");
        assert_eq!(month_from_days(20_811), 12, "2026-12-24");
    }

    /// 第 152 步：`current_month` 改为**本地月**（C# `DateTime.Now.Month`）。
    ///
    /// 日数基准（与 `month_from_days_matches_calendar` 的 20_811 = 2026-12-24 同源）：
    /// 2026-01-31 = 20_484、2026-02-01 = 20_485。
    #[test]
    fn month_of_utc_secs_uses_local_timezone_like_csharp() {
        const DAY_2026_01_31: i64 = 20_484;
        const DAY_2026_02_01: i64 = 20_485;
        assert_eq!(month_from_days(DAY_2026_01_31), 1, "基准日应为 1 月 31 日");
        assert_eq!(month_from_days(DAY_2026_02_01), 2, "基准日应为 2 月 1 日");

        // UTC `2026-01-31 20:00` → 东八区本地 `2026-02-01 04:00`：月 = 2（按 UTC 会得 1）
        let utc_20h: i64 = DAY_2026_01_31 * 86_400 + 20 * 3600;
        assert_eq!(month_of_utc_secs(utc_20h, 0), 1, "UTC 口径 → 1 月");
        assert_eq!(
            month_of_utc_secs(utc_20h, 8 * 3600),
            2,
            "东八区 → 本地已跨月（2 月），与 C# DateTime.Now.Month 同口径"
        );
        // UTC `2026-02-01 00:30` → 西五区本地 `2026-01-31 19:30`：月 = 1
        let utc_0030: i64 = DAY_2026_02_01 * 86_400 + 30 * 60;
        assert_eq!(month_of_utc_secs(utc_0030, 0), 2);
        assert_eq!(month_of_utc_secs(utc_0030, -5 * 3600), 1);
    }

    /// C# `NodeTransfer.AddTrafficCache` / `AddBytes` / `ResetNodeBytes`：
    /// flow_id 自增（首值 65538）、`Bandwidth < 0` 回落 `Config.Bandwidth`、`ceil(Bandwidth*1024*1024/8)` 字节/秒、
    /// `DataEachMonth == 0` 不计流量恒 true、否则累 `Sendt` 并返回 `DataRemain > 0`、
    /// 3s 结算把 `Sendt` 累减到 `DataRemain` 并按 `DataMonth` 跨月重置。
    #[test]
    fn traffic_cache_quota_matches_csharp() {
        let st = ReverseMaster::new();
        st.set_host("127.0.0.1:18080");
        // 默认 `Config.Bandwidth = 0` → 单条不限速；flow_id 从 65538 起
        let c1 = st.add_traffic_cache(false, 0.0, "10001", "g");
        assert_eq!(
            c1.lock().unwrap().flow_id,
            65538,
            "NumberSpace(65537).Increment() 首值 65538"
        );
        assert!(!c1.lock().unwrap().limit.need_limit(), "Bandwidth 0 → 不限速");
        // `Bandwidth < 0` → 取 `Config.Bandwidth`
        let c2 = st.add_traffic_cache(true, -1.0, "10002", "g");
        assert_eq!(
            c2.lock().unwrap().bandwidth,
            0.0,
            "负带宽回落 `Config.Bandwidth`（默认 0）"
        );
        // 8 Mbps → ceil(8 * 1024 * 1024 / 8) = 1048576 字节/秒
        let c3 = st.add_traffic_cache(false, 8.0, "10003", "g");
        {
            let c = c3.lock().unwrap();
            assert!(c.limit.need_limit());
            assert_eq!(c.limit.limit, 1_048_576);
            assert_eq!(c.limit.limit_token, 1_048_576.0 / 1000.0);
        }
        assert_eq!(st.inner.lock().unwrap().traffic.len(), 3);
        st.remove_traffic_cache(65538);
        assert_eq!(st.inner.lock().unwrap().traffic.len(), 2);

        // `DataEachMonth == 0`：不计流量、恒 true（但仍记节点总字节 → `BandwidthRatio` 用）
        assert!(st.add_bytes(&c3, 500));
        assert_eq!(c3.lock().unwrap().sendt, 0, "没配月配额不计 Sendt");
        assert_eq!(st.inner.lock().unwrap().bytes, 500);

        // 配了月配额：累 `Sendt`，返回 `DataRemain > 0`
        {
            let mut g = st.inner.lock().unwrap();
            g.data_each_month = 100;
            g.data_remain = 1000;
        }
        assert!(st.add_bytes(&c3, 600));
        assert_eq!(c3.lock().unwrap().sendt, 600);
        assert!(st.add_bytes(&c3, 400), "remain 还没结算（仍 1000）→ true");
        {
            let mut g = st.inner.lock().unwrap();
            g.data_remain = 0;
        }
        assert!(!st.add_bytes(&c3, 1), "DataRemain 0 → false（数据面停止转发）");
        // 3s 结算：`Sendt` 1001 → `DataRemain` 0 → 0；`Sendt` 清零；跨月重置
        st.reset_node_bytes(99);
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.data_month, 99, "DataMonth != 当前月 → 记下当前月");
            assert_eq!(
                g.data_remain,
                100 * 1024 * 1024 * 1024,
                "跨月 → DataRemain = DataEachMonth * 1024^3"
            );
            assert_eq!(c3.lock().unwrap().sendt, 0, "结算后 Sendt 清零");
        }
        // 同一个月再结算：不再重置（remain 减掉本轮 Sendt）
        assert!(st.add_bytes(&c3, 7));
        st.reset_node_bytes(99);
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.data_remain, 100 * 1024 * 1024 * 1024 - 7);
        }
        // 没配月配额时 `ResetNodeBytes` 直接 return（不重置月份）
        {
            let mut g = st.inner.lock().unwrap();
            g.data_each_month = 0;
            g.data_month = 7;
            g.data_remain = 123;
        }
        st.reset_node_bytes(99);
        {
            let g = st.inner.lock().unwrap();
            assert_eq!(g.data_month, 7, "DataEachMonth == 0 直接 return（C# 同）");
            assert_eq!(g.data_remain, 123);
        }
    }

    /// C# `ReportTask` 的两个比值：`ConnectionsRatio = connectionNum`；
    /// `BandwidthRatio = Math.Round((bytes - lastBytes) * 8 / 1024.0 / 1024.0 / 5, 2)`（银行家舍入），
    /// 算完推进 `lastBytes`。
    #[test]
    fn report_ratios_match_csharp() {
        let st = ReverseMaster::new();
        let mut g = st.inner.lock().unwrap();
        g.connection_num = 3;
        g.bytes = 5 * 1024 * 1024; // 5MiB → diff = 40Mbit → /5s = 8
        assert_eq!(take_ratios(&mut g), (3, 8.0));
        assert_eq!(g.last_bytes, g.bytes, "lastBytes 已推进");
        assert_eq!(take_ratios(&mut g), (3, 0.0), "没增量 → 0");
        // 银行家舍入：81920 字节 → diff 0.625Mbit → /5 = 0.125 → Math.Round(0.125, 2) = 0.12
        g.bytes += 81920;
        assert_eq!(take_ratios(&mut g).1, 0.12, "C# Math.Round 是银行家舍入");
    }

    /// 配额用尽后的数据面（C# `CopyToAsync`：`AddBytes(...) == false` → `break` → 连接收尾）：
    /// 首包（进入泵之前就 Send 掉的那块）照发；之后读到的新数据因 `DataRemain == 0` 不再转发、连接关掉。
    #[tokio::test]
    async fn tcp_proxy_stops_forwarding_when_quota_exhausted() {
        use rlinker_rt::messenger_conn::MessengerConn;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PORT: i32 = 39612;
        let node = ReverseMaster::new();
        node.set_host("127.0.0.1:18080");
        {
            let mut g = node.inner.lock().unwrap();
            g.data_each_month = 1;
            g.data_remain = 0; // 配额已用尽
        }
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (node_side_conn, _node_inbound) = MessengerConn::start(a);
        let (_master_conn, mut master_inbound) = MessengerConn::start(b);
        const MASTER_ID: &str = "MASTER-NODE-ID";
        node.inner.lock().unwrap().node_conns.insert(
            1,
            NodeConn {
                server_id: MASTER_ID.to_string(),
                manageable: true,
                addr: "127.0.0.1:5000".parse().unwrap(),
                conn: Some(node_side_conn),
            },
        );
        let add = ReverseAddInfo {
            domain: String::new(),
            remote_port: PORT,
            node_id: MASTER_ID.to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        assert!(node.node_start(&add).await.success);
        assert_eq!(
            node.inner.lock().unwrap().traffic.len(),
            1,
            "start_port 应建一条流量缓存（C# AddTrafficCache）"
        );

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let req = tokio::time::timeout(std::time::Duration::from_secs(3), master_inbound.recv())
            .await
            .expect("3s 内应收到 2353")
            .expect("inbound 不应关闭");
        let info = ReverseProxyInfo::deserialize(&req.wrap.payload)
            .unwrap()
            .expect("ReverseProxyInfo 应能解析");
        let mut back = tokio::net::TcpStream::connect(("127.0.0.1", PORT as u16))
            .await
            .unwrap();
        let mut flag = Vec::from(crate::reverse_proxy::FLAG);
        flag.extend_from_slice(&info.id.to_le_bytes());
        back.write_all(&flag).await.unwrap();
        back.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), back.read(&mut buf))
            .await
            .expect("3s 内应收到补发的首包")
            .unwrap();
        assert_eq!(&buf[..n], b"hello", "首包照发（C# 在 CopyToAsync 之前 SendAsync）");

        // 配额用尽：后续数据到不了回连端，连接被收掉（`AddBytes == false` → break）
        client.write_all(b"again").await.unwrap();
        client.flush().await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), back.read(&mut buf)).await;
        let got_n = match got {
            Ok(Ok(k)) => k,
            Ok(Err(_)) => 0,
            Err(_) => usize::MAX,
        };
        assert_eq!(got_n, 0, "配额耗尽后不应再转发（读到 {got_n} 字节）");

        // 监听摘掉后流量缓存也摘掉（C# `StopTcp` → `RemoveTrafficCache`）
        let r = node.node_stop(&add).await;
        assert_eq!(r.message, format!("port 【{PORT}】 remove success"));
        assert!(
            node.inner.lock().unwrap().traffic.is_empty(),
            "stop 后流量缓存应已摘（C# StopTcp 摘 RemoveTrafficCache）"
        );
    }
}
