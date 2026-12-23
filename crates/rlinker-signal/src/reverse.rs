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
    reverse_messenger_ids as rev, ReverseServerNodeReportInfo, ReverseServerNodeStoreInfo,
};
use rlinker_core::tunnel_signal::IpEndPoint;
use rlinker_rt::messenger_conn::MessengerConn;

use crate::control::{
    parse_deny_cidr, rand_u32, tick_ms, unescape_share_key, NodeConn, NodeEdge, NODE_VERSION,
};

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
}

impl Default for ReverseMaster {
    fn default() -> Self {
        Self::new()
    }
}

impl ReverseMaster {
    pub fn new() -> Self {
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
    }

    /// C# `ReverseServerNodeReportTransfer.GetNodes(super, userid, machineId)`（`2328 Nodes`）：
    /// 过滤 `super || (now - LastTicks < 15000)` → `super || (Public && 白名单命中)`（白名单表未移植 → 恒空）；
    /// 排序 `LastTicks` 降 → `BandwidthRatio` 升 → `BandwidthEach`/`Bandwidth`/`DataEachMonth`/`DataRemain` 各降
    /// （`0` 当最大值）；输出前清 `ShareKey`/`MasterKey`，`LastTicks = |now - LastTicks|`。
    pub fn get_nodes(&self, is_super: bool) -> Vec<ReverseServerNodeStoreInfo> {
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
        let g = self.inner.lock().unwrap();
        // C# `ReverseServerWhiteListStore.GetNodes(userid, machineId)`：本项目未移植 → 空表
        let whitelist: Vec<String> = Vec::new();
        let mut list: Vec<ReverseServerNodeStoreInfo> = g
            .nodes
            .values()
            .filter(|c| is_super || now - c.last_ticks < 15000)
            .filter(|c| is_super || (c.public && whitelist.contains(&c.node_id)))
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
            let g = self.inner.lock().unwrap();
            if g.node_conns.is_empty() {
                return;
            }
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
                connections_ratio: 0,
                bandwidth_ratio: 0.0,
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
    /// （`0` 当最大值）；清 `ShareKey`/`MasterKey`；`LastTicks = |now - LastTicks|`；非 super 恒空（白名单表恒空）。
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
        assert!(st.get_nodes(false).is_empty(), "非 super 恒空（白名单表恒空）");
        let all = st.get_nodes(true);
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
        let ids: Vec<String> = st.get_nodes(true).into_iter().map(|n| n.node_id).collect();
        assert_eq!(ids, vec!["Y", "X"], "LastTicks 同 → BandwidthRatio 升序");
        // BandwidthRatio 同 → BandwidthEach=0 当最大值 → 降序排前
        with_nodes(
            &st,
            vec![
                mk("P", now - 1000, 0.5, 10, 10, true),
                mk("Q", now - 1000, 0.5, 0, 10, true),
            ],
        );
        let ids: Vec<String> = st.get_nodes(true).into_iter().map(|n| n.node_id).collect();
        assert_eq!(ids, vec!["Q", "P"], "BandwidthEach=0 当最大值 → 降序排前");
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
}
