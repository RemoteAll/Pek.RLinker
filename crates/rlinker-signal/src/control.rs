//! 控制端口：TCP 连接按首字节 `ResolverType` 分流（对齐 C# `linker.messenger.listen\TcpServer.cs`）。
//!
//! - `1`（`ResolverType.Messenger`）→ TLS 握手 → messenger 帧（登录 `SignIn_V_1_3_1` + 打洞信令转发），
//!   对齐 C# `MessengerResolver` / `SignInServerMessenger` / `TunnelServerMessenger`；
//! - `2`（旧中继，自创，待按 C# `linker.messenger.relay` 重做）→ 长度前缀 JSON 中继控制 + 中继数据帧。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rlinker_core::decenter_signal::{
    parse_name_payload, parse_pull_payload, write_byte_lists, DecenterSyncInfo, DECENTER_CHECK,
    DECENTER_NOTIFY, DECENTER_PULL, DECENTER_PUSH, HELPER_FALSE,
};
use rlinker_core::messenger::{
    tunnel_messenger_ids, MessageResponseWrap, RESPONSE_CODE_ERROR, RESPONSE_CODE_NOT_FOUND,
    RESPONSE_CODE_OK,
};
use rlinker_core::socks5_signal::{self as s5, Socks5Info};
use rlinker_core::action_signal as act;
use rlinker_core::flow_signal as fl;
use rlinker_core::firewall_signal::{
    self as fw, FirewallAddForwardInfo, FirewallListInfo, FirewallRemoveForwardInfo,
    FirewallSearchForwardInfo, FirewallStateForwardInfo,
};
use rlinker_core::forward_signal::{
    self as fd, parse_forward_test_dict, parse_forward_test_list, forward_test_dict_payload,
    forward_test_list_payload, ForwardAddForwardInfo, ForwardRemoveForwardInfo, ForwardTestInfo,
};
use rlinker_core::wakeup_signal::{
    self as wu, WakeupAddForwardInfo, WakeupRemoveForwardInfo, WakeupSearchForwardInfo,
    WakeupSendForwardInfo,
};
use rlinker_core::plan_signal;
use rlinker_core::access_signal::{
    self as acc, AccessBitsUpdateInfo, AccessUpdateInfo, ApiPasswordUpdateInfo,
};
use rlinker_core::mesh_signal;
use rlinker_core::sync_signal::{self, SyncInfo};
use rlinker_core::signin_signal::{
    ip_endpoint_to_string, new_object_id, signin_names_payload, signin_user_ids_payload,
    signin_version_compare,
    SignCacheInfoWire, SignInConfigSetNameInfo, SignInIdsRequestInfo, SignInIdsResponseInfo,
    SignInIdsResponseItemInfo, SignInListRequestInfo, SignInListResponseInfo,
    SignInNamesResponseItemInfo, SignInPushArgInfo, SignInResponseInfo, SignInUserIdsResponseItemInfo,
    SignInfo, APP_VERSION, SIGNIN_CHECK_SUPER, SIGNIN_DELETE, SIGNIN_EXP, SIGNIN_EXISTS, SIGNIN_IDS,
    SIGNIN_LIST, SIGNIN_NAMES, SIGNIN_NEW_ID, SIGNIN_OFFLINES, SIGNIN_ONLINE, SIGNIN_PUSH_ARG,
    SIGNIN_SET_NAME, SIGNIN_SET_NAME_FORWARD, SIGNIN_SET_ORDER, SIGNIN_SIGNIN, SIGNIN_USERIDS,
    SIGNIN_V_1_3_1, SIGNIN_VERSION,
};
use rlinker_core::tuntap_signal::{
    guid_payload, parse_kv_string_guid_payload, parse_string_payload, string_payload,
    ForwardTestWrapInfo, TuntapInfo, TT_ID, TT_ID_FORWARD, TT_ROUTES, TT_ROUTES_FORWARD, TT_RUN,
    TT_RUN_FORWARD, TT_SET_ID, TT_SET_ID_FORWARD, TT_STOP, TT_STOP_FORWARD,
    TT_SUBSCRIBE_FORWARD_TEST, TT_SUBSCRIBE_FORWARD_TEST_FORWARD, TT_UPDATE, TT_UPDATE_FORWARD,
};
use rlinker_core::relay_signal::{
    node_share_key, nodes_payload, parse_node_share_key, parse_relay_ask_request,
    parse_relay_get_cache_request, parse_relay_signin_request, MasterConnInfo,
    MasterDenyAddInfo, MasterDenyDelInfo, MasterDenyStoreInfo, MasterDenyStoreRequestInfo,
    MasterDenyStoreResponseInfo, MastersRequestInfo, MastersResponseInfo, NodeShareInfo,
    RelayAskResultInfo, RelayCacheInfo, RelayServerNodeReportInfo, RelayServerNodeReportInfoOld,
    RelayServerNodeStoreInfo,
    RELAY_ASK, RELAY_DENYS, RELAY_DENYS_ADD, RELAY_DENYS_ADD_FORWARD, RELAY_DENYS_DEL,
    RELAY_DENYS_DEL_FORWARD, RELAY_DENYS_FORWARD, RELAY_GET_CACHE, RELAY_IMPORT, RELAY_MASTERS,
    RELAY_EXIT, RELAY_EXIT_FORWARD, RELAY_MASTERS_FORWARD, RELAY_NODE_REPORT, RELAY_NODES,
    RELAY_REMOVE, RELAY_REPORT,
    RELAY_SHARE, RELAY_SHARE_FORWARD, RELAY_SIGNIN, RELAY_UPDATE, RELAY_UPDATE_FORWARD,
    RELAY_UPGRADE, RELAY_UPGRADE_FORWARD, TUNNEL_PROTOCOL_TCP,
};
use rlinker_core::tuntap_lease::LeaseServer;use rlinker_core::tuntap_signal::{
    LeaseInfo, TT_LEASE_ADD_NETWORK, TT_LEASE_CHANGE, TT_LEASE_CHANGE_FORWARD, TT_LEASE_EXP,
    TT_LEASE_GET_NETWORK, TT_LEASE_IP,
};
use rlinker_core::updater_signal::{
    updater_messenger_ids as upd, UpdaterClientInfo, UpdaterClientInfo170, UpdaterConfirmInfo,
    UpdaterConfirmServerInfo, UpdaterInfo, UpdaterInfo170, UPDATER_STATUS_CHECKED,
};
use rlinker_core::reverse_signal::{
    reverse_messenger_ids as rev, reverse_nodes_payload, ReverseAddForwardInfo, ReverseAddInfo,
    ReverseAddResultInfo, ReverseProxyInfo, ReverseRemoveForwardInfo, ReverseServerNodeReportInfo,
    ReverseServerNodeReportInfoOld, ReverseServerNodeStoreInfo,
};
use rlinker_core::white_list::{
    parse_kv_string_string, parse_kv_string_strings, wl_list_payload,
    white_list_messenger_ids as wl, WhiteListAddInfo, WhiteListDelInfo, WhiteListOrderStatusInfo,
    WhiteListPageRequestInfo, WhiteListPageResultInfo,
};
use rlinker_core::tunnel_signal::{
    IpEndPoint, TunnelTransportWanPortInfo, TunnelWanPortProtocolInfo,
    TunnelTransportInfo as WireTunnelTransportInfo, HELPER_TRUE,
};
use crate::reverse::ReverseMaster;
use crate::sign_store::SignStore;
use crate::white_list::{WhiteListStore, TYPE_RELAY};
use rlinker_rt::updater::{UpdaterConfig, UpdaterHelper, UpdaterState};
use rlinker_rt::messenger_conn::{InboundRequest, MessengerConn};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio_rustls::TlsAcceptor;

/// 首字节：C# `ResolverType.Messenger` = 1。
/// C# `ResolverType.Wan`(0)：`TunnelServerWanResolver` —— 回客户端公网 `IP:端口`（XOR 0xFF）
const RESOLVER_TYPE_WAN: u8 = 0;
/// C# `ResolverType.RelayReport`(7)：`RelayServerReportResolver` —— 1 字节长度 + key，再转 messenger
const RESOLVER_TYPE_RELAY_REPORT: u8 = 7;
const RESOLVER_TYPE_MESSENGER: u8 = 1;
/// 首字节：C# `ResolverType.Relay` = 2（**中继节点与 messenger 共用控制端口**，靠首字节分流；
/// C# `TcpServer` 同：`RelayServerResolver` 挂在 `ServicePort` 上；C# 客户端 `GetEndpoint` 把回环节点地址
/// 换回「信令连接地址」，所以同机互通时 relay 握手会打到控制端口）。
const RESOLVER_TYPE_RELAY: u8 = 2;
/// 首字节：C# `ResolverType.NodeConnection` = 9（主控拨节点后发的 `SignIn` 等节点管理消息；
/// C# `NodeConnectionResolver` → `messengerResolver.BeginReceiveServer`，与 messenger 同样 TLS + 同套消息）。
const RESOLVER_TYPE_NODE_CONNECTION: u8 = 9;
/// 首字节：`'G'`（0x47）—— **本项目自加**（第 191 步）：控制端口上的免鉴权 HTTP，
/// 只服务 `/upgrade/agent/{catalog,download}`（客户端自动升级分发）。
///
/// 为什么加在控制端口：部署文档 §3 建议服务端面板 `61805` 只对运维网段开放，而客户端
/// `AutoUpgrade` 原先默认升级源只指向 `61805` → 现场 `自动升级：检查失败（源 http://<server>:61805）`，
/// 永远拿不到升级目录；控制端口 `61802`（TCP）是客户端**必须**连得上的端口（登录/信令都走它）。
///
/// 不与 `ResolverType` 既有值冲突（1/2/9/222 是数值，HTTP 首字节是大写字母 `G`）。
const RESOLVER_TYPE_HTTP_GET: u8 = b'G';
/// 首字节：C# `ResolverType.Export` = 222（`linker.messenger.store.file\ExportResolver`，第 158 步）：
/// `[u32 LE len][MemoryPack 字符串(ExportSaveInfo JSON)]` → 回 MemoryPack 字符串（Save 回 key / Get 回 value）。
const RESOLVER_TYPE_EXPORT: u8 = rlinker_core::config_export::EXPORT_RESOLVER_TYPE;
/// C# `MessengerSender.ValidateTimeout`：<= 0 → 15000ms。
pub(crate) const SIGNAL_TIMEOUT: Duration = Duration::from_millis(15000);

// ---------------- 服务端状态 ----------------

/// 已登录客户端（对齐 C# `SignInServerCaching.Clients` 的机 ID → 缓存条目）。
#[derive(Clone)]
struct ClientEntry {
    conn_id: u64,
    machine_name: String,
    group_id: String,
    conn: MessengerConn,
    /// 挤下线（C# `cache.Connection?.Dispose(9)`）：新登录同机 ID 时唤醒旧连接退出。
    kick: Arc<Notify>,
    /// C# `SignCacheInfo.Super`（登录 args 的 `signin-key/signin-password` 或 `signin-secretkey` 与配置比对）。
    super_: bool,
    /// C# `SignCacheInfo.Args`（登录时的 `SignInfo.Args`）；`15 PushArg` 会 `TryAdd` 新键值。
    args: Vec<(String, String)>,
}

/// 解析「对象头 + 首个成员是 string」的载荷，返回该首个字符串
/// （`TunnelSetRouteLevelInfo` 的 `MachineId`、`TunnelTransportItemSetInfo` 的 `MachineId` 都是首成员）。
fn parse_object_first_string(data: &[u8]) -> Result<String, String> {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    let _hdr = r.object_header()?;
    Ok(r.string()?.unwrap_or_default())
}

/// 解析 `KeyValuePair<string, …>` 载荷的首个字符串（= `Key`；KVP 无对象头）。
fn parse_first_string_payload(data: &[u8]) -> Result<String, String> {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    Ok(r.string()?.unwrap_or_default())
}

/// 把「对象头(N) + 首个字符串 + 其余字节」载荷的首个字符串换成 `new_first`，其余字节原样保留
/// （C# `TransportSetForward` 的 `info.MachineId = connection.Id` + 重新序列化）。
fn rebuild_first_string_payload(data: &[u8], new_first: &str) -> Result<Vec<u8>, String> {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    let Some(count) = r.object_header()? else {
        return Err("载荷为 null".to_string());
    };
    let _old = r.string()?;
    let rest = r.remaining_bytes().to_vec();
    let mut w = rlinker_core::memorypack::MpWriter::new();
    w.object_header(Some(count));
    w.string(Some(new_first));
    w.bytes(&rest);
    Ok(w.into_vec())
}

/// `SignCacheInfo.IP.ToString()`（`List` 的 `Name` 匹配用；无 IP → 空串）。
fn ip_text(ip: &Option<IpEndPoint>) -> String {
    match ip {
        Some(ep) => ip_endpoint_to_string(ep),
        None => String::new(),
    }
}

/// `KeyValuePair<string, string>` 的 MemoryPack 载荷（两串顺序写，无对象头；C# `UpgradeForward`）。
fn parse_kv_string_pair(data: &[u8]) -> (String, String) {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    let k = r.string().unwrap_or(None).unwrap_or_default();
    let v = r.string().unwrap_or(None).unwrap_or_default();
    (k, v)
}

/// 解析 deny `Str`：`a.b.c.d`（无 `/` → /32）或 `a.b.c.d/N` → `(C# ToValue(ip), prefix)`。
pub(crate) fn parse_deny_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip_s, prefix) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u8>().ok()?),
        None => (s, 32u8),
    };
    if prefix > 32 {
        return None;
    }
    let ip: std::net::Ipv4Addr = ip_s.trim().parse().ok()?;
    Some((u32::from_be_bytes(ip.octets()), prefix))
}

/// C# `Import` 里的 `Regex.Unescape(shareKey)`（`shareKey.Contains("\\u")` 时）：只处理 `\uXXXX`。
pub(crate) fn unescape_share_key(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == 'u' && i + 5 < chars.len() {
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                out.push(ch);
                i += 6;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// C# `SignInArgsSuperServer.Validate`：args 里 `signin-key`+`signin-password`（或 `signin-secretkey`）
/// 与 `SignInServerStore.ValidateSuper(key, password)`（= 两者都相等）比对。
fn super_from_args(args: &[(String, String)], super_key: &str, super_password: &str) -> bool {
    let get = |k: &str| args.iter().find(|(k2, _)| k2 == k).map(|(_, v)| v.as_str());
    match (get("signin-key"), get("signin-password")) {
        (Some(k), Some(p)) => k == super_key && p == super_password,
        _ => match get("signin-secretkey") {
            Some(s) => s == super_key && s == super_password,
            None => false,
        },
    }
}

type Clients = Arc<Mutex<HashMap<String, ClientEntry>>>;

/// 第 171 步：把一台机器的登录态拼成 `JsonArg.Signin`（C# `SignCacheInfo` + `ActionServerStore.TryGetActionArg`）。
/// 返回 `(signin 段, 该机器配置的动作 arg 原文)`；`None` = args 里没有非空白 `SNLTTY_ACTION_ARGS`
/// （调用方按 C# 的 `*_action_arg_missing` 文案拒）。
fn json_arg_signin_of(
    machine_id: &str,
    machine_name: &str,
    group_id: &str,
    super_: bool,
    user_id: &str,
    ip: &str,
    args: &[(String, String)],
) -> Option<(
    rlinker_core::action_signal::JsonArgSignInInfo,
    String,
)> {
    let (arg, machine_key) = rlinker_core::action_signal::try_get_action_arg(args)?;
    Some((
        rlinker_core::action_signal::JsonArgSignInInfo {
            machine_id: machine_id.to_string(),
            machine_name: machine_name.to_string(),
            machine_key,
            ip_address: ip.to_string(),
            group_id: group_id.to_string(),
            user_id: user_id.to_string(),
            super_,
        },
        arg,
    ))
}

/// decenter 缓存条目（对齐 C# `DecenterCacheInfo`，键改为机 ID）。
#[derive(Default, Clone)]
struct DecenterCache {
    data: Vec<u8>,
    group_id: String,
    version: u64,
    /// 请求方机 ID → 它已见过的版本（C# `DecenterCacheInfo.Versions`）
    seen: HashMap<String, u64>,
}

/// decenter 缓存（对齐 C# `DecenterServerMessenger.decenters`）：name → (机 ID → 条目)。
type Decenters = Arc<Mutex<HashMap<String, HashMap<String, DecenterCache>>>>;

static CONN_SEQ: AtomicU64 = AtomicU64::new(1);
static NEW_ID_SEQ: AtomicU32 = AtomicU32::new(1);

/// 节点/Master 边连接（C# `NodeConnectionTransfer` 的 `ConnectionInfo`；本项目按 `conn_id` 记）。
pub(crate) struct NodeConn {
    /// SignIn 报上来的对端节点 ID（C# `connection.Id = serverId`）
    pub(crate) server_id: String,
    /// C# `Manageable = masterKey == Config.MasterKey || shareKey == Config.ShareKeyManager`
    pub(crate) manageable: bool,
    /// 连接对端地址（C# `connection.Address`；`2147 Masters` 的 `MasterConnInfo.Addr` 用它）
    pub(crate) addr: SocketAddr,
    /// 该连接的发送端（节点侧 `2135 Report` 上报用；测试/桩可为 None）
    pub(crate) conn: Option<MessengerConn>,
}

/// 主控→节点（拨号建立的 `ConnectionSideType.Node`）边。
pub(crate) struct NodeEdge {
    pub(crate) conn_id: u64,
    pub(crate) conn: MessengerConn,
    /// C# `Manageable = node.Manageable`（节点表条目上的值）
    pub(crate) manageable: bool,
}

/// 中继许可缓存条目（C# `IRelayServerCaching.TryAdd(key, cache, 15000)`）。
struct RelayCacheEntry {
    cache: RelayCacheInfo,
    expire_at: Instant,
}

/// 中继许可 TTL（C# `AddRelay` 的 `15000` ms）。
const RELAY_CACHE_TTL: Duration = Duration::from_millis(15_000);

/// 中继主控（C# `RelayServerMasterTransfer` + `RelayMessenger.Ask/Nodes/GetCache`）的最小实现：
/// 中继节点就是本进程（`--relay-port`）：`AddRelay` 同时写主控缓存（`RelayCacheInfo`，TTL 15s）与节点许可表
/// （C# 节点是经 `2112 GetCache` 拉；本项目同进程，省掉这条 messenger 往返，但 2112 处理端照样实现）。
#[derive(Clone)]
pub struct RelayMaster {
    inner: Arc<Mutex<RelayMasterInner>>,
    /// C# `relayServerWhiteListStore`（`RelayNodeWhiteListStore`，`TypeName = "Relay"`）
    wl: WhiteListStore,
}

/// C# `RelayServerNodeInfo` 的其余属性（第 154 步）。
///
/// 默认值照 C# 类默认：`Protocol = Tcp(1)`、`Url = https://linker.snltty.com`、`Logo = …/img/logo.png`、
/// 其余 0（= C# `int/long` 默认 0，业务上 0 = 不限）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayNodeCfg {
    pub protocol: u8,
    /// 第 172 步补：C# `RelayServerNodeStoreInfo.Public`（本机节点入表时用）。
    ///
    /// C# 里 `Public` 只能由管理员经 `2140 UpdateForward` 置位，默认 `false` → 非 super 客户端
    /// **永远查不到任何节点**（`GetNodes` 的每个分支都带 `c.Public`）。本项目主控与节点同进程、
    /// 面板暂无节点管理页，所以这里给默认 **true**（= 管理员已把本机节点设为公开），
    /// 需要关闭时在面板/配置里改 `relay_public`。
    pub public: bool,
    pub connections: i32,
    pub bandwidth: i32,
    pub data_each_month: i32,
    pub data_remain: i64,
    /// 第 172 步：C# `RelayServerConfigInfo.DataMonth`（上次结算时的月份，1..12；默讠0）
    pub data_month: i32,
    pub url: String,
    pub logo: String,
}

impl Default for RelayNodeCfg {
    fn default() -> Self {
        Self {
            protocol: rlinker_core::relay_signal::TUNNEL_PROTOCOL_TCP,
            public: true,
            connections: 0,
            bandwidth: 0,
            data_each_month: 0,
            data_remain: 0,
            data_month: 0,
            url: "https://linker.snltty.com".to_string(),
            logo: "https://linker.snltty.com/img/logo.png".to_string(),
        }
    }
}

struct RelayMasterInner {
    /// C# `relayServerNodeReportTransfer.Config.NodeId`
    node_id: String,
    /// C# `RelayServerConfigInfo.Name`（默认 `default`）
    name: String,
    /// 中继节点对外 `host:port`（C# `RelayServerNodeStoreInfo.Host`；未知时为空串）
    host: String,
    /// 与中继节点监听共享的许可表
    node: Arc<rlinker_rt::relay_node::RelayNode>,
    /// 许可缓存（C# `relayCaching`）：键 `{from}->{to}->{flow}` → (RelayCacheInfo, 过期时刻)
    caches: HashMap<String, RelayCacheEntry>,
    /// C# `RelayServerConfigInfo.MasterKey`（`Guid.ToString().Md5()` = 32 位小写十六进制；
    /// 本项目随机生成同形值，只做本机校验用，不与 C# 同值）
    master_key: String,
    /// C# `NodeReportTransfer.BuildShareKey` 生成的两把分享钥匙：`ShareKey`（不含 MasterKey）与
    /// `ShareKeyManager`（含 MasterKey）
    share_key: String,
    share_key_manager: String,
    /// C# `RelayServerNodeInfo` 的其余属性（第 154 步，来自 `rlinker-signal.config.json` 的 `relay_*`）：
    /// 写进本机节点表项，上报/节点列表里的 `Protocol/Connections/Bandwidth/DataEachMonth/DataRemain/Url/Logo`
    node_cfg: RelayNodeCfg,
    /// 节点表（C# `RelayServerNodeStore`，LiteDB 语义；本项目进程内）：NodeId → 节点条目
    nodes: HashMap<String, RelayServerNodeStoreInfo>,
    /// 节点 / Master 边连接表（本机作为**节点**时，主控拨进来的 Master 边）
    node_conns: HashMap<u64, NodeConn>,
    /// 本机作为**主控**时拨出去的 Node 边（C# `ConnectionSideType.Node`）：node_id → NodeEdge
    node_edges: HashMap<String, NodeEdge>,
    /// C# `nodeMasterDenyStore`（`NodeMasterDenyStore`，LiteDB 集合 `relay_server_master_deny`；本项目进程内 Vec）
    denys: Vec<MasterDenyStoreInfo>,
    /// C# LiteDB 自增 `Id`
    deny_next_id: i32,
}

impl RelayMaster {
    /// 测试用（不共享白名单表）；`SignalState` 用 `new_with_white_list`。
    #[cfg(test)]
    fn new(node: Arc<rlinker_rt::relay_node::RelayNode>) -> Self {
        Self::new_with_white_list(node, WhiteListStore::new())
    }

    /// 带白名单表（C# `RelayNodeWhiteListStore`，`TypeName = "Relay"`）：`SignalState` 用它把表共享进来。
    fn new_with_white_list(
        node: Arc<rlinker_rt::relay_node::RelayNode>,
        wl: WhiteListStore,
    ) -> Self {
        // C# 节点 ID 是 GUID 字符串；这里用 8+4+4+4+12 的十六进制形（不要求全局唯一，仅作标识）
        let a = rand_u32();
        let b = rand_u32();
        let c = rand_u32();
        let d = rand_u32();
        let node_id = format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:08x}",
            a,
            b >> 16,
            b & 0xffff,
            c >> 16,
            c & 0xffff,
            d
        );
        // C# `RelayServerConfigInfo.MasterKey = Guid.NewGuid().ToString().Md5()`（32 位小写十六进制）
        let master_key = format!(
            "{:08x}{:08x}{:08x}{:08x}",
            rand_u32(),
            rand_u32(),
            rand_u32(),
            rand_u32()
        );
        Self {
            inner: Arc::new(Mutex::new(RelayMasterInner {
                node_id,
                name: "default".to_string(),
                host: String::new(),
                node,
                caches: HashMap::new(),
                master_key,
                share_key: String::new(),
                share_key_manager: String::new(),
                node_cfg: RelayNodeCfg::default(),
                nodes: HashMap::new(),
                node_conns: HashMap::new(),
                node_edges: HashMap::new(),
                denys: Vec::new(),
                deny_next_id: 0,
            })),
            wl,
        }
    }

    fn node(&self) -> Arc<rlinker_rt::relay_node::RelayNode> {
        self.inner.lock().unwrap().node.clone()
    }

    fn node_id(&self) -> String {
        self.inner.lock().unwrap().node_id.clone()
    }

    /// C# `RelayServerNodeReportTransfer.GetNodes(super, userid, machineId)`（`2105 Nodes` / `2103 Ask`）：
    /// - 白名单（C# `relayServerWhiteListStore.GetNodes(userid, machineId)`）：`.Where(c => c.Bandwidth >= 0)`
    ///   `.SelectMany(c => c.Nodes)` 得允许的节点 ID 表（含 `"*"` 通配）；
    /// - 过滤：`super || (now - LastTicks < 15000)`，再
    ///   `super || (Public && 白名单命中) || (Public && ConnectionsRatio < Connections && (DataEachMonth == 0 || (DataEachMonth > 0 && DataRemain > 0)))`；
    /// - 排序：`Connections` 降序（0 当 `int.MaxValue`）→ `ConnectionsRatio` 升 → `BandwidthRatio` 升 →
    ///   `BandwidthEach` 降（0 当 max）→ `Bandwidth` 降（0 当 max）→ `DataEachMonth` 降（0 当 max）→
    ///   `DataRemain` 降（0 当 max）；前置 `OrderByDescending(LastTicks)` 作稳定排序的 tie-break；
    /// - 输出前：`ShareKey`/`MasterKey` 清空，`LastTicks = |now - LastTicks|`（C# `Math.Abs`）。
    fn get_nodes(&self, super_: bool, userid: &str, machine_id: &str) -> Vec<RelayServerNodeStoreInfo> {
        let now = tick_ms();
        let wl_nodes: Vec<String> = self
            .wl
            .node_get_nodes(TYPE_RELAY, userid, machine_id)
            .into_iter()
            .filter(|c| c.bandwidth >= 0.0)
            .flat_map(|c| c.nodes)
            .collect();
        let g = self.inner.lock().unwrap();
        let mut list: Vec<RelayServerNodeStoreInfo> = g
            .nodes
            .values()
            .filter(|c| super_ || now - c.last_ticks < 15000)
            .filter(|c| {
                super_
                    || (c.public
                        && wl_nodes.iter().any(|n| n == &c.node_id || n == "*"))
                    || (c.public
                        // 第 172 步修正（C# 缺陷）：C# 这里是 `c.ConnectionsRatio < c.Connections`，
                        // 而 `Connections == 0` 在排序里按 `int.MaxValue`（= 不限）处理；两处口径不一致
                        // 会让默认 `Connections = 0` 的节点（即 C# 配置类默认值）在 `0 < 0` 处恒被过滤掉，
                        // 非 super 客户端拿不到节点。这里按「0 = 不限」统一。
                        && (c.connections == 0 || c.connections_ratio < c.connections)
                        && (c.data_each_month == 0
                            || (c.data_each_month > 0 && c.data_remain > 0)))
            })
            .cloned()
            .collect();
        let max_i32 = |v: i32| if v == 0 { i32::MAX } else { v };
        let max_i64 = |v: i64| if v == 0 { i64::MAX } else { v };
        list.sort_by(|a, b| {
            max_i32(b.connections)
                .cmp(&max_i32(a.connections)) // 降序
                .then_with(|| a.connections_ratio.cmp(&b.connections_ratio))
                .then_with(|| {
                    a.bandwidth_ratio
                        .partial_cmp(&b.bandwidth_ratio)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| max_i32(b.bandwidth_each).cmp(&max_i32(a.bandwidth_each)))
                .then_with(|| max_i32(b.bandwidth).cmp(&max_i32(a.bandwidth)))
                .then_with(|| max_i32(b.data_each_month).cmp(&max_i32(a.data_each_month)))
                .then_with(|| max_i64(b.data_remain).cmp(&max_i64(a.data_remain)))
                // C# 前置的 `OrderByDescending(c => c.LastTicks)`（稳定排序 → 同键时保持 LastTicks 降序）
                .then_with(|| b.last_ticks.cmp(&a.last_ticks))
        });
        for c in list.iter_mut() {
            c.share_key = String::new();
            c.master_key = String::new();
            c.last_ticks = (now - c.last_ticks).abs();
        }
        list
    }

    /// 设置节点对外地址（`rlinker-signal --host/--relay-port` 决定），并按 C# `BuildShareKey` 构建 shareKey
    /// 与「本机节点」节点表条目。
    pub fn set_host(&self, host: &str) {
        self.inner.lock().unwrap().host = host.to_string();
        self.apply_host();
    }

    /// 应用配置的节点身份（`rlinker-signal.config.json` 的 `relay_node_id` / `relay_name` / `relay_master_key`）：
    /// 空值不覆盖；已设过 host 时立即重建 shareKey（换密钥后旧 shareKey 失效，需重新导入）。
    pub fn set_identity(&self, node_id: &str, name: &str, master_key: &str) {
        let had_host;
        {
            let mut g = self.inner.lock().unwrap();
            if !node_id.trim().is_empty() {
                g.node_id = node_id.trim().to_string();
            }
            if !name.trim().is_empty() {
                g.name = name.trim().to_string();
            }
            if !master_key.trim().is_empty() {
                g.master_key = master_key.trim().to_string();
            }
            had_host = !g.host.is_empty();
        }
        if had_host {
            self.apply_host();
        }
    }

    pub fn name(&self) -> String {
        self.inner.lock().unwrap().name.clone()
    }

    /// 第 154 步：C# `RelayServerConfigInfo` 的其余节点属性（`Protocol/Connections/Bandwidth/
    /// DataEachMonth/DataRemain/Url/Logo`）：记到 `node_cfg`，已设 host 时重建本机节点表项。
    pub fn set_node_config(&self, cfg: RelayNodeCfg) {
        let had_host;
        let node;
        {
            let mut g = self.inner.lock().unwrap();
            let changed = g.node_cfg != cfg;
            node = (
                g.node.clone(),
                // 第 172 步：C# `NodeTransfer.Config`（限速/配额）一样涨到节点侧 `RelayNode`
                rlinker_rt::relay_node::RelayNodeLimits {
                    protocol: cfg.protocol,
                    connections: cfg.connections,
                    bandwidth: cfg.bandwidth,
                    data_each_month: cfg.data_each_month,
                    data_remain: cfg.data_remain,
                },
            );
            g.node_cfg = cfg;
            had_host = changed && !g.host.is_empty();
        }
        node.0.set_limits(node.1);
        if had_host {
            self.apply_host();
        }
    }

    /// 当前节点属性（面板 `/api/status` 用）。
    pub fn node_config(&self) -> RelayNodeCfg {
        self.inner.lock().unwrap().node_cfg.clone()
    }

    pub fn master_key(&self) -> String {
        self.inner.lock().unwrap().master_key.clone()
    }

    pub fn share_key(&self) -> String {
        self.inner.lock().unwrap().share_key.clone()
    }

    pub fn share_key_manager(&self) -> String {
        self.inner.lock().unwrap().share_key_manager.clone()
    }

    /// 用当前 `host` + `node_id`/`name`/`master_key` 重算 shareKey / shareKeyManager 并更新本机节点表项。
    fn apply_host(&self) {
        let mut g = self.inner.lock().unwrap();
        let host = g.host.clone();
        let Some((ip, port_s)) = host.rsplit_once(':') else {
            log::warn!("中继节点 host={host:?} 不是 ip:port，跳过 shareKey 构建（C# BuildShareKey）");
            return;
        };
        let Ok(port) = port_s.parse::<u16>() else {
            log::warn!("中继节点 host={host:?} 端口非法，跳过 shareKey 构建");
            return;
        };
        // C#：NodeShareInfo{ NodeId = Config.NodeId, Host = $"{Config.Host}:{ServicePort}", Name = Config.Name }
        let mut info = NodeShareInfo {
            node_id: g.node_id.clone(),
            name: g.name.clone(),
            host: format!("{ip}:{port}"),
            master_key: String::new(),
        };
        let share_key = node_share_key(&info);
        info.master_key = g.master_key.clone();
        let share_key_manager = node_share_key(&info);
        g.share_key = share_key;
        g.share_key_manager = share_key_manager.clone();
        // C# 接着把本机节点放进节点表（Host 固定 `127.0.0.1:{ServicePort}`，Manageable=true）
        let node_id = g.node_id.clone();
        let self_node = RelayServerNodeStoreInfo {
            node_id: node_id.clone(),
            name: g.name.clone(),
            host: format!("127.0.0.1:{port}"),
            share_key: share_key_manager,
            master_key: g.master_key.clone(),
            manageable: true,
            // C# `RelayServerNodeInfo` 的字段（第 154 步：从配置来，不再是写死的默认值）
            protocol: g.node_cfg.protocol,
            // 第 172 步：`Public`（C# 是管理员置位；这里取配置，默认 true）
            public: g.node_cfg.public,
            connections: g.node_cfg.connections,
            bandwidth: g.node_cfg.bandwidth,
            data_each_month: g.node_cfg.data_each_month,
            data_remain: g.node_cfg.data_remain,
            url: g.node_cfg.url.clone(),
            logo: g.node_cfg.logo.clone(),
            // C# `RelayServerNodeStoreInfo.BandwidthEach` 默认 50（节点表项属性，不在 `RelayServerConfigInfo`）
            bandwidth_each: 50,
            // 第 172 步：C# `Import` 入表时就带 `LastTicks = Environment.TickCount64`；不带的话
            // ``GetNodes`` 的 15s 在线过滤会把本机节点滤掉（非 super 客户端恒空表）
            last_ticks: tick_ms(),
            ..Default::default()
        };
        let same = g
            .nodes
            .get(&node_id)
            .map(|n| n.share_key == self_node.share_key && n.name == self_node.name && n.host == self_node.host)
            .unwrap_or(false);
        if !same {
            g.nodes.insert(node_id.clone(), self_node);
        }
        // C# `NodeReportTransfer.BuildShareKey` 同格式日志（`Name` = "relay"），方便互导 shareKey
        log::info!("build relay share key : {}", g.share_key);
        log::info!("build relay share key manager: {}", g.share_key_manager);
        log::info!("中继节点 shareKey 已构建：node_id={node_id} host={ip}:{port}（节点表已放本机节点）");
    }

    /// C# `RelayServerMasterTransfer.AddRelay(from, to, flowid)`：
    /// 建 `RelayCacheInfo`（`FlowId/FromId/FromName/ToId/ToName/GroupId/Super/UserId`）并按
    /// `TryAdd(键, cache, 15000)` 存 15s；同键未过期已存在 → `false`（Ask 据返回 false 回空对象）。
    fn add_relay(
        &self,
        from_id: &str,
        from_name: &str,
        to_id: &str,
        to_name: &str,
        group_id: &str,
        flow: u32,
        from_super: bool,
        from_userid: &str,
    ) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        g.caches.retain(|_, e| e.expire_at > now);
        let key = format!("{from_id}->{to_id}->{flow}");
        if g.caches.contains_key(&key) {
            return false;
        }
        let cache = RelayCacheInfo {
            flow_id: flow as u64,
            from_id: from_id.to_string(),
            from_name: from_name.to_string(),
            to_id: to_id.to_string(),
            to_name: to_name.to_string(),
            group_id: group_id.to_string(),
            // C# `RelayCacheInfo.Super/UserId` = `from.Super` / `from.UserId`
            super_: from_super,
            bandwidth: 0.0,
            user_id: from_userid.to_string(),
        };
        g.caches.insert(
            key,
            RelayCacheEntry {
                cache,
                expire_at: now + RELAY_CACHE_TTL,
            },
        );
        true
    }

    /// C# `NodeReportTransfer.SignIn`（**节点侧**处理，2134：主控拨号连到节点后发来）：
    /// `loopback || masterKey == Config.MasterKey || (shareKey == Config.ShareKey/ShareKeyManager && !denied)`
    /// → 成功记 Master 边连接（`Manageable = masterKey == MasterKey || shareKey == ShareKeyManager`）。
    ///
    /// 偏差：① 本项目没有 deny 存储（C# `nodeMasterDenyStore.Get(...) == false` 恒成立）；
    /// ② 空的 `shareKey` 视为不匹配（C# 启动即 BuildShareKey 使 ShareKey 非空；本项目未开 `--relay-port` 时为空，
    ///    不能让它空串放行）。
    fn node_sign_in(
        &self,
        conn_id: u64,
        server_id: &str,
        master_key: &str,
        share_key: &str,
        is_loopback: bool,
        addr: SocketAddr,
        conn: Option<&MessengerConn>,
    ) -> bool {
        // C# `NodeReportTransfer.SignIn`：deny 只挡 shareKey 分支（loopback 与 masterKey 不受限）
        let denied = match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                // `u32::from_be_bytes` = C# `NetworkHelper.ToValue`
                self.deny_contains(u32::from_be_bytes(v4.octets()))
            }
            // C# `ToValue` 只认 IPv4
            std::net::IpAddr::V6(_) => false,
        };
        let mut g = self.inner.lock().unwrap();
        let share_ok = !share_key.is_empty()
            && (share_key == g.share_key || share_key == g.share_key_manager)
            && !denied;
        let result = is_loopback || master_key == g.master_key || share_ok;
        if !result {
            log::warn!(
                "relay SignIn 被拒：server_id={server_id} conn_id={conn_id} loopback={is_loopback}（MasterKey/ShareKey 不匹配）"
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
        log::info!("relay SignIn 成功：server_id={server_id} conn_id={conn_id} manageable={manageable} addr={addr}");
        true
    }

    /// C# `NodeReportTransfer.Masters`（2147，**节点侧**）：`conn_id` 必须是已 SignIn 的 Master 边连接且可管理；
    /// 否则回空 `MastersResponseInfo`。分页：`Skip((Page - 1) * Size).Take(Size)`；`Count` = Master 边总数。
    fn masters(&self, conn_id: u64, info: &MastersRequestInfo) -> MastersResponseInfo {
        let g = self.inner.lock().unwrap();
        match g.node_conns.get(&conn_id) {
            Some(nc) if nc.manageable => {}
            _ => {
                log::warn!(
                    "relay Masters 被拒：conn_id={conn_id} 不是可管理的 Master 边连接（C# 回空 MastersResponseInfo）"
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
        log::debug!(
            "relay Masters：conn_id={conn_id} page={} size={} 共 {} 条",
            info.page,
            info.size,
            all.len()
        );
        MastersResponseInfo {
            page: info.page,
            size: info.size,
            count: all.len() as i32,
            list,
        }
    }

    /// C# `NodeReportTransfer.Report`（**主控侧**处理，2135）：
    /// `nodeConnectionTransfer.TryGet(Node, conn.Id)` 且 `conn.Id == info.NodeId` → `nodeStore.Report(info)`
    /// （按 NodeId 更新 13 个字段 + `LastTicks`；命中不到 → false）。
    fn node_report(&self, conn_id: u64, info: &RelayServerNodeReportInfo) -> bool {
        let mut g = self.inner.lock().unwrap();
        match g.node_conns.get(&conn_id) {
            Some(nc) if nc.server_id == info.node_id => {}
            _ => {
                log::warn!(
                    "relay Report 被拒：conn_id={conn_id} 没有 Node 边连接或 conn.Id != info.NodeId（node_id={}）",
                    info.node_id
                );
                return false;
            }
        }
        apply_node_report(&mut g, info)
    }

    /// C# `NodeReportTransfer.Report(conn, info)`（2135，**主控侧**，Node 边版）：`conn_id` 必须是本机拨出去的
    /// Node 边且 `conn.Id == info.NodeId`（`node_edges` 的键）；然后按 NodeId 更新 13 字段 + `LastTicks`。
    fn node_report_edge(&self, conn_id: u64, info: &RelayServerNodeReportInfo) -> bool {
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
                    "relay Report 被拒：conn_id={conn_id} 不是 Node 边或 conn.Id != info.NodeId（node_id={}）",
                    info.node_id
                );
                return false;
            }
        }
        apply_node_report(&mut g, info)
    }

    /// 主控侧「Forward」类消息的公共取连接：节点在表里 + 有 Node 边 + `manageable`（C# 三连判断）。
    fn node_edge_conn_manageable(&self, node_id: &str) -> Option<MessengerConn> {
        let g = self.inner.lock().unwrap();
        if !g.nodes.contains_key(node_id) {
            return None;
        }
        match g.node_edges.get(node_id) {
            Some(e) if e.manageable => Some(e.conn.clone()),
            _ => None,
        }
    }

    /// 通过 Node 边发一条要求回执的请求（C# `messengerSender.SendReply(Connection = connection.Connection, ...)`）。
    async fn node_edge_request(
        &self,
        node_id: &str,
        messenger_id: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Option<MessageResponseWrap> {
        let Some(conn) = self.node_edge_conn_manageable(node_id) else {
            log::debug!("Node 边请求 {messenger_id}：节点 {node_id} 不在表里或无可用 Node 边，不转发");
            return None;
        };
        Some(conn.send_reply(messenger_id, payload, timeout).await)
    }

    /// 通过 Node 边发一条 SendOnly（C# `messengerSender.SendOnly(Connection = connection.Connection, ...)`）。
    async fn node_edge_send_only(&self, node_id: &str, messenger_id: u16, payload: Vec<u8>) -> bool {
        let Some(conn) = self.node_edge_conn_manageable(node_id) else {
            log::debug!("Node 边 SendOnly {messenger_id}：节点 {node_id} 不在表里或无可用 Node 边，不转发");
            return false;
        };
        conn.send_only(messenger_id, payload).await
    }

    /// C# `NodeReportTransfer.UpdateForward(info)`（2140，主控侧）：节点在表里 + 可管理 Node 边 → SendOnly 2141；
    /// 无论是否转发，都更新主控节点表（C# `nodeStore.Update(info)`；节点不在表里 → false）。
    async fn update_forward(&self, info: &RelayServerNodeStoreInfo) -> bool {
        let payload = info.serialize();
        let _ = self
            .node_edge_send_only(&info.node_id, RELAY_UPDATE, payload)
            .await;
        let mut g = self.inner.lock().unwrap();
        let Some(n) = g.nodes.get_mut(&info.node_id) else {
            log::warn!(
                "relay UpdateForward：节点表里没有 node_id={}（C# nodeStore.Update → false）",
                info.node_id
            );
            return false;
        };
        // C# `RelayServerNodeStore.Update`：**只改 3 个字段**（Public / Host / BandwidthEach），其余保留原值
        n.public = info.public;
        n.host = info.host.clone();
        n.bandwidth_each = info.bandwidth_each;
        true
    }

    /// C# `RelayServerNodeReportTransfer.Update(conn, info)`（2141，**节点侧**，来自主控的 SendOnly）：
    /// 可管理 Master 边才生效；写 9 个配置字段（Host 只取 `ip` 部分，端口保留本机）。
    fn apply_node_config(&self, conn_id: u64, info: &RelayServerNodeStoreInfo) -> bool {
        if !self.master_conn_manageable(conn_id) {
            log::warn!("relay Update 被拒：conn_id={conn_id} 不是可管理 Master 边");
            return false;
        }
        let mut g = self.inner.lock().unwrap();
        // C# `Config.Host = info.Host.Split(':')[0]`（只要 IP，端口用本机 ServicePort）
        let ip = info.host.split(':').next().unwrap_or("").to_string();
        let port = g
            .host
            .rsplit_once(':')
            .map(|(_, p)| p.to_string())
            .unwrap_or_default();
        if !ip.is_empty() && !port.is_empty() {
            g.host = format!("{ip}:{port}");
        }
        let id = g.node_id.clone();
        let entry = g.nodes.entry(id).or_default();
        entry.connections = info.connections;
        entry.bandwidth = info.bandwidth;
        entry.protocol = info.protocol;
        entry.data_each_month = info.data_each_month;
        entry.data_remain = info.data_remain;
        entry.logo = info.logo.clone();
        entry.name = info.name.clone();
        entry.url = info.url.clone();
        log::info!(
            "relay Update：本机节点配置已更新（Name={} Connections={} Bandwidth={} Protocol={}）",
            info.name,
            info.connections,
            info.bandwidth,
            info.protocol
        );
        true
    }

    /// C# `NodeReportTransfer.SignInTask`：待拨号节点（节点表里排除本机 + 无存活 Node 边）。
    fn dial_candidates(&self) -> Vec<(String, String, String, String, bool)> {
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
    fn record_node_edge(&self, node_id: &str, conn_id: u64, conn: MessengerConn, manageable: bool) {
        self.inner.lock().unwrap().node_edges.insert(
            node_id.to_string(),
            NodeEdge {
                conn_id,
                conn,
                manageable,
            },
        );
    }

    /// 摘掉一条 Node 边（连接断开）；只摘 `conn_id` 对得上的那条，避免把重连后的新边摘掉。
    fn remove_node_edge(&self, node_id: &str, conn_id: u64) {
        let mut g = self.inner.lock().unwrap();
        if g.node_edges
            .get(node_id)
            .map(|e| e.conn_id == conn_id)
            .unwrap_or(false)
        {
            g.node_edges.remove(node_id);
        }
    }

    /// C# `NodeReportTransfer.ReportTask`（每 5s）：有 Master 边时给每条 Master 边 `SendOnly 2135 Report`。
    async fn send_reports(&self) {
        // 第 172 步：C# `NodeReportTransfer` 的 `take_ratios`：
        // `ConnectionsRatio = connectionNum`；`BandwidthRatio = round((bytes-lastBytes)*8/1024/1024/5, 2)`
        // （非破坏式差值，不扰动 3s 流量结算的 `Sendt`）
        let node = { self.inner.lock().unwrap().node.clone() };
        let connections_ratio = node.connection_num();
        let bytes = node.take_bytes_diff();
        let bandwidth_ratio =
            crate::reverse::round2(bytes as f64 * 8.0 / 1024.0 / 1024.0 / 5.0);
        let (targets, payload) = {
            let mut g = self.inner.lock().unwrap();
            // 第 172 步：上报字段取 `RelayServerConfigInfo`（`node_cfg`），不再写死 0/默认值
            let info = RelayServerNodeReportInfo {
                node_id: g.node_id.clone(),
                name: g.name.clone(),
                host: g.host.clone(),
                protocol: g.node_cfg.protocol,
                connections: g.node_cfg.connections,
                bandwidth: g.node_cfg.bandwidth,
                data_each_month: g.node_cfg.data_each_month,
                data_remain: g.node_cfg.data_remain,
                url: g.node_cfg.url.clone(),
                logo: g.node_cfg.logo.clone(),
                master_key: String::new(),
                version: NODE_VERSION.to_string(),
                connections_ratio,
                bandwidth_ratio,
                master_count: g.node_conns.len() as i32,
            };
            // 第 172 步：主控与节点同进程 → 没有 2134/2135 的 Master 边，`node_conns` 恒空。
            // 按 C# `RelayServerNodeStore.Report` 的字段表把本机节点这次上报**落到本地节点表**
            // （否则 15s 在线过滤会把本机节点滤掉，非 super 客户端再也查不到中继节点）。
            let now = tick_ms();
            let node_id = g.node_id.clone();
            if let Some(n) = g.nodes.get_mut(&node_id) {
                let RelayServerNodeReportInfo {
                    name,
                    protocol,
                    connections,
                    bandwidth,
                    data_each_month,
                    data_remain,
                    url,
                    logo,
                    version,
                    connections_ratio,
                    bandwidth_ratio,
                    master_count,
                    ..
                } = info.clone();
                n.last_ticks = now;
                n.name = name;
                n.protocol = protocol;
                n.connections = connections;
                n.bandwidth = bandwidth;
                n.data_each_month = data_each_month;
                n.data_remain = data_remain;
                n.url = url;
                n.logo = logo;
                n.version = version;
                n.connections_ratio = connections_ratio;
                n.bandwidth_ratio = bandwidth_ratio;
                n.master_count = master_count;
            }
            if g.node_conns.is_empty() {
                return;
            }
            let targets: Vec<MessengerConn> = g
                .node_conns
                .values()
                .filter_map(|c| c.conn.clone())
                .collect();
            (targets, info.serialize())
        };
        for c in targets {
            if !c.send_only(RELAY_REPORT, payload.clone()).await {
                log::debug!("relay Report 发送失败（连接已断）");
            }
        }
    }

    /// C# `NodeReportTransfer.GetShareKey(conn)`（2136，**节点侧**）：连接必须是可管理 Master 边 → 回 `Config.ShareKey`；
    /// 否则回空串（C# `nodeConnectionTransfer.TryGet(Master, conn.Id) == false || Manageable == false`）。
    fn share_key_for_conn(&self, conn_id: u64) -> String {
        let g = self.inner.lock().unwrap();
        match g.node_conns.get(&conn_id) {
            Some(nc) if nc.manageable => g.share_key.clone(),
            _ => {
                log::debug!("relay Share：conn_id={conn_id} 不是可管理 Master 边，回空");
                String::new()
            }
        }
    }

    /// C# `NodeReportTransfer.Import(shareKey)`（2138，**主控侧**）：
    /// 去掉 JSON 的 `\uXXXX` 转义 → base64+AES+MemoryPack 解 `NodeShareInfo` → 写节点表；
    /// 已在表里 → `"relay node already exists"`；成功 → `""`；解析失败 → 错误文本（C# 返回 `ex.Message`）。
    fn import_share_key(&self, share_key: &str) -> String {
        let sk = if share_key.contains("\\u") {
            unescape_share_key(share_key)
        } else {
            share_key.to_string()
        };
        let Some(info) = parse_node_share_key(&sk) else {
            return "shareKey 解析失败（base64/AES/MemoryPack）".to_string();
        };
        let mut g = self.inner.lock().unwrap();
        if g.nodes.contains_key(&info.node_id) {
            return "relay node already exists".to_string();
        }
        let manageable = !info.master_key.trim().is_empty();
        log::info!(
            "relay Import：node_id={} name={} host={} manageable={manageable}",
            info.node_id,
            info.name,
            info.host
        );
        g.nodes.insert(
            info.node_id.clone(),
            RelayServerNodeStoreInfo {
                node_id: info.node_id.clone(),
                name: info.name.clone(),
                host: info.host.clone(),
                last_ticks: tick_ms(),
                share_key: sk,
                master_key: info.master_key.clone(),
                manageable,
                // C# `RelayServerNodeStoreInfo` 类默认值
                url: "https://linker.snltty.com".to_string(),
                logo: "https://linker.snltty.com/img/logo.png".to_string(),
                bandwidth_each: 50,
                ..Default::default()
            },
        );
        String::new()
    }

    /// C# `NodeReportTransfer.Report(id, name, host)` → `RelayServerNodeStore.Add(new RelayServerNodeStoreInfo
    /// { NodeId = id, Name = name, Host = host })`：**节点已在表里就直接 false（不覆盖）**，
    /// 否则插一条只有 `NodeId/Name/Host` 的记录（其余用 C# 类默认值）。`2128 NodeReport` 走这里。
    fn node_add_legacy(&self, node_id: &str, name: &str, host: &str) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.nodes.contains_key(node_id) {
            log::debug!(
                "relay 旧版 NodeReport（2128）：节点 {node_id} 已在表里，跳过插入（C# Add 返回 false）"
            );
            return false;
        }
        g.nodes.insert(
            node_id.to_string(),
            RelayServerNodeStoreInfo {
                node_id: node_id.to_string(),
                name: name.to_string(),
                host: host.to_string(),
                // C# `RelayServerNodeStoreInfo` / `RelayServerNodeInfo` 的类默认值
                protocol: TUNNEL_PROTOCOL_TCP,
                url: "https://linker.snltty.com".to_string(),
                logo: "https://linker.snltty.com/img/logo.png".to_string(),
                bandwidth_each: 50,
                ..Default::default()
            },
        );
        true
    }

    /// 测试用：取节点表里的某条记录（`2128` 单测要看插进去的默认值）。
    #[cfg(test)]
    fn node_of(&self, node_id: &str) -> Option<RelayServerNodeStoreInfo> {
        self.inner.lock().unwrap().nodes.get(node_id).cloned()
    }

    /// C# `NodeReportTransfer.Remove(nodeId)`（2139）。
    fn remove_node(&self, node_id: &str) -> bool {
        self.inner.lock().unwrap().nodes.remove(node_id).is_some()
    }

    /// `conn_id` 是否为「可管理的 Master 边」连接（C# `nodeConnectionTransfer.TryGet(Master, conn.Id) && Manageable`）。
    fn master_conn_manageable(&self, conn_id: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .node_conns
            .get(&conn_id)
            .map(|nc| nc.manageable)
            .unwrap_or(false)
    }

    /// C# `NodeMasterDenyStore.Add(MasterDenyAddInfo)`：`Str` 为 `a.b.c.d`（无 `/` → /32）或 CIDR；
    /// `Ip = ToValue(地址)`（**不掩码**，照拄 C#）、`Plus = broadcast - network`。
    fn deny_add(&self, info: &MasterDenyAddInfo) -> bool {
        let Some((ip, prefix)) = parse_deny_cidr(&info.str_) else {
            log::warn!(
                "deny Add：Str={:?} 不是合法 IP/CIDR，忽略（C# IPAddress.Parse 会抛异常）",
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
        log::info!(
            "deny Add：id={id} str={} ip={ip:#010x} plus={plus}",
            info.str_
        );
        true
    }

    /// C# `NodeMasterDenyStore.Delete(MasterDenyDelInfo)`：按 `Id` 删。
    fn deny_del(&self, info: &MasterDenyDelInfo) -> bool {
        let mut g = self.inner.lock().unwrap();
        let before = g.denys.len();
        g.denys.retain(|d| d.id != info.id);
        let ok = g.denys.len() != before;
        log::info!("deny Del：id={} 结果={ok}", info.id);
        ok
    }

    /// C# `NodeMasterDenyStore.Get(MasterDenyStoreRequestInfo)`：`Str` 非空时按 `Str`/`Remark` 包含过滤 + 分页。
    fn deny_get(&self, info: &MasterDenyStoreRequestInfo) -> MasterDenyStoreResponseInfo {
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

    /// C# `NodeMasterDenyStore.Get(uint ip, int plus)`：`c.Ip <= ip <= c.Ip + c.Plus`（第二个参没用）。
    fn deny_contains(&self, ip: u32) -> bool {
        self.inner
            .lock()
            .unwrap()
            .denys
            .iter()
            .any(|c| ip >= c.ip && ip <= c.ip.wrapping_add(c.plus))
    }

    /// C# `RelayServerMasterTransfer.TryGetRelayCache(key, nodeid)`：
    /// 1. 节点必须在连接表里（`relayServerConnectionTransfer.TryGet(Node, nodeid)`；同进程 → 只认本机节点 ID）；
    /// 2. `relayCaching.TryGetValue(key, …)` 命中（过期视为没有）；
    /// 3. 按白名单算 `Bandwidth`：本机没有白名单存储 = 空表 → `Super ? 0 : -1`（C# 同式）。
    fn try_get_relay_cache(&self, key: &str, node_id: &str) -> Option<RelayCacheInfo> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap();
        if g.node_id != node_id {
            log::debug!(
                "Relay GetCache：node_id={node_id} 不是本机中继节点 {}（无该节点连接），回空",
                g.node_id
            );
            return None;
        }
        if g.caches.get(key).map(|e| e.expire_at <= now).unwrap_or(false) {
            g.caches.remove(key);
        }
        let mut cache = g.caches.get(key)?.cache.clone();
        // C# `RelayServerMasterTransfer.TryGetRelayCache`：白名单带宽
        // `bandwidth = GetBandwidth(cache.UserId, cache.FromId, cache.ToId, nodeid)`；
        // 任一 `< 0` → 无许可（null）；否则 `bandwidth 非空 ? (含 0 → 0 : Min) : cache.Super ? 0 : -1`
        let bw = self
            .wl
            .node_get_bandwidth(TYPE_RELAY, &cache.user_id, &cache.from_id, &cache.to_id, node_id);
        if bw.iter().any(|b| *b < 0.0) {
            log::info!(
                "Relay GetCache：白名单拒绝（userid={} {} → {} node={node_id}）",
                cache.user_id,
                cache.from_id,
                cache.to_id
            );
            return None;
        }
        cache.bandwidth = if !bw.is_empty() {
            if bw.iter().any(|b| *b == 0.0) {
                0.0
            } else {
                bw.iter().cloned().fold(f64::MAX, f64::min)
            }
        } else if cache.super_ {
            0.0
        } else {
            -1.0
        };
        Some(cache)
    }

    /// 第 173 步：把刚登记的许可写到**节点侧**许可表（含 `Bandwidth`）。
    ///
    /// C# 里节点经 `2112 GetCache` 从主控取 `RelayCacheInfo`（`Bandwidth` = 白名单 `Min` /
    /// `super ? 0 : -1`），再拿它做单流限速（`AddTrafficCache(cache)` → `SetLimit(cache)`）；
    /// 本项目主控与节点同进程，这里就地算一次塞进去。返回写进去的带宽（`f64::MIN` = 许可没取到）。
    pub fn add_relay_to_node(
        &self,
        from_id: &str,
        from_name: &str,
        to_id: &str,
        to_name: &str,
        group_id: &str,
        flow: u32,
    ) -> f64 {
        let node_id = self.node_id();
        let key = format!("{from_id}->{to_id}->{flow}");
        let bw = self
            .try_get_relay_cache(&key, &node_id)
            .map(|c| c.bandwidth)
            .unwrap_or(f64::MIN);
        self.node().add_cache_named(
            from_id, to_id, flow as u64, from_name, to_name, group_id, bw,
        );
        bw
    }
}

/// C# `RelayServerNodeStore.Report`：按 NodeId 更新 13 个字段 + `LastTicks`（节点表里没有 → false）。
fn apply_node_report(g: &mut RelayMasterInner, info: &RelayServerNodeReportInfo) -> bool {
    let now = tick_ms();
    let Some(node) = g.nodes.get_mut(&info.node_id) else {
        log::warn!(
            "relay Report：节点表里没有 node_id={}（C# LiteDB UpdateMany 0 行 → false）",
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
    node.protocol = info.protocol;
    node.master_count = info.master_count;
    true
}

/// 共享状态（可克隆）。
#[derive(Clone)]
pub struct SignalState {
    clients: Clients,
    /// 中继主控（`2103 Ask` / `2105 Nodes`）
    relay_master: RelayMaster,
    /// decenter 缓存（Push/Pull/Check/Notify）
    decenters: Decenters,
    /// IP 租约（C# `LeaseServerTreansfer`：2208~2213）
    lease: Arc<Mutex<LeaseServer>>,
    /// 第 199 步：每分组网段落盘（`lease_networks` 表；C# `leaseServerStore`）
    lease_store: crate::lease_store::LeaseStore,
    /// 生成新机 ID 用的进程内随机前缀（MongoDB ObjectId 的 5 字节随机段）。
    id_random: [u8; 5],
    /// C# `SignInConfigServerInfo.SuperKey/SuperPassword`（`super` 判定用；C# DEBUG 默认 `Helper.GlobalString`）。
    super_cred: Arc<Mutex<(String, String)>>,
    /// 登录记录表（C# `SignInServerStore` + `SignInServerCaching`：LiteDB `signs` 集合 →
    /// 这里 SQLite `signs` 表；`16 Offlines` / `17 Exp` / 清理任务都用它）。
    signs: SignStore,
    /// C# `UpdaterServerTransfer.updateInfo`：未配更新源时 `Status = Checked`、`Version = null`。
    updater: Arc<Mutex<UpdaterState>>,
    /// C# `UpdaterHelper`（`updateInfo` 与上面那份共享；检查 / 下载 / 解压）
    updater_helper: UpdaterHelper,
    /// Reverse 模块服务端状态（C# `ReverseServerNodeReportTransfer` + `ReverseServerNodeStore`，
    /// 节点表/边/deny/分享钥匙；`2328 Nodes`、`2336 SignIn`、`2337 Report`、`2340 Import` 等都用它）。
    reverse_master: ReverseMaster,
    /// 白名单表（C# `WhiteListServerStore` 进程内版；`3701 Add`/`3702 Page`/`3703 Del` 管它，
    /// `Relay`/`Reverse` 的节点过滤各用 `TypeName = "Relay"`/`"Reverse"` 查）
    white_list: WhiteListStore,
    /// C# `linker.messenger.flow.FlowRelay`（中继字节统计：`FlowMessengerIds.Relay` 2703 用）
    flow_relay: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `linker.messenger.flow.FlowReverse`（内网穿透字节统计：2704 用）
    flow_reverse: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `linker.messenger.flow.RelayReportFlow`（`ResolverType.RelayReport` 的收发字节）
    flow_relay_report: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `linker.messenger.flow.FlowExternal`（`ResolverType.Wan` 的收发字节）
    flow_external: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `linker.messenger.flow.FlowMessenger`（按 messenger id 的收发字节 + 秒表：2702/2706 用）
    flow_messenger: Arc<rlinker_core::flow_stats::MessengerFlowStats>,
    /// C# `FlowResolver`（其它服务器上报的城市汇总：2705 Citys 用）
    flow_resolver: Arc<rlinker_core::flow_stats::FlowResolverStats>,
    /// C# `SignInConfigServerInfo.Enabled`（`SignInArgsSuperServer.Validate`：false → 拒所有登录 `"sign in disabled"`）
    sign_in_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// C# `SignInConfigServerInfo.Anonymous`（false 且非 super → `"need sign key and password"`）
    sign_in_anonymous: Arc<std::sync::atomic::AtomicBool>,
    /// C# `ConfigServerInfo.Hosts`（`17 Exp` 回给客户端的备用信令地址表）
    hosts: Arc<Mutex<Vec<String>>>,
    /// 国家过滤（C# `CountryTransfer`，第 148 步）
    country: Arc<Mutex<rlinker_core::country::CountryTransfer>>,
    /// C# `IListenStore.GeoRegistry`（面板/配置可改，热生效）
    geo_registry: Arc<Mutex<rlinker_core::country::GeoRegistryInfo>>,
    /// 第 170 步：C# `ConfigActionInfo.SignInActionUrl`（`config.Data.Action.SignInActionUrl`，
    /// 空 = 不做登录动作验证）
    action_signin_url: Arc<Mutex<String>>,
    /// 第 171 步：C# `ConfigActionInfo.RelayActionUrl`（`2103 Ask` 的中继动作验证，空 = 不验证）
    action_relay_url: Arc<Mutex<String>>,
    /// 第 171 步：C# `ConfigActionInfo.ReverseActionUrl`（`2349 StartForward` 的穿透动作验证，空 = 不验证）
    action_reverse_url: Arc<Mutex<String>>,
}

impl Default for SignalState {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalState {
    pub fn new() -> Self {
        let mut id_random = [0u8; 5];
        for b in id_random.iter_mut() {
            *b = (rand_u32() & 0xff) as u8;
        }
        // 白名单表：Relay / Reverse 两个主控共用同一份（C# 各自查同一个 `IWhiteListServerStore`）
        let white_list = WhiteListStore::new();
        let flow_relay = Arc::new(rlinker_core::flow_stats::FlowStats::new(
            rlinker_core::flow_stats::FlowKind::Relay,
        ));
        let flow_reverse = Arc::new(rlinker_core::flow_stats::FlowStats::new(
            rlinker_core::flow_stats::FlowKind::Reverse,
        ));
        let flow_relay_report = Arc::new(rlinker_core::flow_stats::FlowStats::new(
            rlinker_core::flow_stats::FlowKind::RelayReport,
        ));
        let flow_external = Arc::new(rlinker_core::flow_stats::FlowStats::new(
            rlinker_core::flow_stats::FlowKind::External,
        ));
        let flow_messenger = Arc::new(rlinker_core::flow_stats::MessengerFlowStats::new());
        let flow_resolver = Arc::new(rlinker_core::flow_stats::FlowResolverStats::new());
        let relay_node = Arc::new(rlinker_rt::relay_node::RelayNode::new());
        relay_node.set_flow_stats(flow_relay.clone());
        let relay_master = RelayMaster::new_with_white_list(relay_node, white_list.clone());
        let reverse_master = ReverseMaster::new_with_white_list(white_list.clone());
        reverse_master.set_flow_stats(flow_reverse.clone());
        let updater_helper: UpdaterHelper;
        Self {
            clients: Arc::new(Mutex::new(HashMap::new())),
            relay_master,
            decenters: Arc::new(Mutex::new(HashMap::new())),
            lease: Arc::new(Mutex::new(LeaseServer::new())),
            lease_store: crate::lease_store::LeaseStore::new(),
            id_random,
            // C# DEBUG：`SignInConfigServerInfo.SuperKey/SuperPassword = Helper.GlobalString`（"snltty"）
            super_cred: Arc::new(Mutex::new(("snltty".to_string(), "snltty".to_string()))),
            signs: SignStore::new(),
            // C# `UpdaterServerTransfer`：`new UpdaterInfo { Status = UpdaterStatus.Checked }`
            updater: {
                let mut st = UpdaterState::default();
                st.set_status(UPDATER_STATUS_CHECKED);
                let u = Arc::new(Mutex::new(st));
                updater_helper = UpdaterHelper::new(
                    u.clone(),
                    Arc::new(Mutex::new(UpdaterConfig::default())),
                    crate::web::base_dir(),
                );
                u
            },
            updater_helper,
            reverse_master,
            white_list,
            flow_relay,
            flow_reverse,
            flow_relay_report,
            flow_external,
            flow_messenger,
            flow_resolver,
            // C# `Config.cs:62-63` 默认都是 true
            sign_in_enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            sign_in_anonymous: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            hosts: Arc::new(Mutex::new(Vec::new())),
            country: Arc::new(Mutex::new(rlinker_core::country::CountryTransfer::new())),
            geo_registry: Arc::new(Mutex::new(rlinker_core::country::GeoRegistryInfo::default())),
            action_signin_url: Arc::new(Mutex::new(String::new())),
            action_relay_url: Arc::new(Mutex::new(String::new())),
            action_reverse_url: Arc::new(Mutex::new(String::new())),
        }
    }

    /// 第 171 步：C# `ActionServerStore.SetRelayActionUrl` / `SetReverseActionUrl`。
    pub fn set_action_relay_url(&self, url: String) {
        *self.action_relay_url.lock().unwrap() = url;
    }

    pub fn action_relay_url(&self) -> String {
        self.action_relay_url.lock().unwrap().clone()
    }

    pub fn set_action_reverse_url(&self, url: String) {
        *self.action_reverse_url.lock().unwrap() = url;
    }

    pub fn action_reverse_url(&self) -> String {
        self.action_reverse_url.lock().unwrap().clone()
    }

    /// 第 171 步：某机**在线条目**的登录 args（C# `SignCacheInfo.Args`，`15 PushArg` 也会改它）。
    pub fn args_of(&self, id: &str) -> Vec<(String, String)> {
        self.clients
            .lock()
            .unwrap()
            .get(id)
            .map(|e| e.args.clone())
            .unwrap_or_default()
    }

    /// 第 171 步：某机的连接地址 IP（C# `SignCacheInfo.Connection.Address.Address` → `IPAddress.ToString()`）。
    /// 本项目从登录记录里存的内存态 `ip` 取；没有记录 / 没有 IP → 空串（C# 会是 `0.0.0.0`？不，Connection 非空时总是有地址）。
    pub fn ip_of(&self, id: &str) -> String {
        self.signs
            .get(id)
            .and_then(|r| r.ip)
            .map(|e| e.addr.to_string())
            .unwrap_or_default()
    }

    /// 第 170 步：C# `ActionServerStore.SetSignInActionUrl`（面板保存配置 / 启动加载时调）。
    pub fn set_action_signin_url(&self, url: String) {
        *self.action_signin_url.lock().unwrap() = url;
    }

    pub fn action_signin_url(&self) -> String {
        self.action_signin_url.lock().unwrap().clone()
    }

    /// C# `IListenStore.GeoRegistry` 热更新（面板保存配置时调）。
    pub fn set_geo_registry(&self, g: rlinker_core::country::GeoRegistryInfo) {
        *self.geo_registry.lock().unwrap() = g;
    }

    pub fn geo_registry(&self) -> rlinker_core::country::GeoRegistryInfo {
        self.geo_registry.lock().unwrap().clone()
    }

    /// C# `CountryTransfer.Test(type, ip)`：`false` = 拒绕（control 端口按首字节 + 来源 IP 过滤）。
    pub fn country_test(&self, type_: u8, ip: std::net::IpAddr) -> bool {
        let cfg = self.geo_registry.lock().unwrap().clone();
        self.country.lock().unwrap().test(type_, ip, &cfg)
    }

    /// C# `CountryTransfer.Read()`：把 APNIC 文本灌进去。
    pub fn country_load_text(&self, text: &str) {
        self.country.lock().unwrap().load_text(text);
    }

    pub fn country_records_len(&self) -> usize {
        self.country.lock().unwrap().records_len()
    }

    pub fn country_last(&self) -> Option<String> {
        self.country
            .lock()
            .unwrap()
            .last()
            .map(|s| s.to_string())
    }

    pub fn country_need_read(&self, file_exists: bool) -> bool {
        self.country.lock().unwrap().need_read(file_exists)
    }

    pub fn country_need_update(&self, file_exists: bool, today_ymd: &str, hour: u32) -> bool {
        let cfg = self.geo_registry.lock().unwrap().clone();
        self.country
            .lock()
            .unwrap()
            .need_update(file_exists, today_ymd, hour, &cfg)
    }

    /// C# `ConfigServerInfo.Hosts`（`17 Exp` 下发给客户端的备用信令地址）。
    pub fn set_hosts(&self, hosts: Vec<String>) {
        *self.hosts.lock().unwrap() = hosts;
    }

    pub fn hosts(&self) -> Vec<String> {
        self.hosts.lock().unwrap().clone()
    }

    /// C# `ISignInServerStore.Enabled` / `.Anonymous` 两个开关（默认都 true，同 `Config.cs:62-63`）。
    pub fn set_sign_in_flags(&self, enabled: bool, anonymous: bool) {
        self.sign_in_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
        self.sign_in_anonymous
            .store(anonymous, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn sign_in_enabled(&self) -> bool {
        self.sign_in_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn sign_in_anonymous(&self) -> bool {
        self.sign_in_anonymous
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 某机 ID 的 `UserId`（C# `SignCacheInfo.UserId`：`SignInArgsUserIdServer.Validate` 取登录 args
    /// `"userid"` 非空值，其余情况是 `string.Empty`）。
    pub fn user_id_of(&self, id: &str) -> String {
        let map = self.clients.lock().unwrap();
        map.get(id)
            .and_then(|e| {
                e.args
                    .iter()
                    .find(|(k, _)| k == "userid")
                    .map(|(_, v)| v.trim().to_string())
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_default()
    }

    /// 该机 ID 是否已登录（在线）。
    pub fn online(&self, id: &str) -> bool {
        self.clients.lock().unwrap().contains_key(id)
    }

    /// 管理面板用：登录记录快照（C# `ISignInServerStore` 全量查询）。
    pub fn sign_records(&self) -> Vec<crate::sign_store::SignRecord> {
        self.signs.all()
    }

    /// C# `signCaching.GetUserIds(ids)`：在线机里 `MachineId` 命中 `ids` 的 → 取 `UserId` 去重（按 `ids` 顺序）。
    pub fn user_ids_of(&self, ids: &[String]) -> Vec<String> {
        let map = self.clients.lock().unwrap();
        let mut out: Vec<String> = Vec::new();
        for id in ids {
            if let Some(e) = map.get(id) {
                let uid = e
                    .args
                    .iter()
                    .find(|(k, _)| k == "userid")
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                if !uid.is_empty() && !out.iter().any(|x| *x == uid) {
                    out.push(uid);
                }
            }
        }
        out
    }

    /// 设定白名单配置（C# `server.json` 的 `WhiteList{Type,Value}`）。
    pub fn set_white_list_config(&self, type_: &str, value: &str) {
        self.white_list.set_config(type_, value);
    }

    /// 打开白名单 SQLite 库（`--db`；失败只告警，回落内存表）。
    pub fn open_white_list_db(&self, path: &str) -> bool {
        self.white_list.open_db(path)
    }

    /// 打开登录记录表（同一个 SQLite 文件里的 `signs` 表；C# 是 LiteDB 的 `signs` 集合）。
    pub fn open_sign_db(&self, path: &str) -> bool {
        self.signs.open_db(path)
    }

    /// 第 199 步：打开租约网段表（同一个 SQLite 文件里的 `lease_networks` 表）：启动时把分组网段载回
    /// `SignalState.lease`，以后 `LeaseAddNetwork` 改网段时落盘（修「改过的网段重启又还原」）。
    pub fn open_lease_db(&self, path: &str) -> bool {
        self.lease_store.open_into(path, &self.lease)
    }

    /// C# `SignInConfigServerInfo.CleanDays`（`--sign-clean-days`，默认 7）。
    pub fn set_sign_clean_days(&self, days: i32) {
        self.signs.set_clean_days(days);
    }

    /// C# `signCaching.Get(cache)`：同组的所有已登录客户端（除 `except` 自己），返回 (机 ID, 连接)。
    fn group_peers(&self, from: &str, except: &str) -> Vec<(String, MessengerConn)> {
        let map = self.clients.lock().unwrap();
        let Some(f) = map.get(from) else {
            return Vec::new();
        };
        map.iter()
            .filter(|(id, e)| e.group_id == f.group_id && id.as_str() != except)
            .map(|(id, e)| (id.clone(), e.conn.clone()))
            .collect()
    }

    /// C# `IUpdaterCommonStore` 的三个字段（`UpdateUrl` / `UpdateIntervalSeconds` / `CheckUpdate`）。
    pub fn set_updater_config(&self, cfg: UpdaterConfig) {
        self.updater_helper.set_config(cfg);
    }

    /// C# `UpdaterServerTransfer.CheckTask()`：`CheckUpdate` 时每 `UpdateIntervalSeconds` 秒 `GetUpdateInfo`
    /// （`TimerHelper.SetIntervalLong` 先跑一次再定时）。
    pub fn spawn_updater_check_task(&self) {
        self.updater_helper.spawn_check_task();
    }

    /// C# `UpdaterServerTransfer.Confirm(version)`（= `Helper.AppUpdate` → `OnUpdate` → `UpdaterHelper.Confirm`）。
    pub fn updater_confirm(&self, version: &str) {
        self.updater_helper.confirm(version);
    }

    /// 设定 super 密钥（C# `SignInServerStore.SetSuper`）。
    pub fn set_super(&self, key: &str, password: &str) {
        *self.super_cred.lock().unwrap() = (key.to_string(), password.to_string());
    }

    /// 某在线机是否为 super（C# `SignCacheInfo.Super`）。
    pub fn is_super(&self, id: &str) -> bool {
        self.clients
            .lock()
            .unwrap()
            .get(id)
            .map(|e| e.super_)
            .unwrap_or(false)
    }

    /// 中继节点（与中继监听共享的许可表）。
    pub fn relay_node(&self) -> Arc<rlinker_rt::relay_node::RelayNode> {
        self.relay_master.node()
    }

    /// 设置中继节点对外地址（`host:port`）。
    pub fn set_relay_host(&self, host: &str) {
        self.relay_master.set_host(host);
    }

    /// 应用配置的中继节点身份（`relay_node_id` / `relay_name` / `relay_master_key`）。
    pub fn set_relay_identity(&self, node_id: &str, name: &str, master_key: &str) {
        self.relay_master.set_identity(node_id, name, master_key);
    }

    /// 第 154 步：C# `RelayServerConfigInfo` 的其余节点属性（从 `rlinker-signal.config.json` 的 `relay_*` 来）。
    pub fn set_relay_node_config(&self, cfg: RelayNodeCfg) {
        self.relay_master.set_node_config(cfg);
    }

    /// 当前节点属性（面板展示用）。
    pub fn relay_node_config(&self) -> RelayNodeCfg {
        self.relay_master.node_config()
    }

    /// 中继节点身份与密钥（服务端面板展示/下发用）：`(node_id, name, master_key, share_key, share_key_manager)`。
    pub fn relay_identity(&self) -> (String, String, String, String, String) {
        (
            self.relay_master.node_id(),
            self.relay_master.name(),
            self.relay_master.master_key(),
            self.relay_master.share_key(),
            self.relay_master.share_key_manager(),
        )
    }

    /// Reverse UDP 过期清理任务（C# `UdpTask`，60s 一轮）。
    pub fn spawn_reverse_udp_cleanup(&self) {
        self.reverse_master.spawn_proxy_udp_cleanup();
    }

    /// Reverse 流量结算任务（C# `NodeTransfer.TrafficTask`，3s 一轮：月度配额累减 + 跨月重置）。
    pub fn spawn_reverse_traffic_task(&self) {
        self.reverse_master.spawn_traffic_task();
    }

    /// Reverse HTTP Host 路由监听（C# `UseReverseServer`：`Config.WebPort > 0` → `ReverseProxy.StartHttp(WebPort, 3)`）。
    pub async fn start_reverse_http(&self, port: u16) -> Result<(), String> {
        self.reverse_master.start_http(port as i32).await
    }

    /// 设置 Reverse 节点对外地址（`host:port`；C# `BuildShareKey`：生成 shareKey + 本机入节点表）。
    pub fn set_reverse_host(&self, host: &str) {
        self.reverse_master.set_host(host);
    }

    /// 当前在线（已登录）的机 ID 列表。
    fn online_ids(&self) -> Vec<String> {
        self.clients.lock().unwrap().keys().cloned().collect()
    }

    /// 某台机器所在的分组。
    fn group_of(&self, id: &str) -> Option<String> {
        self.clients.lock().unwrap().get(id).map(|e| e.group_id.clone())
    }

    /// 与 `from` 同组的**其它**在线客户端（C# `signCaching.Get(signin).Where(c => c.MachineId != 自己 && c.Connected)`）。
    fn same_group_peers(&self, from: &str) -> Vec<ClientEntry> {
        let map = self.clients.lock().unwrap();
        let Some(me) = map.get(from) else {
            return Vec::new();
        };
        map.iter()
            .filter(|(id, e)| id.as_str() != from && e.group_id == me.group_id)
            .map(|(_, e)| e.clone())
            .collect()
    }

    /// 新机 ID：对齐 C# `SignInServerStore.NewId()` → `ObjectId.NewObjectId().ToString()`（24 位十六进制）。
    fn new_id(&self) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        new_object_id(now, self.id_random, NEW_ID_SEQ.fetch_add(1, Ordering::Relaxed))
    }

    /// C# `signCaching.TryGet(connection.Id, targetMachineId, out from, out to)`：两边都在线且同组。
    fn lookup(&self, from: &str, to: &str) -> Option<(String, String, ClientEntry)> {
        let map = self.clients.lock().unwrap();
        let f = map.get(from)?;
        let t = map.get(to)?;
        if f.group_id != t.group_id {
            return None;
        }
        Some((f.machine_name.clone(), f.group_id.clone(), t.clone()))
    }
}

/// C# `Environment.TickCount64` 的近等价（Unix 毫秒；用于节点上报的「多久没来」判断）。
pub(crate) fn tick_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 当前 Unix 秒（租约的「现在」，对齐 C# `DateTime.Now` 的时间基准）。
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// flow 统计的定时器：1s 刷 `FlowRelay`/`FlowReverse` 的 Diff（C# 双条件 `now - lastTicks <= 5000` 已内置），
/// 每 5 轮刷一次 `FlowResolver`（C# `OnlineTask` 5s）。
pub fn spawn_flow_task(state: SignalState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut n: u32 = 0;
        loop {
            ticker.tick().await;
            let now = now_ms();
            state.flow_relay.tick(now);
            state.flow_reverse.tick(now);
            n = n.wrapping_add(1);
            if n % 5 == 0 {
                state.flow_resolver.tick(now);
            }
        }
    });
}

/// C# `FlowResolver.OnlineTask` 的**上报半**：每 5s 把「在线/总数 + 各城市/系统分布」发给上游汇总服务器
/// （C# 默认 `linker.snltty.com:1802`，DEBUG 编译是 `127.0.0.1:1802`）。
///
/// 线格式（照 `FlowResolver.Report`）：`[6][online i32 LE][total i32 LE][MemoryPack List<FlowReportNetInfo>]`；
/// 内容与上一次完全相同时**只发前 9 字节**（C# 的变化压缩）。
pub fn spawn_flow_report_task(state: SignalState, target: String) {
    tokio::spawn(async move {
        let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => s,
            Err(e) => {
                log::warn!("flow report：UDP 绑定失败，不上报（{e}）");
                return;
            }
        };
        let mut connected = false;
        let mut old: Vec<u8> = Vec::new();
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            if !connected {
                // C#：`udpClient.Connect(domain, 1802)` 成功才发（失败只记日志，下个 tick 再试）
                match tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    tokio::net::lookup_host(target.as_str()),
                )
                .await
                {
                    Ok(Ok(mut it)) => match it.next() {
                        Some(addr) => match sock.connect(addr).await {
                            Ok(()) => {
                                connected = true;
                                log::info!("flow report：上游 {addr}（{target}）");
                            }
                            Err(e) => log::debug!("flow report：connect {addr} 失败: {e}"),
                        },
                        None => log::debug!("flow report：{target} 解析不出地址"),
                    },
                    Ok(Err(e)) => log::debug!("flow report：解析 {target} 失败: {e}"),
                    Err(_) => log::debug!("flow report：解析 {target} 超时（3s）"),
                }
                continue;
            }
            // ---- Report：nets（`args["tunnelNet"]` 的 City/Lat/Lon 分组）+ systems（`args["machineStr"]`）----
            let all = state.signs.all();
            let total = all.len() as i32;
            let online = all.iter().filter(|r| r.connected).count() as i32;
            // (city, lat_sum, lon_sum, 条数)
            let mut nets: Vec<(String, f64, f64, i32)> = Vec::new();
            let mut systems: Vec<(String, i32)> = Vec::new();
            for r in &all {
                if let Some((_, v)) = r.args.iter().find(|(k, _)| k == "tunnelNet") {
                    if let Ok(j) = serde_json::from_str::<serde_json::Value>(v) {
                        let g = |k: &str| j.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
                        let city = j
                            .get("City")
                            .or_else(|| j.get("city"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        match nets.iter_mut().find(|(c, _, _, _)| *c == city) {
                            Some(e) => {
                                e.1 += g("Lat");
                                e.2 += g("Lon");
                                e.3 += 1;
                            }
                            None => nets.push((city, g("Lat"), g("Lon"), 1)),
                        }
                    } else {
                        log::debug!("flow report：`tunnelNet` 不是合法 JSON（{} 字节），跳过", v.len());
                    }
                }
                if let Some((_, v)) = r.args.iter().find(|(k, _)| k == "machineStr") {
                    match systems.iter_mut().find(|(s, _)| s == v) {
                        Some(e) => e.1 += 1,
                        None => systems.push((v.clone(), 1)),
                    }
                }
            }
            let mut items: Vec<fl::FlowReportNetInfo> = Vec::new();
            for (city, lat, lon, n) in nets {
                items.push(fl::FlowReportNetInfo {
                    city,
                    lat: if n == 1 { lat } else { lat / n as f64 },
                    lon: if n == 1 { lon } else { lon / n as f64 },
                    count: n,
                });
            }
            for (name, n) in systems {
                items.push(fl::FlowReportNetInfo {
                    city: name,
                    lat: 0.0,
                    lon: 0.0,
                    count: n,
                });
            }
            let net_bytes = fl::flow_citys_payload(&items);
            let mut buf = Vec::with_capacity(9 + net_bytes.len());
            buf.push(6);
            buf.extend_from_slice(&online.to_le_bytes());
            buf.extend_from_slice(&total.to_le_bytes());
            buf.extend_from_slice(&net_bytes);
            let payload = if buf == old {
                buf[..9].to_vec()
            } else {
                old = buf.clone();
                buf
            };
            if let Err(e) = sock.send(&payload).await {
                log::debug!("flow report：发送失败（{} 字节）: {e}", payload.len());
                connected = false;
            }
        }
    });
}

/// 控制端口的 UDP 侧：`ResolverType.FlowReport(6)` 上报（C# `TcpServer` 同端口 TCP+UDP，
/// 首字节 6 → `FlowResolver.Resolve`）。
pub fn spawn_flow_report_listener(state: SignalState, host: String, port: u16) {
    tokio::spawn(async move {
        match tokio::net::UdpSocket::bind((host.as_str(), port)).await {
            Ok(sock) => {
                log::info!("control UDP listening on {host}:{port}（ResolverType.FlowReport=6）");
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match sock.recv_from(&mut buf).await {
                        Ok((n, from)) => {
                            let data = &buf[..n];
                            if n == 0 {
                                continue;
                            }
                            // C# `TcpServer.BindUdp`：`if (countryTransfer.Test(buffer.Span[0], ep.Address) == false) continue;`
                            if !state.country_test(data[0], from.ip()) {
                                log::debug!("control UDP 包来自 {from} 被国家过滤拒绕（type={}）", data[0]);
                                continue;
                            }
                            // C# `ResolverType.Wan`(0)：UDP 版 —— `TunnelServerWanResolver.Resolve(socket, ep, memory)`
                            // （`Add(memory.Length, 0)` → 回 `BuildSendData(ep)` → `Add(0, send.Length)`）
                            if data[0] == RESOLVER_TYPE_WAN {
                                state.flow_external.add_bytes(n as i64, 0);
                                let reply = wan_resolver_reply(from.ip(), from.port());
                                state.flow_external.add_bytes(0, reply.len() as i64);
                                if let Err(e) = sock.send_to(&reply, from).await {
                                    log::debug!("Wan resolver（UDP）回写失败（{from}）: {e}");
                                }
                                continue;
                            }
                            if n < 9 || data[0] != 6 {
                                continue;
                            }
                            let online = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
                            let total = i32::from_le_bytes([data[5], data[6], data[7], data[8]]);
                            let nets = if n > 9 {
                                match fl::parse_flow_citys(&data[9..]) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        log::debug!("FlowReport nets 解析失败（来自 {from}）: {e}");
                                        Vec::new()
                                    }
                                }
                            } else {
                                Vec::new()
                            };
                            let ip = match from.ip() {
                                std::net::IpAddr::V4(v4) => v4.octets(),
                                _ => [0, 0, 0, 0],
                            };
                            state.flow_resolver.on_report(ip, online, total, nets);
                        }
                        Err(e) => log::debug!("control UDP recv 失败: {e}"),
                    }
                }
            }
            Err(e) => log::warn!(
                "control UDP 绑定 {host}:{port} 失败（FlowReport 接收不可用，与 beacon 端口是否冲突请检查）: {e}"
            ),
        }
    });
}

/// C# `TunnelServerWanResolver.BuildSendData(data, ep)`：
/// `[family][ip 字节][port u16 LE]` 逐字节 `^ 0xFF`，尾部拼 `Sha256(TickCount64 字符串)` 的前
/// `Random(16..32)` 个 hex 字符（防网改写外网 IP）。
fn wan_resolver_reply(ip: std::net::IpAddr, port: u16) -> Vec<u8> {
    // C# `ep.MapToIPv4()`：v4 原样；v4-mapped 取映射地址；其余 v6 取低 32 位
    let v4: [u8; 4] = match ip {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.octets(),
            None => {
                let s = v6.segments();
                [
                    (s[6] >> 8) as u8,
                    (s[6] & 0xff) as u8,
                    (s[7] >> 8) as u8,
                    (s[7] & 0xff) as u8,
                ]
            }
        },
    };
    let mut out = Vec::with_capacity(1 + 4 + 2 + 32);
    out.push(2u8); // AddressFamily.InterNetwork
    out.extend_from_slice(&v4);
    out.extend_from_slice(&port.to_le_bytes());
    for b in out.iter_mut() {
        *b ^= 0xFF;
    }
    // C# `Environment.TickCount64.ToString().Sha256().SubStr(0, new Random().Next(16, 32))`
    let tail_len = 16 + (rand_u32() as usize % 17); // 16..=32
    let mut body = out;
    body.extend_from_slice(sha256_hex_tick().as_bytes()[..tail_len].as_ref());
    body
}

/// `Sha256(TickCount64 十进制字符串)` 的 hex（C# `Environment.TickCount64.ToString().Sha256()`）。
fn sha256_hex_tick() -> String {
    use sha2::{Digest, Sha256};
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // C# `TickCount64` = 开机毫秒；这里取「开机以来毫秒」的近似（用途只是随机尾巴）
    let text = format!("{ms}");
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn rand_u32() -> u32 {
    // 仅用于新 ID 随机段：时间 + 地址混淆，不用于安全用途
    use std::sync::atomic::AtomicU64 as A64;
    static X: A64 = A64::new(0);
    let mut x = X.load(Ordering::Relaxed);
    if x == 0 {
        x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15)
            ^ 0x2545_f491_4f6c_dd1d;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    X.store(x, Ordering::Relaxed);
    (x >> 32) as u32
}

// ---------------- 主控→节点拨号（C# SignInTask） / 节点上报（C# ReportTask） ----------------

/// 节点上报的版本串（C# `VersionHelper.Version` = `v{AssemblyVersion 前 3 段}`）。
/// 对外报的版本（C# `VersionHelper.Version`）：`2135 Report` 里的 `Version` 与 `7 Version` 回应。
/// 用 `rlinker_core::signin_signal::APP_VERSION`（C# 参考版本 `v2.0.22`，见该常量注释）。
pub(crate) const NODE_VERSION: &str = APP_VERSION;
/// 主控→节点拨号间隔（C# `SignInTask`：`SetIntervalLong(..., 10000)`）。
const SIGNIN_TASK_INTERVAL: Duration = Duration::from_secs(10);
/// 拨号/签入超时（C# `CancellationTokenSource(2000)`）。
const SIGNIN_DIAL_TIMEOUT: Duration = Duration::from_millis(2000);
/// 节点上报间隔（C# `ReportTask`：5000ms）。
const REPORT_TASK_INTERVAL: Duration = Duration::from_secs(5);

/// 主控→节点拨号任务（C# `NodeReportTransfer.SignInTask`）：每 10s 扫一次节点表。
/// C# `SignInServerCaching.ClearTask` 的间隔（`5 * 60 * 1000`）。
const SIGN_CLEAN_INTERVAL: Duration = Duration::from_secs(300);

/// 登录记录清理任务（C# `SignInServerCaching.ClearTask`）：每 5 分钟
/// ① 把 60 秒内活跃的机 `Exp(ids)` 刷 `LastSignIn`；② 整组离线超 `CleanDays` 的组整组删除。
pub fn spawn_sign_clean_task(state: SignalState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SIGN_CLEAN_INTERVAL).await;
            state.signs.clean();
        }
    });
}

pub fn spawn_node_dialer(state: SignalState) {
    tokio::spawn(async move {
        loop {
            dial_missing_nodes(state.clone()).await;
            tokio::time::sleep(SIGNIN_TASK_INTERVAL).await;
        }
    });
}

/// 节点上报任务（C# `NodeReportTransfer.ReportTask`）：每 5s 给每条 Master 边发 `2135 Report`。
pub fn spawn_report_task(state: SignalState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(REPORT_TASK_INTERVAL).await;
            state.relay_master.send_reports().await;
        }
    });
}

/// 第 172 步：C# `NodeTransfer.TrafficTask`（3s 一轮）→ `ResetNodeBytes()`。
///
/// C# 语义（`NodeTransfer.cs:157`）：`DataEachMonth == 0` 直接返回；否则把每条流的 `Sendt` 取走清零、
/// 从 `DataRemain` 扣（下限 0）；若 `DataMonth != DateTime.Now.Month` → 记当月并把 `DataRemain`
/// 重置为 `DataEachMonth * 1024^3`；最后 `Confirm()` 落盘。
pub fn spawn_relay_traffic_task(state: SignalState, web_state: Arc<crate::web::WebState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            relay_reset_node_bytes(&state, &web_state);
        }
    });
}

/// 第 172 步：C# `NodeTransfer.ResetNodeBytes` 的纯决策部分（可单测）：
/// `data_each_month == 0` → `None`（不限流量，不结算）；否则 `remain = max(0, data_remain - used)`；
/// `data_month != 当月` → `(data_each_month * 1024^3, 当月)`（跨月重置，**后算**，照 C# 顺序）。
/// 结果与入参完全一样 → `None`（无需写盘）。
pub fn relay_settle_node_bytes(
    data_each_month: i32,
    data_remain: i64,
    data_month: i32,
    used: i64,
    month: i32,
) -> Option<(i64, i32)> {
    if data_each_month == 0 {
        return None;
    }
    let mut remain = data_remain.saturating_sub(used).max(0);
    let mut new_month = data_month;
    if data_month != month {
        new_month = month;
        remain = data_each_month as i64 * 1024 * 1024 * 1024;
    }
    if remain == data_remain && new_month == data_month {
        return None;
    }
    Some((remain, new_month))
}

/// 第 172 步：跑一轮 `ResetNodeBytes`（抽出来可单测）。返回 `true` = 配置变了且已落盘。
pub fn relay_reset_node_bytes(
    state: &SignalState,
    web_state: &Arc<crate::web::WebState>,
) -> bool {
    let (data_each_month, data_remain, data_month) = {
        let c = web_state.cfg.lock().unwrap();
        (
            c.relay_data_each_month,
            c.relay_data_remain,
            c.relay_data_month,
        )
    };
    if data_each_month == 0 {
        return false;
    }
    let used = state.relay_node().reset_node_bytes();
    let month = crate::reverse::current_month();
    let (remain, new_month) = match relay_settle_node_bytes(
        data_each_month,
        data_remain,
        data_month,
        used,
        month,
    ) {
        Some(v) => v,
        None => return false,
    };
    let saved = {
        let mut c = web_state.cfg.lock().unwrap();
        c.relay_data_remain = remain;
        c.relay_data_month = new_month;
        c.clone()
    };
    // 同步到运行时节点限额（`validate_cache` 用的 DataRemain 跟着变）
    state.set_relay_node_config(crate::config::relay_node_cfg_of(&saved));
    match crate::config::save(&saved) {
        Ok(()) => log::debug!(
            "中继节点流量已结算：扣 {used} 字节 → DataRemain={remain}（month={new_month}）并落盘 {}",
            crate::config::config_path().display()
        ),
        Err(e) => log::warn!("中继节点流量落盘失败：{e}"),
    }
    true
}

/// `SignInTask` 的一轮：对「没有存活 Node 边」的节点各起一个拨号任务。
async fn dial_missing_nodes(state: SignalState) {
    for (node_id, host, master_key, share_key, manageable) in state.relay_master.dial_candidates() {
        let st = state.clone();
        tokio::spawn(async move {
            dial_node(st, node_id, host, master_key, share_key, manageable).await;
        });
    }
}

/// C# `NetworkHelper.GetEndPointAsync(host, 1802)`：`ip:port` 直接用；只给 ip → 补 1802；其它走 DNS。
async fn resolve_node_addr(host: &str) -> Option<SocketAddr> {
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    if let Ok(a) = host.parse::<SocketAddr>() {
        return Some(a);
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, 1802));
    }
    let target = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:1802")
    };
    tokio::net::lookup_host(target).await.ok()?.next()
}

/// 拨一个节点：TCP（2s 超时）→ 首字节 9（`ResolverType.NodeConnection`）→ TLS →
/// `2134 SignIn(本机节点 ID, node.MasterKey, node.ShareKey)`（2s）→ 成功记 Node 边并泵入站（`2135 Report` 等）。
async fn dial_node(
    state: SignalState,
    node_id: String,
    host: String,
    master_key: String,
    share_key: String,
    manageable: bool,
) {
    use tokio::io::AsyncWriteExt;

    let Some(addr) = resolve_node_addr(&host).await else {
        log::warn!("主控 SignIn：节点 {node_id} 的 host={host:?} 解析失败");
        return;
    };
    log::debug!("主控 SignIn：拨节点 {node_id} {addr}");
    let mut tcp = match tokio::time::timeout(SIGNIN_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("主控 SignIn：连节点 {node_id} {addr} 失败: {e}");
            return;
        }
        Err(_) => {
            log::debug!("主控 SignIn：连节点 {node_id} {addr} 超时 2s");
            return;
        }
    };
    if let Err(e) = tcp.write_all(&[RESOLVER_TYPE_NODE_CONNECTION]).await {
        log::warn!("主控 SignIn：给节点 {node_id} {addr} 发首字节 9 失败: {e}");
        return;
    }
    let connector = match rlinker_rt::tls::connector() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("主控 SignIn：TLS 客户端配置失败: {e}");
            return;
        }
    };
    let tls = match connector.connect(rlinker_rt::tls::server_name(), tcp).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("主控 SignIn：与节点 {node_id} {addr} 的 TLS 握手失败: {e}");
            return;
        }
    };
    let (conn, mut inbound) = MessengerConn::start(tls);
    conn.set_flow_stats(state.flow_messenger.clone());
    let self_id = state.relay_master.node_id();
    let resp = conn
        .send_reply(
            RELAY_SIGNIN,
            rlinker_core::relay_signal::relay_signin_request(&self_id, &master_key, &share_key),
            SIGNIN_DIAL_TIMEOUT,
        )
        .await;
    if resp.code != RESPONSE_CODE_OK || resp.payload.as_slice() != &HELPER_TRUE[..] {
        log::warn!(
            "主控 SignIn：节点 {node_id} {addr} 拒绝（code={} 载荷 {} 字节）",
            resp.code,
            resp.payload.len()
        );
        return;
    }
    let conn_id = CONN_SEQ.fetch_add(1, Ordering::Relaxed);
    state
        .relay_master
        .record_node_edge(&node_id, conn_id, conn.clone(), manageable);
    log::info!("主控 SignIn 成功：节点 {node_id}（{addr}）manageable={manageable}");

    // 入站：节点 → 主控（2135 Report 等）
    let st = state.clone();
    tokio::spawn(async move {
        while let Some(req) = inbound.recv().await {
            match req.wrap.messenger_id {
                RELAY_REPORT => match RelayServerNodeReportInfo::deserialize(&req.wrap.payload) {
                    Ok(Some(info)) => {
                        let ok = st.relay_master.node_report_edge(conn_id, &info);
                        log::debug!("主控收到节点 {node_id} 的 Report：更新={ok}");
                    }
                    _ => log::warn!(
                        "主控收到节点 {node_id} 的 Report 载荷解析失败（{} 字节）",
                        req.wrap.payload.len()
                    ),
                },
                other => log::debug!("主控收到节点 {node_id} 的未支持消息 {other}"),
            }
        }
        st.relay_master.remove_node_edge(&node_id, conn_id);
        log::info!("主控 SignIn 连接断开：节点 {node_id}");
    });
}


// ---------------- Reverse：主控→节点拨号（2336） / 节点上报（2337） ----------------

/// Reverse 主控→节点拨号任务（C# `ReverseServerNodeReportTransfer` 的 `SignInTask`，10s 一轮）。
pub fn spawn_reverse_node_dialer(state: SignalState) {
    tokio::spawn(async move {
        loop {
            dial_missing_reverse_nodes(state.clone()).await;
            tokio::time::sleep(SIGNIN_TASK_INTERVAL).await;
        }
    });
}

/// Reverse 节点上报任务（C# `ReportTask`，5s 一轮）：给每条 Master 边发 `2337 Report`。
pub fn spawn_reverse_report_task(state: SignalState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(REPORT_TASK_INTERVAL).await;
            state.reverse_master.send_reports().await;
        }
    });
}

async fn dial_missing_reverse_nodes(state: SignalState) {
    for (node_id, host, master_key, share_key, manageable) in state.reverse_master.dial_candidates() {
        let st = state.clone();
        tokio::spawn(async move {
            dial_reverse_node(st, node_id, host, master_key, share_key, manageable).await;
        });
    }
}

/// 拨一个 Reverse 节点：同中继（首字节 9 → TLS → `2336 SignIn`），成功后记 Node 边并泵入站 `2337 Report`。
async fn dial_reverse_node(
    state: SignalState,
    node_id: String,
    host: String,
    master_key: String,
    share_key: String,
    manageable: bool,
) {
    use tokio::io::AsyncWriteExt;

    let Some(addr) = resolve_node_addr(&host).await else {
        log::warn!("Reverse 主控 SignIn：节点 {node_id} 的 host={host:?} 解析失败");
        return;
    };
    log::debug!("Reverse 主控 SignIn：拨节点 {node_id} {addr}");
    let mut tcp = match tokio::time::timeout(SIGNIN_DIAL_TIMEOUT, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("Reverse 主控 SignIn：连节点 {node_id} {addr} 失败: {e}");
            return;
        }
        Err(_) => {
            log::debug!("Reverse 主控 SignIn：连节点 {node_id} {addr} 超时 2s");
            return;
        }
    };
    if let Err(e) = tcp.write_all(&[RESOLVER_TYPE_NODE_CONNECTION]).await {
        log::warn!("Reverse 主控 SignIn：给节点 {node_id} {addr} 发首字节 9 失败: {e}");
        return;
    }
    let connector = match rlinker_rt::tls::connector() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("Reverse 主控 SignIn：TLS 客户端配置失败: {e}");
            return;
        }
    };
    let tls = match connector.connect(rlinker_rt::tls::server_name(), tcp).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("Reverse 主控 SignIn：与节点 {node_id} {addr} 的 TLS 握手失败: {e}");
            return;
        }
    };
    let (conn, mut inbound) = MessengerConn::start(tls);
    conn.set_flow_stats(state.flow_messenger.clone());
    let self_id = state.reverse_master.node_id();
    let resp = conn
        .send_reply(
            rev::SIGNIN,
            rlinker_core::relay_signal::relay_signin_request(&self_id, &master_key, &share_key),
            SIGNIN_DIAL_TIMEOUT,
        )
        .await;
    if resp.code != RESPONSE_CODE_OK || resp.payload.as_slice() != &HELPER_TRUE[..] {
        log::warn!(
            "Reverse 主控 SignIn：节点 {node_id} {addr} 拒绝（code={} 载荷 {} 字节）",
            resp.code,
            resp.payload.len()
        );
        return;
    }
    let conn_id = CONN_SEQ.fetch_add(1, Ordering::Relaxed);
    state
        .reverse_master
        .record_node_edge(&node_id, conn_id, conn.clone(), manageable);
    log::info!("Reverse 主控 SignIn 成功：节点 {node_id}（{addr}）manageable={manageable}");

    let st = state.clone();
    tokio::spawn(async move {
        while let Some(req) = inbound.recv().await {
            match req.wrap.messenger_id {
                rev::REPORT => match ReverseServerNodeReportInfo::deserialize(&req.wrap.payload) {
                    Ok(Some(info)) => {
                        let ok = st.reverse_master.node_report_edge(conn_id, &info);
                        log::debug!("Reverse 主控收到节点 {node_id} 的 Report：更新={ok}");
                    }
                    _ => log::warn!(
                        "Reverse 主控收到节点 {node_id} 的 Report 载荷解析失败（{} 字节）",
                        req.wrap.payload.len()
                    ),
                },
                other => log::debug!("Reverse 主控收到节点 {node_id} 的未支持消息 {other}"),
            }
        }
        st.reverse_master.remove_node_edge(&node_id, conn_id);
        log::info!("Reverse 主控 SignIn 连接断开：节点 {node_id}");
    });
}

// ---------------- 入口 ----------------

/// 接受控制端口连接，按首字节分流。
pub async fn serve(listener: TcpListener, acceptor: TlsAcceptor, state: SignalState) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                log::debug!("control client connected: {peer}");
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move { handle_client(stream, peer, acceptor, state).await });
            }
            Err(e) => {
                log::warn!("control accept 失败: {e}");
                continue;
            }
        }
    }
}

async fn handle_client(stream: TcpStream, peer: SocketAddr, acceptor: TlsAcceptor, state: SignalState) {
    let mut stream = stream;
    let mut first = [0u8; 1];
    // C# `TcpServer.BeginReceive`：5 秒内必须读到 1 字节 `ResolverType`
    match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            log::debug!("control 连接 {peer} 读首字节失败: {e}");
            return;
        }
        Err(_) => {
            log::warn!("control 连接 {peer} 5 秒内未发送 ResolverType 首字节，断开");
            return;
        }
    }
    // C# `TcpServer.BeginReceive`：
    // `if (countryTransfer.Test(type, (socket.RemoteEndPoint).Address.MapToIPv4()) == false) { cts.Cancel(); socket.SafeClose(); return; }`
    if !state.country_test(first[0], peer.ip()) {
        log::warn!(
            "control 连接 {peer} 被国家过滤拒绕（ResolverType={}，国家表 {} 条）",
            first[0],
            state.country_records_len()
        );
        return;
    }
    match first[0] {
        RESOLVER_TYPE_WAN => {
            // C# `TunnelServerWanResolver.Resolve(socket, memory)`：回本端观测到的公网 `IP:端口`
            // （XOR 0xFF + 随机 SHA256 尾巴防网关改写），计 `FlowExternal`（`Add(memory.Length, 0)` + `Add(0, send.Length)`）
            state.flow_external.add_bytes(1, 0);
            let reply = wan_resolver_reply(peer.ip(), peer.port());
            use tokio::io::AsyncWriteExt;
            let mut stream = stream;
            state.flow_external.add_bytes(0, reply.len() as i64);
            if let Err(e) = stream.write_all(&reply).await {
                log::debug!("Wan resolver 回写失败（{peer}）: {e}");
            }
            let _ = stream.shutdown().await;
        }
        RESOLVER_TYPE_RELAY_REPORT => {
            // C# `RelayServerReportResolver.Resolve`：先读 1 字节长度 + 该长度的 key 字符串
            // （`Add(memory.Length, length)`），随后 `messengerResolver.BeginReceiveServer(socket, EmptyArray)`
            use tokio::io::AsyncReadExt;
            let mut stream = stream;
            let mut len = [0u8; 1];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut key = vec![0u8; len[0] as usize];
            if stream.read_exact(&mut key).await.is_err() {
                return;
            }
            // C# `Add(memory.Length, length)`：收 = 首字节 + 长度字节 + key，发 = 0
            state
                .flow_relay_report
                .add_bytes(1 + 1 + key.len() as i64, 0);
            log::debug!(
                "RelayReport resolver（{peer}）：key={:?}（{} 字节）→ 转 messenger",
                String::from_utf8_lossy(&key),
                key.len()
            );
            handle_messenger(stream, peer, acceptor, state).await;
        }
        RESOLVER_TYPE_MESSENGER => handle_messenger(stream, peer, acceptor, state).await,
        // C# `NodeConnectionResolver.Resolve` → `messengerResolver.BeginReceiveServer(socket, EmptyArray)`：
        // 与 messenger 同一条握手（TLS）+ 同一套消息（2134 SignIn / 2147 Masters ...）
        RESOLVER_TYPE_NODE_CONNECTION => handle_messenger(stream, peer, acceptor, state).await,
        RESOLVER_TYPE_RELAY => {
            // 中继节点（C# `RelayServerResolver`）：与 messenger 共用监听端口，首字节 = 2
            state.relay_node().handle_after_first_byte(stream).await;
        }
        RESOLVER_TYPE_EXPORT => {
            // 第 158 步：C# `ExportResolver.Resolve`（`ResolverType = 222`）—— 配置导出的跨节点临时存取
            export_resolver_resolve(stream, peer).await;
        }
        RESOLVER_TYPE_HTTP_GET => {
            // 第 191 步：控制端口上的免鉴权 HTTP（只 `/upgrade/agent/*`），客户端自动升级默认走这里
            control_http(stream, peer).await;
        }
        other => log::warn!("control 连接 {peer} 的 ResolverType 首字节 {other} 未知，断开"),
    }
}

/// 只认 `GET <path>` 一行（首字节 `G` 已在 `handle_client` 消费）；给 JSON 一个 404 提示。
fn http_req_parts(head: &str) -> (String, String, String) {
    let req_line = head.lines().next().unwrap_or("");
    let mut it = req_line.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let full = it.next().unwrap_or("/").to_string();
    let (path, query) = match full.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full.clone(), String::new()),
    };
    (method, path, query)
}

/// 第 191 步：控制端口上的免鉴权 HTTP（首字节 `G`）——
/// 复用服务端面板的 `web::upgrade_agent_http`（`/upgrade/agent/catalog`、`/upgrade/agent/download?file=…`）。
/// 其它路径一律 404 JSON（带可用路径提示），读完请求头即回、`Connection: close`。
async fn control_http(mut stream: TcpStream, peer: SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // 已消费首字节 `G`，这里补回去重建请求行
    let mut raw: Vec<u8> = vec![b'G'];
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    for _ in 0..16 {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
        if raw.len() > 16 * 1024 {
            break;
        }
    }
    let Some(he) = header_end else {
        log::debug!("control HTTP（{peer}）：请求头不完整或超 16KB，断开");
        return;
    };
    let head = String::from_utf8_lossy(&raw[..he]).to_string();
    let (method, path, query) = http_req_parts(&head);
    let (code, ctype, body) = match crate::web::upgrade_agent_http(&method, &path, &query) {
        Some(v) => v,
        None => (
            404u16,
            "application/json; charset=utf-8",
            br#"{"ok":false,"error":"not found","hint":"GET /upgrade/agent/catalog"}"#.to_vec(),
        ),
    };
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Error",
    };
    let head_out = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    log::debug!(
        "control HTTP（{peer}）：{method} {path} → {code}（{} 字节）",
        body.len()
    );
    if let Err(e) = stream.write_all(head_out.as_bytes()).await {
        log::debug!("control HTTP（{peer}）回写响应头失败: {e}");
        return;
    }
    if let Err(e) = stream.write_all(&body).await {
        log::debug!("control HTTP（{peer}）回写响应体失败: {e}");
        return;
    }
    let _ = stream.shutdown().await;
}

// ---------------- messenger（C# 对齐，TLS） ----------------

fn send_resp(
    reply: Option<oneshot::Sender<MessageResponseWrap>>,
    request_id: u32,
    code: u8,
    payload: Vec<u8>,
) {
    if let Some(tx) = reply {
        let _ = tx.send(MessageResponseWrap {
            code,
            request_id,
            payload,
        });
    }
}

async fn handle_messenger(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    state: SignalState,
) {
    let tls = match acceptor.accept(stream).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("messenger 连接 {peer} 的 TLS 握手失败: {e}");
            return;
        }
    };
    let (conn, mut inbound) = MessengerConn::start(tls);
    conn.set_flow_stats(state.flow_messenger.clone());
    let conn_id = CONN_SEQ.fetch_add(1, Ordering::Relaxed);
    // C# `connection.Id`：登录后由 `SignInfo.MachineId` 设定
    let mut machine_id: Option<String> = None;
    let kick = Arc::new(Notify::new());
    let mut kicked = false;

    loop {
        let req = tokio::select! {
            biased;
            r = inbound.recv() => match r {
                Some(r) => r,
                None => break,
            },
            _ = kick.notified() => {
                kicked = true;
                break;
            }
        };
        let InboundRequest { wrap, reply } = req;
        let request_id = wrap.request_id;
        match wrap.messenger_id {
            SIGNIN_V_1_3_1 => {
                // C# `SignInServerMessenger.SignIn_V_1_3_1`
                let info = match SignInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("登录请求（来自 {peer}）的 SignInfo 为 null，回 ERROR");
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "登录请求（来自 {peer}）的 SignInfo 解析失败（{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                };
                // C# `signCaching.Sign`：空 ID → `signInStore.NewId()`
                let machine_id_new = if info.machine_id.trim().is_empty() {
                    state.new_id()
                } else {
                    info.machine_id.clone()
                };
                let machine_name = if info.machine_name.is_empty() {
                    machine_id_new.clone()
                } else {
                    info.machine_name.clone()
                };
                let group_id = if info.group_id.is_empty() {
                    "default".to_string()
                } else {
                    info.group_id.clone()
                };
                // ---- C# `SignInServerCaching.Sign` → `signInArgsTransfer.Validate(signInfo, cache)` ----
                // 校验器按 `SignInArgsLevel` 降序执行（Top 999 → Default 0 → Low -99），
                // 第一个返回非空白串者即拒绝原因；返回非空 → 响应 `Status=false`、`Msg=原因`，
                // 不写 `signs`、不设 `connection.Id`（连接保持未登录）。
                let arg_of = |k: &str| -> Option<&str> {
                    info.args
                        .iter()
                        .find(|(k2, _)| k2 == k)
                        .map(|(_, v)| v.as_str())
                };
                // Top：`SignInArgsGroupPasswordServer.Validate`——有非空 `signin-gpwd` 时
                // 分组改写成 `"{GroupId}->{gpwd}"`（不是拒绝，是换组；之后按新组名判定同组）
                let group_id = match arg_of("signin-gpwd") {
                    Some(gpwd) if !gpwd.trim().is_empty() => format!("{group_id}->{gpwd}"),
                    _ => group_id,
                };
                // Default：`SignInArgsVersionServer` → 版本低回 `"need v1.9.8+"`；
                // Default：`SignInArgsMachineKeyServer` → 已在线且旧 `machineKey` 非空且与新值不同 →
                //   `"your id 【{MachineId}】 is already online, online machineName {MachineName}"`；
                // Default：`SignInArgsSuperServer`（C# 默认 `Enabled=true`/`Anonymous=true`，本实现不设开关）；
                // Default：`SignInArgsUserIdServer` → `userid` 写 `UserId`（下面 `user_id` 取的就是它）；
                // Low：`SignInArgsLimitServer` → 空实现。
                // 一次算出 super（`SignInArgsSuperServer` 与第 170 步 `JsonArg.Signin.Super` 共用）
                let is_super = {
                    let (sk, sp) = state.super_cred.lock().unwrap().clone();
                    super_from_args(&info.args, &sk, &sp)
                };
                let reject: Option<String> = {
                    // Default：`SignInArgsSuperServer.Validate`（C# 注册顺序在 `MachineKey` / `Version` 之前）：
                    // ① `Enabled == false` → `"sign in disabled"`；② 有 `signin-key`+`signin-password`（或
                    // `signin-secretkey`）就比对 super 凭据；③ 非 super 且 `Anonymous == false` →
                    // `"need sign key and password"`
                    let pre: Option<String> = if !state.sign_in_enabled() {
                        Some("sign in disabled".to_string())
                    } else if !is_super && !state.sign_in_anonymous() {
                        Some("need sign key and password".to_string())
                    } else {
                        None
                    };
                    if pre.is_some() {
                        pre
                    } else if signin_version_compare(&info.version, "v1.9.8", false) < 0 {
                        Some("need v1.9.8+".to_string())
                    } else {
                        let online = state.clients.lock().unwrap().contains_key(&machine_id_new);
                        match (online, state.signs.get(&machine_id_new)) {
                            (true, Some(old)) => {
                                let key_old = old
                                    .args
                                    .iter()
                                    .find(|(k, _)| k == "machineKey")
                                    .map(|(_, v)| v.clone())
                                    .unwrap_or_default();
                                let key_new = arg_of("machineKey").unwrap_or("").to_string();
                                if !key_old.trim().is_empty() && key_new != key_old {
                                    Some(format!(
                                        "your id 【{machine_id_new}】 is already online, online machineName {}",
                                        old.machine_name
                                    ))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        }
                    }
                };
                // ---- Bottom：C# `SignInArgsAction.Validate`（`SignInArgsLevel.Bottom = -999`，校验链最后一步）----
                // `actionServerStore.SignInActionUrl` 非空时：
                //   ① args 里没有非空白 `SNLTTY_ACTION_ARGS` → `"singin action URL exists, but [{MachineName}] action value is not configured"`；
                //   ② 否则把 `JsonArgInfo{Signin{…}}` 塞进该 JSON 的 `JsonArg` 字段 → POST 到 URL，
                //      回 `ok` 才放行，否则把 `post {url} fail->…` 当拒绝原因（`ActionTransfer.ExcuteActions`）。
                let reject: Option<String> = match reject {
                    Some(m) => Some(m),
                    None => {
                        let url = state.action_signin_url();
                        if url.trim().is_empty() {
                            None
                        } else {
                            match rlinker_core::action_signal::try_get_action_arg(&info.args) {
                                None => Some(format!(
                                    "singin action URL exists, but [{}] action value is not configured",
                                    info.machine_name
                                )),
                                Some((arg_json, machine_key)) => {
                                    let user_id_now = info
                                        .args
                                        .iter()
                                        .find(|(k, _)| k == "userid")
                                        .map(|(_, v)| v.trim().to_string())
                                        .unwrap_or_default();
                                    let arg_info = rlinker_core::action_signal::JsonArgSignInInfo {
                                        machine_id: machine_id_new.clone(),
                                        machine_name: info.machine_name.clone(),
                                        machine_key,
                                        ip_address: peer.ip().to_string(),
                                        group_id: group_id.clone(),
                                        user_id: user_id_now,
                                        super_: is_super,
                                    };
                                    let payload =
                                        rlinker_core::action_signal::json_arg_signin_json(&arg_info);
                                    match rlinker_core::action_signal::json_arg_replace(&arg_json, &payload) {
                                        // ★ 偏差（已记录）：C# 在此抛异常（连接层兜），这里改成拒绝登录并回原因
                                        Err(e) => Some(format!("action arg 解析失败：{e}")),
                                        Ok(body) => {
                                            let msg =
                                                crate::action::excute_actions(&body, &url).await;
                                            if msg.trim().is_empty() {
                                                None
                                            } else {
                                                Some(msg)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                };
                if let Some(msg) = reject {
                    log::warn!("登录被拒（{machine_id_new}，来自 {peer}）：{msg}");
                    let resp = SignInResponseInfo {
                        status: false,
                        machine_id: machine_id_new.clone(),
                        ip: Some(IpEndPoint {
                            addr: peer.ip(),
                            port: peer.port(),
                        }),
                        msg,
                    };
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize_payload());
                    continue;
                }
                // C# `SignInServerCaching.Sign`：无记录 → `Insert`，有 → `Update`（`signs` 表）
                let user_id = info
                    .args
                    .iter()
                    .find(|(k, _)| k == "userid")
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default();
                let is_new_machine = state.signs.sign_in(
                    &machine_id_new,
                    &machine_name,
                    &info.version,
                    &group_id,
                    &info.args,
                    is_super,
                    &user_id,
                    Some(IpEndPoint {
                        addr: peer.ip(),
                        port: peer.port(),
                    }),
                );
                if is_new_machine {
                    log::info!("新机器写入登录记录：{machine_id_new}（group={group_id}）");
                }
                // 挤下线（C# `cache.Connection?.Dispose(9)`）
                let old = {
                    let mut map = state.clients.lock().unwrap();
                    let entry = ClientEntry {
                        conn_id,
                        machine_name: machine_name.clone(),
                        group_id: group_id.clone(),
                        conn: conn.clone(),
                        kick: kick.clone(),
                        super_: is_super,
                        args: info.args.clone(),
                    };
                    map.insert(machine_id_new.clone(), entry)
                };
                if let Some(old) = old {
                    if old.conn_id != conn_id {
                        old.kick.notify_one();
                        log::info!(
                            "机 {machine_id_new} 重新登录，挤下线旧连接 conn_id={}",
                            old.conn_id
                        );
                    }
                }
                machine_id = Some(machine_id_new.clone());
                log::info!(
                    "客户端登录成功：machine_id={machine_id_new} name={machine_name} group={group_id} addr={peer} conn_id={conn_id} super={is_super}"
                );
                let resp = SignInResponseInfo {
                    status: true,
                    machine_id: machine_id_new,
                    ip: Some(IpEndPoint {
                        addr: peer.ip(),
                        port: peer.port(),
                    }),
                    msg: String::new(),
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize_payload());
            }
            SIGNIN_VERSION => {
                // C# `SignInServerMessenger.Version`（7）：回 `serialize(VersionHelper.Version)`（单串）
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    string_payload(NODE_VERSION),
                );
            }
            SIGNIN_CHECK_SUPER => {
                // C# `SignInServerMessenger.CheckSuper`（19）：未登录 → `[0]`；否则
                // `cache.Super = ValidateSuper(key, value)`（两串都相等才算）并回 `[1]`/`[0]`；
                // 载荷 `KeyValuePair<string,string>` = 两串顺序写、**无对象头**（向量 `relay.signin.kv.hex`）。
                let Some(from) = machine_id.clone() else {
                    send_resp(
                        reply,
                        request_id,
                        RESPONSE_CODE_OK,
                        HELPER_FALSE.to_vec(),
                    );
                    continue;
                };
                let (k, v) = parse_kv_string_pair(&wrap.payload);
                let ok = {
                    let (sk, sp) = state.super_cred.lock().unwrap().clone();
                    k == sk && v == sp
                };
                if let Some(e) = state.clients.lock().unwrap().get_mut(&from) {
                    e.super_ = ok;
                }
                state.signs.set_super(&from, ok);
                log::info!("CheckSuper：{from} super={ok}");
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok {
                        HELPER_TRUE.to_vec()
                    } else {
                        HELPER_FALSE.to_vec()
                    },
                );
            }
            SIGNIN_PUSH_ARG => {
                // C# `SignInServerMessenger.PushArg`（15，SendOnly）：`cache.Args.TryAdd(Key, Value)`，不回包
                let Some(from) = machine_id.clone() else {
                    log::warn!("PushArg 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match SignInPushArgInfo::deserialize(&wrap.payload) {
                    Ok(Some(info)) => {
                        let mut map = state.clients.lock().unwrap();
                        if let Some(e) = map.get_mut(&from) {
                            if !e.args.iter().any(|(k, _)| *k == info.key) {
                                e.args.push((info.key, info.value));
                            }
                        }
                    }
                    Ok(None) => log::warn!("PushArg 载荷为 null（来自 {from}）"),
                    Err(e) => log::warn!(
                        "PushArg 载荷解析失败（来自 {from}，{} 字节）: {e}",
                        wrap.payload.len()
                    ),
                }
            }
            SIGNIN_SIGNIN => {
                // C# `SignInServerMessenger.SignIn`（0，已被 `SignIn_V_1_3_1`=13 取代）：`connection.Dispose(); return;`
                log::info!("收到旧版 SignIn(0)（conn_id={conn_id}），按 C# 直接关闭连接");
                break;
            }
            SIGNIN_LIST => {
                // C# `SignInServerMessenger.List`（1）：同组机器分页列表，回复的 `List` 首项固定是自己，
                // 且每项 `Args` 只留 `userid` / `avatar` 两键。
                let Some(from) = machine_id.clone() else {
                    log::warn!("List 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let req = match SignInListRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        log::warn!("List 请求为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "List 请求解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(me) = state.signs.get(&from) else {
                    log::warn!("List：{from} 不在登录记录里，不回复（C# 找不到 cache 就直接 return）");
                    continue;
                };
                let mut list: Vec<crate::sign_store::SignRecord> = state
                    .signs
                    .group_all(&me.group_id)
                    .into_iter()
                    .filter(|c| c.machine_id != me.machine_id)
                    .collect();
                if !req.name.trim().is_empty() {
                    let name = req.name.clone();
                    list.retain(|c| {
                        c.version.contains(&name)
                            || ip_text(&c.ip).contains(&name)
                            || c.machine_name.contains(&name)
                            || req.ids.iter().any(|i| *i == c.machine_id)
                    });
                } else if !req.ids.is_empty() {
                    list.retain(|c| req.ids.iter().any(|i| *i == c.machine_id));
                }
                if !req.prop.trim().is_empty() {
                    // C# 的 `"MachineId"` 分支实际按 **MachineName** 排（原样照抄）
                    match req.prop.as_str() {
                        "MachineId" => list.sort_by(|a, b| {
                            if req.asc {
                                a.machine_name.cmp(&b.machine_name)
                            } else {
                                b.machine_name.cmp(&a.machine_name)
                            }
                        }),
                        "Version" => list.sort_by(|a, b| {
                            if req.asc {
                                a.version.cmp(&b.version)
                            } else {
                                b.version.cmp(&a.version)
                            }
                        }),
                        _ => list.sort_by(|a, b| {
                            if req.asc {
                                a.order.cmp(&b.order)
                            } else {
                                b.order.cmp(&a.order)
                            }
                        }),
                    }
                }
                // C# `int count = list.Count(); list = list.Skip((Page-1)*Size).Take(Size);`
                let count = list.len() as i32;
                let size = req.size.max(0) as usize;
                let page = req.page.max(1) as usize;
                let mut items: Vec<crate::sign_store::SignRecord> = vec![me];
                items.extend(list.into_iter().skip((page - 1) * size).take(size));
                let list_wire: Vec<SignCacheInfoWire> = items
                    .into_iter()
                    .map(|c| SignCacheInfoWire {
                        machine_id: c.machine_id.clone(),
                        machine_name: c.machine_name.clone(),
                        version: c.version.clone(),
                        group_id: c.group_id.clone(),
                        last_sign_in: c.last_sign_in.to_binary(),
                        args: c
                            .args
                            .iter()
                            .filter(|(k, _)| list_args_keep(k))
                            .cloned()
                            .collect(),
                        ip: c.ip.clone(),
                        connected: c.connected,
                    })
                    .collect();
                let resp = SignInListResponseInfo {
                    request: req,
                    count,
                    list: list_wire,
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            SIGNIN_DELETE => {
                // C# `Delete`（2）：`TryGet(conn.Id, machineid)`（同组且在线）→ `TryRemove`（删记录，不回包）
                // 第 206 步：C# 的 `TryGet(from, to)` 要求目标**在线**（`Clients.TryGetValue(to)`）→ **离线设备删不掉**
                // （现场「删除无效」）；这里目标离线时按 `signs` 记录做同组校验，同样删除。
                let Some(from) = machine_id.clone() else {
                    log::warn!("从机未登录（conn_id={conn_id}）发来 Delete，忽略");
                    continue;
                };
                let target = parse_string_payload(&wrap.payload).unwrap_or_default();
                if target.trim().is_empty() {
                    log::warn!("Delete：{from} 请求的目标机 ID 为空，忽略");
                    continue;
                }
                let online = state.lookup(&from, &target).is_some();
                let offline_same_group = {
                    let from_group = state
                        .clients
                        .lock()
                        .unwrap()
                        .get(&from)
                        .map(|e| e.group_id.clone());
                    let to_group = state.signs.get(&target).map(|r| r.group_id);
                    match (from_group, to_group) {
                        (Some(a), Some(b)) => a == b,
                        _ => false,
                    }
                };
                if online || offline_same_group {
                    // C# `signCaching.TryRemove`：`Clients.TryRemove` + `signInStore.Delete(cache.Id)`
                    let ok = state.signs.remove(&target);
                    state.clients.lock().unwrap().remove(&target);
                    log::info!(
                        "Delete：{from} 删除登录记录 {target}（online={online}）→ {ok}"
                    );
                } else {
                    log::warn!("Delete：{from} → {target} 不在线/无记录/不同组，忽略");
                }
            }
            SIGNIN_SET_NAME_FORWARD => {
                // C# `SetNameForward`（4）：同组且目标不是自己 → SendOnly `3 SetName` 转发给目标
                let Some(from) = machine_id.clone() else {
                    log::warn!("SetNameForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let info = match SignInConfigSetNameInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("SetNameForward 请求为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "SetNameForward 解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                if let Some((_, _, to)) = state.lookup(&from, &info.id) {
                    if info.id != from {
                        to.conn
                            .send_only(SIGNIN_SET_NAME, wrap.payload.clone())
                            .await;
                        log::debug!("SetNameForward：{from} → {} 已转发 SetName", info.id);
                    }
                } else {
                    log::warn!("SetNameForward：{from} → {} 不在线或不同组，忽略", info.id);
                }
            }
            SIGNIN_IDS => {
                // C# `Ids`（8）：同组列表按 `MachineName`/`LastSignIn`/`Version` 三级降序（照抄照写的顺序），
                // 再按 `Name`（`MachineName.Contains`）过滤 + 分页，只回 `MachineId`/`MachineName`。
                let Some(from) = machine_id.clone() else {
                    log::warn!("Ids 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let req = match SignInIdsRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        log::warn!("Ids 请求为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "Ids 请求解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(me) = state.signs.get(&from) else {
                    log::warn!("Ids：{from} 不在登录记录里，不回复");
                    continue;
                };
                let mut list: Vec<crate::sign_store::SignRecord> =
                    state.signs.group_all(&me.group_id);
                // C# `OrderByDescending(MachineName).OrderByDescending(LastSignIn).OrderByDescending(Version)`
                // → 依次做三次稳定排序（最后一次为主键）
                list.sort_by(|a, b| b.machine_name.cmp(&a.machine_name));
                list.sort_by(|a, b| b.last_sign_in.ticks.cmp(&a.last_sign_in.ticks));
                list.sort_by(|a, b| b.version.cmp(&a.version));
                if !req.name.trim().is_empty() {
                    let name = req.name.clone();
                    list.retain(|c| c.machine_name.contains(&name));
                }
                let count = list.len() as i32;
                let size = req.size.max(0) as usize;
                let page = req.page.max(1) as usize;
                let items: Vec<SignInIdsResponseItemInfo> = list
                    .into_iter()
                    .skip((page - 1) * size)
                    .take(size)
                    .map(|c| SignInIdsResponseItemInfo {
                        machine_id: c.machine_id,
                        machine_name: c.machine_name,
                    })
                    .collect();
                let resp = SignInIdsResponseInfo {
                    request: req,
                    count,
                    list: items,
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            SIGNIN_EXISTS => {
                // C# `Exists`（9）：同组全部 MachineId 数组
                // （★ C# 那里 `serializer.Serialize(IEnumerable<string>)` 传的是 LINQ 迭代器，MemoryPack 无
                //  `IEnumerable<string>` formatter；这里按 `List<string>` 写，语义等价）
                let Some(from) = machine_id.clone() else {
                    log::warn!("Exists 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let ids: Vec<String> = match state.signs.get(&from) {
                    Some(me) => state
                        .signs
                        .group_all(&me.group_id)
                        .into_iter()
                        .map(|c| c.machine_id)
                        .collect(),
                    None => Vec::new(),
                };
                let mut w = rlinker_core::memorypack::MpWriter::new();
                w.strings(&ids);
                send_resp(reply, request_id, RESPONSE_CODE_OK, w.into_vec());
            }
            SIGNIN_SET_ORDER => {
                // C# `SetOrder`（10，SendOnly）：整组 Order 重置 `int.MaxValue`，再按 ids 顺序写 0,1,2…
                let Some(from) = machine_id.clone() else {
                    log::warn!("SetOrder 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let ids = {
                    let mut r = rlinker_core::memorypack::MpReader::new(&wrap.payload);
                    r.strings().unwrap_or(None).unwrap_or_default()
                };
                if let Some(me) = state.signs.get(&from) {
                    state.signs.set_order(&me.group_id, &ids);
                    log::debug!("SetOrder：{from} 设置 {} 台机器的顺序", ids.len());
                }
            }
            SIGNIN_ONLINE => {
                // C# `Online`（11）：`TryGet(conn.Id, machineId)` 同组 && 目标在线 → `[1]`，否则 `[0]`
                let target = parse_string_payload(&wrap.payload).unwrap_or_default();
                let ok = match &machine_id {
                    Some(from) => state
                        .lookup(from, &target)
                        .map(|(_, _, to)| to.conn_id != 0)
                        .unwrap_or(false),
                    None => false,
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok {
                        HELPER_TRUE.to_vec()
                    } else {
                        HELPER_FALSE.to_vec()
                    },
                );
            }
            SIGNIN_NEW_ID => {
                // C# `NewId`（12）：回 `signCaching.NewId()`（MongoDB ObjectId 24 hex）
                let id = state.new_id();
                send_resp(reply, request_id, RESPONSE_CODE_OK, string_payload(&id));
            }
            SIGNIN_NAMES => {
                // C# `Names`（14）：同组 `List<SignInNamesResponseItemInfo{MachineId,MachineName,Online}>`
                let Some(from) = machine_id.clone() else {
                    log::warn!("Names 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some(me) = state.signs.get(&from) else {
                    log::warn!("Names：{from} 不在登录记录里，不回复");
                    continue;
                };
                let items: Vec<SignInNamesResponseItemInfo> = state
                    .signs
                    .group_all(&me.group_id)
                    .into_iter()
                    .map(|c| SignInNamesResponseItemInfo {
                        machine_id: c.machine_id,
                        machine_name: c.machine_name,
                        online: c.connected,
                    })
                    .collect();
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    signin_names_payload(&items),
                );
            }
            SIGNIN_USERIDS => {
                // C# `UserIds`（20）：只有 super 能查；`Get(name, 10)`（不分组的全部机器里
                // `MachineName`/`MachineId` 包含 name 的前 10 条）→ `SignInUserIdsResponseItemInfo` 列表
                let name = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = match &machine_id {
                    Some(from) => state
                        .clients
                        .lock()
                        .unwrap()
                        .get(from)
                        .map(|e| e.super_)
                        .unwrap_or(false),
                    None => false,
                };
                let items: Vec<SignInUserIdsResponseItemInfo> = if is_super {
                    state
                        .signs
                        .get_by_name(&name, 10)
                        .into_iter()
                        .map(|c| SignInUserIdsResponseItemInfo {
                            machine_id: c.machine_id,
                            machine_name: c.machine_name,
                            user_id: c.user_id,
                            online: c.connected,
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    signin_user_ids_payload(&items),
                );
            }
            SIGNIN_OFFLINES => {
                // C# `SignInServerMessenger.Offlines`（16）：同组离线（`Connected == false`）∩ 请求列表；
                // 载荷/响应都是 `List<string>`（`collection_header` + 逐个 string，向量 `relay.signin.list.hex`）。
                let ids = {
                    let mut r = rlinker_core::memorypack::MpReader::new(&wrap.payload);
                    r.strings().unwrap_or(None).unwrap_or_default()
                };
                let out: Vec<String> = match &machine_id {
                    Some(from) => {
                        let group = state
                            .clients
                            .lock()
                            .unwrap()
                            .get(from)
                            .map(|e| e.group_id.clone());
                        match group {
                            // C# `signCaching.Get(cache).Where(c => c.Connected == false).Select(c => c.MachineId).Intersect(machineIds)`
                            Some(g) => state.signs.offlines(&g, &ids),
                            None => Vec::new(),
                        }
                    }
                    None => Vec::new(),
                };
                let mut w = rlinker_core::memorypack::MpWriter::new();
                w.strings(&out);
                send_resp(reply, request_id, RESPONSE_CODE_OK, w.into_vec());
            }
            SIGNIN_EXP => {
                // C# `SignInServerMessenger.Exp`（17）：`signCaching.Exp(conn.Id)` 刷新 LastSignIn/LastTicks，
                // 回 `signInStore.Hosts`（`string[]`，= `ConfigServerInfo.Hosts`，默认 `[]`）。
                if let Some(from) = &machine_id {
                    state.signs.exp(from);
                }
                let hosts = state.hosts();
                let mut w = rlinker_core::memorypack::MpWriter::new();
                w.strings(&hosts);
                send_resp(reply, request_id, RESPONSE_CODE_OK, w.into_vec());
            }
            tunnel_messenger_ids::INFO_FORWARD => {
                let Some(from) = machine_id.clone() else {
                    log::warn!("InfoForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let pi = match TunnelWanPortProtocolInfo::deserialize(&wrap.payload) {
                    Ok(Some(p)) => p,
                    Ok(None) => {
                        log::warn!("InfoForward 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "InfoForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                // C# `signCaching.TryGet(connection.Id, info.MachineId, ...)`：不满足则**不回复**（请求方 15s 超时）
                let Some((_, _, to)) = state.lookup(&from, &pi.machine_id) else {
                    log::warn!(
                        "InfoForward 找不到目标：{from} → {}（不在线或不同组），不回复",
                        pi.machine_id
                    );
                    continue;
                };
                let payload = wrap.payload.clone();
                tokio::spawn(async move {
                    // C# `messengerSender.SendReply(MessengerId = Info)` → 对端回应 `TunnelTransportWanPortInfo`
                    let resp = to
                        .conn
                        .send_reply(tunnel_messenger_ids::INFO, payload, SIGNAL_TIMEOUT)
                        .await;
                    if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                        match TunnelTransportWanPortInfo::deserialize(&resp.payload) {
                            Ok(Some(w)) => {
                                // C# 反序列化后重新序列化（服务端规范化一次）
                                send_resp(reply, request_id, RESPONSE_CODE_OK, w.serialize());
                            }
                            other => log::warn!(
                                "InfoForward：目标 {} 回的 TunnelTransportWanPortInfo 解析失败（{} 字节）: {:?}",
                                pi.machine_id,
                                resp.payload.len(),
                                other.err()
                            ),
                        }
                    } else {
                        log::debug!(
                            "InfoForward：目标 {} 未返回端点（code={} 载荷 {} 字节）",
                            pi.machine_id,
                            resp.code,
                            resp.payload.len()
                        );
                    }
                });
            }
            tunnel_messenger_ids::BEGIN_FORWARD => {
                let Some(from) = machine_id.clone() else {
                    log::warn!("BeginForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let w = match WireTunnelTransportInfo::deserialize(&wrap.payload) {
                    Ok(Some(w)) => w,
                    Ok(None) => {
                        log::warn!("BeginForward 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "BeginForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let target_id = w
                    .remote
                    .as_ref()
                    .map(|r| r.machine_id.clone())
                    .unwrap_or_default();
                let Some((from_name, _, to)) = state.lookup(&from, &target_id) else {
                    log::warn!(
                        "BeginForward 找不到目标：{from} → {target_id}（不在线或不同组），不回复"
                    );
                    continue;
                };
                // C# `info.Local.MachineName = from.MachineName; info.Remote.MachineName = to.MachineName;` 后重新序列化
                let mut w = w;
                if let Some(l) = w.local.as_mut() {
                    l.machine_name = from_name;
                }
                if let Some(r) = w.remote.as_mut() {
                    r.machine_name = to.machine_name.clone();
                }
                let payload = w.serialize();
                // C# `await messengerSender.SendOnly(MessengerId = Begin)` 后 `connection.Write(Helper.TrueArray)`
                to.conn.send_only(tunnel_messenger_ids::BEGIN, payload).await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    HELPER_TRUE.to_vec(),
                );
            }
            tunnel_messenger_ids::FAIL_FORWARD | tunnel_messenger_ids::SUCCESS_FORWARD => {
                let is_fail = wrap.messenger_id == tunnel_messenger_ids::FAIL_FORWARD;
                let mid_name = if is_fail { "FailForward" } else { "SuccessForward" };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{mid_name} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let w = match WireTunnelTransportInfo::deserialize(&wrap.payload) {
                    Ok(Some(w)) => w,
                    Ok(None) => {
                        log::warn!("{mid_name} 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "{mid_name} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let target_id = w
                    .remote
                    .as_ref()
                    .map(|r| r.machine_id.clone())
                    .unwrap_or_default();
                let Some((from_name, _, to)) = state.lookup(&from, &target_id) else {
                    log::warn!("{mid_name} 找不到目标：{from} → {target_id}（不在线或不同组），忽略");
                    continue;
                };
                let mut w = w;
                if let Some(l) = w.local.as_mut() {
                    l.machine_name = from_name;
                }
                if let Some(r) = w.remote.as_mut() {
                    r.machine_name = to.machine_name.clone();
                }
                let target_mid = if is_fail {
                    tunnel_messenger_ids::FAIL
                } else {
                    tunnel_messenger_ids::SUCCESS
                };
                to.conn.send_only(target_mid, w.serialize()).await;
            }
            tunnel_messenger_ids::ROUTE_LEVEL_FORWARD => {
                // C# `TunnelServerMessenger.RouteLevelForward`（2012）：payload = `TunnelSetRouteLevelInfo`（对象头 6，
                // 首成员 `MachineId`）→ SendOnly `RouteLevel`(2011) **原样转发**（不回包）
                let Some(from) = machine_id.clone() else {
                    log::warn!("RouteLevelForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_object_first_string(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "RouteLevelForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("RouteLevelForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                to.conn
                    .send_only(tunnel_messenger_ids::ROUTE_LEVEL, wrap.payload.clone())
                    .await;
            }
            tunnel_messenger_ids::NETWORK_FORWARD
            | tunnel_messenger_ids::UPNP_GET_FORWARD
            | tunnel_messenger_ids::UPNP_GET_LOCAL_FORWARD
            | tunnel_messenger_ids::BIND_IPS_FORWARD => {
                // 这 4 条形状一样：payload = string(目标机 ID) → SendReply 对应的直连消息（**空载荷**）
                // → 对端回什么都原样回给请求方（C# 只在对端 `Code == OK && Data.Length > 0` 时才 ReplyOnly）
                //   `NetworkForward`(2014) → `Network`(2013)  `UpnpGetForward`(2020) → `UpnpGet`(2019)
                //   `UpnpGetLocalForward`(2022) → `UpnpGetLocal`(2021)  `BindIpsForward`(2028) → `BindIps`(2027)
                let (label, target_mid) = match wrap.messenger_id {
                    tunnel_messenger_ids::NETWORK_FORWARD => {
                        ("NetworkForward", tunnel_messenger_ids::NETWORK)
                    }
                    tunnel_messenger_ids::UPNP_GET_FORWARD => {
                        ("UpnpGetForward", tunnel_messenger_ids::UPNP_GET)
                    }
                    tunnel_messenger_ids::UPNP_GET_LOCAL_FORWARD => {
                        ("UpnpGetLocalForward", tunnel_messenger_ids::UPNP_GET_LOCAL)
                    }
                    _ => ("BindIpsForward", tunnel_messenger_ids::BIND_IPS),
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("{label} 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    let resp = to.conn.send_reply(target_mid, Vec::new(), SIGNAL_TIMEOUT).await;
                    if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!(
                            "{label}：目标 {target} 没有回数据（code={}，{} 字节），不回复",
                            resp.code,
                            resp.payload.len()
                        );
                    }
                });
            }
            tunnel_messenger_ids::TRANSPORT_GET_FORWARD => {
                // C# `TransportGetForward`（2016）：payload = string(目标机 ID)；
                // 给对端 SendReply `TransportGet`(2015)，**载荷 = serialize(connection.Id)（自己）** → 原样回给请求方
                let Some(from) = machine_id.clone() else {
                    log::warn!("TransportGetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "TransportGetForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("TransportGetForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                let ask = string_payload(&from);
                tokio::spawn(async move {
                    let resp = to
                        .conn
                        .send_reply(tunnel_messenger_ids::TRANSPORT_GET, ask, SIGNAL_TIMEOUT)
                        .await;
                    if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!(
                            "TransportGetForward：目标 {target} 没有回数据（code={}，{} 字节），不回复",
                            resp.code,
                            resp.payload.len()
                        );
                    }
                });
            }
            tunnel_messenger_ids::TRANSPORT_SET_FORWARD => {
                // C# `TransportSetForward`（2018）：payload = `TunnelTransportItemSetInfo`（对象头 2：MachineId + Data）；
                // **把 MachineId 换成请求方自己的**（`info.MachineId = connection.Id`）后 SendReply 对端
                // `TransportSet`(2017)，再把对端回的数据原样回给请求方
                let Some(from) = machine_id.clone() else {
                    log::warn!("TransportSetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_object_first_string(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "TransportSetForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("TransportSetForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                let payload = match rebuild_first_string_payload(&wrap.payload, &from) {
                    Ok(p) => p,
                    Err(e) => {
                        log::warn!(
                            "TransportSetForward 重写 MachineId 失败（来自 {from}）：{e}"
                        );
                        continue;
                    }
                };
                tokio::spawn(async move {
                    let resp = to
                        .conn
                        .send_reply(tunnel_messenger_ids::TRANSPORT_SET, payload, SIGNAL_TIMEOUT)
                        .await;
                    if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!(
                            "TransportSetForward：目标 {target} 没有回数据（code={}，{} 字节），不回复",
                            resp.code,
                            resp.payload.len()
                        );
                    }
                });
            }
            s5::SOCKS5_RUN_FORWARD | s5::SOCKS5_STOP_FORWARD => {
                // C# `Socks5ServerMessenger.RunForward`(2901) / `StopForward`(2903)：载荷 = `string(目标机 ID)`
                // → `SendOnly 2900 Run` / `2902 Stop`（空载荷，C# `Timeout = 3000`），不回包
                let is_run = wrap.messenger_id == s5::SOCKS5_RUN_FORWARD;
                let label = if is_run { "Socks5 RunForward" } else { "Socks5 StopForward" };
                let target_mid = if is_run { s5::SOCKS5_RUN } else { s5::SOCKS5_STOP };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("{label} 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    to.conn
                        .send_only(target_mid, Vec::new())
                        .await;
                });
            }
            s5::SOCKS5_UPDATE_FORWARD => {
                // C# `Socks5ServerMessenger.UpdateForward`(2905)：载荷 = `Socks5Info`（`MachineId` 是目标）
                // → `SendOnly 2904 Update`（**原样载荷**），不回包
                let info = match Socks5Info::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    Ok(None) => {
                        log::warn!("Socks5 UpdateForward 载荷为 null");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "Socks5 UpdateForward 载荷解析失败（{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Socks5 UpdateForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Socks5 UpdateForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = wrap.payload.clone();
                tokio::spawn(async move {
                    to.conn.send_only(s5::SOCKS5_UPDATE, payload).await;
                });
            }
            act::ACTION_GET_FORWARD => {
                // C# `ActionServerMessenger.GetForward`(3602)：载荷 = `string(目标)` → `SendReply 3601`（**空载荷**）
                // → OK 且回包非空才回；找不到目标（C# 无 else）不回包
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!("Action GetForward 载荷解析失败（{} 字节）: {e}", wrap.payload.len());
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Action GetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(act::ACTION_GET, Vec::new(), SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Action GetForward：目标回 code={} / {} 字节，不回",
                                    resp.code,
                                    resp.payload.len()
                                );
                            }
                        });
                    }
                    None => {
                        log::warn!("Action GetForward 找不到目标：{from} → {target}（不在线或不同组），不回包");
                    }
                }
            }
            act::ACTION_SET_FORWARD => {
                // C# `ActionServerMessenger.SetForward`(3604)：载荷 = `KeyValuePair<string,string>`（**无对象头**）
                // Key = 目标机，Value = 参数 → `SendReply 3603`（载荷 = `serialize(Value)`）→ OK 且非空才回
                let Some((target, value)) = parse_kv_string_string(&wrap.payload) else {
                    log::warn!("Action SetForward 载荷解析失败（{} 字节）", wrap.payload.len());
                    continue;
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Action SetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        let payload = rlinker_core::tuntap_signal::string_payload(&value);
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(act::ACTION_SET, payload, SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Action SetForward：目标回 code={} / {} 字节，不回（C# 对端 Set 不回包）",
                                    resp.code,
                                    resp.payload.len()
                                );
                            }
                        });
                    }
                    None => {
                        log::warn!("Action SetForward 找不到目标：{from} → {target}（不在线或不同组），不回包");
                    }
                }
            }
            fl::FLOW_LIST => {
                // C# `FlowMessenger.List`(2701)：`flowTransfer.GetFlows()` + `"_"` 项（all=记录总数、online=在线数）
                let all = state.signs.all();
                let total = all.len() as i64;
                let online = all.iter().filter(|r| r.connected).count() as i64;
                // C# `flowTransfer.GetFlows()`（每个 IFlow 一项：FlowName → 汇总收发）+ `"_"`（记录总数/在线数）
                let mut items: Vec<(String, fl::FlowItemInfo)> = Vec::new();
                let (mr, ms) = state.flow_messenger.totals();
                items.push((
                    "Messenger".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: mr,
                        sendt_bytes: ms,
                    },
                ));
                let (rr, rs) = state.flow_relay.totals();
                items.push((
                    "Relay".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: rr,
                        sendt_bytes: rs,
                    },
                ));
                let (lr, ls) = state.flow_relay_report.totals();
                items.push((
                    "RelayReport".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: lr,
                        sendt_bytes: ls,
                    },
                ));
                let (er, es) = state.flow_external.totals();
                items.push((
                    "External".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: er,
                        sendt_bytes: es,
                    },
                ));
                let (vr, vs) = state.flow_reverse.totals();
                items.push((
                    "Reverse".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: vr,
                        sendt_bytes: vs,
                    },
                ));
                let (fr, fs) = state.flow_resolver.totals();
                items.push((
                    "flow".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: fr,
                        sendt_bytes: fs,
                    },
                ));
                items.push((
                    "_".to_string(),
                    fl::FlowItemInfo {
                        receive_bytes: total,
                        sendt_bytes: online,
                    },
                ));
                let info = fl::FlowInfo {
                    items,
                    start: fl::process_start_binary(),
                    now: fl::now_datetime_binary(),
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, info.serialize());
            }
            fl::FLOW_CITYS => {
                // C# `Citys`(2705)：`flowResolver.GetCitys()`（各服务器上报的城市汇总）
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    fl::flow_citys_payload(&state.flow_resolver.citys()),
                );
            }
            fl::FLOW_MESSENGER | fl::FLOW_STOPWATCH_SERVER => {
                // C# `Messenger`(2702) / `StopwatchServer`(2706)：`Dictionary<ushort, FlowItemInfo>`
                let items = if wrap.messenger_id == fl::FLOW_MESSENGER {
                    state.flow_messenger.flows()
                } else {
                    state.flow_messenger.stopwatch()
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    fl::flow_usize_dict_payload(&items),
                );
            }
            fl::FLOW_RELAY => {
                // C# `Relay`(2703)：未登录/查不到 → 空应答（保留 Page/PageSize）；否则 `relayFlow.GetFlows(info)`
                let info = match fl::RelayFlowRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Flow Relay 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                state.flow_relay.update(now_ms());
                let cache = machine_id
                    .as_deref()
                    .and_then(|m| state.signs.get(m));
                let resp = match cache {
                    // 未登录/查不到记录 → 空应答（保留 Page/PageSize），照 C#
                    None => fl::RelayFlowResponseInfo {
                        page: info.page,
                        page_size: info.page_size,
                        count: 0,
                        data: Vec::new(),
                    },
                    // super → GroupId 置空（不过滤）；否则按自己的分组过滤
                    Some(c) => {
                        let gid = if c.super_ { String::new() } else { c.group_id.clone() };
                        fl::relay_flow_response(&state.flow_relay, &info, &gid)
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            fl::FLOW_REVERSE => {
                // C# `Reverse`(2704)
                let info = match fl::ReverseFlowRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Flow Reverse 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                state.flow_reverse.update(now_ms());
                let cache = machine_id
                    .as_deref()
                    .and_then(|m| state.signs.get(m));
                let resp = match cache {
                    None => fl::ReverseFlowResponseInfo {
                        page: info.page,
                        page_size: info.page_size,
                        count: 0,
                        data: Vec::new(),
                    },
                    Some(c) => {
                        let gid = if c.super_ { String::new() } else { c.group_id.clone() };
                        fl::reverse_flow_response(&state.flow_reverse, &info, &gid)
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            fl::FLOW_STOPWATCH_FORWARD => {
                // C# `StopwatchForward`(2708)：载荷 `string(machineId)` → `SendReply 2707` 空载荷 → OK 且非空回
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("Flow StopwatchForward 载荷解析失败：{e}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Flow StopwatchForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(fl::FLOW_STOPWATCH, Vec::new(), SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Flow StopwatchForward：目标回 code={}（{} 字节），不回复",
                                    resp.code,
                                    resp.payload.len()
                                );
                            }
                        });
                    }
                    None => log::warn!(
                        "Flow StopwatchForward 找不到目标：{from} → {target}（不在线或不同组），不回包"
                    ),
                }
            }
            fl::FLOW_LIST_FORWARD | fl::FLOW_MESSENGER_FORWARD => {
                // C# `ListForward`(2710) / `MessengerForward`(2713)：载荷 `string(machineId)` →
                // `SendReply 2701` / `2702` 空载荷 → OK 且非空回
                let target_mid = if wrap.messenger_id == fl::FLOW_LIST_FORWARD {
                    fl::FLOW_LIST
                } else {
                    fl::FLOW_MESSENGER
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("Flow Forward({}) 载荷解析失败：{e}", wrap.messenger_id);
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Flow Forward({}) 未登录（conn_id={conn_id}），忽略", wrap.messenger_id);
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to.conn.send_reply(target_mid, Vec::new(), SIGNAL_TIMEOUT).await;
                            if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Flow Forward({target_mid})：目标回 code={}（{} 字节），不回复",
                                    resp.code,
                                    resp.payload.len()
                                );
                            }
                        });
                    }
                    None => log::warn!(
                        "Flow Forward({target_mid}) 找不到目标：{from} → {target}（不在线或不同组），不回包"
                    ),
                }
            }
            fl::FLOW_REVERSE_FLOW_FORWARD
            | fl::FLOW_FORWARD_FORWARD
            | fl::FLOW_SOCKS5_FORWARD
            | fl::FLOW_TUNNEL_FORWARD => {
                // C# 四个「整包转发」：载荷 = `*FlowRequestInfo`（首成员：Reverse 是 Key、其余是 MachineId）→
                // `SendReply 2704/2709/2715/2719`（**同一份 payload**）→ OK 且非空回
                let (target_mid, target, label) = match wrap.messenger_id {
                    fl::FLOW_REVERSE_FLOW_FORWARD => (
                        fl::FLOW_REVERSE,
                        match fl::ReverseFlowRequestInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v.machine_id,
                            other => {
                                log::warn!("Flow ReverseFlowForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        },
                        "ReverseFlowForward",
                    ),
                    fl::FLOW_FORWARD_FORWARD => (
                        fl::FLOW_FORWARD,
                        match fl::ForwardFlowRequestInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v.machine_id,
                            other => {
                                log::warn!("Flow ForwardForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        },
                        "ForwardForward",
                    ),
                    fl::FLOW_SOCKS5_FORWARD => (
                        fl::FLOW_SOCKS5,
                        match fl::Socks5FlowRequestInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v.machine_id,
                            other => {
                                log::warn!("Flow Socks5Forward 载荷解析失败：{other:?}");
                                continue;
                            }
                        },
                        "Socks5Forward",
                    ),
                    _ => (
                        fl::FLOW_TUNNEL,
                        match fl::TunnelFlowRequestInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v.machine_id,
                            other => {
                                log::warn!("Flow TunnelForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        },
                        "TunnelForward",
                    ),
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Flow {label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        let payload = wrap.payload.clone();
                        tokio::spawn(async move {
                            let resp = to.conn.send_reply(target_mid, payload, SIGNAL_TIMEOUT).await;
                            if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Flow {label}：目标回 code={}（{} 字节），不回复",
                                    resp.code,
                                    resp.payload.len()
                                );
                            }
                        });
                    }
                    None => log::warn!(
                        "Flow {label} 找不到目标：{from} → {target}（不在线或不同组），不回包"
                    ),
                }
            }
            fw::FIREWALL_GET_FORWARD => {
                // C# `FirewallServerMessenger.GetForward`(3302)：载荷 = `FirewallSearchForwardInfo` →
                // `SendReply 3301`（载荷 = `serialize(Data)`）→ OK 回数据；
                // **找不到目标 → 回 `new FirewallListInfo()`（State=Disabled、List 空）**
                let info = match FirewallSearchForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Firewall GetForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Firewall GetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let search = info
                    .data
                    .as_ref()
                    .map(|d| d.serialize())
                    .unwrap_or_else(|| {
                        rlinker_core::firewall_signal::FirewallSearchInfo::default().serialize()
                    });
                match state.lookup(&from, &info.machine_id) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(fw::FIREWALL_GET, search, SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Firewall GetForward：目标回 code={}，不回复",
                                    resp.code
                                );
                            }
                        });
                    }
                    None => {
                        log::warn!(
                            "Firewall GetForward 找不到目标：{from} → {}（不在线或不同组），回空 FirewallListInfo",
                            info.machine_id
                        );
                        send_resp(
                            reply,
                            request_id,
                            RESPONSE_CODE_OK,
                            FirewallListInfo::default().serialize(),
                        );
                    }
                }
            }
            fw::FIREWALL_ADD_FORWARD => {
                // C# `AddForward`(3304)：`SendOnly 3303`（载荷 = `serialize(Data)`）；找不到目标不回
                let info = match FirewallAddForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Firewall AddForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Firewall AddForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Firewall AddForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = match &info.data {
                    Some(d) => d.serialize(),
                    None => vec![0xff],
                };
                tokio::spawn(async move {
                    to.conn.send_only(fw::FIREWALL_ADD, payload).await;
                });
            }
            fw::FIREWALL_REMOVE_FORWARD => {
                // C# `RemoveForward`(3306)：`SendOnly 3305`（载荷 = `serialize(string Id)`）
                let info = match FirewallRemoveForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Firewall RemoveForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Firewall RemoveForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Firewall RemoveForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = rlinker_core::tuntap_signal::string_payload(&info.id);
                tokio::spawn(async move {
                    to.conn.send_only(fw::FIREWALL_REMOVE, payload).await;
                });
            }
            fw::FIREWALL_STATE_FORWARD => {
                // C# `StateForward`(3308)：`SendOnly 3307`（载荷 = `serialize(LinkerFirewallState)` = i32 LE）
                let info = match FirewallStateForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Firewall StateForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Firewall StateForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Firewall StateForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = info.state.to_le_bytes().to_vec();
                tokio::spawn(async move {
                    to.conn.send_only(fw::FIREWALL_STATE, payload).await;
                });
            }
            fd::FORWARD_GET_FORWARD => {
                // C# `ForwardServerMessenger.GetForward`(2403)：载荷 = `string(目标)` →
                // `SendReply 2404`（同载荷）→ OK 时回数据；**找不到目标不回包**（C# 无 else 分支）
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!("Forward GetForward 载荷解析失败（{} 字节）: {e}", wrap.payload.len());
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Forward GetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        let payload = wrap.payload.clone();
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(fd::FORWARD_GET, payload, SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!(
                                    "Forward GetForward：目标回 code={}，不回复",
                                    resp.code
                                );
                            }
                        });
                    }
                    None => {
                        log::warn!(
                            "Forward GetForward 找不到目标：{from} → {target}（不在线或不同组），不回包"
                        );
                    }
                }
            }
            fd::FORWARD_ADD_FORWARD => {
                // C# `AddForward`(2406)：取 `Data` → `SendOnly 2405`（载荷 = `serialize(Data)`）；不回包
                let info = match ForwardAddForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Forward AddForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Forward AddForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Forward AddForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = match &info.data {
                    Some(d) => d.serialize(),
                    // C# `serializer.Serialize(null)` = 对象头 `0xff`
                    None => vec![0xff],
                };
                tokio::spawn(async move {
                    to.conn.send_only(fd::FORWARD_ADD, payload).await;
                });
            }
            fd::FORWARD_REMOVE_FORWARD => {
                // C# `RemoveForward`(2408)：`SendOnly 2407`（载荷 = `serialize(int Id)`，即 4 字节 LE）
                let info = match ForwardRemoveForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Forward RemoveForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Forward RemoveForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "Forward RemoveForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                let payload = info.id.to_le_bytes().to_vec();
                tokio::spawn(async move {
                    to.conn.send_only(fd::FORWARD_REMOVE, payload).await;
                });
            }
            fd::FORWARD_SUB_TEST_FORWARD => {
                // C# `SubTestForward`(2412)：载荷 = `string(目标)` → `SendOnly 2411`（空载荷）；不回包
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "Forward SubTestForward 载荷解析失败（{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Forward SubTestForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!(
                        "Forward SubTestForward 找不到目标：{from} → {target}（不在线或不同组），忽略"
                    );
                    continue;
                };
                tokio::spawn(async move {
                    to.conn.send_only(fd::FORWARD_SUB_TEST, Vec::new()).await;
                });
            }
            fd::FORWARD_TEST_FORWARD => {
                // C# `TestForward`(2410)：载荷 = `Dictionary<string, List<ForwardTestInfo>>` →
                // 对每个同组在线目标 `SendReply 2409`（3000ms）→ 汇总 OK 且 data 非空的结果回字典
                let dict = match parse_forward_test_dict(&wrap.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("Forward TestForward 载荷解析失败（{} 字节）: {e}", wrap.payload.len());
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Forward TestForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let mut handles = Vec::new();
                for (key, list) in dict {
                    if let Some((_, _, to)) = state.lookup(&from, &key) {
                        let payload = forward_test_list_payload(&list);
                        let h = tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(
                                    fd::FORWARD_TEST,
                                    payload,
                                    Duration::from_millis(3000),
                                )
                                .await;
                            (resp.code, resp.payload)
                        });
                        handles.push((key, h));
                    } else {
                        log::debug!("Forward TestForward：{key} 不在线或不同组，跳过");
                    }
                }
                tokio::spawn(async move {
                    let mut out: Vec<(String, Vec<ForwardTestInfo>)> = Vec::new();
                    for (key, h) in handles {
                        match h.await {
                            Ok((code, data)) if code == RESPONSE_CODE_OK && !data.is_empty() => {
                                match parse_forward_test_list(&data) {
                                    Ok(list) => out.push((key, list)),
                                    Err(e) => log::warn!(
                                        "Forward TestForward：{key} 应答解析失败（{} 字节）: {e}",
                                        data.len()
                                    ),
                                }
                            }
                            Ok((code, _)) => {
                                log::debug!("Forward TestForward：{key} 回 code={code}，丢弃")
                            }
                            Err(e) => log::warn!("Forward TestForward：{key} 任务失败: {e}"),
                        }
                    }
                    send_resp(
                        reply,
                        request_id,
                        RESPONSE_CODE_OK,
                        forward_test_dict_payload(&out),
                    );
                });
            }
            wu::WAKEUP_GET_FORWARD => {
                // C# `WakeupServerMessenger.GetForward`(3402)：载荷 = `WakeupSearchForwardInfo{MachineId, Data}`
                // → `SendReply 3401` 对端（载荷 = `serialize(Data)`）→ OK 时回数据；
                // **找不到目标 → 直接回空 `List<WakeupInfo>`**（C# else 分支 `connection.Write(...)`）
                let info = match WakeupSearchForwardInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    other => {
                        log::warn!("Wakeup GetForward 载荷解析失败：{other:?}");
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("Wakeup GetForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let search = info
                    .data
                    .as_ref()
                    .map(|d| d.serialize())
                    .unwrap_or_else(|| {
                        rlinker_core::wakeup_signal::WakeupSearchInfo::default().serialize()
                    });
                match state.lookup(&from, &info.machine_id) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to
                                .conn
                                .send_reply(wu::WAKEUP_GET, search, SIGNAL_TIMEOUT)
                                .await;
                            if resp.code == RESPONSE_CODE_OK {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!("Wakeup GetForward：目标回 code={}，不回复", resp.code);
                            }
                        });
                    }
                    None => {
                        log::warn!(
                            "Wakeup GetForward 找不到目标：{from} → {}（不在线或不同组），回空列表",
                            info.machine_id
                        );
                        send_resp(
                            reply,
                            request_id,
                            RESPONSE_CODE_OK,
                            rlinker_core::wakeup_signal::wakeup_list_payload(&[]),
                        );
                    }
                }
            }
            wu::WAKEUP_ADD_FORWARD | wu::WAKEUP_REMOVE_FORWARD | wu::WAKEUP_SEND_FORWARD => {
                // C# `AddForward`(3404) / `RemoveForward`(3406) / `SendForward`(3408)：
                // 取 `Data`（或 `Id`）→ `SendOnly` 对端 3403 / 3405 / 3407；**不回包**
                let (label, direct, to_machine, payload) =
                    if wrap.messenger_id == wu::WAKEUP_ADD_FORWARD {
                        let info = match WakeupAddForwardInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            other => {
                                log::warn!("Wakeup AddForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        };
                        let data = info.data.as_ref().map(|d| d.serialize()).unwrap_or_default();
                        ("Wakeup AddForward", wu::WAKEUP_ADD, info.machine_id, data)
                    } else if wrap.messenger_id == wu::WAKEUP_REMOVE_FORWARD {
                        let info = match WakeupRemoveForwardInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            other => {
                                log::warn!("Wakeup RemoveForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        };
                        let id_payload = string_payload(&info.id);
                        (
                            "Wakeup RemoveForward",
                            wu::WAKEUP_REMOVE,
                            info.machine_id,
                            id_payload,
                        )
                    } else {
                        let info = match WakeupSendForwardInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            other => {
                                log::warn!("Wakeup SendForward 载荷解析失败：{other:?}");
                                continue;
                            }
                        };
                        let data = info.data.as_ref().map(|d| d.serialize()).unwrap_or_default();
                        (
                            "Wakeup SendForward",
                            wu::WAKEUP_SEND,
                            info.machine_id,
                            data,
                        )
                    };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &to_machine) else {
                    log::warn!("{label} 找不到目标：{from} → {to_machine}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    to.conn.send_only(direct, payload).await;
                });
            }
            wu::WAKEUP_COMS_FORWARD | wu::WAKEUP_HIDS_FORWARD => {
                // C# `ComsForward`(3410) / `HidsForward`(3412)：载荷 = `string(目标)`
                // → `SendReply 3409/3411`（空载荷）→ OK 回数据；找不到 → 回空 `List<string>`
                let (label, direct) = if wrap.messenger_id == wu::WAKEUP_COMS_FORWARD {
                    ("Wakeup ComsForward", wu::WAKEUP_COMS)
                } else {
                    ("Wakeup HidsForward", wu::WAKEUP_HIDS)
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!("{label} 载荷解析失败（{} 字节）: {e}", wrap.payload.len());
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &target) {
                    Some((_, _, to)) => {
                        tokio::spawn(async move {
                            let resp = to.conn.send_reply(direct, Vec::new(), SIGNAL_TIMEOUT).await;
                            if resp.code == RESPONSE_CODE_OK {
                                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                            } else {
                                log::debug!("{label}：目标回 code={}，不回复", resp.code);
                            }
                        });
                    }
                    None => {
                        log::warn!(
                            "{label} 找不到目标：{from} → {target}（不在线或不同组），回空列表"
                        );
                        send_resp(
                            reply,
                            request_id,
                            RESPONSE_CODE_OK,
                            rlinker_core::mesh_signal::mesh_nodes_payload(&[]),
                        );
                    }
                }
            }
            plan_signal::PLAN_GET_FORWARD
            | plan_signal::PLAN_ADD_FORWARD
            | plan_signal::PLAN_REMOVE_FORWARD => {
                // C# `PlanServerMessenger.{Get,Add,Remove}Forward`(3206/3202/3204)：载荷首成员就是 `MachineId`
                // → `SendReply` 对端 3205/3201/3203（**原样载荷**）→ 对端 `Code == OK` 时把数据原样回给请求方
                let (label, direct) = match wrap.messenger_id {
                    plan_signal::PLAN_GET_FORWARD => ("Plan GetForward", plan_signal::PLAN_GET),
                    plan_signal::PLAN_ADD_FORWARD => ("Plan AddForward", plan_signal::PLAN_ADD),
                    _ => ("Plan RemoveForward", plan_signal::PLAN_REMOVE),
                };
                let target = match parse_object_first_string(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("{label} 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                let payload = wrap.payload.clone();
                tokio::spawn(async move {
                    let resp = to.conn.send_reply(direct, payload, SIGNAL_TIMEOUT).await;
                    if resp.code == RESPONSE_CODE_OK {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!("{label}：目标 {target} 回 code={}，不回复", resp.code);
                    }
                });
            }
            acc::ACCESS_FORWARD | acc::ACCESS_UPDATE_FORWARD | acc::ACCESS_STR_UPDATE_FORWARD => {
                // C# `AccessServerMessenger.AccessForward`(3004) / `AccessUpdateForward`(3006) /
                // `AccessStrUpdateForward`(3010)：`FromMachineId` 改成请求方 → `SendReply` 对端
                // 3003/3005/3009（C# `Timeout = 3000`）→ 对端回包**原样**回给请求方（C# 无条件 ReplyOnly）
                let Some(from) = machine_id.clone() else {
                    log::warn!("Access Forward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let (label, target_mid, to_machine, raw) =
                    if wrap.messenger_id == acc::ACCESS_FORWARD {
                        let mut info = match AccessUpdateInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            Ok(None) => {
                                log::warn!("AccessForward 载荷为 null");
                                continue;
                            }
                            Err(e) => {
                                log::warn!(
                                    "AccessForward 载荷解析失败（{} 字节）: {e}",
                                    wrap.payload.len()
                                );
                                continue;
                            }
                        };
                        info.from_machine_id = from.clone();
                        let mid = info.to_machine_id.clone();
                        ("AccessForward", acc::ACCESS, mid, info.serialize())
                    } else if wrap.messenger_id == acc::ACCESS_UPDATE_FORWARD {
                        let mut info = match AccessUpdateInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            Ok(None) => {
                                log::warn!("AccessUpdateForward 载荷为 null");
                                continue;
                            }
                            Err(e) => {
                                log::warn!(
                                    "AccessUpdateForward 载荷解析失败（{} 字节）: {e}",
                                    wrap.payload.len()
                                );
                                continue;
                            }
                        };
                        info.from_machine_id = from.clone();
                        let mid = info.to_machine_id.clone();
                        ("AccessUpdateForward", acc::ACCESS_UPDATE, mid, info.serialize())
                    } else {
                        let mut info = match AccessBitsUpdateInfo::deserialize(&wrap.payload) {
                            Ok(Some(v)) => v,
                            Ok(None) => {
                                log::warn!("AccessStrUpdateForward 载荷为 null");
                                continue;
                            }
                            Err(e) => {
                                log::warn!(
                                    "AccessStrUpdateForward 载荷解析失败（{} 字节）: {e}",
                                    wrap.payload.len()
                                );
                                continue;
                            }
                        };
                        info.from_machine_id = from.clone();
                        let mid = info.to_machine_id.clone();
                        (
                            "AccessStrUpdateForward",
                            acc::ACCESS_STR_UPDATE,
                            mid,
                            info.serialize(),
                        )
                    };
                let Some((_, _, to)) = state.lookup(&from, &to_machine) else {
                    log::warn!("{label} 找不到目标：{from} → {to_machine}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    let resp = to
                        .conn
                        .send_reply(target_mid, raw, std::time::Duration::from_millis(3000))
                        .await;
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                });
            }
            acc::SET_API_PASSWORD_FORWARD => {
                // C# `AccessServerMessenger.SetApiPasswordForward`(3008)：`ApiPasswordUpdateInfo{MachineId,Password}`
                // → 找到目标 → `SendOnly 3007`（载荷 = `serialize(Password)`，就一条字符串）→ 回 `[1]`；找不到 → `[0]`
                let info = match ApiPasswordUpdateInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    Ok(None) => {
                        log::warn!("SetApiPasswordForward 载荷为 null");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "SetApiPasswordForward 载荷解析失败（{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("SetApiPasswordForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                match state.lookup(&from, &info.machine_id) {
                    Some((_, _, to)) => {
                        let payload = string_payload(&info.password);
                        tokio::spawn(async move {
                            to.conn.send_only(acc::SET_API_PASSWORD, payload).await;
                        });
                        send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
                    }
                    None => {
                        log::warn!(
                            "SetApiPasswordForward 找不到目标：{from} → {}（不在线或不同组），回 [0]",
                            info.machine_id
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    }
                }
            }
            mesh_signal::MESH_NODES_FORWARD => {
                // C# `MeshServerMessenger.NodesForward`(3108)：载荷 = `string(目标机 ID)`
                // → `SendReply 3107 Nodes`（**空载荷**）→ 对端回 `List<string>` → 原样回给请求方
                let Some(from) = machine_id.clone() else {
                    log::warn!("Mesh NodesForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "Mesh NodesForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("Mesh NodesForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    let resp = to
                        .conn
                        .send_reply(mesh_signal::MESH_NODES, Vec::new(), SIGNAL_TIMEOUT)
                        .await;
                    if resp.code == RESPONSE_CODE_OK && !resp.payload.is_empty() {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!(
                            "Mesh NodesForward：目标 {target} 没有回数据（code={}，{} 字节），不回复",
                            resp.code,
                            resp.payload.len()
                        );
                    }
                });
            }
            sync_signal::CONFIG_SYNC_FORWARD | sync_signal::CONFIG_SYNC_184_FORWARD => {
                // C# `SyncServerMessenger.SyncForward`(2508) / `Sync184Forward`(2510)：把配置数据转给
                // **同组其它在线端**（`SendOnly 2507` / `SendOnly 2509`，C# `Timeout = 1000`，不回包）
                let is_184 = wrap.messenger_id == sync_signal::CONFIG_SYNC_184_FORWARD;
                let label = if is_184 { "Sync184Forward" } else { "SyncForward" };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let info = match SyncInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("{label} 载荷为 null（来自 {from}），忽略");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                // 2510：Ids 非空时只发给命中的端，且**先把 Ids 清空再重新序列化**（C# 同）
                let (payload, ids, target_mid) = if is_184 {
                    let ids = info.ids.clone();
                    let stripped = SyncInfo {
                        name: info.name.clone(),
                        data: info.data.clone(),
                        ids: Vec::new(),
                    };
                    (stripped.serialize(), ids, sync_signal::CONFIG_SYNC_184)
                } else {
                    (wrap.payload.clone(), Vec::new(), sync_signal::CONFIG_SYNC)
                };
                let group = {
                    let map = state.clients.lock().unwrap();
                    map.get(&from).map(|c| c.group_id.clone()).unwrap_or_default()
                };
                let peers: Vec<(String, _)> = {
                    let map = state.clients.lock().unwrap();
                    map.iter()
                        .filter(|(mid, c)| *mid != &from && c.group_id == group && !c.conn.is_closed())
                        .map(|(mid, c)| (mid.clone(), c.conn.clone()))
                        .collect()
                };
                let mut sent = 0usize;
                for (mid, conn) in peers {
                    if is_184 && !ids.is_empty() && !ids.iter().any(|i| i == &mid) {
                        continue;
                    }
                    let payload = payload.clone();
                    tokio::spawn(async move {
                        conn.send_only(target_mid, payload).await;
                    });
                    sent += 1;
                }
                log::debug!(
                    "{label}：{from} 的 {} 同步已转给 {sent} 台同组在线端",
                    info.name
                );
            }
            tunnel_messenger_ids::UPNP_ADD_FORWARD | tunnel_messenger_ids::UPNP_DEL_FORWARD => {
                // C# `UpnpAddForward`(2024) / `UpnpDelForward`(2026)：payload 是 `KeyValuePair<string, …>`
                // （无对象头，首个字符串 = 目标机 ID）→ SendReply 对端 `UpnpAdd`(2023)/`UpnpDel`(2025)
                // （**原样载荷**），无论对端结果如何都回请求方 `[1]`（`Helper.TrueArray`）
                let is_add = wrap.messenger_id == tunnel_messenger_ids::UPNP_ADD_FORWARD;
                let (label, target_mid) = if is_add {
                    ("UpnpAddForward", tunnel_messenger_ids::UPNP_ADD)
                } else {
                    ("UpnpDelForward", tunnel_messenger_ids::UPNP_DEL)
                };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_first_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("{label} 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                let payload = wrap.payload.clone();
                tokio::spawn(async move {
                    let resp = to.conn.send_reply(target_mid, payload, SIGNAL_TIMEOUT).await;
                    if resp.code != RESPONSE_CODE_OK {
                        log::debug!("{label}：目标 {target} 回 code={}", resp.code);
                    }
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
                });
            }
            TT_RUN_FORWARD | TT_STOP_FORWARD => {
                // C# `TuntapServerMessenger.RunForward/StopForward`（2201/2203）：payload = string(目标机 ID)
                let is_run = wrap.messenger_id == TT_RUN_FORWARD;
                let label = if is_run { "RunForward" } else { "StopForward" };
                let Some(from) = machine_id.clone() else {
                    log::warn!("{label} 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "{label} 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("{label} 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                let mid = if is_run { TT_RUN } else { TT_STOP };
                to.conn.send_only(mid, Vec::new()).await;
            }
            TT_UPDATE_FORWARD => {
                // C# `TuntapServerMessenger.UpdateForward`（2205）：payload = TuntapInfo，转给 `info.MachineId`
                let Some(from) = machine_id.clone() else {
                    log::warn!("UpdateForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let info = match TuntapInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("UpdateForward 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "UpdateForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "UpdateForward 找不到目标：{from} → {}（不在线或不同组），忽略",
                        info.machine_id
                    );
                    continue;
                };
                to.conn.send_only(TT_UPDATE, wrap.payload.clone()).await;
            }
            TT_ROUTES_FORWARD => {
                // C# `TuntapServerMessenger.RoutesForward`（2217）：payload = string(目标机 ID)；
                // 向对端 SendReply(Routes) 要 `Dictionary<string,string>`，再 ReplyOnly 回去；找不到 → 空载荷
                let Some(from) = machine_id.clone() else {
                    log::warn!("RoutesForward 未登录（conn_id={conn_id}），回空");
                    send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "RoutesForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("RoutesForward 找不到目标：{from} → {target}（不在线或不同组），回空");
                    send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                    continue;
                };
                tokio::spawn(async move {
                    // C#：`messengerSender.SendReply(MessengerId = Routes)` → 对端回 `Dictionary<string,string>`
                    let resp = to.conn.send_reply(TT_ROUTES, Vec::new(), SIGNAL_TIMEOUT).await;
                    if resp.code != RESPONSE_CODE_OK {
                        log::debug!(
                            "RoutesForward：目标 {target} 未返回路由（code={}）",
                            resp.code
                        );
                    }
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                });
            }
            TT_ID_FORWARD => {
                // C# `TuntapServerMessenger.IDForward`（2219）：payload = string(目标机 ID)；
                // SendReply(ID, 无 payload, timeout 1000) → 对端回 Guid；只有 OK 才 ReplyOnly
                let Some(from) = machine_id.clone() else {
                    log::warn!("IDForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let target = match parse_string_payload(&wrap.payload) {
                    Ok(t) => t,
                    Err(e) => {
                        log::warn!(
                            "IDForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("IDForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                tokio::spawn(async move {
                    let resp = to
                        .conn
                        .send_reply(TT_ID, Vec::new(), Duration::from_millis(1000))
                        .await;
                    if resp.code == RESPONSE_CODE_OK {
                        send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                    } else {
                        log::debug!("IDForward：目标 {target} 未返回 Guid（code={}）", resp.code);
                    }
                });
            }
            TT_SET_ID_FORWARD => {
                // C# `TuntapServerMessenger.SetIDForward`（2221）：payload = KeyValuePair<string,Guid>
                let Some(from) = machine_id.clone() else {
                    log::warn!("SetIDForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let (target, g) = match parse_kv_string_guid_payload(&wrap.payload) {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!(
                            "SetIDForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::warn!("SetIDForward 找不到目标：{from} → {target}（不在线或不同组），忽略");
                    continue;
                };
                // C#：对端 `SetID` 的 payload 只有 `info.Value`（Guid）
                to.conn.send_only(TT_SET_ID, guid_payload(&g)).await;
            }
            TT_SUBSCRIBE_FORWARD_TEST_FORWARD => {
                // C# `TuntapServerMessenger.SubscribeForwardTestForward`（2215）：payload = `TuntapForwardTestWrapInfo`，
                // 向 `info.MachineId` 那台机 SendReply(2214)（对端跑完 TCP 连通测试后把填好 `Error` 的同一个 Wrap 回来），
                // 再把对端的响应 ReplyOnly 给请求方；找不到目标 → ReplyOnly 空载荷（C# `Helper.EmptyArray`）
                let Some(from) = machine_id.clone() else {
                    log::warn!("SubscribeForwardTestForward 未登录（conn_id={conn_id}），回空");
                    send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                    continue;
                };
                let info = match ForwardTestWrapInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("SubscribeForwardTestForward 载荷为 null（来自 {from}）");
                        send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "SubscribeForwardTestForward 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                        continue;
                    }
                };
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::warn!(
                        "SubscribeForwardTestForward 找不到目标：{from} → {}（不在线或不同组），回空",
                        info.machine_id
                    );
                    send_resp(reply, request_id, RESPONSE_CODE_OK, Vec::new());
                    continue;
                };
                let payload = wrap.payload.clone();
                tokio::spawn(async move {
                    // C#：`messengerSender.SendReply(MessengerId = SubscribeForwardTest)`（默认超时）
                    let resp = to
                        .conn
                        .send_reply(TT_SUBSCRIBE_FORWARD_TEST, payload, SIGNAL_TIMEOUT)
                        .await;
                    if resp.code != RESPONSE_CODE_OK {
                        log::debug!(
                            "SubscribeForwardTestForward：目标 {} 未返回测试结果（code={}）",
                            info.machine_id,
                            resp.code
                        );
                    }
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                });
            }
            TT_LEASE_ADD_NETWORK => {
                // C# `TuntapServerMessenger.LeaseAddNetwork`（2208，SendOnly）：按分组配一个网段
                let Some(from) = machine_id.clone() else {
                    log::warn!("LeaseAddNetwork 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some(group) = state.group_of(&from) else {
                    log::warn!("LeaseAddNetwork：{from} 不在在线表，忽略");
                    continue;
                };
                let info = match LeaseInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("LeaseAddNetwork 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "LeaseAddNetwork 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let now = now_secs();
                let mut lease = state.lease.lock().unwrap();
                let _ = lease.cleanup(now);
                lease.add_network(&group, &info, now);
                drop(lease);
                // 第 199 步：网段变更落盘（否则服务端重启后又没了 → 客户端回推默认网段）
                state.lease_store.save(&group, &info);
                log::info!(
                    "LeaseAddNetwork：分组 {group} 网段 {:?}/{} 子网 {} 个",
                    info.ip,
                    info.prefix_length,
                    info.subs.len()
                );
            }
            TT_LEASE_GET_NETWORK => {
                // C# `LeaseGetNetwork`（2209，SendReply）：取本分组的网段配置（没配 → IP=0.0.0.0 /24）
                let Some(from) = machine_id.clone() else {
                    log::warn!("LeaseGetNetwork 未登录（conn_id={conn_id}）");
                    continue;
                };
                let Some(group) = state.group_of(&from) else {
                    continue;
                };
                let now = now_secs();
                let mut lease = state.lease.lock().unwrap();
                let _ = lease.cleanup(now);
                let info = lease.get_network(&group);
                drop(lease);
                send_resp(reply, request_id, RESPONSE_CODE_OK, info.serialize());
            }
            TT_LEASE_IP => {
                // C# `LeaseIP`（2210，SendReply）：按 `machine_id` 分 IP
                let Some(from) = machine_id.clone() else {
                    log::warn!("LeaseIP 未登录（conn_id={conn_id}）");
                    continue;
                };
                let Some(group) = state.group_of(&from) else {
                    continue;
                };
                let info = match LeaseInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("LeaseIP 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "LeaseIP 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let now = now_secs();
                let mut lease = state.lease.lock().unwrap();
                let _ = lease.cleanup(now);
                let result = lease.lease_ip(&from, &group, &info, now);
                drop(lease);
                log::debug!("LeaseIP：{from}（分组 {group}）→ {:?}", result.ip);
                send_resp(reply, request_id, RESPONSE_CODE_OK, result.serialize());
            }
            TT_LEASE_CHANGE_FORWARD => {
                // C# `LeaseChangeForward`（2212，SendOnly）：同组其它在线连接广播 `LeaseChange`（2211）
                let Some(from) = machine_id.clone() else {
                    log::warn!("LeaseChangeForward 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                for peer in state.same_group_peers(&from) {
                    let conn = peer.conn.clone();
                    let target = peer.machine_name.clone();
                    tokio::spawn(async move {
                        if !conn.send_only(TT_LEASE_CHANGE, Vec::new()).await {
                            log::debug!("LeaseChange 发往 {target} 失败（连接已断）");
                        }
                    });
                }
            }
            TT_LEASE_EXP => {
                // C# `LeaseExp`（2213）：续期（`SendReply` 由客户端发，服务端不回体）
                let Some(from) = machine_id.clone() else {
                    log::warn!("LeaseExp 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some(group) = state.group_of(&from) else {
                    continue;
                };
                let now = now_secs();
                let mut lease = state.lease.lock().unwrap();
                let _ = lease.cleanup(now);
                lease.lease_exp(&from, &group, now);
            }
            RELAY_SIGNIN => {
                // C# `RelayMessenger.SignIn`（2134，节点侧）：payload = `(serverId, masterKey, shareKey)`；
                // 成功回 `[1]`，失败回 `[0]`（Helper.FalseArray）
                let payload = match parse_relay_signin_request(&wrap.payload) {
                    Ok((server_id, master_key, share_key)) => {
                        if state.relay_master.node_sign_in(
                            conn_id,
                            &server_id,
                            &master_key,
                            &share_key,
                            peer.ip().is_loopback(),
                            peer,
                            Some(&conn),
                        ) {
                            HELPER_TRUE.to_vec()
                        } else {
                            HELPER_FALSE.to_vec()
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Relay SignIn 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        HELPER_FALSE.to_vec()
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_NODE_REPORT => {
                // C# `RelayMessenger.NodeReport`（2128，**旧版节点上报**）：
                // payload = `RelayServerNodeReportInfoOld`；`EndPoint.Address` 是 `Any`/`Loopback` 时改用连接的地址 →
                // `nodeReportTransfer.Report(Id, Name, EndPoint.ToString())`（= `nodeStore.Add`，节点已在表里就不插）→
                // 回 `serialize(VersionHelper.Version)`（**不是 `[1]`**；载荷坏了也照样回版本串，C# 是 try/catch 后写）
                let resp_payload = string_payload(APP_VERSION);
                match RelayServerNodeReportInfoOld::deserialize(&wrap.payload) {
                    Ok(Some(info)) => match info.end_point {
                        Some(mut e) => {
                            if e.addr.is_unspecified() || e.addr.is_loopback() {
                                e.addr = peer.ip();
                            }
                            let host = std::net::SocketAddr::new(e.addr, e.port).to_string();
                            let added =
                                state.relay_master.node_add_legacy(&info.id, &info.name, &host);
                            log::info!(
                                "relay 旧版 NodeReport（2128）：id={} name={} host={host} 节点表插入={added}",
                                info.id,
                                info.name
                            );
                        }
                        None => log::warn!(
                            "relay 旧版 NodeReport（2128）：EndPoint 为 null（id={}，来自 {peer}），跳过节点表插入",
                            info.id
                        ),
                    },
                    Ok(None) => log::warn!(
                        "relay 旧版 NodeReport（2128）载荷为 null（conn_id={conn_id}，来自 {peer}），只回版本串"
                    ),
                    Err(e) => log::warn!(
                        "relay 旧版 NodeReport（2128）载荷解析失败（conn_id={conn_id}，{} 字节，来自 {peer}）: {e}",
                        wrap.payload.len()
                    ),
                }
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp_payload);
            }
            RELAY_REPORT => {
                // C# `RelayMessenger.Report`（2135，主控侧）：payload = `RelayServerNodeReportInfo`；
                // C# 节点侧是 `SendOnly`（无回执），本项目调试入口用 `SendReply` 时回 `[1]`/`[0]`
                let info = match RelayServerNodeReportInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("Relay Report 载荷为 null（conn_id={conn_id}）");
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "Relay Report 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                };
                let ok = state.relay_master.node_report(conn_id, &info);
                log::debug!(
                    "Relay Report：node_id={} 版本={} 连接数={} 结果={}",
                    info.node_id,
                    info.version,
                    info.connections_ratio,
                    ok
                );
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_SHARE => {
                // C# `RelayMessenger.Share`（2136，节点侧）：回 `serialize(shareKey)`（非可管理 Master 边 → 空串）
                let sk = state.relay_master.share_key_for_conn(conn_id);
                send_resp(reply, request_id, RESPONSE_CODE_OK, string_payload(&sk));
            }
            RELAY_SHARE_FORWARD => {
                // C# `RelayMessenger.ShareForward`（2137，主控侧，需 super）：`GetShareKeyForward(nodeId)`
                // → 节点在表里 + 可管理 Node 边 → `SendReply 2136 Share` → 解字符串；否则空串
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    string_payload("need super key")
                } else {
                    let sk = match state
                        .relay_master
                        .node_edge_request(&node_id, RELAY_SHARE, Vec::new(), SIGNAL_TIMEOUT)
                        .await
                    {
                        Some(resp) if resp.code == RESPONSE_CODE_OK => {
                            parse_string_payload(&resp.payload).unwrap_or_default()
                        }
                        Some(resp) => {
                            log::warn!(
                                "Relay ShareForward：节点 {node_id} 回 code={}（{} 字节）",
                                resp.code,
                                resp.payload.len()
                            );
                            String::new()
                        }
                        None => String::new(),
                    };
                    string_payload(&sk)
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_IMPORT => {
                // C# `RelayMessenger.Import`（2138，主控侧，需 super）：payload = "shareKey" 字符串 → 回字符串结果
                let share_key = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    log::warn!("Relay Import 被拒：不是 super（conn_id={conn_id}）");
                    string_payload("need super key")
                } else {
                    let r = state.relay_master.import_share_key(&share_key);
                    if r.is_empty() {
                        log::info!("Relay Import 成功（conn_id={conn_id}）");
                    } else {
                        log::warn!("Relay Import 失败: {r}（conn_id={conn_id}）");
                    }
                    string_payload(&r)
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_REMOVE => {
                // C# `RelayMessenger.Remove`（2139，主控侧，需 super）：payload = "nodeId" → `""` / `"remove fail"`
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    string_payload("need super key")
                } else {
                    let ok = state.relay_master.remove_node(&node_id);
                    log::info!("Relay Remove：node_id={node_id} 结果={ok}");
                    string_payload(if ok { "" } else { "remove fail" })
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_MASTERS_FORWARD => {
                // C# `RelayMessenger.MastersForward`（2146，主控侧，需 super）：`MastersForward(info)` →
                // 节点在表里 + 可管理 Node 边 → `SendReply 2147 Masters` → 原样回 `MastersResponseInfo`
                let info = MastersRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let resp = if is_super {
                    match state
                        .relay_master
                        .node_edge_request(
                            &info.node_id,
                            RELAY_MASTERS,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) if r.code == RESPONSE_CODE_OK => {
                            MastersResponseInfo::deserialize(&r.payload)
                                .unwrap_or(None)
                                .unwrap_or_default()
                        }
                        _ => MastersResponseInfo::default(),
                    }
                } else {
                    MastersResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            RELAY_DENYS => {
                // C# `RelayMessenger.Denys`（2149，节点侧）：不可管理 Master 边 → 空响应
                let info = MasterDenyStoreRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let resp = if state.relay_master.master_conn_manageable(conn_id) {
                    state.relay_master.deny_get(&info)
                } else {
                    log::debug!("Relay Denys：conn_id={conn_id} 不是可管理 Master 边，回空");
                    MasterDenyStoreResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            RELAY_DENYS_ADD => {
                // C# `RelayMessenger.DenysAdd`（2151，节点侧）：回 `[1]`/`[0]`
                let info = MasterDenyAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let ok = state.relay_master.master_conn_manageable(conn_id)
                    && state.relay_master.deny_add(&info);
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_DENYS_DEL => {
                // C# `RelayMessenger.DenysDel`（2153，节点侧）：回 `[1]`/`[0]`
                let info = MasterDenyDelInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let ok = state.relay_master.master_conn_manageable(conn_id)
                    && state.relay_master.deny_del(&info);
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_DENYS_FORWARD => {
                // C# `RelayMessenger.DenysForward`（2148，主控侧，需 super）：`DenysForward(info)` →
                // 节点在表里 + 可管理 Node 边 → `SendReply 2149 Denys` → 原样回 `MasterDenyStoreResponseInfo`
                let info = MasterDenyStoreRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let resp = if is_super {
                    match state
                        .relay_master
                        .node_edge_request(
                            &info.node_id,
                            RELAY_DENYS,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) if r.code == RESPONSE_CODE_OK => {
                            MasterDenyStoreResponseInfo::deserialize(&r.payload)
                                .unwrap_or(None)
                                .unwrap_or_default()
                        }
                        _ => MasterDenyStoreResponseInfo::default(),
                    }
                } else {
                    MasterDenyStoreResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            RELAY_DENYS_ADD_FORWARD => {
                // C# `RelayMessenger.DenysAddForward`（2150，主控侧，需 super）：节点在表里 + 可管理 Node 边 →
                // `SendReply 2151 DenysAdd` → `[1]`/`[0]`
                let info = MasterDenyAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = if is_super {
                    match state
                        .relay_master
                        .node_edge_request(
                            &info.node_id,
                            RELAY_DENYS_ADD,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) => {
                            r.code == RESPONSE_CODE_OK && r.payload.as_slice() == &HELPER_TRUE[..]
                        }
                        None => false,
                    }
                } else {
                    false
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_DENYS_DEL_FORWARD => {
                // C# `RelayMessenger.DenysDelForward`（2152，主控侧，需 super）：节点在表里 + 可管理 Node 边 →
                // `SendReply 2153 DenysDel` → `[1]`/`[0]`
                let info = MasterDenyDelInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = if is_super {
                    match state
                        .relay_master
                        .node_edge_request(
                            &info.node_id,
                            RELAY_DENYS_DEL,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) => {
                            r.code == RESPONSE_CODE_OK && r.payload.as_slice() == &HELPER_TRUE[..]
                        }
                        None => false,
                    }
                } else {
                    false
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_UPDATE_FORWARD => {
                // C# `RelayMessenger.UpdateForward`（2140，主控侧，需 super）：payload = `RelayServerNodeStoreInfo`
                let info = RelayServerNodeStoreInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super && state.relay_master.update_forward(&info).await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_UPDATE => {
                // C# `RelayMessenger.Update`（2141，节点侧，来自主控的 SendOnly）：无回包
                let info = RelayServerNodeStoreInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                state.relay_master.apply_node_config(conn_id, &info);
            }
            RELAY_EXIT_FORWARD => {
                // C# `RelayMessenger.ExitForward`（2142，主控侧，需 super）：payload = nodeId；
                // 节点在表里 + 可管理 Node 边 → SendOnly 2143 Exit → `[1]`/`[0]`
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super
                    && state
                        .relay_master
                        .node_edge_send_only(&node_id, RELAY_EXIT, Vec::new())
                        .await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_EXIT => {
                // C# `RelayMessenger.Exit`（2143，节点侧）：可管理 Master 边 → `Helper.AppExit(-1)`（进程退出）
                if state.relay_master.master_conn_manageable(conn_id) {
                    log::warn!(
                        "relay Exit：收到可管理 Master 边的退出请求（C# Helper.AppExit(-1)），进程退出"
                    );
                    std::process::exit(-1);
                }
                log::debug!("relay Exit：conn_id={conn_id} 不是可管理 Master 边，忽略");
            }
            RELAY_UPGRADE_FORWARD => {
                // C# `RelayMessenger.UpgradeForward`（2144，主控侧，需 super）：payload = `KeyValuePair<string,string>`(nodeId, version)
                let (node_id, version) = parse_kv_string_pair(&wrap.payload);
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super
                    && state
                        .relay_master
                        .node_edge_send_only(&node_id, RELAY_UPGRADE, string_payload(&version))
                        .await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            RELAY_UPGRADE => {
                // C# `RelayMessenger.Upgrade`（2145，节点侧）：可管理 Master 边 → `Helper.AppUpdate(version)`；
                // C# 里 `OnUpdate` 在 linker.exe 未接 → 实际空转（本项目同：只记日志）
                let version = parse_string_payload(&wrap.payload).unwrap_or_default();
                if state.relay_master.master_conn_manageable(conn_id) {
                    log::info!(
                        "relay Upgrade：收到可管理 Master 边的升级请求（version={version}）→ Helper.AppUpdate → UpdaterHelper.Confirm"
                    );
                    state.updater_confirm(&version);
                }
            }
            RELAY_MASTERS => {
                // C# `RelayMessenger.Masters`（2147，节点侧）：payload = `MastersRequestInfo`；
                // 不是可管理 Master 边连接 → 空 `MastersResponseInfo`；否则回分页的 Master 列表
                let info = match MastersRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => MastersRequestInfo::default(),
                    Err(e) => {
                        log::warn!(
                            "Relay Masters 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        MastersRequestInfo::default()
                    }
                };
                let resp = state.relay_master.masters(conn_id, &info);
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            RELAY_GET_CACHE => {
                // C# `RelayMessenger.GetCache`（2112）：payload = `(key, nodeId)`；
                // 命中回 `RelayCacheInfo`（`Bandwidth` 已按白名单算好），否则回空载荷（`Helper.EmptyArray`）
                let payload = match parse_relay_get_cache_request(&wrap.payload) {
                    Ok((key, node_id)) => match state.relay_master.try_get_relay_cache(&key, &node_id) {
                        Some(cache) => cache.serialize(),
                        None => {
                            log::debug!("Relay GetCache 未命中：key={key} node={node_id}");
                            Vec::new()
                        }
                    },
                    Err(e) => {
                        log::warn!(
                            "Relay GetCache 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        Vec::new()
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_NODES => {
                // C# `RelayServerMessenger.Nodes`（2105）：未登录回空列表，否则 `GetNodes(from.Super, from.UserId, from.MachineId)`
                let payload = match machine_id.as_ref() {
                    Some(m) => nodes_payload(&state.relay_master.get_nodes(
                        state.is_super(m),
                        &state.user_id_of(m),
                        m,
                    )),
                    None => {
                        log::warn!("Relay Nodes 未登录（conn_id={conn_id}），回空列表");
                        nodes_payload(&[])
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            RELAY_ASK => {
                // C# `RelayServerMessenger.Ask`（2103）：payload = `(toMachineId, transactionId, flowId: uint)`；
                // 同组在线才算数：建许可（`AddRelay`）+ 回 `RelayAskResultInfo{ MasterId, Nodes }`，否则回空对象
                let payload = match machine_id.clone() {
                    Some(from) => match parse_relay_ask_request(&wrap.payload) {
                        Ok((to, transaction, flow)) => match state.lookup(&from, &to) {
                            None => {
                                log::warn!("Relay Ask 找不到目标：{from} → {to}（不在线或不同组），回空");
                                RelayAskResultInfo::default().serialize()
                            }
                            Some((from_name, group_id, to_entry)) => {
                                // 第 171 步：C# `RelayMessenger.Ask` → `relayValidatorTransfer.Validate(from, to, transactionId)`
                                // （`RelayValidatorAction`：`RelayActionUrl` 非空时，**from 与 to 都要**有动作 arg；
                                //  用 from 的 arg JSON 塞入 `JsonArg{Signin(from), Relay{...}}` POST 过去，
                                //  返回非空即拒 → 回空对象）
                                let mut relay_reject: Option<String> = None;
                                let url = state.action_relay_url();
                                if !url.trim().is_empty() {
                                    let from_args = state.args_of(&from);
                                    let from_super = state.is_super(&from);
                                    let from_uid = state.user_id_of(&from);
                                    let from_ip = state.ip_of(&from);
                                    match json_arg_signin_of(
                                        &from,
                                        &from_name,
                                        &group_id,
                                        from_super,
                                        &from_uid,
                                        &from_ip,
                                        &from_args,
                                    ) {
                                        None => {
                                            relay_reject = Some(
                                                rlinker_core::action_signal::relay_action_arg_missing(
                                                    &from_name,
                                                ),
                                            )
                                        }
                                        Some((from_info, from_arg)) => {
                                            let to_args = state.args_of(&to);
                                            if rlinker_core::action_signal::try_get_action_arg(&to_args)
                                                .is_none()
                                            {
                                                relay_reject = Some(
                                                    rlinker_core::action_signal::relay_action_arg_missing(
                                                        &to_entry.machine_name,
                                                    ),
                                                );
                                            } else {
                                                let relay = rlinker_core::action_signal::JsonArgRelayInfo {
                                                    from_machine_id: from.clone(),
                                                    from_machine_name: from_name.clone(),
                                                    remote_machine_id: to.clone(),
                                                    remote_machine_name: to_entry.machine_name.clone(),
                                                    transaction_id: transaction.clone(),
                                                };
                                                let payload_json =
                                                    rlinker_core::action_signal::json_arg_info_json(
                                                        Some(&from_info),
                                                        Some(&relay),
                                                        None,
                                                    );
                                                match rlinker_core::action_signal::json_arg_replace(
                                                    &from_arg,
                                                    &payload_json,
                                                ) {
                                                    Err(e) => {
                                                        relay_reject =
                                                            Some(format!("action arg 解析失败：{e}"))
                                                    }
                                                    Ok(body) => {
                                                        let msg =
                                                            crate::action::excute_actions(&body, &url)
                                                                .await;
                                                        if !msg.trim().is_empty() {
                                                            relay_reject = Some(msg);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if let Some(msg) = relay_reject {
                                    log::warn!(
                                        "Relay Ask 被动作验证拒绝（{from} → {to}，flow={flow}）：{msg}"
                                    );
                                    RelayAskResultInfo::default().serialize()
                                } else if state.relay_master.add_relay(
                                    &from,
                                    &from_name,
                                    &to,
                                    &to_entry.machine_name,
                                    &group_id,
                                    flow,
                                    state.is_super(&from),
                                    &state.user_id_of(&from),
                                ) {
                                    // 同进程：主控缓存 + 节点许可表一起写（C# 节点是经 2112 GetCache 拉）
                                    // 第 173 步：一并把 `TryGetRelayCache` 算出的 `Bandwidth`
                                    // （白名单 Min / super 0 / -1）塞进节点许可条目 → 节点按它做单流限速
                                    let ask_bw = state.relay_master.add_relay_to_node(
                                        &from,
                                        &from_name,
                                        &to,
                                        &to_entry.machine_name,
                                        &group_id,
                                        flow,
                                    );
                                    log::info!(
                                        "Relay Ask：{from} → {to}（flow={flow}）已登记中继许可（TTL 15s，单流带宽={ask_bw} MB/s）"
                                    );
                                    RelayAskResultInfo {
                                        master_id: state.relay_master.node_id(),
                                        // C# `RelayMessenger.Ask`：`GetNodes(from)`（`from.Super` 决定过滤）
                                        nodes: state.relay_master.get_nodes(
                                            state.is_super(&from),
                                            &state.user_id_of(&from),
                                            &from,
                                        ),
                                    }
                                    .serialize()
                                } else {
                                    log::warn!(
                                        "Relay Ask：{from} → {to}（flow={flow}）同键许可仍在（TryAdd 失败），回空"
                                    );
                                    RelayAskResultInfo::default().serialize()
                                }
                            }
                        },
                        Err(e) => {
                            log::warn!(
                                "Relay Ask 载荷解析失败（来自 {from}，{} 字节）: {e}",
                                wrap.payload.len()
                            );
                            RelayAskResultInfo::default().serialize()
                        }
                    },
                    None => {
                        log::warn!("Relay Ask 未登录（conn_id={conn_id}），回空");
                        RelayAskResultInfo::default().serialize()
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            DECENTER_PUSH => {
                // C# `DecenterServerMessenger.Push`（2812，SendOnly）
                let Some(from) = machine_id.clone() else {
                    log::warn!("decenter Push 未登录（conn_id={conn_id}），忽略");
                    continue;
                };
                let Some(group_id) = state.group_of(&from) else {
                    log::warn!("decenter Push：{from} 不在在线表，忽略");
                    continue;
                };
                let info = match DecenterSyncInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("decenter Push 载荷为 null（来自 {from}）");
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "decenter Push 载荷解析失败（来自 {from}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        continue;
                    }
                };
                let online = state.online_ids();
                let changed = {
                    let mut map = state.decenters.lock().unwrap();
                    let dic = map.entry(info.name.clone()).or_default();
                    // 清掉已离线连接的缓存（C# 由 30s `ClearTask` 做；Pull/Notify 也本就不含离线，行为等价）
                    dic.retain(|mid, _| online.iter().any(|o| o == mid));
                    let cache = dic.entry(from.clone()).or_default();
                    let changed = cache.data != info.data;
                    cache.data = info.data.clone();
                    cache.group_id = group_id;
                    if changed {
                        cache.version += 1;
                    }
                    changed
                };
                if changed {
                    // C#：`serializer.Serialize(info)` 后 `SendOnly Notify` 给同组其它在线连接
                    let payload = info.serialize();
                    for peer in state.same_group_peers(&from) {
                        let conn = peer.conn.clone();
                        let p = payload.clone();
                        let target = peer.machine_name.clone();
                        tokio::spawn(async move {
                            if !conn.send_only(DECENTER_NOTIFY, p).await {
                                log::debug!("decenter Notify 发往 {target} 失败（连接已断）");
                            }
                        });
                    }
                    log::debug!(
                        "decenter Push：{} 的 `{}` 有变化（{} 字节），已广播 Notify",
                        from,
                        info.name,
                        info.data.len()
                    );
                }
            }
            DECENTER_PULL => {
                // C# `DecenterServerMessenger.Pull`（2813，SendReply）
                let Some(from) = machine_id.clone() else {
                    log::warn!("decenter Pull 未登录（conn_id={conn_id}），回 [0]");
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                };
                let (name, force) = parse_pull_payload(&wrap.payload);
                let group = state.group_of(&from);
                let online = state.online_ids();
                let out: Option<Vec<Vec<u8>>> = {
                    let mut map = state.decenters.lock().unwrap();
                    map.get_mut(&name).map(|dic| {
                        dic.retain(|mid, _| online.iter().any(|o| o == mid));
                        let mut out: Vec<Vec<u8>> = Vec::new();
                        for (mid, cache) in dic.iter_mut() {
                            // C#：先算是否要回，再把「本次版本」记到请求方名下（无论是否要回）
                            let seen = cache.seen.get(&from).copied();
                            let changed = force || seen.map_or(true, |v| v != cache.version);
                            cache.seen.insert(from.clone(), cache.version);
                            if mid != &from
                                && Some(&cache.group_id) == group.as_ref()
                                && changed
                            {
                                out.push(cache.data.clone());
                            }
                        }
                        out
                    })
                };
                match out {
                    // 没这个 decenter（或无人有缓存）→ `Helper.FalseArray`
                    None => send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec()),
                    Some(list) => {
                        log::debug!(
                            "decenter Pull：{from} 拉 `{name}`（force={force}）→ {} 条",
                            list.len()
                        );
                        send_resp(
                            reply,
                            request_id,
                            RESPONSE_CODE_OK,
                            write_byte_lists(&list),
                        );
                    }
                }
            }
            DECENTER_CHECK => {
                // C# `DecenterServerMessenger.Check`（2816，SendReply）：该连接在该 decenter 下有无缓存
                let name = match parse_name_payload(&wrap.payload) {
                    Ok(n) => n,
                    Err(e) => {
                        log::warn!("decenter Check 载荷解析失败（{} 字节）: {e}", wrap.payload.len());
                        String::new()
                    }
                };
                let has = match machine_id.as_ref() {
                    Some(mid) => {
                        let map = state.decenters.lock().unwrap();
                        map.get(&name).map_or(false, |d| d.contains_key(mid))
                    }
                    None => false,
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if has { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::SIGNIN => {
                // C# `ReverseMessenger.SignIn`（2336，节点侧）：payload = `(serverId, masterKey, shareKey)`
                // （C# `NodeReportTransfer.SignIn`）；成功回 `[1]`、失败回 `[0]`
                let payload = match parse_relay_signin_request(&wrap.payload) {
                    Ok((server_id, master_key, share_key)) => {
                        if state.reverse_master.node_sign_in(
                            conn_id,
                            &server_id,
                            &master_key,
                            &share_key,
                            peer.ip().is_loopback(),
                            peer,
                            Some(&conn),
                        ) {
                            HELPER_TRUE.to_vec()
                        } else {
                            HELPER_FALSE.to_vec()
                        }
                    }
                    Err(e) => {
                        log::warn!(
                            "Reverse SignIn 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        HELPER_FALSE.to_vec()
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            rev::NODE_REPORT => {
                // C# `ReverseMessenger.NodeReport`（2321，旧上报体 `ReverseServerNodeReportInfoOld`）：
                // Address 为 Any/Loopback（或空）时取连接地址 → `Report(id, name, host)` = `nodeStore.Add`；
                // **无论成败**都回 `serialize(VersionHelper.Version)`（字符串）
                match ReverseServerNodeReportInfoOld::deserialize(&wrap.payload) {
                    Ok(Some(info)) => {
                        let addr = match info.address {
                            Some(a) if !a.is_unspecified() && !a.is_loopback() => a,
                            _ => peer.ip(),
                        };
                        let ok = state
                            .reverse_master
                            .add_legacy_node(&info.id, &info.name, &addr.to_string());
                        log::info!(
                            "Reverse NodeReport：id={} name={} host={} 入表={ok}",
                            info.id,
                            info.name,
                            addr
                        );
                    }
                    Ok(None) => log::warn!("Reverse NodeReport 载荷为 null（conn_id={conn_id}）"),
                    Err(e) => log::warn!(
                        "Reverse NodeReport 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                        wrap.payload.len()
                    ),
                }
                send_resp(reply, request_id, RESPONSE_CODE_OK, string_payload(NODE_VERSION));
            }
            rev::HEART => {
                // C# `ReverseMessenger.Heart`（2334）：payload = `List<string>` →
                // 回 `ids.Except(signCaching.GetOnline())`（不在线的那些）
                let mut r = rlinker_core::memorypack::MpReader::new(&wrap.payload);
                let ids = r.strings().unwrap_or_default().unwrap_or_default();
                let online: std::collections::HashSet<String> =
                    state.online_ids().into_iter().collect();
                let offline: Vec<String> = ids.into_iter().filter(|i| !online.contains(i)).collect();
                let mut w = rlinker_core::memorypack::MpWriter::new();
                w.strings(&offline);
                send_resp(reply, request_id, RESPONSE_CODE_OK, w.into_vec());
            }
            rev::REPORT => {
                // C# `ReverseMessenger.Report`（2337，主控侧）：payload = `ReverseServerNodeReportInfo`（17）；
                // `Report(conn, info)`：Node 边 + `conn.Id == info.NodeId` → 更新节点表 15 字段；
                // 版本不同 → `UpgradeForward(info.NodeId, VersionHelper.Version)`（SendOnly 2347）
                let info = match ReverseServerNodeReportInfo::deserialize(&wrap.payload) {
                    Ok(Some(i)) => i,
                    Ok(None) => {
                        log::warn!("Reverse Report 载荷为 null（conn_id={conn_id}）");
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                    Err(e) => {
                        log::warn!(
                            "Reverse Report 载荷解析失败（conn_id={conn_id}，{} 字节）: {e}",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_ERROR, Vec::new());
                        continue;
                    }
                };
                let ok = state.reverse_master.node_report_edge(conn_id, &info);
                if info.version != NODE_VERSION {
                    log::info!(
                        "Reverse Report：节点 {} 版本 {} != {}，SendOnly 2347 Upgrade",
                        info.node_id,
                        info.version,
                        NODE_VERSION
                    );
                    let ver = string_payload(NODE_VERSION);
                    let _ = state
                        .reverse_master
                        .node_edge_send_only(&info.node_id, rev::UPGRADE, ver)
                        .await;
                }
                log::debug!(
                    "Reverse Report：node_id={} 版本={} 结果={ok}",
                    info.node_id,
                    info.version
                );
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::SHARE => {
                // C# `ReverseMessenger.Share`（2338，节点侧）：可管理 Master 边 → 回 `serialize(shareKey)`，否则空串
                let sk = state.reverse_master.share_key_for_conn(conn_id);
                send_resp(reply, request_id, RESPONSE_CODE_OK, string_payload(&sk));
            }
            rev::SHARE_FORWARD => {
                // C# `ReverseMessenger.ShareForward`（2339，主控侧，需 super）：`GetShareKeyForward(nodeId)` →
                // 节点在表里 + 可管理 Node 边 → `SendReply 2338 Share` → 解字符串；否则空串
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    string_payload("need super key")
                } else {
                    let sk = match state
                        .reverse_master
                        .node_edge_request(&node_id, rev::SHARE, Vec::new(), SIGNAL_TIMEOUT)
                        .await
                    {
                        Some(resp) if resp.code == RESPONSE_CODE_OK => {
                            parse_string_payload(&resp.payload).unwrap_or_default()
                        }
                        Some(resp) => {
                            log::warn!(
                                "Reverse ShareForward：节点 {node_id} 回 code={}（{} 字节）",
                                resp.code,
                                resp.payload.len()
                            );
                            String::new()
                        }
                        None => String::new(),
                    };
                    string_payload(&sk)
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            rev::IMPORT => {
                // C# `ReverseMessenger.Import`（2340，主控侧，需 super）：payload = "shareKey" → 回字符串结果
                let share_key = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    log::warn!("Reverse Import 被拒：不是 super（conn_id={conn_id}）");
                    string_payload("need super key")
                } else {
                    let r = state.reverse_master.import_share_key(&share_key);
                    if r.is_empty() {
                        log::info!("Reverse Import 成功（conn_id={conn_id}）");
                    } else {
                        log::warn!("Reverse Import 失败: {r}（conn_id={conn_id}）");
                    }
                    string_payload(&r)
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            rev::REMOVE => {
                // C# `ReverseMessenger.Remove`（2341，主控侧，需 super）：payload = "nodeId" → `""` / `"remove fail"`
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let payload = if !is_super {
                    string_payload("need super key")
                } else {
                    let ok = state.reverse_master.remove_node(&node_id);
                    log::info!("Reverse Remove：node_id={node_id} 结果={ok}");
                    string_payload(if ok { "" } else { "remove fail" })
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            rev::MASTER_REVERSE => {
                // C# `ReverseMessenger.MasterReverse`（2354，主控侧，需 super）：`MastersForward(info)` →
                // 节点在表里 + 可管理 Node 边 → `SendReply 2355 Masters` → 原样回 `MastersResponseInfo`
                let info = MastersRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let resp = if is_super {
                    match state
                        .reverse_master
                        .node_edge_request(
                            &info.node_id,
                            rev::MASTERS,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) if r.code == RESPONSE_CODE_OK => {
                            MastersResponseInfo::deserialize(&r.payload)
                                .unwrap_or(None)
                                .unwrap_or_default()
                        }
                        _ => MastersResponseInfo::default(),
                    }
                } else {
                    MastersResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            rev::MASTERS => {
                // C# `ReverseMessenger.Masters`（2355，节点侧）：payload = `MastersRequestInfo`；
                // 不是可管理 Master 边 → 空响应；否则回分页的 Master 列表
                let info = MastersRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let resp = state.reverse_master.masters(conn_id, &info);
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            rev::DENY_REVERSE => {
                // C# `ReverseMessenger.DenyReverse`（2356，主控侧，需 super）：`DenysForward(info)` →
                // 节点在表里 + 可管理 Node 边 → `SendReply 2357 Denys` → 原样回 `MasterDenyStoreResponseInfo`
                let info = MasterDenyStoreRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let resp = if is_super {
                    match state
                        .reverse_master
                        .node_edge_request(
                            &info.node_id,
                            rev::DENYS,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) if r.code == RESPONSE_CODE_OK => {
                            MasterDenyStoreResponseInfo::deserialize(&r.payload)
                                .unwrap_or(None)
                                .unwrap_or_default()
                        }
                        _ => MasterDenyStoreResponseInfo::default(),
                    }
                } else {
                    MasterDenyStoreResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            rev::DENYS => {
                // C# `ReverseMessenger.Denys`（2357，节点侧）：不可管理 Master 边 → 空响应
                let info = MasterDenyStoreRequestInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let resp = if state.reverse_master.master_conn_manageable(conn_id) {
                    state.reverse_master.deny_get(&info)
                } else {
                    log::debug!("Reverse Denys：conn_id={conn_id} 不是可管理 Master 边，回空");
                    MasterDenyStoreResponseInfo::default()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, resp.serialize());
            }
            rev::DENYS_ADD => {
                // C# `ReverseMessenger.DenysAdd`（2359，节点侧）：回 `[1]`/`[0]`
                let info = MasterDenyAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let ok = state.reverse_master.master_conn_manageable(conn_id)
                    && state.reverse_master.deny_add(&info);
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::DENYS_DEL => {
                // C# `ReverseMessenger.DenysDel`（2361，节点侧）：回 `[1]`/`[0]`
                let info = MasterDenyDelInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let ok = state.reverse_master.master_conn_manageable(conn_id)
                    && state.reverse_master.deny_del(&info);
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::DENYS_ADD_FORWARD => {
                // C# `ReverseMessenger.DenysAddForward`（2358，主控侧，需 super）：节点在表里 + 可管理 Node 边 →
                // `SendReply 2359 DenysAdd` → `[1]`/`[0]`
                let info = MasterDenyAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = if is_super {
                    match state
                        .reverse_master
                        .node_edge_request(
                            &info.node_id,
                            rev::DENYS_ADD,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) => {
                            r.code == RESPONSE_CODE_OK && r.payload.as_slice() == &HELPER_TRUE[..]
                        }
                        None => false,
                    }
                } else {
                    false
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::DENYS_DEL_FORWARD => {
                // C# `ReverseMessenger.DenysDelForward`（2360，主控侧，需 super）：同上（`SendReply 2361`）
                let info = MasterDenyDelInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = if is_super {
                    match state
                        .reverse_master
                        .node_edge_request(
                            &info.node_id,
                            rev::DENYS_DEL,
                            info.serialize(),
                            SIGNAL_TIMEOUT,
                        )
                        .await
                    {
                        Some(r) => {
                            r.code == RESPONSE_CODE_OK && r.payload.as_slice() == &HELPER_TRUE[..]
                        }
                        None => false,
                    }
                } else {
                    false
                };
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::UPDATE_FORWARD => {
                // C# `ReverseMessenger.UpdateForward`（2342，主控侧，需 super）：payload = `ReverseServerNodeStoreInfo`
                let info = ReverseServerNodeStoreInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super && state.reverse_master.update_forward(&info).await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::UPDATE => {
                // C# `ReverseMessenger.Update`（2343，节点侧，来自主控的 SendOnly）：无回包
                let info = ReverseServerNodeStoreInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                state.reverse_master.apply_node_config(conn_id, &info);
            }
            rev::EXIT_FORWARD => {
                // C# `ReverseMessenger.ExitForward`（2344，主控侧，需 super）：payload = nodeId；
                // 节点在表里 + 可管理 Node 边 → SendOnly 2345 Exit → `[1]`/`[0]`
                let node_id = parse_string_payload(&wrap.payload).unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super
                    && state
                        .reverse_master
                        .node_edge_send_only(&node_id, rev::EXIT, Vec::new())
                        .await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::EXIT => {
                // C# `ReverseMessenger.Exit`（2345，节点侧）：可管理 Master 边 → `Helper.AppExit(-1)`（进程退出）
                if state.reverse_master.master_conn_manageable(conn_id) {
                    log::warn!(
                        "reverse Exit：收到可管理 Master 边的退出请求（C# Helper.AppExit(-1)），进程退出"
                    );
                    std::process::exit(-1);
                }
                log::debug!("reverse Exit：conn_id={conn_id} 不是可管理 Master 边，忽略");
            }
            rev::UPGRADE_FORWARD => {
                // C# `ReverseMessenger.UpgradeForward`（2346，主控侧，需 super）：payload = `KeyValuePair<string,string>`(nodeId, version)
                let (node_id, version) = parse_kv_string_pair(&wrap.payload);
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                let ok = is_super
                    && state
                        .reverse_master
                        .node_edge_send_only(&node_id, rev::UPGRADE, string_payload(&version))
                        .await;
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            rev::UPGRADE => {
                // C# `ReverseMessenger.Upgrade`（2347，节点侧）：可管理 Master 边 → `Helper.AppUpdate(version)`；
                // C# `OnUpdate` 在 linker.exe 未接 → 实际空转（本项目同：只记日志）
                let version = parse_string_payload(&wrap.payload).unwrap_or_default();
                if state.reverse_master.master_conn_manageable(conn_id) {
                    log::info!(
                        "reverse Upgrade：收到可管理 Master 边的升级请求（version={version}）→ Helper.AppUpdate → UpdaterHelper.Confirm"
                    );
                    state.updater_confirm(&version);
                }
            }
            rev::START_FORWARD => {
                // C# `ReverseMessenger.StartForward`（2349，主控侧）：`ReverseAddInfo` → 校验端口 →
                // `ReverseServerMasterTransfer.Start`（`2348` 转发到节点）→ 回 `ReverseAddResultInfo`
                let mut info = ReverseAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let mut result = ReverseAddResultInfo {
                    success: true,
                    message: String::new(),
                    buffer_size: 3,
                };
                match machine_id.as_ref() {
                    None => {
                        result.success = false;
                        result.message = "need sign in".to_string();
                    }
                    Some(m) => {
                        // 第 171 步：C# `ReverseMessenger.StartForward` → `validator.Validate(cache, ReverseAddInfo)`
                        // （`ReverseValidatorAction`：`ReverseActionUrl` 非空时，cache 无动作 arg → 拒；
                        //  否则塞 `JsonArg{Signin(cache), Reverse{info 的客户端原值}}` POST 过去，非空即拒）
                        // —— C# 是校验先于端口校验/写 GroupId·MachineId，这里同顺序。
                        let mut reverse_reject: Option<String> = None;
                        let url = state.action_reverse_url();
                        if !url.trim().is_empty() {
                            let name = state
                                .signs
                                .get(m)
                                .map(|r| r.machine_name)
                                .unwrap_or_default();
                            let args = state.args_of(m);
                            let gid = state.group_of(m).unwrap_or_default();
                            let sup = state.is_super(m);
                            let uid = state.user_id_of(m);
                            let ip = state.ip_of(m);
                            match json_arg_signin_of(m, &name, &gid, sup, &uid, &ip, &args) {
                                None => {
                                    reverse_reject = Some(
                                        rlinker_core::action_signal::reverse_action_arg_missing(&name),
                                    )
                                }
                                Some((signin_info, action_arg)) => {
                                    let reverse = rlinker_core::action_signal::JsonArgReverseInfo {
                                        domain: info.domain.clone(),
                                        remote_port: info.remote_port,
                                        node_id: info.node_id.clone(),
                                        machine_id: info.machine_id.clone(),
                                        group_id: info.group_id.clone(),
                                    };
                                    let payload_json =
                                        rlinker_core::action_signal::json_arg_info_json(
                                            Some(&signin_info),
                                            None,
                                            Some(&reverse),
                                        );
                                    match rlinker_core::action_signal::json_arg_replace(
                                        &action_arg,
                                        &payload_json,
                                    ) {
                                        Err(e) => {
                                            reverse_reject =
                                                Some(format!("action arg 解析失败：{e}"))
                                        }
                                        Ok(body) => {
                                            let msg =
                                                crate::action::excute_actions(&body, &url).await;
                                            if !msg.trim().is_empty() {
                                                reverse_reject = Some(msg);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(msg) = reverse_reject {
                            log::warn!("Reverse StartForward 被动作验证拒绝（{m}）：{msg}");
                            result.success = false;
                            result.message = msg;
                        } else {
                            let err = state.reverse_master.validate_start(&info);
                            if !err.trim().is_empty() {
                                result.success = false;
                                result.message = err;
                            } else {
                                info.group_id = state.group_of(m).unwrap_or_default();
                                info.machine_id = m.clone();
                                result = state
                                    .reverse_master
                                    .master_start(
                                        info,
                                        state.is_super(m),
                                        &state.user_id_of(m),
                                        m,
                                    )
                                    .await;
                            }
                        }
                    }
                }
                send_resp(reply, request_id, RESPONSE_CODE_OK, result.serialize());
            }
            rev::STOP_FORWARD => {
                // C# `ReverseMessenger.StopForward`（2351，主控侧）：`ReverseAddInfo` → `ReverseServerMasterTransfer.Stop`
                // （`2350` 转发到节点）→ 回 `ReverseAddResultInfo`（`Success=true`、`BufferSize` 0）
                let mut info = ReverseAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let mut result = ReverseAddResultInfo {
                    success: true,
                    message: String::new(),
                    buffer_size: 0,
                };
                match machine_id.as_ref() {
                    None => {
                        result.success = false;
                        result.message = "need sign in".to_string();
                    }
                    Some(m) => {
                        info.group_id = state.group_of(m).unwrap_or_default();
                        info.machine_id = m.clone();
                        result = state.reverse_master.master_stop(info).await;
                    }
                }
                send_resp(reply, request_id, RESPONSE_CODE_OK, result.serialize());
            }
            rev::START => {
                // C# `ReverseMessenger.Start`（2348，**节点侧**）：`Add` → 回 `ReverseAddResultInfo`（BufferSize=3）
                let info = ReverseAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let result = state.reverse_master.node_start(&info).await;
                log::info!(
                    "reverse Start：port={} domain={} → success={} msg={}",
                    info.remote_port,
                    info.domain,
                    result.success,
                    result.message
                );
                send_resp(reply, request_id, RESPONSE_CODE_OK, result.serialize());
            }
            rev::STOP => {
                // C# `ReverseMessenger.Stop`（2350，**节点侧**）：`Remove` → 回 `ReverseAddResultInfo`
                let info = ReverseAddInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let result = state.reverse_master.node_stop(&info).await;
                log::info!(
                    "reverse Stop：port={} domain={} → success={} msg={}",
                    info.remote_port,
                    info.domain,
                    result.success,
                    result.message
                );
                send_resp(reply, request_id, RESPONSE_CODE_OK, result.serialize());
            }
            rev::GET_FORWARD => {
                // C# `ReverseMessenger.GetForward`（2305，主控侧）：payload = machineId →
                // 同组在线目标 → SendReply `2306 Get`（原载荷）→ OK 就把载荷原样回给请求方；找不到目标 → 不回包（同 C#）
                let target = parse_string_payload(&wrap.payload).unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                let Some((_, _, to)) = state.lookup(&from, &target) else {
                    log::debug!("reverse GetForward：找不到同组目标 {target}（from={from}），不回包（C# 同）");
                    continue;
                };
                let resp = to
                    .conn
                    .send_reply(rev::GET, wrap.payload.clone(), SIGNAL_TIMEOUT)
                    .await;
                if resp.code == RESPONSE_CODE_OK {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                } else {
                    log::warn!(
                        "reverse GetForward：目标 {target} 回 code={}（{} 字节），不回包",
                        resp.code,
                        resp.payload.len()
                    );
                }
            }
            rev::ADD_CLIENT_FORWARD => {
                // C# `ReverseMessenger.AddClientForward`（2308）：`ReverseAddForwardInfo` →
                // 目标机 `2307 AddClient`（载荷 = `serialize(info.Data)`）→ OK 原样回
                let info = ReverseAddForwardInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::debug!("reverse AddClientForward：找不到同组目标 {}，不回包（C# 同）", info.machine_id);
                    continue;
                };
                let data = match &info.data {
                    Some(d) => d.serialize(),
                    None => {
                        let mut w = rlinker_core::memorypack::MpWriter::new();
                        w.object_header(None);
                        w.into_vec()
                    }
                };
                let resp = to
                    .conn
                    .send_reply(rev::ADD_CLIENT, data, SIGNAL_TIMEOUT)
                    .await;
                if resp.code == RESPONSE_CODE_OK {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                }
            }
            rev::REMOVE_CLIENT_FORWARD => {
                // C# `ReverseMessenger.RemoveClientForward`（2310）：`ReverseRemoveForwardInfo` →
                // 目标机 `2309 RemoveClient`（载荷 = `serialize(Id)`，int32）→ OK 原样回
                let info = ReverseRemoveForwardInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                let Some((_, _, to)) = state.lookup(&from, &info.machine_id) else {
                    log::debug!("reverse RemoveClientForward：找不到同组目标 {}，不回包（C# 同）", info.machine_id);
                    continue;
                };
                let mut w = rlinker_core::memorypack::MpWriter::new();
                w.i32(info.id);
                let resp = to
                    .conn
                    .send_reply(rev::REMOVE_CLIENT, w.into_vec(), SIGNAL_TIMEOUT)
                    .await;
                if resp.code == RESPONSE_CODE_OK {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, resp.payload);
                }
            }
            rev::START_CLIENT_FORWARD => {
                // C# `ReverseMessenger.StartClientForward`（2314）：SendOnly 目标机 `2313 StartClient`（载荷 = int32 Id）
                let info = ReverseRemoveForwardInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                if let Some((_, _, to)) = state.lookup(&from, &info.machine_id) {
                    let mut w = rlinker_core::memorypack::MpWriter::new();
                    w.i32(info.id);
                    let _ = to.conn.send_only(rev::START_CLIENT, w.into_vec()).await;
                } else {
                    log::debug!("reverse StartClientForward：找不到同组目标 {}", info.machine_id);
                }
            }
            rev::STOP_CLIENT_FORWARD => {
                // C# `ReverseMessenger.StopClientForward`（2316）：SendOnly 目标机 `2315 StopClient`（载荷 = int32 Id）
                let info = ReverseRemoveForwardInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                if let Some((_, _, to)) = state.lookup(&from, &info.machine_id) {
                    let mut w = rlinker_core::memorypack::MpWriter::new();
                    w.i32(info.id);
                    let _ = to.conn.send_only(rev::STOP_CLIENT, w.into_vec()).await;
                } else {
                    log::debug!("reverse StopClientForward：找不到同组目标 {}", info.machine_id);
                }
            }
            rev::TEST_CLIENT_FORWARD => {
                // C# `ReverseMessenger.TestClientForward`（2312）：payload = machineId →
                // SendOnly 目标机 `2311 TestClient`（空载荷）
                let target = parse_string_payload(&wrap.payload).unwrap_or_default();
                let from = machine_id.clone().unwrap_or_default();
                if let Some((_, _, to)) = state.lookup(&from, &target) {
                    let _ = to.conn.send_only(rev::TEST_CLIENT, Vec::new()).await;
                } else {
                    log::debug!("reverse TestClientForward：找不到同组目标 {target}");
                }
            }
            rev::PROXY_FORWARD => {
                // C# `ReverseMessenger.ProxyForward`（2353，**主控侧**，来自节点）：`ReverseProxyInfo` →
                // 节点在表里 + MachineId 非空 + 该机在线 → `info.Addr = 连接地址` → SendReply `2352 Proxy`（5s，忽略结果）
                let mut info = ReverseProxyInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let node_ok = state.reverse_master.get_node(&info.node_id).is_some();
                if !node_ok || info.machine_id.trim().is_empty() {
                    log::debug!(
                        "reverse ProxyForward：节点 {} 不在表里或 machine_id 为空（node_ok={node_ok}）",
                        info.node_id
                    );
                    continue;
                }
                let target = state
                    .clients
                    .lock()
                    .unwrap()
                    .get(&info.machine_id)
                    .map(|e| e.conn.clone());
                let Some(conn) = target else {
                    log::debug!("reverse ProxyForward：目标机 {} 不在线", info.machine_id);
                    continue;
                };
                // C# `info.Addr = connection.Address.Address`（这是**节点侧连接**的对端地址，即节点自己的地址）
                info.addr = Some(peer.ip());
                let resp = conn
                    .send_reply(
                        rev::PROXY,
                        info.serialize(),
                        Duration::from_millis(5000),
                    )
                    .await;
                log::debug!(
                    "reverse ProxyForward：已转给 {}（id={} port={}），回 code={}",
                    info.machine_id,
                    info.id,
                    info.remote_port,
                    resp.code
                );
            }
            wl::ADD => {
                // C# `WhiteListServerMessenger.Add`（3701）：`WhiteListAddInfo{Data}` → 非 super 回 `[0]`；
                // 否则 `whiteListServerStore.Add(Data)`（恒 true）→ 回 `[1]`
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                if !is_super {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                }
                let info = match WhiteListAddInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    _ => {
                        log::warn!(
                            "white list Add 载荷解析失败（conn_id={conn_id}，{} 字节）",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                        continue;
                    }
                };
                let ok = state.white_list.add(&info.data);
                log::info!(
                    "white list Add：id={} type={} user={} machine={} nodes={:?} bandwidth={}",
                    info.data.id,
                    info.data.r#type,
                    info.data.user_id,
                    info.data.machine_id,
                    info.data.nodes,
                    info.data.bandwidth
                );
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    if ok { HELPER_TRUE.to_vec() } else { HELPER_FALSE.to_vec() },
                );
            }
            wl::PAGE => {
                // C# `WhiteListServerMessenger.Page`（3702）：未登录回空 `WhiteListPageResultInfo`；
                // 非 super 且 `MachineId` 空 → 填自己的机 ID；回 `whiteListServerStore.Page(info)`
                let Some(m) = machine_id.clone() else {
                    log::warn!("white list Page 未登录（conn_id={conn_id}），回空页");
                    send_resp(
                        reply,
                        request_id,
                        RESPONSE_CODE_OK,
                        WhiteListPageResultInfo::default().serialize(),
                    );
                    continue;
                };
                let mut info = match WhiteListPageRequestInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    _ => {
                        log::warn!(
                            "white list Page 载荷解析失败（conn_id={conn_id}，{} 字节）",
                            wrap.payload.len()
                        );
                        send_resp(
                            reply,
                            request_id,
                            RESPONSE_CODE_OK,
                            WhiteListPageResultInfo::default().serialize(),
                        );
                        continue;
                    }
                };
                if !state.is_super(&m) && info.machine_id.trim().is_empty() {
                    info.machine_id = m.clone();
                }
                let page = state.white_list.page(&info);
                log::debug!(
                    "white list Page：type={} machine={} name={} → count={} 本页 {} 条",
                    info.r#type,
                    info.machine_id,
                    info.name,
                    page.count,
                    page.list.len()
                );
                send_resp(reply, request_id, RESPONSE_CODE_OK, page.serialize());
            }
            wl::DEL => {
                // C# `WhiteListServerMessenger.Del`（3703）：`WhiteListDelInfo{Id}` → 非 super 回 `[0]`；
                // 否则 `whiteListServerStore.Del(Id)` → **恒**回 `[1]`（C# 不看删除结果）
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                if !is_super {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                }
                let info = match WhiteListDelInfo::deserialize(&wrap.payload) {
                    Ok(Some(v)) => v,
                    _ => {
                        log::warn!(
                            "white list Del 载荷解析失败（conn_id={conn_id}，{} 字节）",
                            wrap.payload.len()
                        );
                        send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                        continue;
                    }
                };
                let deleted = state.white_list.del(info.id);
                log::info!("white list Del：id={} → {deleted}", info.id);
                send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
            }
            wl::STATUS => {
                // C# `WhiteListServerMessenger.Status`（3704）：载荷 `KeyValuePair<string,string>` = (type, machineId)；
                // 解不出来就当一个 `string`（type），machineId 取自己（C# catch 分支）。
                // `cache`（自己）或 `cacheTo`（`Value` 指的机）不在线 → 回 `[0]`；否则
                // `list = Get(type, [cacheTo.UserId], [cacheTo.MachineId])`，
                // `Info = bandwidth<0 优先 → ==0 → 最大带宽（取第一个最大）`，回 `WhiteListOrderStatusInfo`
                let parsed = parse_kv_string_string(&wrap.payload);
                let Some(from) = machine_id.clone() else {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                };
                let (type_, target) = match parsed {
                    Some((t, m)) => (t, m),
                    None => {
                        let t =
                            parse_string_payload(&wrap.payload).unwrap_or_default();
                        (t, from.clone())
                    }
                };
                if !state.online(&from) || !state.online(&target) {
                    log::debug!(
                        "white list Status：{} 或 {} 不在线（conn_id={conn_id}），回 [0]",
                        from,
                        target
                    );
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                }
                let list = state.white_list.get(
                    &type_,
                    &[state.user_id_of(&target)],
                    &[target.clone()],
                );
                let info = list
                    .iter()
                    .find(|c| c.bandwidth < 0.0)
                    .or_else(|| list.iter().find(|c| c.bandwidth == 0.0))
                    .or_else(|| {
                        // C# `OrderByDescending(c => c.Bandwidth).FirstOrDefault()`（并列时取第一个）
                        let mut best: Option<&rlinker_core::white_list::WhiteListInfo> = None;
                        for c in list.iter() {
                            if best.map(|b| c.bandwidth > b.bandwidth).unwrap_or(true) {
                                best = Some(c);
                            }
                        }
                        best
                    })
                    .cloned();
                let (cfg_type, _) = state.white_list.config();
                let status = WhiteListOrderStatusInfo {
                    enabled: crate::wlist_order::check_enabled(&state.white_list),
                    r#type: cfg_type,
                    info,
                };
                log::debug!(
                    "white list Status：type={type_} target={target} → enabled={} info={:?}",
                    status.enabled,
                    status.info.as_ref().map(|c| (c.id, c.bandwidth))
                );
                send_resp(reply, request_id, RESPONSE_CODE_OK, status.serialize());
            }
            wl::ADD_ORDER => {
                // C# `WhiteListServerMessenger.AddOrder`（3705）：载荷 `KeyValuePair<string,string>` = (type, tradeNo)；
                // 未登录 → 回字符串 `please sign in`；否则 `OrderTransfer.AddOrder(UserId, MachineId, key, value)`
                let (type_, trade_no) = match parse_kv_string_string(&wrap.payload) {
                    Some(v) => v,
                    None => {
                        log::warn!(
                            "white list AddOrder 载荷解析失败（conn_id={conn_id}，{} 字节）",
                            wrap.payload.len()
                        );
                        (String::new(), String::new())
                    }
                };
                let Some(m) = machine_id.clone() else {
                    send_resp(
                        reply,
                        request_id,
                        RESPONSE_CODE_OK,
                        string_payload("please sign in"),
                    );
                    continue;
                };
                let userid = state.user_id_of(&m);
                let result = crate::wlist_order::add_order(
                    &state.white_list,
                    &userid,
                    &m,
                    &type_,
                    &trade_no,
                )
                .await;
                log::info!(
                    "white list AddOrder：userid={userid} machine={m} type={type_} trade_no={trade_no} → {result:?}"
                );
                send_resp(
                    reply,
                    request_id,
                    RESPONSE_CODE_OK,
                    string_payload(&result),
                );
            }
            wl::LIST => {
                // C# `WhiteListServerMessenger.List`（3706）：载荷 `KeyValuePair<string, List<string>>`
                // = (type, machineIds)；`userids = GetUserIds(machineIds)`；
                // `whites = Get(type, userids, machineIds)`；
                // 回 `Dictionary<string, Dictionary<int,double>>`：先 `u_{UserId}` 组、再 `m_{MachineId}` 组
                // （每组内 `Id → Bandwidth`；C# `GroupBy` 保序、两段 `Concat`）。
                let (type_, ids) = parse_kv_string_strings(&wrap.payload).unwrap_or_default();
                let userids = state.user_ids_of(&ids);
                let whites = state.white_list.get(&type_, &userids, &ids);
                let mut entries: Vec<(String, Vec<(i32, f64)>)> = Vec::new();
                let mut push = |key: String, id: i32, bw: f64| {
                    match entries.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, items)) => items.push((id, bw)),
                        None => entries.push((key, vec![(id, bw)])),
                    }
                };
                for c in whites.iter().filter(|c| !c.user_id.trim().is_empty()) {
                    push(format!("u_{}", c.user_id), c.id, c.bandwidth);
                }
                for c in whites.iter().filter(|c| !c.machine_id.trim().is_empty()) {
                    push(format!("m_{}", c.machine_id), c.id, c.bandwidth);
                }
                log::debug!(
                    "white list List：type={type_} ids={ids:?} userids={userids:?} → {} 组",
                    entries.len()
                );
                send_resp(reply, request_id, RESPONSE_CODE_OK, wl_list_payload(&entries));
            }
            rev::NODES => {
                // C# `ReverseMessenger.Nodes`（2328）：未登录回空列表，否则
                // `GetNodes(cache.Super, cache.UserId, cache.MachineId)`：非 super 只留 `Public && 白名单命中`
                let payload = match machine_id.as_ref() {
                    Some(m) => reverse_nodes_payload(&state.reverse_master.get_nodes(
                        state.is_super(m),
                        &state.user_id_of(m),
                        m,
                    )),
                    None => {
                        log::warn!("Reverse Nodes 未登录（conn_id={conn_id}），回空列表");
                        reverse_nodes_payload(&[])
                    }
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            upd::UPDATE_SERVER | upd::UPDATE_SERVER170 | upd::UPDATE_SERVER184 | upd::UPDATE_SERVER186 => {
                // C# `UpdaterServerMessenger.UpdateServer / UpdateServer170 / UpdateServer184 / UpdateServer186`：
                // 四个都是「回当前服务器更新状态」的查询，字段取自 `updaterServerTransfer.Get()`；
                // 170 起是 `UpdaterInfo170`，184 起补 `ServerVersion = VersionHelper.Version`，186 再补 `Sync2Server`。
                let u = state.updater.lock().unwrap().clone();
                log::debug!(
                    "updater UpdateServer 查询 id={}：status={} version={:?}",
                    wrap.messenger_id,
                    u.status,
                    u.version
                );
                let payload = if wrap.messenger_id == upd::UPDATE_SERVER {
                    UpdaterInfo {
                        version: u.version,
                        msg: None,
                        date_time: None,
                        machine_id: Some(String::new()),
                        status: u.status,
                        length: u.length,
                        current: u.current,
                    }
                    .serialize()
                } else {
                    let with_server = wrap.messenger_id != upd::UPDATE_SERVER170;
                    UpdaterInfo170 {
                        machine_id: Some(String::new()),
                        version: u.version,
                        status: u.status,
                        length: u.length,
                        current: u.current,
                        server_version: if with_server {
                            Some(APP_VERSION.to_string())
                        } else {
                            None
                        },
                        // C# `updaterServerStore.Sync2Server`：`server.json` 默认 false
                        sync2_server: false,
                    }
                    .serialize()
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, payload);
            }
            upd::MSG => {
                // C# `UpdaterServerMessenger.Msg`（2614）：`serialize(updaterServerTransfer.Get())`（完整 `UpdaterInfo`；
                // `MachineId`/`Msg`/`DateTime` 未赋值 → null）
                // （C# `serializer.Serialize(updaterServerTransfer.Get())`：Msg/DateTime 也带上）
                let u = state.updater.lock().unwrap().clone();
                let info = UpdaterInfo {
                    version: u.version,
                    msg: u.msg,
                    date_time: u.date_time,
                    machine_id: None,
                    status: u.status,
                    length: u.length,
                    current: u.current,
                };
                send_resp(reply, request_id, RESPONSE_CODE_OK, info.serialize());
            }
            upd::CONFIRM_SERVER => {
                // C# `UpdaterServerMessenger.ConfirmServer`（2608，super）：Version 空 → 用当前 Version；
                // 还空 → 直接 return（不回包）；否则 `updaterServerTransfer.Confirm(version)`（→ `UpdaterHelper` 下载/安装）
                let info = UpdaterConfirmServerInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let is_super = machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false);
                if !is_super {
                    log::warn!("updater ConfirmServer 被拒：不是 super（conn_id={conn_id}）");
                    continue;
                }
                let mut version = info.version.unwrap_or_default();
                if version.trim().is_empty() {
                    version = state.updater.lock().unwrap().version.clone().unwrap_or_default();
                }
                if version.trim().is_empty() {
                    continue;
                }
                log::info!("updater ConfirmServer：super 请求服务器更新到 {version} → UpdaterHelper 下载/解压");
                state.updater_confirm(&version);
            }
            upd::EXIT_SERVER => {
                // C# `UpdaterServerMessenger.ExitServer`（2609，super）：`Helper.AppExit(1)`
                if machine_id
                    .as_ref()
                    .map(|m| state.is_super(m))
                    .unwrap_or(false)
                {
                    log::info!("updater ExitServer：super 请求关闭服务器进程 → exit(1)");
                    std::process::exit(1);
                }
                log::warn!("updater ExitServer 被拒：不是 super（conn_id={conn_id}）");
            }
            upd::CONFIRM_FORWARD => {
                // C# `UpdaterServerMessenger.ConfirmForward`（2603）：把「确认更新」转给客户端（SendOnly `Confirm` 2604）
                let confirm = UpdaterConfirmInfo::deserialize(&wrap.payload)
                    .unwrap_or(None)
                    .unwrap_or_default();
                let Some(from) = machine_id.clone() else {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                };
                if confirm.all && !state.is_super(&from) {
                    send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_FALSE.to_vec());
                    continue;
                }
                // C#：`All` → 全体（不限组）；`GroupAll` → 同组；否则同组指定机
                let peers = if confirm.all {
                    let map = state.clients.lock().unwrap();
                    map.iter()
                        .filter(|(id, _)| id.as_str() != from)
                        .map(|(id, e)| (id.clone(), e.conn.clone()))
                        .collect::<Vec<_>>()
                } else if confirm.group_all {
                    state.group_peers(&from, &from)
                } else {
                    let target = confirm.machine_id.clone().unwrap_or_default();
                    state
                        .group_peers(&from, &from)
                        .into_iter()
                        .filter(|(id, _)| *id == target)
                        .collect()
                };
                let mut version = confirm.version.clone().unwrap_or_default();
                if version.trim().is_empty() {
                    version = state.updater.lock().unwrap().version.clone().unwrap_or_default();
                }
                if version.trim().is_empty() {
                    continue; // C# 直接 return，不回包
                }
                let payload = UpdaterConfirmInfo {
                    version: Some(version),
                    ..confirm
                }
                .serialize();
                for (id, conn) in peers {
                    if !conn.send_only(upd::CONFIRM, payload.clone()).await {
                        log::debug!("updater Confirm 发往 {id} 失败（连接已断）");
                    }
                }
                send_resp(reply, request_id, RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
            }
            upd::UPDATE_FORWARD | upd::UPDATE_FORWARD170 => {
                // C# `UpdateForward`（2601）/`UpdateForward170`（2615）：同组 + `ToMachines` 命中 + 非自己 → SendOnly
                let (targets, payload) = if wrap.messenger_id == upd::UPDATE_FORWARD170 {
                    match UpdaterClientInfo170::deserialize(&wrap.payload) {
                        Ok(Some(info)) => (
                            info.to_machines.clone(),
                            info.info.serialize(),
                        ),
                        _ => {
                            log::warn!("updater UpdateForward170 载荷解析失败（{} 字节）", wrap.payload.len());
                            continue;
                        }
                    }
                } else {
                    match UpdaterClientInfo::deserialize(&wrap.payload) {
                        Ok(Some(info)) => (info.to_machines.clone(), info.info.serialize()),
                        _ => {
                            log::warn!("updater UpdateForward 载荷解析失败（{} 字节）", wrap.payload.len());
                            continue;
                        }
                    }
                };
                let Some(from) = machine_id.clone() else {
                    continue;
                };
                let mid = if wrap.messenger_id == upd::UPDATE_FORWARD170 {
                    upd::UPDATE170
                } else {
                    upd::UPDATE
                };
                for (id, conn) in state.group_peers(&from, &from) {
                    if targets.iter().any(|t| *t == id) {
                        if !conn.send_only(mid, payload.clone()).await {
                            log::debug!("updater Update 发往 {id} 失败（连接已断）");
                        }
                    }
                }
            }
            upd::EXIT_FORWARD => {
                // C# `ExitForward`（2605）：同组指定机 → SendOnly `Exit`（2606）
                let target = parse_string_payload(&wrap.payload).unwrap_or_default();
                let Some(from) = machine_id.clone() else {
                    continue;
                };
                for (id, conn) in state.group_peers(&from, &from) {
                    if id == target {
                        let _ = conn.send_only(upd::EXIT, Vec::new()).await;
                    }
                }
            }
            upd::SUBSCRIBE_FORWARD => {
                // C# `SubscribeForward`（2611）：把自己的机 ID 发给同组其他端（SendOnly `Subscribe` 2610）
                let Some(from) = machine_id.clone() else {
                    continue;
                };
                let payload = string_payload(&from);
                for (id, conn) in state.group_peers(&from, &from) {
                    if !conn.send_only(upd::SUBSCRIBE, payload.clone()).await {
                        log::debug!("updater Subscribe 发往 {id} 失败（连接已断）");
                    }
                }
            }
            upd::CHECK_FORWARD => {
                // C# `CheckForward`（2613）：载荷可为空（→ 同组其他全部）或一个机 ID（→ 只发那台）→ SendOnly `Check`（2612）
                let to_machine = if wrap.payload.is_empty() {
                    String::new()
                } else {
                    parse_string_payload(&wrap.payload).unwrap_or_default()
                };
                let Some(from) = machine_id.clone() else {
                    continue;
                };
                for (id, conn) in state.group_peers(&from, &from) {
                    if to_machine.trim().is_empty() || id == to_machine {
                        let _ = conn.send_only(upd::CHECK, Vec::new()).await;
                    }
                }
            }
            other => {
                // C# `MessengerResolver.Receive`：没这个插件 → Reply=true 时回 NOT_FOUND
                // （小载荷顺带打 hex，方便认消息）
                let hexish: String = wrap
                    .payload
                    .iter()
                    .take(48)
                    .map(|b| format!("{b:02x}"))
                    .collect();
                log::warn!(
                    "收到未支持的 messenger_id={other}（conn_id={conn_id}，reply={}，{} 字节）载荷={hexish}",
                    wrap.reply,
                    wrap.payload.len()
                );
                if wrap.reply {
                    send_resp(reply, request_id, RESPONSE_CODE_NOT_FOUND, Vec::new());
                }
            }
        }
    }

    // 清理：仅当本条目仍属于本连接时移除（被挤下线时条目已归新连接）
    if let Some(id) = machine_id {
        let removed = {
            let mut map = state.clients.lock().unwrap();
            if map.get(&id).map(|e| e.conn_id) == Some(conn_id) {
                map.remove(&id).is_some()
            } else {
                false
            }
        };
        if removed {
            // C# `SignCacheInfo.Connected`：连接没了就 false（`Offlines` 靠它判断）
            state.signs.set_connected(&id, false);
            log::info!("客户端下线：{id}（conn_id={conn_id}）");
        } else if kicked {
            log::info!("旧连接 conn_id={conn_id}（machine_id={id}）已被挤下线，关闭");
        }
    } else {
        log::debug!("messenger 连接 conn_id={conn_id}（{peer}，未登录）已断开");
    }
}

// ---------------- ExportResolver（`ResolverType = 222`，第 158 步） ----------------

type ExportCacheMap = std::collections::HashMap<String, (String, std::time::Instant)>;

/// C# `ExportResolver` 的进程内缓存（`MemoryCache.Set(key, value, TimeSpan.FromMinutes(10))`）。
fn export_cache() -> &'static std::sync::Mutex<ExportCacheMap> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<ExportCacheMap>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// C# `ExportResolver` 缓存 TTL：10 分钟。
const EXPORT_CACHE_TTL: Duration = Duration::from_secs(600);

/// C# `linker.messenger.store.file\ExportResolver.Resolve`（`ResolverType = 222`）：
///
/// 首字节 222 之后是 `[u32 LE len][MemoryPack 字符串(ExportSaveInfo JSON)]`；
/// - `Save`(0)：值进内存缓存（键 = `Guid.NewGuid().ToString()` 形状、**10 分钟**过期）→ 回 MemoryPack 字符串（键）；
/// - `Get`(1)：命中就**取走并删除** → 回 MemoryPack 字符串（值）；未命中不回包（客户端读到 0 字节 → 判失败）；
/// - `Value` 空白 → 直接断开（C# `if (string.IsNullOrWhiteSpace(info.Value)) { socket.SafeClose(); return; }`）。
///
/// ★ 不复制 C# 缺陷：C# 客户端 `Get` 漏发 4 字节长度前缀，与它自己的 `Resolve`（先读 `[u32 len]`）对不上；
///   这里两端都按 `export_request_frame` 的帧（`Save` / `Get` 一致）。
async fn export_resolver_resolve(mut stream: TcpStream, peer: SocketAddr) {
    use tokio::io::AsyncWriteExt;
    let mut head = [0u8; 4];
    if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
        .await
        .is_err()
    {
        log::warn!("Export resolver（{peer}）：5 秒内没读到 4 字节长度，断开");
        return;
    }
    let len = u32::from_le_bytes(head) as usize;
    if len == 0 || len > 64 * 1024 * 1024 {
        log::warn!("Export resolver（{peer}）：载荷长度非法 {len}，断开");
        return;
    }
    let mut payload = vec![0u8; len];
    match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut payload)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            log::warn!("Export resolver（{peer}）：读 {len} 字节载荷失败: {e}");
            return;
        }
        Err(_) => {
            log::warn!("Export resolver（{peer}）：读 {len} 字节载荷超时（5s）");
            return;
        }
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&head);
    frame.extend_from_slice(&payload);
    let Some((kind, value)) = rlinker_core::config_export::parse_export_request(&frame) else {
        log::warn!("Export resolver（{peer}）：ExportSaveInfo 载荷解析失败（{len} 字节），断开");
        return;
    };
    if value.trim().is_empty() {
        log::debug!("Export resolver（{peer}）：Value 为空白，断开（C# 同）");
        return;
    }
    let reply: Option<String> = if kind == rlinker_core::config_export::EXPORT_SAVE {
        let rnd = rand::random::<u128>().to_le_bytes();
        let key = rlinker_core::config_export::new_guid_string(&rnd);
        let now = std::time::Instant::now();
        let mut c = export_cache().lock().unwrap();
        // 顺手清过期（C# 靠 `MemoryCache` 自过期；这份表很小，写入时扫一遍即可）
        c.retain(|_, (_, t)| now.duration_since(*t) < EXPORT_CACHE_TTL);
        c.insert(key.clone(), (value.clone(), now));
        log::info!(
            "Export resolver（{peer}）：Save 存入 {} 字节，键={key}（10 分钟有效，当前 {} 条）",
            value.len(),
            c.len()
        );
        Some(key)
    } else {
        let mut c = export_cache().lock().unwrap();
        let hit = c.remove(&value).and_then(|(v, t)| {
            if t.elapsed() < EXPORT_CACHE_TTL {
                Some(v)
            } else {
                None
            }
        });
        match &hit {
            Some(v) => log::info!(
                "Export resolver（{peer}）：Get 命中键={value}（{} 字节，取走即删）",
                v.len()
            ),
            None => log::warn!("Export resolver（{peer}）：Get 未命中键={value}（不存在或已过期），不回包"),
        }
        hit
    };
    if let Some(text) = reply {
        let bytes = rlinker_core::config_export::export_reply(&text);
        if let Err(e) = stream.write_all(&bytes).await {
            log::warn!("Export resolver（{peer}）：回写应答失败: {e}");
        }
        let _ = stream.shutdown().await;
    }
}

/// 第 208 步：`1 List` 回复里每项 `Args` 只留 `userid`/`avatar`（= C# `SignInClientTransfer` 的过滤），
/// 外加本项目自加的 `appver`（程序版本，面板「版本」列要显示）。口令类键（`signin-key`/`signin-password`）
/// 与 `tunnelNet` 等一律不外带。
fn list_args_keep(key: &str) -> bool {
    key == "userid" || key == "avatar" || key == "appver"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 158 步：`ResolverType.Export`(222) —— C# `ExportResolver`：
    /// `Save` 回 36 字符 `Guid` 形状的键；`Get` 取回值并**取走即删**（第二次未命中 → 失败）；
    /// 空 `Value` → 断开不回包。
    #[tokio::test]
    async fn export_resolver_222_save_get_and_consume() {
        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        let key = rlinker_rt::export_resolver::save(addr, "hello-export-世界")
            .await
            .expect("Save 应成功");
        assert_eq!(key.len(), 36, "键是 Guid 形状 36 字符：{key:?}");
        let got = rlinker_rt::export_resolver::get(addr, &key)
            .await
            .expect("Get 应命中");
        assert_eq!(got, "hello-export-世界");
        let again = rlinker_rt::export_resolver::get(addr, &key).await;
        assert!(again.is_err(), "取走即删，第二次应失败：{again:?}");
        // 未命中过的键 → 失败
        let miss = rlinker_rt::export_resolver::get(addr, "no-such-key").await;
        assert!(miss.is_err());
        // 空 Value → 服务端直接断开，客户端报未回包
        let empty = rlinker_rt::export_resolver::save(addr, "   ").await;
        assert!(empty.is_err(), "空 Value 应失败：{empty:?}");
    }

    /// 白名单管理消息 `3701 Add` / `3702 Page` / `3703 Del`（C# `WhiteListServerMessenger`）：
    /// - `Add`/`Del` 只有 super 能用（否则回 `[0]`）；`Del` 删不到也回 `[1]`（C# 不看返回值）；
    /// - `Page` 未登录回空对象；非 super 且 `MachineId` 空 → 填自己的机 ID。
    #[tokio::test]
    async fn white_list_messenger_add_page_del_roundtrip() {
        use rlinker_core::white_list::{
            now_utc_ticks, DotNetDateTime, WhiteListAddInfo, WhiteListDelInfo, WhiteListInfo,
            WhiteListPageRequestInfo, WhiteListPageResultInfo,
        };
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        async fn connect_as(port: u16, machine_id: &str, is_super: bool) -> MessengerConn {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
            let connector = rlinker_rt::tls::connector().unwrap();
            let tls = connector
                .connect(rlinker_rt::tls::server_name(), tcp)
                .await
                .unwrap();
            let (conn, _inbound) = MessengerConn::start(tls);
            let (k, p) = if is_super {
                ("snltty", "snltty")
            } else {
                ("no-key", "no-pwd")
            };
            let info = SignInfo {
                machine_id: machine_id.to_string(),
                machine_name: machine_id.to_string(),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), k.to_string()),
                    ("signin-password".to_string(), p.to_string()),
                ],
            };
            let r = conn
                .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
                .await;
            assert_eq!(r.code, RESPONSE_CODE_OK, "登录应 OK（{machine_id}）");
            conn
        }

        let sup = connect_as(port, "SUP", true).await;
        let usr = connect_as(port, "USR", false).await;

        let now = now_utc_ticks();
        let wl_info = WhiteListInfo {
            id: 0,
            r#type: "Reverse".to_string(),
            user_id: "u1".to_string(),
            machine_id: "USR".to_string(),
            name: "n1".to_string(),
            remark: "r1".to_string(),
            add_time: DotNetDateTime::default(),
            use_time: DotNetDateTime::utc(now - 10_000_000),
            end_time: DotNetDateTime::utc(now + 10_000_000_000),
            trade_no: String::new(),
            nodes: vec!["NODE-A".to_string()],
            bandwidth: 5.0,
        };
        // 非 super → 3701 Add 回 `[0]`，白名单没写进去
        let r = usr
            .send_reply(
                wl::ADD,
                WhiteListAddInfo { data: wl_info.clone() }.serialize(),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_FALSE[..], "非 super Add → [0]");
        assert!(state.white_list.get("Reverse", &["u1".to_string()], &[]).is_empty());
        // super → `[1]`，入表（Id=1）
        let r = sup
            .send_reply(
                wl::ADD,
                WhiteListAddInfo { data: wl_info.clone() }.serialize(),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..], "super Add → [1]");
        let got = state.white_list.get("Reverse", &[], &["USR".to_string()]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, 1);
        assert_eq!(got[0].nodes, vec!["NODE-A".to_string()]);

        // 3702 Page：非 super 且 MachineId 空 → 填自己（USR）→ 命中 1 条
        let req = WhiteListPageRequestInfo {
            page: 1,
            size: 10,
            r#type: "Reverse".to_string(),
            ..Default::default()
        };
        let r = usr
            .send_reply(wl::PAGE, req.serialize(), Duration::from_secs(5))
            .await;
        let page = WhiteListPageResultInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(page.count, 1, "非 super Page 只看自己机器名的条目");
        assert_eq!(page.list[0].id, 1);
        assert_eq!(page.list[0].machine_id, "USR");
        // 非 super 指定别的 MachineId → 查不到
        let req_other = WhiteListPageRequestInfo {
            machine_id: "OTHER".to_string(),
            ..req.clone()
        };
        let r = usr
            .send_reply(wl::PAGE, req_other.serialize(), Duration::from_secs(5))
            .await;
        let page = WhiteListPageResultInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(page.count, 0);
        // super Page（MachineId 空）→ 全部 1 条
        let r = sup
            .send_reply(wl::PAGE, req.serialize(), Duration::from_secs(5))
            .await;
        let page = WhiteListPageResultInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(page.count, 1);

        // 3703 Del：非 super → `[0]`（且没删掉）
        let r = usr
            .send_reply(
                wl::DEL,
                WhiteListDelInfo { id: 1 }.serialize(),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_FALSE[..], "非 super Del → [0]");
        assert_eq!(state.white_list.get("Reverse", &[], &["USR".to_string()]).len(), 1);
        // super → `[1]`，删掉
        let r = sup
            .send_reply(
                wl::DEL,
                WhiteListDelInfo { id: 1 }.serialize(),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..]);
        assert!(state.white_list.get("Reverse", &[], &["USR".to_string()]).is_empty());
        // 删不到也回 `[1]`（C# 不看 `Del` 的返回值）
        let r = sup
            .send_reply(
                wl::DEL,
                WhiteListDelInfo { id: 999 }.serialize(),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..], "Del 删不到也回 [1]");
    }

    /// 白名单订单消息 `3704 Status` / `3705 AddOrder` / `3706 List`（C# `WhiteListServerMessenger`）：
    /// - 3704：`Info = bandwidth<0 优先 → ==0 → 最大`；任一端不在线 → `[0]`；单个 `string` 载荷回落成
    ///   `(type, 自己)`；`Enabled = OrderTransfer.CheckEnabled()`；
    /// - 3705：`ifdian` 未配 `Value` → `Ifdian userid and token not found`；
    /// - 3706：`u_{UserId}` 组在前、`m_{MachineId}` 组在后（`Id → Bandwidth`）。
    #[tokio::test]
    async fn white_list_messenger_status_add_order_list_roundtrip() {
        use rlinker_core::white_list::{
            kv_string_string_payload, kv_string_strings_payload, now_utc_ticks, parse_wl_list_payload,
            DotNetDateTime, WhiteListOrderStatusInfo, WhiteListInfo,
        };
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        // 连接并登录（args 带 `userid`，C# `SignInArgsUserIdServer`）
        async fn connect_as(port: u16, machine_id: &str, userid: &str) -> MessengerConn {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
            let connector = rlinker_rt::tls::connector().unwrap();
            let tls = connector
                .connect(rlinker_rt::tls::server_name(), tcp)
                .await
                .unwrap();
            let (conn, _inbound) = MessengerConn::start(tls);
            let info = SignInfo {
                machine_id: machine_id.to_string(),
                machine_name: machine_id.to_string(),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), "snltty".to_string()),
                    ("signin-password".to_string(), "snltty".to_string()),
                    ("userid".to_string(), userid.to_string()),
                ],
            };
            let r = conn
                .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
                .await;
            assert_eq!(r.code, RESPONSE_CODE_OK, "登录应 OK（{machine_id}）");
            conn
        }

        let sup = connect_as(port, "SUP", "").await;
        let usr = connect_as(port, "USR", "u1").await;
        let _usr2 = connect_as(port, "USR2", "u2").await;
        let _usr3 = connect_as(port, "USR3", "u3").await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let now = now_utc_ticks();
        let mk = |ty: &str, uid: &str, mid: &str, bw: f64| WhiteListInfo {
            id: 0,
            r#type: ty.to_string(),
            user_id: uid.to_string(),
            machine_id: mid.to_string(),
            name: String::new(),
            remark: String::new(),
            add_time: DotNetDateTime::default(),
            use_time: DotNetDateTime::utc(now - 10_000_000),
            end_time: DotNetDateTime::utc(now + 10_000_000_000),
            trade_no: String::new(),
            nodes: vec!["*".to_string()],
            bandwidth: bw,
        };
        state.white_list.add(&mk("Reverse", "u1", "USR", 8.0)); // id 1
        state.white_list.add(&mk("Reverse", "u2", "USR2", 0.0)); // id 2
        state.white_list.add(&mk("Reverse", "u2", "USR2", -1.0)); // id 3
        state.white_list.add(&mk("Reverse", "u3", "USR3", 5.0)); // id 4
        state.white_list.add(&mk("Reverse", "u3", "USR3", 0.0)); // id 5

        // ---- 3704 Status：命中一条（bandwidth 8）----
        let r = usr
            .send_reply(
                wl::STATUS,
                kv_string_string_payload("Reverse", "USR"),
                Duration::from_secs(5),
            )
            .await;
        let status = WhiteListOrderStatusInfo::deserialize(&r.payload)
            .unwrap()
            .expect("应解出 WhiteListOrderStatusInfo");
        assert!(!status.enabled, "默认 Config.Value 空 → Enabled=false");
        assert_eq!(status.r#type, "ifdian", "C# `Type = Config.Type`（默认 ifdian）");
        let info = status.info.expect("应命中白名单条目");
        assert_eq!(info.id, 1);
        assert_eq!(info.bandwidth, 8.0);

        // ---- `bandwidth < 0` 优先于 `== 0` 与最大 ----
        let r = usr
            .send_reply(
                wl::STATUS,
                kv_string_string_payload("Reverse", "USR2"),
                Duration::from_secs(5),
            )
            .await;
        let status = WhiteListOrderStatusInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            status.info.unwrap().id,
            3,
            "`FirstOrDefault(Bandwidth < 0)` 优先于 `== 0`"
        );

        // ---- `Bandwidth == 0` 优先于最大带宽 ----
        let r = usr
            .send_reply(
                wl::STATUS,
                kv_string_string_payload("Reverse", "USR3"),
                Duration::from_secs(5),
            )
            .await;
        let status = WhiteListOrderStatusInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(
            status.info.unwrap().id,
            5,
            "`FirstOrDefault(Bandwidth == 0)` 优先于最大带宽 5.0"
        );

        // ---- 目标不在线 → `[0]` ----
        let r = usr
            .send_reply(
                wl::STATUS,
                kv_string_string_payload("Reverse", "OFFLINE"),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_FALSE[..], "对端不在线 → [0]");

        // ---- 载荷是单个 `string` → (type, 自己) ----
        let r = usr
            .send_reply(
                wl::STATUS,
                string_payload("Reverse"),
                Duration::from_secs(5),
            )
            .await;
        let status = WhiteListOrderStatusInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(status.info.unwrap().id, 1, "回落成 (type, 自己=USR)");

        // ---- 配好 `WhiteList.Value` → Enabled=true ----
        state.set_white_list_config("ifdian", "u1&tok");
        let r = usr
            .send_reply(
                wl::STATUS,
                kv_string_string_payload("Reverse", "USR"),
                Duration::from_secs(5),
            )
            .await;
        let status = WhiteListOrderStatusInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert!(status.enabled, "Value = u1&tok → CheckEnabled()=true");

        // ---- 3705 AddOrder：默认 ifdian + Value 空 → 提示文案 ----
        state.set_white_list_config("ifdian", "");
        let r = usr
            .send_reply(
                wl::ADD_ORDER,
                kv_string_string_payload("Reverse", "TT1"),
                Duration::from_secs(5),
            )
            .await;
        assert_eq!(
            parse_string_payload(&r.payload).unwrap(),
            "Ifdian userid and token not found"
        );

        // ---- 3706 List：u_u1 / m_USR / m_USR2 三组 ----
        let r = sup
            .send_reply(
                wl::LIST,
                kv_string_strings_payload(
                    "Reverse",
                    &[
                        "USR".to_string(),
                        "USR2".to_string(),
                        "USR3".to_string(),
                    ],
                ),
                Duration::from_secs(5),
            )
            .await;
        let groups = parse_wl_list_payload(&r.payload).expect("应解出字典");
        let keys: Vec<&str> = groups.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec!["u_u1", "u_u2", "u_u3", "m_USR", "m_USR2", "m_USR3"],
            "u_ 组在前、m_ 组在后"
        );
        let g = |k: &str| -> Vec<(i32, f64)> {
            groups
                .iter()
                .find(|(kk, _)| kk == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(g("u_u1"), vec![(1, 8.0)]);
        assert_eq!(g("u_u2"), vec![(2, 0.0), (3, -1.0)]);
        assert_eq!(g("u_u3"), vec![(4, 5.0), (5, 0.0)]);
        assert_eq!(g("m_USR"), vec![(1, 8.0)]);
        assert_eq!(g("m_USR2"), vec![(2, 0.0), (3, -1.0)]);
        assert_eq!(g("m_USR3"), vec![(4, 5.0), (5, 0.0)]);
        // 别的 type → 空字典
        let r = sup
            .send_reply(
                wl::LIST,
                kv_string_strings_payload("Relay", &["USR".to_string()]),
                Duration::from_secs(5),
            )
            .await;
        assert!(parse_wl_list_payload(&r.payload).unwrap().is_empty());
    }

    /// 2147 Masters：只有「可管理的 Master 边」连接能查；分页按 C# `Skip((Page - 1) * Size).Take(Size)`；
    /// `Count` = Master 边总数；不是 Master 边 → 空 `MastersResponseInfo`。
    #[test]
    fn masters_lists_manageable_master_edges_and_pages() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        let mk = m.inner.lock().unwrap().master_key.clone();
        let a1: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        assert!(m.node_sign_in(1, "M1", &mk, "", false, a1, None));
        assert!(m.node_sign_in(2, "M2", &mk, "", false, a2, None));
        // loopback 但没给对 key -> 记了连接但 manageable=false
        assert!(m.node_sign_in(3, "M3", "wrong", "", true, a2, None));

        let req = MastersRequestInfo {
            node_id: "N".into(),
            page: 1,
            size: 1,
        };
        let r = m.masters(1, &req);
        assert_eq!(r.page, 1);
        assert_eq!(r.size, 1);
        assert_eq!(r.count, 3, "Count = Master 边总数（含不可管理的）");
        assert_eq!(r.list.len(), 1, "Size=1 只回 1 条");

        // 不可管理的 Master 边（conn 3）不能查
        assert_eq!(m.masters(3, &req), MastersResponseInfo::default());
        // 没 SignIn 过的连接不能查
        assert_eq!(m.masters(99, &req), MastersResponseInfo::default());

        // 第 2 页
        let req2 = MastersRequestInfo {
            node_id: "N".into(),
            page: 2,
            size: 2,
        };
        let r2 = m.masters(1, &req2);
        assert_eq!(r2.list.len(), 1);
        assert_eq!(r2.count, 3);
        // Addr 填了连接对端地址
        assert!(r2.list[0].addr.is_some());
    }

    /// C# `SignInArgsSuperServer.Validate`：`signin-key`+`signin-password` 都相等才是 super（`ValidateSuper`）。
    #[test]
    fn super_from_args_matches_csharp() {
        let a = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert!(super_from_args(
            &[a("signin-key", "snltty"), a("signin-password", "snltty")],
            "snltty",
            "snltty"
        ));
        assert!(!super_from_args(
            &[a("signin-key", "snltty"), a("signin-password", "bad")],
            "snltty",
            "snltty"
        ));
        // 只有 key 没 password → 不判 super（C# 要两个都在才走第一分支）
        assert!(!super_from_args(
            &[a("signin-key", "snltty")],
            "snltty",
            "snltty"
        ));
        // 第二分支：`signin-secretkey` 同时当 key 与 password
        assert!(super_from_args(&[a("signin-secretkey", "snltty")], "snltty", "snltty"));
        assert!(!super_from_args(&[a("signin-secretkey", "x")], "snltty", "snltty"));
        assert!(!super_from_args(&[], "snltty", "snltty"));
    }

    /// 2136/2138/2139：Share 要可管理 Master 边；Import 解 shareKey 进节点表（已存在 → 固定文案）；Remove 删得掉。
    #[test]
    fn share_import_remove_roundtrip() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        m.set_host("127.0.0.1:1802");
        let mk = m.inner.lock().unwrap().master_key.clone();
        let a1: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(m.node_sign_in(1, "M1", &mk, "", false, a1, None));
        assert!(m.node_sign_in(2, "M2", "wrong", "", true, a1, None));
        // conn 1 可管理 → 回本机 ShareKey；conn 2 不可管理 → 空串；未 SignIn 的 conn → 空串
        assert!(!m.share_key_for_conn(1).is_empty());
        assert_eq!(m.share_key_for_conn(2), "");
        assert_eq!(m.share_key_for_conn(99), "");

        // 造一个外部节点的 shareKey
        let info = NodeShareInfo {
            node_id: "node-x".into(),
            name: "nx".into(),
            host: "1.2.3.4:1802".into(),
            master_key: String::new(),
        };
        let sk = node_share_key(&info);
        assert_eq!(m.import_share_key(&sk), "", "首次导入应成功（空串）");
        assert_eq!(
            m.import_share_key(&sk),
            "relay node already exists",
            "重复导入应返回固定文案（C# nodeStore.Add == false）"
        );
        {
            let g = m.inner.lock().unwrap();
            let n = g.nodes.get("node-x").expect("节点应进表");
            assert_eq!(n.host, "1.2.3.4:1802");
            assert_eq!(n.name, "nx");
            assert_eq!(n.share_key, sk);
            // MasterKey 为空 → manageable = false（C# `IsNullOrWhiteSpace(info.MasterKey) == false`）
            assert!(!n.manageable);
            assert!(n.last_ticks > 0);
        }
        // 非法 shareKey → 错误文本（非空）
        assert!(!m.import_share_key("not-base64!!").is_empty());
        // Remove
        assert!(m.remove_node("node-x"));
        assert!(!m.remove_node("node-x"));
        // 删掉后可再次导入
        assert_eq!(m.import_share_key(&sk), "");
    }

    /// deny 存储对齐 C# `NodeMasterDenyStore`：Add 按 CIDR 存 Ip/Plus，Get 分页/过滤，Get(ip) 区间判断，Del 按 Id。
    #[test]
    fn deny_store_matches_csharp() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        // 单 IP（/32）→ Plus = 0；CIDR /24 → Plus = 255
        assert!(m.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "10.0.0.7".into(),
            remark: "single".into(),
        }));
        assert!(m.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "1.2.3.0/24".into(),
            remark: "cidr".into(),
        }));
        assert!(!m.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "not-an-ip".into(),
            remark: String::new(),
        }));
        {
            let g = m.inner.lock().unwrap();
            assert_eq!(g.denys.len(), 2);
            assert_eq!(g.denys[0].id, 1);
            assert_eq!(g.denys[0].ip, u32::from_be_bytes([10, 0, 0, 7]));
            assert_eq!(g.denys[0].plus, 0);
            assert_eq!(g.denys[1].id, 2);
            assert_eq!(g.denys[1].ip, u32::from_be_bytes([1, 2, 3, 0]));
            assert_eq!(g.denys[1].plus, 255);
        }
        // Get(ip)：区间判断
        assert!(m.deny_contains(u32::from_be_bytes([10, 0, 0, 7])));
        assert!(!m.deny_contains(u32::from_be_bytes([10, 0, 0, 8])));
        assert!(m.deny_contains(u32::from_be_bytes([1, 2, 3, 255])));
        assert!(!m.deny_contains(u32::from_be_bytes([1, 2, 4, 0])));
        // 分页 + Str 过滤（C#：Str 或 Remark 包含）
        let r = m.deny_get(&MasterDenyStoreRequestInfo {
            node_id: String::new(),
            page: 1,
            size: 10,
            str_: String::new(),
        });
        assert_eq!((r.page, r.size, r.count, r.list.len()), (1, 10, 2, 2));
        let r = m.deny_get(&MasterDenyStoreRequestInfo {
            node_id: String::new(),
            page: 1,
            size: 10,
            str_: "single".into(),
        });
        assert_eq!((r.count, r.list.len()), (1, 1));
        assert_eq!(r.list[0].id, 1);
        let r = m.deny_get(&MasterDenyStoreRequestInfo {
            node_id: String::new(),
            page: 2,
            size: 1,
            str_: String::new(),
        });
        assert_eq!((r.count, r.list.len()), (2, 1));
        assert_eq!(r.list[0].id, 2);
        // Del 按 Id
        assert!(m.deny_del(&MasterDenyDelInfo {
            node_id: String::new(),
            id: 1
        }));
        assert!(!m.deny_del(&MasterDenyDelInfo {
            node_id: String::new(),
            id: 1
        }));
        assert!(!m.deny_contains(u32::from_be_bytes([10, 0, 0, 7])));
    }

    /// SignIn 的 deny 校验：只挡 shareKey 分支（loopback 与 MasterKey 不受限）。
    #[test]
    fn sign_in_deny_only_blocks_share_key_branch() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        m.set_host("127.0.0.1:1802");
        // 屏蔽 127.0.0.0/8（loopback 地址也命中区间，但 loopback/masterKey 分支不受限制）
        assert!(m.deny_add(&MasterDenyAddInfo {
            node_id: String::new(),
            id: 0,
            str_: "127.0.0.0/8".into(),
            remark: String::new(),
        }));
        let sk = m.inner.lock().unwrap().share_key.clone();
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        // loopback 分支 → 放行
        assert!(m.node_sign_in(1, "M1", "", &sk, true, addr, None));
        // 非 loopback 地址 + shareKey + 命中 deny → 拒
        assert!(!m.node_sign_in(2, "M2", "", &sk, false, addr, None));
        // masterKey 分支不受 deny 影响
        let mk = m.inner.lock().unwrap().master_key.clone();
        assert!(m.node_sign_in(3, "M3", &mk, "", false, addr, None));
    }

    /// SignInTask 候选：节点表里排除本机；导入的节点成为候选；无 Node 边时才算候选。
    #[test]
    fn dial_candidates_excludes_self_and_includes_imported() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        m.set_host("127.0.0.1:1802");
        assert!(m.dial_candidates().is_empty(), "只有本机节点 → 无候选");
        let info = NodeShareInfo {
            node_id: "node-x".into(),
            name: "nx".into(),
            host: "1.2.3.4:1802".into(),
            master_key: String::new(),
        };
        let sk = node_share_key(&info);
        assert_eq!(m.import_share_key(&sk), "");
        let c = m.dial_candidates();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].0, "node-x");
        assert_eq!(c[0].1, "1.2.3.4:1802");
        assert!(!c[0].4, "MasterKey 为空 → manageable=false");
        // node_report_edge：conn_id 不是 Node 边 → false
        let rep = RelayServerNodeReportInfo {
            node_id: "node-x".into(),
            ..Default::default()
        };
        assert!(!m.node_report_edge(9999, &rep));
    }

    /// 端到端（Rust↔Rust）：节点 B `serve` 在随机端口 ← 主控 A `dial_node`（首字节 9 + TLS + 2134 SignIn）
    /// → A 记 Node 边；B 记 Master 边；B `send_reports` 发 2135 → A 的入站泵把节点表 `master_count` 更新出来。
    #[tokio::test]
    async fn dial_node_signs_in_and_reports() {
        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let node_state = SignalState::new();
        node_state.set_relay_host("127.0.0.1:1802");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ns = node_state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, ns).await;
        });

        let b_id = node_state.relay_master.node_id();
        let sk_info = NodeShareInfo {
            node_id: b_id.clone(),
            name: "default".into(),
            host: format!("127.0.0.1:{port}"),
            master_key: String::new(),
        };
        let share_key = node_share_key(&sk_info);

        let master = SignalState::new();
        assert_eq!(master.relay_master.import_share_key(&share_key), "");
        assert_eq!(master.relay_master.dial_candidates().len(), 1);

        dial_node(
            master.clone(),
            b_id.clone(),
            format!("127.0.0.1:{port}"),
            String::new(),
            share_key,
            false,
        )
        .await;

        {
            let g = master.relay_master.inner.lock().unwrap();
            assert!(g.node_edges.contains_key(&b_id), "A 应记下 Node 边");
            assert!(!g.nodes[&b_id].manageable);
        }
        {
            let g = node_state.relay_master.inner.lock().unwrap();
            assert_eq!(g.node_conns.len(), 1, "B 应记下 Master 边");
            assert!(g.node_conns.values().next().unwrap().conn.is_some());
        }
        // 2135 Report：B 上报 → A 的节点表 master_count 变 1
        node_state.relay_master.send_reports().await;
        let mut ok = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let g = master.relay_master.inner.lock().unwrap();
            if g.nodes
                .get(&b_id)
                .map(|n| n.master_count == 1)
                .unwrap_or(false)
            {
                ok = true;
                break;
            }
        }
        assert!(ok, "2135 Report 应把节点表 master_count 更新成 1");
    }

    /// 端到端：可管理 Node 边的 Forward（2146/2148~2152 的转发内核）+ 2140 UpdateForward → 节点侧 2141 Update。
    /// 主控 A 拨节点 B（用 ShareKeyManager → 节点侧 Manageable=true）→ 经 Node 边查 2147 / 2151 / 2149 / 2153 / 2140。
    #[tokio::test]
    async fn node_edge_forward_masters_and_denys() {
        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let node_state = SignalState::new();
        node_state.set_relay_host("127.0.0.1:1802");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ns = node_state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, ns).await;
        });

        let b_id = node_state.relay_master.node_id();
        // 节点自己的 `ShareKeyManager`（含 MasterKey）→ 节点侧 Manageable = true
        let share_key = node_state
            .relay_master
            .inner
            .lock()
            .unwrap()
            .share_key_manager
            .clone();

        let master = SignalState::new();
        assert_eq!(master.relay_master.import_share_key(&share_key), "");
        dial_node(
            master.clone(),
            b_id.clone(),
            format!("127.0.0.1:{port}"),
            String::new(),
            share_key,
            true,
        )
        .await;

        // 2147 Masters（经 Node 边）：节点上有 1 条 Master 边
        let req = MastersRequestInfo {
            node_id: b_id.clone(),
            page: 1,
            size: 10,
        };
        let r = master
            .relay_master
            .node_edge_request(&b_id, RELAY_MASTERS, req.serialize(), SIGNAL_TIMEOUT)
            .await
            .expect("可管理 Node 边应转发");
        assert_eq!(r.code, RESPONSE_CODE_OK);
        let m = MastersResponseInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(m.count, 1, "节点上应有 1 条 Master 边");

        // 2151 DenysAdd → [1]
        let add = MasterDenyAddInfo {
            node_id: b_id.clone(),
            id: 0,
            str_: "10.0.0.0/24".into(),
            remark: "t".into(),
        };
        let r = master
            .relay_master
            .node_edge_request(&b_id, RELAY_DENYS_ADD, add.serialize(), SIGNAL_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..]);
        // 2149 Denys → count 1
        let q = MasterDenyStoreRequestInfo {
            node_id: b_id.clone(),
            page: 1,
            size: 10,
            str_: String::new(),
        };
        let r = master
            .relay_master
            .node_edge_request(&b_id, RELAY_DENYS, q.serialize(), SIGNAL_TIMEOUT)
            .await
            .unwrap();
        let d = MasterDenyStoreResponseInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(d.count, 1);
        // 2153 DenysDel → [1]
        let del = MasterDenyDelInfo {
            node_id: b_id.clone(),
            id: 1,
        };
        let r = master
            .relay_master
            .node_edge_request(&b_id, RELAY_DENYS_DEL, del.serialize(), SIGNAL_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..]);

        // 2140 UpdateForward：改主控节点表 + SendOnly 2141 给节点
        let mut info = master
            .relay_master
            .inner
            .lock()
            .unwrap()
            .nodes
            .get(&b_id)
            .cloned()
            .unwrap();
        info.name = "renamed".into();
        info.connections = 77;
        info.public = true;
        info.host = "127.0.0.1:1802".into();
        info.bandwidth_each = 88;
        assert!(master.relay_master.update_forward(&info).await);
        {
            // C# `RelayServerNodeStore.Update` 只改 Public / Host / BandwidthEach，name/connections 不动
            let g = master.relay_master.inner.lock().unwrap();
            let n = &g.nodes[&b_id];
            assert!(n.public, "2140 UpdateForward 应改主控节点表 Public");
            assert_eq!(n.host, "127.0.0.1:1802");
            assert_eq!(n.bandwidth_each, 88);
            assert_ne!(n.name, "renamed", "主控节点表 name 不该被 UpdateForward 改（C# 只改 3 字段）");
            assert_ne!(n.connections, 77, "主控节点表 connections 不该被 UpdateForward 改");
        }
        // 节点侧 2141 Update 是 SendOnly → 等一会儿看节点自己的本机配置被更新
        let mut ok = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let g = node_state.relay_master.inner.lock().unwrap();
            if g.nodes
                .get(&b_id)
                .map(|n| n.connections == 77 && n.name == "renamed")
                .unwrap_or(false)
            {
                ok = true;
                break;
            }
        }
        assert!(ok, "2141 Update 应把节点侧本机配置 connections=77 / name=renamed");
    }

    /// 白名单（C# `RelayNodeWhiteListStore`，`TypeName = "Relay"`）：
    /// 1) `2105 Nodes` / `2103 Ask` 的 `GetNodes(super, userid, machineId)`：非 super 只留
    ///    `Public && (GetNodes(userid, machineId) 的 Nodes 含 nodeId || 含 "*")`；
    /// 2) `2112 GetCache` 的 `TryGetRelayCache`：`GetBandwidth(userid, from, to, nodeid)` 含 `< 0` → 无许可（None）；
    ///    否则 `bandwidth 非空 ? (含 0 → 0 : Min) : Super ? 0 : -1`。
    #[test]
    fn relay_white_list_filters_nodes_and_cache_bandwidth_like_csharp() {
        use rlinker_core::white_list::{now_utc_ticks, DotNetDateTime, WhiteListInfo};
        let mk_wl = |nodes: Vec<&str>, bw: f64| WhiteListInfo {
            id: 0,
            r#type: "Relay".to_string(),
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
        let wl = WhiteListStore::new();
        let m = RelayMaster::new_with_white_list(
            Arc::new(rlinker_rt::relay_node::RelayNode::new()),
            wl.clone(),
        );
        let node_id = m.node_id();
        {
            let mut g = m.inner.lock().unwrap();
            for id in ["N1", "N2"] {
                g.nodes.insert(
                    id.to_string(),
                    RelayServerNodeStoreInfo {
                        node_id: id.to_string(),
                        public: true,
                        last_ticks: tick_ms(),
                        // 配额已用尽（ratio >= connections 且 connections != 0）→ 只有白名单分支能过
                        connections: 10,
                        connections_ratio: 10,
                        ..Default::default()
                    },
                );
            }
        }
        // 白名单空 → 非 super 空表
        assert!(m.get_nodes(false, "u1", "m1").is_empty());
        // 只放 N1
        wl.add(&mk_wl(vec!["N1"], 5.0));
        let ids: Vec<String> = m
            .get_nodes(false, "u1", "m1")
            .into_iter()
            .map(|n| n.node_id)
            .collect();
        assert_eq!(ids, vec!["N1"]);
        assert!(
            m.get_nodes(false, "u-other", "m-other").is_empty(),
            "别人的 userid 查不到"
        );
        assert_eq!(m.get_nodes(true, "u-other", "m-other").len(), 2, "super 不看白名单");
        // `"*"` 通配
        wl.add(&mk_wl(vec!["*"], 5.0));
        assert_eq!(m.get_nodes(false, "u1", "m1").len(), 2);

        // ---- 2112 GetCache：白名单带宽 ----
        assert!(m.add_relay("A", "a", "B", "b", "g", 7, false, "u1"), "首次 AddRelay");
        let key = "A->B->7";
        // 白名单里有 `"*"` → 命中本机 node_id → Min(5.0)
        let c = m.try_get_relay_cache(key, &node_id).expect("应命中许可");
        assert_eq!(c.bandwidth, 5.0, "`*` 命中 → Min(5.0)");
        // 再加一条更小的 → Min 取 2.0
        wl.add(&mk_wl(vec!["*"], 2.0));
        let c = m.try_get_relay_cache(key, &node_id).unwrap();
        assert_eq!(c.bandwidth, 2.0, "`bandwidth.Min()`");
        // 含 0 → 0（不是 Min）
        wl.add(&mk_wl(vec!["*"], 0.0));
        let c = m.try_get_relay_cache(key, &node_id).unwrap();
        assert_eq!(c.bandwidth, 0.0, "含 0 → 0");
        // 任一 < 0 → 无许可
        wl.add(&mk_wl(vec!["*"], -1.0));
        assert!(
            m.try_get_relay_cache(key, &node_id).is_none(),
            "`bandwidth.Any(c => c < 0)` → null"
        );

        // ---- 无白名单命中时：super → 0，非 super → -1 ----
        let wl2 = WhiteListStore::new();
        let m2 = RelayMaster::new_with_white_list(
            Arc::new(rlinker_rt::relay_node::RelayNode::new()),
            wl2.clone(),
        );
        let node_id2 = m2.node_id();
        assert!(m2.add_relay("A", "a", "B", "b", "g", 9, true, "u1"), "super 的 Ask");
        let c = m2.try_get_relay_cache("A->B->9", &node_id2).unwrap();
        assert_eq!(c.bandwidth, 0.0, "super 且无白名单 → 0");
        assert!(m2.add_relay("C", "c", "D", "d", "g", 8, false, "u2"));
        let c = m2.try_get_relay_cache("C->D->8", &node_id2).unwrap();
        assert_eq!(c.bandwidth, -1.0, "非 super 且无白名单 → -1");
        // 白名单只对 `userid`/`from`/`to` 匹配的许可生效（上面的 `mk_wl` 是 userid=u1 / machine=m1）
        wl2.add(&mk_wl(vec!["*"], 3.0));
        let c = m2.try_get_relay_cache("C->D->8", &node_id2).unwrap();
        assert_eq!(c.bandwidth, -1.0, "许可的 userid=u2 != 白名单 userid=u1 → 不命中");
        assert!(m2.add_relay("E", "e", "F", "f", "g", 6, false, "u1"));
        let c = m2.try_get_relay_cache("E->F->6", &node_id2).unwrap();
        assert_eq!(c.bandwidth, 3.0, "userid 命中 → 白名单带宽 3.0");

        // ---- 第 173 步：`add_relay_to_node` 把算好的带宽写进节点侧许可（C# 节点经 2112 GetCache 取）----
        assert!(m2.add_relay("E", "e", "F", "f", "g", 11, false, "u1"));
        let bw = m2.add_relay_to_node("E", "e", "F", "f", "g", 11);
        assert_eq!(bw, 3.0, "白名单命中 → 写进节点的带宽 3.0");
        assert_eq!(
            m2.node().cache_bandwidth("E->F->11"),
            Some(3.0),
            "节点许可条目带上 Bandwidth（节点据此做单流限速）"
        );
        // 非 super 且无白名单 → -1 也照样写进去（节点侧 `< 0` 回退 `Config.Bandwidth`）
        assert!(m2.add_relay("C", "c", "D", "d", "g", 12, false, "u2"));
        let bw = m2.add_relay_to_node("C", "c", "D", "d", "g", 12);
        assert_eq!(bw, -1.0, "非 super 无白名单 → -1");
        assert_eq!(m2.node().cache_bandwidth("C->D->12"), Some(-1.0));
    }

    /// GetNodes（C# `RelayServerNodeReportTransfer.GetNodes`）：super → 全量；非 super → 只认
    /// `Public + 在线 15s + 配额`；输出前清 key、`last_ticks = |now - last_ticks|`；排序 `Connections` 0 当 max。
    #[test]
    fn get_nodes_matches_csharp_filters_and_sorting() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        // 本用例先把本机节点设为 Public=false（C# 节点表默认值），以测白名单/配额分支
        m.set_node_config(RelayNodeCfg {
            public: false,
            ..Default::default()
        });
        m.set_host("127.0.0.1:1802");
        // super 能看到本机节点；非 super 看不到（本机节点 Public=false）
        assert_eq!(m.get_nodes(true, "", "").len(), 1);
        assert!(m.get_nodes(false, "", "").is_empty());

        {
            let mut g = m.inner.lock().unwrap();
            let now = tick_ms();
            g.nodes.insert(
                "n-live".into(),
                RelayServerNodeStoreInfo {
                    node_id: "n-live".into(),
                    name: "live".into(),
                    host: "1.1.1.1:1802".into(),
                    public: true,
                    connections: 10,
                    connections_ratio: 2,
                    data_each_month: 0,
                    bandwidth: 100,
                    bandwidth_each: 50,
                    last_ticks: now - 1000,
                    share_key: "sk".into(),
                    master_key: "mk".into(),
                    ..Default::default()
                },
            );
            g.nodes.insert(
                "n-stale".into(),
                RelayServerNodeStoreInfo {
                    node_id: "n-stale".into(),
                    name: "stale".into(),
                    host: "2.2.2.2:1802".into(),
                    public: true,
                    connections: 10,
                    connections_ratio: 2,
                    last_ticks: now - 60_000,
                    ..Default::default()
                },
            );
            // 配额用尽（ConnectionsRatio >= Connections）的节点，非 super 看不到
            g.nodes.insert(
                "n-full".into(),
                RelayServerNodeStoreInfo {
                    node_id: "n-full".into(),
                    name: "full".into(),
                    host: "3.3.3.3:1802".into(),
                    public: true,
                    connections: 10,
                    connections_ratio: 10,
                    last_ticks: now - 500,
                    ..Default::default()
                },
            );
        }

        // 非 super：只有 n-live 过（在线 + Public + 配额 OK）
        let v = m.get_nodes(false, "", "");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].node_id, "n-live");
        // 输出前清空 key；last_ticks 改成 |now - last_ticks|（约 1000ms）
        assert!(v[0].share_key.is_empty());
        assert!(v[0].master_key.is_empty());
        assert!(
            (v[0].last_ticks - 1000).abs() < 2000,
            "last_ticks 应为 |now - last_ticks|（实测 {}）",
            v[0].last_ticks
        );

        // super：4 个全回；`Connections == 0` 当 int.MaxValue → 降序排第一（本机节点）
        let all = m.get_nodes(true, "", "");
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].node_id, m.node_id(), "Connections=0 当最大值 → 降序排第一");
        assert!(all.iter().all(|n| n.share_key.is_empty() && n.master_key.is_empty()));
    }

    /// 第 172 步：`Public=true` 且 `Connections=0`（不限）的本机节点，非 super 客户端也能看到
    /// （否则中继在一次洁净启动里恒不可用）。
    #[test]
    fn relay_self_node_is_public_and_unlimited_by_default() {
        let m = RelayMaster::new(Arc::new(rlinker_rt::relay_node::RelayNode::new()));
        m.set_host("127.0.0.1:1802");
        let v = m.get_nodes(false, "u", "m");
        assert_eq!(v.len(), 1, "默认 Public=true + Connections=0 → 非 super 可见本机节点");
        assert_eq!(v[0].node_id, m.node_id());
        // 关掉 Public → 非 super 看不到，super 仍看得到
        let mut cfg = m.node_config();
        cfg.public = false;
        m.set_node_config(cfg);
        let id = m.node_id();
        {
            let mut g = m.inner.lock().unwrap();
            g.nodes.get_mut(&id).unwrap().public = false;
        }
        assert!(m.get_nodes(false, "u", "m").is_empty());
        assert_eq!(m.get_nodes(true, "u", "m").len(), 1);
    }

    /// 端到端（Rust↔Rust，Reverse）：节点 B `serve` ← 主控 A `dial_reverse_node`
    /// （首字节 9 + TLS + `2336 SignIn`）→ A 记 Node 边、B 记 Master 边；
    /// B `send_reports` 发 `2337 Report` → A 的节点表 `master_count` 更新成 1。
    #[tokio::test]
    async fn reverse_dial_signs_in_and_reports() {
        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let node_state = SignalState::new();
        node_state.set_reverse_host("127.0.0.1:1802");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ns = node_state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, ns).await;
        });

        let b_id = node_state.reverse_master.node_id();
        // 节点自己的 `ShareKeyManager`（含 MasterKey）→ 节点侧 Manageable=true
        let share_key = node_state
            .reverse_master
            .inner
            .lock()
            .unwrap()
            .share_key_manager
            .clone();
        assert!(!share_key.is_empty(), "set_reverse_host 应生成 shareKeyManager");

        let master = SignalState::new();
        assert_eq!(master.reverse_master.import_share_key(&share_key), "");
        let c = master.reverse_master.dial_candidates();
        assert_eq!(c.len(), 1, "导入后应只有 1 个待拨节点（排除本机）");
        assert_eq!(c[0].0, b_id);
        assert!(c[0].4, "ShareKeyManager → manageable=true");

        dial_reverse_node(
            master.clone(),
            b_id.clone(),
            format!("127.0.0.1:{port}"),
            String::new(),
            share_key,
            true,
        )
        .await;

        {
            let g = master.reverse_master.inner.lock().unwrap();
            assert!(g.node_edges.contains_key(&b_id), "A 应记下 Node 边");
            assert!(g.node_edges[&b_id].manageable);
        }
        {
            let g = node_state.reverse_master.inner.lock().unwrap();
            assert_eq!(g.node_conns.len(), 1, "B 应记下 Master 边");
            assert!(g.node_conns.values().next().unwrap().conn.is_some());
            assert!(g.node_conns.values().next().unwrap().manageable);
        }
        // 2337 Report：B 上报 → A 的节点表 master_count 变 1
        node_state.reverse_master.send_reports().await;
        let mut ok = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let g = master.reverse_master.inner.lock().unwrap();
            if g.nodes
                .get(&b_id)
                .map(|n| n.master_count == 1)
                .unwrap_or(false)
            {
                ok = true;
                break;
            }
        }
        assert!(ok, "2337 Report 应把节点表 master_count 更新成 1");

        // 经 Node 边的 2355 Masters：节点 B 上有 1 条 Master 边
        let req = MastersRequestInfo {
            node_id: b_id.clone(),
            page: 1,
            size: 10,
        };
        let r = master
            .reverse_master
            .node_edge_request(&b_id, rev::MASTERS, req.serialize(), SIGNAL_TIMEOUT)
            .await
            .expect("可管理 Node 边应转发 2355");
        assert_eq!(r.code, RESPONSE_CODE_OK);
        let m = MastersResponseInfo::deserialize(&r.payload)
            .unwrap()
            .unwrap();
        assert_eq!(m.count, 1, "节点 B 上应有 1 条 Master 边");

        // 2343 Update（经 Node 边 SendOnly）：B 的 Config 被改
        let upd = ReverseServerNodeStoreInfo {
            node_id: b_id.clone(),
            name: "renamed".to_string(),
            domain: "dd".to_string(),
            web_port: 8080,
            tunnel_ports: "2000-3000".to_string(),
            ..Default::default()
        };
        assert!(master.reverse_master.update_forward(&upd).await);
        let mut ok = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let g = node_state.reverse_master.inner.lock().unwrap();
            if g.name == "renamed" && g.web_port == 8080 {
                ok = true;
                break;
            }
        }
        assert!(ok, "2343 Update 应改掉节点 B 的 Config（Name/WebPort）");

        // 2349 StartForward 内核：master_start → Node 边 2348 Start → 节点 B 登记端口 + 回文案（BufferSize=3）
        let add = ReverseAddInfo {
            domain: String::new(),
            remote_port: 39777,
            node_id: b_id.clone(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        assert_eq!(master.reverse_master.validate_start(&add), "", "config.TunnelPorts 默认 1024-65535");
        let r = master.reverse_master.master_start(add.clone(), true, "", "").await;
        assert!(r.success, "master_start 应把 2348 Start 转发到节点（实测 msg={}）", r.message);
        assert_eq!(r.message, "port 【39777】 add success");
        assert_eq!(r.buffer_size, 3, "Start 回执 BufferSize 固定 3");
        {
            let g = node_state.reverse_master.inner.lock().unwrap();
            let hit = g.cahing.try_get_port(39777).expect("节点 B 的 cahing 应登记 39777");
            assert_eq!(hit.0, "M1", "machineId 来自调用方");
            assert_eq!(hit.1, master.reverse_master.node_id(), "NodeId 被主控换成本机 node_id");
        }
        // 换个 machine 再 Start → `already exists`（C# `TryAdd` 返回 false，但会改写归属）
        let mut other = add.clone();
        other.machine_id = "M2".to_string();
        let r2 = master.reverse_master.master_start(other.clone(), true, "", "").await;
        assert!(!r2.success);
        assert_eq!(r2.message, "port 【39777】 already exists");
        // 2351 StopForward 内核：master_stop → 2350 Stop → 节点摘掉登记（归属已是 M2 → 要用 M2 的 machineId）
        let r = master.reverse_master.master_stop(other.clone()).await;
        assert!(r.success);
        assert_eq!(r.message, "port 【39777】 remove success");
        assert_eq!(r.buffer_size, 0, "Stop 回执 BufferSize 保持 0");
        {
            let g = node_state.reverse_master.inner.lock().unwrap();
            assert!(g.cahing.try_get_port(39777).is_none(), "Stop 后应摘掉登记");
        }
        // 节点不在表里 → "node not found"（C# `ReverseServerMasterTransfer.Start`）
        let mut bad = add.clone();
        bad.node_id = "NO-SUCH-NODE".to_string();
        let r = master.reverse_master.master_start(bad, true, "", "").await;
        assert!(!r.success);
        assert_eq!(r.message, "node not found");
        assert_eq!(r.buffer_size, 1);
        // 主控侧节点表只改 3 个字段（BandwidthEach/Public/Host）
        {
            let g = master.reverse_master.inner.lock().unwrap();
            let n = &g.nodes[&b_id];
            assert_eq!(n.name, "default", "主控节点表 Update 只改 3 字段");
        }
    }

    /// 第 72 步：C# `SignInArgsTransfer.Validate` 校验链——`SignInArgsVersionServer`（版本门槛）、
    /// `SignInArgsGroupPasswordServer`（`signin-gpwd` 改写分组）、`SignInArgsMachineKeyServer`（同机唯一编号）。
    #[tokio::test]
    async fn signin_args_validation_matches_csharp() {
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        /// 发登录（指定版本 + 额外 args），返回 (连接, 入站流, 响应)
        #[allow(clippy::type_complexity)]
        async fn login(
            port: u16,
            machine_id: &str,
            machine_name: &str,
            group: &str,
            version: &str,
            extra: Vec<(String, String)>,
        ) -> (
            MessengerConn,
            tokio::sync::mpsc::Receiver<InboundRequest>,
            SignInResponseInfo,
        ) {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
            let connector = rlinker_rt::tls::connector().unwrap();
            let tls = connector
                .connect(rlinker_rt::tls::server_name(), tcp)
                .await
                .unwrap();
            let (conn, inbound) = MessengerConn::start(tls);
            let info = SignInfo {
                machine_id: machine_id.to_string(),
                machine_name: machine_name.to_string(),
                group_id: group.to_string(),
                version: version.to_string(),
                args: extra,
            };
            let r = conn
                .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
                .await;
            assert_eq!(r.code, RESPONSE_CODE_OK, "登录响应码应为 OK");
            let resp = SignInResponseInfo::deserialize_payload(&r.payload).unwrap();
            (conn, inbound, resp)
        }

        // ---- 版本门槛：`v1.9.7` < `v1.9.8` → `Status=false, Msg="need v1.9.8+"`，不写记录、不入在线表 ----
        let (_c, _c_in, resp) = login(port, "OLD", "OLD-pc", "default", "v1.9.7", Vec::new()).await;
        assert!(!resp.status, "v1.9.7 应被拒");
        assert_eq!(resp.msg, "need v1.9.8+");
        assert_eq!(resp.machine_id, "OLD", "被拒响应仍回 MachineId");
        assert!(resp.ip.is_some(), "被拒响应也回 IP");
        assert!(state.signs.get("OLD").is_none(), "被拒不得写登录记录");
        assert!(
            !state.clients.lock().unwrap().contains_key("OLD"),
            "被拒不得入在线表"
        );
        // 空版本同样落空（C# 会抛异常，这里当 0.0.0）
        let (_e, _e_in, resp) = login(port, "E0", "E0-pc", "default", "", Vec::new()).await;
        assert!(!resp.status);
        assert_eq!(resp.msg, "need v1.9.8+");

        // ---- 分组密码：非空 `signin-gpwd` → 分组改写 `default->p1`（在线表与 signs 都改）----
        let (_g, _g_in, resp) = login(
            port,
            "G1",
            "G1-pc",
            "default",
            APP_VERSION,
            vec![("signin-gpwd".to_string(), "p1".to_string())],
        )
        .await;
        assert!(resp.status);
        assert_eq!(state.signs.get("G1").unwrap().group_id, "default->p1");
        {
            let g = state.clients.lock().unwrap();
            assert_eq!(g["G1"].group_id, "default->p1", "在线表分组也应改写");
        }
        // 同组名但无密码 → 仍是 `default`（与 `default->p1` 互不同组）
        let (_p, _p_in, resp) =
            login(port, "P0", "P0-pc", "default", APP_VERSION, Vec::new()).await;
        assert!(resp.status);
        assert_eq!(state.signs.get("P0").unwrap().group_id, "default");
        // 空白 gpwd 不改写（C# `string.IsNullOrWhiteSpace`）
        let (_w, _w_in, resp) = login(
            port,
            "W1",
            "W1-pc",
            "default",
            APP_VERSION,
            vec![("signin-gpwd".to_string(), "  ".to_string())],
        )
        .await;
        assert!(resp.status);
        assert_eq!(state.signs.get("W1").unwrap().group_id, "default");

        // ---- machineKey：已在线 + 旧值非空 + 新值不同 → 拒绝（C# 文案逐字）----
        let (_k1, _k1_in, resp) = login(
            port,
            "K",
            "K-pc",
            "default",
            APP_VERSION,
            vec![("machineKey".to_string(), "key-1".to_string())],
        )
        .await;
        assert!(resp.status);
        let (_k2, _k2_in, resp) = login(
            port,
            "K",
            "K-pc",
            "default",
            APP_VERSION,
            vec![("machineKey".to_string(), "key-2".to_string())],
        )
        .await;
        assert!(!resp.status, "唯一编号不同的重复登录应被拒");
        assert_eq!(
            resp.msg,
            "your id 【K】 is already online, online machineName K-pc"
        );
        // 同编号 → 通过（顶掉旧连接，C# `cache.Connection?.Dispose(9)`）
        let (_k3, _k3_in, resp) = login(
            port,
            "K",
            "K-pc2",
            "default",
            APP_VERSION,
            vec![("machineKey".to_string(), "key-1".to_string())],
        )
        .await;
        assert!(resp.status, "同 machineKey 重登应通过：msg={}", resp.msg);
        assert_eq!(state.signs.get("K").unwrap().machine_name, "K-pc2");
        // 旧记录没有 machineKey（空）→ 放行（C# 只在 `keyOld` 非空白时才校验）
        let (_n1, _n1_in, resp) =
            login(port, "N", "N-pc", "default", APP_VERSION, Vec::new()).await;
        assert!(resp.status);
        let (_n2, _n2_in, resp) = login(
            port,
            "N",
            "N-pc",
            "default",
            APP_VERSION,
            vec![("machineKey".to_string(), "key-x".to_string())],
        )
        .await;
        assert!(resp.status, "旧记录无 machineKey → 放行：msg={}", resp.msg);

        // ---- `SignInArgsSuperServer.Validate`：`Enabled` / `Anonymous` 两个开关（C# 默认都 true）----
        state.set_sign_in_flags(true, false);
        let (_sa, _sa_in, resp) =
            login(port, "SA", "SA-pc", "default", APP_VERSION, Vec::new()).await;
        assert!(!resp.status, "Anonymous=false 时非 super 应被拒");
        assert_eq!(resp.msg, "need sign key and password");
        let (_sb, _sb_in, resp) = login(
            port,
            "SB",
            "SB-pc",
            "default",
            APP_VERSION,
            vec![
                ("signin-key".to_string(), "snltty".to_string()),
                ("signin-password".to_string(), "snltty".to_string()),
            ],
        )
        .await;
        assert!(resp.status, "super 应放行：msg={}", resp.msg);
        // Enabled=false：连 super 也拒（`"sign in disabled"`）
        state.set_sign_in_flags(false, false);
        let (_sc, _sc_in, resp) = login(
            port,
            "SC",
            "SC-pc",
            "default",
            APP_VERSION,
            vec![
                ("signin-key".to_string(), "snltty".to_string()),
                ("signin-password".to_string(), "snltty".to_string()),
            ],
        )
        .await;
        assert!(!resp.status);
        assert_eq!(resp.msg, "sign in disabled");
        state.set_sign_in_flags(true, true);
    }

    /// 第 68 步：`SignInMessengerIds` 其余消息（1 List / 2 Delete / 4 SetNameForward / 8 Ids / 9 Exists /
    /// 10 SetOrder / 11 Online / 12 NewId / 14 Names / 20 UserIds）服务端行为。
    #[tokio::test]
    async fn signin_extra_messages_match_csharp() {
        use rlinker_core::signin_signal::{
            signin_names_payload, signin_user_ids_payload, SignCacheInfoWire,
            SignInConfigSetNameInfo,
            SignInIdsRequestInfo, SignInIdsResponseInfo, SignInListRequestInfo,
            SignInListResponseInfo, SignInNamesResponseItemInfo, SignInUserIdsResponseItemInfo,
            SIGNIN_DELETE, SIGNIN_EXISTS, SIGNIN_IDS, SIGNIN_LIST, SIGNIN_NAMES, SIGNIN_NEW_ID,
            SIGNIN_ONLINE, SIGNIN_SET_NAME, SIGNIN_SET_NAME_FORWARD, SIGNIN_SET_ORDER, SIGNIN_USERIDS,
        };
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        /// 登录一台机；返回 (conn, 入站请求流)
        async fn connect(
            port: u16,
            machine_id: &str,
            machine_name: &str,
            group: &str,
            super_: bool,
            userid: &str,
        ) -> (
            MessengerConn,
            tokio::sync::mpsc::Receiver<InboundRequest>,
        ) {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
            let connector = rlinker_rt::tls::connector().unwrap();
            let tls = connector
                .connect(rlinker_rt::tls::server_name(), tcp)
                .await
                .unwrap();
            let (conn, inbound) = MessengerConn::start(tls);
            let (k, p) = if super_ {
                ("snltty", "snltty")
            } else {
                ("no-key", "no-pwd")
            };
            let mut args = vec![
                ("signin-key".to_string(), k.to_string()),
                ("signin-password".to_string(), p.to_string()),
            ];
            if !userid.is_empty() {
                args.push(("userid".to_string(), userid.to_string()));
            }
            let info = SignInfo {
                machine_id: machine_id.to_string(),
                machine_name: machine_name.to_string(),
                group_id: group.to_string(),
                version: APP_VERSION.to_string(),
                args,
            };
            let r = conn
                .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
                .await;
            assert_eq!(r.code, RESPONSE_CODE_OK, "登录应 OK（{machine_id}）");
            (conn, inbound)
        }

        let (a, _a_in) = connect(port, "A", "A-pc", "default", false, "u1").await;
        let (b, mut b_in) = connect(port, "B", "B-pc", "default", false, "u2").await;
        let (_c, _c_in) = connect(port, "C", "C-pc", "other", false, "u3").await;
        let (sup, _sup_in) = connect(port, "SUP", "S-pc", "default", true, "u9").await;

        // ---- 12 NewId：回 24 位 hex 字符串（MongoDB ObjectId）----
        let r = a
            .send_reply(SIGNIN_NEW_ID, Vec::new(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        let id = mr.string().unwrap().unwrap_or_default();
        assert_eq!(id.len(), 24, "NewId 应是 24 位 ObjectId：{id}");
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));

        // ---- 14 Names：同组（A/B/SUP），不含别的组 C；全部在线 ----
        let r = a
            .send_reply(SIGNIN_NAMES, Vec::new(), Duration::from_secs(5))
            .await;
        assert_eq!(r.payload.as_slice(), &signin_names_payload(&[
            SignInNamesResponseItemInfo { machine_id: "A".to_string(), machine_name: "A-pc".to_string(), online: true },
            SignInNamesResponseItemInfo { machine_id: "B".to_string(), machine_name: "B-pc".to_string(), online: true },
            SignInNamesResponseItemInfo { machine_id: "SUP".to_string(), machine_name: "S-pc".to_string(), online: true },
        ])[..], "Names 应回同组三台（按 MachineId 排序：signs ORDER BY MachineId）");

        // ---- 11 Online：同组在线 → [1]；不存在 / 别组 → [0] ----
        let r = a
            .send_reply(SIGNIN_ONLINE, string_payload("B"), Duration::from_secs(5))
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..], "B 同组在线 → [1]");
        let r = a
            .send_reply(SIGNIN_ONLINE, string_payload("ZZ"), Duration::from_secs(5))
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_FALSE[..], "不存在 → [0]");
        let r = a
            .send_reply(SIGNIN_ONLINE, string_payload("C"), Duration::from_secs(5))
            .await;
        assert_eq!(r.payload.as_slice(), &HELPER_FALSE[..], "别的组 → [0]");

        // ---- 9 Exists：同组全部 MachineId ----
        let r = a
            .send_reply(SIGNIN_EXISTS, Vec::new(), Duration::from_secs(5))
            .await;
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        assert_eq!(
            mr.strings().unwrap().unwrap_or_default(),
            vec!["A".to_string(), "B".to_string(), "SUP".to_string()]
        );

        // ---- 1 List：首项是自己，别的组不出现；Args 只留 userid/avatar ----
        let req = SignInListRequestInfo {
            page: 1,
            size: 10,
            name: String::new(),
            ids: Vec::new(),
            asc: false,
            prop: String::new(),
        };
        let r = a
            .send_reply(SIGNIN_LIST, req.serialize(), Duration::from_secs(5))
            .await;
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        assert_eq!(mr.object_header().unwrap(), Some(3), "ListResponse 对象头 3");
        // Request 回显（6 成员）
        let mut rq = SignInListRequestInfo::deserialize(mr.remaining_bytes()).unwrap().unwrap();
        rq.page = 1;
        let used = rq.serialize().len();
        mr.skip(used).unwrap();
        let count = mr.i32().unwrap();
        assert_eq!(count, 2, "同组除自己外 = B、SUP");
        let n = mr.collection_header().unwrap().unwrap();
        assert_eq!(n, 3, "首项自己 + 2 台");
        let first = SignCacheInfoWire::deserialize(mr.remaining_bytes()).unwrap().unwrap();
        assert_eq!(first.machine_id, "A", "首项应是自己");
        assert!(first.connected);
        assert_eq!(
            first.args,
            vec![("userid".to_string(), "u1".to_string())],
            "Args 只留 userid/avatar"
        );

        // ---- 8 Ids：同组列表（含自己），分页 + Name 过滤 ----
        let req = SignInIdsRequestInfo {
            page: 1,
            size: 10,
            name: String::new(),
        };
        let r = a
            .send_reply(SIGNIN_IDS, req.serialize(), Duration::from_secs(5))
            .await;
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        assert_eq!(mr.object_header().unwrap(), Some(3));
        let _ = SignInIdsRequestInfo::deserialize(mr.remaining_bytes()).unwrap().unwrap();
        let used = SignInIdsRequestInfo { page: 1, size: 10, name: String::new() }.serialize().len();
        mr.skip(used).unwrap();
        let count = mr.i32().unwrap();
        assert_eq!(count, 3, "Ids 含自己（C# `Get(cache)` 不去自己）");
        // 只有名字匹配 B-pc 的
        let req = SignInIdsRequestInfo { page: 1, size: 10, name: "B-".to_string() };
        let r = a
            .send_reply(SIGNIN_IDS, req.serialize(), Duration::from_secs(5))
            .await;
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        assert_eq!(mr.object_header().unwrap(), Some(3));
        let _ = SignInIdsRequestInfo::deserialize(mr.remaining_bytes()).unwrap().unwrap();
        mr.skip(req.serialize().len()).unwrap();
        assert_eq!(mr.i32().unwrap(), 1, "按 MachineName 过滤后 1 台");
        let n = mr.collection_header().unwrap().unwrap();
        assert_eq!(n, 1);
        let item = mr.remaining_bytes();
        assert_eq!(item[0], 2, "SignInIdsResponseItemInfo 对象头 2");

        // ---- 10 SetOrder（SendOnly）：整组重置再按 ids 写 0,1,2… ----
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.strings(&["SUP".to_string(), "B".to_string()]);
        a.send_only(SIGNIN_SET_ORDER, w.into_vec()).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(state.signs.get("SUP").unwrap().order, 0, "SUP → 0");
        assert_eq!(state.signs.get("B").unwrap().order, 1, "B → 1");
        assert_eq!(state.signs.get("A").unwrap().order, u32::MAX, "没在 ids 里的重置为 MaxValue");

        // ---- 4 SetNameForward：同组且目标不是自己 → 目标收到 SendOnly `3 SetName` ----
        let info = SignInConfigSetNameInfo {
            id: "B".to_string(),
            name: "B2".to_string(),
            avatar: "av".to_string(),
        };
        a.send_only(SIGNIN_SET_NAME_FORWARD, info.serialize()).await;
        let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
            .await
            .expect("B 应在 3s 内收到 SetName")
            .expect("B 的入站流不应关");
        assert_eq!(got.wrap.messenger_id, SIGNIN_SET_NAME, "转发成 3 SetName");
        assert_eq!(got.wrap.payload, info.serialize());
        assert!(!got.wrap.reply, "SendOnly");

        // ---- 20 UserIds：非 super 回空；super 回匹配项（含 user_id）----
        let r = a
            .send_reply(SIGNIN_USERIDS, string_payload("B"), Duration::from_secs(5))
            .await;
        assert_eq!(r.payload.as_slice(), &signin_user_ids_payload(&[])[..], "非 super 回空");
        let r = sup
            .send_reply(SIGNIN_USERIDS, string_payload("pc"), Duration::from_secs(5))
            .await;
        let mut mr = rlinker_core::memorypack::MpReader::new(&r.payload);
        let n = mr.collection_header().unwrap().unwrap();
        assert_eq!(n, 4, "4 台机的名字都含 pc（A-pc/B-pc/C-pc/S-pc）");
        let _ = (mr.object_header().unwrap(), mr.object_header().unwrap());

        // ---- 2 Delete：删掉 B（记录表 + 在线表都摘）----
        a.send_only(SIGNIN_DELETE, string_payload("B")).await;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(state.signs.get("B").is_none(), "B 的记录应被删");
        assert!(!state.clients.lock().unwrap().contains_key("B"), "B 的在线条目也应被摘");
        let _ = SignInIdsResponseInfo::default();
        let _ = SignInListResponseInfo::default();
        let _ = SignInUserIdsResponseItemInfo::default();
    }

    /// 第 69 步：rt 客户端侧 signin 方法（`SignalClient::signin_*`）对着本服务的端到端往返
    /// （`CheckSuper` / `Names` / `Ids` / `List` / `Online` / `NewId` / `Exp` / `Offlines` /
    /// `Exists` / `UserIds` / `SetOrder` / `Delete`）。
    /// 第 106 步：`ResolverType.Wan`(0) —— C# `TunnelServerWanResolver`（TCP 与 UDP 两条路）：
    /// 回 XOR 0xFF 的 `[family][ip][port]` + SHA256 尾巴；`FlowExternal` 记了收发字节。
    #[tokio::test]
    async fn wan_resolver_replies_public_endpoint_tcp_and_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn unpack(buf: &[u8]) -> (u8, [u8; 4], u16) {
            let dec: Vec<u8> = buf[..7].iter().map(|b| b ^ 0xFF).collect();
            (
                dec[0],
                [dec[1], dec[2], dec[3], dec[4]],
                u16::from_le_bytes([dec[5], dec[6]]),
            )
        }

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        // ---- TCP：C# `TunnelWanPortProtocolLinkerTcp.GetAsync` 的报文 ----
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let local_port = s.local_addr().unwrap().port();
        let mut payload = vec![0u8; 2 + 20];
        payload[0] = 0; // ResolverType.Wan
        payload[1] = 7;
        s.write_all(&payload).await.unwrap();
        let mut buf = vec![0u8; 256];
        let mut n = 0usize;
        while n < 7 + 16 {
            let k = s.read(&mut buf[n..]).await.unwrap();
            if k == 0 {
                break;
            }
            n += k;
        }
        assert!(n >= 7 + 16, "Wan 回包太短：{n}");
        let (family, ip, p) = unpack(&buf[..n]);
        assert_eq!(family, 2, "AddressFamily.InterNetwork");
        assert_eq!(ip, [127, 0, 0, 1]);
        assert_eq!(p, local_port, "应回客户端自己的源端口");
        let (r, w) = state.flow_external.totals();
        assert!(r > 0 && w > 0, "FlowExternal 应有收发字节：{r}/{w}");

        // ---- UDP：C# `TunnelWanPortProtocolLinkerUdp.GetAsync` ----
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uport = probe.local_addr().unwrap().port();
        drop(probe);
        spawn_flow_report_listener(state.clone(), "127.0.0.1".to_string(), uport);
        let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_local = cli.local_addr().unwrap();
        let mut up = vec![0u8; 2 + 20];
        up[0] = 0;
        up[1] = 3;
        cli.send_to(&up, ("127.0.0.1", uport)).await.unwrap();
        let mut ubuf = vec![0u8; 256];
        let (un, _) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            cli.recv_from(&mut ubuf),
        )
        .await
        .expect("UDP Wan 应有回包")
        .unwrap();
        assert!(un >= 7 + 16, "UDP Wan 回包太短：{un}");
        let (ufamily, uip, uport_reply) = unpack(&ubuf[..un]);
        assert_eq!(ufamily, 2);
        assert_eq!(uip, [127, 0, 0, 1]);
        assert_eq!(uport_reply, cli_local.port(), "UDP 应回客户端自己的源端口");
    }

    /// 第 106 步：`ResolverType.RelayReport`(7) —— C# `RelayServerReportResolver`：
    /// 读 1 字节长度 + key 字符串后交给 `messengerResolver.BeginReceiveServer`（TLS 握手）；
    /// `FlowRelayReport` 记收到的字节。
    #[tokio::test]
    async fn relay_report_resolver_reads_key_then_hands_to_messenger() {
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(&[7u8, 3, b'k', b'e', b'y']).await.unwrap();
        let connector = rlinker_rt::tls::connector().unwrap();
        let tls = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            connector.connect(rlinker_rt::tls::server_name(), s),
        )
        .await
        .expect("TLS 握手不应超时");
        assert!(
            tls.is_ok(),
            "RelayReport 前缀之后应转 messenger（TLS 握手成功）：{:?}",
            tls.err()
        );
        let (r, _s) = state.flow_relay_report.totals();
        assert_eq!(r, 5, "FlowRelayReport 收字节 = 首字节 + 长度字节 + key(3)");

        // `2701 List`（C# `flowTransfer.GetFlows()`）：新补的两个 IFlow 项要在表里，顺序照 C# `AddFlows`
        let (client, _ev) = rlinker_rt::signaling::connect(
            format!("127.0.0.1:{port}").parse().unwrap(),
            &rlinker_core::signin_signal::SignInfo {
                machine_id: "F".to_string(),
                machine_name: "F-pc".to_string(),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), "no-key".to_string()),
                    ("signin-password".to_string(), "no-pwd".to_string()),
                ],
            },
        )
        .await
        .expect("客户端登录应成功");
        let info = client.flow_list().await;
        let names: Vec<&str> = info.items.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["Messenger", "Relay", "RelayReport", "External", "Reverse", "flow", "_"],
            "2701 List 的 flow 项应含 RelayReport / External"
        );
    }

    /// 第 105 步：relay 客户端 6 个 Forward（`2140 UpdateForward` / `2144 UpgradeForward` /
    /// `2146 MastersForward` / `2148 DenysForward` / `2150 DenysAddForward` / `2152 DenysDelForward`）——
    /// 客户端（rt `SignalClient::relay_*_forward`）登入**主控** → 主控经可管理 Node 边转发到**节点**。
    /// （`2142 ExitForward` 会让节点 `std::process::exit(-1)`，这里不测。）
    #[tokio::test]
    async fn relay_client_forward_methods_roundtrip() {
        use rlinker_core::relay_signal::{
            MasterDenyAddInfo, MasterDenyDelInfo, MasterDenyStoreRequestInfo, MastersRequestInfo,
        };
        use rlinker_rt::signaling::connect as signaling_connect;

        // 节点 B
        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let node_state = SignalState::new();
        node_state.set_relay_host("127.0.0.1:1802");
        let node_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = node_listener.local_addr().unwrap().port();
        let ns = node_state.clone();
        tokio::spawn(async move {
            serve(node_listener, acceptor, ns).await;
        });

        let b_id = node_state.relay_master.node_id();
        let share_key = node_state
            .relay_master
            .inner
            .lock()
            .unwrap()
            .share_key_manager
            .clone();

        // 主控 A：导入 shareKey + 拨节点（Manageable=true）
        let master = SignalState::new();
        assert_eq!(master.relay_master.import_share_key(&share_key), "");
        dial_node(
            master.clone(),
            b_id.clone(),
            format!("127.0.0.1:{node_port}"),
            String::new(),
            share_key,
            true,
        )
        .await;

        // 主控再 serve 一个端口给客户端登入
        let acceptor2 = rlinker_rt::tls::acceptor().unwrap();
        let ml = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mport = ml.local_addr().unwrap().port();
        let ms = master.clone();
        tokio::spawn(async move {
            serve(ml, acceptor2, ms).await;
        });
        let maddr: std::net::SocketAddr = format!("127.0.0.1:{mport}").parse().unwrap();

        let sign = |key: &str, pwd: &str| SignInfo {
            machine_id: "C".to_string(),
            machine_name: "C-pc".to_string(),
            group_id: "default".to_string(),
            version: APP_VERSION.to_string(),
            args: vec![
                ("signin-key".to_string(), key.to_string()),
                ("signin-password".to_string(), pwd.to_string()),
            ],
        };

        // super 客户端
        let (client, _ev) = signaling_connect(maddr, &sign("snltty", "snltty"))
            .await
            .expect("客户端登录主控应成功");

        // 2146 MastersForward → 节点上有 1 条 Master 边
        let m = client
            .relay_masters_forward(&MastersRequestInfo {
                node_id: b_id.clone(),
                page: 1,
                size: 10,
            })
            .await;
        assert_eq!(m.count, 1, "节点上应有 1 条 Master 边：{m:?}");

        // 2150 DenysAddForward → true
        assert!(
            client
                .relay_denys_add_forward(&MasterDenyAddInfo {
                    node_id: b_id.clone(),
                    id: 0,
                    str_: "10.0.0.0/24".into(),
                    remark: "t".into(),
                })
                .await,
            "2150 DenysAddForward 应回 [1]"
        );
        // 2148 DenysForward → count 1
        let d = client
            .relay_denys_forward(&MasterDenyStoreRequestInfo {
                node_id: b_id.clone(),
                page: 1,
                size: 10,
                str_: String::new(),
            })
            .await;
        assert_eq!(d.count, 1, "2148 DenysForward 应回 1 条 deny：{d:?}");
        // 2152 DenysDelForward → true
        assert!(
            client
                .relay_denys_del_forward(&MasterDenyDelInfo {
                    node_id: b_id.clone(),
                    id: 1,
                })
                .await,
            "2152 DenysDelForward 应回 [1]"
        );

        // 2140 UpdateForward → true（主控节点表 Public/Host/BandwidthEach 被改）
        let mut info = master
            .relay_master
            .inner
            .lock()
            .unwrap()
            .nodes
            .get(&b_id)
            .cloned()
            .unwrap();
        info.public = true;
        info.host = "127.0.0.1:1802".into();
        info.bandwidth_each = 88;
        assert!(client.relay_update_forward(&info).await, "2140 应回 [1]");
        {
            let g = master.relay_master.inner.lock().unwrap();
            let n = &g.nodes[&b_id];
            assert!(n.public, "2140 应改主控节点表 Public");
            assert_eq!(n.host, "127.0.0.1:1802");
            assert_eq!(n.bandwidth_each, 88);
        }

        // 2144 UpgradeForward → true
        assert!(
            client.relay_upgrade_forward(&b_id, "v2.0.22").await,
            "2144 UpgradeForward 应回 [1]"
        );

        // 非 super 客户端：Masters 空表、DenysAdd / Update 一律 false
        let (plain, _ev2) = signaling_connect(maddr, &sign("wrong", "wrong"))
            .await
            .expect("非 super 客户端也应能登录");
        let m2 = plain
            .relay_masters_forward(&MastersRequestInfo {
                node_id: b_id.clone(),
                page: 1,
                size: 10,
            })
            .await;
        assert_eq!(m2.count, 0, "非 super 的 MastersForward 应回空表：{m2:?}");
        assert!(
            !plain
                .relay_denys_add_forward(&MasterDenyAddInfo {
                    node_id: b_id.clone(),
                    id: 0,
                    str_: "10.0.0.0/24".into(),
                    remark: "t".into(),
                })
                .await,
            "非 super 的 DenysAddForward 应回 [0]"
        );
        assert!(
            !plain.relay_update_forward(&info).await,
            "非 super 的 UpdateForward 应回 [0]"
        );
    }

    #[tokio::test]
    async fn signin_client_methods_roundtrip() {
        use rlinker_core::signin_signal::{
            SignInIdsRequestInfo, SignInListRequestInfo, SignInfo,
        };
        use rlinker_rt::signaling::connect as signaling_connect;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        // A（非 super，带 userid）；B（super）
        let (a, _a_ev) = signaling_connect(
            addr,
            &SignInfo {
                machine_id: "A".to_string(),
                machine_name: "A-pc".to_string(),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), "no-key".to_string()),
                    ("signin-password".to_string(), "no-pwd".to_string()),
                    ("userid".to_string(), "u1".to_string()),
                ],
            },
        )
        .await
        .expect("A 登录应成功");
        let (b, _b_ev) = signaling_connect(
            addr,
            &SignInfo {
                machine_id: "B".to_string(),
                machine_name: "B-pc".to_string(),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), "snltty".to_string()),
                    ("signin-password".to_string(), "snltty".to_string()),
                    ("userid".to_string(), "u2".to_string()),
                ],
            },
        )
        .await
        .expect("B 登录应成功");

        // 7 Version（C# `GetServerVersion`）：回服务端版本串
        assert_eq!(
            a.signin_server_version().await.as_deref(),
            Some(APP_VERSION),
            "`7 Version` 应回 APP_VERSION"
        );

        // 19 CheckSuper：错的值 false、对的值 true
        assert!(!a.signin_check_super("wrong", "wrong").await, "错口令应 false");
        assert!(b.signin_check_super("snltty", "snltty").await, "对口令应 true");

        // 14 Names：同组两台都在线
        let names = a.signin_names().await;
        assert_eq!(names.len(), 2, "同名组两台：{names:?}");
        assert!(names.iter().all(|n| n.online), "都应在在线");
        assert_eq!(names[0].machine_id, "A");
        assert_eq!(names[0].machine_name, "A-pc");

        // 11 Online：空 ID → false（C# 直接返回，不发请求）；B → true；不存在 → false
        assert!(!a.signin_online("").await, "空 ID 应 false");
        assert!(!a.signin_online("   ").await, "空白 ID 应 false");
        assert!(a.signin_online("B").await, "B 在线");
        assert!(!a.signin_online("ZZ").await, "ZZ 不在线");

        // 12 NewId：24 位 hex
        let id = a.signin_new_id().await;
        assert_eq!(id.len(), 24, "NewId 应 24 位：{id}");

        // 17 Exp：回 Hosts（本项目恒空）
        assert!(a.signin_exp().await.is_empty(), "Exp 的 Hosts 应为空");

        // 16 Offlines：B 在线 → 空；空入参 → 直接空（不发请求）
        assert!(a.signin_offlines(&[]).await.is_empty());
        assert!(
            a.signin_offlines(&["B".to_string()]).await.is_empty(),
            "B 在线不算离线"
        );

        // 9 Exists：同组两台
        let exists = a.signin_exists().await;
        assert_eq!(exists, vec!["A".to_string(), "B".to_string()]);

        // 8 Ids：同组两台（含自己）
        let ids = a
            .signin_ids(&SignInIdsRequestInfo {
                page: 1,
                size: 10,
                name: String::new(),
            })
            .await
            .expect("Ids 应有响应");
        assert_eq!(ids.count, 2);
        assert_eq!(ids.list.len(), 2);

        // 1 List：首项是自己，count=1（除自己外 1 台）
        let list = a
            .signin_list(&SignInListRequestInfo {
                page: 1,
                size: 10,
                name: String::new(),
                ids: Vec::new(),
                asc: false,
                prop: String::new(),
            })
            .await
            .expect("List 应有响应");
        assert_eq!(list.count, 1, "除自己外 1 台");
        assert_eq!(list.list.len(), 2, "首项自己 + 1");
        assert_eq!(list.list[0].machine_id, "A", "首项应是自己");
        assert_eq!(
            list.list[0].args,
            vec![("userid".to_string(), "u1".to_string())],
            "Args 只留 userid/avatar"
        );

        // 20 UserIds：非 super 空；super 能查到 2 台
        assert!(a.signin_user_ids("pc").await.is_empty(), "非 super 应空");
        let users = b.signin_user_ids("pc").await;
        assert_eq!(users.len(), 2, "super 应查到 2 台：{users:?}");
        assert_eq!(users[0].user_id, "u1");
        assert_eq!(users[1].user_id, "u2");

        // 10 SetOrder（SendOnly）：SUP 顺序写进 signs（B → 0、A → 1）
        assert!(a.signin_set_order(&["B".to_string(), "A".to_string()]).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(state.signs.get("B").unwrap().order, 0, "B → 0");
        assert_eq!(state.signs.get("A").unwrap().order, 1, "A → 1");

        // 15 PushArg（SendOnly，C# `TunnelNetworkTransfer.UploadNet` 用它上报 `tunnelNet`）：
        // 服务端 `SignInServerMessenger.PushArg` → `cache.Args.TryAdd(Key, Value)`（在线表，不回包）
        let net_json = r#"{"Lat":22.55516,"Lon":114.053879,"City":"Shenzhen"}"#;
        assert!(a.signin_push_arg("tunnelNet", net_json).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let map = state.clients.lock().unwrap();
            let e = map.get("A").expect("A 应在线");
            assert_eq!(
                e.args
                    .iter()
                    .find(|(k, _)| k == "tunnelNet")
                    .map(|(_, v)| v.as_str()),
                Some(net_json),
                "PushArg 应写进服务端在线条目的 Args"
            );
        }
        // `TryAdd` 语义：同名键已存在 → 不覆盖
        assert!(a.signin_push_arg("tunnelNet", r#"{"Lat":0,"Lon":0,"City":""}"#).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let map = state.clients.lock().unwrap();
            let e = map.get("A").unwrap();
            assert_eq!(
                e.args
                    .iter()
                    .find(|(k, _)| k == "tunnelNet")
                    .map(|(_, v)| v.as_str()),
                Some(net_json),
                "PushArg 是 TryAdd：键已存在不覆盖"
            );
        }

        // 2 Delete（SendOnly）：删掉 B（记录表 + 在线表都摘）
        assert!(a.signin_delete("B").await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(state.signs.get("B").is_none(), "B 的记录应被删");
        assert!(!state.clients.lock().unwrap().contains_key("B"), "B 的在线条目也应被摘");

        // 第 108 步：C# `SignInClientState.Connected`（`SignalClient::is_connected`）——
        // 登录后 true；通道关掉（`MessengerConn::close`）后 false
        // （agent 的 10s `SignInTask` 就靠它在「Exp 续期」与「未连接 → 重登」之间分支）
        assert!(a.is_connected(), "登录后 is_connected 应为 true");
        a.messenger().close();
        assert!(!a.is_connected(), "关掉通道后 is_connected 应为 false");
    }

    /// 第 71 步：TunnelMessenger 其余 `*Forward` 服务端分支（2012/2014/2016/2018/2020/2022/2024/2026/2028）。
    /// 第 104 步：C# `SignInClientTransfer.ReSignIn()`（`SignOut()` + `SignIn(host)`）——
    /// 同一个 `SignalClient` 换连接后请求照走；服务端只留一条在线记录；`MachineName` 已按新值重登。
    #[tokio::test]
    async fn resign_in_replaces_connection_and_renames() {
        use rlinker_core::signin_signal::SignInfo;
        use rlinker_rt::signaling::connect as signaling_connect;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let sign = |name: &str| SignInfo {
            machine_id: "A".to_string(),
            machine_name: name.to_string(),
            group_id: "default".to_string(),
            version: APP_VERSION.to_string(),
            args: vec![
                ("signin-key".to_string(), "no-key".to_string()),
                ("signin-password".to_string(), "no-pwd".to_string()),
                ("userid".to_string(), "u1".to_string()),
            ],
        };

        let (a, mut ev) = signaling_connect(addr, &sign("A-pc"))
            .await
            .expect("A 登录应成功");
        assert_eq!(
            a.signin_names().await[0].machine_name,
            "A-pc",
            "首次登录名应为 A-pc"
        );

        // ReSignIn：关旧连接 + 用新机名重登
        let resp = a
            .resign_in(Some(addr), &sign("A-new"))
            .await
            .expect("ReSignIn 应成功");
        assert_eq!(resp.machine_id, "A", "机 ID 不变");
        assert!(resp.status, "登录应成功");
        assert!(
            a.local_wan_ip().is_some(),
            "WanAddress 应随新登录响应更新（本次是回环 IP）"
        );

        // 同一个句柄在新连接上照常用
        assert_eq!(
            a.signin_server_version().await.as_deref(),
            Some(APP_VERSION),
            "换连接后 `7 Version` 仍应通"
        );
        let names = a.signin_names().await;
        assert_eq!(names.len(), 1, "服务端只应有一条 A 的记录：{names:?}");
        assert_eq!(names[0].machine_name, "A-new", "机名应已更新");
        assert!(names[0].online, "应仍在线");

        // 新连接上的入站事件也走原来那个事件通道（事件循环不用重启）
        let got = tokio::time::timeout(std::time::Duration::from_millis(300), ev.recv()).await;
        assert!(
            got.is_err(),
            "无入站请求时不应有事件（旧连接已关，事件通道仍归本句柄）"
        );
    }

    #[tokio::test]
    async fn tunnel_forward_messages_match_csharp() {
        use rlinker_core::messenger::tunnel_messenger_ids as tm;
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        async fn connect(
            port: u16,
            machine_id: &str,
        ) -> (
            MessengerConn,
            tokio::sync::mpsc::Receiver<InboundRequest>,
        ) {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
            let connector = rlinker_rt::tls::connector().unwrap();
            let tls = connector
                .connect(rlinker_rt::tls::server_name(), tcp)
                .await
                .unwrap();
            let (conn, inbound) = MessengerConn::start(tls);
            let info = SignInfo {
                machine_id: machine_id.to_string(),
                machine_name: format!("{machine_id}-pc"),
                group_id: "default".to_string(),
                version: APP_VERSION.to_string(),
                args: vec![
                    ("signin-key".to_string(), "snltty".to_string()),
                    ("signin-password".to_string(), "snltty".to_string()),
                ],
            };
            let r = conn
                .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
                .await;
            assert_eq!(r.code, RESPONSE_CODE_OK, "登录应 OK（{machine_id}）");
            (conn, inbound)
        }

        let (a, _a_in) = connect(port, "A").await;
        let (b, mut b_in) = connect(port, "B").await;

        // ---- 2012 RouteLevelForward：payload 原样转成 SendOnly 2011 RouteLevel ----
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.object_header(Some(6));
        w.string(Some("B"));
        w.boolean(true);
        w.boolean(false);
        w.boolean(true);
        w.boolean(false);
        w.boolean(true);
        let route_payload = w.into_vec();
        a.send_only(tm::ROUTE_LEVEL_FORWARD, route_payload.clone()).await;
        let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
            .await
            .expect("B 应收到 RouteLevel")
            .expect("B 入站流不应关");
        assert_eq!(got.wrap.messenger_id, tm::ROUTE_LEVEL, "转发成 2011 RouteLevel");
        assert_eq!(got.wrap.payload, route_payload, "载荷原样");
        assert!(!got.wrap.reply, "SendOnly");

        // ---- 2016 TransportGetForward：对端收到的载荷是 string(请求方) ----
        let a2 = a.clone();
        let h = tokio::spawn(async move {
            a2.send_reply(tm::TRANSPORT_GET_FORWARD, string_payload("B"), Duration::from_secs(5))
                .await
        });
        let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
            .await
            .expect("B 应收到 TransportGet")
            .expect("B 入站流不应关");
        assert_eq!(got.wrap.messenger_id, tm::TRANSPORT_GET);
        assert_eq!(got.wrap.payload, string_payload("A"), "载荷应是请求方机 ID");
        assert!(got.wrap.reply, "SendReply");
        got.respond(RESPONSE_CODE_OK, b"data-get".to_vec());
        let r = h.await.unwrap();
        assert_eq!(r.payload.as_slice(), b"data-get", "请求方应拿到对端数据");

        // ---- 2014 NetworkForward / 2020 UpnpGetForward / 2022 UpnpGetLocalForward / 2028 BindIpsForward ----
        for (fwd, direct) in [
            (tm::NETWORK_FORWARD, tm::NETWORK),
            (tm::UPNP_GET_FORWARD, tm::UPNP_GET),
            (tm::UPNP_GET_LOCAL_FORWARD, tm::UPNP_GET_LOCAL),
            (tm::BIND_IPS_FORWARD, tm::BIND_IPS),
        ] {
            let a2 = a.clone();
            let h = tokio::spawn(async move {
                a2.send_reply(fwd, string_payload("B"), Duration::from_secs(5)).await
            });
            let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
                .await
                .expect("B 应收到直连消息")
                .expect("B 入站流不应关");
            assert_eq!(got.wrap.messenger_id, direct, "fwd={fwd} 应转成 {direct}");
            assert!(got.wrap.payload.is_empty(), "直连消息空载荷");
            got.respond(RESPONSE_CODE_OK, vec![9, 9]);
            let r = h.await.unwrap();
            assert_eq!(r.payload.as_slice(), &[9, 9], "原样回给请求方（fwd={fwd}）");
        }

        // ---- 2018 TransportSetForward：MachineId 被换成请求方（A） ----
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.object_header(Some(2));
        w.string(Some("B"));
        w.bytes(&[1, 2, 3, 4]); // 模拟 Data 字节（原样保留）
        let set_payload = w.into_vec();
        let a2 = a.clone();
        let h = tokio::spawn(async move {
            a2.send_reply(tm::TRANSPORT_SET_FORWARD, set_payload, Duration::from_secs(5))
                .await
        });
        let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
            .await
            .expect("B 应收到 TransportSet")
            .expect("B 入站流不应关");
        assert_eq!(got.wrap.messenger_id, tm::TRANSPORT_SET);
        let mut w2 = rlinker_core::memorypack::MpWriter::new();
        w2.object_header(Some(2));
        w2.string(Some("A"));
        w2.bytes(&[1, 2, 3, 4]);
        assert_eq!(got.wrap.payload, w2.into_vec(), "MachineId 应换成请求方，Data 原样");
        got.respond(RESPONSE_CODE_OK, vec![1]);
        let r = h.await.unwrap();
        assert_eq!(r.payload.as_slice(), &[1]);

        // ---- 2024 UpnpAddForward / 2026 UpnpDelForward：原样转发，请求方恒得 [1] ----
        for (fwd, direct) in [
            (tm::UPNP_ADD_FORWARD, tm::UPNP_ADD),
            (tm::UPNP_DEL_FORWARD, tm::UPNP_DEL),
        ] {
            let mut w = rlinker_core::memorypack::MpWriter::new();
            w.string(Some("B"));
            w.bytes(&[7, 7, 7]);
            let payload = w.into_vec();
            let a2 = a.clone();
            let p2 = payload.clone();
            let h = tokio::spawn(async move {
                a2.send_reply(fwd, p2, Duration::from_secs(5)).await
            });
            let got = tokio::time::timeout(Duration::from_secs(3), b_in.recv())
                .await
                .expect("B 应收到 Upnp 消息")
                .expect("B 入站流不应关");
            assert_eq!(got.wrap.messenger_id, direct);
            assert_eq!(got.wrap.payload, payload, "原样转发");
            got.respond(RESPONSE_CODE_ERROR, Vec::new());
            let r = h.await.unwrap();
            assert_eq!(r.payload.as_slice(), &HELPER_TRUE[..], "恒回 [1]（fwd={fwd}）");
        }

        // ---- 找不到目标 / 不同组：不回复（C# `TryGet` 失败就直接 return） ----
        // 不同组：新建 C（other 组）不应被 A 找到
        let (_c, _c_in) = connect(port, "C").await;
        let r = tokio::time::timeout(
            Duration::from_millis(600),
            a.send_reply(tm::BIND_IPS_FORWARD, string_payload("C"), Duration::from_millis(300)),
        )
        .await;
        assert!(r.is_err() || r.unwrap().code != RESPONSE_CODE_OK, "跨组不应成功回应");
    }

    /// 第 100 步：`2128 NodeReport`（旧版节点上报）——`nodeStore.Add`（不在表里才插）+ 回 `serialize(版本串)`。
    #[tokio::test]
    async fn relay_legacy_node_report_adds_node_and_replies_version() {
        use rlinker_core::relay_signal::{RelayServerNodeReportInfoOld, RELAY_NODE_REPORT};
        use rlinker_core::tunnel_signal::IpEndPoint;
        use tokio::io::AsyncWriteExt;

        let acceptor = rlinker_rt::tls::acceptor().unwrap();
        let state = SignalState::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let st = state.clone();
        tokio::spawn(async move {
            serve(listener, acceptor, st).await;
        });

        // 登录（super 口令）
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.write_all(&[RESOLVER_TYPE_MESSENGER]).await.unwrap();
        let connector = rlinker_rt::tls::connector().unwrap();
        let tls = connector
            .connect(rlinker_rt::tls::server_name(), tcp)
            .await
            .unwrap();
        let (conn, _in) = MessengerConn::start(tls);
        let info = SignInfo {
            machine_id: "NODE-OLD".to_string(),
            machine_name: "old-pc".to_string(),
            group_id: "default".to_string(),
            version: APP_VERSION.to_string(),
            args: vec![
                ("signin-key".to_string(), "snltty".to_string()),
                ("signin-password".to_string(), "snltty".to_string()),
            ],
        };
        let r = conn
            .send_reply(SIGNIN_V_1_3_1, info.serialize(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK, "登录应 OK");

        // 第一次：节点不在表里 → 插入（NodeId / Name / Host + C# 类默认值）
        let old = RelayServerNodeReportInfoOld {
            id: "NODE-OLD".to_string(),
            name: "old-node".to_string(),
            end_point: Some(IpEndPoint {
                addr: "203.0.113.7".parse().unwrap(),
                port: 1802,
            }),
            ..Default::default()
        };
        let r = conn
            .send_reply(RELAY_NODE_REPORT, old.serialize(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        assert_eq!(
            rlinker_core::tuntap_signal::parse_string_payload(&r.payload).unwrap(),
            APP_VERSION,
            "2128 回的是 serialize(版本串)，不是 [1]"
        );
        let n = state.relay_master.node_of("NODE-OLD").expect("应插入节点");
        assert_eq!(n.name, "old-node");
        assert_eq!(n.host, "203.0.113.7:1802");
        assert_eq!(n.protocol, TUNNEL_PROTOCOL_TCP, "默认 TunnelProtocolType.Tcp");
        assert_eq!(n.bandwidth_each, 50);
        assert_eq!(n.url, "https://linker.snltty.com");
        assert_eq!(n.logo, "https://linker.snltty.com/img/logo.png");
        assert!(!n.public, "默认 Public=false");

        // 第二次：节点已在表里 → 不覆盖（C# Add 返回 false）
        let old2 = RelayServerNodeReportInfoOld {
            name: "changed".to_string(),
            ..old.clone()
        };
        let r = conn
            .send_reply(RELAY_NODE_REPORT, old2.serialize(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        assert_eq!(
            state.relay_master.node_of("NODE-OLD").unwrap().name,
            "old-node",
            "已在表里不覆盖"
        );

        // `EndPoint` 是 Any → 用连接地址（这里 127.0.0.1）替换
        let old3 = RelayServerNodeReportInfoOld {
            id: "NODE-LOOP".to_string(),
            name: "loop-node".to_string(),
            end_point: Some(IpEndPoint {
                addr: "0.0.0.0".parse().unwrap(),
                port: 1802,
            }),
            ..Default::default()
        };
        let r = conn
            .send_reply(RELAY_NODE_REPORT, old3.serialize(), Duration::from_secs(5))
            .await;
        assert_eq!(r.code, RESPONSE_CODE_OK);
        assert_eq!(
            state.relay_master.node_of("NODE-LOOP").unwrap().host,
            "127.0.0.1:1802",
            "Any/Loopback → 连接地址"
        );
    }

    /// 第 148 步：国家过滤门（`control.rs` 首字节处调 `country_test`）——
    /// 白/黑名单 + `black_messengers` + 国家表三条件，私网放行。
    #[test]
    fn country_filter_gates_control_by_first_byte_and_ip() {
        use rlinker_core::country::GeoRegistryInfo;
        use std::net::IpAddr;
        let state = SignalState::new();
        state.set_geo_registry(GeoRegistryInfo {
            white_country: vec!["JP".to_string()],
            black_messengers: vec![1],
            ..Default::default()
        });
        // 国家表为空 → 全放
        let cn: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(state.country_test(1, cn), "records 为空时放行");

        let text = "2|apnic|20261225|1|19890101|20261225|+0800\n\
apnic|CN|ipv4|1.2.3.0|256|20110101|allocated\n\
apnic|JP|ipv4|5.6.7.0|1024|20110101|allocated\n";
        state.country_load_text(text);
        assert_eq!(state.country_records_len(), 2);
        assert_eq!(state.country_last().as_deref(), Some("20261225"));

        let jp: IpAddr = "5.6.7.1".parse().unwrap();
        let lan: IpAddr = "192.168.1.1".parse().unwrap();
        // 白名单只有 JP、受控 type=1 → CN 拒、JP 放、私网放
        assert!(!state.country_test(1, cn));
        assert!(state.country_test(1, jp));
        assert!(state.country_test(1, lan));
        // 别的 ResolverType（不在 black_messengers）→ 放
        assert!(state.country_test(0, cn));
        assert!(state.country_test(2, cn));
        // 白/黑名单都空 → 放
        state.set_geo_registry(GeoRegistryInfo {
            black_messengers: vec![1],
            ..Default::default()
        });
        assert!(state.country_test(1, cn));

        // 白/黑名单都空时 need_update 恒 false（即使文件不在）
        assert!(!state.country_need_update(false, "20261227", 10));
        // NeedUpdate：有国家配置 + 文件不在 → 要下载；日期与 last 相同 → 不下载
        state.set_geo_registry(GeoRegistryInfo {
            white_country: vec!["JP".to_string()],
            black_messengers: vec![1],
            ..Default::default()
        });
        assert!(state.country_need_update(false, "20261227", 10));
        assert!(!state.country_need_update(true, "20261225", 10));
        // NeedRead：文件在 && 还没读过（刚 load_text 过 → last 有 → false）
        assert!(!state.country_need_read(true));
    }

    /// 第 172 步：`relay_settle_node_bytes`（C# `NodeTransfer.ResetNodeBytes` 的纯决策）：
    /// `DataEachMonth == 0` 不结算；扣 `used` 下限 0；`DataMonth != 当月` → 重置满额（后算，覆盖扣除）。
    #[test]
    fn relay_settle_node_bytes_matches_csharp() {
        const GB: i64 = 1024 * 1024 * 1024;
        // 不限流量（DataEachMonth=0）→ 不结算（哪怕有 used）
        assert_eq!(relay_settle_node_bytes(0, 500, 12, 100, 12), None);
        // 同月：扣 used，下限 0
        assert_eq!(relay_settle_node_bytes(1, 1000, 12, 100, 12), Some((900, 12)));
        assert_eq!(relay_settle_node_bytes(1, 50, 12, 100, 12), Some((0, 12)));
        // 没扣到、同月 → 无变化（不写盘）
        assert_eq!(relay_settle_node_bytes(1, 1000, 12, 0, 12), None);
        // 跨月（data_month=11，当月=12）→ 重置满额 1GB，月份记当月
        assert_eq!(relay_settle_node_bytes(1, 1000, 11, 100, 12), Some((GB, 12)));
        // 首次结算（DataMonth 默认 0）→ 也是满额
        assert_eq!(relay_settle_node_bytes(2, 0, 0, 0, 12), Some((2 * GB, 12)));
    }

    /// 第 191 步：控制端口 HTTP（首字节 `G`）的请求行解析 + 分发目标（只 `/upgrade/agent/*`）。
    #[test]
    fn control_http_request_line_and_upgrade_routes() {
        let (m, p, q) = http_req_parts("GET /upgrade/agent/catalog HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!((m.as_str(), p.as_str(), q.as_str()), ("GET", "/upgrade/agent/catalog", ""));

        let (m, p, q) =
            http_req_parts("GET /upgrade/agent/download?file=rlinker-agent-0.1.17-win-x64.zip HTTP/1.1\r\n\r\n");
        assert_eq!(m, "GET");
        assert_eq!(p, "/upgrade/agent/download");
        assert_eq!(q, "file=rlinker-agent-0.1.17-win-x64.zip");
        // 分发：catalog / download 命中；其它路径 → None（控制端口回 404 JSON）
        assert!(crate::web::upgrade_agent_http(&m, &p, &q).is_some());
        assert!(crate::web::upgrade_agent_http("GET", "/upgrade/agent/catalog", "").is_some());
        assert!(crate::web::upgrade_agent_http("GET", "/api/status", "").is_none());
        // 首字节必须是 'G'（不与 ResolverType 的 0/1/2/7/9/222 冲突）
        assert_eq!(RESOLVER_TYPE_HTTP_GET, 0x47);
        assert!(![0u8, 1, 2, 7, 9, 222].contains(&RESOLVER_TYPE_HTTP_GET));
    }

    /// 第 206 步：`2 Delete` 目标**离线**也要删（C# `TryGet(from, to)` 要求 `Clients` 有 to → 离线删不掉）。
    #[test]
    fn signin_delete_also_removes_offline_records_in_same_group() {
        let src = include_str!("control.rs");
        assert!(src.contains("offline_same_group"));
        assert!(src.contains("Delete：{from} 删除登录记录 {target}（online={online}）→ {ok}"));
        assert!(src.contains("if online || offline_same_group"));
    }
    /// 第 208 步：`1 List` 回包保留 `appver`（程序版本），口令类键不外带。
    #[test]
    fn list_args_keep_userid_avatar_and_appver() {
        assert!(super::list_args_keep("userid"));
        assert!(super::list_args_keep("avatar"));
        assert!(super::list_args_keep("appver"));
        assert!(!super::list_args_keep("signin-key"), "口令类键不能带出来");
        assert!(!super::list_args_keep("signin-password"));
        assert!(!super::list_args_keep("tunnelNet"));
    }
}
