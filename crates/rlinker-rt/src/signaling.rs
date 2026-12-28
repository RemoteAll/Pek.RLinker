//! 信令客户端：C# 对齐的 messenger 通道（TLS）。
//!
//! **messenger 通道（对齐 C# `MessengerResolver` / `TunnelClientMessenger` / `SignInClientTransfer`）**：
//! TCP 连接 → 发 1 字节 `ResolverType.Messenger`(1) → TLS（不校链，见 `crate::tls`）→ `[u32 len][body]` 帧：
//! - 登录：`SignIn_V_1_3_1`(13)，`Reply=true`，payload = MemoryPack(`SignInfo`)；
//! - 打洞信令（客户端→服务端）：`InfoForward`(2002, `SendReply`)、`BeginForward`(2004, `SendReply`→回执 `[1]`)、
//!   `FailForward`(2006, `SendOnly`)、`SuccessForward`(2008, `SendOnly`)；
//! - 打洞信令（服务端→本端）：`Info`(2001, 需回 `TunnelTransportWanPortInfo`)、`Begin`(2003)、`Fail`(2005)、`Success`(2007)。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::decenter_signal::{
    kv_string_bool_payload, name_payload, read_byte_lists_payload, DecenterSyncInfo,
    DECENTER_CHECK, DECENTER_NOTIFY, DECENTER_PULL, DECENTER_PUSH, HELPER_FALSE,
};
use rlinker_core::messenger::{tunnel_messenger_ids, RESPONSE_CODE_ERROR, RESPONSE_CODE_NOT_FOUND, RESPONSE_CODE_OK};
use rlinker_core::model::{TunnelTransportInfo, WanPortInfo};
use rlinker_core::signin_signal::{
    SignInConfigSetNameInfo, SignInIdsRequestInfo, SignInIdsResponseInfo, SignInListRequestInfo,
    SignInListResponseInfo, SignInNamesResponseItemInfo, SignInPushArgInfo, SignInResponseInfo,
    SignInUserIdsResponseItemInfo, SignInfo, parse_signin_names_payload,
    parse_signin_user_ids_payload, SIGNIN_CHECK_SUPER, SIGNIN_DELETE, SIGNIN_EXP,
    SIGNIN_EXISTS, SIGNIN_IDS, SIGNIN_LIST, SIGNIN_NAMES, SIGNIN_NEW_ID, SIGNIN_OFFLINES,
    SIGNIN_ONLINE, SIGNIN_PUSH_ARG, SIGNIN_SET_NAME, SIGNIN_SET_NAME_FORWARD, SIGNIN_SET_ORDER,
    SIGNIN_USERIDS,
    SIGNIN_V_1_3_1, SIGNIN_VERSION,
};
use rlinker_core::reverse_signal::{
    reverse_infos_payload, reverse_messenger_ids as rev, ReverseProxyInfo,
};
// 白名单 3701~3706（第 161 步；C# `WhiteListApiController` → `WhiteListMessengerIds`）
use rlinker_core::white_list as wl;
use rlinker_core::relay_signal::{
    parse_nodes_payload, relay_ask_request, relay_get_cache_request, MasterDenyAddInfo,
    MasterDenyDelInfo, MasterDenyStoreRequestInfo, MasterDenyStoreResponseInfo,
    MastersRequestInfo, MastersResponseInfo, RelayAskResultInfo, RelayCacheInfo,
    RelayServerNodeStoreInfo, RELAY_ASK, RELAY_DENYS_ADD_FORWARD, RELAY_DENYS_DEL_FORWARD,
    RELAY_DENYS_FORWARD, RELAY_EXIT_FORWARD, RELAY_GET_CACHE, RELAY_IMPORT, RELAY_MASTERS_FORWARD,
    RELAY_NODES, RELAY_REMOVE, RELAY_SHARE_FORWARD, RELAY_UPDATE_FORWARD, RELAY_UPGRADE_FORWARD,
};
use rlinker_core::updater_signal::{
    updater_messenger_ids as upd, UpdaterClientInfo, UpdaterClientInfo170, UpdaterConfirmInfo,
    UpdaterConfirmServerInfo, UpdaterInfo, UpdaterInfo170,
};
use rlinker_core::tuntap_signal::{
    guid_payload, kv_string_guid_payload, parse_guid_payload, parse_routes_payload,
    parse_string_payload, string_payload, ForwardTestWrapInfo, LeaseInfo, TuntapInfo, TT_ID,
    TT_ID_FORWARD,
    TT_LEASE_ADD_NETWORK, TT_LEASE_CHANGE, TT_LEASE_CHANGE_FORWARD, TT_LEASE_EXP,
    TT_LEASE_GET_NETWORK, TT_LEASE_IP, TT_ROUTES, TT_ROUTES_FORWARD, TT_RUN, TT_RUN_FORWARD,
    TT_SET_ID, TT_SET_ID_FORWARD, TT_STOP, TT_STOP_FORWARD, TT_SUBSCRIBE_FORWARD_TEST,
    TT_SUBSCRIBE_FORWARD_TEST_FORWARD, TT_UPDATE, TT_UPDATE_FORWARD,
};
use rlinker_core::socks5_signal::{self as s5, Socks5Info};
use rlinker_core::action_signal as act;
use rlinker_core::flow_signal as fl;
use rlinker_core::firewall_signal::{
    self as fw, FirewallAddForwardInfo, FirewallListInfo, FirewallRemoveForwardInfo,
    FirewallSearchForwardInfo, FirewallSearchInfo, FirewallStateForwardInfo,
};
use rlinker_core::forward_signal::{
    self as fd, forward_test_dict_payload, parse_forward_list, parse_forward_test_dict,
    ForwardAddForwardInfo, ForwardItemInfo, ForwardRemoveForwardInfo, ForwardTestInfo,
};
use rlinker_core::wakeup_signal::{
    self as wu, parse_wakeup_list, WakeupInfo, WakeupSearchInfo,
    WakeupSearchForwardInfo, WakeupAddForwardInfo, WakeupRemoveForwardInfo, WakeupSendInfo,
    WakeupSendForwardInfo,
};
use rlinker_core::plan_signal::{
    self as pl, parse_plan_list, PlanAddInfo, PlanGetInfo, PlanInfo,
    PlanRemoveInfo,
};
use rlinker_core::access_signal::{
    self as acc, AccessBitsUpdateInfo, AccessUpdateInfo, ApiPasswordUpdateInfo,
};
use rlinker_core::mesh_signal::{
    parse_mesh_nodes_payload, MESH_NODES, MESH_NODES_FORWARD,
};
use rlinker_core::sync_signal::{
    SyncInfo, CONFIG_SYNC, CONFIG_SYNC_184, CONFIG_SYNC_184_FORWARD, CONFIG_SYNC_FORWARD,
};
use rlinker_core::tunnel_signal::{
    kvp_port_del_payload, kvp_port_mapping_payload, parse_ip_strings, PortMappingInfo,
    TunnelLocalNetworkInfo, TunnelSetRouteLevelInfo, TunnelTransportInfo as WireTunnelTransportInfo,
    TunnelTransportItemInfo, TunnelTransportItemSetInfo, TunnelTransportWanPortInfo,
    TunnelWanPortProtocolInfo, HELPER_TRUE,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::messenger_conn::{InboundRequest, MessengerConn};
use crate::reverse_client::ReverseClient;

/// 首字节：C# `ResolverType.Messenger` = 1（服务端 `TcpServer` 据此分流到 TLS messenger）。
const RESOLVER_TYPE_MESSENGER: u8 = 1;
/// 一次信令请求的默认超时（C# `MessengerSender.ValidateTimeout`：<=0 → 15000ms）。
const SIGNAL_TIMEOUT: Duration = Duration::from_millis(15000);

/// 信令事件（C# 对齐的 messenger 事件）。
pub enum SignalEvent {
    /// 对端请求本端公网端点（C# `TunnelMessengerIds.Info`=2001）：算出端口后经 `respond` 回复
    InfoRequest {
        from: String,
        protocol: u8,
        respond: oneshot::Sender<Option<WanPortInfo>>,
    },
    /// 对端开始打洞（C# `Begin`=2003；载荷为发起方视角：`local`=发起方、`remote`=本端）
    Begin { info: TunnelTransportInfo },
    /// 对端通知打洞成功 / 失败（C# `Success`=2007 / `Fail`=2005）
    Success { from: String, info: TunnelTransportInfo },
    Fail { from: String, info: TunnelTransportInfo },
    /// decenter `Notify`（2814）：同组某端的同步数据有变化（C# `DecenterClientMessenger.Notify`）
    DecenterNotify { name: String, data: Vec<u8> },
    /// TuntapMessenger `Run`（2200）：重启虚拟网卡设备（C# `TuntapClientMessenger.Run`）
    TuntapRun,
    /// TuntapMessenger `Stop`（2202）：停止虚拟网卡设备
    TuntapStop,
    /// TuntapMessenger `Update`（2204）：应用下发的 `TuntapInfo` 配置
    TuntapUpdate { info: TuntapInfo },
    /// TuntapMessenger `Routes`（2216）：回自己的 `CidrRoutes`（`Dictionary<string,string>` MemoryPack）
    TuntapRoutes { respond: oneshot::Sender<Vec<u8>> },
    /// TuntapMessenger `ID`（2218）：回自己的 `Guid`
    TuntapId { respond: oneshot::Sender<[u8; 16]> },
    /// TuntapMessenger `SetID`（2220）：设置自己的 `Guid`
    TuntapSetId { guid: [u8; 16] },
    /// TuntapMessenger `SubscribeForwardTest`（2214）：对端请本机跑一遍转发连通测试（C# `TuntapPingTransfer.SubscribeForwardTest`）
    TuntapForwardTest {
        wrap: ForwardTestWrapInfo,
        respond: oneshot::Sender<Vec<u8>>,
    },
    /// TuntapMessenger `LeaseChange`（2211）：同组网段变了，需要重新申请 IP（C# `tuntapConfigTransfer.RefreshIP()`）
    LeaseChange,
    /// Updater `Confirm`（2604）：让我升级到该版本（C# `UpdaterClientMessenger.Confirm` → `updaterTransfer.Confirm`）
    UpdaterConfirm { info: UpdaterConfirmInfo },
    /// Updater `Update`（2602）：同组某端的更新状态（C# `UpdaterClientMessenger.Update`）
    UpdaterUpdate { info: UpdaterInfo },
    /// Updater `Update170`（2616）：同组某端的更新状态（C# `UpdaterClientMessenger.Update170`）
    UpdaterUpdate170 { info: UpdaterInfo170 },
    /// Updater `Exit`（2606）：重启本机（C# `UpdaterClientMessenger.Exit` → `Helper.AppExit(1)`）
    UpdaterExit,
    /// Updater `Subscribe`（2610）：`machine_id` 那台机订阅我的更新状态（C# `UpdaterClientMessenger.Subscribe`）
    UpdaterSubscribe { machine_id: String },
    /// Updater `Check`（2612）：马上查一次服务端更新（C# `UpdaterClientMessenger.Check`）
    UpdaterCheck,
    /// TunnelMessenger 直连**通知**（`2011 RouteLevel` / `2023 UpnpAdd` / `2025 UpnpDel`，
    /// 服务端 `SendOnly` 或对端不等回包）：`id` = 直连消息号，`payload` = 原始载荷，不回包。
    TunnelDirectNotify { id: u16, payload: Vec<u8> },
    /// TunnelMessenger 直连**请求**（`2013 Network` / `2015 TransportGet` / `2017 TransportSet` /
    /// `2019 UpnpGet` / `2021 UpnpGetLocal` / `2028 BindIps`）：上层算好后通过 `respond` 给 `Some(payload)`（→ OK）
    /// 或 `None`（→ ERROR 空载荷）。
    TunnelDirectRequest {
        id: u16,
        payload: Vec<u8>,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// ConfigMessenger `Sync`(2507) / `Sync184`(2509)：同组某端把配置数据同步过来
    /// （C# `SyncClientMessenger.Sync/Sync184` → `SyncTreansfer.Sync(info)` → `ISync.SetData`）。
    ConfigSync { info: SyncInfo },
    /// MeshMessenger `Nodes`(3107)：同组某端问本机的 mesh 节点历史（应答 = `List<string>`）
    MeshNodes {
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// AccessMessenger `SetApiPassword`(3007)：同组某端下发 API 口令（C# `apiStore.SetApiPassword` + `apiServer.SetPassword`）
    SetApiPassword { password: String },
    /// AccessMessenger `AccessStrUpdate`(3009)：同组某端下发权限位图（C# `accessStore.SetAccess`）
    AccessBitsUpdate { info: AccessBitsUpdateInfo },
    /// ActionMessenger `Get`（3601）：回静态验证参数（`string` 载荷）
    ActionGet { respond: oneshot::Sender<Option<Vec<u8>>> },
    /// ActionMessenger `Set`（3603）：写静态验证参数（C# `Set` 不回包）
    ActionSet { arg: String },
    /// FirewallMessenger 的「要回包」消息（`3301 Get`）
    FirewallRequest {
        id: u16,
        payload: Vec<u8>,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// FirewallMessenger 的「不回包」消息（`3303 Add` / `3305 Remove` / `3307 State`）
    FirewallNotify { id: u16, payload: Vec<u8> },
    /// FlowMessenger 的「要回包」直连消息（客户端侧 7 个：`2701 List` / `2702 Messenger` /
    /// `2704 Reverse` / `2707 Stopwatch` / `2709 Forward` / `2715 Socks5` / `2719 Tunnel`）
    FlowRequest {
        id: u16,
        payload: Vec<u8>,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// ForwardMessenger 的「要回包」直连消息（`2404 Get` / `2409 Test`）
    ForwardRequest {
        id: u16,
        payload: Vec<u8>,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// ForwardMessenger 的「不回包」直连消息（`2405 Add` / `2407 Remove` / `2411 SubTest`）
    ForwardNotify { id: u16, payload: Vec<u8> },
    /// WakeupMessenger 的「要回包」直连消息（`3401 Get` / `3409 Coms` / `3411 Hids`）
    WakeupRequest {
        id: u16,
        payload: Vec<u8>,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// WakeupMessenger 的「不回包」直连消息（`3403 Add` / `3405 Remove` / `3407 Send`）
    WakeupNotify { id: u16, payload: Vec<u8> },
    /// PlanMessenger `Get`(3205)：同组某端要本机某个分类的计划任务（应答 = `List<PlanInfo>`）
    PlanGet {
        info: PlanGetInfo,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// PlanMessenger `Add`(3201)：同组某端给本机加一条计划任务（应答 `[1]`）
    PlanAdd {
        info: PlanAddInfo,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// PlanMessenger `Remove`(3203)：同组某端删本机一条计划任务（应答 `[1]`）
    PlanRemove {
        info: PlanRemoveInfo,
        respond: oneshot::Sender<Option<Vec<u8>>>,
    },
    /// Socks5Messenger `Run`(2900) / `Stop`(2902)：同组某端让本机启/停 SOCKS5 监听（C# `Socks5Transfer.Retstart/Stop`）
    Socks5Run,
    Socks5Stop,
    /// Socks5Messenger `Update`(2904)：下发 `Socks5Info`（C# `Socks5Transfer.UpdateConfig`）
    Socks5Update { info: Socks5Info },
    /// C# `SignInClientMessenger.Name`（客户端收 `3 SetName`）：改本机名/头像后 `ReSignIn()`
    SignInSetName(rlinker_core::signin_signal::SignInConfigSetNameInfo),
}

/// 信令客户端句柄（内部状态全在 `Arc` 里：`ReSignIn` 换连接后**所有旧 clone 一起走新连接**）。
#[derive(Clone)]
pub struct SignalClient {
    /// C# 对齐的 messenger 通道（TLS）；内部写通道可替换（见 `resign_in`）
    messenger: MessengerConn,
    /// Reverse（内网穿透）客户端侧状态（C# `ReverseClientStore`：`2306/2307/2309/2311/2313/2315/2352`）
    reverse: ReverseClient,
    /// C# `SignInClientState.WanAddress`（登录响应 `IP`：服务端观测到的本端公网端点取其 IP；
    /// `ReSignIn` 后随新响应更新）
    local_wan: Arc<std::sync::Mutex<Option<IpAddr>>>,
    /// 登录事件通道（`ReSignIn` 换连接时复用同一个 → 上层事件循环不必重启）
    ev_tx: mpsc::Sender<SignalEvent>,
    /// 当前登录的服务器地址（C# `SignInClientState.Connection.Address`；`ReSignIn(None)` 用它）
    server: Arc<std::sync::Mutex<SocketAddr>>,
}

impl SignalClient {
    /// C# `SignInClientState.WanAddress`（本项目只留 IP，端口不用）。
    pub fn local_wan_ip(&self) -> Option<IpAddr> {
        *self.local_wan.lock().unwrap()
    }

    /// Reverse 客户端状态（`/api/reverse/*` 与入站消息共用）。
    pub fn reverse(&self) -> ReverseClient {
        self.reverse.clone()
    }

    /// messenger 通道句柄（`ReverseClient::start/stop` 等要发请求给它）。
    pub fn messenger(&self) -> MessengerConn {
        self.messenger.clone()
    }

    /// C# `SignInClientState.Connected`（`Connection != null && Connection.Connected`）：
    /// messenger 通道是否还活着 —— agent 的 10s `SignInTask` 用它决定「`Exp` 续期」还是「重登」。
    pub fn is_connected(&self) -> bool {
        !self.messenger.is_closed()
    }

    /// 请求对端公网端点信息（C# `TunnelMessengerIds.InfoForward`=2002；`protocol` 为端口协议位：1=TCP,2=UDP）。
    pub async fn get_remote_wan_port(&self, to: &str, protocol: u8) -> Option<WanPortInfo> {
        let info = TunnelWanPortProtocolInfo {
            machine_id: to.to_string(),
            protocol_type: protocol,
        };
        let resp = self
            .messenger
            .send_reply(tunnel_messenger_ids::INFO_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "InfoForward 失败：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match TunnelTransportWanPortInfo::deserialize(&resp.payload) {
            Ok(Some(w)) => Some(WanPortInfo::from(&w)),
            Ok(None) => None,
            Err(e) => {
                log::warn!("InfoForward 响应载荷解析失败（对端={to}，{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// 通知对端开始打洞（C# `TunnelMessengerIds.BeginForward`=2004，`SendReply` → 回执 `[1]`）。
    /// 目标机 ID 取自 `info.remote.machine_id`（与 C# 服务端用 `info.Remote.MachineId` 查目标一致）。
    pub async fn send_begin(&self, info: &TunnelTransportInfo) -> bool {
        let wire = WireTunnelTransportInfo::from(info);
        let resp = self
            .messenger
            .send_reply(tunnel_messenger_ids::BEGIN_FORWARD, wire.serialize(), SIGNAL_TIMEOUT)
            .await;
        let ok = resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE;
        if !ok {
            log::warn!(
                "BeginForward 失败：对端={} 响应码={} 载荷={:?}",
                info.remote.machine_id,
                resp.code,
                resp.payload
            );
        }
        ok
    }

    /// 通知对端打洞成功（C# `TunnelMessengerIds.SuccessForward`=2008，`SendOnly`）。
    pub async fn send_success(&self, info: &TunnelTransportInfo) -> bool {
        self.messenger
            .send_only(
                tunnel_messenger_ids::SUCCESS_FORWARD,
                WireTunnelTransportInfo::from(info).serialize(),
            )
            .await
    }

    /// 通知对端打洞失败（C# `TunnelMessengerIds.FailForward`=2006，`SendOnly`）。
    pub async fn send_fail(&self, info: &TunnelTransportInfo) -> bool {
        self.messenger
            .send_only(
                tunnel_messenger_ids::FAIL_FORWARD,
                WireTunnelTransportInfo::from(info).serialize(),
            )
            .await
    }

    // ---- TunnelMessenger 发起侧（9 条 `*Forward`，C# `TunnelApiController`）----

    /// `Socks5MessengerIds.RunForward`（2901，`SendOnly`）：载荷 = `string(目标机 ID)` → 让对端启动 SOCKS5 监听。
    pub async fn socks5_run_forward(&self, to: &str) -> bool {
        self.messenger
            .send_only(s5::SOCKS5_RUN_FORWARD, string_payload(to))
            .await
    }

    /// `Socks5MessengerIds.StopForward`（2903，`SendOnly`）：让对端停掉 SOCKS5 监听。
    pub async fn socks5_stop_forward(&self, to: &str) -> bool {
        self.messenger
            .send_only(s5::SOCKS5_STOP_FORWARD, string_payload(to))
            .await
    }

    /// `Socks5MessengerIds.UpdateForward`（2905，`SendOnly`）：载荷 = `Socks5Info`（`machine_id` = 目标）。
    pub async fn socks5_update_forward(&self, info: &Socks5Info) -> bool {
        self.messenger
            .send_only(s5::SOCKS5_UPDATE_FORWARD, info.serialize())
            .await
    }

    /// `ActionMessengerIds.GetForward`（3602）：载荷 `string(目标)` → 对端回 `string`（静态验证参数）。
    pub async fn action_get_forward(&self, to: &str) -> Option<String> {
        let resp = self
            .messenger
            .send_reply(
                act::ACTION_GET_FORWARD,
                rlinker_core::tuntap_signal::string_payload(to),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("Action GetForward 无数据：对端={to} 响应码={}", resp.code);
            return None;
        }
        rlinker_core::tuntap_signal::parse_string_payload(&resp.payload).ok()
    }

    /// `ActionMessengerIds.SetForward`（3604）：载荷 `KeyValuePair<string,string>`(目标, 参数)。
    /// C# 对端 `Set` 不回包 → 这里基本会超时返回 false（同 C#）。
    pub async fn action_set_forward(&self, to: &str, arg: &str) -> bool {
        let resp = self
            .messenger
            .send_reply(
                act::ACTION_SET_FORWARD,
                rlinker_core::white_list::kv_string_string_payload(to, arg),
                SIGNAL_TIMEOUT,
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `FirewallMessengerIds.GetForward`（3302）→ 对端回 `FirewallListInfo`。
    pub async fn firewall_get_forward(&self, to: &str, search: &FirewallSearchInfo) -> FirewallListInfo {
        let wire = FirewallSearchForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(search.clone())),
        };
        let resp = self
            .messenger
            .send_reply(fw::FIREWALL_GET_FORWARD, wire.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Firewall GetForward 失败：对端={to} 响应码={}", resp.code);
            return FirewallListInfo::default();
        }
        match FirewallListInfo::deserialize(&resp.payload) {
            Ok(Some(v)) => v,
            Ok(None) => FirewallListInfo::default(),
            Err(e) => {
                log::warn!(
                    "Firewall GetForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                FirewallListInfo::default()
            }
        }
    }

    /// `FirewallMessengerIds.AddForward`（3304，`SendOnly`，不回包）。
    pub async fn firewall_add_forward(&self, to: &str, rule: &rlinker_core::firewall_signal::FirewallRuleInfo) -> bool {
        let wire = FirewallAddForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(rule.clone())),
        };
        self.messenger
            .send_only(fw::FIREWALL_ADD_FORWARD, wire.serialize())
            .await
    }

    /// `FirewallMessengerIds.RemoveForward`（3306，`SendOnly`，不回包）。
    pub async fn firewall_remove_forward(&self, to: &str, id: &str) -> bool {
        let wire = FirewallRemoveForwardInfo {
            machine_id: to.to_string(),
            id: id.to_string(),
        };
        self.messenger
            .send_only(fw::FIREWALL_REMOVE_FORWARD, wire.serialize())
            .await
    }

    /// `FirewallMessengerIds.StateForward`（3308，`SendOnly`，不回包）。
    pub async fn firewall_state_forward(&self, to: &str, state: i32) -> bool {
        let wire = FirewallStateForwardInfo {
            machine_id: to.to_string(),
            state,
        };
        self.messenger
            .send_only(fw::FIREWALL_STATE_FORWARD, wire.serialize())
            .await
    }

    // ---- FlowMessenger（2701~2719，C# `FlowMessenger` / `FlowClientMessenger`）----

    /// `SendReply` 一个 flow 消息并返回原始载荷（非 OK 或空 → 空 Vec，由调用方给默认值）。
    async fn flow_reply(&self, id: u16, payload: Vec<u8>, label: &str) -> Vec<u8> {
        let resp = self.messenger.send_reply(id, payload, SIGNAL_TIMEOUT).await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "Flow {label}：响应码={}（{} 字节）",
                resp.code,
                resp.payload.len()
            );
            return Vec::new();
        }
        resp.payload
    }

    /// 挂 messenger flow 统计（C# `MessengerResolverFlow` / `MessengerSenderFlow` → `flow.FlowMessenger`）。
    pub fn set_messenger_flow_stats(
        &self,
        s: std::sync::Arc<rlinker_core::flow_stats::MessengerFlowStats>,
    ) {
        self.messenger.set_flow_stats(s);
    }

    /// `FlowMessengerIds.List`（2701）：`FlowInfo`（本机各 flow 汇总 + Start/Now）。
    pub async fn flow_list(&self) -> fl::FlowInfo {
        let data = self.flow_reply(fl::FLOW_LIST, Vec::new(), "List").await;
        fl::FlowInfo::deserialize(&data).ok().flatten().unwrap_or_default()
    }

    /// `FlowMessengerIds.ListForward`（2710）：让别人 `List`（载荷 = `string(目标机 ID)`）。
    pub async fn flow_list_forward(&self, to: &str) -> fl::FlowInfo {
        let data = self
            .flow_reply(fl::FLOW_LIST_FORWARD, rlinker_core::tuntap_signal::string_payload(to), "ListForward")
            .await;
        fl::FlowInfo::deserialize(&data).ok().flatten().unwrap_or_default()
    }

    /// `FlowMessengerIds.Messenger`（2702）：`Dictionary<ushort, FlowItemInfo>`。
    pub async fn flow_messenger(&self) -> Vec<(u16, fl::FlowItemInfo)> {
        let data = self.flow_reply(fl::FLOW_MESSENGER, Vec::new(), "Messenger").await;
        fl::parse_flow_usize_dict(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.MessengerForward`（2713）。
    pub async fn flow_messenger_forward(&self, to: &str) -> Vec<(u16, fl::FlowItemInfo)> {
        let data = self
            .flow_reply(
                fl::FLOW_MESSENGER_FORWARD,
                rlinker_core::tuntap_signal::string_payload(to),
                "MessengerForward",
            )
            .await;
        fl::parse_flow_usize_dict(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.StopwatchServer`（2706）：服务端 messenger 秒表（`Dictionary<ushort, FlowItemInfo>`）。
    pub async fn flow_stopwatch_server(&self) -> Vec<(u16, fl::FlowItemInfo)> {
        let data = self
            .flow_reply(fl::FLOW_STOPWATCH_SERVER, Vec::new(), "StopwatchServer")
            .await;
        fl::parse_flow_usize_dict(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.Stopwatch`（2707）：本机 messenger 秒表。
    pub async fn flow_stopwatch(&self) -> Vec<(u16, fl::FlowItemInfo)> {
        let data = self.flow_reply(fl::FLOW_STOPWATCH, Vec::new(), "Stopwatch").await;
        fl::parse_flow_usize_dict(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.StopwatchForward`（2708）：让别人 `Stopwatch`。
    pub async fn flow_stopwatch_forward(&self, to: &str) -> Vec<(u16, fl::FlowItemInfo)> {
        let data = self
            .flow_reply(
                fl::FLOW_STOPWATCH_FORWARD,
                rlinker_core::tuntap_signal::string_payload(to),
                "StopwatchForward",
            )
            .await;
        fl::parse_flow_usize_dict(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.Citys`（2705）：`List<FlowReportNetInfo>`（服务端 `flowResolver.GetCitys()`）。
    pub async fn flow_citys(&self) -> Vec<fl::FlowReportNetInfo> {
        let data = self.flow_reply(fl::FLOW_CITYS, Vec::new(), "Citys").await;
        fl::parse_flow_citys(&data).unwrap_or_default()
    }

    /// `FlowMessengerIds.Relay`（2703）：中继流量分页（服务端 `relayFlow.GetFlows(info)`）。
    pub async fn flow_relay(&self, info: &fl::RelayFlowRequestInfo) -> fl::RelayFlowResponseInfo {
        let data = self.flow_reply(fl::FLOW_RELAY, info.serialize(), "Relay").await;
        fl::RelayFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::RelayFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.Reverse`（2704）。
    pub async fn flow_reverse(&self, info: &fl::ReverseFlowRequestInfo) -> fl::ReverseFlowResponseInfo {
        let data = self.flow_reply(fl::FLOW_REVERSE, info.serialize(), "Reverse").await;
        fl::ReverseFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::ReverseFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.ReverseFlowForward`（2711）：让别人 `Reverse`（载荷 = 同一份请求）。
    pub async fn flow_reverse_forward(
        &self,
        to: &str,
        info: &fl::ReverseFlowRequestInfo,
    ) -> fl::ReverseFlowResponseInfo {
        let wire = fl::ReverseFlowRequestInfo {
            machine_id: to.to_string(),
            ..info.clone()
        };
        let data = self
            .flow_reply(fl::FLOW_REVERSE_FLOW_FORWARD, wire.serialize(), "ReverseFlowForward")
            .await;
        fl::ReverseFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::ReverseFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.Forward`（2709）。
    pub async fn flow_forward(&self, info: &fl::ForwardFlowRequestInfo) -> fl::ForwardFlowResponseInfo {
        let data = self.flow_reply(fl::FLOW_FORWARD, info.serialize(), "Forward").await;
        fl::ForwardFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::ForwardFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.ForwardForward`（2712）。
    pub async fn flow_forward_forward(
        &self,
        to: &str,
        info: &fl::ForwardFlowRequestInfo,
    ) -> fl::ForwardFlowResponseInfo {
        let wire = fl::ForwardFlowRequestInfo {
            machine_id: to.to_string(),
            ..info.clone()
        };
        let data = self
            .flow_reply(fl::FLOW_FORWARD_FORWARD, wire.serialize(), "ForwardForward")
            .await;
        fl::ForwardFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::ForwardFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.Socks5`（2715）。
    pub async fn flow_socks5(&self, info: &fl::Socks5FlowRequestInfo) -> fl::Socks5FlowResponseInfo {
        let data = self.flow_reply(fl::FLOW_SOCKS5, info.serialize(), "Socks5").await;
        fl::Socks5FlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::Socks5FlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.Socks5Forward`（2714）。
    pub async fn flow_socks5_forward(
        &self,
        to: &str,
        info: &fl::Socks5FlowRequestInfo,
    ) -> fl::Socks5FlowResponseInfo {
        let wire = fl::Socks5FlowRequestInfo {
            machine_id: to.to_string(),
            ..info.clone()
        };
        let data = self
            .flow_reply(fl::FLOW_SOCKS5_FORWARD, wire.serialize(), "Socks5Forward")
            .await;
        fl::Socks5FlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::Socks5FlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.Tunnel`（2719）。
    pub async fn flow_tunnel(&self, info: &fl::TunnelFlowRequestInfo) -> fl::TunnelFlowResponseInfo {
        let data = self.flow_reply(fl::FLOW_TUNNEL, info.serialize(), "Tunnel").await;
        fl::TunnelFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::TunnelFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `FlowMessengerIds.TunnelForward`（2718）。
    pub async fn flow_tunnel_forward(
        &self,
        to: &str,
        info: &fl::TunnelFlowRequestInfo,
    ) -> fl::TunnelFlowResponseInfo {
        let wire = fl::TunnelFlowRequestInfo {
            machine_id: to.to_string(),
            ..info.clone()
        };
        let data = self
            .flow_reply(fl::FLOW_TUNNEL_FORWARD, wire.serialize(), "TunnelForward")
            .await;
        fl::TunnelFlowResponseInfo::deserialize(&data)
            .ok()
            .flatten()
            .unwrap_or(fl::TunnelFlowResponseInfo {
                page: info.page,
                page_size: info.page_size,
                count: 0,
                data: Vec::new(),
            })
    }

    /// `ForwardMessengerIds.GetForward`（2403）：载荷 `string(目标)` → 对端回 `List<ForwardInfo>`。
    pub async fn forward_get_forward(&self, to: &str) -> Vec<ForwardItemInfo> {
        let resp = self
            .messenger
            .send_reply(fd::FORWARD_GET_FORWARD, string_payload(to), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("Forward GetForward 无数据：对端={to} 响应码={}", resp.code);
            return Vec::new();
        }
        match parse_forward_list(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "Forward GetForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `ForwardMessengerIds.AddForward`（2406，`SendOnly`，不回包）。
    pub async fn forward_add_forward(&self, to: &str, info: &ForwardItemInfo) -> bool {
        let wire = ForwardAddForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(info.clone())),
        };
        self.messenger
            .send_only(fd::FORWARD_ADD_FORWARD, wire.serialize())
            .await
    }

    /// `ForwardMessengerIds.RemoveForward`（2408，`SendOnly`，不回包）。
    pub async fn forward_remove_forward(&self, to: &str, id: i32) -> bool {
        let wire = ForwardRemoveForwardInfo {
            machine_id: to.to_string(),
            id,
        };
        self.messenger
            .send_only(fd::FORWARD_REMOVE_FORWARD, wire.serialize())
            .await
    }

    /// `ForwardMessengerIds.SubTestForward`（2412，`SendOnly`，不回包）。
    pub async fn forward_sub_test_forward(&self, to: &str) -> bool {
        self.messenger
            .send_only(fd::FORWARD_SUB_TEST_FORWARD, string_payload(to))
            .await
    }

    /// `ForwardMessengerIds.TestForward`（2410）：收 `Dictionary<string, List<ForwardTestInfo>>`。
    pub async fn forward_test_forward(
        &self,
        entries: &[(String, Vec<ForwardTestInfo>)],
    ) -> Vec<(String, Vec<ForwardTestInfo>)> {
        let resp = self
            .messenger
            .send_reply(
                fd::FORWARD_TEST_FORWARD,
                forward_test_dict_payload(entries),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("Forward TestForward 无数据：响应码={}", resp.code);
            return Vec::new();
        }
        match parse_forward_test_dict(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "Forward TestForward 响应解析失败（{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `WakeupMessengerIds.GetForward`（3402）    /// `WakeupMessengerIds.GetForward`（3402）：载荷 = `WakeupSearchForwardInfo` → 对端回 `List<WakeupInfo>`。
    pub async fn wakeup_get_forward(&self, to: &str, search: &WakeupSearchInfo) -> Vec<WakeupInfo> {
        let info = WakeupSearchForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(search.clone())),
        };
        let resp = self
            .messenger
            .send_reply(wu::WAKEUP_GET_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("Wakeup GetForward 无数据：对端={to} 响应码={}", resp.code);
            return Vec::new();
        }
        match parse_wakeup_list(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "Wakeup GetForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `WakeupMessengerIds.AddForward`（3404，`SendOnly`，不回包）。
    pub async fn wakeup_add_forward(&self, to: &str, info: &WakeupInfo) -> bool {
        let wire = WakeupAddForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(info.clone())),
        };
        self.messenger
            .send_only(wu::WAKEUP_ADD_FORWARD, wire.serialize())
            .await
    }

    /// `WakeupMessengerIds.RemoveForward`（3406，`SendOnly`，不回包）。
    pub async fn wakeup_remove_forward(&self, to: &str, id: &str) -> bool {
        let wire = WakeupRemoveForwardInfo {
            machine_id: to.to_string(),
            id: id.to_string(),
        };
        self.messenger
            .send_only(wu::WAKEUP_REMOVE_FORWARD, wire.serialize())
            .await
    }

    /// `WakeupMessengerIds.SendForward`（3408，`SendOnly`，不回包）。
    pub async fn wakeup_send_forward(&self, to: &str, info: &WakeupSendInfo) -> bool {
        let wire = WakeupSendForwardInfo {
            machine_id: to.to_string(),
            data: Some(Box::new(info.clone())),
        };
        self.messenger
            .send_only(wu::WAKEUP_SEND_FORWARD, wire.serialize())
            .await
    }

    /// `WakeupMessengerIds.ComsForward`（3410）→ 对端串口名 `List<string>`。
    pub async fn wakeup_coms_forward(&self, to: &str) -> Vec<String> {
        self.wakeup_str_forward(wu::WAKEUP_COMS_FORWARD, "ComsForward", to)
            .await
    }

    /// `WakeupMessengerIds.HidsForward`（3412）→ 对端 HID 设备 ID `List<string>`。
    pub async fn wakeup_hids_forward(&self, to: &str) -> Vec<String> {
        self.wakeup_str_forward(wu::WAKEUP_HIDS_FORWARD, "HidsForward", to)
            .await
    }

    async fn wakeup_str_forward(&self, id: u16, name: &str, to: &str) -> Vec<String> {
        let resp = self
            .messenger
            .send_reply(id, string_payload(to), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("{name} 无数据：对端={to} 响应码={}", resp.code);
            return Vec::new();
        }
        match parse_mesh_nodes_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "{name} 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `PlanMessengerIds.GetForward`（3206，`SendReply`）    /// `PlanMessengerIds.GetForward`（3206，`SendReply`）：载荷 = `PlanGetInfo` → 对端回 `List<PlanInfo>`。
    pub async fn plan_get_forward(&self, to: &str, category: &str) -> Vec<PlanInfo> {
        let info = PlanGetInfo {
            machine_id: to.to_string(),
            category: category.to_string(),
        };
        let resp = self
            .messenger
            .send_reply(pl::PLAN_GET_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("Plan GetForward 无数据：对端={to} 响应码={}", resp.code);
            return Vec::new();
        }
        match parse_plan_list(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "Plan GetForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `PlanMessengerIds.AddForward`（3202，`SendReply`）：载荷 = `PlanAddInfo` → 对端回 `[1]`。
    pub async fn plan_add_forward(&self, to: &str, plan: &PlanInfo) -> bool {
        let info = PlanAddInfo {
            machine_id: to.to_string(),
            plan: Some(Box::new(plan.clone())),
        };
        let resp = self
            .messenger
            .send_reply(pl::PLAN_ADD_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `PlanMessengerIds.RemoveForward`（3204，`SendReply`）：载荷 = `PlanRemoveInfo` → 对端回 `[1]`。
    pub async fn plan_remove_forward(&self, to: &str, plan_id: i32) -> bool {
        let info = PlanRemoveInfo {
            machine_id: to.to_string(),
            plan_id,
        };
        let resp = self
            .messenger
            .send_reply(pl::PLAN_REMOVE_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `AccessMessengerIds.AccessForward`（3004，`SendReply`）：载荷 = `AccessUpdateInfo`
    /// （服务端把 `FromMachineId` 改成请求方）→ 回对端的原始回包（通常是 `[1]`）。
    pub async fn access_forward(&self, info: &AccessUpdateInfo) -> Vec<u8> {
        let resp = self
            .messenger
            .send_reply(acc::ACCESS_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.payload
    }

    /// `AccessMessengerIds.AccessUpdateForward`（3006，`SendReply`）：同上。
    pub async fn access_update_forward(&self, info: &AccessUpdateInfo) -> Vec<u8> {
        let resp = self
            .messenger
            .send_reply(acc::ACCESS_UPDATE_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.payload
    }

    /// `AccessMessengerIds.AccessStrUpdateForward`（3010，`SendReply`）：载荷 = `AccessBitsUpdateInfo`。
    pub async fn access_str_update_forward(&self, info: &AccessBitsUpdateInfo) -> Vec<u8> {
        let resp = self
            .messenger
            .send_reply(acc::ACCESS_STR_UPDATE_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.payload
    }

    /// `AccessMessengerIds.SetApiPasswordForward`（3008，`SendReply`）：载荷 = `ApiPasswordUpdateInfo`
    /// → 服务端回 `[1]`（找到目标）/ `[0]`（找不到）。
    pub async fn set_api_password_forward(&self, machine_id: &str, password: &str) -> bool {
        let info = ApiPasswordUpdateInfo {
            machine_id: machine_id.to_string(),
            password: password.to_string(),
        };
        let resp = self
            .messenger
            .send_reply(acc::SET_API_PASSWORD_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `MeshMessengerIds.NodesForward`（3108，`SendReply`）：载荷 = `string(目标机 ID)` →
    /// 服务端 `SendReply 3107` 到对端 → 对端回 `List<string>`（mesh 节点历史）。
    pub async fn mesh_nodes_forward(&self, to: &str) -> Vec<String> {
        let resp = self
            .messenger
            .send_reply(MESH_NODES_FORWARD, string_payload(to), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "Mesh NodesForward 无数据：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return Vec::new();
        }
        match parse_mesh_nodes_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "Mesh NodesForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `ConfigMessengerIds.SyncForward`（2508，`SendOnly`）：把配置数据同步给同组其它在线端
    /// （C# `SyncTreansfer.Sync(name, ids, data)` / `Sync(names, ids)`）。
    pub async fn config_sync_forward(&self, info: &SyncInfo) -> bool {
        self.messenger
            .send_only(CONFIG_SYNC_FORWARD, info.serialize())
            .await
    }

    /// `ConfigMessengerIds.Sync184Forward`（2510，`SendOnly`）：同上，`ids` 非空时只发给命中的端。
    pub async fn config_sync184_forward(&self, info: &SyncInfo) -> bool {
        self.messenger
            .send_only(CONFIG_SYNC_184_FORWARD, info.serialize())
            .await
    }

    /// `RouteLevelForward`（2012，`SendOnly`）：把 `TunnelSetRouteLevelInfo` 转给对端（C# `SetRouteLevel` 的 else 分支）。
    pub async fn send_route_level_forward(&self, info: &TunnelSetRouteLevelInfo) -> bool {
        self.messenger
            .send_only(
                tunnel_messenger_ids::ROUTE_LEVEL_FORWARD,
                info.serialize(),
            )
            .await
    }

    /// `NetworkForward`（2014，`SendReply`）：载荷 = `string(目标机 ID)`；对端回 `TunnelLocalNetworkInfo`。
    pub async fn tunnel_network_forward(&self, to: &str) -> Option<TunnelLocalNetworkInfo> {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::NETWORK_FORWARD,
                string_payload(to),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "NetworkForward 失败：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match TunnelLocalNetworkInfo::deserialize(&resp.payload) {
            Ok(Some(v)) => Some(v),
            Ok(None) => None,
            Err(e) => {
                log::warn!(
                    "NetworkForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// `TransportGetForward`（2016）：载荷 = `string(目标机 ID)` → 对端回 `List<TunnelTransportItemInfo>`。
    pub async fn tunnel_transport_get_forward(&self, to: &str) -> Vec<TunnelTransportItemInfo> {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::TRANSPORT_GET_FORWARD,
                string_payload(to),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "TransportGetForward 无数据：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return Vec::new();
        }
        match parse_transport_items_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "TransportGetForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `TransportSetForward`（2018，`SendReply`）：载荷 = `TunnelTransportItemSetInfo`
    /// （服务端会把 `MachineId` 改写成请求方）→ 对端回 `[1]`。
    pub async fn tunnel_transport_set_forward(&self, info: &TunnelTransportItemSetInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::TRANSPORT_SET_FORWARD,
                info.serialize(),
                SIGNAL_TIMEOUT,
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `UpnpGetForward`（2020）→ `List<PortMappingInfo>`（对端「设备上报」的映射）。
    pub async fn tunnel_upnp_get_forward(&self, to: &str) -> Vec<PortMappingInfo> {
        self.tunnel_upnp_get_by(tunnel_messenger_ids::UPNP_GET_FORWARD, "UpnpGetForward", to)
            .await
    }

    /// `UpnpGetLocalForward`（2022）→ `List<PortMappingInfo>`（对端「本地添加」的映射）。
    pub async fn tunnel_upnp_get_local_forward(&self, to: &str) -> Vec<PortMappingInfo> {
        self.tunnel_upnp_get_by(
            tunnel_messenger_ids::UPNP_GET_LOCAL_FORWARD,
            "UpnpGetLocalForward",
            to,
        )
        .await
    }

    async fn tunnel_upnp_get_by(&self, id: u16, name: &str, to: &str) -> Vec<PortMappingInfo> {
        let resp = self
            .messenger
            .send_reply(id, string_payload(to), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "{name} 无数据：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return Vec::new();
        }
        match parse_port_mappings_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "{name} 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// `UpnpAddForward`（2024）：载荷 = `KeyValuePair<string, PortMappingInfo>`（首串 = 目标机 ID）→ 服务端恒回 `[1]`。
    pub async fn tunnel_upnp_add_forward(&self, to: &str, info: &PortMappingInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::UPNP_ADD_FORWARD,
                kvp_port_mapping_payload(to, info),
                SIGNAL_TIMEOUT,
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `UpnpDelForward`（2026）：载荷 = `KeyValuePair<string, KeyValuePair<int, ProtocolType>>` → 服务端恒回 `[1]`。
    pub async fn tunnel_upnp_del_forward(
        &self,
        to: &str,
        public_port: i32,
        protocol_type: i32,
    ) -> bool {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::UPNP_DEL_FORWARD,
                kvp_port_del_payload(to, public_port, protocol_type),
                SIGNAL_TIMEOUT,
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `BindIpsForward`（2027）→ 对端回本机 IPv4 的 `List<string>`。
    pub async fn tunnel_bind_ips_forward(&self, to: &str) -> Vec<String> {
        let resp = self
            .messenger
            .send_reply(
                tunnel_messenger_ids::BIND_IPS_FORWARD,
                string_payload(to),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "BindIpsForward 无数据：对端={to} 响应码={} 载荷={} 字节",
                resp.code,
                resp.payload.len()
            );
            return Vec::new();
        }
        match parse_ip_strings(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "BindIpsForward 响应解析失败（对端={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// TuntapMessenger `RunForward`（2201，`SendOnly`）：让 `target` 重启虚拟网卡（C# `TuntapApiController.Run` → `RunForward`）。
    pub async fn tuntap_run(&self, target: &str) -> bool {
        self.messenger
            .send_only(TT_RUN_FORWARD, string_payload(target))
            .await
    }

    /// TuntapMessenger `StopForward`（2203，`SendOnly`）：让 `target` 停止虚拟网卡。
    pub async fn tuntap_stop(&self, target: &str) -> bool {
        self.messenger
            .send_only(TT_STOP_FORWARD, string_payload(target))
            .await
    }

    /// TuntapMessenger `UpdateForward`（2205，`SendOnly`）：把 `info` 下发到 `info.machine_id` 那台机。
    pub async fn tuntap_update(&self, info: &TuntapInfo) -> bool {
        self.messenger
            .send_only(TT_UPDATE_FORWARD, info.serialize())
            .await
    }

    /// TuntapMessenger `RoutesForward`（2217，`SendReply`）：拉 `target` 的 `CidrRoutes`（`"IP/前缀" → 机 ID`）。
    pub async fn tuntap_routes(&self, target: &str) -> Option<Vec<(String, String)>> {
        let resp = self
            .messenger
            .send_reply(TT_ROUTES_FORWARD, string_payload(target), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "RoutesForward 无数据：target={target} code={} 载荷 {} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match parse_routes_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!(
                    "RoutesForward 响应解析失败（target={target}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// TuntapMessenger `IDForward`（2219，`SendReply`）：拉 `target` 的 `Guid`。
    pub async fn tuntap_id(&self, target: &str) -> Option<[u8; 16]> {
        let resp = self
            .messenger
            .send_reply(TT_ID_FORWARD, string_payload(target), Duration::from_millis(3000))
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("IDForward 无数据：target={target} code={}", resp.code);
            return None;
        }
        match parse_guid_payload(&resp.payload) {
            Ok(g) => Some(g),
            Err(e) => {
                log::warn!("IDForward 响应解析失败（target={target}）: {e}");
                None
            }
        }
    }

    /// TuntapMessenger `SetIDForward`（2221，`SendOnly`）：把 `guid` 设给 `target`。
    pub async fn tuntap_set_id(&self, target: &str, guid: &[u8; 16]) -> bool {
        self.messenger
            .send_only(TT_SET_ID_FORWARD, kv_string_guid_payload(target, guid))
            .await
    }

    /// TuntapMessenger `SubscribeForwardTestForward`（2215，`SendReply`）：让 `wrap.machine_id` 那台机跑转发连通测试。
    /// C# `TuntapApiController.SubscribeForwardTest`：`Timeout = 2000`；只有响应 `OK` 且载荷非空才用对端回的结果。
    pub async fn tuntap_forward_test(
        &self,
        wrap: &ForwardTestWrapInfo,
    ) -> Option<ForwardTestWrapInfo> {
        let resp = self
            .messenger
            .send_reply(
                TT_SUBSCRIBE_FORWARD_TEST_FORWARD,
                wrap.serialize(),
                Duration::from_millis(2000),
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "SubscribeForwardTestForward 无数据：target={} code={} 载荷 {} 字节",
                wrap.machine_id,
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match ForwardTestWrapInfo::deserialize(&resp.payload) {
            Ok(Some(w)) => Some(w),
            Ok(None) => None,
            Err(e) => {
                log::warn!(
                    "SubscribeForwardTestForward 响应解析失败（target={}，{} 字节）: {e}",
                    wrap.machine_id,
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// 中继主控 `Ask`（2103，`SendReply`，C# `TransportRelay.RelayAsk` 超时 2000ms）：
    /// payload = `(toMachineId, transactionId, flowId: uint)`；成功回 `RelayAskResultInfo{ MasterId, Nodes }`，
    /// 被拒（不同组/不在线）回空对象（`Nodes` 为空）→ 也返回 `Some(default)`。
    pub async fn relay_ask(
        &self,
        to: &str,
        transaction_id: &str,
        flow_id: u32,
    ) -> Option<RelayAskResultInfo> {
        let resp = self
            .messenger
            .send_reply(
                RELAY_ASK,
                relay_ask_request(to, transaction_id, flow_id),
                Duration::from_millis(2000),
            )
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("relay Ask 失败：to={to} code={}", resp.code);
            return None;
        }
        if resp.payload.is_empty() {
            log::debug!("relay Ask 空响应：to={to}");
            return None;
        }
        match RelayAskResultInfo::deserialize(&resp.payload) {
            Ok(Some(v)) => Some(v),
            Ok(None) => None,
            Err(e) => {
                log::warn!(
                    "relay Ask 响应解析失败（to={to}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// 中继主控 `GetCache`（2112，`SendReply`，C# `RelayServerNodeTransfer.TryGetRelayCache` 超时 1000ms）：
    /// payload = `(key, NodeId)`；OK 且载荷非空 → `RelayCacheInfo`，否则 `None`。
    pub async fn relay_get_cache(&self, key: &str, node_id: &str) -> Option<RelayCacheInfo> {
        let resp = self
            .messenger
            .send_reply(
                RELAY_GET_CACHE,
                relay_get_cache_request(key, node_id),
                Duration::from_millis(1000),
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "relay GetCache 无数据：key={key} node={node_id} code={} 载荷 {} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match RelayCacheInfo::deserialize(&resp.payload) {
            Ok(Some(c)) => Some(c),
            Ok(None) => None,
            Err(e) => {
                log::warn!(
                    "relay GetCache 响应解析失败（key={key} node={node_id}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// 中继主控 `Nodes`（2105，`SendReply`，C# `TransportRelay.RelayTestAsync` 超时 2000ms）：
    /// 回 `List<RelayServerNodeStoreInfo>`。
    pub async fn relay_nodes(&self) -> Vec<RelayServerNodeStoreInfo> {
        let resp = self
            .messenger
            .send_reply(RELAY_NODES, Vec::new(), Duration::from_millis(2000))
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!("relay Nodes 无数据：code={}", resp.code);
            return Vec::new();
        }
        match parse_nodes_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "relay Nodes 响应解析失败（{} 字节）: {e}",
                    resp.payload.len()
                );
                Vec::new()
            }
        }
    }

    /// 中继主控 `Import`（2138，`SendReply`，C# `RelayApiController.Import` → `RelayMessengerIds.Import`）：
    /// payload = `serialize(shareKey)`；回 `serialize(result)`（`""` 成功 / `"relay node already exists"` / 错误文本）。
    /// 需 super 权限（C# 同：非 super 回 `"need super key"`）。
    pub async fn relay_import(&self, share_key: &str) -> Option<String> {
        let resp = self
            .messenger
            .send_reply(RELAY_IMPORT, string_payload(share_key), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!(
                "relay Import 失败：code={}（shareKey {} 字符）",
                resp.code,
                share_key.len()
            );
            return None;
        }
        match parse_string_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!("relay Import 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// 中继 `UpdateForward`（2140，`SendReply`，C# `RelayApiController.Update`）：
    /// payload = `RelayServerNodeStoreInfo`；回 `[1]`/`[0]`（需 super；主控改节点表 + SendOnly `2141 Update` 给节点）。
    pub async fn relay_update_forward(&self, info: &RelayServerNodeStoreInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(RELAY_UPDATE_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// 中继 `UpgradeForward`（2144，`SendReply`，C# `RelayApiController.Upgrade`）：
    /// payload = `KeyValuePair<string,string>`(nodeId, version)；回 `[1]`/`[0]`（需 super）。
    pub async fn relay_upgrade_forward(&self, node_id: &str, version: &str) -> bool {
        let resp = self
            .messenger
            .send_reply(
                RELAY_UPGRADE_FORWARD,
                rlinker_core::white_list::kv_string_string_payload(node_id, version),
                SIGNAL_TIMEOUT,
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// 中继 `ExitForward`（2142，`SendReply`，C# `RelayApiController.Exit`）：
    /// payload = `nodeId`（string）；回 `[1]`/`[0]`（需 super；节点收到 `2143 Exit` 会退出进程）。
    pub async fn relay_exit_forward(&self, node_id: &str) -> bool {
        let resp = self
            .messenger
            .send_reply(RELAY_EXIT_FORWARD, string_payload(node_id), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// 中继 `MastersForward`（2146，`SendReply`，C# `RelayApiController.Masters`）：
    /// payload = `MastersRequestInfo`；回 `MastersResponseInfo`（非 super / 无 Node 边 → 默认空表）。
    pub async fn relay_masters_forward(&self, info: &MastersRequestInfo) -> MastersResponseInfo {
        let resp = self
            .messenger
            .send_reply(RELAY_MASTERS_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("relay MastersForward 失败：code={}", resp.code);
            return MastersResponseInfo::default();
        }
        match MastersResponseInfo::deserialize(&resp.payload) {
            Ok(Some(v)) => v,
            Ok(None) => MastersResponseInfo::default(),
            Err(e) => {
                log::warn!(
                    "relay MastersForward 响应解析失败（{} 字节）: {e}",
                    resp.payload.len()
                );
                MastersResponseInfo::default()
            }
        }
    }

    /// 中继 `DenysForward`（2148，`SendReply`，C# `RelayApiController.Denys`）：
    /// payload = `MasterDenyStoreRequestInfo`；回 `MasterDenyStoreResponseInfo`。
    pub async fn relay_denys_forward(
        &self,
        info: &MasterDenyStoreRequestInfo,
    ) -> MasterDenyStoreResponseInfo {
        let resp = self
            .messenger
            .send_reply(RELAY_DENYS_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("relay DenysForward 失败：code={}", resp.code);
            return MasterDenyStoreResponseInfo::default();
        }
        match MasterDenyStoreResponseInfo::deserialize(&resp.payload) {
            Ok(Some(v)) => v,
            Ok(None) => MasterDenyStoreResponseInfo::default(),
            Err(e) => {
                log::warn!(
                    "relay DenysForward 响应解析失败（{} 字节）: {e}",
                    resp.payload.len()
                );
                MasterDenyStoreResponseInfo::default()
            }
        }
    }

    /// 中继 `DenysAddForward`（2150，`SendReply`，C# `RelayApiController.DenysAdd`）：
    /// payload = `MasterDenyAddInfo`；回 `[1]`/`[0]`。
    pub async fn relay_denys_add_forward(&self, info: &MasterDenyAddInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(RELAY_DENYS_ADD_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// 中继 `DenysDelForward`（2152，`SendReply`，C# `RelayApiController.DenysDel`）：
    /// payload = `MasterDenyDelInfo`；回 `[1]`/`[0]`。
    pub async fn relay_denys_del_forward(&self, info: &MasterDenyDelInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(RELAY_DENYS_DEL_FORWARD, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// 中继 `ShareForward`（2137，`SendReply`，C# `RelayApiController.Share`）：
    /// payload = `serialize(nodeId)`；回 `serialize(shareKey)`（空串 = 无该节点/不可管理/无 Node 边）。
    pub async fn relay_share(&self, node_id: &str) -> Option<String> {
        let resp = self
            .messenger
            .send_reply(RELAY_SHARE_FORWARD, string_payload(node_id), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("relay ShareForward 失败：node_id={node_id} code={}", resp.code);
            return None;
        }
        match parse_string_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!(
                    "relay ShareForward 响应解析失败（{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }


    // ---- 第 69 步：C# `SignInClientTransfer` / `SignInApiController` 的客户端侧 signin 消息 ----

    /// `7 Version`（`SendReply`，C# `SignInClientTransfer.GetServerVersion`）：回服务端版本串
    /// （C# `VersionHelper.Version`；本项目 = `APP_VERSION`）。
    pub async fn signin_server_version(&self) -> Option<String> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_VERSION, Vec::new(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Version 失败：code={}", resp.code);
            return None;
        }
        match parse_string_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!("Version 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// `19 CheckSuper`（`SendReply`，C# `SignInClientTransfer.CheckSuper`）：
    /// payload = `KeyValuePair<string,string>` 两串无对象头；服务端回 `[1]`/`[0]` → 是否 super。
    pub async fn signin_check_super(&self, key: &str, password: &str) -> bool {
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.string(Some(key));
        w.string(Some(password));
        let resp = self
            .messenger
            .send_reply(SIGNIN_CHECK_SUPER, w.into_vec(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == &HELPER_TRUE[..]
    }

    /// `11 Online`（`SendReply`，3000ms）：同组且目标在线 → true。
    /// C# `GetOnline`：`machineId` 空 / 空白直接 false（不发请求）。
    pub async fn signin_online(&self, machine_id: &str) -> bool {
        if machine_id.trim().is_empty() {
            return false;
        }
        let resp = self
            .messenger
            .send_reply(
                SIGNIN_ONLINE,
                string_payload(machine_id),
                Duration::from_millis(3000),
            )
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == &HELPER_TRUE[..]
    }

    /// `16 Offlines`（`SendReply`，3000ms）：`List<string>` 进、`List<string>` 出（同组离线 ∩ 请求）。
    /// C# `GetOfflines`：入参空 → 直接空表（不发请求）。
    pub async fn signin_offlines(&self, machine_ids: &[String]) -> Vec<String> {
        if machine_ids.is_empty() {
            return Vec::new();
        }
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.strings(machine_ids);
        let resp = self
            .messenger
            .send_reply(SIGNIN_OFFLINES, w.into_vec(), Duration::from_millis(3000))
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Offlines 失败：code={}", resp.code);
            return Vec::new();
        }
        let mut r = rlinker_core::memorypack::MpReader::new(&resp.payload);
        r.strings().unwrap_or(None).unwrap_or_default()
    }

    /// `12 NewId`（`SendReply`，3000ms）：回服务端分配的新机 ID（24 位 ObjectId hex）；失败回空串。
    pub async fn signin_new_id(&self) -> String {
        let resp = self
            .messenger
            .send_reply(SIGNIN_NEW_ID, Vec::new(), Duration::from_millis(3000))
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("NewId 失败：code={}", resp.code);
            return String::new();
        }
        match parse_string_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("NewId 响应解析失败（{} 字节）: {e}", resp.payload.len());
                String::new()
            }
        }
    }

    /// `17 Exp`（`SendReply`，3000ms）：续期；服务端回 `Hosts`（`string[]`，本项目恒空）。
    pub async fn signin_exp(&self) -> Vec<String> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_EXP, Vec::new(), Duration::from_millis(3000))
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Exp 失败：code={}", resp.code);
            return Vec::new();
        }
        let mut r = rlinker_core::memorypack::MpReader::new(&resp.payload);
        r.strings().unwrap_or(None).unwrap_or_default()
    }

    /// `1 List`（`SendReply`，默认 15s 超时）：同组机器分页列表（首项固定是自己）。
    /// 失败 → `None`（C# 返回空 `SignInListResponseInfo`）。
    pub async fn signin_list(&self, request: &SignInListRequestInfo) -> Option<SignInListResponseInfo> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_LIST, request.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("List 失败：code={}", resp.code);
            return None;
        }
        match SignInListResponseInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("List 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// `8 Ids`（`SendReply`）：同组列表（`MachineId`/`MachineName`）。
    pub async fn signin_ids(&self, request: &SignInIdsRequestInfo) -> Option<SignInIdsResponseInfo> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_IDS, request.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Ids 失败：code={}", resp.code);
            return None;
        }
        match SignInIdsResponseInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("Ids 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// `14 Names`（`SendReply`）：同组 `List<SignInNamesResponseItemInfo>`。
    pub async fn signin_names(&self) -> Vec<SignInNamesResponseItemInfo> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_NAMES, Vec::new(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Names 失败：code={}", resp.code);
            return Vec::new();
        }
        match parse_signin_names_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("Names 响应解析失败（{} 字节）: {e}", resp.payload.len());
                Vec::new()
            }
        }
    }

    /// `20 UserIds`（`SendReply`）：只有 super 能查到内容（非 super 服务端回空表）。
    pub async fn signin_user_ids(&self, name: &str) -> Vec<SignInUserIdsResponseItemInfo> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_USERIDS, string_payload(name), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("UserIds 失败：code={}", resp.code);
            return Vec::new();
        }
        match parse_signin_user_ids_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("UserIds 响应解析失败（{} 字节）: {e}", resp.payload.len());
                Vec::new()
            }
        }
    }

    /// `9 Exists`（`SendReply`）：同组全部 `MachineId`。
    pub async fn signin_exists(&self) -> Vec<String> {
        let resp = self
            .messenger
            .send_reply(SIGNIN_EXISTS, Vec::new(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("Exists 失败：code={}", resp.code);
            return Vec::new();
        }
        let mut r = rlinker_core::memorypack::MpReader::new(&resp.payload);
        r.strings().unwrap_or(None).unwrap_or_default()
    }

    /// `2 Delete`（`SendOnly`，C# `SignInApiController.Del`）：删掉某台机的登录记录。
    pub async fn signin_delete(&self, machine_id: &str) -> bool {
        self.messenger
            .send_only(SIGNIN_DELETE, string_payload(machine_id))
            .await
    }

    /// `10 SetOrder`（`SendOnly`，C# `SignInApiController.SetOrder`）：按 `ids` 顺序重排同组机器。
    pub async fn signin_set_order(&self, ids: &[String]) -> bool {
        let mut w = rlinker_core::memorypack::MpWriter::new();
        w.strings(ids);
        self.messenger
            .send_only(SIGNIN_SET_ORDER, w.into_vec())
            .await
    }

    /// `4 SetNameForward`（`SendOnly`，C# `SignInApiController.SetName` 的非自己分支）：
    /// 让服务端把 `3 SetName` 转发给目标机。
    pub async fn signin_set_name_forward(&self, info: &SignInConfigSetNameInfo) -> bool {
        self.messenger
            .send_only(SIGNIN_SET_NAME_FORWARD, info.serialize())
            .await
    }

    /// `15 PushArg`（`SendOnly`，C# `SignInServerMessenger.PushArg`）：把 `Key/Value` 塞进服务端
    /// `SignCacheInfo.Args`（服务端是 `TryAdd`，键已存在则不覆盖；不回包）。
    /// C# `TunnelNetworkTransfer.UploadNet` 用它上报 `tunnelNet`。
    pub async fn signin_push_arg(&self, key: &str, value: &str) -> bool {
        let payload = SignInPushArgInfo {
            key: key.to_string(),
            value: value.to_string(),
        }
        .serialize();
        self.messenger.send_only(SIGNIN_PUSH_ARG, payload).await
    }

    /// 中继主控 `Remove`（2139，`SendReply`，C# `RelayApiController.Remove`）：
    /// payload = `serialize(nodeId)`；回 `serialize("")`（删掉）或 `serialize("remove fail")`。
    pub async fn relay_remove(&self, node_id: &str) -> Option<String> {
        let resp = self
            .messenger
            .send_reply(RELAY_REMOVE, string_payload(node_id), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("relay Remove 失败：node_id={node_id} code={}", resp.code);
            return None;
        }
        match parse_string_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!("relay Remove 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// TuntapMessenger `LeaseAddNetwork`（2208，`SendOnly`）：给本分组配置网段。
    pub async fn lease_add_network(&self, info: &LeaseInfo) -> bool {
        self.messenger
            .send_only(TT_LEASE_ADD_NETWORK, info.serialize())
            .await
    }

    /// TuntapMessenger `LeaseGetNetwork`（2209，`SendReply`）：取本分组的网段配置。
    pub async fn lease_get_network(&self) -> Option<LeaseInfo> {
        let resp = self
            .messenger
            .send_reply(TT_LEASE_GET_NETWORK, Vec::new(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("LeaseGetNetwork 失败：code={}", resp.code);
            return None;
        }
        match LeaseInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("LeaseGetNetwork 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// TuntapMessenger `LeaseIP`（2210，`SendReply`）：申请 IP（`info.ip` 传 0.0.0.0 即动态分配）。
    pub async fn lease_ip(&self, info: &LeaseInfo) -> Option<LeaseInfo> {
        let resp = self
            .messenger
            .send_reply(TT_LEASE_IP, info.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("LeaseIP 失败：code={}", resp.code);
            return None;
        }
        match LeaseInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("LeaseIP 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// TuntapMessenger `LeaseExp`（2213）：续期。
    ///
    /// C# 客户端用 `SendReply` 发，但服务端 `LeaseExp` 处理器**不回**任何响应（C# 那边每次都等满 15s 超时）；
    /// 这里改发 `SendOnly`（flag 位不同，双方服务端都不看该位），语义一致且不白等 15 秒（偏差已记录）。
    pub async fn lease_exp(&self) -> bool {
        self.messenger.send_only(TT_LEASE_EXP, Vec::new()).await
    }

    /// TuntapMessenger `LeaseChangeForward`（2212，`SendOnly`）：通知同组其它端重新申请 IP。
    pub async fn lease_change(&self) -> bool {
        self.messenger
            .send_only(TT_LEASE_CHANGE_FORWARD, Vec::new())
            .await
    }

    /// decenter `Push`（C# `DecenterMessengerIds.Push`=2812，`SendOnly`）：把自己的数据存到服务端。
    pub async fn decenter_push(&self, name: &str, data: Vec<u8>) -> bool {
        self.messenger
            .send_only(DECENTER_PUSH, DecenterSyncInfo::new(name, data).serialize())
            .await
    }

    /// decenter `Pull`（C# `DecenterMessengerIds.Pull`=2813，`SendReply`）：拉回对端数据。
    /// 服务端回 `[0]`（无此 decenter）或非 OK → `None`。
    pub async fn decenter_pull(&self, name: &str, force: bool) -> Option<Vec<Vec<u8>>> {
        let resp = self
            .messenger
            .send_reply(
                DECENTER_PULL,
                kv_string_bool_payload(name, force),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.as_slice() == HELPER_FALSE {
            log::debug!(
                "decenter Pull 无数据：name={name} code={} 载荷 {} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match read_byte_lists_payload(&resp.payload) {
            Ok(v) => Some(v),
            Err(e) => {
                log::warn!(
                    "decenter Pull 响应解析失败（name={name}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// decenter `Check`（C# `DecenterMessengerIds.Check`=2816，`SendReply`）：
    /// 服务端有无「本端在该 decenter 下的缓存」；返回 `None` 表示请求失败。
    pub async fn decenter_check(&self, name: &str) -> Option<bool> {
        let resp = self
            .messenger
            .send_reply(DECENTER_CHECK, name_payload(name), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("decenter Check 失败：name={name} code={}", resp.code);
            return None;
        }
        if resp.payload.as_slice() == HELPER_TRUE {
            Some(true)
        } else if resp.payload.as_slice() == HELPER_FALSE {
            Some(false)
        } else {
            log::warn!(
                "decenter Check 响应格式未知（name={name}，{} 字节）: {:?}",
                resp.payload.len(),
                resp.payload
            );
            None
        }
    }
    /// Updater `UpdateServer170`（2617，`SendReply`）：查服务端更新状态（`UpdaterInfo170`）。
    /// C# `UpdaterApiController.GetServer` 用的是 2617；`UpdaterClientTransfer.GetUpdateInfo` 用 2620。
    pub async fn updater_update_server170(&self) -> Option<UpdaterInfo170> {
        self.updater_server(upd::UPDATE_SERVER170).await
    }

    /// Updater `UpdateServer186`（2620，`SendReply`）：同 2617，再带 `ServerVersion` + `Sync2Server`。
    pub async fn updater_update_server186(&self) -> Option<UpdaterInfo170> {
        self.updater_server(upd::UPDATE_SERVER186).await
    }

    async fn updater_server(&self, id: u16) -> Option<UpdaterInfo170> {
        let resp = self.messenger.send_reply(id, Vec::new(), SIGNAL_TIMEOUT).await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "updater 查询服务端状态无数据：id={id} code={} 载荷 {} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match UpdaterInfo170::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!(
                    "updater 服务端状态解析失败（id={id}，{} 字节）: {e}",
                    resp.payload.len()
                );
                None
            }
        }
    }

    /// Updater `Msg`（2614，`SendReply`）：服务端 `UpdaterInfo` 全量（含 `Msg` / `DateTime`）。
    /// C# `UpdaterApiController.GetMsg`。
    pub async fn updater_msg(&self) -> Option<UpdaterInfo> {
        let resp = self
            .messenger
            .send_reply(upd::MSG, Vec::new(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.is_empty() {
            log::debug!(
                "updater Msg 无数据：code={} 载荷 {} 字节",
                resp.code,
                resp.payload.len()
            );
            return None;
        }
        match UpdaterInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("updater Msg 解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// Updater `ConfirmServer`（2608，`SendOnly`）：让服务端升级到 `version`（`UpdaterConfirmServerInfo`）。
    pub async fn updater_confirm_server(&self, version: &str) -> bool {
        self.messenger
            .send_only(
                upd::CONFIRM_SERVER,
                UpdaterConfirmServerInfo {
                    version: Some(version.to_string()),
                }
                .serialize(),
            )
            .await
    }

    /// Updater `ExitServer`（2609，`SendOnly`）：重启服务端（C# `UpdaterApiController.ExitServer`：`Version = ""`）。
    pub async fn updater_exit_server(&self) -> bool {
        self.messenger
            .send_only(
                upd::EXIT_SERVER,
                UpdaterConfirmServerInfo {
                    version: Some(String::new()),
                }
                .serialize(),
            )
            .await
    }

    /// Updater `ConfirmForward`（2603，`SendReply` → 回 `[1]`/`[0]`）：让别人（或本组/全部）升级。
    /// C# `UpdaterApiController.Confirm`：`OK` 且载荷 `== [1]` 才算成功。
    pub async fn updater_confirm_forward(&self, confirm: &UpdaterConfirmInfo) -> bool {
        let resp = self
            .messenger
            .send_reply(upd::CONFIRM_FORWARD, confirm.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.as_slice() != [1u8] {
            log::debug!(
                "updater ConfirmForward 被拒：code={} 载荷 {:?}",
                resp.code,
                resp.payload.first()
            );
            return false;
        }
        true
    }

    /// Updater `UpdateForward170`（2615，`SendOnly`）：把自己的更新状态发给 `to_machines` 里的订阅者。
    pub async fn updater_update_forward170(&self, info: &UpdaterClientInfo170) -> bool {
        self.messenger
            .send_only(upd::UPDATE_FORWARD170, info.serialize())
            .await
    }

    /// Updater `UpdateForward`（2601，`SendOnly`）：同 2615，载荷是 170 之前的 `UpdaterInfo`。
    pub async fn updater_update_forward(&self, info: &UpdaterClientInfo) -> bool {
        self.messenger
            .send_only(upd::UPDATE_FORWARD, info.serialize())
            .await
    }

    /// Updater `ExitForward`（2605，`SendOnly`）：让 `machine_id` 那台机重启（载荷 = string 机 ID）。
    pub async fn updater_exit_forward(&self, machine_id: &str) -> bool {
        self.messenger
            .send_only(upd::EXIT_FORWARD, string_payload(machine_id))
            .await
    }

    /// Updater `SubscribeForward`（2611，`SendOnly`，无载荷）：让同组其它机器把状态推给我。
    pub async fn updater_subscribe_forward(&self) -> bool {
        self.messenger.send_only(upd::SUBSCRIBE_FORWARD, Vec::new()).await
    }

    /// Updater `CheckForward`（2613，`SendOnly`）：让同组（或指定机）马上查更新；
    /// `machine_id` 空 → 空载荷（C# `Helper.EmptyArray`）。
    pub async fn updater_check_forward(&self, machine_id: &str) -> bool {
        let payload = if machine_id.trim().is_empty() {
            Vec::new()
        } else {
            string_payload(machine_id)
        };
        self.messenger.send_only(upd::CHECK_FORWARD, payload).await
    }

    // ---------------- 白名单（C# `WhiteListApiController` → `WhiteListMessengerIds` 3701~3706，第 161 步） ----------------

    /// `3701 Add`（`SendReply`）：`WhiteListAddInfo{Data}` → 回 `[1]` 成功。
    pub async fn whitelist_add(&self, info: &wl::WhiteListInfo) -> bool {
        let req = wl::WhiteListAddInfo { data: info.clone() };
        let resp = self
            .messenger
            .send_reply(wl::white_list_messenger_ids::ADD, req.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `3703 Del`（`SendReply`）：`WhiteListDelInfo{Id}` → 回 `[1]` 成功。
    pub async fn whitelist_del(&self, id: i32) -> bool {
        let req = wl::WhiteListDelInfo { id };
        let resp = self
            .messenger
            .send_reply(wl::white_list_messenger_ids::DEL, req.serialize(), SIGNAL_TIMEOUT)
            .await;
        resp.code == RESPONSE_CODE_OK && resp.payload.as_slice() == HELPER_TRUE
    }

    /// `3702 Page`（`SendReply`）：分页查询 → `WhiteListPageResultInfo`。
    pub async fn whitelist_page(
        &self,
        req: &wl::WhiteListPageRequestInfo,
    ) -> Option<wl::WhiteListPageResultInfo> {
        let resp = self
            .messenger
            .send_reply(wl::white_list_messenger_ids::PAGE, req.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("WhiteList Page 失败：code={}", resp.code);
            return None;
        }
        match wl::WhiteListPageResultInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("WhiteList Page 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// `3704 Status`（`SendReply`）：`KeyValuePair<string,string>(type, machineId)` →
    /// 回 `[0]`（`Helper.FalseArray`）时 = 没有，返回 `None`。
    pub async fn whitelist_status(
        &self,
        r#type: &str,
        machine_id: &str,
    ) -> Option<wl::WhiteListOrderStatusInfo> {
        let resp = self
            .messenger
            .send_reply(
                wl::white_list_messenger_ids::STATUS,
                wl::kv_string_string_payload(r#type, machine_id),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK || resp.payload.as_slice() == HELPER_FALSE {
            return None;
        }
        match wl::WhiteListOrderStatusInfo::deserialize(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("WhiteList Status 响应解析失败（{} 字节）: {e}", resp.payload.len());
                None
            }
        }
    }

    /// `3705 AddOrder`（`SendReply`）：`KeyValuePair<string,string>(type, tradeNo)` → 回字符串（C# `""` = 失败）。
    pub async fn whitelist_add_order(&self, r#type: &str, trade_no: &str) -> String {
        let resp = self
            .messenger
            .send_reply(
                wl::white_list_messenger_ids::ADD_ORDER,
                wl::kv_string_string_payload(r#type, trade_no),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("WhiteList AddOrder 失败：code={}", resp.code);
            return String::new();
        }
        match rlinker_core::tuntap_signal::parse_string_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("WhiteList AddOrder 响应解析失败（{} 字节）: {e}", resp.payload.len());
                String::new()
            }
        }
    }

    /// `3706 List`（`SendReply`）：`KeyValuePair<string,List<string>>(type, ids)` →
    /// `List<KeyValuePair<string, Dictionary<int,double>>>`（`(机 ID, [(节点号, 带宽)])`）。
    pub async fn whitelist_list(
        &self,
        r#type: &str,
        ids: &[String],
    ) -> Vec<(String, Vec<(i32, f64)>)> {
        let resp = self
            .messenger
            .send_reply(
                wl::white_list_messenger_ids::LIST,
                wl::kv_string_strings_payload(r#type, ids),
                SIGNAL_TIMEOUT,
            )
            .await;
        if resp.code != RESPONSE_CODE_OK {
            log::debug!("WhiteList List 失败：code={}", resp.code);
            return Vec::new();
        }
        match wl::parse_wl_list_payload(&resp.payload) {
            Some(v) => v,
            None => {
                log::warn!("WhiteList List 响应解析失败（{} 字节）", resp.payload.len());
                Vec::new()
            }
        }
    }
}

/// 连接信令服务（C# 对齐的 messenger 通道）：
/// TCP → 首字节 `1`（`ResolverType.Messenger`）→ TLS 握手 →
/// `SignIn_V_1_3_1`(13) 登录（失败直接返回 Err，后续不建连接）。
/// 返回 `(客户端句柄, 事件接收器)`。
pub async fn connect(
    addr: SocketAddr,
    sign: &SignInfo,
) -> std::io::Result<(SignalClient, mpsc::Receiver<SignalEvent>)> {
    let (client, ev_rx) = connect_idle(addr);
    client.dial_login(addr, sign).await?;
    Ok((client, ev_rx))
}

/// 建一个**未连接**的 `SignalClient`（`messenger` 空闲态 + 事件通道）。
///
/// 对齐 C# `LinkerMessengerEntry`：客户端面板（`UseApiClient`）在登录（`UseSignInClient`）**之前**启动，
/// 服务端没起时面板也能打开改配置 —— 所以先用 `connect_idle` 把 client / state / 面板建好，再调 `dial_login` 登录。
pub fn connect_idle(addr: SocketAddr) -> (SignalClient, mpsc::Receiver<SignalEvent>) {
    let (ev_tx, ev_rx) = mpsc::channel::<SignalEvent>(256);
    let client = SignalClient {
        messenger: MessengerConn::new_idle(),
        reverse: ReverseClient::new(),
        local_wan: Arc::new(std::sync::Mutex::new(None)),
        ev_tx,
        server: Arc::new(std::sync::Mutex::new(addr)),
    };
    (client, ev_rx)
}

impl SignalClient {
    /// 拨号 → TLS → 在**共享的** `messenger` 上装连接 → `SignIn_V_1_3_1` → 起入站循环。
    /// `ReSignIn` 也走这里（同一份 `messenger` / `reverse` / 事件通道，只是换了一条连接）。
    pub async fn dial_login(
        &self,
        addr: SocketAddr,
        sign: &SignInfo,
    ) -> std::io::Result<SignInResponseInfo> {
        use tokio::io::AsyncWriteExt;

        // ---- 1) messenger 通道（C# 对齐）----
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(&[RESOLVER_TYPE_MESSENGER]).await?;
        let connector = crate::tls::connector()?;
        let tls = connector
            .connect(crate::tls::server_name(), stream)
            .await
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("与信令服务 {addr} 的 TLS 握手失败: {e}"),
                )
            })?;
        let mut inbound = self.messenger.attach(tls);

        // 登录（C# `SignInClientTransfer.SignIn2Server` → `SignIn_V_1_3_1`）
        let resp = self
            .messenger
            .send_reply(SIGNIN_V_1_3_1, sign.serialize(), SIGNAL_TIMEOUT)
            .await;
        if resp.code != RESPONSE_CODE_OK {
            // C# `connection?.Dispose(6)`：登录没成 → 别留着这条连接
            self.messenger.close();
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "信令登录失败：SignIn_V_1_3_1 响应码 {}（载荷 {} 字节）",
                    resp.code,
                    resp.payload.len()
                ),
            ));
        }
        let sign_resp = match SignInResponseInfo::deserialize_payload(&resp.payload) {
            Ok(v) => v,
            Err(e) => {
                self.messenger.close();
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("信令登录响应解析失败: {e}"),
                ));
            }
        };
        if !sign_resp.status {
            self.messenger.close();
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "信令登录被拒：{}（machine_id={}）",
                    sign_resp.msg, sign_resp.machine_id
                ),
            ));
        }
        log::info!(
            "信令登录成功：machine_id={} 服务端观测端点={}",
            sign_resp.machine_id,
            sign_resp
                .ip
                .as_ref()
                .map(rlinker_core::signin_signal::ip_endpoint_to_string)
                .unwrap_or_else(|| "null".to_string())
        );
        // C# `SignIn2Server`：`clientSignInState.WanAddress = signResp.IP`
        *self.local_wan.lock().unwrap() = sign_resp.ip.as_ref().map(|e| e.addr);
        *self.server.lock().unwrap() = addr;

        // 入站：服务端 → 本端的 messenger 请求（Info / Begin / Fail / Success / Tuntap* / Reverse*）
        let ev_tx = self.ev_tx.clone();
        let reverse = self.reverse.clone();
        let messenger = self.messenger.clone();
        let conn_addr = addr.ip();
        tokio::spawn(async move {
            while let Some(req) = inbound.recv().await {
                handle_inbound(&ev_tx, req, &reverse, &messenger, conn_addr).await;
            }
            log::info!("信令 messenger 通道已断开");
        });

        Ok(sign_resp)
    }

    /// C# `SignInClientTransfer.ReSignIn()`：`SignOut()`（关掉当前连接）→ `SignIn(host)`。
    /// `host` 为 `None` 时用当前登录的服务器地址（C# `signInClientStore.Server.Host`）。
    /// 成功后这个 `SignalClient`（以及所有 clone）直接走新连接，上层事件循环不用重启。
    pub async fn resign_in(
        &self,
        host: Option<SocketAddr>,
        sign: &SignInfo,
    ) -> std::io::Result<SignInResponseInfo> {
        self.messenger.close();
        let addr = match host {
            Some(a) => a,
            None => *self.server.lock().unwrap(),
        };
        self.dial_login(addr, sign).await
    }
}

/// 处理服务端 → 本端的 messenger 请求（对齐 C# `TunnelClientMessenger`：`Info`/`Begin`/`Fail`/`Success`）。
async fn handle_inbound(
    ev_tx: &mpsc::Sender<SignalEvent>,
    req: InboundRequest,
    reverse: &ReverseClient,
    messenger: &MessengerConn,
    conn_addr: IpAddr,
) {
    match req.wrap.messenger_id {
        tunnel_messenger_ids::INFO => {
            // C# `TunnelClientMessenger.Info`：取本端公网端点后 `ReplyOnly`（取不到 → `ERROR` + 空载荷）
            match TunnelWanPortProtocolInfo::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    let (otx, orx) = oneshot::channel();
                    if ev_tx
                        .send(SignalEvent::InfoRequest {
                            from: info.machine_id,
                            protocol: info.protocol_type,
                            respond: otx,
                        })
                        .await
                        .is_err()
                    {
                        req.respond(RESPONSE_CODE_ERROR, Vec::new());
                        return;
                    }
                    // 等上层算出端点再回（不阻塞读循环）
                    tokio::spawn(async move {
                        let (code, payload) = match orx.await {
                            Ok(Some(w)) => (
                                RESPONSE_CODE_OK,
                                TunnelTransportWanPortInfo::from(&w).serialize(),
                            ),
                            Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                            Err(_) => return, // 上层未响应 → 不回（对端超时）
                        };
                        req.respond(code, payload);
                    });
                }
                Ok(None) => {
                    log::warn!("Info 请求载荷为 null（无法得知请求方机 ID），回 ERROR");
                    req.respond(RESPONSE_CODE_ERROR, Vec::new());
                }
                Err(e) => {
                    log::warn!(
                        "Info 请求载荷解析失败（{} 字节）: {e}",
                        req.wrap.payload.len()
                    );
                    req.respond(RESPONSE_CODE_ERROR, Vec::new());
                }
            }
        }
        tunnel_messenger_ids::BEGIN => match WireTunnelTransportInfo::deserialize(&req.wrap.payload) {
            Ok(Some(w)) => {
                let info = TunnelTransportInfo::from(&w);
                if ev_tx.send(SignalEvent::Begin { info }).await.is_err() {
                    log::debug!("Begin 事件无法送出（上层已退出）");
                }
            }
            Ok(None) => log::warn!("Begin 请求载荷为 null"),
            Err(e) => log::warn!(
                "Begin 请求载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        tunnel_messenger_ids::FAIL => match WireTunnelTransportInfo::deserialize(&req.wrap.payload) {
            Ok(Some(w)) => {
                let info = TunnelTransportInfo::from(&w);
                let from = info.local.machine_id.clone();
                let _ = ev_tx.send(SignalEvent::Fail { from, info }).await;
            }
            Ok(None) => log::warn!("Fail 请求载荷为 null"),
            Err(e) => log::warn!(
                "Fail 请求载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        tunnel_messenger_ids::SUCCESS => {
            match WireTunnelTransportInfo::deserialize(&req.wrap.payload) {
                Ok(Some(w)) => {
                    let info = TunnelTransportInfo::from(&w);
                    let from = info.local.machine_id.clone();
                    let _ = ev_tx.send(SignalEvent::Success { from, info }).await;
                }
                Ok(None) => log::warn!("Success 请求载荷为 null"),
                Err(e) => log::warn!(
                    "Success 请求载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        // ---- TunnelMessenger 直连消息（agent 侧，C# `TunnelClientMessenger`）----
        // 通知类（不等回包）：2011 RouteLevel / 2023 UpnpAdd / 2025 UpnpDel
        id if id == tunnel_messenger_ids::ROUTE_LEVEL
            || id == tunnel_messenger_ids::UPNP_ADD
            || id == tunnel_messenger_ids::UPNP_DEL =>
        {
            if ev_tx
                .send(SignalEvent::TunnelDirectNotify {
                    id,
                    payload: req.wrap.payload.clone(),
                })
                .await
                .is_err()
            {
                log::debug!("Tunnel 直连通知 {id} 无法送出（上层已退出）");
            }
        }
        // 请求类（要回包）：2013 Network / 2015 TransportGet / 2017 TransportSet /
        // 2019 UpnpGet / 2021 UpnpGetLocal / 2028 BindIps
        id if id == tunnel_messenger_ids::NETWORK
            || id == tunnel_messenger_ids::TRANSPORT_GET
            || id == tunnel_messenger_ids::TRANSPORT_SET
            || id == tunnel_messenger_ids::UPNP_GET
            || id == tunnel_messenger_ids::UPNP_GET_LOCAL
            || id == tunnel_messenger_ids::BIND_IPS =>
        {
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::TunnelDirectRequest {
                    id,
                    payload: req.wrap.payload.clone(),
                    respond: otx,
                })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        s5::SOCKS5_RUN | s5::SOCKS5_STOP => {
            // C# `Socks5ClientMessenger.Run/Stop`：无载荷、不回包
            let ev = if req.wrap.messenger_id == s5::SOCKS5_RUN {
                SignalEvent::Socks5Run
            } else {
                SignalEvent::Socks5Stop
            };
            if ev_tx.send(ev).await.is_err() {
                log::debug!("Socks5 事件无法送出（上层已退出）");
            }
        }
        s5::SOCKS5_UPDATE => match Socks5Info::deserialize(&req.wrap.payload) {
            Ok(Some(info)) => {
                let _ = ev_tx.send(SignalEvent::Socks5Update { info }).await;
            }
            Ok(None) => log::warn!("Socks5 Update 载荷为 null"),
            Err(e) => log::warn!(
                "Socks5 Update 载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        pl::PLAN_GET | pl::PLAN_ADD | pl::PLAN_REMOVE => {
            // C# `PlanClientMessenger.{Get,Add,Remove}`：读/写本机计划任务，`connection.Write(...)` 回包
            let (otx, orx) = oneshot::channel();
            let sent = if req.wrap.messenger_id == pl::PLAN_GET {
                match PlanGetInfo::deserialize(&req.wrap.payload) {
                    Ok(Some(info)) => ev_tx.send(SignalEvent::PlanGet { info, respond: otx }).await.is_ok(),
                    other => {
                        log::warn!("Plan Get 载荷解析失败：{other:?}");
                        false
                    }
                }
            } else if req.wrap.messenger_id == pl::PLAN_ADD {
                match PlanAddInfo::deserialize(&req.wrap.payload) {
                    Ok(Some(info)) => ev_tx.send(SignalEvent::PlanAdd { info, respond: otx }).await.is_ok(),
                    other => {
                        log::warn!("Plan Add 载荷解析失败：{other:?}");
                        false
                    }
                }
            } else {
                match PlanRemoveInfo::deserialize(&req.wrap.payload) {
                    Ok(Some(info)) => {
                        ev_tx.send(SignalEvent::PlanRemove { info, respond: otx }).await.is_ok()
                    }
                    other => {
                        log::warn!("Plan Remove 载荷解析失败：{other:?}");
                        false
                    }
                }
            };
            if !sent {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        act::ACTION_GET => {
            // C# `ActionClientMessenger.Get`(3601)：`connection.Write(serialize(GetActionStaticArg()))`
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::ActionGet { respond: otx })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        act::ACTION_SET => {
            // C# `ActionClientMessenger.Set`(3603)：`SetActionStaticArg(deserialize<string>(payload))`
            // —— C# 不 `connection.Write` → 服务端 `Reply` 就不发（对端超时），这里同样不回包
            let arg = rlinker_core::tuntap_signal::parse_string_payload(&req.wrap.payload)
                .unwrap_or_default();
            let _ = ev_tx.send(SignalEvent::ActionSet { arg }).await;
        }
        fw::FIREWALL_GET => {
            // C# `FirewallClientMessenger.Get`(3301)：`connection.Write(serialize(FirewallListInfo))`
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::FirewallRequest {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                    respond: otx,
                })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        fl::FLOW_LIST | fl::FLOW_MESSENGER | fl::FLOW_REVERSE | fl::FLOW_STOPWATCH
        | fl::FLOW_FORWARD | fl::FLOW_SOCKS5 | fl::FLOW_TUNNEL => {
            // C# `FlowClientMessenger`（2701/2702/2704/2707/2709/2715/2719）都是
            // `connection.Write(serialize(...))` → 要回包
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::FlowRequest {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                    respond: otx,
                })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        fw::FIREWALL_ADD | fw::FIREWALL_REMOVE | fw::FIREWALL_STATE => {
            // C# `FirewallClientMessenger.{Add,Remove,State}`：都不回包
            let _ = ev_tx
                .send(SignalEvent::FirewallNotify {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                })
                .await;
        }
        fd::FORWARD_GET | fd::FORWARD_TEST => {
            // C# `ForwardClientMessenger.Get`(2404) / `Test`(2409)：`connection.Write(...)` 回包
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::ForwardRequest {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                    respond: otx,
                })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        fd::FORWARD_ADD | fd::FORWARD_REMOVE | fd::FORWARD_SUB_TEST => {
            // C# `ForwardClientMessenger.{Add,Remove,SubTest}`：不回包
            let _ = ev_tx
                .send(SignalEvent::ForwardNotify {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                })
                .await;
        }
        wu::WAKEUP_GET | wu::WAKEUP_COMS | wu::WAKEUP_HIDS => {
            // C# `WakeupClientMessenger.{Get,Coms,Hids}`：`connection.Write(...)` 回包
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::WakeupRequest {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                    respond: otx,
                })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        wu::WAKEUP_ADD | wu::WAKEUP_REMOVE | wu::WAKEUP_SEND => {
            // C# `WakeupClientMessenger.{Add,Remove,Send}`：不回包
            let _ = ev_tx
                .send(SignalEvent::WakeupNotify {
                    id: req.wrap.messenger_id,
                    payload: req.wrap.payload.clone(),
                })
                .await;
        }
        acc::ACCESS | acc::ACCESS_UPDATE => {
            // C# `AccessClientMessenger.AccessUpdate` / `AccessClientMessenger.Access`：什么都不做，回 `[1]`
            req.respond(RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
        }
        acc::SET_API_PASSWORD => match rlinker_core::tuntap_signal::parse_string_payload(
            &req.wrap.payload,
        ) {
            Ok(pw) => {
                let _ = ev_tx
                    .send(SignalEvent::SetApiPassword { password: pw })
                    .await;
                req.respond(RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
            }
            Err(e) => {
                log::warn!(
                    "SetApiPassword 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                );
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
            }
        },
        acc::ACCESS_STR_UPDATE => match AccessBitsUpdateInfo::deserialize(&req.wrap.payload) {
            Ok(Some(info)) => {
                let _ = ev_tx.send(SignalEvent::AccessBitsUpdate { info }).await;
                req.respond(RESPONSE_CODE_OK, HELPER_TRUE.to_vec());
            }
            Ok(None) => {
                log::warn!("AccessStrUpdate 载荷为 null");
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
            }
            Err(e) => {
                log::warn!(
                    "AccessStrUpdate 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                );
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
            }
        },
        MESH_NODES => {
            // C# `MeshClientMessenger.Nodes`：`connection.Write(serialize(meshStore.MeshHistory.History))`
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::MeshNodes { respond: otx })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                let (code, payload) = match orx.await {
                    Ok(Some(p)) => (RESPONSE_CODE_OK, p),
                    Ok(None) => (RESPONSE_CODE_ERROR, Vec::new()),
                    Err(_) => return,
                };
                req.respond(code, payload);
            });
        }
        CONFIG_SYNC | CONFIG_SYNC_184 => match SyncInfo::deserialize(&req.wrap.payload) {
            Ok(Some(info)) => {
                if ev_tx.send(SignalEvent::ConfigSync { info }).await.is_err() {
                    log::debug!("ConfigSync 事件无法送出（上层已退出）");
                }
            }
            Ok(None) => log::warn!("ConfigSync 载荷为 null"),
            Err(e) => log::warn!(
                "ConfigSync 载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        TT_RUN => {
            // C# `TuntapClientMessenger.Run`（2200）：重启虚拟网卡设备
            if ev_tx.send(SignalEvent::TuntapRun).await.is_err() {
                log::debug!("TuntapRun 事件无法送出（上层已退出）");
            }
        }
        TT_STOP => {
            // C# `TuntapClientMessenger.Stop`（2202）：停止虚拟网卡设备
            if ev_tx.send(SignalEvent::TuntapStop).await.is_err() {
                log::debug!("TuntapStop 事件无法送出（上层已退出）");
            }
        }
        TT_UPDATE => match TuntapInfo::deserialize(&req.wrap.payload) {
            Ok(Some(info)) => {
                if ev_tx.send(SignalEvent::TuntapUpdate { info }).await.is_err() {
                    log::debug!("TuntapUpdate 事件无法送出（上层已退出）");
                }
            }
            Ok(None) => log::warn!("Tuntap Update 载荷为 null"),
            Err(e) => log::warn!(
                "Tuntap Update 载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        TT_ROUTES => {
            // C# `TuntapClientMessenger.Routes`（2216）：对端要 `CidrRoutes`（`connection.Write(serialize(CidrRoutes))`）
            let (otx, orx) = oneshot::channel();
            if ev_tx
                .send(SignalEvent::TuntapRoutes { respond: otx })
                .await
                .is_err()
            {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                match orx.await {
                    Ok(payload) => req.respond(RESPONSE_CODE_OK, payload),
                    Err(_) => {}
                }
            });
        }
        TT_ID => {
            // C# `TuntapClientMessenger.ID`（2218）：对端要 `Info.Guid`
            let (otx, orx) = oneshot::channel();
            if ev_tx.send(SignalEvent::TuntapId { respond: otx }).await.is_err() {
                req.respond(RESPONSE_CODE_ERROR, Vec::new());
                return;
            }
            tokio::spawn(async move {
                if let Ok(g) = orx.await {
                    req.respond(RESPONSE_CODE_OK, guid_payload(&g));
                }
            });
        }
        TT_SET_ID => match parse_guid_payload(&req.wrap.payload) {
            Ok(guid) => {
                if ev_tx.send(SignalEvent::TuntapSetId { guid }).await.is_err() {
                    log::debug!("TuntapSetId 事件无法送出（上层已退出）");
                }
            }
            Err(e) => log::warn!(
                "Tuntap SetID 载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        TT_SUBSCRIBE_FORWARD_TEST => {
            // C# `TuntapClientMessenger.SubscribeForwardTest`（2214）：对端请本机跑转发连通测试，
            // 跑完把填好 `Error` 的 `TuntapForwardTestWrapInfo` 回给对端
            match ForwardTestWrapInfo::deserialize(&req.wrap.payload) {
                Ok(Some(wrap)) => {
                    let (otx, orx) = oneshot::channel();
                    if ev_tx
                        .send(SignalEvent::TuntapForwardTest { wrap, respond: otx })
                        .await
                        .is_err()
                    {
                        req.respond(RESPONSE_CODE_ERROR, Vec::new());
                        return;
                    }
                    tokio::spawn(async move {
                        if let Ok(payload) = orx.await {
                            req.respond(RESPONSE_CODE_OK, payload);
                        }
                    });
                }
                Ok(None) => log::warn!("Tuntap SubscribeForwardTest 载荷为 null"),
                Err(e) => log::warn!(
                    "Tuntap SubscribeForwardTest 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        TT_LEASE_CHANGE => {
            // C# `TuntapClientMessenger.LeaseChange`（2211）：同组网段变了 → 重新申请 IP
            if ev_tx.send(SignalEvent::LeaseChange).await.is_err() {
                log::debug!("LeaseChange 事件无法送出（上层已退出）");
            }
        }
        DECENTER_NOTIFY => {
            // C# `DecenterClientMessenger.Notify`（2814，服务端广播同组某端的新数据）
            match DecenterSyncInfo::deserialize(&req.wrap.payload) {
                Ok(Some(i)) => {
                    if ev_tx
                        .send(SignalEvent::DecenterNotify {
                            name: i.name,
                            data: i.data,
                        })
                        .await
                        .is_err()
                    {
                        log::debug!("decenter Notify 事件无法送出（上层已退出）");
                    }
                }
                Ok(None) => log::warn!("decenter Notify 载荷为 null"),
                Err(e) => log::warn!(
                    "decenter Notify 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        rev::GET => {
            // C# `ReverseClientMessenger.Get`（2306）：回 `List<ReverseInfo>`（**不发** reply：`connection.Write` 直接写）
            req.respond(RESPONSE_CODE_OK, reverse_infos_payload(&reverse.get_all()));
        }
        rev::ADD_CLIENT => {
            // C# `ReverseClientMessenger.AddClient`（2307）：加进 store → 回 `[1]`
            match rlinker_core::reverse_signal::ReverseInfo::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    let id = info.id;
                    reverse.add(info);
                    log::info!("reverse AddClient：id={id} 已加入本机穿透列表");
                }
                Ok(None) => log::warn!("reverse AddClient 载荷为 null"),
                Err(e) => log::warn!(
                    "reverse AddClient 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
            req.respond(RESPONSE_CODE_OK, vec![1]);
        }
        rev::REMOVE_CLIENT => {
            // C# `ReverseClientMessenger.RemoveClient`（2309）：载荷 = int32 Id → 删 → 回 `[1]`
            let mut r = rlinker_core::memorypack::MpReader::new(&req.wrap.payload);
            match r.i32() {
                Ok(id) => {
                    let ok = reverse.remove(id);
                    log::info!("reverse RemoveClient：id={id} 结果={ok}");
                }
                Err(e) => log::warn!("reverse RemoveClient 载荷解析失败: {e}"),
            }
            req.respond(RESPONSE_CODE_OK, vec![1]);
        }
        rev::START_CLIENT => {
            // C# `ReverseClientMessenger.StartClient`（2313）：载荷 = int32 Id → 发 `2349 StartForward`
            let mut r = rlinker_core::memorypack::MpReader::new(&req.wrap.payload);
            match r.i32() {
                Ok(id) => {
                    let reverse = reverse.clone();
                    let messenger = messenger.clone();
                    tokio::spawn(async move {
                        reverse.start(&messenger, id).await;
                    });
                }
                Err(e) => log::warn!("reverse StartClient 载荷解析失败: {e}"),
            }
        }
        rev::STOP_CLIENT => {
            // C# `ReverseClientMessenger.StopClient`（2315）：载荷 = int32 Id → 发 `2351 StopForward`
            let mut r = rlinker_core::memorypack::MpReader::new(&req.wrap.payload);
            match r.i32() {
                Ok(id) => {
                    let reverse = reverse.clone();
                    let messenger = messenger.clone();
                    tokio::spawn(async move {
                        reverse.stop(&messenger, id).await;
                    });
                }
                Err(e) => log::warn!("reverse StopClient 载荷解析失败: {e}"),
            }
        }
        rev::TEST_CLIENT => {
            // C# `ReverseClientMessenger.TestClient`（2311）：跑 `SubscribeTest`（TCP 连本地服务 500ms）
            let reverse = reverse.clone();
            tokio::spawn(async move {
                reverse.test_local().await;
            });
        }
        rev::PROXY => {
            // C# `ReverseClientMessenger.Proxy`（2352）：`ReverseProxyInfo` → 回连节点 + 连本机服务 → 双向透传；
            // **总是回 `[1]`**（C# `connection.Write(Helper.TrueArray)`）
            match ReverseProxyInfo::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    log::info!(
                        "reverse Proxy：id={} domain={:?} port={} proto={} addr={:?}",
                        info.id,
                        info.domain,
                        info.remote_port,
                        info.protocol_type,
                        info.addr
                    );
                    let reverse = reverse.clone();
                    tokio::spawn(async move {
                        reverse.handle_proxy(&info, conn_addr).await;
                    });
                }
                Ok(None) => log::warn!("reverse Proxy 载荷为 null"),
                Err(e) => log::warn!(
                    "reverse Proxy 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
            req.respond(RESPONSE_CODE_OK, vec![1]);
        }
        upd::CONFIRM => {
            // C# `UpdaterClientMessenger.Confirm`（2604）：`UpdaterConfirmInfo` → `updaterTransfer.Confirm(confirm.Version)`
            match UpdaterConfirmInfo::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    log::info!(
                        "updater Confirm：machine_id={:?} version={:?}（→ 通知上层）",
                        info.machine_id,
                        info.version
                    );
                    if ev_tx.send(SignalEvent::UpdaterConfirm { info }).await.is_err() {
                        log::debug!("UpdaterConfirm 事件无法送出（上层已退出）");
                    }
                }
                Ok(None) => log::warn!("updater Confirm 载荷为 null"),
                Err(e) => log::warn!(
                    "updater Confirm 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        upd::UPDATE => {
            // C# `UpdaterClientMessenger.Update`（2602）：`UpdaterInfo` → `updaterTransfer.Update(info)`
            match UpdaterInfo::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    if ev_tx.send(SignalEvent::UpdaterUpdate { info }).await.is_err() {
                        log::debug!("UpdaterUpdate 事件无法送出（上层已退出）");
                    }
                }
                Ok(None) => log::warn!("updater Update 载荷为 null"),
                Err(e) => log::warn!(
                    "updater Update 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        upd::UPDATE170 => {
            // C# `UpdaterClientMessenger.Update170`（2616）：`UpdaterInfo170` → `updaterTransfer.Update(info)`
            match UpdaterInfo170::deserialize(&req.wrap.payload) {
                Ok(Some(info)) => {
                    if ev_tx.send(SignalEvent::UpdaterUpdate170 { info }).await.is_err() {
                        log::debug!("UpdaterUpdate170 事件无法送出（上层已退出）");
                    }
                }
                Ok(None) => log::warn!("updater Update170 载荷为 null"),
                Err(e) => log::warn!(
                    "updater Update170 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        upd::EXIT => {
            // C# `UpdaterClientMessenger.Exit`（2606）：`Helper.AppExit(1)`
            log::warn!("updater Exit：收到重启指令（→ 通知上层退出进程）");
            if ev_tx.send(SignalEvent::UpdaterExit).await.is_err() {
                log::debug!("UpdaterExit 事件无法送出（上层已退出）");
            }
        }
        upd::SUBSCRIBE => {
            // C# `UpdaterClientMessenger.Subscribe`（2610）：载荷 = 订阅者机 ID（string）
            let mut r = rlinker_core::memorypack::MpReader::new(&req.wrap.payload);
            match r.string() {
                Ok(machine_id) => {
                    let machine_id = machine_id.unwrap_or_default();
                    if ev_tx
                        .send(SignalEvent::UpdaterSubscribe { machine_id })
                        .await
                        .is_err()
                    {
                        log::debug!("UpdaterSubscribe 事件无法送出（上层已退出）");
                    }
                }
                Err(e) => log::warn!(
                    "updater Subscribe 载荷解析失败（{} 字节）: {e}",
                    req.wrap.payload.len()
                ),
            }
        }
        upd::CHECK => {
            // C# `UpdaterClientMessenger.Check`（2612）：`updaterTransfer.Check()`（无载荷）
            if ev_tx.send(SignalEvent::UpdaterCheck).await.is_err() {
                log::debug!("UpdaterCheck 事件无法送出（上层已退出）");
            }
        }
        // C# `SignInClientMessenger.Name`（`3 SetName`）：服务端转发来的改名通知 → 改本机名 + ReSignIn
        SIGNIN_SET_NAME => match SignInConfigSetNameInfo::deserialize(&req.wrap.payload) {
            Ok(Some(info)) => {
                if ev_tx.send(SignalEvent::SignInSetName(info)).await.is_err() {
                    log::debug!("SignInSetName 事件无法送出（上层已退出）");
                }
            }
            Ok(None) => log::warn!("SetName 请求载荷为 null"),
            Err(e) => log::warn!(
                "SetName 请求载荷解析失败（{} 字节）: {e}",
                req.wrap.payload.len()
            ),
        },
        other => {
            log::warn!(
                "收到未知 messenger 请求 messenger_id={other}（reply={}，{} 字节）",
                req.wrap.reply,
                req.wrap.payload.len()
            );
            // C# `MessengerResolver.Receive`：没这个插件且要求回复 → NOT_FOUND
            if req.wrap.reply {
                req.respond(RESPONSE_CODE_NOT_FOUND, Vec::new());
            }
        }    }
}

/// 解析 `List<TunnelTransportItemInfo>`（`2015/2016` 的载荷）。
fn parse_transport_items_payload(data: &[u8]) -> Result<Vec<TunnelTransportItemInfo>, String> {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = TunnelTransportItemInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

/// 解析 `List<PortMappingInfo>`（`2019/2021/2022` 的载荷）。
fn parse_port_mappings_payload(data: &[u8]) -> Result<Vec<PortMappingInfo>, String> {
    let mut r = rlinker_core::memorypack::MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = PortMappingInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

