//! 内嵌 Web 配置面板 + JSON API（多端共用同一配置入口：Tauri/手机/浏览器/嵌入式）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use rlinker_core::vnet;
use rlinker_rt::forward_proxy::ForwardProxy;
use rlinker_rt::tuntap_proxy::TuntapProxy;
use rlinker_rt::transfer::Transfer;
use rlinker_rt::tun::VnetDevice;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub machine_id: String,
    /// 机名（登录 `SignInfo.MachineName`，默认 = `machine_id`）
    #[serde(default)]
    pub machine_name: String,
    /// 分组编号（登录 `SignInfo.GroupId`，默认 `default`；服务端只在同组间转发打洞信令）
    #[serde(default)]
    pub group_id: String,
    pub server_host: String,
    /// 第 183 步：C# `client.json` 的 `Servers[]`（`SignInClientServerInfo` 数组形态）。
    /// 本项目以扁平字段（`server_host`/`server_host1`/`server_hosts`/`userid`/`super_key`/`super_password`）为主，
    /// 这里多存一份 C# 形态：载入时 `Servers[0]` 有值就补扁平字段（`servers_apply_first`），落盘时由扁平字段回写（`servers_sync_first`）。
    #[serde(default, rename = "Servers")]
    pub servers: Vec<AgentServerCfg>,
    pub control_port: u16,
    /// C# `SignInClientServerInfo.Host1`（第二信令地址；登录失败时依次尝试）
    #[serde(default)]
    pub server_host1: String,
    /// C# `SignInClientServerInfo.Hosts`（更多备用地址；`17 Exp` 也会改写它，持久化）
    #[serde(default)]
    pub server_hosts: Vec<String>,
    pub beacon_port: u16,
    pub web_port: u16,
    /// 面板 HTTPS（自签证书；**同一端口**同时接受 `http://` 与 `https://`，见 `serve()`）
    #[serde(default)]
    pub web_tls: bool,
    /// 写进证书 SAN 的额外名字（域名 / 云主机公网 IP；默认只含 localhost + 本机网卡 IPv4）
    #[serde(default)]
    pub web_tls_sans: Vec<String>,
    /// 面板登录用户名（`dhrust::net::panel::PanelSession`：账号 + 口令换会话令牌；空 → `admin`）
    #[serde(default)]
    pub web_user: String,
    /// 面板登录口令（空 → 启动时随机生成并打印到日志）
    #[serde(default)]
    pub web_password: String,
    /// UDP 隧道是否启用 KCP 可靠层（默认关，新打洞隧道的双方一致）
    #[serde(default)]
    pub kcp: bool,
    /// UDP 隧道是否启用块级 FEC（默认关；优 先于 kcp）
    #[serde(default)]
    pub fec: bool,
    /// P2P 失败时是否回退到服务端中继（TcpRelay）
    #[serde(default)]
    pub relay: bool,
    /// 跳过 P2P，直接走服务端中继（仅调试/受限网络）
    #[serde(default)]
    pub relay_only: bool,
    /// C# `SignInClientServerInfo.SuperKey`（登录 args `signin-key`；C# DEBUG 默认 `Helper.GlobalString` = "snltty"）
    #[serde(default)]
    pub super_key: String,
    /// C# `SignInClientServerInfo.SuperPassword`（登录 args `signin-password`）
    #[serde(default)]
    pub super_password: String,
    /// C# `SignInClientGroupInfo.Password`（登录 args `signin-gpwd`；非空白 → 服务端把分组改写成 `{group}->{pwd}`）
    #[serde(default)]
    pub group_password: String,
    /// C# `SignInClientServerInfo.UserId`（登录 args `userid`）
    #[serde(default)]
    pub userid: String,
    /// C# `SignInClientStore.Avatar`（登录 args `avatar`）
    #[serde(default)]
    pub avatar: String,
    /// C# `ConfigClientInfo.OnlyNode`（仅中继节点模式；C# 在配置导出时用它决定是否带 ApiPassword）
    #[serde(default)]
    pub only_node: bool,
    /// C# `RunningConfigInfo.Relay.DefaultNodeId`（`IRelayClientStore.DefaultNodeId`）
    #[serde(default)]
    pub relay_default_node_id: String,
    /// C# `RunningConfigInfo.Relay.DefaultProtocol`（`TunnelProtocolType`，`None = 0`）
    #[serde(default)]
    pub relay_default_protocol: u8,
    /// 虚拟网卡默认启用（用户口径「虚拟网卡是要默认就启用吧」：默认 true —— 启动即建虚拟网卡，
    /// 免每次手动点「启动」；置 false 关掉）
    #[serde(default = "default_true")]
    pub vnet_auto: bool,
    /// 本机虚拟网卡 IP（C# `TuntapConfigInfo.IP`；空 = 等租约/上报）
    #[serde(default)]
    pub vnet_vip: String,
    /// 虚拟网卡前缀（C# `TuntapConfigInfo.PrefixLength`，默认 24）
    #[serde(default = "default_vnet_prefix")]
    pub vnet_prefix: u8,
    /// 虚拟网卡名（C# `TuntapConfigInfo.Name`，默认 `rlinker`）
    #[serde(default)]
    pub vnet_name: String,
    /// 第 199 步：本组网段的**本地存档**（旧版单值；保留兼容，始终 = 当前分组的存档）。
    /// 服务端重启/丢了网段时用它回推，而不是回退默认 `10.18.18.1/24`（否则「改过的网段重启又还原」）。
    #[serde(default)]
    pub vnet_network: Option<serde_json::Value>,
    /// 第 200 步：**按分组 id** 的网段存档（C# `RunningConfigInfo.Leases` = `leaseClientStore`，`Dictionary<string, LeaseInfo>`）。
    /// 一个客户端同一时间只属于一个分组（C# `Group => Groups[0]`），但**换组**后不能把 A 组网段推给 B 组。
    #[serde(default)]
    pub vnet_networks: HashMap<String, serde_json::Value>,
    /// 第 200 步：**按分组 id** 的 IP 配置存档（C# `TuntapConfigInfo.Group2IP`，`Dictionary<string, TuntapGroup2IPInfo>`：
    /// IP / PrefixLength / Name）。换组时先 `SetGroupIP`（旧组入档）再 `LoadGroupIP`（新组套用）。
    #[serde(default)]
    pub vnet_group_ip: HashMap<String, serde_json::Value>,
    /// **默认组网**：自动连接（C# `TuntapSwitch.AutoConnect = 8`）。默认 true：
    /// 同组在线、已拿到虚拟 IP 的对端若还没隧道，自动发起 tuntap 通道打洞（登录后 + 30s 周期）
    #[serde(default = "default_true")]
    pub vnet_auto_connect: bool,
    /// **广播/多播走发现中继**（C# `TuntapSwitch.Multicast = 16`，默认 false = 广播/多播包 `SendAll` 发给所有对端）。
    /// 开 = 广播/多播包也按「IP→对端」表查/建通道（C# `TuntapProxy.InputPacket` 的 else 分支，配合 `linker.discovery`）
    #[serde(default)]
    pub vnet_multicast: bool,
    /// 客户端自动升级（第 134 步）：**服务端面板地址**（如 `http://1.2.3.4:61805`）；
    /// 空 = 按 `server_host` + 服务端面板默认端口 `61805` 推导
    #[serde(default)]
    pub upgrade_url: String,
    /// 自动升级检查周期（秒，默认 1800）
    #[serde(default = "default_upgrade_interval")]
    pub upgrade_interval: u64,
    /// 是否启用自动升级（默认 true：定时问服务端「客户端升级包」有无新版本，有就下载 → `Upgrade/` → 自动替换重启）
    #[serde(default = "default_true")]
    pub upgrade_auto: bool,
    /// 局域网发现中继（第 138 步；C# `TuntapInfo.Discoverys`）：每项 `{name, disabled, lan_ips}`；
    /// 空 = 用 `rlinker_core::discovery::presets()`（C# `TuntapDiscoveryTransfer.BuildDefaults`）
    #[serde(default)]
    pub vnet_discoverys: Vec<DiscoverySaveCfg>,
    /// 广播/多播泛洪的**省流量上限**（第 138 步）：每秒最多发多少个广播/多播包（默认 200，0 = 不限）。
    /// 同包 500ms 内去重是固定值；丢掉只做聚合计数（最多 30s 一条日志）
    #[serde(default = "default_broadcast_pps")]
    pub vnet_broadcast_pps: u32,
    /// **源代理**（第 146 步；C# `TuntapConfig.SrcProxy` = `TuntapInfo.Switch` 的 `SrcProxy` 位 1024）：
    /// 开 = 把「本机 → 对端」的 TCP 连接拦下走本机代理端口（三层转四层，`LinkerSrcProxy`）；
    /// 需**双方都开**（C# `TuntapProxy.TestIp` 还要求对端 `TuntapInfo.Switch` 带 `SrcProxy` 位）
    #[serde(default)]
    pub vnet_src_proxy: bool,
    /// 本机 LAN 列表（第 149 步；C# `TuntapConfigInfo.Lans`）：`/api/vnet` 上报的 `lans`、`SetMaps`（假/真网段
    /// 映射）、`SetNat`（`LinkerDstProxy` 的目标网段）都用它；`map_ip` 空 / `0.0.0.0` = 不映射
    #[serde(default)]
    pub vnet_lans: Vec<VnetLanCfg>,
    /// 禁用 NAT（第 149 步；C# `TuntapSwitch.DisableNat = 32`）：true → `SetNat` 不启目标代理（`LinkerDstProxy`）
    #[serde(default)]
    pub vnet_disable_nat: bool,
    /// 日志级别（第 150 步；C# `ConfigCommonInfo.LoggerType` = `LoggerTypes` 数值 0~4）。
    /// **-1 = 未设置**：按环境变量 `RUST_LOG` / 默认 Info 推导（dhrust `level_from_env()`）；
    /// ★ 偏差：C# 默认 Release=WARNING、Debug=DEBUG，这里默认 Info。
    #[serde(default = "default_logger_type")]
    pub log_level: i32,
    /// 内存环形日志条数上限（第 150 步；C# `ConfigCommonInfo.LoggerSize`，默认 100）
    #[serde(default = "default_logger_size")]
    pub log_size: usize,
    // ==================== 第 156 步：子系统配置统一落盘 ====================
    // C# 这些分别落在 LiteDB 的集合（`configs/db.db`：`forward`/`firewall`/`wakeup`/`plan`）
    // 或 `configs/client.json`（`AccessBits`/`FullAccess`/`CApi.ApiPassword`/`Socks5.Port`/`Action.Arg`）；
    // 本项目统一并进 `rlinker-agent.config.json`（**文件格式不互通**，偏差已登记）。
    /// C# `ForwardClientStore`（LiteDB `forward`）：端口转发项（2403~2412）。
    #[serde(default)]
    pub forward_items: Vec<rlinker_core::forward_signal::ForwardItemInfo>,
    /// C# `FirewallClientStore`（LiteDB `firewall`）：防火墙规则。
    #[serde(default)]
    pub firewall_rules: Vec<rlinker_core::firewall_signal::FirewallRuleInfo>,
    /// 第 178 步：C# `FirewallRuleInfo.Checked`（存在 LiteDB 里、重启仍在）——
    /// 本项目线格式的 11 成员不含 `Checked`（= C# `FirewallRuleInfoFormatter`），所以单独存一份勾选的规则 Id。
    #[serde(default)]
    pub firewall_checked: Vec<String>,
    /// C# `RunningConfigInfo.Firewall.State`（`LinkerFirewallState`，默认 1 = Disabled 恒放行）。
    #[serde(default = "default_firewall_state")]
    pub firewall_state: i32,
    /// C# `WakeupClientStore`（LiteDB `wakeup`）：唤醒项（WOL/COM/HID）。
    #[serde(default)]
    pub wakeups: Vec<rlinker_core::wakeup_signal::WakeupInfo>,
    /// C# `PlanStore`（LiteDB `plan`）：计划任务。
    #[serde(default)]
    pub plans: Vec<rlinker_core::plan_signal::PlanInfo>,
    /// C# `Action.Args[host]`（`ActionClientStore.SetActionStaticArg`）：动作**静态**参数（按主机）。
    #[serde(default)]
    pub action_arg: String,
    /// 第 169 步：C# `Action.Arg`（`ActionClientStore.SetActionDynamicArg` → `Confirm()` 落盘）：
    /// 动作**动态**参数（登录 args 里 `SNLTTY_ACTION_ARGS` 优先用它）。
    #[serde(default)]
    pub action_dyn_arg: String,
    /// C# `Socks5ConfigInfo.Port`（`socks5/Config.cs:11`，默认 **1805**）。
    #[serde(default = "default_socks5_port")]
    pub socks5_port: i32,
    /// C# `ConfigClientInfo.FullAccess`（`api/Config.cs`，默认 `true`）。
    #[serde(default = "default_true")]
    pub access_full: bool,
    /// C# `ConfigClientInfo.AccessBits`（`BitArray`；本项目存 `{len, words}`）。
    #[serde(default)]
    pub access_bits: Option<rlinker_core::access_signal::BitArrayWire>,
    /// C# `ApiClientInfo.ApiPassword`（`ApiStore.SetApiPassword`；空 = 未设置）。
    #[serde(default)]
    pub api_password: String,
    /// 第 163 步：C# `RunningConfig.Data.MeshHistory.History`（`MeshStore.AddHistory/RemoveHistorys` 的持久化面）。
    #[serde(default)]
    pub mesh_history: Vec<String>,
    /// 第 159 步：C# `ConfigCommonInfo.Install`（`ConfigApiController.Install` 跑过一次就置 `true`，
    /// 之后再来 `Install` 直接返回 true、不覆盖已装好的配置）。
    #[serde(default)]
    pub install: bool,
    /// 第 159 步：C# `ConfigCommonInfo.Modes`（本安装包支持的模式，C# 是 `["client","server"]`；本项目 agent 只有客户端）。
    #[serde(default)]
    pub modes: Vec<String>,
}

/// C# `LinkerFirewallState.Disabled`（= 1；默认恒放行）
fn default_firewall_state() -> i32 {
    1
}

/// C# `Socks5ConfigInfo.Port` 默认 1805
fn default_socks5_port() -> i32 {
    1805
}

/// 本机 LAN 配置项（第 149 步；对应 C# `TuntapLanInfo` 的 `IP/PrefixLength/Disabled/MapIP/MapPrefixLength/Remark`）。
/// `ip`/`map_ip` 写 IPv4 字符串（如 `192.168.1.0`）；空或 `0.0.0.0` = `IPAddress.Any`。
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct VnetLanCfg {
    pub ip: String,
    pub prefix_length: u8,
    pub disabled: bool,
    pub map_ip: String,
    pub map_prefix_length: u8,
    pub remark: String,
}

impl VnetLanCfg {
    /// 转成 core 的 `LanInfo`（C# `TuntapLanInfo`；解析不了的 IP → `0.0.0.0` = Any）
    pub fn to_lan_info(&self) -> rlinker_core::tuntap_signal::LanInfo {
        let p = |s: &str| {
            s.trim()
                .parse::<Ipv4Addr>()
                .ok()
                .map(|v| v.octets())
                .unwrap_or([0, 0, 0, 0])
        };
        let pl = if self.prefix_length == 0 { 24 } else { self.prefix_length };
        let mpl = if self.map_prefix_length == 0 {
            pl
        } else {
            self.map_prefix_length
        };
        rlinker_core::tuntap_signal::LanInfo {
            ip: Some(p(&self.ip)),
            prefix_length: pl,
            disabled: self.disabled,
            exists: false,
            error: String::new(),
            map_ip: Some(p(&self.map_ip)),
            map_prefix_length: mpl,
            remark: self.remark.clone(),
        }
    }
}

fn default_true() -> bool {
    true
}
/// 日志级别未设置（→ 按 `RUST_LOG` / 默认 Info 推导）
fn default_logger_type() -> i32 {
    -1
}
/// C# `ConfigCommonInfo.LoggerSize` 默认 100
fn default_logger_size() -> usize {
    rlinker_core::logger_ring::DEFAULT_LOGGER_SIZE
}
fn default_upgrade_interval() -> u64 {
    1800
}
fn default_vnet_prefix() -> u8 {
    24
}
fn default_broadcast_pps() -> u32 {
    DEFAULT_BROADCAST_PPS
}

/// C# `DiscoveryProtocolSaveInfo` 的持久化形态（3 个成员：`Name` / `Disabled` / `LanIps`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoverySaveCfg {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub lan_ips: Vec<String>,
}

/// C# `TuntapDiscoveryTransfer.BuildDefaults`：保存列表为空 → 全用预设（`Disabled=false`、无 `LanIps`）；
/// 否则「保存的 ∪ 预设」（按 `Name` 去重，保存项优先）。
pub fn effective_discoverys(cfg: &AgentConfig) -> Vec<DiscoverySaveCfg> {
    let mut out: Vec<DiscoverySaveCfg> = cfg
        .vnet_discoverys
        .iter()
        .filter(|d| !d.name.trim().is_empty())
        .cloned()
        .collect();
    if out.is_empty() {
        return rlinker_core::discovery::presets()
            .into_iter()
            .map(|p| DiscoverySaveCfg {
                name: p.name,
                disabled: p.disabled,
                lan_ips: Vec::new(),
            })
            .collect();
    }
    for p in rlinker_core::discovery::presets() {
        if !out.iter().any(|d| d.name == p.name) {
            out.push(DiscoverySaveCfg {
                name: p.name,
                disabled: p.disabled,
                lan_ips: Vec::new(),
            });
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnInfo {
    pub peer: String,
    pub protocol: String,
    pub remote_addr: String,
    pub transport: String,
    pub kcp: bool,
    pub fec: bool,
    /// 事务（通道名）：`tuntap` / `forward` / `socks5` / `default`（C# `ITunnelConnection.TransactionId`）
    pub transaction_id: String,
    /// C# `ITunnelConnection.SSL`（是否加密）
    pub ssl: bool,
    /// C# `TunnelType`：0=P2P 打洞 / 1=中继 / 2=节点
    #[serde(rename = "type")]
    pub type_: u8,
    /// 连接是否已关闭（`/api/status` 过滤已断开的连接）
    #[serde(skip)]
    pub closed: Option<Arc<AtomicBool>>,
    /// 发送/接收字节累计（「与[x]的链接」窗口按两次采样算 B/s）
    #[serde(skip)]
    pub tx_bytes: Arc<AtomicU64>,
    #[serde(skip)]
    pub rx_bytes: Arc<AtomicU64>,
    /// C# `ITunnelConnection.Delay`：隧道级 PING/PONG 往返毫秒（-1 = 还没测到）
    #[serde(skip)]
    pub delay: Arc<AtomicI32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForwardInfo {
    pub peer: String,
    pub local_port: u16,
    pub target: String,
}

/// 虚拟网卡子网路由：`network/prefix` → 对端机 ID（点对网/网对网）。
#[derive(Clone, Debug)]
pub struct VnetRoute {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub peer: String,
}

/// 虚拟网卡（L3 路由）状态。
pub struct VnetState {
    /// 本机虚拟 IP
    pub my_vip: Option<IpAddr>,
    /// 本机虚拟网段前缀（默认 24）
    pub my_prefix: u8,
    /// 对端虚拟 IP → 对端机 ID（精确匹配）
    pub peer_vips: HashMap<IpAddr, String>,
    /// 子网路由（最长前缀匹配）
    pub routes: Vec<VnetRoute>,
    /// 对端上报的 LAN 网段（`/api/vnet` 的 `lans` 字段）：机 ID → [(网络号, 前缀)]
    pub peer_lans: HashMap<String, Vec<(Ipv4Addr, u8)>>,
    /// 由 `peer_lans` 经 `core::tuntap_cidr::parse_ips`（C# ParseIPs 1:1）派生出的路由
    pub derived_routes: Vec<VnetRoute>,
    /// C# `TuntapCidrDecenterManager`：CIDR 表（网段/虚拟 IP → 机 ID）+ 隧道表
    pub decenter: rlinker_core::tuntap_cidr::TuntapCidrDecenter,
    /// C# `TuntapCidrDecenterManager.routeItems`：已下发给系统网卡的路由项（`(网段, 前缀)`）
    pub route_items: Vec<(Ipv4Addr, u8)>,
    /// decenter 同步来的对端 `TuntapInfo`（C# `TuntapDecenter.Infos`）：机 ID → 信息
    pub peer_infos: HashMap<String, rlinker_core::tuntap_signal::TuntapInfo>,
    /// 本机 tuntap 配置的 `Guid`（C# `TuntapConfigTransfer.Info.Guid`；`ID`/`SetID` 消息用，默认全 0）
    pub tuntap_id: [u8; 16],
    /// 本机租约/网络配置（C# `TuntapConfigTransfer.networkInfo`）：`vlsm_status` 与 `subs` 决定 VLSM 钩子的开关
    pub lease_info: Option<rlinker_core::tuntap_signal::LeaseInfo>,
    /// C# `LinkerTunPacketHookVlsm`：VLSM 包钩子（第 16 步 core 1:1 移植，此处接线到收包写设备/发包读设备）
    pub vlsm: rlinker_core::tuntap_vlsm::VlsmHook,
    /// C# `LinkerDstMapping`（`linker.nat` 的网段映射，第 141 步）：
    /// 网卡读包后 `to_fake_dst`（源地址换假 IP）、写网卡前 `to_real_dst`（目的地址换真 IP）
    pub dst_map: rlinker_core::nat::LinkerDstMapping,
    /// 本机 `TuntapConfigInfo.Lans` 的快照（第 151 步；C# `TuntapAdapter.SetMaps` 的数据源）：
    /// `set_maps` 从 `AgentConfig.vnet_lans` 刷新它，再转 `DstMapInfo` → `dst_map.set_dsts`
    pub local_lans: Vec<rlinker_core::tuntap_signal::LanInfo>,
    /// C# `TuntapInfo.Delay`（本地字段、不上线）：各端的 ICMP 往返毫秒（-1 = 不通）；机 ID → 毫秒。
    /// 由 `ping_peers`（C# `TuntapPingTransfer.Ping`）写、`/api/vnet` 暴露
    pub delays: HashMap<String, i32>,
    /// 第 194 步：虚拟网段冲突列表（本机别的网卡占了同一网段，典型是同一台机器上跑着 C# 版 `linker.exe`
    /// 的 wintun 网卡 `linker` `10.18.18.x/24`）→ `/api/vnet` 的 `conflicts` + 面板提示
    pub conflicts: Vec<String>,
    /// 第 194 步：ping 不通时本端自修复（重写防火墙规则）的上次时间（毫秒）与累计次数
    pub last_fw_repair_ms: u64,
    pub fw_repair_count: u32,
    /// 第 196 步：检测到「同组两台机器同一个虚拟 IP」时本端迁走（重新申请空闲 IP）的上次时间（毫秒）
    pub last_dup_fix_ms: u64,
    /// 第 210 步：各对端**连续**几轮 ping 不通（`ping_peers` 每 30s 一轮）；成功/无隧道即清零。
    /// 连续 2 轮才确认「ICMP 不通」→ 才重写防火墙 / 重建隧道（单次超时多是大流量拥塞，如远程桌面）。
    pub ping_fail_streak: HashMap<String, u32>,
    /// C# `TuntapInfo.Switch` 的位（`SWITCH_AUTO_CONNECT = 8`，默认 0 = 不开自动连接）
    pub tuntap_switch: i32,
    /// 最近收到的 IP 包记录（诊断用，最多 256 条）
    pub rx: Vec<serde_json::Value>,
    /// 当前虚拟网卡设备（系统 TUN 或 loopback）
    pub device: Option<Arc<VnetDevice>>,
    /// 设备侧读包 → 隧道的桥接任务
    pub bridge: Option<tokio::task::JoinHandle<()>>,
    pub device_name: Option<String>,
    pub device_kind: Option<String>,
}

impl Default for VnetState {
    fn default() -> Self {
        Self {
            my_vip: None,
            my_prefix: 24,
            peer_vips: HashMap::new(),
            routes: Vec::new(),
            peer_lans: HashMap::new(),
            derived_routes: Vec::new(),
            decenter: rlinker_core::tuntap_cidr::TuntapCidrDecenter::new(),
            route_items: Vec::new(),
            peer_infos: HashMap::new(),
            tuntap_id: [0u8; 16],
            lease_info: None,
            vlsm: rlinker_core::tuntap_vlsm::VlsmHook::new(),
            dst_map: rlinker_core::nat::LinkerDstMapping::new(),
            local_lans: Vec::new(),
            delays: HashMap::new(),
            conflicts: Vec::new(),
            last_fw_repair_ms: 0,
            fw_repair_count: 0,
            last_dup_fix_ms: 0,
            ping_fail_streak: HashMap::new(),
            tuntap_switch: 0,
            rx: Vec::new(),
            device: None,
            bridge: None,
            device_name: None,
            device_kind: None,
        }
    }
}

/// 已启动虚拟网卡设备的信息。
#[derive(Clone, Serialize)]
pub struct VnetDeviceInfo {
    pub kind: String,
    pub name: String,
    /// 地址/路由自动配置的错误（设备本身已创建成功）
    pub config_errors: Vec<String>,
}

fn push_rx(vn: &mut VnetState, v: serde_json::Value) {
    if vn.rx.len() >= 256 {
        vn.rx.remove(0);
    }
    vn.rx.push(v);
}

/// 解析目标 IPv4 地址应走哪个对端：VIP 精确匹配 → C# `TuntapCidrDecenterManager.FindValue`
/// （CIDR 表：LAN 网段 + 各机虚拟 IP `/32`，最长前缀）→ 显式子网路由最长前缀匹配。
pub fn resolve_peer(vn: &VnetState, dst: Ipv4Addr) -> Option<String> {
    if let Some(peer) = vn.peer_vips.get(&IpAddr::V4(dst)) {
        return Some(peer.clone());
    }
    if let Some((machine, _, _)) = vn
        .decenter
        .find_value(rlinker_core::tuntap::to_value(&dst.octets()))
    {
        return Some(machine);
    }
    let entries: Vec<(Ipv4Addr, u8, &str)> = vn
        .routes
        .iter()
        .chain(vn.derived_routes.iter())
        .map(|r| (r.network, r.prefix, r.peer.as_str()))
        .collect();
    let idx = vnet::match_route(dst, &entries)?;
    Some(entries[idx].2.to_string())
}

/// 内置**默认虚拟网段**（第 136 步）：服务端本分组还没配过网段时，客户端自动把它推上去，
/// 从而「零配置就自动分到 IP」（C# 是管理员在「配置本组的网络」里配一次，或客户端用本机
/// `Leases[group]` 兜底；本项目首次没有任何存档，就用这个默认值；可在「配置本组的网络」里改）。
pub const DEFAULT_VNET_NETWORK: ([u8; 4], u8) = ([10, 18, 18, 1], 24);

/// 自动申请虚拟 IP（对齐 C# `TuntapConfigTransfer.LeaseIP()` / `RefreshIPAsync()`）：
/// 1. `LeaseGetNetwork` 取本分组网段；服务端没配过 → 推一个网段上去（默认 `10.18.18.1/24`）；
/// 2. `LeaseIP` 申请地址（带本机当前 IP/前缀/网卡名，C# 同参）→ 写 `vnet.my_vip`；
/// 3. 持久化到 `rlinker-agent.config.json`，并把新地址配到运行中的系统虚拟网卡 + 同步系统路由。
///
/// 调用点：登录成功、`LeaseChange`、以及每 60s 租约续期循环里「本机还没拿到 IP」时重试。
pub async fn auto_lease_ip(
    state: &Arc<AppState>,
    reason: &str,
) -> Result<Option<(Ipv4Addr, u8)>, String> {
    use rlinker_core::tuntap_signal::LeaseInfo;
    let Some(t) = state.get_transfer() else {
        return Err("尚未连接信令".to_string());
    };
    let my_id = state.config.lock().unwrap().machine_id.clone();
    // 1) 取本分组网段（C# `GetNetwork`）
    let mut net = t.signal.lease_get_network().await;
    let missing = match &net {
        Some(i) => matches!(i.ip, None | Some([0, 0, 0, 0])),
        None => true,
    };
    if missing {
        // 第 199 步：先用**本地存档的网段**回推（= C# `LeaseClientTreansfer.LeaseExpTask`：`GetNetwork()` 拿到 Any →
        // `leaseClientStore.Get(groupId)` 有值就 `AddNetwork(info)` 回推）；只有从没存过才用默认 `10.18.18.1/24`。
        // 不这么做时，服务端重启丢网段 → 客户端回推默认网段 → 用户看到「改过的网段重启又还原」。
        // 优先级：本地存档（`vnet_network`）→ 由当前 `vnet_vip`/`vnet_prefix` 反推的本组网段（升级后第一次跑还没存档，
        // 但机器已经在用 10.18.19.x，不能又推回 10.18.18.1/24）→ 默认 `10.18.18.1/24`（从没配过网段的新组）。
        // 第 200 步：按**分组**取存档（C# `leaseClientStore.Get(groupId)`）——换组后不会把旧组网段推给新组
        let archive = {
            let c = state.config.lock().unwrap();
            archived_network_of(&c)
        };
        let archive = archive.filter(|i| matches!(i.ip, Some(b) if b != [0, 0, 0, 0]));
        let (mut def, src_txt) = match archive {
            Some(i) => (i, "本地存档的"),
            None => {
                let from_vip = {
                    let cfg = state.config.lock().unwrap();
                    let v4 = cfg.vnet_vip.trim().parse::<Ipv4Addr>().ok();
                    let p = cfg.vnet_prefix;
                    match v4 {
                        Some(v4) if (16..32).contains(&p) && !v4.is_unspecified() => {
                            let mask: u32 = u32::MAX << (32 - p);
                            let gw = (u32::from(v4) & mask) | 1;
                            let mut i = LeaseInfo::default();
                            i.ip = Some(Ipv4Addr::from(gw).octets());
                            i.prefix_length = p;
                            Some(i)
                        }
                        _ => None,
                    }
                };
                match from_vip {
                    Some(i) => (i, "由当前 VIP 反推的"),
                    None => {
                        let mut d = LeaseInfo::default();
                        d.ip = Some(DEFAULT_VNET_NETWORK.0);
                        d.prefix_length = DEFAULT_VNET_NETWORK.1;
                        (d, "默认")
                    }
                }
            }
        };
        def.name = match state.config.lock().unwrap().vnet_name.trim() {
            "" => "rlinker".to_string(),
            n => n.to_string(),
        };
        let sent = t.signal.lease_add_network(&def).await;
        let ip_txt = def
            .ip
            .map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
            .unwrap_or_default();
        log::info!(
            "自动租约（{reason}）：服务端本分组没有网段 → 已回推{src_txt}网段 {ip_txt}/{}（send_ok={sent}）",
            def.prefix_length
        );
        let _ = remember_network(state, &def);
        net = Some(def);
        // `LeaseAddNetwork` 是 SendOnly：给服务端一点处理时间再 LeaseIP
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Some(n) = &net {
        let mut vn = state.vnet.lock().unwrap();
        vn.lease_info = Some(n.clone());
        derive_lan_routes(&mut vn, &my_id);
    }
    // 第 199 步：服务端给了网段 → 存一份到配置（C# `leaseClientStore.Set(groupId, info)` + `Confirm()`）
    if let Some(n) = &net {
        let _ = remember_network(state, n);
    }
    // 2) 申请 IP（C# `LeaseIp(Info.IP, Info.PrefixLength, Info.NetworkName, Info.Name, Mtu, MssFix, VlsmStatus)`）
    let (cur_vip, cur_prefix) = {
        let vn = state.vnet.lock().unwrap();
        (vn.my_vip, vn.my_prefix)
    };
    let dev_name_cfg = state.config.lock().unwrap().vnet_name.clone();
    let mut req = net.clone().unwrap_or_default();
    req.ip = match cur_vip {
        Some(IpAddr::V4(v4)) => Some(v4.octets()),
        _ => Some([0, 0, 0, 0]),
    };
    req.prefix_length = if (16..32).contains(&cur_prefix) {
        cur_prefix
    } else {
        DEFAULT_VNET_NETWORK.1
    };
    req.name = match dev_name_cfg.trim() {
        "" => "rlinker".to_string(),
        n => n.to_string(),
    };
    req.subs = Vec::new();
    let Some(got) = t.signal.lease_ip(&req).await else {
        return Err("LeaseIP 无响应（信令超时）".to_string());
    };
    Ok(apply_leased_ip(state, reason, &got, req.prefix_length).await)
}

/// 第 196 步：把一次 `LeaseIP` 的结果落到本机（从 `auto_lease_ip` 抽出，供「重复 IP 自愈」复用）：
/// 写 `vn.{my_vip,my_prefix,lease_info}` → 持久化到 `rlinker-agent.config.json` →
/// 运行中的虚拟网卡改地址 + 同步路由 + 重写防火墙规则 + 重算网段冲突。
async fn apply_leased_ip(
    state: &Arc<AppState>,
    reason: &str,
    got: &rlinker_core::tuntap_signal::LeaseInfo,
    fallback_prefix: u8,
) -> Option<(Ipv4Addr, u8)> {
    let my_id = state.config.lock().unwrap().machine_id.clone();
    let ip_bytes = match got.ip {
        Some(b) if b != [0, 0, 0, 0] => b,
        _ => {
            log::warn!(
                "自动租约（{reason}）：服务端返回 IP=0.0.0.0（分组网段 {:?}），本次拿不到地址",
                got.ip
            );
            return None;
        }
    };
    let v4 = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
    let prefix = if (16..32).contains(&got.prefix_length) {
        got.prefix_length
    } else {
        fallback_prefix
    };
    let changed = {
        let mut vn = state.vnet.lock().unwrap();
        let changed = vn.my_vip != Some(IpAddr::V4(v4)) || vn.my_prefix != prefix;
        vn.my_vip = Some(IpAddr::V4(v4));
        vn.my_prefix = prefix;
        vn.lease_info = Some(got.clone());
        derive_lan_routes(&mut vn, &my_id);
        changed
    };
    // 3) 持久化（下次启动 `vnet_auto` 直接套用地址）
    {
        let snap = {
            let mut cfg = state.config.lock().unwrap();
            let s = v4.to_string();
            let ip_changed = cfg.vnet_vip != s || cfg.vnet_prefix != prefix;
            cfg.vnet_vip = s;
            cfg.vnet_prefix = prefix;
            // 第 200 步：C# `TuntapConfigTransfer.SetGroupIP`（LeaseIP 后把本组 IP 配置记进 `Group2IP`）
            let g = cfg_group_of(&cfg);
            let want = group_ip_json(&cfg.vnet_vip, cfg.vnet_prefix, &cfg.vnet_name);
            let map_changed = cfg.vnet_group_ip.get(&g) != Some(&want);
            if map_changed {
                cfg.vnet_group_ip.insert(g, want);
            }
            if ip_changed || map_changed {
                Some(cfg.clone())
            } else {
                None
            }
        };
        if let Some(c) = snap {
            if let Err(e) = save_agent_config(&c) {
                log::warn!(
                    "自动租约：保存虚拟网卡地址到配置失败（{}）：{e}",
                    agent_config_path().display()
                );
            }
        }
    }
    // 4) 系统虚拟网卡在跑 → 把新地址配到网卡上 + 同步系统路由（C# 由 tuntapAdapter 刷新地址）
    if changed {
        let (running, dev_name) = {
            let vn = state.vnet.lock().unwrap();
            (vn.device.is_some(), vn.device_name.clone())
        };
        if running {
            if let Some(dn) = dev_name {
                if let Err(e) = rlinker_rt::tun::configure_address(&dn, v4, prefix).await {
                    log::warn!("自动租约：把 {v4}/{prefix} 配到虚拟网卡 {dn} 失败：{e}");
                }
            }
            let _ = sync_os_routes(state).await;
            // 第 193 步：虚拟 IP 变了要把防火墙的 `localip=` 规则跟着刷新（= C# 租约到位后 adapter 再跑
            // `SetupSuccess` → `FireWallHelper.Write(exe, IP, PrefixLength, lans)`）；否则对端 ping 仍显示「ICMP 不通」。
            firewall_write_vnet(state).await;
            // 第 194 步：IP 变了要重算网段冲突
            detect_vnet_conflicts(state);
        }
        log::info!("自动租约（{reason}）：本机虚拟 IP → {v4}/{prefix}（已持久化{}）",
            if running { " + 已配到虚拟网卡" } else { "" });
    } else {
        log::debug!("自动租约（{reason}）：本机虚拟 IP 未变（{v4}/{prefix}）");
    }
    Some((v4, prefix))
}

/// 第 196 步：本机虚拟 IP 与同组对端**重复**时返回那个对端机 ID。
/// 平局规则：只有 `my_id` 字典序较大的一侧负责迁走（避免两台同时换 IP）。
/// `peer_infos` 是 decenter 同步来的对端 `TuntapInfo`（里面有它们上报的虚拟 IP）。
pub fn duplicate_vip_peer(
    peer_infos: &HashMap<String, rlinker_core::tuntap_signal::TuntapInfo>,
    my_id: &str,
    my_vip: Option<IpAddr>,
) -> Option<String> {
    let Some(IpAddr::V4(me)) = my_vip else {
        return None;
    };
    for (key, info) in peer_infos {
        let pid = if info.machine_id.is_empty() {
            key.as_str()
        } else {
            info.machine_id.as_str()
        };
        if pid == my_id {
            continue;
        }
        let Some([a, b, c, d]) = info.ip else { continue };
        if Ipv4Addr::new(a, b, c, d) == me && my_id > pid {
            return Some(pid.to_string());
        }
    }
    None
}

/// 第 196 步：在 `network/prefix` 里挑一个**没被任何已知端占用**的虚拟 IP（从 `network+2` 起，跳过网关 `.1`
/// 与广播地址）；`used` 传本机 + 对端当前的虚拟 IP。找不到 → `None`。
pub fn pick_free_vip(network: Ipv4Addr, prefix: u8, used: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let prefix = prefix.min(32);
    if prefix < 16 || prefix >= 32 {
        return None;
    }
    let mask: u32 = u32::MAX << (32 - prefix);
    let net = u32::from(network) & mask;
    let bcast = net | !mask;
    let first = net.saturating_add(2);
    let last = bcast.saturating_sub(1);
    for v in first..=last {
        let ip = Ipv4Addr::from(v);
        if !used.contains(&ip) {
            return Some(ip);
        }
    }
    None
}

/// 第 196 步：**重复 IP 自愈** —— 重新申请一个本网段里没人用的 IP 并应用（= C# `RefreshIP` 的
/// 「重新 LeaseIP + 应用」，只是请求的 IP 换成挑好的空闲 IP）。
pub async fn fix_duplicate_vip(state: &Arc<AppState>) -> Result<Option<(Ipv4Addr, u8)>, String> {
    let Some(t) = state.get_transfer() else {
        return Err("尚未连接信令".to_string());
    };
    let (vip, prefix, used, mut req) = {
        let vn = state.vnet.lock().unwrap();
        let Some(IpAddr::V4(me)) = vn.my_vip else {
            return Err("本机还没有虚拟 IP".to_string());
        };
        let mut used: Vec<Ipv4Addr> = vec![me];
        for i in vn.peer_infos.values() {
            if let Some([a, b, c, d]) = i.ip {
                let ip = Ipv4Addr::new(a, b, c, d);
                if !ip.is_unspecified() && !used.contains(&ip) {
                    used.push(ip);
                }
            }
        }
        let req = vn.lease_info.clone().unwrap_or_default();
        (me, vn.my_prefix, used, req)
    };
    let Some(candidate) = pick_free_vip(vip, prefix, &used) else {
        return Err(format!("网段 {vip}/{prefix} 里没有空闲 IP 了"));
    };
    req.ip = Some(candidate.octets());
    req.prefix_length = prefix;
    let Some(got) = t.signal.lease_ip(&req).await else {
        return Err("LeaseIP 无响应（信令超时）".to_string());
    };
    log::info!(
        "重复 IP 自愈：申请空闲地址 {candidate}/{prefix} → 服务端回 {:?}",
        got.ip
    );
    Ok(apply_leased_ip(state, "重复 IP", &got, prefix).await)
}

/// JSON → `LeaseInfo`（租约管理入口用）。
fn lease_info_from_json(v: &serde_json::Value) -> rlinker_core::tuntap_signal::LeaseInfo {
    use rlinker_core::tuntap_signal::{LeaseInfo, LeaseSubInfo};
    let mut info = LeaseInfo::default();
    if let Some(ip) = v.get("ip").and_then(|x| x.as_str()) {
        if let Ok(v4) = ip.trim().parse::<Ipv4Addr>() {
            info.ip = Some(v4.octets());
        }
    }
    if let Some(p) = v.get("prefix").and_then(|x| x.as_u64()) {
        if p <= 32 {
            info.prefix_length = p as u8;
        }
    }
    if let Some(n) = v.get("name").and_then(|x| x.as_str()) {
        info.name = n.to_string();
    }
    // C# `LeaseInfo.VlsmStatus`（VLSM 包钩子的判决模式：0 关 / 1 Drop / 2 OneWay / 4 TwoWay）
    if let Some(s) = v.get("vlsm_status").and_then(|x| x.as_u64()) {
        info.vlsm_status = u8::try_from(s).unwrap_or(0);
    }
    if let Some(s) = v.get("sub_name").and_then(|x| x.as_str()) {
        info.sub_name = s.to_string();
    }
    if let Some(subs) = v.get("subs").and_then(|x| x.as_array()) {
        for it in subs {
            let mut sub = LeaseSubInfo::default();
            if let Some(ip) = it.get("ip").and_then(|x| x.as_str()) {
                if let Ok(v4) = ip.trim().parse::<Ipv4Addr>() {
                    sub.ip = Some(v4.octets());
                }
            }
            if let Some(p) = it.get("prefix").and_then(|x| x.as_u64()) {
                if p <= 32 {
                    sub.prefix_length = p as u8;
                }
            }
            if let Some(n) = it.get("name").and_then(|x| x.as_str()) {
                sub.name = n.to_string();
            }
            info.subs.push(sub);
        }
    }
    info
}

/// C# `TuntapPingTransfer.Ping()` 的 ping 目标筛选（1:1，第 188 步抽出以便单测）：
/// 1. `Infos.Values.Where(c => c.IP != null && c.IP.Equals(IPAddress.Any) == false && (c.Status & TuntapStatus.Running) == TuntapStatus.Running)`
///    —— 对端上报的 `Status` 必须含 `Running`（`own_tuntap_info` 现在按真实虚拟网卡设备状态上报，不再恒报 Running）；
/// 2. 若 `Info.Switch` 没开 `AutoConnect` → 只留「已有已连接隧道（`tuntapProxy.Connections`）」或「自己」的项；
/// 3. 自己（C# 的 `tuntapDecenter.Infos` 里含本机）在 `my_vip` 有值时也算一个目标。
pub fn ping_targets(
    peer_infos: &HashMap<String, rlinker_core::tuntap_signal::TuntapInfo>,
    my_id: &str,
    my_vip: Option<IpAddr>,
    auto_connect: bool,
    has_tunnel: impl Fn(&str) -> bool,
) -> Vec<(String, Ipv4Addr)> {
    use rlinker_core::tuntap_signal::STATUS_RUNNING;
    let mut list: Vec<(String, Ipv4Addr)> = Vec::new();
    for info in peer_infos.values() {
        if info.machine_id.is_empty() || info.machine_id == my_id {
            continue;
        }
        let Some([a, b, c, d]) = info.ip else { continue };
        let ip = Ipv4Addr::new(a, b, c, d);
        if ip == Ipv4Addr::UNSPECIFIED {
            continue;
        }
        if info.status & STATUS_RUNNING != STATUS_RUNNING {
            continue;
        }
        list.push((info.machine_id.clone(), ip));
    }
    // 自己（C# 的 `tuntapDecenter.Infos` 里含本机）
    if let Some(IpAddr::V4(v)) = my_vip {
        list.push((my_id.to_string(), v));
    }
    if auto_connect {
        list
    } else {
        list.into_iter()
            .filter(|(id, _)| id == my_id || has_tunnel(id))
            .collect()
    }
}

/// 第 201 步：`ping_peers` 里「对端 ICMP 不通但隧道在」时本端重写防火墙规则的**次数上限**。
/// 对端自身拦 ICMP（无管理员 / 版本旧）时本端再重写也没用，之前会每 60s 无限重跑 8 条 `netsh`。
pub const FW_REPAIR_MAX: u32 = 3;

/// 第 203 步：`ping_peers` 里「隧道在但 ICMP 一直不通」时**重建 tuntap 隧道**的每对端次数上限。
/// 2026-12-31 现场：对端（机 ID 更小）发起、本机作应答方建出的 `UdpP2PNAT` 是**单向半开**
/// （`tx=1018962 / rx=0`）→ 它占着 `tuntap_tunnels[对端]`、双方都不会再自动重建 → 一直 ICMP 不通。
/// 本端防火墙重写到上限仍不通 → 关掉这条隧道并**本端主动发起**重建（60s 间隔、每对端最多 3 次）。
pub const TUNNEL_REBUILD_MAX: u32 = 3;

/// C# `TuntapPingTransfer.Ping()`：对每个「有虚拟 IP 且 `Status` 含 `Running`」的端（含自己）发一次 ICMP Echo
/// （500ms 超时），把往返毫秒写进 `VnetState.delays`（不通写 `-1`）。
///
/// 过滤规则见 `ping_targets`。返回 ping 的端数。
pub async fn ping_peers(state: &Arc<AppState>, my_id: &str) -> usize {
    use rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT;
    let (targets, auto_connect) = {
        let vn = state.vnet.lock().unwrap();
        let auto_connect = (vn.tuntap_switch as u32) & SWITCH_AUTO_CONNECT == SWITCH_AUTO_CONNECT;
        let targets = ping_targets(&vn.peer_infos, my_id, vn.my_vip, auto_connect, |id| {
            state.tuntap.has_peer(id)
        });
        (targets, auto_connect)
    };
    let n = targets.len();
    if n == 0 {
        log::debug!("Ping：没有可 ping 的端（auto_connect={auto_connect}）");
        return 0;
    }
    let mut handles = Vec::with_capacity(n);
    for (id, ip) in targets {
        handles.push((
            id,
            tokio::spawn(async move {
                // 第 210 步：**失败再补一次**（1000ms）—— 远程桌面等大流量时首次 ping 可能超过 500ms，
                // 单次超时会把「拥塞」误报成「ICMP 不通」（进而重写防火墙 / 重建隧道，把远程连接切掉）。
                // C# `TuntapPingTransfer.Ping` 是单次 500ms；这里只多试一次，结果口径不变。
                let mut d = rlinker_rt::icmp::ping(ip, 500).await;
                if d.is_none() {
                    d = rlinker_rt::icmp::ping(ip, 1000).await;
                }
                d
            }),
        ));
    }
    let mut results: Vec<(String, i32)> = Vec::with_capacity(n);
    for (id, h) in handles {
        let d = match h.await {
            Ok(Some(ms)) => ms as i32,
            Ok(None) => -1,
            Err(e) => {
                log::warn!("Ping 任务异常（{id}）: {e}");
                -1
            }
        };
        results.push((id, d));
    }
    {
        let mut vn = state.vnet.lock().unwrap();
        for (id, d) in &results {
            vn.delays.insert(id.clone(), *d);
        }
    }
    log::debug!(
        "Ping：{n} 个端 → {}",
        results
            .iter()
            .map(|(k, v)| format!("{k}={v}ms"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    // —— 第 194 步：「ICMP 不通」的自处理（本端）——
    // 对端不通但**隧道在** → 说明不是打洞/隧道问题，大概率是本机（或被对方拦）的防火墙规则丢了/没写进去。
    // 本端节流（60s）重写一次防火墙规则（幂等），并把自修复次数暴露在 `/api/vnet` 的 `firewall_repairs`。
    // 第 201 步：加上限 `FW_REPAIR_MAX`（否则对端自身拦 ICMP 时，本端每 60s 无限重跑 8 条 netsh）。
    // 第 210 步：**连续两轮**（30s 一轮）都 ping 不通才算「ICMP 不通」→ 才去重写防火墙 / 重建隧道。
    // 原因（用户实测 2026-12-31）：「用远程工具的时候连接 P2P 时导致 ICMP 不通」—— 远程桌面在隧道上
    // 有大流量，ping 偶尔超时一次；旧逻辑单次失败就重写 8 条 netsh、3 次后还重建隧道 → 远程连接被切。
    // 单次失败只记 debug，成功 / 没隧道时清零。
    let failed_ids: Vec<String> = {
        let mut vn = state.vnet.lock().unwrap();
        let mut confirmed: Vec<String> = Vec::new();
        for (id, d) in &results {
            if id.as_str() == my_id || !state.tuntap.has_peer(id.as_str()) {
                vn.ping_fail_streak.remove(id);
                continue;
            }
            if *d >= 0 {
                vn.ping_fail_streak.remove(id);
                continue;
            }
            let c = vn.ping_fail_streak.entry(id.clone()).or_insert(0);
            *c = c.saturating_add(1);
            let streak = *c;
            if streak >= 2 {
                confirmed.push(id.clone());
            } else {
                log::debug!(
                    "Ping：对端 {id} 一次 ICMP 不通（隧道在，第 {streak} 轮）→ 等下一轮确认，先不动防火墙/隧道"
                );
            }
        }
        confirmed
    };
    let failed_with_tunnel = failed_ids.len();
    if failed_with_tunnel > 0 {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let (do_repair, exhausted) = {
            let mut vn = state.vnet.lock().unwrap();
            if vn.fw_repair_count >= FW_REPAIR_MAX {
                // 已经重试到上限：只提示一次（之后安静），不再周期性调 netsh
                let first = vn.fw_repair_count == FW_REPAIR_MAX;
                if first {
                    vn.fw_repair_count = vn.fw_repair_count.saturating_add(1);
                }
                (0u32, first)
            } else if now_ms.saturating_sub(vn.last_fw_repair_ms) >= 60_000 {
                vn.last_fw_repair_ms = now_ms;
                vn.fw_repair_count = vn.fw_repair_count.saturating_add(1);
                (vn.fw_repair_count, false)
            } else {
                (0u32, false)
            }
        };
        if do_repair > 0 {
            log::warn!(
                "Ping：{failed_with_tunnel} 个对端 ICMP 不通但隧道在（{}）→ 本端重写防火墙规则（第 {do_repair}/{FW_REPAIR_MAX} 次；若仍不通请看 /api/vnet 的 conflicts 是否有网段冲突）",
                failed_ids.join(",")
            );
            firewall_write_vnet(state).await;
        } else if exhausted {
            log::warn!(
                "Ping：对端 ICMP 仍不通（{}），本端防火墙已重写 {FW_REPAIR_MAX} 次 → 不再重复；问题多半在**对端**：① 对端 agent 需管理员权限才能写防火墙规则（日志搜「写防火墙规则失败」）；② 对端虚拟网卡没运行；③ 对端客户端版本旧（防火墙放行是 0.1.19+ 才有的）",
                failed_ids.join(",")
            );
        }
        // —— 第 203 步：防火墙重写到上限仍不通 → 隧道本身可能是**单向半开**那条 → 关掉并本端主动重建 ——
        // 实测（2026-12-31）：对端机 ID 更小 → auto_connect 由对端发起、本机作应答方；
        // 打洞建出的 UdpP2PNAT `tx=1018962 / rx=0`（只发不收）→ 它占着 `tuntap_tunnels[对端]`，
        // 双方都以为「隧道在」不再重建 → 一直 ICMP 不通。这里按 60s 节流、每对端最多 `TUNNEL_REBUILD_MAX` 次
        // 关掉这条隧道，**本端主动** `ensure_channel(对端, "tuntap")`（= `/api/connect` 那条发起方打洞路径）。
        let fw_exhausted = {
            let vn = state.vnet.lock().unwrap();
            vn.fw_repair_count >= FW_REPAIR_MAX
        };
        if fw_exhausted {
            let mut todo: Vec<(String, u32)> = Vec::new();
            {
                static REBUILD_AT: std::sync::OnceLock<
                    Mutex<HashMap<String, (u32, u64)>>,
                > = std::sync::OnceLock::new();
                let m = REBUILD_AT.get_or_init(|| Mutex::new(HashMap::new()));
                let mut g = m.lock().unwrap();
                for id in &failed_ids {
                    let (n, last) = g.get(id).copied().unwrap_or((0, 0));
                    if n >= TUNNEL_REBUILD_MAX || now_ms.saturating_sub(last) < 60_000 {
                        continue;
                    }
                    g.insert(id.clone(), (n + 1, now_ms));
                    todo.push((id.clone(), n + 1));
                }
            }
            for (peer, n) in todo {
                let old = state.tuntap_tunnels.lock().unwrap().remove(&peer);
                state.tuntap.remove_peer(&peer);
                if let Some(c) = old {
                    c.close();
                }
                log::warn!(
                    "Ping：对端 {peer} 的 tuntap 隧道在但 ICMP 一直不通（防火墙已重写 {FW_REPAIR_MAX} 次）→ 关掉这条隧道并本端主动重建（第 {n}/{TUNNEL_REBUILD_MAX} 次）"
                );
                let st = state.clone();
                tokio::spawn(async move {
                    match st
                        .ensure_channel(&peer, rlinker_rt::transfer::CHANNEL_TUNTAP)
                        .await
                    {
                        Ok(()) => log::info!("Ping：tuntap 隧道已重建（对端 {peer}）"),
                        Err(e) => log::warn!("Ping：tuntap 隧道重建失败（对端 {peer}）：{e}"),
                    }
                });
            }
        }
    }
    // —— 第 196 步：重复虚拟 IP 自愈（同组两台机器同一个 IP → machine_id 大的一侧迁走）——
    let dup_peer = {
        let vn = state.vnet.lock().unwrap();
        duplicate_vip_peer(&vn.peer_infos, my_id, vn.my_vip)
    };
    if let Some(peer) = dup_peer {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let do_fix = {
            let mut vn = state.vnet.lock().unwrap();
            if now_ms.saturating_sub(vn.last_dup_fix_ms) >= 60_000 {
                vn.last_dup_fix_ms = now_ms;
                true
            } else {
                false
            }
        };
        if do_fix {
            let my_vip_str = {
                let vn = state.vnet.lock().unwrap();
                vn.my_vip.map(|i| i.to_string()).unwrap_or_default()
            };
            log::warn!(
                "虚拟 IP 重复：本机与对端 {peer} 都是 {my_vip_str} → 本机 machine_id 较大，重新申请一个空闲虚拟 IP"
            );
            match fix_duplicate_vip(state).await {
                Ok(Some((v4, p))) => log::info!("虚拟 IP 重复自愈：{v4}/{p}"),
                Ok(None) => log::warn!("虚拟 IP 重复自愈：没拿到新地址"),
                Err(e) => log::warn!("虚拟 IP 重复自愈失败：{e}"),
            }
        }
    }
    n
}

/// **默认组网 · 自动连接**（第 137 步，C# `TuntapSwitch.AutoConnect = 8`）：
/// 同组在线、已拿到虚拟 IP 的对端若还没有 `tuntap` 隧道 → 主动打洞建隧道（`ensure_channel(peer, "tuntap")`）。
///
/// 与 C# 的关系：C# 在 `AutoConnect` 开着时由 `TuntapPingTransfer.Ping`（30s）对所有对端发 ICMP →
/// 包进虚拟网卡 → `TuntapProxy.ConnectTunnel` 按需打洞；本项目在**没有系统虚拟网卡（缺 wintun.dll）时也要能组网**，
/// 所以把触发前移为「周期直接对无隧道的对端发起 tuntap 通道连接」（同一套 `connect_channel` 打洞路径），
/// 效果一致：同组设备自动建隧道 → 设备列表「网卡IP」绿点（P2P）/「与[x]的链接」有行。
///
/// 节流：同一对端 20 秒内只发起一次；每轮最多 8 个对端（失败下一轮再试）。返回本轮发起的端数。
pub fn auto_connect_peers(state: &Arc<AppState>, my_id: &str) -> usize {
    use rlinker_core::tuntap_signal::{STATUS_RUNNING, SWITCH_AUTO_CONNECT};
    use std::sync::OnceLock;
    static LAST: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    // 1) 收集候选：同组同步来的对端 TuntapInfo（有虚拟 IP + Running）且当前没有 tuntap 隧道
    let candidates: Vec<String> = {
        let vn = state.vnet.lock().unwrap();
        if (vn.tuntap_switch as u32) & SWITCH_AUTO_CONNECT != SWITCH_AUTO_CONNECT {
            return 0;
        }
        vn.peer_infos
            .values()
            .filter(|i| !i.machine_id.is_empty() && i.machine_id != my_id)
            // 只让**机 ID 较小**的一侧主动发起：否则两端同时自动打洞会各建一条（面板会看到 2 条隧道）
            .filter(|i| my_id < i.machine_id.as_str())
            .filter(|i| matches!(i.ip, Some(b) if b != [0, 0, 0, 0]))
            .filter(|i| i.status & STATUS_RUNNING == STATUS_RUNNING)
            .map(|i| i.machine_id.clone())
            .collect()
    };
    if candidates.is_empty() {
        return 0;
    }
    // 2) 已有隧道 / 20s 内试过的跳过
    let no_tunnel: Vec<String> = {
        let has = state.tuntap_tunnels.lock().unwrap();
        candidates
            .into_iter()
            .filter(|p| !has.contains_key(p))
            .collect()
    };
    if no_tunnel.is_empty() {
        return 0;
    }
    let now = now_ms().max(0) as u64;
    let mut todo: Vec<String> = Vec::new();
    {
        let m = LAST.get_or_init(|| Mutex::new(HashMap::new()));
        let mut last = m.lock().unwrap();
        last.retain(|_, t| now.saturating_sub(*t) < 120_000);
        for p in no_tunnel {
            let recent = last
                .get(&p)
                .map(|t| now.saturating_sub(*t) < 20_000)
                .unwrap_or(false);
            if recent || todo.len() >= 8 {
                continue;
            }
            last.insert(p.clone(), now);
            todo.push(p);
        }
    }
    let n = todo.len();
    for peer in todo {
        let st = state.clone();
        tokio::spawn(async move {
            match st
                .ensure_channel(&peer, rlinker_rt::transfer::CHANNEL_TUNTAP)
                .await
            {
                Ok(()) => log::info!("默认组网：已与 {peer} 建立 tuntap 隧道（自动连接）"),
                Err(e) => log::debug!("默认组网：与 {peer} 自动打洞未成功（下一轮重试）：{e}"),
            }
        });
    }
    n
}

/// C# `TuntapPingTransfer.SubscribePing` 的节流/防重入状态：
/// `LastTicksManager.DiffGreater(3000)` + `OperatingManager.StartOperation()`。
static PING_LAST_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
static PING_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `SubscribePing`：满足「网卡 Running + 距上次 > 3000ms + 没在跑」才 ping 一次；返回是否真的跑了。
pub async fn subscribe_ping(state: &Arc<AppState>, my_id: &str) -> bool {
    use std::sync::atomic::Ordering;
    let now = now_ms();
    let last = PING_LAST_MS.load(Ordering::Relaxed);
    if now - last <= 3000 {
        return false;
    }
    if PING_BUSY.swap(true, Ordering::SeqCst) {
        return false;
    }
    PING_LAST_MS.store(now, Ordering::Relaxed);
    ping_peers(state, my_id).await;
    PING_BUSY.store(false, Ordering::SeqCst);
    true
}

/// 把 JSON 解析成 `TuntapForwardTestWrapInfo`（C# `TuntapForwardTestWrapInfo`）：
/// `{"machine_id":"B","list":[{"listen_port":19001,"connect_addr":"127.0.0.1","connect_port":19002}]}`。
fn forward_test_wrap_from_json(
    v: &serde_json::Value,
) -> rlinker_core::tuntap_signal::ForwardTestWrapInfo {
    use rlinker_core::tuntap_signal::{ForwardTestInfo, ForwardTestWrapInfo};
    let mut wrap = ForwardTestWrapInfo::default();
    if let Some(m) = v.get("machine_id").and_then(|x| x.as_str()) {
        wrap.machine_id = m.to_string();
    }
    if let Some(list) = v.get("list").and_then(|x| x.as_array()) {
        for it in list {
            let mut info = ForwardTestInfo::default();
            if let Some(p) = it.get("listen_port").and_then(|x| x.as_i64()) {
                info.listen_port = p as i32;
            }
            if let Some(a) = it.get("connect_addr").and_then(|x| x.as_str()) {
                if let Ok(v4) = a.trim().parse::<Ipv4Addr>() {
                    info.connect_addr = Some(v4.octets());
                }
            }
            if let Some(p) = it.get("connect_port").and_then(|x| x.as_i64()) {
                info.connect_port = p as i32;
            }
            if let Some(e) = it.get("error").and_then(|x| x.as_str()) {
                info.error = e.to_string();
            }
            wrap.list.push(info);
        }
    }
    wrap
}

/// `TuntapForwardTestWrapInfo` → JSON。
fn forward_test_wrap_json(
    w: &rlinker_core::tuntap_signal::ForwardTestWrapInfo,
) -> serde_json::Value {
    serde_json::json!({
        "machine_id": w.machine_id,
        "list": w
            .list
            .iter()
            .map(|it| serde_json::json!({
                "listen_port": it.listen_port,
                "connect_addr": it
                    .connect_addr
                    .map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
                    .unwrap_or_default(),
                "connect_port": it.connect_port,
                "error": it.error,
            }))
            .collect::<Vec<_>>(),
    })
}

/// C# `TuntapPingTransfer.SubscribeForwardTest`：对 `connect_addr != 0.0.0.0 && connect_port > 0 && listen_port > 0`
/// 的项各做一次 TCP 连接测试（500ms 超时，并发），成功 `error` 置空、失败写入异常文案。
///
/// 偏差：C# 超时的文案取自 `CancellationToken` 抛的 `OperationCanceledException.Message`（随平台/语言变化），
/// 这里统一写 `连接超时（500ms）`。
pub async fn run_forward_test(wrap: &mut rlinker_core::tuntap_signal::ForwardTestWrapInfo) {
    let mut handles = Vec::new();
    for (i, it) in wrap.list.iter().enumerate() {
        let Some(b) = it.connect_addr else { continue };
        if b == [0, 0, 0, 0] || it.connect_port <= 0 || it.listen_port <= 0 {
            continue;
        }
        let addr = std::net::SocketAddr::from((b, it.connect_port as u16));
        handles.push((
            i,
            tokio::spawn(async move {
                match tokio::time::timeout(
                    Duration::from_millis(500),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(stream)) => {
                        drop(stream);
                        None
                    }
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(_) => Some("连接超时（500ms）".to_string()),
                }
            }),
        ));
    }
    for (i, h) in handles {
        if let Ok(err) = h.await {
            wrap.list[i].error = err.unwrap_or_default();
        }
    }
}

/// `RelayServerNodeStoreInfo` → JSON（`/api/relay/*` 用；`delay` 是客户端 ping 的结果，不上线）。
fn relay_node_json(n: &rlinker_core::relay_signal::RelayServerNodeStoreInfo) -> serde_json::Value {
    serde_json::json!({
        "node_id": n.node_id,
        "name": n.name,
        "host": n.host,
        "protocol": n.protocol,
        "bandwidth_each": n.bandwidth_each,
        "delay": n.delay,
    })
}

/// C# `NetworkHelper.GetEndPoint(host, 1802)`：`host` 或 `host:port` → `(域名/IP, 端口)`（不解析域名）。
fn split_host_port(host: &str, default_port: u16) -> (String, u16) {
    let parts: Vec<&str> = host.split(':').collect();
    if parts.len() == 2 {
        (
            parts[..parts.len() - 1].join(":"),
            parts[1].parse::<u16>().unwrap_or(default_port),
        )
    } else {
        (host.to_string(), default_port)
    }
}

/// C# `RelayClientTestTransfer.TaskRelay` 里的单节点 ping：
/// `GetEndPoint(c.Host, 1802)` → 地址是 `Any`/`Loopback` 时用**信令服务器地址**（`signInClientState.Connection.Address`）
/// → `ping 1000ms` → `Delay = rtt`（失败 `-1`；解析/解析域名失败保持原值，同 C# `catch {}`）。
pub(crate) async fn relay_node_ping_delay(
    host: &str,
    signal_ip: Option<std::net::IpAddr>,
    keep: i32,
) -> i32 {
    let (domain, _port) = split_host_port(host, 1802);
    let ip = match domain.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match tokio::net::lookup_host((domain.as_str(), 0)).await {
            Ok(mut it) => match it.next() {
                Some(a) => a.ip(),
                None => return keep,
            },
            Err(_) => return keep,
        },
    };
    let ip = match ip {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() || v4.is_loopback() => match signal_ip {
            Some(sip) => sip,
            None => return keep,
        },
        std::net::IpAddr::V6(v6) if v6.is_unspecified() || v6.is_loopback() => match signal_ip {
            Some(sip) => sip,
            None => return keep,
        },
        other => other,
    };
    // C# `Ping.SendPingAsync(ip, 1000)` 双栈（第 107 步起 `icmp::ping_ip` 支持 v6）
    match rlinker_rt::icmp::ping_ip(ip, 1000).await {
        Some(rtt) => rtt as i32,
        None => -1,
    }
}

/// JSON → `RelayServerNodeStoreInfo`（`/api/relay/update` 用；键名与 [`relay_node_json`] 一致，字段可省）。
fn relay_node_from_json(v: &serde_json::Value) -> rlinker_core::relay_signal::RelayServerNodeStoreInfo {
    use rlinker_core::relay_signal::RelayServerNodeStoreInfo as N;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let i = |k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    let i64v = |k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
    let f = |k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
    let b = |k: &str| v.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
    N {
        node_id: s("node_id"),
        name: s("name"),
        host: s("host"),
        protocol: v.get("protocol").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        connections: i("connections"),
        bandwidth: i("bandwidth"),
        data_each_month: i("data_each_month"),
        data_remain: i64v("data_remain"),
        url: s("url"),
        logo: s("logo"),
        master_key: s("master_key"),
        version: s("version"),
        connections_ratio: i("connections_ratio"),
        bandwidth_ratio: f("bandwidth_ratio"),
        master_count: i("master_count"),
        id: i("id"),
        bandwidth_each: i("bandwidth_each"),
        public: b("public"),
        last_ticks: i64v("last_ticks"),
        manageable: b("manageable"),
        delay: i("delay"),
        share_key: String::new(),
    }
}

/// `ReverseInfo` → JSON（`/api/reverse/*` 用）。
fn reverse_info_json(i: &rlinker_core::reverse_signal::ReverseInfo) -> serde_json::Value {
    serde_json::json!({
        "id": i.id,
        "name": i.name,
        "domain": i.domain,
        "remote_port": i.remote_port,
        "buffer_size": i.buffer_size,
        "local_ep": i.local_ep.as_ref().map(|e| format!("{}:{}", e.addr, e.port)).unwrap_or_default(),
        "started": i.started,
        "msg": i.msg,
        "local_msg": i.local_msg,
        "remote_port_min": i.remote_port_min,
        "remote_port_max": i.remote_port_max,
        "node_id": i.node_id,
        "node_id1": i.node_id1,
    })
}

/// JSON → `ReverseInfo`（`/api/reverse/add` 用；`local_ep` 写 `"ip:port"`）。
fn reverse_info_from_json(
    v: &serde_json::Value,
) -> Result<rlinker_core::reverse_signal::ReverseInfo, String> {
    let mut info = rlinker_core::reverse_signal::ReverseInfo::default();
    info.id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
    info.name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
    info.domain = v.get("domain").and_then(|x| x.as_str()).unwrap_or("").to_string();
    info.remote_port = v.get("remote_port").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    info.buffer_size = v.get("buffer_size").and_then(|x| x.as_u64()).unwrap_or(3) as u8;
    if let Some(sv) = v.get("local_ep").and_then(|x| x.as_str()) {
        let sv = sv.trim();
        if !sv.is_empty() {
            let (ip, port) = sv
                .rsplit_once(':')
                .ok_or_else(|| format!("local_ep {sv:?} 不是 ip:port"))?;
            let addr = ip
                .parse::<std::net::IpAddr>()
                .map_err(|e| format!("local_ep 的 ip 非法: {e}"))?;
            let port: u16 = port
                .parse()
                .map_err(|e| format!("local_ep 的端口非法: {e}"))?;
            info.local_ep = Some(rlinker_core::tunnel_signal::IpEndPoint { addr, port });
        }
    }
    info.remote_port_min = v
        .get("remote_port_min")
        .and_then(|x| x.as_i64())
        .unwrap_or(0) as i32;
    info.remote_port_max = v
        .get("remote_port_max")
        .and_then(|x| x.as_i64())
        .unwrap_or(0) as i32;
    info.node_id = v.get("node_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
    info.started = v.get("started").and_then(|x| x.as_bool()).unwrap_or(false);
    Ok(info)
}

/// `SignCacheInfoWire`（`1 List` 的回复项）→ JSON。
fn signin_cache_json(c: &rlinker_core::signin_signal::SignCacheInfoWire) -> serde_json::Value {
    let mut args = serde_json::Map::new();
    for (k, v) in &c.args {
        args.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    serde_json::json!({
        "machine_id": c.machine_id,
        "machine_name": c.machine_name,
        "version": c.version,
        "group_id": c.group_id,
        "last_sign_in": c.last_sign_in,
        "args": serde_json::Value::Object(args),
        "ip": c
            .ip
            .as_ref()
            .map(rlinker_core::signin_signal::ip_endpoint_to_string),
        "connected": c.connected,
    })
}

/// `UpdaterInfo` → JSON（`/api/updater/msg` 用；C# `UpdaterInfo` 7 个成员）。
fn updater_info_json(i: &rlinker_core::updater_signal::UpdaterInfo) -> serde_json::Value {
    serde_json::json!({
        "version": i.version,
        "msg": i.msg,
        "date_time": i.date_time,
        "machine_id": i.machine_id,
        "status": i.status,
        "length": i.length,
        "current": i.current,
    })
}

/// `UpdaterInfo170` → JSON（`/api/updater/{server,current,list}` 用；C# `UpdaterInfo170` 7 个成员）。
fn updater_info170_json(i: &rlinker_core::updater_signal::UpdaterInfo170) -> serde_json::Value {
    serde_json::json!({
        "machine_id": i.machine_id,
        "version": i.version,
        "status": i.status,
        "length": i.length,
        "current": i.current,
        "server_version": i.server_version,
        "sync2_server": i.sync2_server,
    })
}

/// JSON → `UpdaterConfirmInfo`（`/api/updater/confirm` 用；C# `UpdaterConfirmInfo` 4 个成员）。
fn updater_confirm_from_json(
    v: &serde_json::Value,
) -> rlinker_core::updater_signal::UpdaterConfirmInfo {
    rlinker_core::updater_signal::UpdaterConfirmInfo {
        machine_id: v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        version: v.get("version").and_then(|x| x.as_str()).map(|s| s.to_string()),
        group_all: v.get("group_all").and_then(|x| x.as_bool()).unwrap_or(false),
        all: v.get("all").and_then(|x| x.as_bool()).unwrap_or(false),
    }
}

/// `/api/updater/{confirm,exit,check}` 的 `machine_id`（C# `param.Content`）：支持裸字符串或 `{"machine_id":"…"}`。
fn updater_content_from_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        _ => v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    }
}

/// `LeaseInfo` → JSON。
fn lease_info_json(info: &rlinker_core::tuntap_signal::LeaseInfo) -> serde_json::Value {
    serde_json::json!({
        "ip": info.ip.map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])).unwrap_or_default(),
        "prefix": info.prefix_length,
        "name": info.name,
        "sub_name": info.sub_name,
        "vlsm_status": info.vlsm_status,
    })
}

/// 第 199 步：网段 → 配置存档 JSON（含 `subs`，供 `lease_info_from_json` 往返）。
pub fn network_cfg_json(info: &rlinker_core::tuntap_signal::LeaseInfo) -> serde_json::Value {
    let ip_s = |b: Option<[u8; 4]>| {
        b.map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
            .unwrap_or_default()
    };
    serde_json::json!({
        "ip": ip_s(info.ip),
        "prefix": info.prefix_length,
        "name": info.name,
        "subs": info
            .subs
            .iter()
            .map(|s| serde_json::json!({
                "ip": ip_s(s.ip),
                "prefix": s.prefix_length,
                "name": s.name,
            }))
            .collect::<Vec<_>>(),
    })
}

/// 第 200 步：当前生效分组（C# `signInClientStore.Group.Id` = `Groups[0].Id`；空 → `default`）。
pub fn cfg_group_of(cfg: &AgentConfig) -> String {
    let g = cfg.group_id.trim();
    if g.is_empty() {
        "default".to_string()
    } else {
        g.to_string()
    }
}

/// 第 200 步：`vnet_group_ip` 的一项（C# `TuntapGroup2IPInfo`：IP / PrefixLength / Name；
/// C# 还有 NetworkName / Mtu / MssFix，本项目这三项在 `LeaseIP` 请求里现取，不入档）。
fn group_ip_json(vip: &str, prefix: u8, name: &str) -> serde_json::Value {
    serde_json::json!({
        "ip": vip.trim(),
        "prefix_length": prefix,
        "name": name.trim(),
    })
}

/// 第 200 步：把当前 `vnet_vip`/`vnet_prefix`/`vnet_name` 记进指定分组的存档
/// （C# `TuntapConfigTransfer.SetGroupIP`）。
pub fn store_group_ip(cfg: &mut AgentConfig, group: &str) {
    let j = group_ip_json(&cfg.vnet_vip, cfg.vnet_prefix, &cfg.vnet_name);
    cfg.vnet_group_ip.insert(group.to_string(), j);
}

/// 第 200 步：套用指定分组的 IP 存档（C# `TuntapConfigTransfer.LoadGroupIP`）：有记录才改
/// （IP / 前缀 / 网卡名），没有记录则**保持当前值**（后续 `LeaseIP` 由服务端 `StaticIp` 的
/// `(ip & !prefix) | network` 把主机位映射到新组网段 —— C# 同款行为）。返回是否套用了存档。
pub fn load_group_ip(cfg: &mut AgentConfig, group: &str) -> bool {
    let Some(v) = cfg.vnet_group_ip.get(group).cloned() else {
        return false;
    };
    if let Some(s) = v.get("ip").and_then(|x| x.as_str()) {
        if !s.trim().is_empty() {
            cfg.vnet_vip = s.trim().to_string();
        }
    }
    if let Some(p) = v.get("prefix_length").and_then(|x| x.as_u64()) {
        if (16..32).contains(&(p as u8)) {
            cfg.vnet_prefix = p as u8;
        }
    }
    if let Some(s) = v.get("name").and_then(|x| x.as_str()) {
        cfg.vnet_name = s.trim().to_string();
    }
    true
}

/// 第 200 步：**换组**（旧组 `SetGroupIP` → 换 `group_id`/`group_password` → 新组 `LoadGroupIP`）。
/// 一个客户端同时只能在一个分组（C# `Group => Groups[0]`）；换组后 IP 段由**服务端按分组**的网段决定
/// （`LeaseServer` 的 caches key 就是分组 id），所以不同组拿到的是各自分组的网段。
/// 调用方负责落盘、同步运行时地址（`sync_vnet_ip_from_config`）与重新登录（`resign_in` = C# `ReSignIn`）。
pub fn switch_group(cfg: &mut AgentConfig, new_group: &str, new_pwd: &str) -> bool {
    let cur = cfg_group_of(cfg);
    store_group_ip(cfg, &cur);
    let newg = {
        let g = new_group.trim();
        if g.is_empty() {
            "default".to_string()
        } else {
            g.to_string()
        }
    };
    cfg.group_id = newg.clone();
    cfg.group_password = new_pwd.trim().to_string();
    load_group_ip(cfg, &newg)
}

/// 第 200 步：换组后把配置里的 `vnet_vip`/`vnet_prefix` 同步到运行时 `VnetState`
/// （`auto_lease_ip` 是用 `vn.my_vip` 去申请 IP 的，不同步会继续拿旧组地址去要）。
pub fn sync_vnet_ip_from_config(state: &Arc<AppState>) {
    let (vip, prefix) = {
        let c = state.config.lock().unwrap();
        (c.vnet_vip.trim().parse::<IpAddr>().ok(), c.vnet_prefix)
    };
    let mut vn = state.vnet.lock().unwrap();
    vn.my_vip = vip;
    if (16..32).contains(&prefix) {
        vn.my_prefix = prefix;
    }
}

/// 第 200 步：**本分组**的网段存档（C# `leaseClientStore.Get(groupId)`）。
/// 升级迁移：按组表还空时沿用旧版单值 `vnet_network`（= 当时当前分组的存档）。
pub fn archived_network_of(cfg: &AgentConfig) -> Option<rlinker_core::tuntap_signal::LeaseInfo> {
    let g = cfg_group_of(cfg);
    let pick = cfg.vnet_networks.get(&g).cloned().or_else(|| {
        if cfg.vnet_networks.is_empty() {
            cfg.vnet_network.clone()
        } else {
            None
        }
    });
    pick.map(|v| lease_info_from_json(&v))
        .filter(|i| matches!(i.ip, Some(b) if b != [0, 0, 0, 0]))
}

/// 第 199 步 / 第 200 步：把**本组**网段记到本地配置（C# `leaseClientStore.Set(groupId, info)` + `Confirm()`）；
/// 只在变化时写盘。服务端重启/丢了网段时 `auto_lease_ip` 用它回推，而不是回退默认 `10.18.18.1/24`。
pub fn remember_network(state: &Arc<AppState>, info: &rlinker_core::tuntap_signal::LeaseInfo) -> bool {
    if info.ip.unwrap_or([0, 0, 0, 0]) == [0, 0, 0, 0] {
        return false;
    }
    let want = network_cfg_json(info);
    let snap = {
        let mut cfg = state.config.lock().unwrap();
        let g = cfg_group_of(&cfg);
        let map_changed = cfg.vnet_networks.get(&g) != Some(&want);
        let legacy_changed = cfg.vnet_network.as_ref() != Some(&want);
        if !map_changed && !legacy_changed {
            None
        } else {
            cfg.vnet_networks.insert(g, want.clone());
            cfg.vnet_network = Some(want);
            Some(cfg.clone())
        }
    };
    if let Some(c) = snap {
        if let Err(e) = save_agent_config(&c) {
            log::warn!(
                "保存网段存档失败（{}）：{e}",
                agent_config_path().display()
            );
        }
        return true;
    }
    false
}

/// 从 query 字符串里取一个参数（`a=1&b=2`）。本项目只需要极简形式。
fn query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 第 149 步：`/api/vnet` 响应补上「本机 LAN 配置 + 目标代理状态」
/// （C# `TuntapApiController` 的 `Lans` / `TuntapTransfer.AppNat` / `TuntapConfig.DisableNat`）。
fn vnet_extra_json(state: &Arc<AppState>, j: &mut serde_json::Value) {
    let Some(o) = j.as_object_mut() else { return };
    o.insert(
        "app_nat".to_string(),
        serde_json::json!(state.dst_proxy.is_running()),
    );
    let (disable, lans) = {
        let c = state.config.lock().unwrap();
        (c.vnet_disable_nat, c.vnet_lans.clone())
    };
    o.insert("disable_nat".to_string(), serde_json::json!(disable));
    let arr: Vec<serde_json::Value> = lans
        .iter()
        .map(|l| {
            serde_json::json!({
                "ip": l.ip.trim(),
                "prefix_length": l.prefix_length,
                "disabled": l.disabled,
                "map_ip": l.map_ip.trim(),
                "map_prefix_length": l.map_prefix_length,
                "remark": l.remark,
            })
        })
        .collect();
    o.insert("lans".to_string(), serde_json::json!(arr));
}

fn vnet_json(vn: &VnetState, discoverys: &[DiscoverySaveCfg]) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "vip": vn.my_vip.map(|i| i.to_string()),
        "prefix": vn.my_prefix,
        // 局域网发现中继（第 138 步；C# `TuntapInfo.Discoverys`）
        "discoverys": discoverys
            .iter()
            .map(|d| serde_json::json!({
                "name": d.name,
                "disabled": d.disabled,
                "lan_ips": d.lan_ips,
            }))
            .collect::<Vec<_>>(),
        "peers": vn
            .peer_vips
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect::<HashMap<String, String>>(),
        "routes": vn
            .routes
            .iter()
            .map(|r| serde_json::json!({"cidr": format!("{}/{}", r.network, r.prefix), "peer": r.peer}))
            .collect::<Vec<_>>(),
        "lan_routes": vn
            .derived_routes
            .iter()
            .map(|r| serde_json::json!({"cidr": format!("{}/{}", r.network, r.prefix), "peer": r.peer}))
            .collect::<Vec<_>>(),
        // C# `TuntapCidrDecenterManager.CidrRoutes`（"IP/前缀" → 机 ID）
        "cidr_routes": vn.decenter.cidr_routes().into_iter().collect::<HashMap<String, String>>(),
        // C# `LinkerTunPacketHookVlsm` 现状（诊断用）：开关 + 对端表条数 + NAT 表条数
        "vlsm": {
            "status": vn.vlsm.status,
            "enable_sub": vn.vlsm.enable_sub,
            "networks": vn.vlsm.networks.len(),
            "nat": vn.vlsm.nat.len(),
        },
        // C# `TuntapInfo.Delay`（本地字段、不上线）：ICMP 往返毫秒（-1 = 不通）
        "delays": vn.delays.iter().map(|(k, v)| (k.clone(), *v)).collect::<HashMap<String, i32>>(),
        // 第 194 步：虚拟网段冲突（本机别的网卡与虚拟网卡同网段，如 C# 版 linker 的 `linker` 网卡）
        "conflicts": &vn.conflicts,
        // 第 194 步：ping 不通时本端自修复（节流重写防火墙规则）的累计次数
        "firewall_repairs": vn.fw_repair_count,
        // C# `TuntapInfo`（decenter 同步来的对端网卡信息：网卡 IP / 名称 / 转发数 / MTU）
        // ——面板「设备列表」的 网卡IP / 显示项 列用
        "peer_infos": vn
            .peer_infos
            .iter()
            .map(|(k, i)| {
                (
                    k.clone(),
                    serde_json::json!({
                        "machine_id": i.machine_id,
                        "status": i.status,
                        "ip": i.ip.map(|o| std::net::Ipv4Addr::from(o).to_string()),
                        "prefix_length": i.prefix_length,
                        "name": i.name,
                        "network_name": i.network_name,
                        "mtu": i.mtu,
                        "switch": i.switch,
                        "vlsm_status": i.vlsm_status,
                        "wan": i.wan.map(|o| std::net::Ipv4Addr::from(o).to_string()),
                        "forwards": i.forwards.len(),
                        "lans": i.lans.len(),
                    }),
                )
            })
            .collect::<HashMap<String, serde_json::Value>>(),
        "switch": vn.tuntap_switch,
        // 第 138 步：`Switch` 位的可读视图（面板用）
        "auto_connect": (vn.tuntap_switch as u32)
            & rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT
            != 0,
        "multicast": (vn.tuntap_switch as u32) & rlinker_core::tuntap_signal::SWITCH_MULTICAST != 0,
        // 第 146 步：`Switch` 的 SrcProxy 位（`TuntapConfig.SrcProxy`）
        "src_proxy": (vn.tuntap_switch as u32) & rlinker_core::tuntap_signal::SWITCH_SRC_PROXY != 0,
        "device": vn.device_kind.as_ref().map(|k| serde_json::json!({
            "kind": k,
            "name": vn.device_name.clone().unwrap_or_default(),
        })),
    })
}

/// 当前 Unix 毫秒时间戳（VLSM 钩子 NAT 表用；C# 用 `DateTime.Now`）。
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 广播/多播泛洪的**省流量护栏**（第 138 步；用户「也要考虑中继省流量哦」）。
///
/// C# `TuntapProxy.SendAll` 把每个广播/多播包无脑发给**所有**隧道对端，同一包经中继节点会被放大 N 倍；
/// 本项目在泛洪前加两道闸：① 同包（按内容哈希）`BROADCAST_DEDUPE_MS` 内只发一次；② 每秒最多
/// `vnet_broadcast_pps` 个广播包（0 = 不限）。丢包只做聚合计数，最多每 30s 打一条汇总日志。
pub const DEFAULT_BROADCAST_PPS: u32 = 200;
pub const BROADCAST_DEDUPE_MS: u64 = 500;

#[derive(Default)]
pub struct FloodGuard {
    seen: HashMap<u64, u64>,
    tokens: f64,
    last_refill_ms: u64,
    dropped_dedupe: u64,
    dropped_rate: u64,
    last_log_ms: u64,
}

impl FloodGuard {
    /// 允许发送返回 `true`；否则 `false`（重复包或超速率）。
    pub fn allow(&mut self, pkt: &[u8], pps: u32, now_ms: u64) -> bool {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        pkt.hash(&mut h);
        let key = h.finish();
        // ① 同包去重（窗口内）
        if let Some(t) = self.seen.get(&key) {
            if now_ms.saturating_sub(*t) < BROADCAST_DEDUPE_MS {
                self.dropped_dedupe += 1;
                self.maybe_log(now_ms);
                return false;
            }
        }
        if self.seen.len() > 4096 {
            let cutoff = now_ms.saturating_sub(BROADCAST_DEDUPE_MS);
            self.seen.retain(|_, t| *t >= cutoff);
        }
        self.seen.insert(key, now_ms);
        // ② 每秒包数上限（令牌桶；0 = 不限）
        if pps > 0 {
            let cap = pps as f64;
            if self.last_refill_ms == 0 {
                self.tokens = cap;
                self.last_refill_ms = now_ms;
            } else {
                let dt = now_ms.saturating_sub(self.last_refill_ms) as f64;
                self.tokens = (self.tokens + dt * cap / 1000.0).min(cap);
                self.last_refill_ms = now_ms;
            }
            if self.tokens < 1.0 {
                self.dropped_rate += 1;
                self.maybe_log(now_ms);
                return false;
            }
            self.tokens -= 1.0;
        }
        true
    }

    fn maybe_log(&mut self, now_ms: u64) {
        if self.last_log_ms == 0 {
            self.last_log_ms = now_ms;
            return;
        }
        if now_ms.saturating_sub(self.last_log_ms) < 30_000 {
            return;
        }
        log::info!(
            "虚拟网卡广播/多播限流：近 30s 丢弃 重复 {d} 个、超速率 {r} 个（vnet_broadcast_pps，0 = 不限）",
            d = self.dropped_dedupe,
            r = self.dropped_rate
        );
        self.dropped_dedupe = 0;
        self.dropped_rate = 0;
        self.last_log_ms = now_ms;
    }
}

fn flood_guard() -> &'static Mutex<FloodGuard> {
    static GUARD: std::sync::OnceLock<Mutex<FloodGuard>> = std::sync::OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(FloodGuard::default()))
}

fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, plen_s) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
    let plen: u8 = plen_s.trim().parse().ok()?;
    if plen > 32 {
        return None;
    }
    Some((vnet::ipv4_network(ip, plen), plen))
}

/// 把请求体里的 vip/prefix/peers/routes 应用到虚拟组网状态（`/api/vnet` 与 `/api/vnet/device` 共用）。
pub fn apply_vnet_body(vn: &mut VnetState, v: &serde_json::Value) -> Result<(), String> {
    if let Some(vip) = v.get("vip").and_then(|x| x.as_str()) {
        let vip = vip.trim();
        if vip.is_empty() {
            vn.my_vip = None;
        } else if let Some((ip_s, plen_s)) = vip.split_once('/') {
            let ip: IpAddr = ip_s
                .trim()
                .parse()
                .map_err(|_| format!("vip 不是合法 IP: {vip}"))?;
            let plen: u8 = plen_s
                .trim()
                .parse()
                .map_err(|_| format!("vip 前缀非法: {vip}"))?;
            if plen > 32 {
                return Err(format!("vip 前缀超过 32: {vip}"));
            }
            vn.my_vip = Some(ip);
            vn.my_prefix = plen;
        } else {
            let ip: IpAddr = vip.parse().map_err(|_| format!("vip 不是合法 IP: {vip}"))?;
            vn.my_vip = Some(ip);
        }
    }
    if let Some(p) = v.get("prefix").and_then(|x| x.as_u64()) {
        if p > 32 {
            return Err(format!("prefix 超过 32: {p}"));
        }
        vn.my_prefix = p as u8;
    }
    if let Some(sw) = v.get("switch").and_then(|x| x.as_i64()) {
        vn.tuntap_switch = sw as i32;
    }
    if let Some(peers) = v.get("peers").and_then(|x| x.as_object()) {
        vn.peer_vips.clear();
        for (k, val) in peers {
            let ip: IpAddr = k.parse().map_err(|_| format!("peers 键不是合法 IP: {k}"))?;
            let peer = val
                .as_str()
                .ok_or_else(|| format!("peers[{k}] 必须是对端机 ID 字符串"))?;
            vn.peer_vips.insert(ip, peer.to_string());
        }
    }
    if let Some(routes) = v.get("routes").and_then(|x| x.as_array()) {
        let mut parsed = Vec::with_capacity(routes.len());
        for item in routes {
            let cidr = item.get("cidr").and_then(|x| x.as_str()).unwrap_or("");
            let peer = item.get("peer").and_then(|x| x.as_str()).unwrap_or("");
            if peer.is_empty() {
                return Err(format!("routes 项缺少 peer: {item}"));
            }
            let (network, prefix) =
                parse_cidr(cidr).ok_or_else(|| format!("routes cidr 非法: {cidr:?}（应形如 10.0.1.0/24）"))?;
            parsed.push(VnetRoute {
                network,
                prefix,
                peer: peer.to_string(),
            });
        }
        vn.routes = parsed;
    }
    if let Some(lans) = v.get("lans").and_then(|x| x.as_object()) {
        vn.peer_lans.clear();
        for (peer, arr) in lans {
            let mut items = Vec::new();
            if let Some(list) = arr.as_array() {
                for it in list {
                    let cidr = it.as_str().unwrap_or("");
                    let (network, prefix) = parse_cidr(cidr)
                        .ok_or_else(|| format!("lans[{peer}] cidr 非法: {cidr:?}"))?;
                    items.push((network, prefix));
                }
            }
            vn.peer_lans.insert(peer.clone(), items);
        }
    }
    Ok(())
}

/// 用 `core::tuntap_cidr::parse_ips`（C# `TuntapCidrDecenterManager.ParseIPs` 1:1 移植）从各端上报的 LAN
/// 派生可用的子网路由：自动剔除与（本机与对端的）虚拟网段重复、或已被其它对端占用的网段。
/// 返回派生出的路由数量。
pub fn derive_lan_routes(vn: &mut VnetState, my_id: &str) -> usize {
    use rlinker_core::tuntap::to_ip;
    use rlinker_core::tuntap_cidr::parse_ips;
    use rlinker_core::tuntap_signal::{LanInfo, TuntapInfo, STATUS_RUNNING};

    let mut infos: Vec<TuntapInfo> = Vec::new();
    // 自己：让 parse_ips 的集合先占掉本机 vip 与其网段
    let mut me = TuntapInfo {
        machine_id: my_id.to_string(),
        status: STATUS_RUNNING,
        available: true,
        ..Default::default()
    };
    if let Some(IpAddr::V4(v4)) = vn.my_vip {
        me.ip = Some(v4.octets());
        me.prefix_length = vn.my_prefix;
    }
    // 注意：C# 的 hashSet 只预置「外网 IP + 各机虚拟 IP 及网段」，自己的 LAN **不**入集合
    //（自身在 Where(MachineId != 自己) 就被剔掉了），所以本机上报的 LAN 不参与冲突判定。
    infos.push(me);
    // decenter 收回来的对端 `TuntapInfo`（C# `TuntapDecenter.Infos.Values`）：直接当 infos 主体
    let lan_infos = |list: &[(Ipv4Addr, u8)]| -> Vec<LanInfo> {
        list.iter()
            .map(|(net, prefix)| LanInfo {
                ip: Some(net.octets()),
                prefix_length: *prefix,
                disabled: false,
                exists: false,
                error: String::new(),
                map_ip: Some([0, 0, 0, 0]),
                map_prefix_length: 24,
                remark: String::new(),
            })
            .collect()
    };
    let mut covered: Vec<String> = Vec::new();
    for info in vn.peer_infos.values() {
        if info.machine_id == my_id || info.machine_id.is_empty() {
            continue;
        }
        let mut info = info.clone();
        // 本项目 `/api/vnet` 手报的 `peers`（虚拟 IP）与 `lans` 优先；没有手报时才用 decenter 带回来的值
        // （decenter 快照可能滞后：对端还没配置 vip 时它的 `ip` 是 0.0.0.0）
        let snap_had_ip = matches!(info.ip, Some(ip) if ip != [0, 0, 0, 0]);
        if let Some(IpAddr::V4(v4)) = vn
            .peer_vips
            .iter()
            .find(|(_, p)| **p == info.machine_id)
            .map(|(ip, _)| *ip)
        {
            info.ip = Some(v4.octets());
            // 前缀照 C# 用对端自己的 `TuntapInfo.PrefixLength`（decenter 快照里有虚拟 IP 时），
            // 只有快照还是 0.0.0.0（对端尚未配置）才退回本机前缀（本项目 `peers` 接口不带前缀）
            if !snap_had_ip || info.prefix_length == 0 {
                info.prefix_length = vn.my_prefix;
            }
        }
        if let Some(manual) = vn.peer_lans.get(&info.machine_id) {
            info.lans = lan_infos(manual);
        }
        covered.push(info.machine_id.clone());
        infos.push(info);
    }
    for (ip, peer) in vn.peer_vips.iter() {
        if covered.iter().any(|c| c == peer) {
            continue;
        }
        let IpAddr::V4(v4) = ip else { continue };
        let lans = lan_infos(&vn.peer_lans.get(peer).cloned().unwrap_or_default());
        infos.push(TuntapInfo {
            machine_id: peer.clone(),
            status: STATUS_RUNNING,
            ip: Some(v4.octets()),
            prefix_length: vn.my_prefix,
            lans,
            available: true,
            ..Default::default()
        });
    }
    // 偏差：本项目 API 未上报各端外网 IP，`same-wan` 冲突判定用「永不相等」的 wan 占位（该项不做）；
    // 网段重复（exists）与排除表（exclude，本 API 暂不提供）仍按 C# 规则工作。
    let lists = parse_ips(&mut infos, my_id, u32::MAX, &[]);
    let mut derived = Vec::new();
    for l in &lists {
        for ip in &l.ips {
            derived.push(VnetRoute {
                network: to_ip(ip.network),
                prefix: ip.prefix_length,
                peer: l.machine_id.clone(),
            });
        }
    }
    vn.derived_routes = derived;

    // C# `TuntapCidrDecenterManager.AddRoute`（顺序照抄，决定 CIDR 表 / 隧道表的内容）：
    //   ① SetIPs(ipsList)；② 对 `Available && Exists == false` 的机器 SetIP(vip, /32)；
    //   ③ 对 `Available == false || Exists || IP == 0.0.0.0` 的机器 RemoveIP。
    // 先清空再重建（等价 C# `Clear()` + `AddRoute`）：C# 的 `cidrManager.Add` 只增不删，
    // 对端网段消失后旧条目会残留；本项目路由每轮全量重算，从空表重建才不会与 `derived_routes` 不一致。
    vn.decenter.clear();
    vn.decenter.set_ips(&lists);
    for info in infos.iter() {
        if info.available && !info.exists {
            let ip = rlinker_core::tuntap::to_value(&info.ip.unwrap_or([0, 0, 0, 0]));
            let pv = rlinker_core::tuntap::to_prefix_value(info.prefix_length);
            vn.decenter.set_ip(&info.machine_id, ip, pv);
        }
    }
    for info in infos.iter() {
        let ip = info.ip.unwrap_or([0, 0, 0, 0]);
        if !info.available || info.exists || ip == [0, 0, 0, 0] {
            vn.decenter.remove_ip(&info.machine_id);
        }
    }
    // VLSM 包钩子（C# `LinkerTunPacketHookVlsm`）：
    //   `UpdateConfig(ip, prefix, status, enableSub)` —— `status`/`enable_sub` 取本机租约配置
    //   （`enable_sub` = `SubCount > 0` = `Subs` 里 IP 非 0.0.0.0 的条数 > 0）；
    //   `AddRoute` —— 对端表 `networkDic` 取本轮 infos（机 ID → (虚拟 IP 值, 前缀值)）。
    {
        let ip_v = vn
            .my_vip
            .and_then(|i| match i {
                IpAddr::V4(v4) => Some(rlinker_core::tuntap::to_value(&v4.octets())),
                _ => None,
            })
            .unwrap_or(0);
        let prefix_v = rlinker_core::tuntap::to_prefix_value(vn.my_prefix);
        let status = vn
            .lease_info
            .as_ref()
            .map(|i| i.vlsm_status)
            .unwrap_or(rlinker_core::tuntap_signal::VLSM_ONE_WAY);
        let enable_sub = vn
            .lease_info
            .as_ref()
            .map(|i| i.subs.iter().any(|s| s.ip != Some([0, 0, 0, 0])))
            .unwrap_or(false);
        vn.vlsm.update_config(ip_v, prefix_v, status, enable_sub);
        let routes: Vec<(String, u32, u32)> = infos
            .iter()
            .filter(|i| !i.machine_id.is_empty() && i.machine_id != my_id)
            .map(|i| {
                (
                    i.machine_id.clone(),
                    rlinker_core::tuntap::to_value(&i.ip.unwrap_or([0, 0, 0, 0])),
                    rlinker_core::tuntap::to_prefix_value(i.prefix_length),
                )
            })
            .collect();
        vn.vlsm.add_route(&routes);
    }
    vn.derived_routes.len()
}

/// 收到对端的 `TuntapInfo`（C# `TuntapDecenter.AddData`）：`Available = true`、跳过自己，存入 `peer_infos`；
/// 同时把它的虚拟 IP 记入 `peer_vips`（VIP 精确匹配层）。返回是否有变化。
pub fn apply_peer_tuntap_info(
    vn: &mut VnetState,
    mut info: rlinker_core::tuntap_signal::TuntapInfo,
    my_id: &str,
) -> bool {
    if info.machine_id.is_empty() || info.machine_id == my_id {
        return false;
    }
    // C# `AddData`：`info.Available = true`
    info.available = true;
    if let Some([a, b, c, d]) = info.ip {
        let v4 = Ipv4Addr::new(a, b, c, d);
        if v4 != Ipv4Addr::UNSPECIFIED {
            vn.peer_vips
                .insert(IpAddr::V4(v4), info.machine_id.clone());
        }
    }
    let changed = vn
        .peer_infos
        .get(&info.machine_id)
        .map(|old| *old != info)
        .unwrap_or(true);
    vn.peer_infos.insert(info.machine_id.clone(), info);
    changed
}

/// C# `TuntapAdapter.SetMaps()`：把**本机** `TuntapLanInfo`（有 IP / MapIP、非 Any、未禁用）
/// 转成 `DstMapInfo`（`FakeIP = IP`、`RealIP = MapIP`、`PrefixLength = MapPrefixLength`）并 `SetDsts`。
///
/// 数据源已改为本机 `AgentConfig.vnet_lans`（C# `tuntapConfigTransfer.Info.Lans`）——
/// 第 141 步曾用对端 `TuntapInfo.lans` 顶替（当时本机 lans 还没有 `MapIP`），第 149 步把 `vnet_lans` 接上后偏移已闭合。
pub fn refresh_dst_map(vn: &mut VnetState) {
    let maps: Vec<rlinker_core::nat::DstMapInfo> =
        rlinker_core::nat::dst_maps_from_lans(&vn.local_lans);
    vn.dst_map.set_dsts(&maps);
}

/// C# `TuntapAdapter.Update()` / `SetupSuccess()` → `SetMaps()`：
/// 把配置里的本机 `vnet_lans` 刷进 `VnetState.local_lans` 并重建网段映射表。
pub fn set_maps(state: &AppState) -> usize {
    let lans: Vec<rlinker_core::tuntap_signal::LanInfo> = {
        let c = state.config.lock().unwrap();
        c.vnet_lans.iter().map(|l| l.to_lan_info()).collect()
    };
    let mut vn = state.vnet.lock().unwrap();
    vn.local_lans = lans;
    refresh_dst_map(&mut vn);
    rlinker_core::nat::dst_maps_from_lans(&vn.local_lans).len()
}

/// C# `TuntapAdapter.RemoveMaps()` → `tuntapTransfer.RemoveDstMap()`：清空网段映射表。
pub fn remove_maps(vn: &mut VnetState) {
    vn.local_lans.clear();
    vn.dst_map.set_dsts(&[]);
}

/// 本机 `TuntapInfo`（C# `TuntapDecenter.GetData()`）：给 decenter 同步用。
///
/// C# 取 `IP`/`Lans`（过滤掉 `0.0.0.0`，并清掉 `Exists`）/`Wan`/`PrefixLength`/`Name`/`MachineId`/`Status`/
/// `SetupError`/`NatError`/`SystemInfo`/`Forwards`/`Switch`/`NetworkName`/`Mtu`/`MssFix`/`VlsmStatus`/
/// `FecProfile`/`Discoverys`；本项目 `/api/vnet` 只维护 vip / 前缀 / 自报 LAN，其余字段取默认值。
pub fn own_tuntap_info(state: &AppState, my_id: &str) -> rlinker_core::tuntap_signal::TuntapInfo {
    use rlinker_core::tuntap_signal::{
        DiscoveryInfo, LanInfo, TuntapInfo, STATUS_NORMAL, STATUS_RUNNING,
    };

    let (vip, prefix, device_running) = {
        let vn = state.vnet.lock().unwrap();
        (vn.my_vip, vn.my_prefix, vn.device.is_some())
    };
    // 第 149 步：本机 LAN 上报改走 `AgentConfig.vnet_lans`（C# `TuntapDecenter.GetData()` 的
    // `Info.Lans.Where(c => c.IP != null && !c.IP.Equals(Any))`；之前是拿 `peer_lans[my_id]` 顶替的）
    let lans: Vec<LanInfo> = {
        let c = state.config.lock().unwrap();
        c.vnet_lans
            .iter()
            .map(|l| l.to_lan_info())
            .filter(|l| l.ip.map(|a| a != [0, 0, 0, 0]).unwrap_or(false))
            .collect()
    };
    let ip = match vip {
        Some(IpAddr::V4(v4)) => Some(v4.octets()),
        _ => Some([0, 0, 0, 0]),
    };
    // C# `TuntapDecenter.GetData()`：`Discoverys = tuntapConfigTransfer.Info.Discoverys`
    let discoverys: Vec<DiscoveryInfo> = effective_discoverys(&state.config.lock().unwrap())
        .into_iter()
        .map(|d| DiscoveryInfo {
            name: d.name,
            disabled: d.disabled,
            lan_ips: d
                .lan_ips
                .iter()
                .map(|s| s.parse::<Ipv4Addr>().ok().map(|v| v.octets()))
                .collect(),
        })
        .collect();
    // C# `TuntapDecenter.GetData()`：`Switch` 随上报；`AppNat` 位按 `tuntapTransfer.AppNat`
    // （= `lanDstProxy.Running`）回写；其余位（AutoConnect/Multicast/SrcProxy/DisableNat…）取 `vn.tuntap_switch`
    let switch = {
        let mut s = state.vnet.lock().unwrap().tuntap_switch;
        let abit = rlinker_core::tuntap_signal::SWITCH_APP_NAT as i32;
        if state.dst_proxy.is_running() {
            s |= abit;
        } else {
            s &= !abit;
        }
        s
    };
    TuntapInfo {
        machine_id: my_id.to_string(),
        // 第 188 步（C# `TuntapDecenter.GetData()`：`Status = tuntapTransfer.Status`）：只有虚拟网卡设备真的
        // 在跑才报 `Running`，否则 `Normal`。原先把 `status` 写死为 `Running` → 虚拟网卡没起来的对端也被当
        // `Running`，对端 `TuntapPingTransfer.Ping` 照常 ping 它的虚拟 IP → 500ms 超时写 -1 → 面板同时出现
        // 「打洞成功（隧道在）」与「不通（虚拟 IP 不回 ICMP）」。
        status: if device_running {
            STATUS_RUNNING
        } else {
            STATUS_NORMAL
        },
        ip,
        prefix_length: prefix,
        // 第 211 步：C# `TuntapAdapter.cs:175 Mtu = tuntapConfigTransfer.Mtu`（默认 1420）随 decenter 上报
        mtu: rlinker_rt::tun::DEFAULT_MTU as i32,
        lans,
        discoverys,
        switch,
        ..Default::default()
    }
}

/// 应用对端下发的 `TuntapInfo`（C# `TuntapConfigTransfer.Update(info)`）：
/// 只覆盖本项目 `/api/vnet` 维护的字段（虚拟 IP / 前缀 / 自报 LAN）；`Switch`/`Mtu` 等面板字段本项目暂不维护。
pub fn apply_remote_update(
    vn: &mut VnetState,
    info: &rlinker_core::tuntap_signal::TuntapInfo,
    my_id: &str,
) -> bool {
    let mut changed = false;
    if let Some([a, b, c, d]) = info.ip {
        let v4 = Ipv4Addr::new(a, b, c, d);
        if v4 != Ipv4Addr::UNSPECIFIED && vn.my_vip != Some(IpAddr::V4(v4)) {
            vn.my_vip = Some(IpAddr::V4(v4));
            changed = true;
        }
    }
    if info.prefix_length != 0 && vn.my_prefix != info.prefix_length {
        vn.my_prefix = info.prefix_length;
        changed = true;
    }
    let lans: Vec<(Ipv4Addr, u8)> = info
        .lans
        .iter()
        .filter_map(|l| {
            let ip = l.ip?;
            if l.disabled || ip == [0, 0, 0, 0] {
                None
            } else {
                Some((Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]), l.prefix_length))
            }
        })
        .collect();
    if !lans.is_empty() && vn.peer_lans.get(my_id) != Some(&lans) {
        vn.peer_lans.insert(my_id.to_string(), lans);
        changed = true;
    }
    changed
}

/// 应下发给系统网卡的路由目标集：显式 `routes` + 派生 `derived_routes`（按 `(网段, 前缀)` 去重）。
/// 对应 C# `AddRoute` 里由 `ParseIPs` 结果构造的 `_routeItems`（C# 没有显式 `routes` 这一层）。
pub fn os_route_targets(vn: &VnetState) -> Vec<(Ipv4Addr, u8)> {
    let mut out: Vec<(Ipv4Addr, u8)> = Vec::new();
    for r in vn.routes.iter().chain(vn.derived_routes.iter()) {
        let item = (r.network, r.prefix);
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// C# `TuntapCidrDecenterManager.AddRoute` 的系统路由部分（`RemoveRoute(removeItems)` + `AddRoute(_routeItems)`）：
/// 算差异 → `remove_route` 删旧的、`add_route` 加新的 → 把 `routeItems` 置为本次目标集（C# 同样无条件置位）。
/// 只对系统虚拟网卡（`kind == "os"`）下发；返回错误列表（调用方可回给前端）。
pub async fn sync_os_routes(state: &Arc<AppState>) -> Vec<String> {
    let (dev_kind, dev_name, old, new) = {
        let vn = state.vnet.lock().unwrap();
        (
            vn.device_kind.clone(),
            vn.device_name.clone(),
            vn.route_items.clone(),
            os_route_targets(&vn),
        )
    };
    let mut errors: Vec<String> = Vec::new();
    if dev_kind.as_deref() != Some("os") {
        return errors;
    }
    let Some(dev_name) = dev_name else {
        return errors;
    };
    let old_v: Vec<(u32, u8)> = old
        .iter()
        .map(|(n, p)| (rlinker_core::tuntap::to_value(&n.octets()), *p))
        .collect();
    let new_v: Vec<(u32, u8)> = new
        .iter()
        .map(|(n, p)| (rlinker_core::tuntap::to_value(&n.octets()), *p))
        .collect();
    let (remove, add) = rlinker_core::tuntap_cidr::route_items_diff(&old_v, &new_v);
    for (net, prefix) in remove {
        let net_ip = rlinker_core::tuntap::to_ip(net);
        if let Err(e) = rlinker_rt::tun::remove_route(&dev_name, net_ip, prefix).await {
            log::warn!("{e}");
            errors.push(e.to_string());
        }
    }
    for (net, prefix) in add {
        let net_ip = rlinker_core::tuntap::to_ip(net);
        if let Err(e) = rlinker_rt::tun::add_route(&dev_name, net_ip, prefix).await {
            log::warn!("{e}");
            errors.push(e.to_string());
        }
    }
    state.vnet.lock().unwrap().route_items = new;
    errors
}

/// 启动虚拟网卡设备并接通桥接（设备 ↔ 隧道）；若已有设备会先关闭。
pub async fn start_vnet_device(
    state: &Arc<AppState>,
    kind: &str,
    name: &str,
    auto_config: bool,
) -> Result<VnetDeviceInfo, String> {
    stop_vnet_device(state);
    let device = match VnetDevice::create(kind, name).await {
        Ok(d) => Arc::new(d),
        Err(e) => return Err(format!("创建虚拟网卡失败（kind={kind}, name={name}）: {e}")),
    };
    let dev_name = device.name();
    let dev_kind = device.kind().to_string();

    let mut config_errors: Vec<String> = Vec::new();
    if dev_kind == "os" && auto_config {
        let (my_vip, prefix, targets) = {
            let vn = state.vnet.lock().unwrap();
            (vn.my_vip, vn.my_prefix, os_route_targets(&vn))
        };
        match my_vip {
            Some(IpAddr::V4(v4)) => {
                if let Err(e) = rlinker_rt::tun::configure_address(&dev_name, v4, prefix).await {
                    log::warn!("虚拟网卡地址配置失败（{dev_name} {v4}/{prefix}）: {e}");
                    config_errors.push(e.to_string());
                }
            }
            Some(other) => config_errors.push(format!("vip {other} 不是 IPv4，跳过自动地址配置")),
            None => config_errors.push("未设置 vip，跳过自动地址配置".to_string()),
        }
        for r in &targets {
            if let Err(e) = rlinker_rt::tun::add_route(&dev_name, r.0, r.1).await {
                log::warn!("虚拟网卡路由配置失败（{dev_name} {}/{}）: {e}", r.0, r.1);
                config_errors.push(e.to_string());
            }
        }
        // 记录已下发的路由集（C# `routeItems`）
        state.vnet.lock().unwrap().route_items = targets;
    }

    // 桥接：设备侧读包 → 按路由经隧道发往对端
    let st = state.clone();
    let dev = device.clone();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            let n = match dev.read_packet(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if dev.is_closed() {
                        log::info!("虚拟网卡 {} 已关闭，桥接任务退出: {e}", dev.name());
                        break;
                    }
                    log::warn!("虚拟网卡 {} 读包失败: {e}", dev.name());
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let mut pkt = buf[..n].to_vec();
            // 读钩子顺序照 C# `AddHooks`（`OrderBy(ReadLevel)` **升序**，`Lowest = int.MinValue` 最早）：
            //   DstProxy(Lowest) → SrcProxy(Low9) → Vlsm/Firewall(Normal) → Map(Highest)
            // 1) C# `LinkerTunPacketHookLanDstProxy.Read`（`ReadLevel = Lowest`）：
            //    网卡读出的回包源地址在映射表里 → 还原成原目标（`LinkerDstProxy.Read`；不改 flags）
            if st.dst_proxy.is_running() {
                st.dst_proxy.read(&mut pkt);
            }
            // 2) C# `LinkerTunPacketHookLanSrcProxy.Read`（`ReadLevel = Low9`）：
            //    `LinkerSrcProxy.Read` 命中（返回 `false` = 已改写）→ 钩子 `(WriteBack, Next | Send)`
            //    → 回写网卡（本机 TCP 栈接住改写后的包）+ 不再进隧道
            if st.src_proxy.is_running() && !st.src_proxy.read(&mut pkt) {
                let dev = { st.vnet.lock().unwrap().device.clone() };
                match dev {
                    Some(dev) => {
                        if let Err(e) = dev.write_packet(&pkt).await {
                            log::warn!("源代理：回写网卡失败（{} 字节）: {e}", pkt.len());
                        }
                    }
                    None => log::debug!("源代理：包已改写但虚拟网卡设备未启动，丢弃"),
                }
                continue;
            }
            // 3) C# `LinkerTunPacketHookVlsm.Read`：只有 `OneWay && enable_sub` 时记录出向五元组（供回程 NAT 放行）
            {
                let mut vn = st.vnet.lock().unwrap();
                let _ = vn.vlsm.read(&pkt, now_ms());
            }
            // 4) C# `TuntapFirewallHook.Read`（ReadLevel = Normal）：本机发起的连接记 Out（回程放行）
            {
                let mut fw = st.firewall.lock().unwrap();
                if fw.is_enabled() {
                    fw.add_allow(&pkt, now_ms().max(0) as u64);
                }
            }
            // 5) C# `LinkerTunPacketHookLanMap.Read`（`ReadLevel = Highest` → 读钩子最后一个）：
            //    网卡读出的包，源地址在 NAT 表里 → 换回假 IP（回程能对得上）
            {
                let mut vn = st.vnet.lock().unwrap();
                vn.dst_map.to_fake_dst(&mut pkt);
            }
            // C# `TuntapProxy.InputPacket`：
            //   if ((packet.IPV4Broadcast || packet.IPV6Multicast) && tuntapConfigTransfer.Info.Multicast == false)
            //       return SendAll(packet);
            //   else → 查 `tuntapCidrConnectionManager.TryGet(dst)` / `ConnectTunnel(dst)`
            // 其中 `IPV4Broadcast = Version == 4 && DstIp.IsCast()`（含**定向子网广播** `x.x.x.255`）、
            // `IPV6Multicast = Version == 6 && DstIp[0] == 0xFF`；`Multicast` = `TuntapInfo.Switch` 位 16。
            let is_cast = rlinker_core::tuntap::TunPacket::unpack(&pkt, 0)
                .map(|p| p.ipv4_broadcast() || p.ipv6_multicast())
                .unwrap_or(false);
            let multicast_on = {
                use rlinker_core::tuntap_signal::SWITCH_MULTICAST;
                let vn = st.vnet.lock().unwrap();
                (vn.tuntap_switch as u32) & SWITCH_MULTICAST != 0
            };
            if is_cast && !multicast_on {
                // 省流量护栏（第 138 步）：同包 500ms 去重 + 每秒包数上限（`vnet_broadcast_pps`，0 = 不限）
                let pps = st.config.lock().unwrap().vnet_broadcast_pps;
                let allowed = {
                    let now = now_ms().max(0) as u64;
                    flood_guard().lock().unwrap().allow(&pkt, pps, now)
                };
                if !allowed {
                    continue;
                }
                // C# `TuntapProxy.SendAll`：广播包发给所有隧道连接
                let sent = st.tuntap.send_all(pkt.clone()).await;
                if sent == 0 {
                    log::debug!("虚拟网卡广播包没有在线对端，丢弃（{} 字节）", pkt.len());
                }
                continue;
            }
            let dst = match vnet::ipv4_dest(&pkt) {
                Some(IpAddr::V4(v)) => v,
                _ => {
                    log::debug!("虚拟网卡收到非 IPv4 包（{n} 字节），丢弃");
                    continue;
                }
            };
            let peer = {
                let vn = st.vnet.lock().unwrap();
                resolve_peer(&vn, dst)
            };
            let Some(peer) = peer else {
                log::debug!("虚拟网卡包 dst={dst} 没有匹配的对端路由，丢弃（{n} 字节）");
                continue;
            };
            if !st.tuntap.send_to(&peer, pkt.clone()).await {
                // C# `TuntapProxy.ConnectTunnel(ip)`：没有隧道就按需建 `tuntap` 通道，建好后补发这一包
                log::info!("虚拟网卡包 dst={dst} 命中对端 {peer}，当前无隧道 → 按需建立 tuntap 通道");
                st.spawn_ensure_tuntap_channel(peer, Some(pkt));
            }
        }
    });

    {
        let mut vn = state.vnet.lock().unwrap();
        vn.device = Some(device);
        vn.bridge = Some(handle);
        vn.device_name = Some(dev_name.clone());
        vn.device_kind = Some(dev_kind.clone());
    }
    log::info!("虚拟网卡已启动: kind={dev_kind} name={dev_name}");
    // 局域网发现中继（第 140 步；C# `TuntapDiscoveryTransfer.SetupSuccess` → `StartRelay(tunIp, protocols, maps)`）：
    // 虚拟网卡起来后按 `vnet_discoverys` 配置为每个启用协议起 LAN/TUN 双 socket 会话
    let n = start_discovery_relay(state).await;
    if n > 0 {
        log::info!("局域网发现中继：已启动 {n} 个协议会话（C# TuntapDiscoveryTransfer.SetupSuccess）");
    }
    // 源代理（第 146 步；C# `LinkerTunDeviceAdapter.Setup` → `lanSrcProxy.Setup(address, prefixLength, this, ...)`，
    // 无论 `SrcProxy` 开关都无条件起监听，开关只在 `TestIp` 里判定）
    if start_src_proxy(state).await {
        log::info!("源代理已随虚拟网卡启动（C# LinkerSrcProxy.Setup）");
    }
    // 目标代理（第 149 步；C# `TuntapAdapter.SetupSuccess` → `SetNat()`）
    if set_nat(state).await {
        log::info!("目标代理已随虚拟网卡启动（C# TuntapAdapter.SetNat）");
    }
    // 网段映射（第 151 步；C# `TuntapAdapter.SetupSuccess` → `SetMaps()`，数据源=本机 `vnet_lans`）
    let map_count = set_maps(state);
    log::debug!("网段映射已重建：{map_count} 条（C# TuntapAdapter.SetMaps）");
    // 防火墙放行（第 193 步；C# `TuntapAdapter.SetupSuccess` 末尾 → `FireWallHelper.Write(exe, IP, PrefixLength, lans)`）
    // —— 不写这条，wintun 虚拟网卡上的入站 ICMP 被 Windows 防火墙拦 → 对端 ping 超时显示「ICMP 不通」。
    firewall_write_vnet(state).await;
    // 第 194 步：同机还有别的网卡占同一虚拟网段（如 C# 版 linker 的 `linker` 网卡）→ 告警（/api/vnet 的 conflicts）
    detect_vnet_conflicts(state);
    Ok(VnetDeviceInfo {
        kind: dev_kind,
        name: dev_name,
        config_errors,
    })
}

/// 局域网发现中继：把配置 `vnet_discoverys` 套到 `core::discovery::presets()` 上
/// （C# `TuntapDiscoveryTransfer.BuildProtocols`：预设逐个按 `Name` 找保存项，覆盖 `Disabled` / `LanIps`）。
pub fn discovery_protocols_from_config(
    cfg: &AgentConfig,
) -> Vec<rlinker_core::discovery::DiscoveryProtocolInfo> {
    let mut list = rlinker_core::discovery::presets();
    for p in list.iter_mut() {
        if let Some(c) = cfg.vnet_discoverys.iter().find(|d| d.name == p.name) {
            p.disabled = c.disabled;
            p.lan_ips = c
                .lan_ips
                .iter()
                .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
                .collect();
        }
    }
    list
}

/// C# `TuntapDiscoveryTransfer.BuildMaps`（第 155 步）：地址映射表的**数据源 = 本机 `Lans`**。
///
/// ```csharp
/// Info.Lans.Where(c => c.MapIP != null && IPAddress.Any.Equals(c.MapIP) == false)
///     .Select(c => new DiscoveryAddressMap {
///         MappedNetwork = c.IP, RealNetwork = c.MapIP, PrefixLength = c.PrefixLength })
/// ```
///
/// ★ 与 `TuntapAdapter.SetMaps`（`FakeIP=IP/RealIP=MapIP/MapPrefixLength`、筛 `Disabled`）**不同**：
/// 这里**不看 `Disabled`**、用 `PrefixLength`（不是 `MapPrefixLength`），照 C# 原样。
/// 之后还要过 C# `DiscoveryRelayTransfer.PrepareAddressMaps`（重叠的跳过）。
pub fn discovery_maps_from_lans(
    lans: &[VnetLanCfg],
) -> Vec<rlinker_core::discovery::DiscoveryAddressMapEntry> {
    let mut out = Vec::new();
    for l in lans {
        let li = l.to_lan_info();
        let (Some(ip), Some(map_ip)) = (li.ip, li.map_ip) else {
            continue;
        };
        if ip == [0, 0, 0, 0] || map_ip == [0, 0, 0, 0] {
            continue; // `MapIP == Any`（或 `IP == Any`）→ C# 的 `Where` 滤掉
        }
        if let Some(e) = rlinker_core::discovery::DiscoveryAddressMapEntry::create(
            Ipv4Addr::from(ip),
            Ipv4Addr::from(map_ip),
            li.prefix_length as i32,
        ) {
            out.push(e);
        }
    }
    out
}

/// C# `TuntapDiscoveryTransfer.SetupSuccess`：`StartRelay(Info.IP, BuildProtocols(), BuildMaps())`。
///
/// ★ 第 191 步：先把「等虚拟 IP 在系统里真的可绑」（`rt::discovery_relay::wait_tun_ip_ready`，最多 15s）。
/// 现场日志 `发现中继：TUN 侧绑定失败（… tun=10.18.18.4）: os error 10049` 就是虚拟网卡刚配地址、
/// 地址还在 tentative/DAD 时就绑 `<tunIp>:<port>` → 6 个协议全被跳过、发现中继等于没起。
pub async fn start_discovery_relay(state: &Arc<AppState>) -> usize {
    let (tun_ip, prefix) = {
        let vn = state.vnet.lock().unwrap();
        match vn.my_vip {
            Some(IpAddr::V4(v)) if !v.is_unspecified() => (v, vn.my_prefix),
            _ => {
                log::debug!("局域网发现中继：还没有虚拟 IP，跳过启动");
                return 0;
            }
        }
    };
    let (protocols, maps) = {
        let cfg = state.config.lock().unwrap();
        let maps = rlinker_core::discovery::prepare_address_maps(&discovery_maps_from_lans(
            &cfg.vnet_lans,
        ));
        (discovery_protocols_from_config(&cfg), maps)
    };
    let enabled = protocols.iter().filter(|p| !p.disabled).count();
    if enabled == 0 {
        log::debug!("局域网发现中继：配置里所有协议都被禁用，跳过启动");
        return 0;
    }
    // 第 191 步：等虚拟 IP 就绪（可 bind）再起会话；超时也给一条可定位的 warn，然后照旧试启
    if !rlinker_rt::discovery_relay::wait_tun_ip_ready(tun_ip, Duration::from_secs(15)).await {
        log::warn!(
            "局域网发现中继：等虚拟 IP {tun_ip} 在系统里就绪超时（15s）——虚拟网卡地址可能没配上，\
             本次仍尝试启动（可能报 `TUN 侧绑定失败 … os error 10049`）"
        );
    }
    let lan_ips: Vec<Ipv4Addr> = rlinker_rt::net::local_ipv4s()
        .into_iter()
        .filter(|ip| {
            *ip != tun_ip
                && !ip.is_loopback()
                && !rlinker_core::discovery::is_link_local(*ip)
        })
        .collect();
    if lan_ips.is_empty() {
        log::warn!(
            "局域网发现中继：本机没有可用的 LAN IPv4 网卡（只回环/链路本地），仍按协议默认启动"
        );
    }
    if !maps.is_empty() {
        let text: Vec<String> = maps
            .iter()
            .map(|m| {
                format!(
                    "{}/{}→{}/{}",
                    m.real_network(),
                    m.prefix_length,
                    m.mapped_network(),
                    m.prefix_length
                )
            })
            .collect();
        log::info!(
            "局域网发现中继：地址映射 {} 条（C# Discovery relay maps）: {}",
            maps.len(),
            text.join(", ")
        );
    }
    state
        .discovery_relay
        .start(tun_ip, prefix, &protocols, &lan_ips, &maps)
}

/// 源代理对端的「连接哈希」（C# `ITunnelConnection.GetHashCode()`）：按机 ID 取 FNV-1a 32 位，
/// 映到非零 `i32`（`test_ip` 返回 `0` 表示「不支持源代理」）。
pub fn src_proxy_hash(peer: &str) -> i32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in peer.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 {
        1
    } else {
        h as i32
    }
}

/// 哈希 → 机 ID（在已知对端里反查；对应 C# `tuntapCidrConnectionManager` 按 `HashCode` 反查连接）。
fn src_proxy_peer_of(state: &AppState, hash: i32) -> Option<String> {
    let mut candidates: Vec<String> = {
        let vn = state.vnet.lock().unwrap();
        let mut v: Vec<String> = vn.peer_infos.keys().cloned().collect();
        v.extend(vn.peer_vips.values().cloned());
        v
    };
    candidates.sort();
    candidates.dedup();
    candidates.into_iter().find(|p| src_proxy_hash(p) == hash)
}

/// C# `TuntapProxy.TestIp(uint ip)`：路由命中某对端 && 该对端有在线隧道 && 本机开了 `SrcProxy`
/// && 对端 `TuntapInfo.Switch` 也带 `SrcProxy` 位 → 返回该对端的连接哈希；
/// 否则按需建 `tuntap` 通道并返回 0（C# `_ = ConnectTunnel(ip); return 0;`）。
pub fn src_proxy_test_ip(state: &Arc<AppState>, ip: u32) -> i32 {
    use rlinker_core::tuntap_signal::SWITCH_SRC_PROXY;
    let dst = Ipv4Addr::from(ip);
    let (peer, own_on) = {
        let vn = state.vnet.lock().unwrap();
        let own = (vn.tuntap_switch as u32) & SWITCH_SRC_PROXY != 0;
        (resolve_peer(&vn, dst), own)
    };
    let Some(peer) = peer else {
        return 0;
    };
    let peer_on = {
        let vn = state.vnet.lock().unwrap();
        vn.peer_infos
            .get(&peer)
            .map(|i| (i.switch as u32) & SWITCH_SRC_PROXY != 0)
            .unwrap_or(false)
    };
    let has_tunnel = state.tuntap_tunnels.lock().unwrap().contains_key(&peer);
    if own_on && peer_on && has_tunnel {
        return src_proxy_hash(&peer);
    }
    if !has_tunnel {
        state.spawn_ensure_tuntap_channel(peer, None);
    }
    0
}

/// 起源代理（第 146 步；C# `LinkerTunDeviceAdapter.Setup` 里的
/// `lanSrcProxy.Setup(address, prefixLength, this, ref natError)`）：
/// 注入两个回调（发读包帧到对端隧道 / `TestIp`）+ bind 随机端口 + 起 accept 循环。
pub async fn start_src_proxy(state: &Arc<AppState>) -> bool {
    let (tun_ip, prefix) = {
        let vn = state.vnet.lock().unwrap();
        match vn.my_vip {
            Some(IpAddr::V4(v)) if !v.is_unspecified() => (v, vn.my_prefix),
            _ => {
                log::debug!("源代理：还没有虚拟 IP，跳过启动");
                return false;
            }
        }
    };
    // 回调 1：C# `ILinkerSrcProxyCallback.Callback(LinkerSrcProxyReadPacket)` → `TuntapProxy.InputPacket(packet)`
    let st = Arc::clone(state);
    let send: rlinker_rt::src_proxy::SrcSendFn = Arc::new(move |hash: i32, frame: Vec<u8>| {
        let Some(peer) = src_proxy_peer_of(&st, hash) else {
            return false;
        };
        st.tuntap.try_send_to(&peer, frame)
    });
    // 回调 2：C# `Callback(uint ip)` → `TuntapProxy.TestIp(ip)`
    let st = Arc::clone(state);
    let test: rlinker_rt::src_proxy::SrcTestIpFn = Arc::new(move |ip: u32| src_proxy_test_ip(&st, ip));
    state.src_proxy.set_callbacks(send, test);
    state.src_proxy.setup(tun_ip, prefix).await
}

/// C# `TuntapAdapter.SetNat()` 的筛选部分（纯函数，可测）：`DisableNat == true` → 空；
/// 否则取 `Lans` 里「IP 非空/非 Any、`MapIP != null`、未禁用」的项：
/// `MapIP == Any` 用 `(IP, PrefixLength)`，否则 `(MapIP, MapPrefixLength)`。
pub fn nat_items_from_lans(lans: &[VnetLanCfg], disable_nat: bool) -> Vec<(Ipv4Addr, u8)> {
    if disable_nat {
        return Vec::new();
    }
    let mut items: Vec<(Ipv4Addr, u8)> = Vec::new();
    for l in lans {
        let li = l.to_lan_info();
        if li.disabled {
            continue;
        }
        let (Some(ip), Some(map_ip)) = (li.ip, li.map_ip) else {
            continue;
        };
        if ip == [0, 0, 0, 0] {
            continue;
        }
        if map_ip == [0, 0, 0, 0] {
            items.push((Ipv4Addr::from(ip), li.prefix_length));
        } else {
            items.push((Ipv4Addr::from(map_ip), li.map_prefix_length));
        }
    }
    items
}

/// 第 193 步：C# `TuntapAdapter.SetupSuccess()` 里
/// `FireWallHelper.Write(exe, Info.IP, Info.PrefixLength, Info.Lans.Where(c => c.IP != null && !Any).Select(c => (c.IP, c.MapIP, c.PrefixLength)))`
/// 的**网段表**：虚拟 IP/前缀一条 + `vnet_lans` 里「有 IP、非 Any」的每项。
///
/// 注意两处照抄 C#：① **不筛 `Disabled`**（C# 的 `Where` 只看 IP 非空非 Any）；② 网段取
/// `MapIP == Any ? IP : MapIP`，前缀用 `PrefixLength`（不是 `MapPrefixLength`）。
pub fn firewall_nets_of_state(state: &Arc<AppState>) -> Vec<(Ipv4Addr, u8)> {
    let lans = state.config.lock().unwrap().vnet_lans.clone();
    let (vip, vprefix) = {
        let vn = state.vnet.lock().unwrap();
        (vn.my_vip, vn.my_prefix)
    };
    firewall_nets_of(vip, vprefix, &lans)
}

/// 第 201 步：**启动时**（`VnetState` 还没套配置前）用配置算防火墙放行网段。
/// C# `Program.cs:18` 只写 `program=` 规则（先删 6 个同名规则）→ 会把上次运行留下的 `localip=` 规则删掉；
/// 如果随后 `start_vnet_device` 没走到 / 失败 / 网卡未启用，规则就丢了 → 对端 ping 本机「ICMP 不通」。
/// 这里启动就带上本机虚拟 IP 与 LAN 网段（C# `SetupSuccess` 那次写的内容），不留窗口期。
pub fn firewall_nets_from_cfg(cfg: &AgentConfig) -> Vec<(Ipv4Addr, u8)> {
    let vip = cfg
        .vnet_vip
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .map(IpAddr::V4);
    firewall_nets_of(vip, cfg.vnet_prefix, &cfg.vnet_lans)
}

/// 上一函数的纯版本（便于单测）：`vip`/`vprefix` 来自 `VnetState`，`lans` 来自 `AgentConfig.vnet_lans`。
pub fn firewall_nets_of(
    vip: Option<IpAddr>,
    vprefix: u8,
    lans: &[VnetLanCfg],
) -> Vec<(Ipv4Addr, u8)> {
    let mut nets: Vec<(Ipv4Addr, u8)> = Vec::new();
    if let Some(IpAddr::V4(ip)) = vip {
        if !ip.is_unspecified() && vprefix > 0 {
            nets.push((ip, vprefix));
        }
    }
    for l in lans {
        let li = l.to_lan_info();
        let Some(ipp) = li.ip else { continue };
        if ipp == [0, 0, 0, 0] {
            continue;
        }
        let ip = Ipv4Addr::from(ipp);
        let mapped = li
            .map_ip
            .filter(|m| *m != [0, 0, 0, 0])
            .map(Ipv4Addr::from);
        nets.push((mapped.unwrap_or(ip), li.prefix_length));
    }
    nets
}

/// 第 194 步：检测本机是否存在**虚拟网段冲突** —— 本机别的网卡占了同一网段（典型：同一台机器上还跑着
/// C# 版 `linker.exe`，它建 wintun 网卡 `linker` 并占 `10.18.18.x/24`，与本项目默认虚拟网段 `10.18.18.0/24`
/// （照 C# 1:1）完全相同 → 路由/ARP 冲突 → 对端 ping 全超时、面板「ICMP 不通」）。
///
/// 只检测 + 告警（写 `VnetState.conflicts` → `/api/vnet` 的 `conflicts`），不改地址（C# 也没有自动改）。
pub fn detect_vnet_conflicts(state: &Arc<AppState>) -> Vec<String> {
    let (vip, prefix, dev) = {
        let vn = state.vnet.lock().unwrap();
        (vn.my_vip, vn.my_prefix, vn.device_name.clone())
    };
    let Some(IpAddr::V4(v4)) = vip else {
        return Vec::new();
    };
    if v4.is_unspecified() || prefix == 0 {
        return Vec::new();
    }
    let exclude: Vec<String> = dev.into_iter().collect();
    let list = rlinker_rt::net::local_ipv4_subnet_conflicts(v4, prefix, &exclude);
    let out: Vec<String> = list
        .iter()
        .map(|(name, ip, pl)| format!("{name} {ip}/{pl}"))
        .collect();
    let mut vn = state.vnet.lock().unwrap();
    if vn.conflicts != out {
        if out.is_empty() {
            log::info!("虚拟网段冲突已解除（之前：{}）", vn.conflicts.join("、"));
        } else {
            log::warn!(
                "虚拟网段冲突：本机网卡 {} 与本机虚拟地址 {v4}/{prefix} 同网段 → 对端 ICMP 会不通（两套客户端不要同机并存；停掉另一套或改「配置本组的网络」网段）",
                out.join("、")
            );
        }
        vn.conflicts = out.clone();
    }
    out
}

/// 第 193 步：C# `TuntapAdapter.SetupSuccess()` 尾部的 `FireWallHelper.Write(...)` —— 给虚拟 IP 与每个 LAN 网段
/// 加 Windows 防火墙入站放行（`localip={ip}/{prefix}`），让对端能 ping 通本机虚拟 IP（面板的「ICMP 不通」）。
pub async fn firewall_write_vnet(state: &Arc<AppState>) {
    let nets = firewall_nets_of_state(state);
    if nets.is_empty() {
        log::debug!("防火墙规则：虚拟网卡还没有可放行的网段（虚拟 IP 未分配）");
        return;
    }
    let _ = rlinker_rt::tun::firewall_write(&nets).await;
}

/// C# `TuntapAdapter.SetNat()`（第 149 步）：`DisableNat == false` 时取 `Lans` 里「有 IP、非 Any、未禁用」的项，
/// `MapIP == Any` 用 `IP/PrefixLength`，否则用 `MapIP/MapPrefixLength` → `dst_proxy.setup(my_vip, items)`。
///
/// C# `LinkerTunPacketHookLanDstProxy.Setup`：**仅 Windows**（非 Windows 直接 return）；
/// `my_vip` 空/Any 或前缀 0 → 报错不起（C# `"DstProxy need CIDR,like 10.18.18.0/24"`）；
/// `Get-NetNat` 输出里已有同网段 NAT → 不重复起。
pub async fn set_nat(state: &Arc<AppState>) -> bool {
    if !cfg!(windows) {
        log::debug!("目标代理：仅 Windows 启用（C# LinkerTunPacketHookLanDstProxy.Setup 直接 return）");
        return false;
    }
    let (disable_nat, lans) = {
        let c = state.config.lock().unwrap();
        (c.vnet_disable_nat, c.vnet_lans.clone())
    };
    if disable_nat {
        // C# `if (tuntapConfigTransfer.Info.DisableNat == false) { ... }` —— 否则什么都不做（不关旧监听）
        log::debug!("目标代理：DisableNat 已开，跳过 SetNat");
        return false;
    }
    let (vip, vprefix) = {
        let vn = state.vnet.lock().unwrap();
        (vn.my_vip, vn.my_prefix)
    };
    let Some(IpAddr::V4(vip)) = vip else {
        log::debug!("目标代理 SetNat：还没有虚拟 IP，跳过");
        return false;
    };
    // C#：`c.IP != null && !c.IP.Equals(Any) && c.MapIP != null && !c.Disabled`
    let items = nat_items_from_lans(&lans, disable_nat);
    if items.is_empty() {
        return false;
    }
    // C# hook：`address == null || address.Equals(Any) || prefixLength == 0` → error
    if vip.is_unspecified() || vprefix == 0 {
        log::warn!(
            "目标代理 SetNat：虚拟 IP/前缀无效（{vip}/{vprefix}），C# 会报 \"DstProxy need CIDR,like 10.18.18.0/24\""
        );
        return false;
    }
    let network = Ipv4Addr::from(
        rlinker_core::tuntap::to_value(&vip.octets())
            & rlinker_core::tuntap::to_prefix_value(vprefix),
    );
    let cidr = format!("{network}/{vprefix}");
    if netnat_contains(&cidr).await {
        log::info!("目标代理 SetNat：系统 Get-NetNat 已有 {cidr}，跳过（C# 同款检查）");
        return false;
    }
    let ok = state.dst_proxy.setup(vip, &items).await;
    if ok {
        log::info!(
            "目标代理已启动：{} 个目标网段（C# TuntapAdapter.SetNat / LinkerDstProxy.Setup）",
            items.len()
        );
    }
    ok
}

/// C# `CommandHelper.PowerShell("Get-NetNat", ...)` 的输出里是否已含 `{network}/{prefix}`。
/// 8s 超时；执行失败/超时 → 当没有（返回 `false`）。
async fn netnat_contains(needle: &str) -> bool {
    // 第 201 步：不弹控制台窗口（C# `CommandHelper.PowerShell` 也是 `CreateNoWindow = true`）
    let fut = rlinker_rt::tun::hidden_tokio_command("powershell")
        .args(["-NoProfile", "-Command", "Get-NetNat"])
        .output();
    match tokio::time::timeout(Duration::from_secs(8), fut).await {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let hit = text.contains(needle);
            if hit {
                log::debug!("Get-NetNat 输出命中 {needle}");
            }
            hit
        }
        Ok(Err(e)) => {
            log::debug!("Get-NetNat 执行失败（{e}）→ 当没有");
            false
        }
        Err(_) => {
            log::warn!("Get-NetNat 8s 超时 → 当没有");
            false
        }
    }
}

/// 关闭当前虚拟网卡设备与桥接任务；返回是否有关闭掉的设备。
pub fn stop_vnet_device(state: &AppState) -> bool {
    // 局域网发现中继（第 140 步；C# `TuntapDiscoveryTransfer.ShutdownSuccess` → `StopRelay()`）
    state.discovery_relay.stop();
    // 源代理（第 146 步；C# `LinkerTunDeviceAdapter.Shutdown` → `lanSrcProxy.Shutdown()`）
    state.src_proxy.shutdown();
    // 目标代理（第 149 步；C# `TuntapAdapter.RemoveNat` → `lanDstProxy.Shutdown()`）
    state.dst_proxy.shutdown();
    // 网段映射（第 151 步；C# `TuntapAdapter.ShutdownAfter` → `RemoveMaps()`）
    remove_maps(&mut state.vnet.lock().unwrap());
    let (device, handle) = {
        let mut vn = state.vnet.lock().unwrap();
        let d = vn.device.take();
        let h = vn.bridge.take();
        vn.device_name = None;
        vn.device_kind = None;
        // 设备已关，系统网卡上的路由跟着设备消失；清空记录（C# 同样由设备重建时重新下发）
        vn.route_items.clear();
        (d, h)
    };
    if let Some(h) = handle {
        h.abort();
    }
    match device {
        Some(d) => {
            d.close();
            true
        }
        None => false,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// `ReSignIn` 失败后的重试间隔（C# `SignInClientTransfer.SignInTask` 的 `SetIntervalLong(..., 10000)`）。
const RESIGN_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

pub struct AppState {
    pub config: Mutex<AgentConfig>,
    /// 内存环形日志（第 150 步；C# `linker.messenger.logger`：`LoggerApiController.loggers` + `ILoggerStore`）
    pub logger: Arc<crate::logger::LoggerStore>,
    /// 面板账号会话（C# 只有共享口令 `ApiPassword`；账号体系是生态增强，
    /// 复用 `dhrust::net::panel::PanelSession`：登录→会话令牌、登录限流、会话落盘）
    pub panel: Arc<dhrust::net::panel::PanelSession>,
    pub connected: AtomicBool,
    /// 本次进程是否**真的**在用 TLS 监听面板（证书加载失败时降级为纯 HTTP → false）
    pub web_tls_active: AtomicBool,
    /// C# `SignInClientTransfer.SignInTask` 的「未连接 → 重登」是否已有后台重试在跑
    /// （避免 10s 定时与 `ResignIn` 失败分支各 spawn 一条，互相抢登录）
    pub resign_retrying: AtomicBool,
    /// C# `SignInClientState.Super`（登录后 `19 CheckSuper` 的结果）
    pub super_: AtomicBool,
    /// 本进程是否已经成功登录过信令（含已断线待重连）：首次登录循环还在跑时改信令地址
    /// 不必再叠一条 `resign_in`（由登录循环读取新地址重试）；登录过则立即热重连。
    pub ever_signed_in: AtomicBool,
    /// 第 207 步：每次「登录成功」（含断线重连 `resign_in`）递增 → 5 个 decenter 循环立刻重推一次
    /// （= C# `OnSignInSuccess` 的 `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）。
    /// 不然服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 里对端看不到本机 → 「ICMP 不通」。
    pub decenter_repush: std::sync::atomic::AtomicU64,
    pub transfer: Mutex<Option<Transfer>>,
    pub connections: Mutex<Vec<ConnInfo>>,
    /// 虚拟网卡数据面代理（对齐 C# `linker.messenger.tuntap.client.TuntapProxy`，`tuntap` 通道，跑原始 IP 包）
    pub tuntap: Arc<TuntapProxy>,
    /// `tuntap` / `default` 通道的隧道（对端机 ID → 连接句柄）
    pub tuntap_tunnels: Mutex<HashMap<String, rlinker_rt::connection::TunnelConn>>,
    /// 端口转发代理（对齐 C# `linker.forward.ForwardProxy`，走 `forward` 通道）
    pub forward_proxy: Arc<ForwardProxy>,
    /// `forward` 通道的隧道（对端机 ID → 连接句柄）
    pub forward_tunnels: Mutex<HashMap<String, rlinker_rt::connection::TunnelConn>>,
    /// SOCKS5/HTTP 代理（对齐 C# `linker.messenger.socks5.Socks5Proxy`，走 `socks5` 通道；与转发分开实例）
    pub socks5_proxy: Arc<ForwardProxy>,
    /// `socks5` 通道的隧道（对端机 ID → 连接句柄）
    pub socks5_tunnels: Mutex<HashMap<String, rlinker_rt::connection::TunnelConn>>,
    /// 已注册的端口转发规则
    pub forwards: Mutex<Vec<ForwardInfo>>,
    /// 虚拟网卡（L3 路由）状态
    pub vnet: Mutex<VnetState>,
    /// 局域网发现中继（第 140 步；C# `TuntapDiscoveryTransfer` 的 `DiscoveryRelayTransfer`）
    pub discovery_relay: Arc<rlinker_rt::discovery_relay::DiscoveryRelay>,
    /// 源代理（第 146 步；C# `linker.nat\LinkerSrcProxy` 的 socket 层）
    pub src_proxy: Arc<rlinker_rt::src_proxy::SrcProxy>,
    /// 目标代理（第 149 步；C# `linker.nat\LinkerDstProxy` 的 socket 层）
    pub dst_proxy: Arc<rlinker_rt::dst_proxy::DstProxy>,
    /// 端口映射（UPnP IGD / NAT-PMP）状态
    pub portmap: Mutex<PortMapState>,
    /// 更新客户端（C# `UpdaterClientTransfer`：`/api/updater/*` 与 2615/2620 状态机，第 62 步）
    pub updater: crate::updater::UpdaterClient,
    /// TunnelMessenger **直连**消息状态（C# `TunnelClientStore` 的路由层级/传输项表 + `PortMappingUtility` 本地映射表）
    pub tunnel_direct: Mutex<crate::tunnel_direct::TunnelDirectState>,
    /// Mesh 历史（C# `IMeshStore.MeshHistory.History`：连过的对端机 ID，`3107 Nodes` 的应答）
    pub mesh_history: Mutex<Vec<String>>,
    /// 第 165 步：C# `TransportMesh.swapDic` + `MeshSwapTransfer`（节点中继的数据面对扣）
    pub mesh_swap: rlinker_rt::mesh_swap::MeshSwap,
    /// 第 165 步：C# `TransportMesh.watingDic`（`MeshInfo.Key` → 等 `Success`/`Fail` 的等待者）
    pub mesh_waiting: Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<bool>>>,
    /// 本机权限位（C# `IAccessStore.AccessBits`，由 `3009 AccessStrUpdate` 下发）
    pub access_bits: Mutex<Option<rlinker_core::access_signal::BitArrayWire>>,
    /// API 口令（C# `IApiStore.ApiPassword`，由 `3007 SetApiPassword` 下发）
    pub api_password: Mutex<Option<String>>,
    /// C# `AccessDecenter.Accesss`（machineId → 权限位图，来自同组节点 `GetData/AddData`）
    pub access_nodes: Mutex<std::collections::HashMap<String, rlinker_core::access_signal::BitArrayWire>>,
    /// C# `AccessDecenter.DataVersion`（`getaccesss` 的 HashCode）
    pub access_version: std::sync::atomic::AtomicU64,
    /// C# `Client.FullAccess`（默认 true）
    pub access_full: std::sync::atomic::AtomicBool,
    /// 计划任务表（C# `IPlanStore`：`Add/Get(category)/Remove(id)`）
    pub plans: Mutex<Vec<rlinker_core::plan_signal::PlanInfo>>,
    /// 端口转发记录（C# `IForwardClientStore` 的对应物；`2404 Get` 回的就是它）
    pub forward_items: Mutex<Vec<rlinker_core::forward_signal::ForwardItemInfo>>,
    /// `SubscribeTest` 互斥（C# `OperatingManager subing`：正在跑就不再重入）
    pub forward_subing: std::sync::atomic::AtomicBool,
    /// 网络唤醒记录（C# `IWakeupClientStore` 的对应物）
    pub wakeups: Mutex<Vec<rlinker_core::wakeup_signal::WakeupInfo>>,
    /// C# `linker.messenger.flow.FlowMessenger`（按 messenger id 的收发字节 + 秒表：2701/2702/2707）
    pub flow_messenger: Arc<rlinker_core::flow_stats::MessengerFlowStats>,
    /// C# `FlowForward`（端口转发字节统计：2709）
    pub flow_forward: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `FlowSocks5`（SOCKS5 字节统计：2715）
    pub flow_socks5: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `FlowTunnel`（隧道连接计数：2719）
    pub flow_tunnel: Arc<rlinker_core::flow_stats::FlowStats>,
    /// C# `FlowReverse`（内网穿透字节统计：2704；客户端侧只作 List 的一项）
    pub flow_reverse: Arc<rlinker_core::flow_stats::FlowStats>,
    /// 正在执行的唤醒 `Id` 集合（C# `OperatingMultipleManager.StringKeyValue` → `Running` 字段）
    pub wakeup_running: Mutex<std::collections::HashSet<String>>,
    /// SOCKS5 监听端口（C# `ISocks5Store.Port`，由 `2904 Update` 下发）
    pub socks5_port: Mutex<i32>,
    /// SOCKS5 是否在跑（C# `ISocks5Store.Running`，由 `2900 Run` / `2902 Stop` 改）
    pub socks5_running: AtomicBool,
    /// C# `Socks5Decenter.Infos`（machineId → 同组对端上报的 socks5 配置快照）
    pub socks5_infos: Mutex<std::collections::HashMap<String, rlinker_core::socks5_signal::Socks5Info>>,
    /// C# `Socks5CidrDecenterManager.cidrManager` 的等价表：(网络号, 前缀, 机 ID)
    pub socks5_cidr: Mutex<Vec<(u32, u8, String)>>,
    /// C# `SignInClientState.WanAddress`（登录响应 `IP` 的 IP 部分）
    pub wan_ip: Mutex<Option<std::net::IpAddr>>,
    /// C# `ISocks5Store.Lans`（本机 socks5 的网段映射定义；`Socks5Update`/decenter `GetData` 用）
    pub socks5_lans: Mutex<Vec<rlinker_core::socks5_signal::Socks5LanInfo>>,
    /// 信令服务器 IP（C# `SignInClientState.Connection.Address`，`SignInRouteExclusionPolicy` 用）
    pub signal_ip: Mutex<Option<std::net::IpAddr>>,
    /// C# `Socks5Decenter.DataVersion`（`/api/socks5/get` 的 HashCode）
    pub socks5_version: std::sync::atomic::AtomicU64,
    /// C# `Socks5Decenter.Refresh()` → `PushVersion.Increment()`（`/api/socks5/refresh` 递增，循环据此强制推一次）
    pub socks5_push_seq: std::sync::atomic::AtomicU64,
    /// C# `IActionClientStore.SetActionStaticArg`（静态验证参数，键 = 信令服务器 host；本项目单服务器 → 单串）
    pub action_arg: Mutex<String>,
    /// C# `IActionClientStore.SetActionDynamicArg`（动态验证参数，优先使用）
    pub action_dyn_arg: Mutex<String>,
    /// C# `IFirewallClientStore`（规则表）
    pub firewall_rules: Mutex<Vec<rlinker_core::firewall_signal::FirewallRuleInfo>>,
    /// 防火墙规则引擎（第 142 步；C# `linker.nat\LinkerFirewall`）
    pub firewall: Mutex<rlinker_core::firewall::Firewall>,
    /// C# `IFirewallClientStore.State`（`LinkerFirewallState`：0 Enabled / 1 Disabled）
    pub firewall_state: std::sync::atomic::AtomicI32,
    /// C# `FirewallRuleInfo.Checked`（`FirewallCheckInfo` 批量选中）
    pub firewall_checked: Mutex<std::collections::HashSet<String>>,
    /// 第 162 步：C# `CounterDecenter`（`linker.messenger.decenter\CounterDecenter.cs`，name = `"counter"`）
    pub counter: Mutex<CounterState>,
    /// `ReSignIn`（C# `SignInClientTransfer.ReSignIn`）用的登录上下文（第 104 步）
    pub signin_ctx: Mutex<Option<SignInCtx>>,
    /// C# `IRelayClientStore`（`DefaultNodeId` / `DefaultProtocol`；`RelaySyncDefault` 同步的就是它）
    pub relay_default: Mutex<(String, u8)>,
    /// C# `RelayClientTestTransfer.Nodes`（`2105` 拉回来的节点表 + 逐节点 ping 的 `Delay`；`/api/relay/subscribe` 回它）
    pub relay_nodes: Mutex<Vec<rlinker_core::relay_signal::RelayServerNodeStoreInfo>>,
    /// C# `RelayClientTestTransfer.lastTicksManager`（毫秒）：`/api/relay/subscribe` 时刷新，
    /// 3s 任务只在「最近 3s 有人看」或「表为空」时才去拉节点（`DiffLessEqual(3000) || Nodes.Count <= 0`）
    pub relay_subscribe_ms: std::sync::atomic::AtomicU64,
    /// 客户端自动升级（第 134 步）：定时问服务端要「客户端升级包」，有新版本就下载 → `Upgrade/` → 自动替换重启
    pub auto_upgrade: Arc<crate::auto_upgrade::AutoUpgrade>,
    pub token: String,
}

/// `ReSignIn` 重建 `SignInfo` 需要的那些「启动时算一次」的值
/// （C# 是 `SignInClientStore` + `SignInArgsTransfer` 里现取；本项目只有单信令地址，故存在这里）。
#[derive(Clone)]
pub struct SignInCtx {
    pub control_addr: std::net::SocketAddr,
    /// C# `SignInArgsTransfer` 的 `machineKey`（`SystemIdHelper.SystemId`）
    pub machine_key: String,
    /// C# `SignInArgsTransfer` 的 `machineStr`
    pub machine_str: String,
    /// C# `SignInArgsNet` 的 `tunnelNet` 快照来源（`TunnelNetworkTransfer` 的后台刷新状态）
    pub net_state: Arc<Mutex<rlinker_core::net_info::TunnelNetInfo>>,
}

/// 端口映射状态：本轮发现到的网关设备与最近一次枚举/添加的映射。
#[derive(Default)]
pub struct PortMapState {
    pub upnp: Vec<rlinker_rt::portmap::UpnpDevice>,
    pub pmp: Vec<rlinker_rt::portmap::PmpDevice>,
    pub mappings: Vec<rlinker_core::portmap::PortMapping>,
    pub added: Vec<rlinker_core::portmap::PortMapping>,
}

impl AppState {
    pub fn get_transfer(&self) -> Option<Transfer> {
        self.transfer.lock().unwrap().clone()
    }
    /// C# `SignInClientState.Connected`（`Connection != null && Connection.Connected`）：
    /// 直接看 messenger 通道是否还活着（不等 10s `SignInTask` 刷新 `connected` 标志）。
    pub fn is_signal_connected(&self) -> bool {
        match self.get_transfer() {
            Some(t) => t.signal.is_connected(),
            None => false,
        }
    }
    pub fn set_transfer(&self, t: Transfer) {
        *self.transfer.lock().unwrap() = Some(t);
    }

    /// C# `SignInClientTransfer.ReSignIn()`：`SignOut()`（关连接）→ `SignIn(Server.Host)`。
    /// 用**当前配置**（机名/头像/分组/口令）重新组 `SignInfo` 登录；成功后同一个 `SignalClient`
    /// （含所有 clone）直接走新连接，上层事件循环不必重启。
    /// 首次失败 → 后台每 10s 重试（等价 C# `SignInTask` 的「未连接 → 重试」分支）。
    pub async fn resign_in(self: &Arc<Self>) -> Result<String, String> {
        let Some(t) = self.get_transfer() else {
            return Err("尚未连接信令".to_string());
        };
        let Some(ctx) = self.signin_ctx.lock().unwrap().clone() else {
            return Err("缺少登录上下文（ReSignIn 不可用）".to_string());
        };
        let cfg = self.config.lock().unwrap().clone();
        let name = if cfg.machine_name.trim().is_empty() {
            rlinker_rt::sys_id::hostname()
        } else {
            cfg.machine_name.clone()
        };
        let net_json = ctx.net_state.lock().unwrap().args_net_json();
        let mut args = rlinker_core::signin_signal::signin_client_args(
            &cfg.group_password,
            &cfg.super_key,
            &cfg.super_password,
            &ctx.machine_key,
            &ctx.machine_str,
            &cfg.userid,
            &cfg.avatar,
            &net_json,
        )?;
        // 第 169 步：C# `ReSignIn` 同样是 `SignIn` → 带 `SNLTTY_ACTION_ARGS`
        append_action_arg(self, &mut args);
        append_appver(&mut args);
        let sign = rlinker_core::signin_signal::SignInfo {
            machine_id: cfg.machine_id.clone(),
            machine_name: name.clone(),
            group_id: cfg.group_id.clone(),
            version: rlinker_core::signin_signal::APP_VERSION.to_string(),
            args,
        };
        match t.signal.resign_in(Some(ctx.control_addr), &sign).await {
            Ok(resp) => {
                log::info!("ReSignIn 成功：machine_id={}", resp.machine_id);
                self.connected.store(true, Ordering::SeqCst);
                self.ever_signed_in.store(true, Ordering::SeqCst);
                self.after_sign_in(&t, &cfg, &name, &resp).await;
                Ok(resp.machine_id)
            }
            Err(e) => {
                log::warn!(
                    "ReSignIn 失败（{}s 后重试）：{e}",
                    RESIGN_RETRY_INTERVAL.as_secs()
                );
                // 后台已有重试在跑就不叠一条（`SignInTask` 每 10s 也会来调本函数）
                if self.resign_retrying.swap(true, Ordering::SeqCst) {
                    return Err(format!("重新登录失败：{e}（后台已有重试在跑）"));
                }
                let st = self.clone();
                let t2 = t.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(RESIGN_RETRY_INTERVAL).await;
                        let cfg = st.config.lock().unwrap().clone();
                        let name = if cfg.machine_name.trim().is_empty() {
                            rlinker_rt::sys_id::hostname()
                        } else {
                            cfg.machine_name.clone()
                        };
                        let Some(ctx) = st.signin_ctx.lock().unwrap().clone() else {
                            st.resign_retrying.store(false, Ordering::SeqCst);
                            break;
                        };
                        let net_json = ctx.net_state.lock().unwrap().args_net_json();
                        let mut args = match rlinker_core::signin_signal::signin_client_args(
                            &cfg.group_password,
                            &cfg.super_key,
                            &cfg.super_password,
                            &ctx.machine_key,
                            &ctx.machine_str,
                            &cfg.userid,
                            &cfg.avatar,
                            &net_json,
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                log::warn!("ReSignIn 重试：登录参数组装失败：{e}");
                                continue;
                            }
                        };
                        append_appver(&mut args);
                        let sign = rlinker_core::signin_signal::SignInfo {
                            machine_id: cfg.machine_id.clone(),
                            machine_name: name.clone(),
                            group_id: cfg.group_id.clone(),
                            version: rlinker_core::signin_signal::APP_VERSION.to_string(),
                            args,
                        };
                        match t2.signal.resign_in(Some(ctx.control_addr), &sign).await {
                            Ok(resp) => {
                                log::info!("ReSignIn 重试成功：machine_id={}", resp.machine_id);
                                st.connected.store(true, Ordering::SeqCst);
                                st.ever_signed_in.store(true, Ordering::SeqCst);
                                st.resign_retrying.store(false, Ordering::SeqCst);
                                st.after_sign_in(&t2, &cfg, &name, &resp).await;
                                break;
                            }
                            Err(e) => log::warn!(
                                "ReSignIn 重试失败（{}s 后再试）：{e}",
                                RESIGN_RETRY_INTERVAL.as_secs()
                            ),
                        }
                    }
                });
                Err(format!(
                    "重新登录失败：{e}（已转入后台每 {}s 重试）",
                    RESIGN_RETRY_INTERVAL.as_secs()
                ))
            }
        }
    }

    /// 登录成功后的公共动作（C# `SignInClientTransfer.SignIn` 尾部 + `SignIn2Server`）：
    /// 新机 ID、`WanAddress`、机名，以及 `7 Version` / `19 CheckSuper`。
    async fn after_sign_in(
        &self,
        t: &Transfer,
        cfg: &AgentConfig,
        name: &str,
        resp: &rlinker_core::signin_signal::SignInResponseInfo,
    ) {
        // C# `SignIn2Server`：`signInClientStore.SetId(signResp.MachineId)` / `WanAddress = signResp.IP`
        if !resp.machine_id.is_empty() {
            t.set_machine_id(&resp.machine_id);
            let snapshot = {
                let mut c = self.config.lock().unwrap();
                if c.machine_id == resp.machine_id {
                    None
                } else {
                    c.machine_id = resp.machine_id.clone();
                    Some(c.clone())
                }
            };
            if let Some(c) = snapshot {
                // 配置留空时服务端首次分配的机 ID：写回配置文件，重启后不变（C# 持久化到 client.json）
                match save_agent_config(&c) {
                    Ok(p) => log::info!(
                        "本机唯一 ID 已写入配置：{}（{}）",
                        c.machine_id,
                        p.display()
                    ),
                    Err(e) => log::warn!("写回服务端分配的机 ID 失败：{e}"),
                }
            }
        }
        *self.wan_ip.lock().unwrap() = resp.ip.as_ref().map(|e| e.addr);
        // 登录名（C# 各处从 `SignInClientStore` 现读）→ 存共享 share，所有 `Transfer` clone 一起变
        t.set_machine_name(name);
        if let Some(v) = t.signal.signin_server_version().await {
            log::info!("get server version:{v}");
        }
        let is_super = t
            .signal
            .signin_check_super(&cfg.super_key, &cfg.super_password)
            .await;
        self.super_
            .store(is_super, std::sync::atomic::Ordering::Relaxed);
        log::info!("CheckSuper：super={is_super}");
        // 第 207 步：每次登录成功（含断线重连）都像 C# `OnSignInSuccess` 那样触发各子系统重推：
        //  ① decenter（tuntap/socks5/access/counter/tunnel）立刻重推（这里递增 `decenter_repush`）
        //  ② C# `OnSignInSuccessBefore` → `RefreshRouteLevel()` + `tunnelTransfer.Refresh()`（这里 `Transfer::refresh`）
        // 这些只**重算/重报本机本来就有的数据**，不改虚拟 IP / 网段 / 系统网卡
        // （`auto_lease_ip` 不在重连路径上，对齐 C# `LeaseClientTreansfer.OnSignInSuccess` 只 `GetNetwork` 不 `LeaseIP`）。
        self.decenter_repush
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let tt = t.clone();
            tokio::spawn(async move { tt.refresh().await; });
        }
    }
    /// C# `ForwardClientStore.Add`（同组同机同端口冲突且 Id 不同 → 拒；Id≠0 只改 9 字段；否则自分配 Id 插入）。
    pub fn forward_item_add(&self, mut info: rlinker_core::forward_signal::ForwardItemInfo) -> bool {
        info.group_id = self.config.lock().unwrap().group_id.clone();
        let mut g = self.forward_items.lock().unwrap();
        if info.port != 0 {
            if let Some(old) = g.iter().find(|c| {
                c.port == info.port && c.group_id == info.group_id && c.machine_id == info.machine_id
            }) {
                if old.id != info.id {
                    return false;
                }
            }
        }
        if info.id != 0 {
            if let Some(x) = g.iter_mut().find(|c| c.id == info.id) {
                x.bind_ip_address = info.bind_ip_address;
                x.port = info.port;
                x.name = info.name.clone();
                x.target_ep = info.target_ep;
                x.machine_id = info.machine_id.clone();
                x.machine_name = info.machine_name.clone();
                x.started = info.started;
                x.buffer_size = info.buffer_size;
                x.group_id = info.group_id.clone();
            }
            // C# `UpdateMany` 匹配 0 行时什么都不做（仍返回 true）
            drop(g);
            // 第 156 步：改了字段也落盘
            flush_subsystems(self);
            return true;
        }
        info.id = g.iter().map(|c| c.id).max().unwrap_or(0) + 1;
        g.push(info);
        drop(g);
        // 第 156 步：端口转发项落盘（C# `ForwardClientStore.Add` → `liteCollection.Insert`）
        flush_subsystems(self);
        true
    }

    /// C# `ForwardClientStore.Update(string machineId, IPEndPoint target, string targetMsg)`。
    pub fn forward_update_target_msg(
        &self,
        machine_id: &str,
        target: Option<([u8; 4], u16)>,
        msg: &str,
    ) -> bool {
        let mut g = self.forward_items.lock().unwrap();
        let mut hit = 0usize;
        for x in g.iter_mut() {
            if x.machine_id == machine_id && x.target_ep == target {
                x.target_msg = msg.to_string();
                hit += 1;
            }
        }
        hit > 0
    }

    /// C# `ForwardTransfer.Start(ForwardInfo)` 的核心：确保 `forward` 通道 + 起监听，返回实际端口。
    pub async fn forward_item_start(
        self: &Arc<Self>,
        item: &rlinker_core::forward_signal::ForwardItemInfo,
    ) -> Result<u16, String> {
        let (ip, port) = item.target_ep.ok_or_else(|| "TargetEP 为空".to_string())?;
        if item.machine_id.trim().is_empty() {
            return Err("MachineId 为空".to_string());
        }
        self.ensure_forward_channel(&item.machine_id).await?;
        let target = std::net::SocketAddr::from((ip, port));
        self.forward_proxy
            .start_forward(
                item.port as u16,
                target,
                item.machine_id.clone(),
                item.buffer_size,
            )
            .map_err(|e| format!("{e}"))
    }

    /// C# `ForwardTransfer.Start()`：遍历本机组内记录 —— `Started` 的起监听（实际端口写回 Port），其余停监听。
    pub async fn forward_items_start_all(self: &Arc<Self>) {
        let group = self.config.lock().unwrap().group_id.clone();
        let items: Vec<rlinker_core::forward_signal::ForwardItemInfo> = {
            let g = self.forward_items.lock().unwrap();
            g.iter().filter(|c| c.group_id == group).cloned().collect()
        };
        for it in items {
            if it.started {
                match self.forward_item_start(&it).await {
                    Ok(actual) => {
                        {
                            let mut g = self.forward_items.lock().unwrap();
                            if let Some(x) = g.iter_mut().find(|c| c.id == it.id) {
                                x.port = actual as i32;
                                x.msg = String::new();
                            }
                        }
                        log::debug!(
                            "start forward {actual}->{}->{:?}",
                            it.machine_id,
                            it.target_ep
                        );
                    }
                    Err(e) => {
                        let msg = format!(
                            "start forward {}->{}->{:?} fail: {e}",
                            it.port, it.machine_id, it.target_ep
                        );
                        log::error!("{msg}");
                        let mut g = self.forward_items.lock().unwrap();
                        if let Some(x) = g.iter_mut().find(|c| c.id == it.id) {
                            x.started = false;
                            x.msg = msg;
                        }
                    }
                }
            } else {
                self.forward_proxy.stop_forward(it.port as u16);
            }
        }
    }

    /// C# `ForwardTransfer.SubscribeTest()`：按 `MachineId` 分组发 `2410 TestForward`（5000ms），
    /// 回填每条记录的 `TargetMsg`（`Update(machineId, target, msg)`）。
    pub async fn forward_subscribe_test(self: &Arc<Self>) -> bool {
        use std::sync::atomic::Ordering;
        if self
            .forward_subing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        let items = self.forward_items.lock().unwrap().clone();
        let mut entries: Vec<(String, Vec<rlinker_core::forward_signal::ForwardTestInfo>)> =
            Vec::new();
        for it in &items {
            if it.machine_id.trim().is_empty() {
                continue;
            }
            let ft = rlinker_core::forward_signal::ForwardTestInfo {
                target: it.target_ep,
                msg: String::new(),
            };
            match entries.iter_mut().find(|(k, _)| *k == it.machine_id) {
                Some((_, v)) => v.push(ft),
                None => entries.push((it.machine_id.clone(), vec![ft])),
            }
        }
        let ok = match self.get_transfer() {
            Some(t) => {
                let res = t.signal.forward_test_forward(&entries).await;
                for (mid, list) in res {
                    for ft in list {
                        self.forward_update_target_msg(&mid, ft.target, &ft.msg);
                    }
                }
                true
            }
            None => false,
        };
        self.forward_subing.store(false, Ordering::SeqCst);
        ok
    }

    /// 注册一条新建立的隧道：按 `transaction_id`（通道名）分流；接通虚拟网卡 IP 包接收。
    pub fn register_tunnel(
        self: &Arc<Self>,
        peer: String,
        conn: rlinker_rt::connection::TunnelConn,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> ConnInfo {
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let delay = conn.delay_handle();
        let info = ConnInfo {
            peer: peer.clone(),
            protocol: format!("{:?}", conn.protocol),
            remote_addr: conn.remote_addr.to_string(),
            transport: conn.transport_name.clone(),
            kcp: conn.kcp,
            fec: conn.fec,
            transaction_id: conn.transaction_id.clone(),
            ssl: conn.ssl,
            type_: conn.type_,
            closed: Some(conn.closed_flag()),
            tx_bytes: tx_bytes.clone(),
            rx_bytes: rx_bytes.clone(),
            delay,
        };
        self.connections.lock().unwrap().push(info.clone());
        // C# `MeshNodeTransfer.OnConnected` → `MeshStore.AddHistory(connection)`：
        // `connection == null || connection.Type != TunnelType.P2P || connection.TransactionId == "mesh"` → 不记
        if conn.type_ == 0 && conn.transaction_id != "mesh" {
            let mut h = self.mesh_history.lock().unwrap();
            if !h.iter().any(|x| x == &peer) {
                h.push(peer.clone());
            }
        }
        // 通道分流（对齐 C# `Channel`）：`forward` / `socks5` / `tuntap` 各归自己的代理；
        // `default`（`/api/connect` 建的隧道）也挂在虚拟网卡代理上（兼容旧用法）
        let channel = conn.transaction_id.clone();
        // C# `Channel.OnConnected` → `FlowTunnel.Add(connection)`（**连接计数**：ReceiveBytes += 1）；
        // C# 的 `TuntapProxy.Connected` 又调了一次 → tuntap 通道每次建连 +2（照抄）
        let (dir, mode, ttype) = (conn.direction, conn.mode, conn.type_);
        self.flow_tunnel
            .add_tunnel(&peer, &conn.transaction_id, dir, ttype, mode);
        if channel == rlinker_rt::transfer::CHANNEL_TUNTAP || channel.is_empty() {
            self.flow_tunnel
                .add_tunnel(&peer, &conn.transaction_id, dir, ttype, mode);
        }
        if channel == rlinker_rt::transfer::CHANNEL_FORWARD {
            self.attach_forward_channel(peer, conn, rx, false, tx_bytes, rx_bytes);
            return info;
        }
        if channel == rlinker_rt::transfer::CHANNEL_SOCKS5 {
            self.attach_forward_channel(peer, conn, rx, true, tx_bytes, rx_bytes);
            return info;
        }
        self.attach_tuntap_channel(peer, conn, rx, tx_bytes, rx_bytes);
        info
    }

    /// 把一条 `tuntap` / `default` 通道隧道接到虚拟网卡代理：登记发送端 + 泵接收端。
    fn attach_tuntap_channel(
        self: &Arc<Self>,
        peer: String,
        conn: rlinker_rt::connection::TunnelConn,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        tx_bytes: Arc<AtomicU64>,
        rx_bytes: Arc<AtomicU64>,
    ) {
        let transport = conn.transport_name.clone();
        // 第 198 步：用连接的 `closed_flag()` Arc 当**身份标记**：老连接的收尾任务只能在「自己还是当前那条」时
        // 才把 peer 从 `tuntap_tunnels` 里摘掉。原来无条件摘 → 旧连接收尾时把**新连接**摘了 → 出包又触发
        // `spawn_ensure_tuntap_channel` 再建一条 → 越建越多（现场：同一对端 103 条「虚拟网卡」连接、
        // 面板「与[x]的链接」一屏都是、对端还 ICMP 不通）。
        let mark = conn.closed_flag();
        let (tx, mut tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        // 先登记新连接（再关旧的、再接 proxy），避免旧连接收尾时把刚建的新连接误摘
        let prev = self.tuntap_tunnels.lock().unwrap().insert(peer.clone(), conn.clone());
        if let Some(old) = prev {
            // 同一对端来了新隧道 → 把旧的关掉（C# `TuntapProxy.Connections[machineId]` 每对端只有一条）。
            // 原来不关 → 旧的 `closed` 一直 false → `/api/status` 的 `connections` 越积越多。
            old.close();
            log::info!("虚拟网卡通道隧道已替换：对端 {peer}（已关闭旧连接；新连接 {transport}）");
        }
        self.tuntap.add_peer(&peer, tx);
        {
            let conn = conn.clone();
            tokio::spawn(async move {
                while let Some(pkt) = tx_rx.recv().await {
                    let n = pkt.len() as u64;
                    if !conn.send(pkt).await {
                        break;
                    }
                    tx_bytes.fetch_add(n, Ordering::Relaxed);
                }
            });
        }
        {
            let st = self.clone();
            let peer = peer.clone();
            let mark = mark.clone();
            let mut rx = rx;
            tokio::spawn(async move {
                while let Some(pkt) = rx.recv().await {
                    rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    st.tuntap.handle_incoming(&peer, pkt).await;
                }
                let same = {
                    let g = st.tuntap_tunnels.lock().unwrap();
                    g.get(&peer)
                        .map(|c| Arc::ptr_eq(&c.closed_flag(), &mark))
                        .unwrap_or(false)
                };
                if same {
                    st.tuntap.remove_peer(&peer);
                    st.tuntap_tunnels.lock().unwrap().remove(&peer);
                    log::info!("虚拟网卡通道隧道已断开：对端 {peer}");
                } else {
                    log::debug!("旧虚拟网卡通道隧道收尾（对端 {peer} 已有更新的连接，不摘 peer）");
                }
            });
        }
        log::info!("虚拟网卡通道隧道已接入 TuntapProxy：对端 {peer}（{transport}）");
    }

    /// 起虚拟网卡收包任务：`TuntapProxy` 的 `ip_sink` → 本机 VIP 写设备；其他网段按路由转发（网对网，TTL 递减）。
    /// 对齐 C# `TuntapAdapter`（`Callback.Receive`）。
    /// C# `Socks5Transfer.Retstart()`：`tunnelProxy.Start(port)` + `SetRunning(Running, Error)`。
    /// 注意：`socks5_proxy` 的目标机由 CIDR→机 ID 解析器（`set_socks5_resolver`）决定。
    pub async fn socks5_restart(self: &Arc<Self>) -> bool {
        use std::sync::atomic::Ordering;
        let port = *self.socks5_port.lock().unwrap();
        if !(1..=65535).contains(&port) {
            log::warn!("Socks5 启动失败：端口 {port} 非法");
            self.socks5_running.store(false, Ordering::Relaxed);
            return false;
        }
        // C# `Start(port)` 会先停掉旧监听
        self.socks5_proxy.stop_forward(port as u16);
        match self.socks5_proxy.start_socks5(port as u16, String::new(), 3) {
            Ok(actual) => {
                self.socks5_running.store(true, Ordering::Relaxed);
                log::info!("Socks5 已启动监听 {actual}（目标由 CIDR→机 ID 解析）");
                true
            }
            Err(e) => {
                self.socks5_running.store(false, Ordering::Relaxed);
                log::error!("Socks5 监听 {port} 启动失败: {e}");
                false
            }
        }
    }

    /// C# `Socks5Transfer.Stop()`：`tunnelProxy.Stop()` + `SetRunning(false, ...)`。
    pub fn socks5_stop(&self) -> bool {
        use std::sync::atomic::Ordering;
        let port = *self.socks5_port.lock().unwrap();
        let ok = if (1..=65535).contains(&port) {
            self.socks5_proxy.stop_forward(port as u16)
        } else {
            false
        };
        self.socks5_running.store(false, Ordering::Relaxed);
        log::info!("Socks5 已停止监听 port={port}（确实在监听={ok}）");
        ok
    }

    /// C# `Socks5Transfer.UpdateConfig(info)`：写 `Port`/`Lans`；
    /// `(端口变了 && running) || (running && 没在听)` → `Retstart()`。
    pub async fn socks5_update_config(
        self: &Arc<Self>,
        info: &rlinker_core::socks5_signal::Socks5Info,
    ) -> bool {
        use std::sync::atomic::Ordering;
        let old_port = *self.socks5_port.lock().unwrap();
        *self.socks5_port.lock().unwrap() = info.port;
        *self.socks5_lans.lock().unwrap() = info.lans.clone();
        // 第 156 步：`Socks5.Port` 落盘
        flush_subsystems(self);
        let running = self.socks5_running.load(Ordering::Relaxed);
        let listening = (1..=65535).contains(&info.port)
            && self
                .socks5_proxy
                .listener_ports()
                .contains(&(info.port as u16));
        if (old_port != info.port && running) || (running && !listening) {
            if running && (1..=65535).contains(&old_port) {
                self.socks5_proxy.stop_forward(old_port as u16);
            }
            self.socks5_restart().await
        } else {
            false
        }
    }

    /// C# `Socks5Proxy.ConnectTunnel(machineId)` 的按需建连（给 `set_socks5_connector` 用）。
    pub async fn ensure_socks5(self: &Arc<Self>, peer: &str) -> bool {
        match self.ensure_socks5_channel(peer).await {
            Ok(()) => true,
            Err(e) => {
                log::debug!("SOCKS5 按需建连 {peer} 失败: {e}");
                false
            }
        }
    }

    pub fn spawn_vnet_rx(self: &Arc<Self>) {
        let (ip_tx, mut ip_rx) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(256);
        self.tuntap.set_ip_sink(ip_tx);
        let st = self.clone();
        tokio::spawn(async move {
            while let Some((from_peer, mut pkt)) = ip_rx.recv().await {
                // 源代理读包帧（第 146 步；C# `LinkerTunPacketHookLanSrcProxy.WriteAsync`，`WriteLevel = High9`）：
                // 对端把 TCP 流包成 44 字节头（4 前缀 + IP/TCP 头）+ 载荷的读包帧发过来
                if st.src_proxy.is_running() && rlinker_core::nat::is_src_read_frame(&pkt) {
                    // ★ 偏差：C# 把整帧（含 4 字节前缀）喂进包解析（`LinkerSrcProxyWritePacket`）→ 解析错位；
                    // 这里喂 IP 包部分（语义同 C# 注释意图）
                    let origin_dst_ip =
                        u32::from_be_bytes([pkt[4 + 16], pkt[4 + 17], pkt[4 + 18], pkt[4 + 19]]);
                    let consumed = st.src_proxy.write(&pkt[4..], origin_dst_ip);
                    if consumed {
                        log::debug!("源代理：读包帧已消费（from={from_peer}）");
                        continue;
                    }
                    // C# 写钩子返回 `(None, Next | Write)` → 继续按普通 IP 包走（写网卡/转发）
                    pkt.drain(..4);
                }
                // C# `LinkerTunPacketHookLanDstProxy.WriteAsync`（`WriteLevel = Highest` → 写钩子最后一个）：
                // 写网卡前把「发往目标网段」的包改写成 `tunIp:proxyPort`；返回 `false` = 丢（ICMP 探活不通）
                // ★ 位置偏差：C# 是逐钩子跑完再写设备，这里在路由前就改写（改完 `dst = tunIp` → 走本机写设备分支）
                if st.dst_proxy.is_running() && !st.dst_proxy.write(&mut pkt) {
                    log::debug!("目标代理：ICMP 探活不通，丢弃写网卡的包（from={from_peer}）");
                    continue;
                }
                let src = vnet::ipv4_src(&pkt).map(|i| i.to_string());
                let dst = vnet::ipv4_dest(&pkt).map(|i| i.to_string());
                let payload_hex = vnet::ipv4_payload(&pkt).map(to_hex).unwrap_or_default();
                // IPv4 头的 TTL（offset 8）：网对网转发时每跳 -1，记下来便于端到端验证
                let ttl = pkt.get(8).copied();
                {
                    let mut vn = st.vnet.lock().unwrap();
                    push_rx(
                        &mut vn,
                        serde_json::json!({
                            "from": from_peer.clone(),
                            "src": src,
                            "dst": dst,
                            "ttl": ttl,
                            "payload_hex": payload_hex,
                        }),
                    );
                }
                let Some(IpAddr::V4(dst4)) = vnet::ipv4_dest(&pkt) else {
                    continue;
                };
                let broadcast = vnet::ipv4_is_broadcast(&pkt);
                let (my_vip, device, route_peer) = {
                    let vn = st.vnet.lock().unwrap();
                    (vn.my_vip, vn.device.clone(), resolve_peer(&vn, dst4))
                };
                if Some(IpAddr::V4(dst4)) == my_vip || broadcast {
                    // 第 201 步：**ICMP Echo Request 由本机用户态直接回 Echo Reply** ——
                    // 不依赖 Windows 防火墙的 `localip=` 放行规则（那需要管理员权限；对端旧版本 / 未提权 /
                    // 被别的策略盖住时，对端的 `TuntapPingTransfer` ping 本机超时 → 面板「ICMP 不通」）。
                    // 回完后不再写网卡 → Windows 不会再回一份，不会出现双份 reply。
                    if Some(IpAddr::V4(dst4)) == my_vip {
                        if let Some(reply) = vnet::icmp_echo_reply(&pkt) {
                            let ok = st.tuntap.send_to(&from_peer, reply).await;
                            log::debug!(
                                "ICMP echo request → 本机直接回 Echo Reply（from={from_peer}，dst={dst4}，sent={ok}）"
                            );
                            continue;
                        }
                    }
                    // C# `LinkerTunDeviceAdapter.ExecWriteHook`：`flags = Next | Write`，逐个钩子
                    // `flags |= add; flags &= ~del;`（`Next` 了了就 break），最后只有 `Write` 还在才真的写网卡。
                    let allow_write = {
                        let mut vn = st.vnet.lock().unwrap();
                        let (add, del) = vn.vlsm.write(&pkt, &from_peer, now_ms());
                        let flags = (rlinker_core::tuntap_vlsm::FLAG_NEXT
                            | rlinker_core::tuntap_vlsm::FLAG_WRITE
                            | add)
                            & !del;
                        flags & rlinker_core::tuntap_vlsm::FLAG_WRITE != 0
                    };
                    if !allow_write {
                        log::debug!(
                            "VLSM 钩子拦下写入网卡的包（from={from_peer}, dst={dst4}, {} 字节）",
                            pkt.len()
                        );
                        continue;
                    }
                    // C# `TuntapFirewallHook.WriteAsync`（WriteLevel = Normal）：入向包过防火墙规则，不许就不写网卡
                    let fw_allowed = {
                        let mut fw = st.firewall.lock().unwrap();
                        fw.check_packet(&from_peer, &pkt, now_ms().max(0) as u64)
                    };
                    if !fw_allowed {
                        log::debug!(
                            "防火墙拦下写入网卡的包（from={from_peer}, dst={dst4}, {} 字节）",
                            pkt.len()
                        );
                        continue;
                    }
                    // C# `LinkerTunPacketHookLanMap.WriteAsync`（WriteLevel = Lowest → 最后）：
                    // 写网卡前把假网段目的地址换成真 IP（并记 NAT 表）
                    {
                        let mut vn = st.vnet.lock().unwrap();
                        vn.dst_map.to_real_dst(&mut pkt);
                    }
                    match device {
                        Some(dev) => {
                            if let Err(e) = dev.write_packet(&pkt).await {
                                log::warn!(
                                    "写入虚拟网卡失败（dst={dst4}, 来自 {from_peer}, {} 字节）: {e}",
                                    pkt.len()
                                );
                            }
                        }
                        None => {} // 未启动虚拟网卡设备：仅记录到 rx
                    }
                    continue;
                }
                // 网对网中转：目标不是本机，按路由转发给下一跳对端
                let Some(peer) = route_peer else {
                    continue;
                };
                if peer == from_peer {
                    // split horizon：避免把包发回来源对端形成环路
                    continue;
                }
                let mut fwd = pkt;
                if !vnet::decrement_ttl(&mut fwd) {
                    log::debug!("转发丢弃：TTL 过期（dst={dst4}, 来自 {from_peer}）");
                    continue;
                }
                if !st.tuntap.send_to(&peer, fwd.clone()).await {
                    log::info!("转发 IP 包：对端 {peer} 当前无隧道 → 按需建立 tuntap 通道（dst={dst4}）");
                    st.spawn_ensure_tuntap_channel(peer, Some(fwd));
                }
            }
        });
    }

    /// 把一条 `forward` / `socks5` 通道隧道接到对应的 `ForwardProxy`：登记对端发送端 + 泵接收端。
    fn attach_forward_channel(
        self: &Arc<Self>,
        peer: String,
        conn: rlinker_rt::connection::TunnelConn,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
        socks5: bool,
        tx_bytes: Arc<AtomicU64>,
        rx_bytes: Arc<AtomicU64>,
    ) {
        let transport = conn.transport_name.clone();
        // 第 198 步：与 `attach_tuntap_channel` 同样的身份标记 + 替换即关旧连接
        // （原来无条件 `remove_peer`/`remove` → 旧连接收尾会把新连接摘掉 → 反复重建）
        let mark = conn.closed_flag();
        let proxy = if socks5 {
            self.socks5_proxy.clone()
        } else {
            self.forward_proxy.clone()
        };
        let (tx, mut tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let prev = if socks5 {
            self.socks5_tunnels.lock().unwrap().insert(peer.clone(), conn.clone())
        } else {
            self.forward_tunnels.lock().unwrap().insert(peer.clone(), conn.clone())
        };
        if let Some(old) = prev {
            old.close();
            log::info!(
                "{} 通道隧道已替换：对端 {peer}（已关闭旧连接；新连接 {transport}）",
                if socks5 { "socks5" } else { "forward" }
            );
        }
        proxy.add_peer(&peer, tx);
        {
            let conn = conn.clone();
            tokio::spawn(async move {
                while let Some(pkt) = tx_rx.recv().await {
                    let n = pkt.len() as u64;
                    if !conn.send(pkt).await {
                        break;
                    }
                    tx_bytes.fetch_add(n, Ordering::Relaxed);
                }
            });
        }
        {
            let st = self.clone();
            let peer = peer.clone();
            let mark = mark.clone();
            let mut rx = rx;
            let proxy = proxy.clone();
            tokio::spawn(async move {
                while let Some(pkt) = rx.recv().await {
                    rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    proxy.input(&peer, pkt).await;
                }
                let cur = if socks5 {
                    st.socks5_tunnels.lock().unwrap().get(&peer).map(|c| c.closed_flag())
                } else {
                    st.forward_tunnels.lock().unwrap().get(&peer).map(|c| c.closed_flag())
                };
                let same = cur.map(|c| Arc::ptr_eq(&c, &mark)).unwrap_or(false);
                if same {
                    proxy.remove_peer(&peer);
                    if socks5 {
                        st.socks5_tunnels.lock().unwrap().remove(&peer);
                    } else {
                        st.forward_tunnels.lock().unwrap().remove(&peer);
                    }
                    log::info!(
                        "{} 通道隧道已断开：对端 {peer}",
                        if socks5 { "socks5" } else { "forward" }
                    );
                } else {
                    log::debug!(
                        "旧{} 通道隧道收尾（对端 {peer} 已有更新的连接，不摘 peer）",
                        if socks5 { "socks5" } else { "forward" }
                    );
                }
            });
        }
        log::info!(
            "{} 通道隧道已接入 ForwardProxy：对端 {peer}（{transport}）",
            if socks5 { "socks5" } else { "forward" }
        );
    }

    /// 确保有到 `peer` 的指定通道隧道（对齐 C# `Channel.ConnectTunnel(machineId)`；已有则复用）。
    async fn ensure_channel(self: &Arc<Self>, peer: &str, channel: &str) -> Result<(), String> {
        let exists = match channel {
            rlinker_rt::transfer::CHANNEL_FORWARD => {
                self.forward_tunnels.lock().unwrap().contains_key(peer)
            }
            rlinker_rt::transfer::CHANNEL_SOCKS5 => {
                self.socks5_tunnels.lock().unwrap().contains_key(peer)
            }
            rlinker_rt::transfer::CHANNEL_TUNTAP => {
                self.tuntap_tunnels.lock().unwrap().contains_key(peer)
            }
            _ => false,
        };
        if exists {
            return Ok(());
        }
        // 第 205 步：同一 `(对端, 通道)` 已有打洞在跑 → **不重复发起**（C# `OperatingManager` 的 hasOut → null 语义）。
        // 原来并发 `ensure_channel`（每个出包各 `spawn_ensure_tuntap_channel` 一次）会各自打洞 →
        // 实测 2026-12-31：对端 2 分钟 8,575 次 Begin、本机 6,151 次「打洞失败(应答方)」、隧道被反复替换
        // → 面板「一会儿通一会儿不通」。
        let inflight_key = format!("{peer}@{channel}");
        {
            let m = ENSURE_INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
            if !m.lock().unwrap().insert(inflight_key.clone()) {
                return Err(format!(
                    "正在与对端 {peer} 建立 {channel} 通道（已在打洞，不重复发起）"
                ));
            }
        }
        let _inflight = EnsureInflightGuard(inflight_key);
        let Some(transfer) = self.get_transfer() else {
            return Err("未连接信令服务".to_string());
        };
        match transfer.connect_channel(peer, channel).await {
            Some((conn, rx)) => {
                self.register_tunnel(peer.to_string(), conn, rx);
                Ok(())
            }
            None => Err(format!("未能与对端 {peer} 建立 {channel} 通道隧道（打洞失败）")),
        }
    }

    /// 确保有到 `peer` 的 `forward` 通道隧道。
    async fn ensure_forward_channel(self: &Arc<Self>, peer: &str) -> Result<(), String> {
        self.ensure_channel(peer, rlinker_rt::transfer::CHANNEL_FORWARD)
            .await
    }

    /// 确保有到 `peer` 的 `socks5` 通道隧道。
    async fn ensure_socks5_channel(self: &Arc<Self>, peer: &str) -> Result<(), String> {
        self.ensure_channel(peer, rlinker_rt::transfer::CHANNEL_SOCKS5)
            .await
    }

    /// C# `TuntapProxy.ConnectTunnel(ip)`：出包命中路由但没有隧道时，按需建 `tuntap` 通道，
    /// 建好后把触发的那一包补发出去（`resend`）。
    fn spawn_ensure_tuntap_channel(self: &Arc<Self>, peer: String, resend: Option<Vec<u8>>) {
        let st = self.clone();
        tokio::spawn(async move {
            match st
                .ensure_channel(&peer, rlinker_rt::transfer::CHANNEL_TUNTAP)
                .await
            {
                Ok(()) => {
                    if let Some(pkt) = resend {
                        if !st.tuntap.send_to(&peer, pkt).await {
                            log::warn!("按需建好 tuntap 通道后补发失败：对端 {peer}");
                        }
                    }
                }
                Err(e) if e.contains("已在打洞") => {
                    log::debug!("按需建 tuntap 通道跳过（对端 {peer}）：{e}")
                }
                Err(e) => log::warn!("按需建立 tuntap 通道失败（对端 {peer}）: {e}"),
            }
        });
    }
}

/// 第 205 步：`ensure_channel` 的 in-flight 集合（`peer@channel`）——同一对端通道已有打洞在跑就不重复发起。
static ENSURE_INFLIGHT: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

struct EnsureInflightGuard(String);

impl Drop for EnsureInflightGuard {
    fn drop(&mut self) {
        if let Some(m) = ENSURE_INFLIGHT.get() {
            m.lock().unwrap().remove(&self.0);
        }
    }
}

#[derive(Deserialize)]
struct ConnectBody {
    to: String,
}

#[derive(Deserialize)]
struct ForwardBody {
    peer: String,
    #[serde(default)]
    local_port: u16,
    target: String,
}

#[derive(Deserialize)]
struct Socks5Body {
    peer: String,
    #[serde(default)]
    local_port: u16,
}

#[derive(Deserialize)]
struct CloseBody {
    local_port: u16,
}

/// 部署根目录（**影子目录安全**）：星尘 Shadow 模式下 exe 在 `<根>/../shadow/<名>-<hash>/`，
/// 配置/日志/证书/会话一律落真实部署根，不能跟着 exe 走（影子目录重启即换名删除）。
/// 解析顺序见 `dhrust::io::app_base_dir`：`RLINKER_AGENT_BASE` → 星尘 `BasePath` → `<root>/bin/exe` → cwd → 影子上溯。
pub(crate) fn agent_base_dir() -> std::path::PathBuf {
    dhrust::io::app_base_dir(&["RLINKER_AGENT_BASE", "BasePath"])
}

/// 启动 Web 配置服务。
///
/// **自签证书**走生态公共库 `dhrust::net::panel_cert`（唯一实现：路径约定 / SAN / 状态 JSON / 导入脚本）；
/// **同一端口同时跑 HTTP 与 HTTPS**：accept 后 peek 首字节，`0x16`（TLS ClientHello）→ TLS 握手，
/// 其余按明文 HTTP 交给同一个处理器（语义与 `dhrust::net::http::HttpServer::bind_tls_dual` 一致）。
/// 证书准备失败时**明确告警并降级**为纯 HTTP（不静默）。
pub async fn serve(state: Arc<AppState>) {
    let (port, tls_enabled, extra_sans) = {
        let c = state.config.lock().unwrap();
        (c.web_port, c.web_tls, c.web_tls_sans.clone())
    };
    let addr = format!("0.0.0.0:{port}");
    let acceptor = if tls_enabled {
        match dhrust::net::panel_cert::ensure_pem_with(&agent_base_dir(), &extra_sans) {
            Ok(cert) => {
                if cert.generated {
                    log::info!(
                        "已生成面板自签证书：{}（浏览器首次访问 https://… 前请在面板下载证书并导入信任）",
                        cert.cert_path.display()
                    );
                }
                match rlinker_rt::tls::acceptor_from_pem(&cert.cert_pem, &cert.key_pem) {
                    Ok(a) => {
                        state.web_tls_active.store(true, Ordering::SeqCst);
                        Some(a)
                    }
                    Err(e) => {
                        log::warn!("面板 TLS 装载失败，降级为纯 HTTP（http://{addr}）：{e}");
                        None
                    }
                }
            }
            Err(e) => {
                log::warn!("面板自签证书准备失败，降级为纯 HTTP（http://{addr}）：{e}");
                None
            }
        }
    } else {
        None
    };
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("web config listen {addr} failed: {e}");
            return;
        }
    };
    match &acceptor {
        Some(_) => log::info!(
            "web config listening on https://{addr}（同端口同时接受 http://，按首字节 0x16 区分）  (token required for /api/*)"
        ),
        None => log::info!("web config listening on http://{addr}  (token required for /api/*)"),
    }
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let st = state.clone();
                let acc = acceptor.clone();
                let peer = Some(peer.to_string());
                tokio::spawn(async move {
                    let Some(acceptor) = acc else {
                        let _ = handle_conn(stream, st, peer).await;
                        return;
                    };
                    // 同端口分流：peek 首字节不动缓冲（TLS ClientHello 恒为 0x16）
                    let mut first = [0u8; 1];
                    match stream.peek(&mut first).await {
                        Ok(1) if first[0] == 0x16 => match acceptor.accept(stream).await {
                            Ok(tls) => {
                                let _ = handle_conn(tls, st, peer).await;
                            }
                            Err(e) => log::debug!("面板 TLS 握手失败：{e}"),
                        },
                        _ => {
                            let _ = handle_conn(stream, st, peer).await;
                        }
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// 为本项目自写的 HTTP 解析结果构造 dhrust 的请求上下文（给 `PanelSession` 用：
/// 它读 `Authorization: Bearer` 与 `remote_addr`（登录限流按 IP））。
fn panel_ctx(
    method: &str,
    path: &str,
    query: &str,
    head: &str,
    body: &str,
    peer: Option<String>,
) -> dhrust::net::router::Ctx {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    dhrust::net::router::Ctx::build(dhrust::net::http::HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: bytes::Bytes::from(body.as_bytes().to_vec()),
        remote_addr: peer,
    })
}

/// `dhrust` 控制器风格的 `ActionResult` → HTTP 响应（`json_result` / `json_error` 都是
/// HTTP 200 + 信封 `{code, message?, data?}`，`code != 0` 即失败）。
async fn respond_action<S>(
    stream: &mut S,
    r: dhrust::net::controller::ActionResult,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    match r {
        dhrust::net::controller::ActionResult::Response(resp) => {
            let body = String::from_utf8_lossy(&resp.body).to_string();
            respond_json(stream, resp.status, &body).await
        }
        _ => respond_json(stream, 200, r#"{"code":500,"message":"unsupported action result"}"#).await,
    }
}

async fn handle_conn<S>(
    mut stream: S,
    state: Arc<AppState>,
    peer: Option<String>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 读取到请求头结束
    let mut raw: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    for _ in 0..64 {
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
    }
    let Some(he) = header_end else {
        return Ok(());
    };
    let head = String::from_utf8_lossy(&raw[..he]).to_string();
    // 读取 Content-Length 指定的 body
    let mut content_length = 0usize;
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while raw.len() < he + 4 + content_length {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&raw[he + 4..raw.len().min(he + 4 + content_length)])
        .to_string();

    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));
    // 面板账号会话：`PanelSession` 校验 Bearer 会话令牌（登录签发，24h 滑动续期 + 按 IP 限流）。
    // 有效时把等效的 `x-token` 头补进 headers → 下面 400+ 处
    // `authorized(&headers, query, &state.token)` 一行都不用改；`--token` 程序令牌继续有效（脚本/冒烟用）。
    let ctx = panel_ctx(method, path, query, &head, &body, peer);
    let session_ok = state.panel.principal(&ctx).is_some();
    let mut headers = head.to_lowercase();
    if session_ok && !headers.contains("\r\nx-token:") {
        headers.push_str(&format!("\r\nx-token: {}", state.token.to_lowercase()));
    }

    // ---------------- 面板账号登录（`PanelSession`：login / logout / me） ----------------
    if method == "POST" && path == "/api/panel/login" {
        return respond_action(&mut stream, state.panel.login(&ctx)).await;
    }
    if method == "POST" && path == "/api/panel/logout" {
        return respond_action(&mut stream, state.panel.logout(&ctx)).await;
    }
    if method == "GET" && path == "/api/panel/me" {
        return respond_action(&mut stream, state.panel.me(&ctx)).await;
    }

    // ---------------- 第 152 步：C# Access 权限位集中门控 ----------------
    // 照 C# `Entry.cs:21`（无 `Web` 不注册 API 插件）+ `WebServer.cs:66`（`Api && X`）+ 各控制器方法级权限位。
    // `/api/panel/*` 已在上方先返回；证书管理 `/api/tls*` 不设门（C# 无对应接口）。
    if path.starts_with("/api/") && !path.starts_with("/api/tls") {
        if let Some(name) = access_check(&state, method, path, query, body.as_str()) {
            log::debug!("拒绝 {method} {path}：缺少 AccessValue.{name}");
            return respond_json(
                &mut stream,
                403,
                &format!(r#"{{"ok":false,"error":"no permission","access":"{name}"}}"#),
            )
            .await;
        }
    }

    // 路由
    if method == "GET" && (path == "/" || path == "/index.html") {
        return respond_html(&mut stream, INDEX_HTML).await;
    }
    if method == "GET" && path == "/assets/app.css" {
        return respond_asset(&mut stream, "text/css; charset=utf-8", APP_CSS).await;
    }
    if method == "GET" && path == "/assets/app.js" {
        return respond_asset(&mut stream, "application/javascript; charset=utf-8", APP_JS).await;
    }
    // ---- /api/wlist/*（第 161 步；C# `WhiteListApiController` 6 个方法：Add/Del/Page/Status/AddOrder/List）----
    if method == "POST" && path == "/api/wlist/add" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await
            }
        };
        let info = wl_info_from_json(&v);
        let ok = match state.get_transfer() {
            Some(t) => t.signal.whitelist_add(&info).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        log::info!("WhiteList Add（3701）：id={} type={:?} machine={:?} ok={ok}", info.id, info.r#type, info.machine_id);
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wlist/del" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `Del`：`int.Parse(param.Content)`（就是那串 id 文本）；这里也接受 `{"Id":N}`
        let text = body.trim();
        let id: i32 = if text.starts_with('{') {
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .and_then(|v| v.get("Id").or_else(|| v.get("id")).and_then(|x| x.as_i64()))
                .unwrap_or(0) as i32
        } else {
            match text.parse::<i32>() {
                Ok(v) => v,
                Err(e) => {
                    let resp = serde_json::json!({"ok": false, "error": format!("id 不是整数（{text:?}）：{e}")});
                    return respond_json(&mut stream, 200, &resp.to_string()).await;
                }
            }
        };
        let ok = match state.get_transfer() {
            Some(t) => t.signal.whitelist_del(id).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        log::info!("WhiteList Del（3703）：id={id} ok={ok}");
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wlist/page" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value =
            serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let req = rlinker_core::white_list::WhiteListPageRequestInfo {
            page: v.get("Page").or_else(|| v.get("page")).and_then(|x| x.as_i64()).unwrap_or(1) as i32,
            size: v.get("Size").or_else(|| v.get("size")).and_then(|x| x.as_i64()).unwrap_or(15) as i32,
            r#type: gs("Type"),
            machine_id: gs("MachineId"),
            name: gs("Name"),
            remark: gs("Remark"),
        };
        let result = match state.get_transfer() {
            Some(t) => t.signal.whitelist_page(&req).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        let resp = match result {
            Some(r) => serde_json::json!({
                "Page": r.page,
                "Size": r.size,
                "Count": r.count,
                "List": r.list.iter().map(wl_info_json).collect::<Vec<_>>(),
            }),
            // C# `Page` 拿不到响应 → 回 `new WhiteListPageResultInfo()`（全 0/空）
            None => serde_json::json!({"Page": 0, "Size": 0, "Count": 0, "List": []}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wlist/status" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value =
            serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let key = v.get("Key").or_else(|| v.get("key")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let value = v.get("Value").or_else(|| v.get("value")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let st = match state.get_transfer() {
            Some(t) => t.signal.whitelist_status(&key, &value).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        // C# 拿不到（回 `[0]`）→ `new WhiteListOrderStatusInfo()`（Enabled=false, Type="", Info=null）
        let resp = match st {
            Some(s) => serde_json::json!({
                "Enabled": s.enabled,
                "Type": s.r#type,
                "Info": s.info.as_ref().map(wl_info_json),
            }),
            None => serde_json::json!({"Enabled": false, "Type": "", "Info": serde_json::Value::Null}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wlist/addorder" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value =
            serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let key = v.get("Key").or_else(|| v.get("key")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let value = v.get("Value").or_else(|| v.get("value")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let data = match state.get_transfer() {
            Some(t) => t.signal.whitelist_add_order(&key, &value).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        // C# 返回字符串：空 = 失败
        log::info!("WhiteList AddOrder（3705）：type={key:?} trade={value:?} → {} 字节", data.len());
        let resp = serde_json::json!({"ok": !data.is_empty(), "data": data});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wlist/list" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value =
            serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let key = v.get("Key").or_else(|| v.get("key")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let ids: Vec<String> = v
            .get("Value")
            .or_else(|| v.get("value"))
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect())
            .unwrap_or_default();
        let list = match state.get_transfer() {
            Some(t) => t.signal.whitelist_list(&key, &ids).await,
            None => {
                let resp = serde_json::json!({"ok": false, "error": "尚未登录信令（白名单由服务端维护）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        // C# `Dictionary<string, Dictionary<int,double>>`
        let mut map = serde_json::Map::new();
        for (k, entries) in &list {
            let mut inner = serde_json::Map::new();
            for (node, bw) in entries {
                inner.insert(node.to_string(), serde_json::json!(bw));
            }
            map.insert(k.clone(), serde_json::Value::Object(inner));
        }
        return respond_json(&mut stream, 200, &serde_json::Value::Object(map).to_string()).await;
    }

    // ---- /api/decenter/*（第 162 步；C# `DecenterApiController`：Refresh / GetCounter）----
    if method == "POST" && path == "/api/decenter/refresh" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `DecenterApiController.Refresh()` → `counterDecenter.Refresh()`
        counter_refresh(&state);
        let v = state.counter.lock().unwrap().data_version;
        log::info!("decenter Refresh：已请求重推本机计数（data_version={v}）");
        return respond_json(&mut stream, 200, "true").await;
    }
    if method == "POST" && path == "/api/decenter/getcounter" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `DecenterApiController.GetCounter(param)`：`hash = ulong.Parse(param.Content)`
        // 这里同样接受裸数字文本，另兼 `{"HashCode":N}`（便于 curl / 面板）
        let raw = body.trim().trim_matches('"');
        let hash: u64 = match raw.parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                let v: serde_json::Value =
                    serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
                match v
                    .get("HashCode")
                    .or_else(|| v.get("hash_code"))
                    .and_then(|x| x.as_u64())
                {
                    Some(n) => n,
                    None => {
                        log::warn!(
                            "decenter GetCounter：hash 解析失败（body={:?}）",
                            body.chars().take(64).collect::<String>()
                        );
                        return respond_json(
                            &mut stream,
                            400,
                            r#"{"error":"hash parse fail"}"#,
                        )
                        .await;
                    }
                }
            }
        };
        // C# `if (DataVersion.Eq(hash) == false) return CounterInfo{List=CountDic, HashCode=version}`
        let text = {
            let g = state.counter.lock().unwrap();
            let json = if g.data_version == hash {
                serde_json::json!({ "HashCode": g.data_version })
            } else {
                serde_json::json!({ "HashCode": g.data_version, "List": g.count_dic })
            };
            json.to_string()
        };
        return respond_json(&mut stream, 200, &text).await;
    }

    // ---- /api/config/{copy,sharegroup,joingroup}（第 157 步；C# `ConfigApiController` 的导出 / 组共享）----
    if method == "POST" && path == "/api/config/copy" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let req = rlinker_core::config_export::ConfigExportRequest::from_json(&v);
        // C# `GetConfig`：`Single || OnlyNode` → `signInClientTransfer.GetNewId()`（服务端 `12 NewId`）
        let need_new_id = req.single || state.config.lock().unwrap().only_node;
        let new_id = if need_new_id {
            new_machine_id(&state).await
        } else {
            String::new()
        };
        let src = export_source(&state);
        let data = rlinker_core::config_export::export_base64(&src, &req, &new_id);
        log::info!(
            "配置导出（Copy）：single={} only_node={} server={} super={} group={} updater={} 新 Id={:?}（{} 字符 base64）",
            req.single,
            src.only_node,
            req.server,
            req.super_,
            req.group,
            req.updater,
            new_id,
            data.len()
        );
        let resp = serde_json::json!({"ok": true, "data": data});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/config/sharegroup" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let (id, pwd) = {
            let c = state.config.lock().unwrap();
            (c.group_id.clone(), c.group_password.clone())
        };
        let data = rlinker_core::config_export::share_group_encode(&id, &pwd);
        log::info!("组共享码已生成（ShareGroup）：分组={id:?}（{} 字符 base64）", data.len());
        let resp = serde_json::json!({"ok": true, "data": data});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/config/joingroup" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `JoinGroup`：`param.Content` 就是那串 base64 本身；本项目面板走 JSON，也接受 `{"data":"..."}`
        let text = body.trim();
        let b64 = if text.starts_with('{') {
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .and_then(|v| {
                    v.get("data")
                        .or_else(|| v.get("Data"))
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default()
        } else {
            text.to_string()
        };
        let Some((id, pwd)) = rlinker_core::config_export::share_group_decode(&b64) else {
            let resp = serde_json::json!({"ok": false, "error": "bad share group code"});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        };
        let (cur_id, cur_pwd) = {
            let c = state.config.lock().unwrap();
            (c.group_id.clone(), c.group_password.clone())
        };
        // C#：`Groups.Any(c => c.Id == info.Id && c.Password == info.Pwd)` → 已在该组 → false
        if cur_id == id && cur_pwd == pwd {
            let resp = serde_json::json!({"ok": false, "error": "already in this group"});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        {
            let mut c = state.config.lock().unwrap();
            // 第 200 步：换组 = 旧组 IP 配置入档（C# `SetGroupIP`）→ 换 group_id/group_password → 套用新组存档（`LoadGroupIP`）；
            // 本机只保留当前分组（C# `Groups` 数组会累积旧组，但只有 `Groups[0]` 生效 —— 偏差见审计）。
            let loaded = switch_group(&mut c, &id, &pwd);
            log::info!(
                "加入分组（JoinGroup）：group_id={id:?}，套用新组 IP 存档={loaded}（C# TuntapConfigTransfer.LoadGroupIP）"
            );
        }
        sync_vnet_ip_from_config(&state);
        let snapshot = state.config.lock().unwrap().clone();
        if let Err(e) = save_agent_config(&snapshot) {
            log::warn!("加入分组后保存配置失败（group_id={id:?}）：{e}");
        }
        log::info!("已加入分组（JoinGroup）：group_id={id:?} → 重新登录（C# ReSignIn）");
        let st = state.clone();
        tokio::spawn(async move {
            if let Err(e) = st.resign_in().await {
                log::warn!("JoinGroup 后重新登录失败（group_id={id:?}）：{e}");
            }
        });
        let resp = serde_json::json!({"ok": true});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/config/save" {
        // C# `ConfigApiController.Save`（`[Access(Export)]`，`:143`）：
        // `GetConfig` → base64 → `exportResolver.Save(signInClientState.Connection.Address, value)` → 回键
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let req = rlinker_core::config_export::ConfigExportRequest::from_json(&v);
        let need_new_id = req.single || state.config.lock().unwrap().only_node;
        let new_id = if need_new_id {
            new_machine_id(&state).await
        } else {
            String::new()
        };
        let src = export_source(&state);
        let data = rlinker_core::config_export::export_base64(&src, &req, &new_id);
        let addr = state
            .signin_ctx
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.control_addr);
        let Some(addr) = addr else {
            let resp = serde_json::json!({"ok": false, "error": "尚未登录信令，不知道该把导出的配置存到哪个节点"});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        };
        match rlinker_rt::export_resolver::save(addr, &data).await {
            Ok(key) => {
                log::info!(
                    "配置导出（Save → ExportResolver 222）：存到 {}（{} 字节 base64），键={key}（10 分钟有效）",
                    addr,
                    data.len()
                );
                let resp = serde_json::json!({"ok": true, "key": key});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                log::warn!("配置导出（Save → ExportResolver 222）失败：目标 {addr}：{e}");
                let resp = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
    }
    if method == "POST" && path == "/api/config/installsave" {
        // C# `ConfigApiController.InstallSave`（`:97-110`）：
        // `InstallSaveInfo{Server, Value}` → `exportResolver.Get(Server, Value)` → base64 → JSON → 套进本机配置
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let gs = |k1: &str, k2: &str| -> String {
            v.get(k1)
                .or_else(|| v.get(k2))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        let server = gs("Server", "server");
        let key = gs("Value", "value");
        if key.trim().is_empty() {
            let resp = serde_json::json!({"ok": false, "error": "Value（导出键）为空"});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        let addr = if server.trim().is_empty() {
            // 没写 Server → 用当前登录的控制节点（C# 要求写；这里给个兜底并记日志）
            state
                .signin_ctx
                .lock()
                .unwrap()
                .as_ref()
                .map(|c| c.control_addr)
        } else {
            let cport = state.config.lock().unwrap().control_port;
            rlinker_rt::export_resolver::parse_server_addr(&server, cport)
        };
        let Some(addr) = addr else {
            let resp = serde_json::json!({"ok": false, "error": format!("Server 地址解析失败：{server:?}")});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        };
        match rlinker_rt::export_resolver::get(addr, &key).await {
            Ok(b64) => {
                let raw = match rlinker_core::relay_signal::b64_decode(b64.trim()) {
                    Some(r) => r,
                    None => {
                        let resp = serde_json::json!({"ok": false, "error": "取回的内容不是合法 base64"});
                        return respond_json(&mut stream, 200, &resp.to_string()).await;
                    }
                };
                let json: serde_json::Value = match serde_json::from_slice(&raw) {
                    Ok(j) => j,
                    Err(e) => {
                        let resp = serde_json::json!({"ok": false, "error": format!("取回的内容不是合法 JSON：{e}")});
                        return respond_json(&mut stream, 200, &resp.to_string()).await;
                    }
                };
                let applied = {
                    let mut c = state.config.lock().unwrap();
                    apply_export_json(&mut c, &json)
                };
                // C# `client.Updater = {Sync2Server}` → 运行时同步开关
                if let Some(s2s) = json
                    .get("Client")
                    .and_then(|c| c.get("Updater"))
                    .and_then(|u| u.get("Sync2Server"))
                    .and_then(|x| x.as_bool())
                {
                    state.updater.set_sync2_server(s2s);
                }
                let snapshot = state.config.lock().unwrap().clone();
                if let Err(e) = save_agent_config(&snapshot) {
                    log::warn!("InstallSave 后保存配置失败（已套用 {applied:?}）：{e}");
                }
                log::info!(
                    "配置导入（InstallSave）：从 {addr} 取键 {key}，套用了 {} 个字段：{applied:?}",
                    applied.len()
                );
                let resp = serde_json::json!({"ok": true, "applied": applied});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                log::warn!("配置导入（InstallSave → ExportResolver 222）失败：目标 {addr} 键 {key}：{e}");
                let resp = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
    }
    if method == "POST" && path == "/api/config/installcopy" {
        // C# `ConfigApiController.InstallCopy`（`:85-95`）：`param.Content` 是 base64（`{Client,Common}` JSON）→
        // `FromBase64String` → `JsonDocument.Parse` → `config.Save(json)`（本项目 = `apply_export_json`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let text = body.trim();
        let b64 = if text.starts_with('{') {
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .and_then(|v| {
                    v.get("data")
                        .or_else(|| v.get("Data"))
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default()
        } else {
            text.to_string()
        };
        let Some(raw) = rlinker_core::relay_signal::b64_decode(b64.trim()) else {
            let resp = serde_json::json!({"ok": false, "error": "不是合法 base64"});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        };
        let json: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(j) => j,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("不是合法 JSON：{e}")});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        };
        let applied = {
            let mut c = state.config.lock().unwrap();
            apply_export_json(&mut c, &json)
        };
        if let Some(s2s) = json
            .get("Client")
            .and_then(|c| c.get("Updater"))
            .and_then(|u| u.get("Sync2Server"))
            .and_then(|x| x.as_bool())
        {
            state.updater.set_sync2_server(s2s);
        }
        let snapshot = state.config.lock().unwrap().clone();
        if let Err(e) = save_agent_config(&snapshot) {
            log::warn!("InstallCopy 后保存配置失败（已套用 {applied:?}）：{e}");
        }
        log::info!("配置导入（InstallCopy）：套用了 {} 个字段：{applied:?}", applied.len());
        let resp = serde_json::json!({"ok": true, "applied": applied});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/config/install" {
        // C# `ConfigApiController.Install`（`:54-83`）：首次安装包写入（`Common.Install` 已 true → 直接 true、不覆盖）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        if state.config.lock().unwrap().install {
            let resp = serde_json::json!({"ok": true, "already": true});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let gs = |obj: &serde_json::Value, k: &str| -> String {
            obj.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
        };
        let modes: Vec<String> = v
            .get("Common")
            .and_then(|c| c.get("Modes"))
            .and_then(|m| m.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let mut applied: Vec<&'static str> = Vec::new();
        if modes.iter().any(|m| m == "client") {
            let client = v.get("Client").unwrap_or(&serde_json::Value::Null);
            let name = gs(client, "Name");
            if !name.trim().is_empty() {
                applied.push("machine_name");
            }
            let gid = gs(client, "GroupId");
            let gpwd = gs(client, "GroupPassword");
            let web = client.get("Web").and_then(|x| x.as_i64());
            let pw = gs(client, "Password");
            let has_server = client
                .get("HasServer")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let server = gs(client, "Server");
            let server1 = gs(client, "Server1");
            let sk = gs(client, "SuperKey");
            let sp = gs(client, "SuperPassword");
            let mut c = state.config.lock().unwrap();
            if !name.trim().is_empty() {
                c.machine_name = name;
            }
            if !gid.trim().is_empty() {
                c.group_id = gid;
                c.group_password = gpwd;
                applied.push("group");
            }
            if let Some(w) = web {
                if (1..=65535).contains(&w) {
                    c.web_port = w as u16;
                    applied.push("web_port");
                }
            }
            if !pw.is_empty() {
                c.api_password = pw;
                applied.push("api_password");
            }
            if has_server {
                if !server.trim().is_empty() {
                    c.server_host = server;
                    applied.push("server_host");
                }
                if !server1.trim().is_empty() {
                    c.server_host1 = server1;
                    applied.push("server_host1");
                }
                if !sk.is_empty() {
                    c.super_key = sk;
                    c.super_password = sp;
                    applied.push("super");
                }
            }
        }
        if modes.iter().any(|m| m == "server") {
            // C# 同进程双角色；本项目 agent 只有客户端角色 → 忽略（记录原因）
            log::warn!("Install：Modes 含 \"server\"，但 rlinker-agent 只有客户端角色（C# 是 client/server 同进程）→ 忽略 server 段");
        }
        {
            let mut c = state.config.lock().unwrap();
            c.modes = modes.clone();
            c.install = true;
        }
        let snapshot = state.config.lock().unwrap().clone();
        if let Err(e) = save_agent_config(&snapshot) {
            log::warn!("Install 后保存配置失败（modes={modes:?}）：{e}");
        }
        log::info!("首次安装包已写入（Install）：modes={modes:?}，套用 {applied:?}，install=true");
        let resp = serde_json::json!({"ok": true, "applied": applied, "modes": modes});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/config/export" {
        // C# `ConfigApiController.Export`（`:165-207`，`[Access(Export)]`）：
        // 复制程序目录（去掉 configs/logs）→ 写 `configs/client.json` + `configs/common.json` →
        // 打成 `./web/client-node-export.zip` → 删临时目录 → 返回 `client.Id` 是否非空
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let req = rlinker_core::config_export::ConfigExportRequest::from_json(&v);
        let need_new_id = req.single || state.config.lock().unwrap().only_node;
        let new_id = if need_new_id {
            new_machine_id(&state).await
        } else {
            String::new()
        };
        let src = export_source(&state);
        let exported = rlinker_core::config_export::export_json(&src, &req, &new_id);
        match export_zip(&exported) {
            Ok((zip_path, entries)) => {
                let id_ok = exported["Client"]["Id"]
                    .as_str()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                log::info!(
                    "配置导出（Export → zip）：{}（{entries} 个 entry），client.Id 非空={id_ok}",
                    zip_path.display()
                );
                let resp = serde_json::json!({
                    "ok": id_ok,
                    "zip": zip_path.display().to_string(),
                    "entries": entries
                });
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                log::warn!("配置导出（Export → zip）失败：{e}");
                let resp = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
    }
    if method == "POST" && path == "/api/config/get" {
        // 第 160 步：C# `ConfigApiController.Get`（`:39-52`）——
        // `{HashCode, HashCode1}` → 对得上的段回 `null`（客户端保留旧值），否则回该段；同时回最新的两个版本号
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value =
            serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let hash = v
            .get("HashCode")
            .or_else(|| v.get("hash_code"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let hash1 = v
            .get("HashCode1")
            .or_else(|| v.get("hash_code1"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let ver = config_data_version();
        let ver1 = running_data_version();
        let eq = hash == ver;
        let eq1 = hash1 == ver1;
        let cfg = state.config.lock().unwrap().clone();
        let cfg_json = serde_json::to_value(&cfg).unwrap_or(serde_json::Value::Null);
        let running = serde_json::json!({
            // C# `RunningConfigInfo`（`forward\Config.cs` / `firewall\Config.cs` / `socks5\Config.cs`）
            "Forwards": cfg.forward_items,
            "Firewall": {"State": cfg.firewall_state},
            "Socks5": {"Port": cfg.socks5_port},
        });
        let list = serde_json::json!({
            "Common": if eq { serde_json::Value::Null } else { serde_json::json!({"Install": cfg.install, "Modes": cfg.modes}) },
            // ★ 偏差：C# `Client` 是 `ConfigClientInfo`（PascalCase 分子段）；这里是扁平 `AgentConfig`（snake_case）
            "Client": if eq { serde_json::Value::Null } else { cfg_json },
            // ★ 偏差：C# `config.Data.Server` 是服务端段；本项目 agent 无 server 段 → 恒 null
            "Server": serde_json::Value::Null,
            "Running": if eq1 { serde_json::Value::Null } else { running },
        });
        log::debug!(
            "配置增量拉取（Get）：入参 HashCode={hash} HashCode1={hash1} → 现版本 {ver}/{ver1}（eq={eq} eq1={eq1}）"
        );
        let resp = serde_json::json!({
            "List": list,
            "HashCode": ver,
            "HashCode1": ver1,
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = state.config.lock().unwrap().clone();
        let json = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
        return respond_json(&mut stream, 200, &json).await;
    }
    if method == "POST" && path == "/api/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        match serde_json::from_str::<serde_json::Value>(body.as_str()) {
            Ok(v) => {
                // 热切换判断用：保存前的信令地址/端口 + 分组/IP 存档（第 200 步）
                let (old_host, old_cport, old_bport) = {
                    let c = state.config.lock().unwrap();
                    (c.server_host.clone(), c.control_port, c.beacon_port)
                };
                let (old_group, old_vip, old_prefix, old_name) = {
                    let c = state.config.lock().unwrap();
                    (
                        cfg_group_of(&c),
                        c.vnet_vip.clone(),
                        c.vnet_prefix,
                        c.vnet_name.clone(),
                    )
                };
                {
                    let mut cfg = state.config.lock().unwrap();
                    if let Some(s) = v.get("server_host").and_then(|x| x.as_str()) {
                        let s = s.trim();
                        if !s.is_empty() {
                            cfg.server_host = s.to_string();
                        }
                    }
                    // 清空 machine_id = 下次登录由服务端重新分配唯一 ID（C# `ConfigClientInfo.Id` 空串语义）
                    if let Some(s) = v.get("machine_id").and_then(|x| x.as_str()) {
                        cfg.machine_id = s.trim().to_string();
                    }
                    if let Some(s) = v.get("machine_name").and_then(|x| x.as_str()) {
                        cfg.machine_name = s.trim().to_string();
                    }
                    if let Some(s) = v.get("group_id").and_then(|x| x.as_str()) {
                        let s = s.trim();
                        if !s.is_empty() {
                            cfg.group_id = s.to_string();
                        }
                    }
                    if let Some(s) = v.get("group_password").and_then(|x| x.as_str()) {
                        cfg.group_password = s.trim().to_string();
                    }
                    if let Some(s) = v.get("super_key").and_then(|x| x.as_str()) {
                        cfg.super_key = s.to_string();
                    }
                    if let Some(s) = v.get("super_password").and_then(|x| x.as_str()) {
                        cfg.super_password = s.to_string();
                    }
                    if let Some(s) = v.get("userid").and_then(|x| x.as_str()) {
                        cfg.userid = s.trim().to_string();
                    }
                    if let Some(s) = v.get("avatar").and_then(|x| x.as_str()) {
                        cfg.avatar = s.trim().to_string();
                    }
                    if let Some(s) = v.get("server_host1").and_then(|x| x.as_str()) {
                        cfg.server_host1 = s.trim().to_string();
                    }
                    if let Some(arr) = v.get("server_hosts").and_then(|x| x.as_array()) {
                        cfg.server_hosts = arr
                            .iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    if let Some(b) = v.get("only_node").and_then(|x| x.as_bool()) {
                        cfg.only_node = b;
                    }
                    if let Some(s) = v.get("relay_default_node_id").and_then(|x| x.as_str()) {
                        cfg.relay_default_node_id = s.trim().to_string();
                    }
                    if let Some(p) = v.get("relay_default_protocol").and_then(|x| x.as_u64()) {
                        cfg.relay_default_protocol = p as u8;
                    }
                    if let Some(p) = v.get("control_port").and_then(|x| x.as_u64()) {
                        if (1..=65535).contains(&p) {
                            cfg.control_port = p as u16;
                        }
                    }
                    if let Some(p) = v.get("beacon_port").and_then(|x| x.as_u64()) {
                        if (1..=65535).contains(&p) {
                            cfg.beacon_port = p as u16;
                        }
                    }
                    if let Some(b) = v.get("web_tls").and_then(|x| x.as_bool()) {
                        cfg.web_tls = b;
                    }
                    if let Some(arr) = v.get("web_tls_sans").and_then(|x| x.as_array()) {
                        cfg.web_tls_sans = arr
                            .iter()
                            .filter_map(|x| x.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    if let Some(s) = v.get("web_user").and_then(|x| x.as_str()) {
                        let s = s.trim();
                        if !s.is_empty() {
                            cfg.web_user = s.to_string();
                        }
                    }
                    if let Some(s) = v.get("web_password").and_then(|x| x.as_str()) {
                        let s = s.trim();
                        if !s.is_empty() {
                            cfg.web_password = s.to_string();
                        }
                    }
                    if let Some(b) = v.get("kcp").and_then(|x| x.as_bool()) {
                        cfg.kcp = b;
                        if let Some(t) = state.transfer.lock().unwrap().as_mut() {
                            t.kcp = b;
                        }
                    }
                    if let Some(b) = v.get("fec").and_then(|x| x.as_bool()) {
                        cfg.fec = b;
                        if let Some(t) = state.transfer.lock().unwrap().as_mut() {
                            t.fec = b;
                        }
                    }
                    if let Some(b) = v.get("relay").and_then(|x| x.as_bool()) {
                        cfg.relay = b;
                        if let Some(t) = state.transfer.lock().unwrap().as_mut() {
                            t.relay = b;
                        }
                    }
                    if let Some(b) = v.get("relay_only").and_then(|x| x.as_bool()) {
                        cfg.relay_only = b;
                        if let Some(t) = state.transfer.lock().unwrap().as_mut() {
                            t.relay_only = b;
                        }
                    }
                    // 客户端自动升级（第 134 步）
                    if let Some(s) = v.get("upgrade_url").and_then(|x| x.as_str()) {
                        cfg.upgrade_url = s.trim().to_string();
                    }
                    if let Some(n) = v.get("upgrade_interval").and_then(|x| x.as_u64()) {
                        if n >= 10 {
                            cfg.upgrade_interval = n;
                        }
                    }
                    if let Some(b) = v.get("upgrade_auto").and_then(|x| x.as_bool()) {
                        cfg.upgrade_auto = b;
                    }
                    // 默认组网（第 137 步）：自动连接开关
                    if let Some(b) = v.get("vnet_auto_connect").and_then(|x| x.as_bool()) {
                        cfg.vnet_auto_connect = b;
                    }
                    // 广播/多播（第 138 步）：C# `TuntapSwitch.Multicast`
                    if let Some(b) = v.get("vnet_multicast").and_then(|x| x.as_bool()) {
                        cfg.vnet_multicast = b;
                    }
                    // 广播/多播泛洪省流量上限（第 138 步）：每秒包数
                    if let Some(n) = v.get("vnet_broadcast_pps").and_then(|x| x.as_u64()) {
                        cfg.vnet_broadcast_pps = n.min(u32::MAX as u64) as u32;
                    }
                    // 源代理（第 146 步）：C# `TuntapConfig.SrcProxy`
                    if let Some(b) = v.get("vnet_src_proxy").and_then(|x| x.as_bool()) {
                        cfg.vnet_src_proxy = b;
                    }
                    // 本机 LAN 列表（第 149 步）：C# `TuntapConfigInfo.Lans`
                    if let Some(arr) = v.get("vnet_lans").and_then(|x| x.as_array()) {
                        let mut out: Vec<VnetLanCfg> = Vec::new();
                        for e in arr {
                            let s = |k: &str| {
                                e.get(k)
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .trim()
                                    .to_string()
                            };
                            let n = |k: &str, d: u8| {
                                e.get(k)
                                    .and_then(|x| x.as_u64())
                                    .map(|v| v.min(255) as u8)
                                    .unwrap_or(d)
                            };
                            out.push(VnetLanCfg {
                                ip: s("ip"),
                                prefix_length: n("prefix_length", 24),
                                disabled: e
                                    .get("disabled")
                                    .and_then(|x| x.as_bool())
                                    .unwrap_or(false),
                                map_ip: s("map_ip"),
                                map_prefix_length: n("map_prefix_length", 24),
                                remark: s("remark"),
                            });
                        }
                        cfg.vnet_lans = out;
                    }
                    // 禁用 NAT（第 149 步）：C# `TuntapSwitch.DisableNat`
                    if let Some(b) = v.get("vnet_disable_nat").and_then(|x| x.as_bool()) {
                        cfg.vnet_disable_nat = b;
                    }
                };
                // 第 200 步：分组变了 → 旧组 IP 配置入档 + 套用新组存档（C# `SetGroupIP` / `LoadGroupIP`）
                {
                    let mut c = state.config.lock().unwrap();
                    let newg = cfg_group_of(&c);
                    if newg != old_group {
                        c.vnet_group_ip.insert(
                            old_group.clone(),
                            group_ip_json(&old_vip, old_prefix, &old_name),
                        );
                        let loaded = load_group_ip(&mut c, &newg);
                        log::info!(
                            "配置保存：分组 {old_group:?} → {newg:?}，套用新组 IP 存档={loaded}（C# LoadGroupIP）"
                        );
                    }
                }
                sync_vnet_ip_from_config(&state);
                // 默认组网 / 多播 / 源代理 / 禁用NAT 开关热更新：同步 C# `TuntapSwitch` 的位
                {
                    let (on, mcast, srcp, dnat) = {
                        let c = state.config.lock().unwrap();
                        (
                            c.vnet_auto_connect,
                            c.vnet_multicast,
                            c.vnet_src_proxy,
                            c.vnet_disable_nat,
                        )
                    };
                    let mut vn = state.vnet.lock().unwrap();
                    let bit = rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT as i32;
                    if on {
                        vn.tuntap_switch |= bit;
                    } else {
                        vn.tuntap_switch &= !bit;
                    }
                    let mbit = rlinker_core::tuntap_signal::SWITCH_MULTICAST as i32;
                    if mcast {
                        vn.tuntap_switch |= mbit;
                    } else {
                        vn.tuntap_switch &= !mbit;
                    }
                    let sbit = rlinker_core::tuntap_signal::SWITCH_SRC_PROXY as i32;
                    if srcp {
                        vn.tuntap_switch |= sbit;
                    } else {
                        vn.tuntap_switch &= !sbit;
                    }
                    // 第 149 步：`vnet_disable_nat` → `TuntapSwitch.DisableNat`（位 32）
                    let dbit = rlinker_core::tuntap_signal::SWITCH_DISABLE_NAT as i32;
                    if dnat {
                        vn.tuntap_switch |= dbit;
                    } else {
                        vn.tuntap_switch &= !dbit;
                    }
                }
                // 第 149 步：`vnet_lans` / `vnet_disable_nat` 改了 → 重跑 `SetNat`（C# `TuntapAdapter.Update` 也调 `SetNat()`）
                // 第 151 步：C# `Update()` 同时调 `SetMaps()`（数据源 = 本机 `vnet_lans`）
                set_maps(&state);
                {
                    let st = state.clone();
                    tokio::spawn(async move {
                        set_nat(&st).await;
                    });
                }
                // 自动升级配置热更新（不重启就按新周期/新地址查）
                {
                    let c = state.config.lock().unwrap().clone();
                    state
                        .auto_upgrade
                        .set_cfg(&c.upgrade_url, c.upgrade_interval, c.upgrade_auto);
                }
                let cfg_path = agent_config_path();
                let cfg_snapshot = state.config.lock().unwrap().clone();
                if let Err(e) = save_agent_config(&cfg_snapshot) {
                    log::warn!("保存配置失败：{e}");
                    let msg = serde_json::json!({"ok": false, "error": e});
                    return respond_json(&mut stream, 200, &msg.to_string()).await;
                }
                log::info!("配置已保存：{}", cfg_path.display());
                // C# `IRelayClientStore`（`DefaultNodeId/DefaultProtocol`）：配置改了默认节点就同步到内存状态
                {
                    let c = state.config.lock().unwrap().clone();
                    *state.relay_default.lock().unwrap() =
                        (c.relay_default_node_id.clone(), c.relay_default_protocol);
                }
                // 面板账号热更新（已签发会话令牌保持有效；空口令不覆盖启动时随机生成的）
                {
                    let c = state.config.lock().unwrap().clone();
                    if !c.web_password.trim().is_empty() {
                        let user = if c.web_user.trim().is_empty() {
                            "admin".to_string()
                        } else {
                            c.web_user.trim().to_string()
                        };
                        state.panel.set_account(
                            user.clone(),
                            c.web_password.trim().to_string(),
                            dhrust::net::panel_auth::AuthLevel::Full,
                        );
                        log::info!("面板账号已热更新：user={user}");
                    }
                }
                let note = {
                    let cur = state.config.lock().unwrap().clone();
                    let addr_changed = cur.server_host != old_host || cur.control_port != old_cport;
                    let beacon_changed = cur.beacon_port != old_bport;
                    let mut note = format!(
                        "已保存到 {}（kcp/fec/relay 已热更新）",
                        cfg_path.display()
                    );
                    if addr_changed || beacon_changed {
                        match tokio::net::lookup_host((cur.server_host.as_str(), cur.control_port)).await {
                            Ok(mut it) => match it.next() {
                                Some(sa) => {
                                    let new_addr = SocketAddr::new(sa.ip(), cur.control_port);
                                    if let Some(ctx) = state.signin_ctx.lock().unwrap().as_mut() {
                                        ctx.control_addr = new_addr;
                                    }
                                    *state.signal_ip.lock().unwrap() = Some(sa.ip());
                                    if let Some(t) = state.transfer.lock().unwrap().as_ref() {
                                        t.set_server(sa.ip(), cur.beacon_port);
                                        t.set_control_port(cur.control_port);
                                    }
                                    if addr_changed {
                                        log::info!(
                                            "信令服务器地址变更：{old_host}:{old_cport} → {}:{}，开始热重连（不需重启进程）",
                                            cur.server_host, cur.control_port
                                        );
                                        let st = state.clone();
                                        tokio::spawn(async move {
                                            if !st.ever_signed_in.load(Ordering::SeqCst) {
                                                // 首次登录还没成功过：初始登录循环会读 signin_ctx 的新地址重试
                                                return;
                                            }
                                            match st.resign_in().await {
                                                Ok(id) => log::info!("切换信令服务器后重新登录成功：machine_id={id}"),
                                                Err(e) => log::warn!("切换信令服务器后重新登录失败（后台每 10s 自动重试）：{e}"),
                                            }
                                        });
                                        note = format!(
                                            "已保存到 {}；信令服务器改为 {}:{}，已自动重连（无需重启；面板端口/HTTPS 仍需重启）",
                                            cfg_path.display(), cur.server_host, cur.control_port
                                        );
                                    } else {
                                        note = format!(
                                            "已保存到 {}；信标端口改为 {}（已热更新，无需重启）",
                                            cfg_path.display(), cur.beacon_port
                                        );
                                    }
                                }
                                None => {
                                    note = format!(
                                        "已保存到 {}；但无法解析新信令地址 {}（请检查域名/网络后重试）",
                                        cfg_path.display(), cur.server_host
                                    );
                                }
                            },
                            Err(e) => {
                                note = format!(
                                    "已保存到 {}；但解析新信令地址 {} 失败：{e}",
                                    cfg_path.display(), cur.server_host
                                );
                            }
                        }
                    }
                    note
                };
                let msg = serde_json::json!({ "ok": true, "note": note, "path": cfg_path.display().to_string() });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        }
    }
    // ---------------- 面板 HTTPS（自签证书；同一端口 HTTP+HTTPS） ----------------
    if method == "GET" && path == "/api/tls" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let (enabled, port) = {
            let c = state.config.lock().unwrap();
            (c.web_tls, c.web_port)
        };
        let active = state.web_tls_active.load(Ordering::SeqCst);
        let st = dhrust::net::panel_cert::status(
            &agent_base_dir(),
            enabled,
            active,
            &format!("0.0.0.0:{port}"),
        );
        return respond_json(&mut stream, 200, &st.to_string()).await;
    }
    if method == "POST" && path == "/api/tls/renew" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let extra = state.config.lock().unwrap().web_tls_sans.clone();
        match dhrust::net::panel_cert::renew_with(&agent_base_dir(), &extra) {
            Ok(c) => {
                log::info!("面板自签证书已重签：{}（重启服务后生效）", c.cert_path.display());
                let msg = serde_json::json!({
                    "ok": true,
                    "note": "证书已重签，重启服务后生效",
                    "path": c.cert_path.display().to_string(),
                });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
            Err(e) => {
                log::warn!("面板自签证书重签失败：{e}");
                let msg = serde_json::json!({ "ok": false, "error": e });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/tls/cert" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let extra = state.config.lock().unwrap().web_tls_sans.clone();
        match dhrust::net::panel_cert::ensure_pem_with(&agent_base_dir(), &extra) {
            Ok(c) => {
                return respond_download(&mut stream, "panel.pem", "application/x-pem-file", &c.cert_pem)
                    .await
            }
            Err(e) => {
                let msg = serde_json::json!({ "ok": false, "error": e });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/tls/install" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let os = query_param(query, "os").unwrap_or_else(|| "win".to_string());
        match dhrust::net::panel_cert::install_script(&agent_base_dir(), &os) {
            Ok((name, script)) => {
                let (name, ctype) = if name.ends_with(".cmd") {
                    (name, "application/octet-stream")
                } else {
                    (name, "application/x-sh")
                };
                return respond_download(&mut stream, &name, ctype, script.as_bytes()).await;
            }
            Err(e) => {
                let msg = serde_json::json!({ "ok": false, "error": e });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/status" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = state.config.lock().unwrap().clone();
        // 连接列表：先剔掉已关闭的（TunnelConn 的 closed 标志），再带收发字节（「与[x]的链接」窗口算 B/s）
        let conns: Vec<serde_json::Value> = {
            let mut g = state.connections.lock().unwrap();
            g.retain(|c| {
                c.closed
                    .as_ref()
                    .map(|f| !f.load(Ordering::Relaxed))
                    .unwrap_or(true)
            });
            g.iter()
                .map(|c| {
                    serde_json::json!({
                        "peer": c.peer,
                        "protocol": c.protocol,
                        "remote_addr": c.remote_addr,
                        "transport": c.transport,
                        "kcp": c.kcp,
                        "fec": c.fec,
                        "transaction_id": c.transaction_id,
                        "ssl": c.ssl,
                        "type": c.type_,
                        "tx_bytes": c.tx_bytes.load(Ordering::Relaxed),
                        "rx_bytes": c.rx_bytes.load(Ordering::Relaxed),
                        "delay": c.delay.load(Ordering::Relaxed),
                    })
                })
                .collect()
        };
        let sessions_info = state
            .tuntap
            .peers()
            .into_iter()
            .map(|peer| {
                serde_json::json!({
                    "peer": peer,
                    "active_streams": 0,
                    "listeners": Vec::<u16>::new(),
                })
            })
            .collect::<Vec<_>>();
        // 第 176 步：本机 + 对端的整份 `TunnelRouteLevelInfo`（C# decenter `"tunnel"` 的表）
        let tunnel_infos = {
            let g = state.tunnel_direct.lock().unwrap();
            let mut m = serde_json::Map::new();
            let own = g.own_route_level_info(&cfg.machine_id, &cfg.machine_name);
            m.insert(cfg.machine_id.clone(), tunnel_route_info_json(&own));
            for (k, v) in g.peer_tunnel.iter() {
                m.insert(k.clone(), tunnel_route_info_json(v));
            }
            serde_json::Value::Object(m)
        };
        let body = serde_json::json!({
            "machine_id": cfg.machine_id,
            // 程序包版本（Cargo `0.1.0`） vs 协议版本（登录 `SignInfo.Version` / 登录 args `version`，
            // = `APP_VERSION` = C# `VersionHelper.Version` `v2.0.22`；C# 服务端拒 `< v1.9.8`）
            "app_version": env!("CARGO_PKG_VERSION"),
            "protocol_version": rlinker_core::signin_signal::APP_VERSION,
            // 客户端自动升级状态（第 134 步）
            "upgrade": {
                "enabled": cfg.upgrade_auto,
                "url": state.auto_upgrade.url_of(&cfg.server_host, cfg.control_port),
                "url_configured": cfg.upgrade_url,
                "interval": cfg.upgrade_interval,
                "platform": crate::auto_upgrade::platform_tag(),
                "last_check": state.auto_upgrade.status.lock().unwrap().last_check.clone(),
                "latest": state.auto_upgrade.status.lock().unwrap().latest.clone(),
                "message": state.auto_upgrade.status.lock().unwrap().message.clone(),
            },
            "connected": state.is_signal_connected(),
            "server": format!("{}:{}", cfg.server_host, cfg.control_port),
            "beacon_port": cfg.beacon_port,
            "kcp": cfg.kcp,
            "fec": cfg.fec,
            "relay": cfg.relay,
            "relay_only": cfg.relay_only,
            "portmap": {
                "upnp": state.portmap.lock().unwrap().upnp.len(),
                "pmp": state.portmap.lock().unwrap().pmp.len(),
                "added": state.portmap.lock().unwrap().added.clone(),
            },
            "connections": conns,
            // 第 176 步：C# decenter `"tunnel"` 的每机整份 `TunnelRouteLevelInfo`（含本机）→ 面板「网络」列
            "tunnel_infos": tunnel_infos,
            "sessions": sessions_info,
            "forward": {
                "active_streams": state.forward_proxy.active_streams(),
                "listeners": state.forward_proxy.listener_ports(),
                "peers": state.forward_tunnels.lock().unwrap().keys().cloned().collect::<Vec<_>>(),
            },
            "socks5": {
                "active_streams": state.socks5_proxy.active_streams(),
                "listeners": state.socks5_proxy.listener_ports(),
                "peers": state.socks5_tunnels.lock().unwrap().keys().cloned().collect::<Vec<_>>(),
            },
            // 本机的 `Socks5Info`（= C# `Socks5Decenter.GetData()`）：decenter Pull 按 C# 语义排除自己
            // （`DecenterServerMessenger.Pull` 过滤 `c.Key != hashcode`），`/api/socks5/get` 里只有对端，
            // 面板本机行要显示自己的 socks5 监听就得从这里回退。
            "socks5_own": socks5_info_json(&socks5_own_info(&state, &cfg.machine_id)),
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // ---- 日志查看（第 134 步；参考生态 Pek.RAgent `webpanel` 的 `/api/logs`：读 `{部署根}/Log/*.log` 尾部）----
    if method == "GET" && path == "/api/logs" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let log_dir = agent_base_dir().join("Log");
        let mut files: Vec<(String, u64, u64)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                if !name.to_ascii_lowercase().ends_with(".log") {
                    continue;
                }
                let meta = e.metadata().ok();
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let mtime = meta
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push((name, size, mtime));
            }
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));
        let want = query_param(query, "file").unwrap_or_default();
        let want = want.trim().to_string();
        let chosen: Option<String> = if want.is_empty() {
            files.first().map(|(n, _, _)| n.clone())
        } else {
            let leaf = std::path::Path::new(&want)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if files.iter().any(|(n, _, _)| *n == leaf) {
                Some(leaf)
            } else {
                None
            }
        };
        let count = query_param(query, "count")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(200)
            .clamp(1, 2000);
        let level = query_param(query, "level")
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        let mut lines: Vec<String> = match &chosen {
            Some(f) => dhrust::io::read_tail(log_dir.join(f), count),
            None => Vec::new(),
        };
        if !level.is_empty() {
            lines.retain(|l| l.to_ascii_uppercase().contains(&level));
        }
        let files_json: Vec<serde_json::Value> = files
            .iter()
            .map(|(n, s, t)| serde_json::json!({"name": n, "size": s, "mtime": t}))
            .collect();
        let body = serde_json::json!({
            "ok": true,
            "dir": log_dir.display().to_string(),
            "file": chosen.unwrap_or_default(),
            "count": lines.len(),
            "lines": lines,
            "files": files_json,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // ---- 内存环形日志（第 150 步；C# `linker.messenger.logger.LoggerApiController` 的 4 个入口）----
    // `Get`：Type >= 0 过滤 → Time 降序 → Skip((Page-1)*Size).Take(Size)
    if method == "GET" && path == "/api/logger/get" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `[Access(AccessValue.LoggerShow)]`（`LoggerApiController.cs:28`）已由请求分发前的
        // 集中门控（`access_check`）判过
        let page = query_param(query, "page")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1)
            .max(1);
        let size = query_param(query, "size")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(20)
            .clamp(1, 1000);
        let type_filter = query_param(query, "type")
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(-1);
        let p = state.logger.page(page, size, type_filter);
        // 第 168 步：C# `LoggerPageInfo{ Page, Size, Type, Count, List:[{Type,Time,Content}] }`
        // （`Time` = `DateTime.Now` 的 ISO-8601，带本机时区偏移；这里额外保留 `ok:true`）
        let mut body =
            rlinker_core::logger_ring::logger_page_json(&p, rlinker_rt::tz::local_tz_offset_seconds());
        if let Some(o) = body.as_object_mut() {
            o.insert("ok".to_string(), serde_json::json!(true));
        }
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // `Clear`：清空内存缓冲
    if method == "POST" && path == "/api/logger/clear" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        state.logger.clear();
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    // `GetConfig`：`LoggerSetParamInfo{ LoggerType, Size }`
    if method == "GET" && path == "/api/logger/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let body = serde_json::json!({
            "ok": true,
            // C# `LoggerSetParamInfo{ LoggerType, Size }`（第 168 步改 PascalCase）+ 本项目自加的 `Buffered`
            "LoggerType": state.logger.logger_type(),
            "Size": state.logger.size(),
            "Buffered": state.logger.len(),
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // `SetConfig`：`SetLevel` + `SetSize` + `Confirm`（这里 Confirm = 写回 `rlinker-agent.config.json`）
    if method == "POST" && path == "/api/logger/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `[Access(AccessValue.LoggerLevel)]`（`LoggerApiController.cs:64`）已由集中门控判过
        let v = match serde_json::from_str::<serde_json::Value>(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &serde_json::json!({"ok": false, "error": format!("请求体不是 JSON：{e}")})
                        .to_string(),
                )
                .await;
            }
        };
        // C# `LoggerSetParamInfo{ LoggerType, Size }`（第 168 步起主用 PascalCase，旧小写名仍兼容）
        let new_type = v
            .get("LoggerType")
            .or_else(|| v.get("logger_type"))
            .or_else(|| v.get("loggerType"))
            .and_then(|x| x.as_i64());
        let new_size = v
            .get("Size")
            .or_else(|| v.get("size"))
            .and_then(|x| x.as_i64());
        if new_type.is_none() && new_size.is_none() {
            return respond_json(
                &mut stream,
                400,
                r#"{"ok":false,"error":"缺少 logger_type / size"}"#,
            )
            .await;
        }
        if let Some(t) = new_type {
            let t = (t as i32).clamp(0, 4);
            state.logger.set_logger_type(t);
            state.config.lock().unwrap().log_level = t;
        }
        if let Some(s) = new_size {
            let s = s.clamp(0, 100_000) as usize;
            state.logger.set_size(s);
            state.config.lock().unwrap().log_size = s;
        }
        // C# `loggerStore.Confirm()`：落盘（这里 = 写回 exe 同目录的 `rlinker-agent.config.json`）
        let saved = {
            let cfg = state.config.lock().unwrap().clone();
            save_agent_config(&cfg)
        };
        let body = serde_json::json!({
            "ok": true,
            // 第 168 步：C# 字段名 `LoggerType` / `Size`（`saved` 是本项目自加的）
            "LoggerType": state.logger.logger_type(),
            "Size": state.logger.size(),
            "saved": saved,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // ---- 远程应用清单（第 150 步；C# `linker.messenger.rapp.RemoteAppTransfer.Get()`，读注册表）----
    // ★ C# 侧该模块没有任何调用方（无信令 id / 无 HTTP 入口），这里按模块 1:1 提供只读查询。
    if method == "GET" && path == "/api/rapp" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let list = crate::rapp::get();
        let items: Vec<serde_json::Value> = list
            .iter()
            .map(|a| {
                // C# `RemoteAppInfo` 的 PascalCase 字段（与 C# JSON 序列化同名）
                serde_json::json!({
                    "Name": a.name,
                    "Path": a.path,
                    "IconPath": a.icon_path,
                    "IconIndex": a.icon_index,
                    "VPath": a.v_path,
                    "ShowInTSWA": a.show_in_tswa,
                    "CommandLineSetting": a.command_line_setting,
                })
            })
            .collect();
        let body = serde_json::json!({
            "ok": true,
            "path": rlinker_core::rapp::RAPP_REG_PATH,
            "count": items.len(),
            "list": items,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    // ---- 客户端自动升级：手动检查一次（第 134 步；定时任务见 `auto_upgrade::AutoUpgrade::spawn`）----
    if method == "POST" && path == "/api/upgrade/check" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let (host, control_port) = {
            let cfg = state.config.lock().unwrap();
            (cfg.server_host.clone(), cfg.control_port)
        };
        let body = match state.auto_upgrade.check_once(&host, control_port).await {
            Ok(Some(v)) => serde_json::json!({
                "ok": true,
                "new_version": v,
                "note": format!("发现新版本 v{v}：已下载到 Upgrade/，5 秒内自检通过后自动替换重启"),
            }),
            Ok(None) => serde_json::json!({
                "ok": true,
                "new_version": "",
                "note": format!("已是最新（本机 v{}）", env!("CARGO_PKG_VERSION")),
            }),
            Err(e) => {
                log::warn!(
                    "自动升级：手动检查失败（候选升级源 {}，服务端主机 {host}）：{e}",
                    state.auto_upgrade.urls_of(&host, control_port).join(" , ")
                );
                serde_json::json!({ "ok": false, "error": e })
            }
        };
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    if method == "GET" && path == "/api/info" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(transfer) = state.get_transfer() else {
            return respond_json(&mut stream, 503, r#"{"ok":false,"error":"not connected to server"}"#).await;
        };
        match transfer
            .build_wan_port_info(rlinker_core::model::WanPortProtocolType::UDP)
            .await
        {
            Some(info) => {
                let json = serde_json::to_string(&info).unwrap_or_else(|_| "{}".into());
                return respond_json(&mut stream, 200, &json).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"beacon failed"}"#).await;
            }
        }
    }
    if method == "POST" && path == "/api/connect" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ConnectBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let Some(transfer) = state.get_transfer() else {
            return respond_json(&mut stream, 503, r#"{"ok":false,"error":"not connected to server"}"#).await;
        };
        match transfer.connect(&parsed.to).await {
            Some((conn, rx)) => {
                let info = state.register_tunnel(parsed.to.clone(), conn, rx);
                let body = serde_json::json!({ "ok": true, "connection": info });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"打洞失败"}"#).await;
            }
        }
    }
    if method == "POST" && path == "/api/forward" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ForwardBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        // 对齐 C# `messenger.forward.ForwardProxy.StartForward`：先确保 `forward` 通道隧道，再起 TCP+UDP 监听
        let target: std::net::SocketAddr = match parsed.target.parse() {
            Ok(a) => a,
            Err(e) => {
                let msg = format!(
                    r#"{{"ok":false,"error":"target 必须是 IPv4:端口（收到 {:?}）：{e}"}}"#,
                    parsed.target
                );
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        if let Err(err) = state.ensure_forward_channel(&parsed.peer).await {
            let body = serde_json::json!({ "ok": false, "error": err });
            return respond_json(&mut stream, 200, &body.to_string()).await;
        }
        match state
            .forward_proxy
            .start_forward(parsed.local_port, target, parsed.peer.clone(), 3)
        {
            Ok(actual_port) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual_port,
                    target: parsed.target.clone(),
                };
                state.forwards.lock().unwrap().push(fi.clone());
                let body = serde_json::json!({ "ok": true, "forward": fi });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }
    if method == "POST" && path == "/api/forward/udp" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ForwardBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        // 对齐 C#：`StartForward` 同时在同一个端口起 TCP+UDP 监听（UDP 走 Psh/PshAck）
        let target: std::net::SocketAddr = match parsed.target.parse() {
            Ok(a) => a,
            Err(e) => {
                let msg = format!(
                    r#"{{"ok":false,"error":"target 必须是 IPv4:端口（收到 {:?}）：{e}"}}"#,
                    parsed.target
                );
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        if let Err(err) = state.ensure_forward_channel(&parsed.peer).await {
            let body = serde_json::json!({ "ok": false, "error": err });
            return respond_json(&mut stream, 200, &body.to_string()).await;
        }
        match state
            .forward_proxy
            .start_forward(parsed.local_port, target, parsed.peer.clone(), 3)
        {
            Ok(actual_port) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual_port,
                    target: format!("udp://{}", parsed.target),
                };
                state.forwards.lock().unwrap().push(fi.clone());
                let body = serde_json::json!({ "ok": true, "forward": fi });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"udp listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }
    if method == "GET" && path == "/api/forwards" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let list = state.forwards.lock().unwrap().clone();
        let body = serde_json::json!({ "ok": true, "forwards": list });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    if method == "POST" && path == "/api/forward/close" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: CloseBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let owner = {
            let fw = state.forwards.lock().unwrap();
            fw.iter()
                .find(|f| f.local_port == parsed.local_port)
                .map(|f| f.peer.clone())
        };
        let mut closed = false;
        if let Some(_peer) = owner {
            // `forward` / `socks5` 通道的监听归各自的 ForwardProxy
            closed = state.forward_proxy.stop_forward(parsed.local_port);
            if !closed {
                closed = state.socks5_proxy.stop_forward(parsed.local_port);
            }
            state
                .forwards
                .lock()
                .unwrap()
                .retain(|f| f.local_port != parsed.local_port);
        }
        let resp = serde_json::json!({ "ok": closed });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/socks5" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: Socks5Body = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        // SOCKS5 / HTTP 代理入口：走独立的 `socks5` 通道（对齐 C# Socks5Proxy），目标由客户端握手给出
        if let Err(err) = state.ensure_socks5_channel(&parsed.peer).await {
            let msg = serde_json::json!({ "ok": false, "error": err });
            return respond_json(&mut stream, 200, &msg.to_string()).await;
        }
        match state
            .socks5_proxy
            .start_socks5(parsed.local_port, parsed.peer.clone(), 3)
        {
            Ok(actual) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual,
                    target: "socks5".to_string(),
                };
                state.forwards.lock().unwrap().push(fi);
                let body = serde_json::json!({ "ok": true, "local_port": actual });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"socks5 listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }

    if method == "GET" && path == "/api/vnet" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let resp = {
            let vn = state.vnet.lock().unwrap();
            let ds = effective_discoverys(&state.config.lock().unwrap());
            let mut j = vnet_json(&vn, &ds);
            drop(vn);
            vnet_extra_json(&state, &mut j);
            j
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    // 局域网发现中继的协议目录（第 138 步；C# `TuntapApiController.Discoverys` = `tuntap/discoverys`）
    if method == "GET" && path == "/api/tuntap/discoverys" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let list: Vec<serde_json::Value> = rlinker_core::discovery::presets()
            .into_iter()
            .map(|p| {
                serde_json::json!({
                    "name": p.name,
                    "address": p.address.to_string(),
                    "port": p.port,
                    "type": p.type_.as_i32(),
                    "ttl": p.ttl,
                    "disabled": p.disabled,
                    "lan_ips": p.lan_ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
                    "remark": p.remark,
                })
            })
            .collect();
        let resp = serde_json::json!({"ok": true, "list": list});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/vnet" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let apply_err = {
            let mut vn = state.vnet.lock().unwrap();
            apply_vnet_body(&mut vn, &v).err()
        };
        if let Some(e) = apply_err {
            let resp = serde_json::json!({"ok": false, "error": e});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        // 局域网发现中继（第 138 步）：`discoverys: [{name, disabled, lan_ips:[..]}]` → 写回配置
        if let Some(arr) = v.get("discoverys").and_then(|x| x.as_array()) {
            let mut parsed: Vec<DiscoverySaveCfg> = Vec::new();
            for it in arr {
                let name = it
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                let disabled = it.get("disabled").and_then(|x| x.as_bool()).unwrap_or(false);
                let lan_ips = it
                    .get("lan_ips")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                parsed.push(DiscoverySaveCfg {
                    name,
                    disabled,
                    lan_ips,
                });
            }
            let snap = {
                let mut cfg = state.config.lock().unwrap();
                if cfg.vnet_discoverys != parsed {
                    cfg.vnet_discoverys = parsed;
                    Some(cfg.clone())
                } else {
                    None
                }
            };
            if let Some(c) = snap {
                if let Err(e) = save_agent_config(&c) {
                    log::warn!(
                        "保存局域网发现配置失败（{}）：{e}",
                        agent_config_path().display()
                    );
                }
            }
        }
        // 用 C# 的 ParseIPs 规则从 `lans` 派生路由（自动剔除重复网段）
        {
            let my_id = state.config.lock().unwrap().machine_id.clone();
            let mut vn = state.vnet.lock().unwrap();
            derive_lan_routes(&mut vn, &my_id);
        }
        // 持久化虚拟网卡 vip / prefix 到 `rlinker-agent.config.json`：下次启动（默认启用虚拟网卡）
        // 直接套用，不丢地址（C# `TuntapConfigInfo.IP/PrefixLength` 同语义）。
        {
            let (vip, prefix) = {
                let vn = state.vnet.lock().unwrap();
                (vn.my_vip, vn.my_prefix)
            };
            if let Some(IpAddr::V4(v4)) = vip {
                let snap = {
                    let mut cfg = state.config.lock().unwrap();
                    let s = v4.to_string();
                    if cfg.vnet_vip != s || cfg.vnet_prefix != prefix {
                        cfg.vnet_vip = s;
                        cfg.vnet_prefix = prefix;
                        Some(cfg.clone())
                    } else {
                        None
                    }
                };
                if let Some(c) = snap {
                    if let Err(e) = save_agent_config(&c) {
                        log::warn!("保存虚拟网卡地址到配置失败（{}）：{e}", agent_config_path().display());
                    }
                }
            }
        }
        // 默认组网（第 137 步）：`switch` 里的 AutoConnect 位回写到配置（与 C# 管理端「自动连接」开关同一语义）
        {
            let sw_on = {
                let vn = state.vnet.lock().unwrap();
                (vn.tuntap_switch as u32) & rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT
                    == rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT
            };
            let snap = {
                let mut cfg = state.config.lock().unwrap();
                if cfg.vnet_auto_connect != sw_on {
                    cfg.vnet_auto_connect = sw_on;
                    Some(cfg.clone())
                } else {
                    None
                }
            };
            if let Some(c) = snap {
                if let Err(e) = save_agent_config(&c) {
                    log::warn!("默认组网：保存自动连接开关失败（{}）：{e}", agent_config_path().display());
                }
            }
        }
        // 广播/多播（第 138 步）：`switch` 里的 Multicast 位回写到配置
        {
            let mcast_on = {
                let vn = state.vnet.lock().unwrap();
                (vn.tuntap_switch as u32) & rlinker_core::tuntap_signal::SWITCH_MULTICAST
                    == rlinker_core::tuntap_signal::SWITCH_MULTICAST
            };
            let snap = {
                let mut cfg = state.config.lock().unwrap();
                if cfg.vnet_multicast != mcast_on {
                    cfg.vnet_multicast = mcast_on;
                    Some(cfg.clone())
                } else {
                    None
                }
            };
            if let Some(c) = snap {
                if let Err(e) = save_agent_config(&c) {
                    log::warn!(
                        "保存多播/广播开关失败（{}）：{e}",
                        agent_config_path().display()
                    );
                }
            }
        }
        // 源代理（第 146 步）：`switch` 里的 SrcProxy 位回写到配置（C# `TuntapConfig.SrcProxy`）
        {
            let src_on = {
                let vn = state.vnet.lock().unwrap();
                (vn.tuntap_switch as u32) & rlinker_core::tuntap_signal::SWITCH_SRC_PROXY
                    == rlinker_core::tuntap_signal::SWITCH_SRC_PROXY
            };
            let snap = {
                let mut cfg = state.config.lock().unwrap();
                if cfg.vnet_src_proxy != src_on {
                    cfg.vnet_src_proxy = src_on;
                    Some(cfg.clone())
                } else {
                    None
                }
            };
            if let Some(c) = snap {
                if let Err(e) = save_agent_config(&c) {
                    log::warn!(
                        "保存源代理开关失败（{}）：{e}",
                        agent_config_path().display()
                    );
                }
            }
        }
        // 系统虚拟网卡运行中：按 C# `AddRoute` 的差异语义同步系统路由（尽力而为）
        let route_errors = sync_os_routes(&state).await;
        // 第 193 步：虚拟 IP/前缀或 LAN 网段改了 → 防火墙的 `localip=` 规则跟着刷新
        firewall_write_vnet(&state).await;
        // 第 194 步：网段改了要重算同机网段冲突
        detect_vnet_conflicts(&state);
        let resp = {
            let vn = state.vnet.lock().unwrap();
            let ds = effective_discoverys(&state.config.lock().unwrap());
            let mut j = vnet_json(&vn, &ds);
            if !route_errors.is_empty() {
                j["route_errors"] = serde_json::json!(route_errors);
            }
            drop(vn);
            vnet_extra_json(&state, &mut j);
            j
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    // ---- 租约（TuntapMessengerIds 2208~2213，对齐 C# `LeaseClientTreansfer` / `TuntapApiController`） ----
    if method == "POST" && path == "/api/lease/network" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let info = lease_info_from_json(&v);
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = t.signal.lease_add_network(&info).await;
        // 第 196 步（对齐 C# `TuntapApiController.AddNetwork`）：
        //   `leaseClientTreansfer.AddNetwork(info)` → `leaseClientTreansfer.LeaseChange()`（2212 → 服务端广播 2211
        //   给同组其它端 → 它们 `RefreshIP()`）→ 自己 `tuntapConfigTransfer.RefreshIP()`（重新取网段 + LeaseIP + 应用）。
        // 之前只发了 2208 → 本机与同组其它端都不会重新申请 IP → 「改成 19 保存刷新还是 18」。
        // `LeaseAddNetwork` 是 SendOnly 无回执：等 `GetNetwork` 返回刚提交的网段再往下走（最多 ~1.2s）
        let want_ip = info.ip.unwrap_or([0, 0, 0, 0]);
        let want_pl = info.prefix_length;
        for _ in 0..10 {
            match t.signal.lease_get_network().await {
                Some(n) if n.ip.unwrap_or([0, 0, 0, 0]) == want_ip && n.prefix_length == want_pl => break,
                _ => tokio::time::sleep(Duration::from_millis(120)).await,
            }
        }
        let change_sent = t.signal.lease_change().await;
        // 第 199 步：自己刚提交的网段记到本地存档（服务端重启后靠它回推）
        let _ = remember_network(&state, &info);
        let new_vip = match auto_lease_ip(&state, "改网段").await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("改网段：本机重新申请虚拟 IP 失败：{e}");
                None
            }
        };
        let resp = serde_json::json!({
            "ok": ok,
            "lease_change_sent": change_sent,
            "vip": new_vip.map(|(v4, _)| v4.to_string()),
            "prefix": new_vip.map(|(_, p)| p),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/lease/network" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.lease_get_network().await {
            Some(info) => {
                // 第 199 步：从服务端拿到的网段也存一份到本地（C# `GetNetwork` 里的 `leaseClientStore.Set`）
                let _ = remember_network(&state, &info);
                // C# `TuntapConfigTransfer.networkInfo`：本机租约/网络配置（VLSM 钩子的 status / enable_sub 来源）
                let my_id = state.config.lock().unwrap().machine_id.clone();
                {
                    let mut vn = state.vnet.lock().unwrap();
                    vn.lease_info = Some(info.clone());
                    derive_lan_routes(&mut vn, &my_id);
                }
                serde_json::json!({"ok": true, "network": lease_info_json(&info)})
            }
            None => serde_json::json!({"ok": false, "error": "未取到网段配置（未连接或超时）"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/lease/ip" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let info = lease_info_from_json(&v);
        let apply = v.get("apply").and_then(|x| x.as_bool()).unwrap_or(false);
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let Some(got) = t.signal.lease_ip(&info).await else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"LeaseIP 无响应"}"#).await;
        };
        if apply {
            if let Some(bytes) = got.ip {
                let v4 = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                if v4 != Ipv4Addr::UNSPECIFIED {
                    let my_id = state.config.lock().unwrap().machine_id.clone();
                    let mut vn = state.vnet.lock().unwrap();
                    vn.my_vip = Some(IpAddr::V4(v4));
                    vn.my_prefix = got.prefix_length;
                    vn.lease_info = Some(got.clone());
                    derive_lan_routes(&mut vn, &my_id);
                }
            }
        } else {
            // 即使不应用 vip，`VlsmStatus` / `Subs` 仍属于本机租约配置（VLSM 钩子开关）
            let my_id = state.config.lock().unwrap().machine_id.clone();
            let mut vn = state.vnet.lock().unwrap();
            vn.lease_info = Some(got.clone());
            derive_lan_routes(&mut vn, &my_id);
        }
        let resp = serde_json::json!({"ok": true, "lease": lease_info_json(&got)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/lease/exp" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = t.signal.lease_exp().await;
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/lease/change" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = t.signal.lease_change().await;
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    // ---- TuntapMessenger 2200~2221 的管理入口（对齐 C# `TuntapApiController` 的同名操作） ----
    if method == "GET" && path == "/api/tuntap/routes" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(peer) = query_param(query, "peer") else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"缺少 peer 参数"}"#).await;
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let mut map = serde_json::Map::new();
        if let Some(list) = t.signal.tuntap_routes(&peer).await {
            for (k, v) in list {
                map.insert(k, serde_json::Value::String(v));
            }
        }
        let resp = serde_json::json!({"ok": true, "routes": serde_json::Value::Object(map)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/tuntap/id" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(peer) = query_param(query, "peer") else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"缺少 peer 参数"}"#).await;
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.tuntap_id(&peer).await {
            Some(g) => serde_json::json!({
                "ok": true,
                "id": rlinker_core::tuntap_signal::guid_to_string(&g),
            }),
            None => serde_json::json!({"ok": false, "error": "对端未返回 Guid（不在线或超时）"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/ask" {
        // 中继主控 `2103 Ask`（C# `TransportRelay.RelayAsk`）：同组在线才给节点表 + 建许可
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let to = v.get("to").and_then(|x| x.as_str()).unwrap_or("");
        let transaction = v.get("transaction").and_then(|x| x.as_str()).unwrap_or("");
        let flow = v.get("flow").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.relay_ask(to, transaction, flow).await {
            Some(r) => serde_json::json!({
                "ok": true,
                "master_id": r.master_id,
                "nodes": r.nodes.iter().map(relay_node_json).collect::<Vec<_>>(),
            }),
            None => serde_json::json!({"ok": false, "error": "Ask 无响应"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/getcache" {
        // 中继主控 `2112 GetCache`（C# `RelayServerNodeTransfer.TryGetRelayCache`）：
        // body `{"key":"A->B->7","node":"<节点 ID>"}` → 命中回 `RelayCacheInfo`，否则 ok=false
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#)).await,
        };
        let key = v.get("key").and_then(|x| x.as_str()).unwrap_or("");
        let node = v.get("node").and_then(|x| x.as_str()).unwrap_or("");
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.relay_get_cache(key, node).await {
            Some(c) => serde_json::json!({
                "ok": true,
                "cache": {
                    "flow_id": c.flow_id,
                    "from_id": c.from_id,
                    "from_name": c.from_name,
                    "to_id": c.to_id,
                    "to_name": c.to_name,
                    "group_id": c.group_id,
                    "super": c.super_,
                    "bandwidth": c.bandwidth,
                    "user_id": c.user_id,
                },
            }),
            None => serde_json::json!({"ok": false}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/import" {
        // 中继主控 `2138 Import`（C# `RelayApiController.Import`）：body `{"share_key":"<base64 shareKey>"}`
        // → 解 NodeShareInfo 写节点表；回 `{"ok":true,"result":"<C# 同文案>"}`（空串 = 成功）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let share_key = v
            .get("share_key")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.relay_import(&share_key).await {
            Some(r) => serde_json::json!({"ok": true, "result": r}),
            None => serde_json::json!({"ok": false, "error": "Import 无响应"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/share" {
        // 中继 `2137 ShareForward`（C# `RelayApiController.Share`）：body `{"node":"<节点 ID>"}`
        // → 回 `{"ok":true,"share_key":"<base64>"}`（空串 = 无该节点/不可管理/无 Node 边）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let node = v.get("node").and_then(|x| x.as_str()).unwrap_or("");
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.relay_share(node).await {
            Some(r) => serde_json::json!({"ok": true, "share_key": r}),
            None => serde_json::json!({"ok": false, "error": "ShareForward 无响应"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/remove" {
        // 中继主控 `2139 Remove`（C# `RelayApiController.Remove`）：body `{"node":"<节点 ID>"}`
        // → 回 `{"ok":true,"result":"<空串=已删 / remove fail>"}`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let node = v.get("node").and_then(|x| x.as_str()).unwrap_or("");
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let resp = match t.signal.relay_remove(node).await {
            Some(r) => serde_json::json!({"ok": true, "result": r}),
            None => serde_json::json!({"ok": false, "error": "Remove 无响应"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/relay/nodes" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let nodes = t.signal.relay_nodes().await;
        let resp = serde_json::json!({
            "ok": true,
            "nodes": nodes.iter().map(relay_node_json).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/relay/subscribe" {
        // C# `RelayApiController.Subscribe` → `relayTestTransfer.Subscribe()`（刷新「有人在看」时间戳）
        // + 回 `relayTestTransfer.Nodes`（2105 的缓存表，含 ping 出来的 `Delay`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        state
            .relay_subscribe_ms
            .store(now_ms().max(0) as u64, std::sync::atomic::Ordering::Relaxed);
        let nodes = state.relay_nodes.lock().unwrap().clone();
        let resp = serde_json::json!({
            "ok": true,
            "nodes": nodes.iter().map(relay_node_json).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/relay/getdefault" {
        // C# `RelayApiController.GetDefault`（`KeyValueInfo<string, TunnelProtocolType>`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let (key, value) = state.relay_default.lock().unwrap().clone();
        let resp = serde_json::json!({"ok": true, "key": key, "value": value});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/syncdefault" {
        // C# `RelayApiController.SyncDefault`：`SyncTreansfer.Sync("RelayDefault", Ids, 载荷)`（`2510 Sync184Forward`，
        // SendOnly）+ `Ids` 空或含自己 → 本地也改（`relayClientStore.SetDefaultNodeId/SetDefaultProtocol`）。
        // body：`{"Ids":[],"Data":{"Key":"<节点 ID>","Value":<TunnelProtocolType>}}`（大小写不敏感）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let pick = |names: &[&str]| -> Option<&serde_json::Value> {
            names.iter().find_map(|n| v.get(*n))
        };
        let ids: Vec<String> = pick(&["Ids", "ids"])
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let data = pick(&["Data", "data"]);
        let key = data
            .and_then(|d| d.get("Key").or_else(|| d.get("key")))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let protocol = data
            .and_then(|d| d.get("Value").or_else(|| d.get("value")))
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as u8;
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let info = rlinker_core::sync_signal::SyncInfo {
            name: "RelayDefault".to_string(),
            data: rlinker_core::relay_signal::kv_protocol_payload(&key, protocol),
            ids: ids.clone(),
        };
        t.signal.config_sync184_forward(&info).await;
        let my_id = state.config.lock().unwrap().machine_id.clone();
        if ids.is_empty() || ids.iter().any(|x| x == &my_id) {
            *state.relay_default.lock().unwrap() = (key.clone(), protocol);
            // C# `RelayClientStore.SetDefault* + Confirm()`：写回 `client.json`（这里 rlinker-agent.config.json）
            let snap = {
                let mut c = state.config.lock().unwrap();
                c.relay_default_node_id = key;
                c.relay_default_protocol = protocol;
                c.clone()
            };
            if let Err(e) = save_agent_config(&snap) {
                log::warn!("写回默认中继节点到配置失败：{e}");
            }
        }
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/relay/update" {
        // C# `RelayApiController.Update` → `2140 UpdateForward`（`RelayServerNodeStoreInfo`，需 super）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let info = relay_node_from_json(&v);
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let result = t.signal.relay_update_forward(&info).await;
        let resp = serde_json::json!({"ok": true, "result": result});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/upgrade" {
        // C# `RelayApiController.Upgrade` → `2144 UpgradeForward`（`KeyValuePair<string,string>`(nodeId, version)）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let key = v
            .get("node_id")
            .or_else(|| v.get("Key"))
            .or_else(|| v.get("key"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let value = v
            .get("version")
            .or_else(|| v.get("Value"))
            .or_else(|| v.get("value"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let result = t.signal.relay_upgrade_forward(&key, &value).await;
        let resp = serde_json::json!({"ok": true, "result": result});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/exit" {
        // C# `RelayApiController.Exit` → `2142 ExitForward`（`nodeId`；节点收到 `2143 Exit` 会退出进程）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let node_id = match &v {
            serde_json::Value::String(s) => s.clone(),
            _ => v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let result = t.signal.relay_exit_forward(&node_id).await;
        let resp = serde_json::json!({"ok": true, "result": result});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/masters" {
        // C# `RelayApiController.Masters` → `2146 MastersForward`（`MastersRequestInfo` → `MastersResponseInfo`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::relay_signal::MastersRequestInfo {
            node_id: v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            page: v.get("page").and_then(|x| x.as_i64()).unwrap_or(1) as i32,
            size: v.get("size").and_then(|x| x.as_i64()).unwrap_or(15) as i32,
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let r = t.signal.relay_masters_forward(&info).await;
        let resp = serde_json::json!({
            "ok": true,
            "page": r.page,
            "size": r.size,
            "count": r.count,
            "list": r.list.iter().map(|m| serde_json::json!({
                "node_id": m.node_id,
                "addr": m.addr.as_ref().map(|e| format!("{}:{}", e.addr, e.port)).unwrap_or_default(),
            })).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/denys" {
        // C# `RelayApiController.Denys` → `2148 DenysForward`（`MasterDenyStoreRequestInfo` → `MasterDenyStoreResponseInfo`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::relay_signal::MasterDenyStoreRequestInfo {
            node_id: v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            page: v.get("page").and_then(|x| x.as_i64()).unwrap_or(1) as i32,
            size: v.get("size").and_then(|x| x.as_i64()).unwrap_or(15) as i32,
            str_: v
                .get("str")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let r = t.signal.relay_denys_forward(&info).await;
        let resp = serde_json::json!({
            "ok": true,
            "page": r.page,
            "size": r.size,
            "count": r.count,
            "list": r.list.iter().map(|d| serde_json::json!({
                "id": d.id,
                "ip": d.ip,
                "plus": d.plus,
                "str": d.str_,
                "remark": d.remark,
            })).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/denysadd" {
        // C# `RelayApiController.DenysAdd` → `2150 DenysAddForward`（`MasterDenyAddInfo` → `[1]`/`[0]`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::relay_signal::MasterDenyAddInfo {
            node_id: v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            id: v.get("id").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            str_: v
                .get("str")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            remark: v
                .get("remark")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let result = t.signal.relay_denys_add_forward(&info).await;
        let resp = serde_json::json!({"ok": true, "result": result});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/denysdel" {
        // C# `RelayApiController.DenysDel` → `2152 DenysDelForward`（`MasterDenyDelInfo` → `[1]`/`[0]`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::relay_signal::MasterDenyDelInfo {
            node_id: v
                .get("node_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            id: v.get("id").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let result = t.signal.relay_denys_del_forward(&info).await;
        let resp = serde_json::json!({"ok": true, "result": result});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/relay/handshake" {
        // 中继节点握手（C# `TransportRelay.SendMessage`）：`mode=ask|answer`；握手成功后按 mode 做一次回显：
        //   ask：写 payload → 读回同样字节；answer：读 n 字节 → 写回。用于端到端验证中继配对与透传。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}}}"#)).await,
        };
        let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("ask");
        let peer = v.get("peer").and_then(|x| x.as_str()).unwrap_or("");
        let flow = v.get("flow").and_then(|x| x.as_u64()).unwrap_or(0);
        let master = v.get("master").and_then(|x| x.as_str()).unwrap_or("");
        let node = v.get("node").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").and_then(|x| x.as_str()).unwrap_or("").as_bytes().to_vec();
        let Ok(addr) = node.parse::<std::net::SocketAddr>() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"node 不是合法 ip:port"}"#).await;
        };
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let mtype = if mode == "ask" { 0u8 } else { 1u8 };
        let msg = rlinker_core::relay_signal::RelayMessageInfo {
            mtype,
            flow_id: flow,
            from_id: my_id.clone(),
            to_id: peer.to_string(),
            master_id: master.to_string(),
        };
        // 握手 + 回显都放在带超时的任务里，避免 HTTP 处理被挂死
        let res = tokio::time::timeout(Duration::from_secs(12), async move {
            let mut sock = rlinker_rt::relay_node::relay_handshake(addr, &msg).await?;
            if mtype == 0 {
                sock.write_all(&payload)
                    .await
                    .map_err(|e| format!("写 payload 失败: {e}"))?;
                let mut back = vec![0u8; payload.len()];
                sock.read_exact(&mut back)
                    .await
                    .map_err(|e| format!("读回显失败: {e}"))?;
                Ok::<String, String>(String::from_utf8_lossy(&back).to_string())
            } else {
                let mut buf = vec![0u8; 64];
                let n = sock
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("读 payload 失败: {e}"))?;
                sock.write_all(&buf[..n])
                    .await
                    .map_err(|e| format!("写回显失败: {e}"))?;
                Ok::<String, String>(String::from_utf8_lossy(&buf[..n]).to_string())
            }
        })
        .await;
        let resp = match res {
            Ok(Ok(echo)) => serde_json::json!({"ok": true, "echo": echo}),
            Ok(Err(e)) => serde_json::json!({"ok": false, "error": e}),
            Err(_) => serde_json::json!({"ok": false, "error": "中继握手/回显超时（12s）"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/reverse/list" {
        // 本机穿透列表（C# `ReverseApiController.Get` 本机分支 → `ReverseClientStore.Get()`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let list = t.signal.reverse().get_all();
        let resp = serde_json::json!({
            "ok": true,
            "list": list.iter().map(reverse_info_json).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/reverse/add" {
        // 加一条穿透（C# `ReverseApiController.AddClient` 本机分支 → `ReverseClientTransfer.Add`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        match reverse_info_from_json(&v) {
            Ok(info) => {
                let id = info.id;
                t.signal.reverse().add(info);
                let resp = serde_json::json!({"ok": true, "id": id});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        }
    }
    if method == "POST" && path == "/api/reverse/remove" {
        // 删一条穿透（C# `ReverseApiController.RemoveClient` 本机分支 → `ReverseClientTransfer.Remove`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(-1) as i32;
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let removed = t.signal.reverse().remove(id);
        let resp = serde_json::json!({"ok": true, "removed": removed});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/reverse/start" {
        // 启动穿透（C# `ReverseApiController.Start` 本机分支 → `ReverseClientTransfer.Start(id)` → 2349 StartForward）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(-1) as i32;
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let rev = t.signal.reverse();
        rev.start(&t.signal.messenger(), id).await;
        let info = rev.get_all().into_iter().find(|c| c.id == id as i64);
        let resp = serde_json::json!({
            "ok": true,
            "info": info.as_ref().map(reverse_info_json),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/reverse/stop" {
        // 停止穿透（C# `ReverseApiController.Stop` 本机分支 → `ReverseClientTransfer.Stop(id)` → 2351 StopForward）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let id = v.get("id").and_then(|x| x.as_i64()).unwrap_or(-1) as i32;
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let rev = t.signal.reverse();
        rev.stop(&t.signal.messenger(), id).await;
        let info = rev.get_all().into_iter().find(|c| c.id == id as i64);
        let resp = serde_json::json!({
            "ok": true,
            "info": info.as_ref().map(reverse_info_json),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/reverse/test" {
        // 测试本机服务连通（C# `ReverseApiController.TestLocal` 本机分支 → `SubscribeTest`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let rev = t.signal.reverse();
        rev.test_local().await;
        let list = rev.get_all();
        let resp = serde_json::json!({
            "ok": true,
            "list": list.iter().map(reverse_info_json).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    // ---------------- 第 69 步：C# `SignInApiController` / `SignInClientTransfer` 的客户端侧 signin 消息 ----------------
    if method == "GET" && path == "/api/signin/info" {
        // C# `SignInApiController.Info`（`SignInClientState`）+ 本机配置
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let resp = {
            let cfg = state.config.lock().unwrap();
            serde_json::json!({
                "ok": true,
                "machine_id": cfg.machine_id,
                "machine_name": cfg.machine_name,
                "group_id": cfg.group_id,
                "version": rlinker_core::signin_signal::APP_VERSION,
                "connected": state.is_signal_connected(),
                "super": state.super_.load(std::sync::atomic::Ordering::Relaxed),
            })
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/list" {
        // C# `SignInApiController.List` → `signInClientTransfer.List(request)`（`1 List`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ids: Vec<String> = query_param(query, "ids")
            .map(|v| {
                v.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let req = rlinker_core::signin_signal::SignInListRequestInfo {
            page: query_param(query, "page")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
            size: query_param(query, "size")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            name: query_param(query, "name").unwrap_or_default(),
            ids,
            asc: query_param(query, "asc")
                .map(|v| matches!(v.as_str(), "1" | "true" | "True"))
                .unwrap_or(false),
            prop: query_param(query, "prop").unwrap_or_default(),
        };
        match t.signal.signin_list(&req).await {
            Some(r) => {
                let resp = serde_json::json!({
                    "ok": true,
                    "count": r.count,
                    "list": r.list.iter().map(signin_cache_json).collect::<Vec<_>>(),
                });
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"List 无响应"}"#)
                    .await
            }
        }
    }
    if method == "GET" && path == "/api/signin/ids" {
        // C# `SignInApiController.Ids`（`8 Ids`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let req = rlinker_core::signin_signal::SignInIdsRequestInfo {
            page: query_param(query, "page")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1),
            size: query_param(query, "size")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            name: query_param(query, "name").unwrap_or_default(),
        };
        match t.signal.signin_ids(&req).await {
            Some(r) => {
                let resp = serde_json::json!({
                    "ok": true,
                    "count": r.count,
                    "list": r.list.iter().map(|i| serde_json::json!({
                        "machine_id": i.machine_id,
                        "machine_name": i.machine_name,
                    })).collect::<Vec<_>>(),
                });
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"Ids 无响应"}"#)
                    .await
            }
        }
    }
    if method == "GET" && path == "/api/signin/names" {
        // C# `SignInApiController.Names`（`14 Names`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let list = t.signal.signin_names().await;
        let resp = serde_json::json!({
            "ok": true,
            "list": list.iter().map(|i| serde_json::json!({
                "machine_id": i.machine_id,
                "machine_name": i.machine_name,
                "online": i.online,
            })).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/userids" {
        // C# `SignInApiController.UserIds`（`20 UserIds`；非 super 服务端回空表）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let name = query_param(query, "name").unwrap_or_default();
        let list = t.signal.signin_user_ids(&name).await;
        let resp = serde_json::json!({
            "ok": true,
            "list": list.iter().map(|i| serde_json::json!({
                "machine_id": i.machine_id,
                "machine_name": i.machine_name,
                "user_id": i.user_id,
                "online": i.online,
            })).collect::<Vec<_>>(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/online" {
        // C# `SignInClientTransfer.GetOnline`（`11 Online`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let machine_id = query_param(query, "machine_id").unwrap_or_default();
        let online = t.signal.signin_online(&machine_id).await;
        let resp = serde_json::json!({"ok": true, "online": online});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/offlines" {
        // C# `SignInClientTransfer.GetOfflines`（`16 Offlines`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ids: Vec<String> = query_param(query, "ids")
            .map(|v| {
                v.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let offlines = t.signal.signin_offlines(&ids).await;
        let resp = serde_json::json!({"ok": true, "offlines": offlines});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/exists" {
        // 同组全部 MachineId（`9 Exists`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ids = t.signal.signin_exists().await;
        let resp = serde_json::json!({"ok": true, "list": ids});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/signin/newid" {
        // C# `SignInClientTransfer.GetNewId`（`12 NewId`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let id = t.signal.signin_new_id().await;
        let resp = serde_json::json!({"ok": true, "machine_id": id});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/signin/exp" {
        // C# `SignInClientTransfer.Exp`（`17 Exp`）：续期，回 `Hosts`（本项目恒空）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let hosts = t.signal.signin_exp().await;
        let resp = serde_json::json!({"ok": true, "hosts": hosts});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/signin/delete" {
        // C# `SignInApiController.Del`（`2 Delete`，SendOnly）：body `{"machine_id":"B"}` 或 `"B"`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let machine_id = match serde_json::from_str::<serde_json::Value>(body.as_str()) {
            Ok(serde_json::Value::String(s)) => s,
            Ok(v) => v
                .get("machine_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        if machine_id.trim().is_empty() {
            return respond_json(&mut stream, 400, r#"{"ok":false,"error":"缺少 machine_id"}"#)
                .await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        // 第 206 步：`2 Delete` 是 SendOnly —— 发送失败时原来也回 `ok:true`（前端提示「已发送删除请求」但根本没发）。
        if !t.signal.signin_delete(&machine_id).await {
            log::warn!(
                "/api/signin/delete 发送 2 Delete 失败（machine_id={machine_id}）：信令写通道不可用"
            );
            return respond_json(
                &mut stream,
                200,
                r#"{"ok":false,"error":"发送 2 Delete 失败（信令连接不可用）"}"#,
            )
            .await;
        }
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/signin/setgroups" {
        // 第 192 步：C# `SignInApiController.SetGroups`（`[Access(Group)]`）：
        // body = `SignInClientGroupInfo[]`（`[{Name,Id,Password}]`，也容忍单个对象）；
        // C# `SetGroups(null/空数组)` → 直接 return（不改配置）；否则整份换掉 → 生效组 = 第 0 个（C# `Group => Groups[0]`）；
        // C# 只 `config.Data.Update()`（落盘），**不** ReSignIn（源码里那一行是注释掉的）。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let first = match &v {
            serde_json::Value::Array(a) => a.first().cloned(),
            serde_json::Value::Object(_) => Some(v.clone()),
            _ => None,
        };
        let Some(first) = first else {
            // C#：空数组 → 什么都不做（返回 void）
            return respond_json(&mut stream, 200, r#"{"ok":true,"changed":false}"#).await;
        };
        let id = first
            .get("Id")
            .or_else(|| first.get("id"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let pwd = first
            .get("Password")
            .or_else(|| first.get("password"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        {
            let mut c = state.config.lock().unwrap();
            // 第 200 步：换组同样走按组存档（旧组 IP 入档 → 新组套用）
            let loaded = switch_group(&mut c, &id, &pwd);
            log::info!("SetGroups：group_id={id:?}，套用新组 IP 存档={loaded}");
        }
        sync_vnet_ip_from_config(&state);
        let saved = save_agent_config(&state.config.lock().unwrap().clone());
        let resp = match saved {
            Ok(_) => serde_json::json!({"ok": true, "changed": true}),
            Err(e) => serde_json::json!({"ok": false, "error": e}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/signin/setservers" {
        // 第 192 步：C# `SignInApiController.SetServers`（`[Access(Config)]`，返回 bool）：
        // body = `SignInClientServerInfo`（`Name/Host/Host1/Hosts/UserId/SuperKey/SuperPassword`）；
        // C# `SetServer(server)` → `Servers = [server]` + `Update()`（不 ReSignIn）。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let s = |k: &str| -> String {
            v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
        };
        let srv = AgentServerCfg {
            name: s("Name"),
            host: s("Host"),
            host1: s("Host1"),
            hosts: v
                .get("Hosts")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
            user_id: s("UserId"),
            super_key: s("SuperKey"),
            super_password: s("SuperPassword"),
        };
        {
            let mut c = state.config.lock().unwrap();
            // 扁平字段跟着改（我们的配置文件是扁平的，`Servers[0]` 与它双向同步）
            c.server_host = srv.host.clone();
            c.server_host1 = srv.host1.clone();
            c.server_hosts = srv.hosts.clone();
            c.userid = srv.user_id.clone();
            c.super_key = srv.super_key.clone();
            c.super_password = srv.super_password.clone();
            c.servers = vec![srv];
        }
        // ★ 先取快照再 match：否则 `state.config.lock()` 的临时 guard 会活到整个 match 结束、
        //   跨 `.await` → future 不是 Send（编译报 `future cannot be sent between threads safely`）
        let saved = {
            let cfg = state.config.lock().unwrap().clone();
            save_agent_config(&cfg)
        };
        match saved {
            Ok(_) => return respond_json(&mut stream, 200, "true").await,
            Err(e) => {
                let body = serde_json::json!({"ok": false, "error": e}).to_string();
                return respond_json(&mut stream, 200, &body).await;
            }
        }
    }
    if method == "POST" && path == "/api/signin/setorder" {
        // C# `SignInApiController.SetOrder`（`10 SetOrder`，SendOnly）：body `["B","A"]` 或 `{"ids":[...]}`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let arr = match &v {
            serde_json::Value::Array(a) => a.clone(),
            _ => v
                .get("ids")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default(),
        };
        let ids: Vec<String> = arr
            .iter()
            .map(|x| x.as_str().unwrap_or("").to_string())
            .filter(|x| !x.is_empty())
            .collect();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        t.signal.signin_set_order(&ids).await;
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/signin/setname" {
        // C# `SignInApiController.SetName`：自己 → 改本机名/头像并 `ReSignIn`；
        // 非自己 → SendOnly `4 SetNameForward`（服务端转发 `3 SetName` 给目标）。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::signin_signal::SignInConfigSetNameInfo {
            id: v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            name: v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            avatar: v.get("avatar").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        };
        let my_id = state.config.lock().unwrap().machine_id.clone();
        if info.id == my_id {
            // C# `SignInApiController.SetName` 自己分支：`SetName` + `SetAvatar` → `ReSignIn()`（第 104 步）
            // 第 204 步：C# `SignInClientStore.SetName/SetAvatar` 会 `config.Data.Update()` **落盘**；
            // 我们原来只改内存 → 重启 / 影子自升级 / 重置配置后名字丢回 hostname。
            let snapshot = {
                let mut c = state.config.lock().unwrap();
                c.machine_name = info.name.clone();
                c.avatar = info.avatar.clone();
                c.clone()
            };
            if let Err(e) = save_agent_config(&snapshot) {
                log::warn!("改名后写配置失败（重启会丢新名字）：{e}");
            }
            return match state.resign_in().await {
                Ok(machine_id) => {
                    let body = serde_json::json!({"ok": true, "machine_id": machine_id}).to_string();
                    respond_json(&mut stream, 200, &body).await
                }
                Err(e) => {
                    let body = serde_json::json!({"ok": false, "error": e}).to_string();
                    respond_json(&mut stream, 200, &body).await
                }
            };
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        t.signal.signin_set_name_forward(&info).await;
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/signin/checksuper" {
        // C# `SignInApiController.CheckSuper` → `signInClientTransfer.CheckSuper()`（`19 CheckSuper`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let (key, pwd) = {
            let cfg = state.config.lock().unwrap();
            (cfg.super_key.clone(), cfg.super_password.clone())
        };
        let is_super = t.signal.signin_check_super(&key, &pwd).await;
        let resp = serde_json::json!({"ok": true, "super": is_super});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/updater/secretkey" {
        // C# `UpdaterApiController.GetSecretKey` → `updaterClientStore.Info`（`UpdaterConfigClientInfo{Sync2Server}`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let resp = serde_json::json!({
            "ok": true,
            "sync2_server": state.updater.sync2_server(),
            "interval": state.updater.interval_seconds(),
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/setsync2server" {
        // C# `UpdaterApiController.SetSync2Server`：`updaterClientStore.SetSync2Server(bool.Parse(param.Content))`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let value = match &v {
            serde_json::Value::Bool(b) => Some(*b),
            _ => v
                .get("sync2_server")
                .and_then(|x| x.as_bool())
                .or_else(|| v.get("value").and_then(|x| x.as_bool())),
        };
        let Some(value) = value else {
            let resp = serde_json::json!({"ok": false, "error": "缺少 sync2_server（true/false）"});
            return respond_json(&mut stream, 400, &resp.to_string()).await;
        };
        state.updater.set_sync2_server(value);
        let resp = serde_json::json!({"ok": true, "sync2_server": state.updater.sync2_server()});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/setinterval" {
        // C# `UpdaterApiController.SetInterval`：`updaterCommonTransfer.SetInterval(int.Parse(param.Content))`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let sec = match &v {
            serde_json::Value::Number(n) => n.as_u64(),
            serde_json::Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => v
                .get("interval")
                .and_then(|x| x.as_u64())
                .or_else(|| v.get("interval_seconds").and_then(|x| x.as_u64())),
        };
        let Some(sec) = sec else {
            let resp = serde_json::json!({"ok": false, "error": "缺少 interval（秒，非负整数）"});
            return respond_json(&mut stream, 400, &resp.to_string()).await;
        };
        state.updater.set_interval(sec);
        let resp = serde_json::json!({"ok": true, "interval": state.updater.interval_seconds()});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/updater/server" {
        // C# `UpdaterApiController.GetServer` → SendReply 2617 `UpdateServer170`；失败回默认空 `UpdaterInfo170`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let info = t.signal.updater_update_server170().await.unwrap_or_default();
        let resp = serde_json::json!({"ok": true, "info": updater_info170_json(&info)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/updater/msg" {
        // C# `UpdaterApiController.GetMsg` → SendReply 2614 `Msg`；失败回默认空 `UpdaterInfo`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let info = t.signal.updater_msg().await.unwrap_or_default();
        let resp = serde_json::json!({"ok": true, "info": updater_info_json(&info)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/confirmserver" {
        // C# `UpdaterApiController.ConfirmServer` → SendOnly 2608 `ConfirmServer{Version = content}`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let version = match &v {
            serde_json::Value::String(s) => s.clone(),
            _ => v
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let sent = t.signal.updater_confirm_server(&version).await;
        let resp = serde_json::json!({"ok": sent, "version": version});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/exitserver" {
        // C# `UpdaterApiController.ExitServer` → SendOnly 2609 `ExitServer{Version = ""}`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let sent = t.signal.updater_exit_server().await;
        let resp = serde_json::json!({"ok": sent});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/updater/current" {
        // C# `UpdaterApiController.GetCurrent`：`updateInfos[自己的 id]`，没有 → `new UpdaterInfo170{}`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let info = state.updater.get_current().unwrap_or_default();
        let resp = serde_json::json!({"ok": true, "info": updater_info170_json(&info)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/updater/list" {
        // C# `UpdaterApiController.Get`：`Version.Eq(hashCode)` 不相等才回 `List`（相等只回 `HashCode`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let hash_code = query_param(query, "hash_code")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let version = state.updater.version();
        let resp = if version != hash_code {
            let map = state.updater.get();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let list: Vec<serde_json::Value> =
                keys.iter().map(|k| updater_info170_json(&map[*k])).collect();
            serde_json::json!({"ok": true, "hash_code": version, "list": list})
        } else {
            serde_json::json!({"ok": true, "hash_code": version})
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/confirm" {
        // C# `UpdaterApiController.Confirm`：不是本机（或 All/GroupAll）→ SendReply 2603，须回 `[1]`；
        // 是本机（或 All/GroupAll）→ 本地 `Confirm(Version)`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let confirm = updater_confirm_from_json(&v);
        let my_id = state.updater.my_id();
        let is_me = confirm.machine_id.as_deref() == Some(my_id.as_str());
        if confirm.all || confirm.group_all || !is_me {
            let Some(t) = state.get_transfer() else {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
            };
            if !t.signal.updater_confirm_forward(&confirm).await {
                let resp = serde_json::json!({"ok": false, "error": "2603 确认转发失败（对端不在线或未返回 [1]）"});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
        if is_me || confirm.all || confirm.group_all {
            let ver = confirm.version.clone().unwrap_or_default();
            log::info!("updater Confirm（本地）：version={ver:?}");
            state.updater.confirm(&ver);
        }
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/updater/exit" {
        // C# `UpdaterApiController.Exit`：content 空 或 == 自己 → `Helper.AppExit(1)`；否则 SendOnly 2605
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let mid = updater_content_from_json(&v).trim().to_string();
        let my_id = state.updater.my_id();
        if mid.is_empty() || mid == my_id {
            log::warn!("updater Exit：本机重启（C# `Helper.AppExit(1)`）");
            // 先把响应发出去（C# 是 `Environment.Exit` 直接退），再退出进程
            let r = respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                std::process::exit(1);
            });
            return r;
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let sent = t.signal.updater_exit_forward(&mid).await;
        let resp = serde_json::json!({"ok": sent, "machine_id": mid});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/subscribe" {
        // C# `UpdaterApiController.Subscribe`：本地 `updaterTransfer.Subscribe()`（无参）+ SendOnly 2611
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        state.updater.subscribe_self();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let sent = t.signal.updater_subscribe_forward().await;
        let resp = serde_json::json!({"ok": sent});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/updater/check" {
        // C# `UpdaterApiController.Check`：content != 自己（含空）→ SendOnly 2613（空载荷 = EmptyArray）；
        // content 空 或 == 自己 → 本地 `updaterTransfer.Check()`
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &resp.to_string()).await;
            }
        };
        let mid = updater_content_from_json(&v).trim().to_string();
        let my_id = state.updater.my_id();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let mut forwarded = false;
        if mid != my_id {
            forwarded = t.signal.updater_check_forward(&mid).await;
        }
        let local = mid.is_empty() || mid == my_id;
        if local {
            state.updater.check(&t.signal);
        }
        let resp = serde_json::json!({"ok": true, "forwarded": forwarded, "local": local});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tuntap/subscribeping" {
        // C# `TuntapApiController.SubscribePing` → `TuntapPingTransfer.SubscribePing()`：
        // 网卡 Running && 距上次 > 3000ms && 没在跑 → ping 一次各端
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let running = { state.vnet.lock().unwrap().device.is_some() };
        if !running {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"虚拟网卡未运行（先 POST /api/vnet/device）"}"#).await;
        }
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ran = subscribe_ping(&state, &my_id).await;
        let delays = state.vnet.lock().unwrap().delays.clone();
        let resp = serde_json::json!({"ok": true, "ran": ran, "delays": delays});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tuntap/forwardtest" {
        // C# `TuntapApiController.SubscribeForwardTest`：目标是自己就本地跑测试，否则经 2215 转给对端
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let mut wrap = forward_test_wrap_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        if wrap.machine_id == my_id || wrap.machine_id.is_empty() {
            run_forward_test(&mut wrap).await;
        } else {
            let Some(t) = state.get_transfer() else {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
            };
            // C#：只有响应 `OK` 且载荷非空才采用对端回的结果，否则原样返回（哪怕 `Error` 全空）
            match t.signal.tuntap_forward_test(&wrap).await {
                Some(got) => wrap = got,
                None => log::debug!(
                    "SubscribeForwardTest：对端 {} 未返回结果（沿用原始 Wrap）",
                    wrap.machine_id
                ),
            }
        }
        let resp = serde_json::json!({"ok": true, "result": forward_test_wrap_json(&wrap)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tuntap/setid" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let peer = v.get("peer").and_then(|x| x.as_str()).unwrap_or("");
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
        let Some(guid) = rlinker_core::tuntap_signal::guid_from_str(id) else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"id 不是合法 Guid"}"#).await;
        };
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = t.signal.tuntap_set_id(peer, &guid).await;
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && (path == "/api/tuntap/run" || path == "/api/tuntap/stop") {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let peer = v.get("peer").and_then(|x| x.as_str()).unwrap_or("");
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = if path.ends_with("run") {
            t.signal.tuntap_run(peer).await
        } else {
            t.signal.tuntap_stop(peer).await
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tuntap/update" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => return respond_json(&mut stream, 400, &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#)).await,
        };
        let peer = v.get("peer").and_then(|x| x.as_str()).unwrap_or("");
        if peer.is_empty() {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"缺少 peer"}"#).await;
        }
        // 组装要下发的 `TuntapInfo`（只填本项目维护的字段：虚拟 IP / 前缀 / LAN）
        let mut info = rlinker_core::tuntap_signal::TuntapInfo {
            machine_id: peer.to_string(),
            ..Default::default()
        };
        if let Some(vip) = v.get("vip").and_then(|x| x.as_str()) {
            match vip.trim().parse::<Ipv4Addr>() {
                Ok(v4) => info.ip = Some(v4.octets()),
                Err(_) => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"vip 不是合法 IPv4"}"#).await
                }
            }
        }
        if let Some(p) = v.get("prefix").and_then(|x| x.as_u64()) {
            if p > 32 {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"prefix 超过 32"}"#).await;
            }
            info.prefix_length = p as u8;
        }
        if let Some(lans) = v.get("lans").and_then(|x| x.as_array()) {
            for it in lans {
                let cidr = it.as_str().unwrap_or("");
                let Some((net, prefix)) = parse_cidr(cidr) else {
                    return respond_json(&mut stream, 200, &format!(r#"{{"ok":false,"error":"lans cidr 非法: {cidr}"}}"#)).await;
                };
                info.lans.push(rlinker_core::tuntap_signal::LanInfo {
                    ip: Some(net.octets()),
                    prefix_length: prefix,
                    ..Default::default()
                });
            }
        }
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let ok = t.signal.tuntap_update(&info).await;
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/vnet/device" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        // 允许在启动设备时一并配置 vip / peers / routes
        let apply_err = {
            let mut vn = state.vnet.lock().unwrap();
            apply_vnet_body(&mut vn, &v).err()
        };
        if let Some(e) = apply_err {
            let resp = serde_json::json!({"ok": false, "error": e});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        // 用 C# 的 ParseIPs + AddRoute 规则从 `lans` 派生路由并刷新 CIDR 表
        {
            let my_id = state.config.lock().unwrap().machine_id.clone();
            let mut vn = state.vnet.lock().unwrap();
            derive_lan_routes(&mut vn, &my_id);
        }
        let kind = v
            .get("kind")
            .and_then(|x| x.as_str())
            .unwrap_or("os")
            .to_string();
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or("rlinker")
            .to_string();
        let auto_config = v
            .get("auto_config")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        match start_vnet_device(&state, &kind, &name, auto_config).await {
            Ok(info) => {
                let resp = serde_json::json!({"ok": true, "device": info});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
    }
    if method == "POST" && path == "/api/vnet/device/close" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let closed = stop_vnet_device(&state);
        let resp = serde_json::json!({"ok": true, "closed": closed});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/vnet/dev/os-inject" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let (dev, my_vip) = {
            let vn = state.vnet.lock().unwrap();
            (vn.device.clone(), vn.my_vip)
        };
        let Some(dev) = dev else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"未启动虚拟网卡，请先 POST /api/vnet/device"}"#).await;
        };
        let Some(lb) = dev.as_loopback() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"当前虚拟网卡不是 loopback，无法注入"}"#).await;
        };
        let src_s = v.get("src").and_then(|x| x.as_str()).unwrap_or("");
        let src: Ipv4Addr = if !src_s.is_empty() {
            match src_s.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    let resp = serde_json::json!({"ok": false, "error": format!("src 不是合法 IPv4: {src_s}")});
                    return respond_json(&mut stream, 200, &resp.to_string()).await;
                }
            }
        } else {
            match my_vip {
                Some(IpAddr::V4(ip)) => ip,
                _ => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"未设置 IPv4 vip，且请求未提供 src"}"#).await;
                }
            }
        };
        let dst_s = v.get("dst").and_then(|x| x.as_str()).unwrap_or("");
        let Ok(dst) = dst_s.parse::<Ipv4Addr>() else {
            let resp = serde_json::json!({"ok": false, "error": format!("dst 不是合法 IPv4: {dst_s}")});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        };
        let payload_bytes: Vec<u8> = if let Some(hex) = v.get("payload_hex").and_then(|x| x.as_str()) {
            match from_hex(hex) {
                Some(b) => b,
                None => {
                    let resp = serde_json::json!({"ok": false, "error": "payload_hex 不是合法十六进制"});
                    return respond_json(&mut stream, 200, &resp.to_string()).await;
                }
            }
        } else {
            v.get("payload")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .as_bytes()
                .to_vec()
        };
        // IP 协议号：不指定则用 253（实验）；ICMP 用 1、UDP 用 17
        let proto = v.get("protocol").and_then(|x| x.as_u64()).unwrap_or(253);
        let proto = u8::try_from(proto).unwrap_or(253);
        let pkt = vnet::build_ipv4_proto(src, dst, proto, &payload_bytes);
        match lb.os_inject(pkt) {
            Ok(()) => {
                let resp = serde_json::json!({
                    "ok": true,
                    "src": src.to_string(),
                    "dst": dst.to_string(),
                    "bytes": vnet::IPV4_MIN_HEADER + payload_bytes.len(),
                });
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
            Err(e) => {
                let resp = serde_json::json!({"ok": false, "error": format!("注入失败: {e}")});
                return respond_json(&mut stream, 200, &resp.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/vnet/dev/out" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let dev = {
            let vn = state.vnet.lock().unwrap();
            vn.device.clone()
        };
        let Some(dev) = dev else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"未启动虚拟网卡"}"#).await;
        };
        let Some(lb) = dev.as_loopback() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"当前虚拟网卡不是 loopback"}"#).await;
        };
        let items: Vec<serde_json::Value> = lb
            .os_drain()
            .iter()
            .map(|p| {
                serde_json::json!({
                    "src": vnet::ipv4_src(p).map(|i| i.to_string()),
                    "dst": vnet::ipv4_dest(p).map(|i| i.to_string()),
                    "ttl": vnet::ipv4_ttl(p),
                    "payload_hex": vnet::ipv4_payload(p).map(to_hex).unwrap_or_default(),
                })
            })
            .collect();
        let resp = serde_json::json!({"ok": true, "packets": items});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/vnet/inject" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let dst_str = v.get("dst").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").and_then(|x| x.as_str()).unwrap_or("");
        let Ok(dst_ip) = dst_str.parse::<std::net::IpAddr>() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"invalid dst"}"#).await;
        };
        let (my_vip, peer) = {
            let vn = state.vnet.lock().unwrap();
            let peer = match dst_ip {
                IpAddr::V4(v4) => resolve_peer(&vn, v4),
                _ => None,
            };
            (vn.my_vip, peer)
        };
        let Some(std::net::IpAddr::V4(src_v4)) = my_vip else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"my vip not set (IPv4 required)"}"#).await;
        };
        let std::net::IpAddr::V4(dst_v4) = dst_ip else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"dst must be IPv4"}"#).await;
        };
        let Some(peer) = peer else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no peer route for dst"}"#).await;
        };
        if !state.tuntap.has_peer(&peer) {
            // C# `TuntapProxy.ConnectTunnel(ip)`：按需建 `tuntap` 通道
            if let Err(e) = state
                .ensure_channel(&peer, rlinker_rt::transfer::CHANNEL_TUNTAP)
                .await
            {
                let msg = serde_json::json!({ "ok": false, "error": format!("no tunnel to peer: {e}") });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
        let pkt = vnet::build_ipv4(src_v4, dst_v4, payload.as_bytes());
        let sent = state.tuntap.send_to(&peer, pkt).await;
        let resp = serde_json::json!({ "ok": sent, "dst": dst_str, "peer": peer });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/vnet/rx" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let rx = {
            let mut vn = state.vnet.lock().unwrap();
            if query.contains("clear=1") {
                std::mem::take(&mut vn.rx)
            } else {
                vn.rx.clone()
            }
        };
        let resp = serde_json::json!({ "ok": true, "rx": rx });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    if method == "GET" && path == "/api/portmap" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let resp = portmap_snapshot(&state);
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/portmap" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let action = v.get("action").and_then(|x| x.as_str()).unwrap_or("discover");
        let resp = portmap_action(&state, action, &v).await;
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/tunnel/*（C# `TunnelApiController`：9 条 `*Forward` 的发起侧 + 对端机 ID 为空/自己时走本机）----
    if method == "GET" && path == "/api/tunnel/mapping" {
        // C# `TunnelApiController.GetMapping`（`2020 UpnpGetForward` / 本机 `PortMappingUtility.GetRemote()`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let list = if target.is_empty() || target == my_id {
            let dev = crate::tunnel_direct::from_core_mappings(&state.portmap.lock().unwrap().mappings);
            let raw = state.tunnel_direct.lock().unwrap().request(
                rlinker_core::messenger::tunnel_messenger_ids::UPNP_GET,
                &[],
                &my_id,
                &dev,
            );
            raw.map(|p| crate::tunnel_direct::parse_port_mappings_payload(&p))
                .unwrap_or_default()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_upnp_get_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let items: Vec<serde_json::Value> = list
            .iter()
            .map(crate::tunnel_direct::port_mapping_json)
            .collect();
        let resp = serde_json::json!({"ok": true, "list": items});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/tunnel/mappinglocal" {
        // C# `TunnelApiController.GetMappingLocal`（`2022 UpnpGetLocalForward` / 本机 `GetMappingLocal()`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let list = if target.is_empty() || target == my_id {
            let raw = state.tunnel_direct.lock().unwrap().request(
                rlinker_core::messenger::tunnel_messenger_ids::UPNP_GET_LOCAL,
                &[],
                &my_id,
                &[],
            );
            raw.map(|p| crate::tunnel_direct::parse_port_mappings_payload(&p))
                .unwrap_or_default()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_upnp_get_local_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let items: Vec<serde_json::Value> = list
            .iter()
            .map(crate::tunnel_direct::port_mapping_json)
            .collect();
        let resp = serde_json::json!({"ok": true, "list": items});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/addmapping" {
        // C# `TunnelApiController.AddMapping`（`2024 UpnpAddForward` / 本机 `AddMapping`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let pm = crate::tunnel_direct::port_mapping_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            let payload = rlinker_core::tunnel_signal::kvp_port_mapping_payload(&my_id, &pm);
            let msg = state
                .tunnel_direct
                .lock()
                .unwrap()
                .notify(rlinker_core::messenger::tunnel_messenger_ids::UPNP_ADD, &payload);
            log::info!("Tunnel UpnpAdd（本机）：{msg}");
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_upnp_add_forward(&target, &pm).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/delmapping" {
        // C# `TunnelApiController.DelMapping`（`2026 UpnpDelForward` / 本机 `DelMapping`）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let port = v.get("public_port").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        let proto = v.get("protocol_type").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            let payload = rlinker_core::tunnel_signal::kvp_port_del_payload(&my_id, port, proto);
            let msg = state
                .tunnel_direct
                .lock()
                .unwrap()
                .notify(rlinker_core::messenger::tunnel_messenger_ids::UPNP_DEL, &payload);
            log::info!("Tunnel UpnpDel（本机）：{msg}");
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_upnp_del_forward(&target, port, proto).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    // 断开一条隧道（C# 「与[x]的链接」窗口的删除按钮：关掉连接 → 列表消失）
    if method == "POST" && path == "/api/tunnel/remove" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let peer = v
            .get("peer")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let txn = v
            .get("transaction_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if peer.is_empty() {
            return respond_json(
                &mut stream,
                400,
                r#"{"ok":false,"error":"peer 为空（要断开的对端机 ID）"}"#,
            )
            .await;
        }
        let mut closed = 0usize;
        // 1) 置 TunnelConn.closed 标志（收发任务会自行退出）+ 从三张通道表里摘掉
        for m in [
            &state.tuntap_tunnels,
            &state.forward_tunnels,
            &state.socks5_tunnels,
        ] {
            let mut g = m.lock().unwrap();
            if let Some(c) = g.get(&peer) {
                c.close();
                closed += 1;
            }
            g.remove(&peer);
        }
        // 2) connections 列表里对应条目标记关闭（`/api/status` 下次自动过滤）
        {
            let g = state.connections.lock().unwrap();
            for c in g.iter() {
                if c.peer == peer && (txn.is_empty() || c.transaction_id == txn) {
                    if let Some(f) = &c.closed {
                        f.store(true, Ordering::Relaxed);
                        closed += 1;
                    }
                }
            }
        }
        log::info!("断开隧道：对端 {peer}（事务 {}），关闭 {closed} 条", if txn.is_empty() { "全部" } else { &txn });
        let resp = serde_json::json!({"ok": true, "closed": closed});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/refresh" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `TunnelNetworkTransfer.Refresh()` = `RefreshNet()` + `RefreshRouteLevel()` + `tunnelTransfer.Refresh()`：
        // - `RefreshRouteLevel()` / `tunnelTransfer.Refresh()`（第 97 步）：已登录就走 `Transfer::refresh()`
        //   （算 `RouteLevel`/`RouteIPs`/`LocalIPs` + UPnP `SetMap`）；还没有 `Transfer` 时退化成只探测路由层级；
        // - `RefreshNet()`（`GetIsp`/`GetPosition`/`GetNat` + `UploadNet`）由 `rt::net_info::spawn_refresh_net`
        //   的后台循环负责（10s 重试直到三路都成功）→ 这里只回它当前的快照。
        let share = state.tunnel_direct.lock().unwrap().share.clone();
        match state.get_transfer() {
            Some(t) => t.refresh().await,
            None => {
                let host = state.config.lock().unwrap().server_host.clone();
                let (level, ips) = rlinker_rt::route_level::get_route_level(&host).await;
                let mut sh = share.lock().unwrap();
                sh.route_level = level;
                sh.route_ips = ips;
            }
        }
        let (level, ips) = {
            let sh = share.lock().unwrap();
            (sh.route_level, sh.route_ips.clone())
        };
        let net_arc = state.tunnel_direct.lock().unwrap().net.clone();
        let net = net_arc.lock().unwrap().clone();
        let list: Vec<String> = ips
            .iter()
            .map(|ip| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]))
            .collect();
        let resp = serde_json::json!({
            "ok": true,
            "route_level": level,
            "route_ips": list,
            "net": {
                "city": net.city,
                "country_code": net.country_code,
                "lat": net.lat,
                "lon": net.lon,
                "isp": net.isp,
                "nat": net.nat,
            },
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/setroutelevel" {
        // C# `TunnelApiController.SetRouteLevel`（`2012 RouteLevelForward`，SendOnly；目标是自己时本地应用）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let info = crate::tunnel_direct::set_route_level_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        if info.machine_id == my_id {
            let msg = state.tunnel_direct.lock().unwrap().notify(
                rlinker_core::messenger::tunnel_messenger_ids::ROUTE_LEVEL,
                &info.serialize(),
            );
            log::info!("Tunnel RouteLevel（本机）：{msg}");
            // C# `TunnelApiController.SetRouteLevel` 自己分支末尾：`tunnelNetworkTransfer.Refresh()`
            if let Some(t) = state.get_transfer() {
                tokio::spawn(async move { t.refresh().await; });
            }
        } else {
            match state.get_transfer() {
                Some(t) => {
                    t.signal.send_route_level_forward(&info).await;
                }
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        }
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "GET" && path == "/api/tunnel/transports" {
        // C# `TunnelApiController.GetTransports`（`2016 TransportGetForward`；本机取 `snltty` 表）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let items = if target.is_empty() || target == my_id {
            state
                .tunnel_direct
                .lock()
                .unwrap()
                .get_tunnel_transports(crate::tunnel_direct::GLOBAL_STRING)
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_transport_get_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let list: Vec<serde_json::Value> = items
            .iter()
            .map(crate::tunnel_direct::transport_item_json)
            .collect();
        let resp = serde_json::json!({"ok": true, "list": list});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/settransports" {
        // C# `TunnelApiController.SetTransports`（`2018 TransportSetForward`；目标是自己/空 → 写本机 `snltty` 表）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let info = crate::tunnel_direct::transport_item_set_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if info.machine_id.is_empty() || info.machine_id == my_id {
            if !info.data.is_empty() {
                state.tunnel_direct.lock().unwrap().transports.insert(
                    crate::tunnel_direct::GLOBAL_STRING.to_string(),
                    info.data.clone(),
                );
            }
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_transport_set_forward(&info).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/tunnel/network" {
        // C# `TunnelApiController.GetNetwork`（`2014 NetworkForward`；目标是自己时本机算）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let net = if target == my_id {
            let raw = state.tunnel_direct.lock().unwrap().request(
                rlinker_core::messenger::tunnel_messenger_ids::NETWORK,
                &[],
                &my_id,
                &[],
            );
            raw.and_then(|p| rlinker_core::tunnel_signal::TunnelLocalNetworkInfo::deserialize(&p).ok().flatten())
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_network_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let resp = match &net {
            Some(n) => serde_json::json!({"ok": true, "network": crate::tunnel_direct::network_json(n)}),
            None => serde_json::json!({"ok": false, "error": "对端未返回网络信息"}),
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/tunnel/bindips" {
        // C# `TunnelApiController.BindIPs`（`2027 BindIpsForward`；目标是自己/空 → 本机 IPv4）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ips: Vec<String> = if target.is_empty() || target == my_id {
            rlinker_rt::net::local_ipv4s()
                .into_iter()
                .map(|i| i.to_string())
                .collect()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.tunnel_bind_ips_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let resp = serde_json::json!({"ok": true, "list": ips});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/tunnel/operating" {
        // 第 192 步：C# `TunnelApiController.Operating`（无 `[Access]`，只过全局 Web+Api）。
        // `param.Content` 是上次拿到的 `HashCode`（纯数字文本；也兼容 JSON 数字）：
        // 版本相等 → 只回 `HashCode`；不等 → 回 `{List, HashCode}`。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let hash: u64 = body.trim().trim_matches('"').parse().unwrap_or(0);
        let (list, version) = match state.get_transfer() {
            Some(t) => t.operating.snapshot(),
            None => (std::collections::HashMap::new(), 0u64),
        };
        // C# `OperatingVersion.Eq(hashCode, out version)`：相等 → `List` 保持 null（C# 序列化会把 null 属性写出来）
        let resp = if hash == version {
            serde_json::json!({ "List": serde_json::Value::Null, "HashCode": version }).to_string()
        } else {
            serde_json::json!({ "List": list, "HashCode": version }).to_string()
        };
        return respond_json(&mut stream, 200, &resp).await;
    }

    // ---- /api/sync/*（C# `SyncApiController`：`SyncTreansfer.GetNames/Sync`）----
    if method == "GET" && path == "/api/sync/names" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // 已注册的 `ISync`（第 177 步：C# `SyncTreansfer.GetNames()` 列出的 9 个，见 `core::sync_signal::SYNC_NAMES`）
        let resp = serde_json::json!({
            "ok": true,
            "list": rlinker_core::sync_signal::SYNC_NAMES,
        });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/sync/sync" {
        // C# `SyncApiController.Sync`：body `{"Names":["TunnelTransports"],"Ids":[]}`
        // → 对每个名字取本机数据 → `2510 Sync184Forward`（SendOnly）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let names: Vec<String> = v
            .get("Names")
            .or_else(|| v.get("names"))
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let ids: Vec<String> = v
            .get("Ids")
            .or_else(|| v.get("ids"))
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let Some(t) = state.get_transfer() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#).await;
        };
        let mut sent = Vec::new();
        for name in &names {
            let Some(data) = sync_data_of(&state, name) else {
                log::warn!("配置同步 Sync：忽略未注册的同步项 {name}");
                continue;
            };
            let info = rlinker_core::sync_signal::SyncInfo {
                name: name.clone(),
                data,
                ids: ids.clone(),
            };
            if t.signal.config_sync184_forward(&info).await {
                sent.push(name.clone());
            } else {
                log::warn!("配置同步 Sync：{name} 发送失败（未连接信令？）");
            }
        }
        let resp = serde_json::json!({"ok": true, "sent": sent});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/mesh/*（第 163 步：C# `MeshApiController` 的 GetNodes / DelNodes / Connect）----
    if (method == "GET" || method == "POST") && path == "/api/mesh/nodes" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `GetNodes(param.Content)`：`param.Content` = 目标机 ID（问谁要节点历史）
        // （GET 用 `?machine_id=&node_id=`，POST 收 `{"MachineId":..,"NodeId":..}` 或裸机 ID 文本）
        let (target, node_id) = if method == "GET" {
            (
                query_param(query, "machine_id").unwrap_or_default(),
                query_param(query, "node_id").unwrap_or_default(),
            )
        } else {
            let raw = body.trim();
            if raw.starts_with('{') {
                let v: serde_json::Value =
                    serde_json::from_str(raw).unwrap_or(serde_json::Value::Null);
                (
                    v.get("MachineId")
                        .or_else(|| v.get("machine_id"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    v.get("NodeId")
                        .or_else(|| v.get("node_id"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                )
            } else {
                (raw.trim_matches('"').to_string(), String::new())
            }
        };
        let my_id = state.config.lock().unwrap().machine_id.clone();
        // C# `meshStore.MeshHistory.History`
        let history = state.mesh_history.lock().unwrap().clone();
        // C# `GetRemoteNodes(machineId)`：`3108 NodesForward` → 对端回它的 `MeshHistory.History`
        let remote: Vec<String> = if target.is_empty() || target == my_id {
            history.clone()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.mesh_nodes_forward(&target).await,
                // 未登录信令：拿不到远端历史 → 交集为空（C# 传输出错也是回 `[]`）
                None => Vec::new(),
            }
        };
        // C# `signInClientTransfer.GetOfflines(History)`
        let offlines: Vec<String> = match state.get_transfer() {
            Some(t) => t.signal.signin_offlines(&history).await,
            None => Vec::new(),
        };
        // C#：`History.Intersect(remoteNodes).Except(offlines)`（Intersect 保留第一序列顺序并去重）
        let mut nodes: Vec<String> = Vec::new();
        for h in &history {
            if remote.iter().any(|r| r == h)
                && !offlines.iter().any(|o| o == h)
                && !nodes.iter().any(|n| n == h)
            {
                nodes.push(h.clone());
            }
        }
        // C# `Join(tunnelDecenter.Config, n => n, tc => tc.MachineId, ...)`（内连接，未同步到的会丢）
        let list: Vec<rlinker_core::mesh_signal::MeshNodeInfo> = {
            let g = state.tunnel_direct.lock().unwrap();
            nodes
                .iter()
                .filter_map(|n| {
                    g.peer_mesh.get(n).map(|m| rlinker_core::mesh_signal::MeshNodeInfo {
                        node_id: n.clone(),
                        node_name: m.machine_name.clone(),
                        enabled: m.enabled,
                        bandwidth: m.bandwidth,
                    })
                })
                .collect()
        };
        let ordered = rlinker_core::mesh_signal::mesh_nodes_order(list, &node_id);
        let json: Vec<serde_json::Value> = ordered
            .iter()
            .map(rlinker_core::mesh_signal::mesh_node_info_json)
            .collect();
        return respond_json(&mut stream, 200, &serde_json::Value::Array(json).to_string()).await;
    }
    if method == "POST" && path == "/api/mesh/del" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `DelNodes(param)`：`meshHistoryTransfer.RemoveNodes(param.Content.DeJson<List<string>>())`
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let ids: Vec<String> = v
            .as_array()
            .or_else(|| {
                v.get("list")
                    .or_else(|| v.get("List"))
                    .and_then(|x| x.as_array())
            })
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let removed = {
            let mut h = state.mesh_history.lock().unwrap();
            let before = h.len();
            h.retain(|x| !ids.iter().any(|i| i == x));
            before - h.len()
        };
        if removed > 0 {
            flush_subsystems(&state);
        }
        log::info!("mesh DelNodes：删除 {removed} 条历史（请求 {} 个）", ids.len());
        // C# 恒 `return true`
        return respond_json(&mut stream, 200, "true").await;
    }
    if method == "POST" && path == "/api/mesh/connect" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let info = rlinker_core::mesh_signal::MeshConnectInfo::from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        // C# `MeshApiController.Connect`：
        //   `info.Configures["flag"]="mesh"; info.Configures["mesh"]=new MeshInfo{NodeId}.ToJson();`
        //   `_ = tunnelTransfer.ConnectAsync(ToMachineId, TransactionId, Configures, tunnelTypes:[TunnelType.Mesh]);`
        //   → `TransportMesh.ConnectAsync`：`nodes = meshNodeTransfer.GetNodeIds(Remote, info.NodeId)`
        let Some(t) = state.get_transfer() else {
            return respond_json(
                &mut stream,
                503,
                r#"{"ok":false,"error":"not connected to server"}"#,
            )
            .await;
        };
        if info.to_machine_id.is_empty() {
            return respond_json(
                &mut stream,
                400,
                r#"{"ok":false,"error":"ToMachineId is empty"}"#,
            )
            .await;
        }
        // `GetNodeIds(remote, nodeId)` = `GetNodes(remote, nodeId).Where(Enabled).Select(NodeId)`
        // （与 `/api/mesh/nodes` 同一条链路）
        let history = state.mesh_history.lock().unwrap().clone();
        let remote = t.signal.mesh_nodes_forward(&info.to_machine_id).await;
        let offlines = t.signal.signin_offlines(&history).await;
        let mut candidates: Vec<String> = Vec::new();
        for h in &history {
            if remote.iter().any(|r| r == h)
                && !offlines.iter().any(|o| o == h)
                && !candidates.iter().any(|n| n == h)
            {
                candidates.push(h.clone());
            }
        }
        let nodes: Vec<String> = {
            let g = state.tunnel_direct.lock().unwrap();
            candidates
                .into_iter()
                .filter(|n| g.peer_mesh.get(n).map(|m| m.enabled).unwrap_or(false))
                .collect()
        };
        if nodes.is_empty() {
            log::warn!(
                "mesh Connect：找不到可用的中间节点（to={} txn={} 历史 {} 个、远端回 {} 个、离线 {} 个）",
                info.to_machine_id,
                info.transaction_id,
                history.len(),
                remote.len(),
                offlines.len()
            );
            return respond_json(
                &mut stream,
                200,
                r#"{"ok":false,"error":"no enabled mesh node"}"#,
            )
            .await;
        }
        // C# `TransportMesh.ConnectAsync`：**fire and forget**，立刻回 `true`
        let key = info.mesh_key(&my_id);
        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        state.mesh_waiting.lock().unwrap().insert(key.clone(), tx);
        let st = state.clone();
        let info2 = info.clone();
        let key2 = key.clone();
        tokio::spawn(async move {
            let mut rx = rx;
            for node in nodes {
                // `info.NodeId = node; Configure["mesh"] = info.ToJson(); Configure["flag"] = "mesh";`
                let mut tag = rlinker_core::mesh_signal::MeshInfo {
                    node_id: node.clone(),
                    key: key2.clone(),
                    t_id: info2.transaction_id.clone(),
                };
                let cfg = vec![
                    ("flag".to_string(), "mesh".to_string()),
                    ("mesh".to_string(), tag.to_json()),
                ];
                // `tunnelTransfer.ConnectAsync(node, "mesh", configures, tunnelTypes:[P2P])`
                let Some((mut conn, conn_rx)) = t
                    .connect_p2p_with_configure(&node, "mesh", &cfg)
                    .await
                else {
                    log::warn!("mesh Connect：连中间节点 {node} 失败，试下一个");
                    continue;
                };
                // C# 四行改写：`RemoteMachineId/RemoteMachineName/TransactionId/TransportName` + `Type = Mesh`
                conn.remote_machine_id = info2.to_machine_id.clone();
                conn.transaction_id = info2.transaction_id.clone();
                conn.transport_name = "Mesh".to_string();
                conn.type_ = rlinker_core::tunnel_signal::TUNNEL_TYPE_MESH;
                // `SendConnectBegin(tunnelTransportInfo)`：`TransportName="Mesh"` / `TransportType=All`
                // （注：本项目 `model::TunnelProtocolType` 只有 Tcp/Udp → 线上 transport_type 为 1/2，不是 255）
                let mut begin = rlinker_core::model::TunnelTransportInfo::default();
                begin.transaction_id = info2.transaction_id.clone();
                begin.transport_name = "Mesh".to_string();
                begin.transport_type = rlinker_core::model::TunnelProtocolType::Udp;
                begin.ssl = true;
                begin.configure = cfg.iter().cloned().collect();
                begin.local.machine_id = my_id.clone();
                begin.remote.machine_id = info2.to_machine_id.clone();
                if !t.signal.send_begin(&begin).await {
                    log::warn!(
                        "mesh Connect：Begin（Mesh）发给 {} 未被受理，试下一个节点",
                        info2.to_machine_id
                    );
                    continue;
                }
                log::info!(
                    "mesh Connect：已连上中间节点 {node}，已向 {} 发 Begin(Mesh)，等 Success（key={key2}）",
                    info2.to_machine_id
                );
                // C#：`tcs.Task.WaitAsync(600s)`；Success/Fail 由 `SignalEvent` 事件臂唤醒
                match tokio::time::timeout(std::time::Duration::from_secs(600), &mut rx).await {
                    Ok(Ok(true)) => {
                        tag.node_id = node.clone();
                        log::info!("mesh Connect：成功（目标={} 中间节点={node}）", info2.to_machine_id);
                        st.register_tunnel(info2.to_machine_id.clone(), conn, conn_rx);
                        return;
                    }
                    Ok(Ok(false)) => log::warn!("mesh Connect：中间节点 {node} 这条路对方回了失败"),
                    _ => log::warn!("mesh Connect：等 Success 超时/通道关闭（node={node}）"),
                }
            }
            st.mesh_waiting.lock().unwrap().remove(&key2);
            log::warn!(
                "mesh Connect：全部中间节点试完仍失败（to={} txn={key2}）",
                info2.to_machine_id
            );
        });
        return respond_json(&mut stream, 200, "true").await;
    }

    // ---- /api/plan/*（C# `PlanMessengerIds` 3201~3206 的发起侧 + 本机计划任务表）----
    if method == "GET" && path == "/api/plan/list" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let category = query_param(query, "category").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let items = if target.is_empty() || target == my_id {
            let all = state.plans.lock().unwrap().clone();
            if category.is_empty() {
                all
            } else {
                all.into_iter().filter(|p| p.category == category).collect()
            }
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.plan_get_forward(&target, &category).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let list: Vec<serde_json::Value> = items.iter().map(plan_json).collect();
        let resp = serde_json::json!({"ok": true, "list": list});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/plan/add" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let mut plan = plan_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let plan_id_for_resp;
        let ok = if target.is_empty() || target == my_id {
            {
                let mut g = state.plans.lock().unwrap();
                if plan.id <= 0 {
                    plan.id = g.iter().map(|p| p.id).max().unwrap_or(0) + 1;
                }
                plan_id_for_resp = plan.id;
                g.push(plan);
            }
            // 第 156 步：子系统配置立即落盘（C# `PlanStore.Add` → `liteCollection.Insert`）
            flush_subsystems(&state);
            true
        } else {
            plan_id_for_resp = plan.id;
            match state.get_transfer() {
                Some(t) => t.signal.plan_add_forward(&target, &plan).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok, "id": plan_id_for_resp});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/plan/remove" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v
            .get("machine_id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let plan_id = v.get("plan_id").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            let changed = {
                let mut g = state.plans.lock().unwrap();
                let before = g.len();
                g.retain(|p| p.id != plan_id);
                g.len() != before
            };
            if changed {
                flush_subsystems(&state);
            }
            changed
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.plan_remove_forward(&target, plan_id).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/action/*（C# `ActionApiController`；权限位 `AccessValue.Action` = 29）----
    if method == "POST" && path == "/api/action/setargs" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        if !has_access(&state, 29) {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no access"}"#).await;
        }
        let content = body.trim().trim_matches('"').to_string();
        *state.action_dyn_arg.lock().unwrap() = content;
        // 第 169 步：C# `ActionTransfer.SetActionDynamicArg` → `actionClientStore.SetActionDynamicArg(value)` + `Confirm()`（落盘）
        flush_subsystems(&state);
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "GET" && path == "/api/action/getserverargs" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        if !has_access(&state, 29) {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no access"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let arg = if target.is_empty() || target == my_id {
            state.action_arg.lock().unwrap().clone()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.action_get_forward(&target).await.unwrap_or_default(),
                None => String::new(),
            }
        };
        let resp = serde_json::json!({"ok": true, "arg": arg});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/action/setserverargs" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        if !has_access(&state, 29) {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no access"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let key = v.get("Key").or_else(|| v.get("key")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let value = v.get("Value").or_else(|| v.get("value")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if key.is_empty() || key == my_id {
            *state.action_arg.lock().unwrap() = value;
            flush_subsystems(&state);
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.action_set_forward(&key, &value).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/firewall/*（C# `FirewallApiController`；权限位 FirewallSelf=44 / FirewallOther=45）----
    // ---- Flow（C# `FlowApiController` 9 入口）----
    if path.starts_with("/api/flow/") {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let content_str = flow_content_str(body.as_str());
        let content_val = flow_content_value(body.as_str());
        match path {
            "/api/flow/getflows" => {
                // C# `GetFlows`：Content = 目标机 ID（空 → 服务端 List；= 自己 → 本机）
                let info = if content_str.is_empty() {
                    match state.get_transfer() {
                        Some(t) => t.signal.flow_list().await,
                        None => rlinker_core::flow_signal::FlowInfo::default(),
                    }
                } else if content_str == my_id {
                    rlinker_core::flow_signal::FlowInfo {
                        items: Vec::new(),
                        start: rlinker_core::flow_signal::process_start_binary(),
                        now: rlinker_core::flow_signal::now_datetime_binary(),
                    }
                } else {
                    match state.get_transfer() {
                        Some(t) => t.signal.flow_list_forward(&content_str).await,
                        None => rlinker_core::flow_signal::FlowInfo::default(),
                    }
                };
                return respond_json(&mut stream, 200, &flow_info_json(&info).to_string()).await;
            }
            "/api/flow/getcitys" => {
                let list = match state.get_transfer() {
                    Some(t) => t.signal.flow_citys().await,
                    None => Vec::new(),
                };
                let arr: Vec<serde_json::Value> = list
                    .iter()
                    .map(|c| {
                        serde_json::json!({"City": c.city, "Lat": c.lat, "Lon": c.lon, "Count": c.count})
                    })
                    .collect();
                return respond_json(&mut stream, 200, &serde_json::Value::Array(arr).to_string()).await;
            }
            "/api/flow/getmessengerflows" | "/api/flow/getstopwatch" => {
                // Content = 目标机 ID（空 → 服务端 / 自己 → 本机）；本实现无统计 → 空字典
                let items: Vec<(u16, rlinker_core::flow_signal::FlowItemInfo)> =
                    if content_str.is_empty() || content_str == my_id {
                        Vec::new()
                    } else {
                        match state.get_transfer() {
                            Some(t) => {
                                if path == "/api/flow/getmessengerflows" {
                                    t.signal.flow_messenger_forward(&content_str).await
                                } else {
                                    t.signal.flow_stopwatch_forward(&content_str).await
                                }
                            }
                            None => Vec::new(),
                        }
                    };
                return respond_json(&mut stream, 200, &flow_usize_dict_json(&items).to_string()).await;
            }
            "/api/flow/getreverseflows" => {
                if !has_access(&state, 30) {
                    return respond_json(&mut stream, 200, &flow_page_json(0, 0, 0, Vec::new()).to_string()).await;
                }
                let mut req = rlinker_core::flow_signal::ReverseFlowRequestInfo::default();
                req.key = gs(&content_val, "Key");
                req.machine_id = gs(&content_val, "MachineId");
                req.page = gi(&content_val, "Page").max(1);
                req.page_size = { let v = gi(&content_val, "PageSize"); if v <= 0 { 15 } else { v } };
                let resp = if req.machine_id.is_empty() || req.machine_id == my_id {
                    rlinker_core::flow_signal::ReverseFlowResponseInfo {
                        page: req.page,
                        page_size: req.page_size,
                        count: 0,
                        data: Vec::new(),
                    }
                } else {
                    match state.get_transfer() {
                        Some(t) => t.signal.flow_reverse_forward(&req.machine_id, &req).await,
                        None => rlinker_core::flow_signal::ReverseFlowResponseInfo::default(),
                    }
                };
                return respond_json(&mut stream, 200, &flow_page_json(resp.page, resp.page_size, resp.count, Vec::new()).to_string()).await;
            }
            "/api/flow/getforwardflows" | "/api/flow/getsocks5flows" | "/api/flow/gettunnelflows" => {
                let need = if path == "/api/flow/getforwardflows" { 50 } else if path == "/api/flow/getsocks5flows" { 51 } else { 52 };
                if !has_access(&state, need) {
                    return respond_json(&mut stream, 200, &flow_page_json(0, 0, 0, Vec::new()).to_string()).await;
                }
                let mid = gs(&content_val, "MachineId");
                let page = gi(&content_val, "Page").max(1);
                let page_size = { let v = gi(&content_val, "PageSize"); if v <= 0 { 15 } else { v } };
                let (rp, rps) = if mid.is_empty() || mid == my_id {
                    (page, page_size)
                } else {
                    match state.get_transfer() {
                        Some(t) => {
                            if path == "/api/flow/getforwardflows" {
                                let req = rlinker_core::flow_signal::ForwardFlowRequestInfo {
                                    machine_id: mid.clone(),
                                    page,
                                    page_size,
                                    ..Default::default()
                                };
                                let r = t.signal.flow_forward_forward(&mid, &req).await;
                                (r.page, r.page_size)
                            } else if path == "/api/flow/getsocks5flows" {
                                let req = rlinker_core::flow_signal::Socks5FlowRequestInfo {
                                    machine_id: mid.clone(),
                                    page,
                                    page_size,
                                    ..Default::default()
                                };
                                let r = t.signal.flow_socks5_forward(&mid, &req).await;
                                (r.page, r.page_size)
                            } else {
                                let req = rlinker_core::flow_signal::TunnelFlowRequestInfo {
                                    machine_id: mid.clone(),
                                    page,
                                    page_size,
                                    ..Default::default()
                                };
                                let r = t.signal.flow_tunnel_forward(&mid, &req).await;
                                (r.page, r.page_size)
                            }
                        }
                        None => (page, page_size),
                    }
                };
                return respond_json(&mut stream, 200, &flow_page_json(rp, rps, 0, Vec::new()).to_string()).await;
            }
            "/api/flow/getrelayflows" => {
                if !has_access(&state, 31) {
                    return respond_json(&mut stream, 200, &flow_page_json(0, 0, 0, Vec::new()).to_string()).await;
                }
                let mut req = rlinker_core::flow_signal::RelayFlowRequestInfo::default();
                req.key = gs(&content_val, "Key");
                req.secret_key = gs(&content_val, "SecretKey");
                req.page = gi(&content_val, "Page").max(1);
                req.page_size = { let v = gi(&content_val, "PageSize"); if v <= 0 { 15 } else { v } };
                let resp = match state.get_transfer() {
                    Some(t) => t.signal.flow_relay(&req).await,
                    None => rlinker_core::flow_signal::RelayFlowResponseInfo::default(),
                };
                return respond_json(&mut stream, 200, &flow_page_json(resp.page, resp.page_size, resp.count, Vec::new()).to_string()).await;
            }
            _ => {
                return respond_json(&mut stream, 404, r#"{"ok":false,"error":"not found"}"#).await;
            }
        }
    }
    if method == "POST" && path == "/api/firewall/get" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = serde_json::from_str(body.as_str()).unwrap_or(serde_json::Value::Null);
        let target = v.get("MachineId").or_else(|| v.get("machine_id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let data = v.get("Data").or_else(|| v.get("data")).cloned().unwrap_or(v.clone());
        let mut search = firewall_search_from_json(&data);
        if search.group_id.is_empty() {
            search.group_id = state.config.lock().unwrap().group_id.clone();
        }
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let list = if target.is_empty() || target == my_id {
            if !has_access(&state, 44) {
                rlinker_core::firewall_signal::FirewallListInfo::default()
            } else {
                firewall_get_list(&state, &search)
            }
        } else if !has_access(&state, 45) {
            rlinker_core::firewall_signal::FirewallListInfo::default()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.firewall_get_forward(&target, &search).await,
                None => rlinker_core::firewall_signal::FirewallListInfo::default(),
            }
        };
        let mut resp = firewall_list_json(&list);
        // 第 177 步：C# `FirewallRuleInfo.Checked`（只在本地存储，不上线）→ 面板勾选框 + `FirewallSync` 只发勾选的
        {
            let checked = state.firewall_checked.lock().unwrap();
            if let Some(arr) = resp.get_mut("List").and_then(|x| x.as_array_mut()) {
                for it in arr.iter_mut() {
                    let id = it
                        .get("Id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    if let Some(o) = it.as_object_mut() {
                        o.insert("Checked".to_string(), serde_json::json!(checked.contains(&id)));
                    }
                }
            }
        }
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/firewall/add" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("MachineId").or_else(|| v.get("machine_id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let data = v.get("Data").or_else(|| v.get("data")).cloned().unwrap_or(v.clone());
        let rule = firewall_rule_from_json(&data);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            if !has_access(&state, 44) { false } else { firewall_add(&state, rule) }
        } else if !has_access(&state, 45) {
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.firewall_add_forward(&target, &rule).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/firewall/remove" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("MachineId").or_else(|| v.get("machine_id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let id = v.get("Id").or_else(|| v.get("id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            if !has_access(&state, 44) { false } else { firewall_remove(&state, &id) }
        } else if !has_access(&state, 45) {
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.firewall_remove_forward(&target, &id).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/firewall/state" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("MachineId").or_else(|| v.get("machine_id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let st = v.get("State").or_else(|| v.get("state")).and_then(|x| x.as_i64()).unwrap_or(1) as i32;
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            if !has_access(&state, 44) { false } else { firewall_set_state(&state, st) }
        } else if !has_access(&state, 45) {
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.firewall_state_forward(&target, st).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/firewall/check" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let ids: Vec<String> = v
            .get("Ids")
            .or_else(|| v.get("ids"))
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        let is_checked = v
            .get("IsChecked")
            .or_else(|| v.get("is_checked"))
            .or_else(|| v.get("checked"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let ok = firewall_check(&state, &ids, is_checked);
        // 第 178 步：`Checked` 落盘（C# 在 LiteDB，重启仍在）
        if ok {
            flush_subsystems(&state);
        }
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/socks5/*（C# `Socks5ApiController`：get / refresh / run / stop / update）----
    if method == "GET" && path == "/api/socks5/get" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `Socks5ApiController.Get`：`DataVersion.Eq(hashCode)` 不等才回 List
        let ver = state.socks5_version.load(std::sync::atomic::Ordering::SeqCst);
        let want: u64 = query_param(query, "hash_code")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if want == ver && want != 0 {
            let resp = serde_json::json!({"ok": true, "HashCode": ver});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        let list = {
            let g = state.socks5_infos.lock().unwrap();
            let mut m = serde_json::Map::new();
            for (k, v) in g.iter() {
                m.insert(k.clone(), socks5_info_json(v));
            }
            m
        };
        let resp =
            serde_json::json!({"ok": true, "HashCode": ver, "List": serde_json::Value::Object(list)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/socks5/refresh" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `Socks5ApiController.Refresh` → `socks5Decenter.Refresh()`（`PushVersion.Increment()`）
        state
            .socks5_push_seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        return respond_json(&mut stream, 200, r#"{"ok":true}"#).await;
    }
    if method == "POST" && path == "/api/socks5/run" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = socks5_target_of(&body);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            // C# `Run` 自己：`HasAccess(Socks5StatusSelf=36)` → `socks5Transfer.Retstart()`
            if !has_access(&state, 36) {
                false
            } else {
                state.socks5_restart().await
            }
        } else if !has_access(&state, 37) {
            // `Socks5StatusOther=37`
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.socks5_run_forward(&target).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/socks5/stop" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = socks5_target_of(&body);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            if !has_access(&state, 36) {
                false
            } else {
                state.socks5_stop()
            }
        } else if !has_access(&state, 37) {
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.socks5_stop_forward(&target).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/socks5/update" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let info = socks5_info_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if info.machine_id.is_empty() || info.machine_id == my_id {
            // C# `Update` 自己：`HasAccess(Socks5ChangeSelf=38)` → `socks5Transfer.UpdateConfig(info)`
            if !has_access(&state, 38) {
                false
            } else {
                state.socks5_update_config(&info).await;
                true
            }
        } else if !has_access(&state, 39) {
            // `Socks5ChangeOther=39`
            false
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.socks5_update_forward(&info).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/access/*（C# `AccessApiController`）----
    // 第 175 步（本项目自加的面板辅助端点，C# 没这条）：把 `AccessValue` 枚举（66 项，下标 + 枚举名 +
    // `[AccessDisplay]` 中文名）吐给前端「权限」编辑对话框用（C# 那 66 项是写死在自己的管理端前端里）。
    if method == "GET" && path == "/api/access/values" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        return respond_json(&mut stream, 200, &access_values_json()).await;
    }
    if method == "POST" && path == "/api/access/refresh" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `AccessApiController.Refresh` → `accessDecenter.Refresh()`（`PushVersion.Increment()`）
        let v = state
            .access_version
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let resp = serde_json::json!({"ok": true, "hash_code": v});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/access/getaccesss" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        // C# `GetAccesss`：`DataVersion.Eq(hashCode)` 不等才回 List
        let ver = state.access_version.load(std::sync::atomic::Ordering::SeqCst);
        let want: u64 = query_param(query, "hash_code")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if want == ver && want != 0 {
            let resp = serde_json::json!({"ok": true, "HashCode": ver});
            return respond_json(&mut stream, 200, &resp.to_string()).await;
        }
        let list = {
            let g = state.access_nodes.lock().unwrap();
            let mut m = serde_json::Map::new();
            for (k, v) in g.iter() {
                m.insert(k.clone(), serde_json::json!(bitarray_to_bits(v)));
            }
            m
        };
        let resp = serde_json::json!({"ok": true, "HashCode": ver, "List": serde_json::Value::Object(list)});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/access/setaccess" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let to_machine = v
            .get("ToMachineId")
            .or_else(|| v.get("to_machine_id"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        // C# `SetAccess`：不能设置自己的权限
        if to_machine == my_id {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"不能设置自己的权限"}"#)
                .await;
        }
        if !has_access(&state, 27) {
            // `AccessValue.Access = 27`
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no access"}"#).await;
        }
        let access = v
            .get("Access")
            .or_else(|| v.get("access"))
            .and_then(bits_to_bitarray);
        let full = v
            .get("FullAccess")
            .or_else(|| v.get("full_access"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let info = rlinker_core::access_signal::AccessBitsUpdateInfo {
            from_machine_id: my_id,
            to_machine_id: to_machine,
            access,
            full_access: full,
        };
        let ok = match state.get_transfer() {
            Some(t) => {
                let payload = t.signal.access_str_update_forward(&info).await;
                payload.as_slice() == rlinker_core::tunnel_signal::HELPER_TRUE
            }
            None => false,
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/access/setapipassword" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let machine = v
            .get("MachineId")
            .or_else(|| v.get("machine_id"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let password = v
            .get("Password")
            .or_else(|| v.get("password"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if machine == my_id || machine.is_empty() {
            // C# `SetApiPassword` 自己分支：`HasAccess(SetApiPassword=41)` 才能改
            if !has_access(&state, 41) {
                false
            } else {
                *state.api_password.lock().unwrap() = Some(password);
                // 第 156 步：`CApi.ApiPassword` 落盘
                flush_subsystems(&state);
                true
            }
        } else {
            // 非自己：`HasAccess(SetApiPasswordOther=42)` → `SetApiPasswordForward`
            if !has_access(&state, 42) {
                false
            } else {
                match state.get_transfer() {
                    Some(t) => t.signal.set_api_password_forward(&machine, &password).await,
                    None => false,
                }
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/forward/*（C# `ForwardMessengerIds` 2403~2412 的发起侧 + 本机转发记录表）----
    if method == "GET" && path == "/api/forward/list" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let items = if target.is_empty() || target == my_id {
            state.forward_items.lock().unwrap().clone()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.forward_get_forward(&target).await,
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let list: Vec<serde_json::Value> = items.iter().map(forward_item_json).collect();
        let resp = serde_json::json!({"ok": true, "list": list});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/forward/add" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let info = forward_item_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            state.forward_items.lock().unwrap().push(info.clone());
            // 第 162 步：C# `ForwardTransfer` 的 `counterDecenter.SetValue("forward", 条数)`
            let n = state.forward_items.lock().unwrap().len();
            counter_set_value(&state, "forward", n as i32);
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.forward_add_forward(&target, &info).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/forward/remove" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let id = v.get("Id").or_else(|| v.get("id")).and_then(|x| x.as_i64()).unwrap_or(0) as i32;
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            let changed = {
                let mut g = state.forward_items.lock().unwrap();
                let before = g.len();
                g.retain(|f| f.id != id as i64);
                g.len() != before
            };
            if changed {
                flush_subsystems(&state);
                let n = state.forward_items.lock().unwrap().len();
                counter_set_value(&state, "forward", n as i32);
            }
            changed
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.forward_remove_forward(&target, id).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/forward/test" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut entries: Vec<(String, Vec<rlinker_core::forward_signal::ForwardTestInfo>)> =
            Vec::new();
        if let Some(arr) = v.get("list").and_then(|x| x.as_array()) {
            let mut list = Vec::new();
            for it in arr {
                let ep = it
                    .get("Target")
                    .or_else(|| it.get("target"))
                    .and_then(|x| x.as_str())
                    .and_then(parse_host_port);
                list.push(rlinker_core::forward_signal::ForwardTestInfo {
                    target: ep,
                    msg: String::new(),
                });
            }
            entries.push((target.clone(), list));
        }
        let res = match state.get_transfer() {
            Some(t) => t.signal.forward_test_forward(&entries).await,
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                    .await
            }
        };
        let out: Vec<serde_json::Value> = res
            .into_iter()
            .map(|(k, v)| {
                serde_json::json!({
                    "MachineId": k,
                    "List": v.iter().map(|t| serde_json::json!({
                        "Target": t.target.map(|(ip, port)| format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port)),
                        "Msg": t.msg,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let resp = serde_json::json!({"ok": true, "list": out});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    if method == "POST" && path == "/api/forward/subtest" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            state.forward_subscribe_test().await
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.forward_sub_test_forward(&target).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    // ---- /api/wakeup/*（C# `WakeupMessengerIds` 3401~3412 的发起侧 + 本机唤醒记录表）----
    if method == "GET" && path == "/api/wakeup/list" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = query_param(query, "machine_id").unwrap_or_default();
        let kind: u8 = query_param(query, "type").and_then(|s| s.parse().ok()).unwrap_or(0);
        let str_ = query_param(query, "str").unwrap_or_default();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let items = if target.is_empty() || target == my_id {
            let all = state.wakeups.lock().unwrap().clone();
            let running = state.wakeup_running.lock().unwrap().clone();
            all.into_iter()
                .filter(|w| kind == 0 || w.kind == kind)
                .filter(|w| {
                    str_.is_empty()
                        || w.name.contains(&str_)
                        || w.value.contains(&str_)
                        || w.remark.contains(&str_)
                })
                .map(|mut w| {
                    w.running = running.contains(&w.id);
                    w
                })
                .collect()
        } else {
            match state.get_transfer() {
                Some(t) => {
                    let search = rlinker_core::wakeup_signal::WakeupSearchInfo {
                        kind,
                        str_: str_.clone(),
                    };
                    t.signal.wakeup_get_forward(&target, &search).await
                }
                None => {
                    return respond_json(&mut stream, 200, r#"{"ok":false,"error":"尚未连接信令"}"#)
                        .await
                }
            }
        };
        let list: Vec<serde_json::Value> = items.iter().map(wakeup_json).collect();
        let resp = serde_json::json!({"ok": true, "list": list});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wakeup/add" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let info = wakeup_from_json(&v);
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            state.wakeups.lock().unwrap().push(info.clone());
            flush_subsystems(&state);
            // 第 162 步：C# `WakeupTransfer` 的 `counterDecenter.SetValue("wakeup", 条数)`
            let n = state.wakeups.lock().unwrap().len();
            counter_set_value(&state, "wakeup", n as i32);
            true
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.wakeup_add_forward(&target, &info).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wakeup/remove" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            let changed = {
                let mut g = state.wakeups.lock().unwrap();
                let before = g.len();
                g.retain(|w| w.id != id);
                g.len() != before
            };
            if changed {
                flush_subsystems(&state);
                let n = state.wakeups.lock().unwrap().len();
                counter_set_value(&state, "wakeup", n as i32);
            }
            changed
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.wakeup_remove_forward(&target, &id).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wakeup/send" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                return respond_json(
                    &mut stream,
                    400,
                    &format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#),
                )
                .await
            }
        };
        let target = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let info = rlinker_core::wakeup_signal::WakeupSendInfo {
            id: v.get("Id").or_else(|| v.get("id")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            kind: v.get("Type").or_else(|| v.get("type")).and_then(|x| x.as_u64()).unwrap_or(0) as u8,
            value: v.get("Value").or_else(|| v.get("value")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            content: v.get("Content").or_else(|| v.get("content")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ms: v.get("Ms").or_else(|| v.get("ms")).and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        };
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let ok = if target.is_empty() || target == my_id {
            crate::wakeup::wakeup_send_exec(&state, &info).await
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.wakeup_send_forward(&target, &info).await,
                None => false,
            }
        };
        let resp = serde_json::json!({"ok": ok});
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/wakeup/comnames" {
        // 第 192 步：C# `WakeupApiController.ComNames`——`param.Content` 是**机 ID 原文**（不是 JSON 对象）：
        // 自己/空 → `wakeupTransfer.ComNames()`；否则 `ComsForward`(3410) → 对端 3409 回 `List<string>`。
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = body.trim().trim_matches('"').to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let list: Vec<String> = if target.is_empty() || target == my_id {
            crate::wakeup::com_names()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.wakeup_coms_forward(&target).await,
                None => Vec::new(),
            }
        };
        return respond_json(&mut stream, 200, &serde_json::json!(list).to_string()).await;
    }
    if method == "POST" && path == "/api/wakeup/hidids" {
        // 第 192 步：C# `WakeupApiController.HidIds`——同上（`HidsForward`(3412) → 对端 3411）
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let target = body.trim().trim_matches('"').to_string();
        let my_id = state.config.lock().unwrap().machine_id.clone();
        let list: Vec<String> = if target.is_empty() || target == my_id {
            crate::wakeup::hid_ids()
        } else {
            match state.get_transfer() {
                Some(t) => t.signal.wakeup_hids_forward(&target).await,
                None => Vec::new(),
            }
        };
        return respond_json(&mut stream, 200, &serde_json::json!(list).to_string()).await;
    }

    respond_json(&mut stream, 404, r#"{"ok":false,"error":"not found"}"#).await
}

/// 第 175 步：`GET /api/access/values` 的响应体 —— `AccessValue` 枚举 66 项（下标 + 枚举名 + `[AccessDisplay]` 中文名）。
///
/// 本项目自加的面板辅助端点：C# 的那 66 项是写死在它自己的管理端前端里的，这里改由后端吐给面板用。
pub fn access_values_json() -> String {
    let list: Vec<serde_json::Value> = rlinker_core::access_signal::ACCESS_TEXTS
        .iter()
        .map(|(v, name, text)| serde_json::json!({"Value": v, "Name": name, "Text": text}))
        .collect();
    serde_json::json!({
        "ok": true,
        "count": rlinker_core::access_signal::ACCESS_VALUE_COUNT,
        "list": list,
    })
    .to_string()
}

/// `BitArrayWire` → bool 数组（C# `BitArray` 的 JSON 形态近似）。
fn bitarray_to_bits(b: &rlinker_core::access_signal::BitArrayWire) -> Vec<bool> {
    let mut out = Vec::with_capacity(b.len.max(0) as usize);
    for i in 0..b.len.max(0) as usize {
        let w = *b.words.get(i / 32).unwrap_or(&0);
        out.push((w >> (i % 32)) & 1 == 1);
    }
    out
}

/// bool 数组 → `BitArrayWire`（`/api/access/setaccess` 的入参；元素可为 true/false 或 0/1）。
fn bits_to_bitarray(v: &serde_json::Value) -> Option<rlinker_core::access_signal::BitArrayWire> {
    let arr = v.as_array()?;
    let mut on = Vec::new();
    for (i, x) in arr.iter().enumerate() {
        let set = x.as_bool().unwrap_or_else(|| x.as_u64() == Some(1));
        if set {
            on.push(i);
        }
    }
    Some(rlinker_core::access_signal::BitArrayWire::from_bits(
        arr.len() as i32,
        &on,
    ))
}

/// C# `RouteExclusionPolicyTransfer.Query()`（各策略并集）+ `Socks5CidrDecenterManager` 里 Concat 的
/// `socks5Store.Lans.Select(c => c.IP)`：`ParseIPs` 的 `excludeIps`。
pub fn route_exclusion_ips(state: &AppState, my_id: &str) -> Vec<u32> {
    use rlinker_core::forward::ipv4_to_value;
    use std::net::{IpAddr, Ipv4Addr};
    let mut out: Vec<u32> = Vec::new();
    // 1) `SignInRouteExclusionPolicy`：信令连接远端 IP（拿不到按 `IPAddress.Any` → 0）+ `WanAddress`
    match *state.signal_ip.lock().unwrap() {
        Some(IpAddr::V4(v4)) => out.push(ipv4_to_value(v4)),
        _ => out.push(0),
    }
    match *state.wan_ip.lock().unwrap() {
        Some(IpAddr::V4(v4)) => out.push(ipv4_to_value(v4)),
        _ => out.push(0),
    }
    // 2) `Socks5RouteExclusionPolicy`：`socks5Store.Lans.Select(c => c.IP)`
    for l in state.socks5_lans.lock().unwrap().iter() {
        if let IpAddr::V4(v4) = l.ip {
            out.push(ipv4_to_value(v4));
        }
    }
    // 3) `TunnelRouteExclusionPolicy`：本机网卡 IPv4 + `Network.RouteIPs`（第 169 步补：取 `TunnelShare.route_ips`）
    for v4 in rlinker_rt::net::local_ipv4s() {
        out.push(ipv4_to_value(v4));
    }
    for b in state.tunnel_direct.lock().unwrap().share.lock().unwrap().route_ips.clone() {
        out.push(rlinker_core::forward::ipv4_to_value(Ipv4Addr::new(b[0], b[1], b[2], b[3])));
    }
    // 4) `TuntapRouteExclusionPolicy`：`[Info.IP]` + `Info.Lans.Where(!Disabled)`
    let ti = own_tuntap_info(state, my_id);
    if let Some(b) = ti.ip {
        out.push(ipv4_to_value(Ipv4Addr::new(b[0], b[1], b[2], b[3])));
    }
    for l in ti.lans.iter().filter(|l| !l.disabled) {
        if let Some(b) = l.ip {
            out.push(ipv4_to_value(Ipv4Addr::new(b[0], b[1], b[2], b[3])));
        }
    }
    out
}

/// C# `FirewallClientStore.GetAll(FirewallSearchInfo)` 的筛选（1:1）。
pub fn firewall_get_list(
    state: &AppState,
    info: &rlinker_core::firewall_signal::FirewallSearchInfo,
) -> rlinker_core::firewall_signal::FirewallListInfo {
    use std::sync::atomic::Ordering;
    let mut list: Vec<rlinker_core::firewall_signal::FirewallRuleInfo> = {
        let g = state.firewall_rules.lock().unwrap();
        g.iter()
            .filter(|c| c.group_id == info.group_id)
            .filter(|c| (c.protocol & info.protocol) > 0)
            .filter(|c| (c.action & info.action) > 0)
            .filter(|c| {
                info.disabled == -1 || c.disabled == (info.disabled != 0)
            })
            .filter(|c| {
                info.str_.trim().is_empty()
                    || c.src_name.contains(&info.str_)
                    || c.dst_cidr.contains(&info.str_)
                    || c.dst_port.contains(&info.str_)
                    || c.remark.contains(&info.str_)
            })
            .cloned()
            .collect()
    };
    list.sort_by_key(|c| c.order_by);
    rlinker_core::firewall_signal::FirewallListInfo {
        state: state.firewall_state.load(Ordering::Relaxed),
        list,
    }
}

/// C# `FirewallClientStore.Add`：`Id` 空白 → 新 Id 插入；否则按 Id 改 10 字段（命中才 true）。
pub fn firewall_add(
    state: &AppState,
    mut rule: rlinker_core::firewall_signal::FirewallRuleInfo,
) -> bool {
    // C# `FirewallTransfer.Add`：`info.GroupId = signInClientStore.Group.Id`
    rule.group_id = state.config.lock().unwrap().group_id.clone();
    let mut g = state.firewall_rules.lock().unwrap();
    if rule.id.trim().is_empty() {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let rnd = rand::random::<u64>().to_le_bytes();
        rule.id = rlinker_core::signin_signal::new_object_id(
            now_secs,
            [rnd[0], rnd[1], rnd[2], rnd[3], rnd[4]],
            rand::random::<u32>(),
        );
        g.push(rule);
        drop(g);
        firewall_rebuild_rules(state);
        return true;
    }
    let mut hit = false;
    for x in g.iter_mut() {
        if x.id == rule.id {
            x.src_id = rule.src_id.clone();
            x.src_name = rule.src_name.clone();
            x.group_id = rule.group_id.clone();
            x.dst_cidr = rule.dst_cidr.clone();
            x.dst_port = rule.dst_port.clone();
            x.protocol = rule.protocol;
            x.action = rule.action;
            x.order_by = rule.order_by;
            x.disabled = rule.disabled;
            x.remark = rule.remark.clone();
            hit = true;
        }
    }
    drop(g);
    if hit {
        firewall_rebuild_rules(state);
    }
    hit
}

/// C# `FirewallTransfer.Add/Remove/State` 共同的后续：`linkerFirewall.BuildRules(rules)` + `SetState(state)`。
pub fn firewall_rebuild_rules(state: &AppState) {
    use std::sync::atomic::Ordering;
    let rules = state.firewall_rules.lock().unwrap().clone();
    let st = state.firewall_state.load(Ordering::Relaxed);
    let mut fw = state.firewall.lock().unwrap();
    fw.build_rules(&rules);
    fw.set_state(st);
    drop(fw);
    // 第 156 步：规则/状态一变就落盘（`Add`/`Remove`/`State` 三个入口的公共后续）
    flush_subsystems(state);
    // 第 162 步：C# `FirewallTransfer` 的 `counterDecenter.SetValue("firewall", 规则条数)`
    counter_set_value(state, "firewall", rules.len() as i32);
    log::info!(
        "防火墙规则引擎重建：{} 条规则，state={st}（0=Enabled / 1=Disabled）",
        rules.len()
    );
}

/// C# `FirewallClientStore.Remove(string id)`：删到才 true。
pub fn firewall_remove(state: &AppState, id: &str) -> bool {
    let removed = {
        let mut g = state.firewall_rules.lock().unwrap();
        let before = g.len();
        g.retain(|c| c.id != id);
        g.len() != before
    };
    if removed {
        // 第 178 步：被删规则的 `Checked` 一并清掉（C# 删记录连带字段一起没了）
        state.firewall_checked.lock().unwrap().remove(id);
        firewall_rebuild_rules(state);
    }
    removed
}

/// C# `FirewallTransfer.State(state)`：`FirewallClientStore.State` 记状态 + `State` 消息（`linkerFirewall.SetState`）。
pub fn firewall_set_state(state: &AppState, st: i32) -> bool {
    state
        .firewall_state
        .store(st, std::sync::atomic::Ordering::Relaxed);
    // C# `FirewallTransfer.State`：`BuildRules` + `SetState`（两个都做）
    firewall_rebuild_rules(state);
    true
}

/// C# `FirewallClientStore.Check(info)`：`info.Ids` 的 `Checked` 全设成 `IsChecked`，命中才 true。
pub fn firewall_check(state: &AppState, ids: &[String], is_checked: bool) -> bool {
    let mut hit = false;
    {
        let g = state.firewall_rules.lock().unwrap();
        for r in g.iter() {
            if ids.iter().any(|i| *i == r.id) {
                hit = true;
                break;
            }
        }
    }
    if hit {
        let mut c = state.firewall_checked.lock().unwrap();
        for id in ids {
            if is_checked {
                c.insert(id.clone());
            } else {
                c.remove(id);
            }
        }
    }
    hit
}

/// `FirewallRuleInfo` → JSON（字段名照 C# PascalCase）。
fn firewall_rule_json(r: &rlinker_core::firewall_signal::FirewallRuleInfo) -> serde_json::Value {
    serde_json::json!({
        "Id": r.id,
        "SrcId": r.src_id,
        "SrcName": r.src_name,
        "GroupId": r.group_id,
        "DstCIDR": r.dst_cidr,
        "DstPort": r.dst_port,
        "Protocol": r.protocol,
        "Action": r.action,
        "Disabled": r.disabled,
        "OrderBy": r.order_by,
        "Remark": r.remark,
    })
}

/// JSON → `FirewallRuleInfo`（C# PascalCase；缺字段用 C# 默认）。
fn firewall_rule_from_json(
    v: &serde_json::Value,
) -> rlinker_core::firewall_signal::FirewallRuleInfo {
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut r = rlinker_core::firewall_signal::FirewallRuleInfo::default();
    r.id = gs("Id");
    r.src_id = gs("SrcId");
    r.src_name = gs("SrcName");
    r.group_id = gs("GroupId");
    if v.get("DstCIDR").is_some() {
        r.dst_cidr = gs("DstCIDR");
    }
    if v.get("DstPort").is_some() {
        r.dst_port = gs("DstPort");
    }
    r.protocol = v.get("Protocol").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
    r.action = v.get("Action").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    r.disabled = v.get("Disabled").and_then(|x| x.as_bool()).unwrap_or(false);
    r.order_by = v.get("OrderBy").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    r.remark = gs("Remark");
    r
}

fn firewall_list_json(l: &rlinker_core::firewall_signal::FirewallListInfo) -> serde_json::Value {
    serde_json::json!({
        "State": l.state,
        "List": l.list.iter().map(firewall_rule_json).collect::<Vec<_>>(),
    })
}

/// Flow 端点：`param.Content`（C# `ApiControllerParamsInfo.Content` 是字符串）→ 取出来。
fn flow_content_str(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    if let Some(c) = v.get("Content").or_else(|| v.get("content")) {
        if let Some(s) = c.as_str() {
            return s.to_string();
        }
        return c.to_string();
    }
    "" .to_string()
}

/// Flow 端点：`param.Content` 当 JSON 解析（`GetReverseFlows` 等传请求体 JSON 字符串）。
fn flow_content_value(body: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
    match v.get("Content").or_else(|| v.get("content")) {
        Some(serde_json::Value::String(s)) => serde_json::from_str(s).unwrap_or(serde_json::Value::Null),
        Some(other) => other.clone(),
        None => v,
    }
}

fn gs(v: &serde_json::Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn gi(v: &serde_json::Value, k: &str) -> i32 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(0) as i32
}

/// `.NET DateTime.ToBinary()` → `YYYY-MM-DDTHH:MM:SSZ`（UTC；C# `System.Text.Json` 用本地 `DateTime.Now`）。
fn dt_iso(b: i64) -> String {
    let ticks = rlinker_core::white_list::DotNetDateTime::from_binary(b).ticks;
    let secs = (ticks - rlinker_core::white_list::DOTNET_EPOCH_TICKS) / 10_000_000;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y0 + 1 } else { y0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `FlowInfo` → JSON（`Items` = 按 flow 名的字典 + `Start` + `Now`）。
fn flow_info_json(i: &rlinker_core::flow_signal::FlowInfo) -> serde_json::Value {
    let mut items = serde_json::Map::new();
    for (k, v) in &i.items {
        items.insert(
            k.clone(),
            serde_json::json!({"ReceiveBytes": v.receive_bytes, "SendtBytes": v.sendt_bytes}),
        );
    }
    serde_json::json!({
        "Items": serde_json::Value::Object(items),
        "Start": dt_iso(i.start),
        "Now": dt_iso(i.now),
    })
}

/// `Dictionary<ushort, FlowItemInfo>` → JSON（键是 id 字符串）。
fn flow_usize_dict_json(items: &[(u16, rlinker_core::flow_signal::FlowItemInfo)]) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (k, v) in items {
        m.insert(
            k.to_string(),
            serde_json::json!({"ReceiveBytes": v.receive_bytes, "SendtBytes": v.sendt_bytes}),
        );
    }
    serde_json::Value::Object(m)
}

/// `*FlowResponseInfo` → JSON（`Page`/`PageSize`/`Count`/`Data`）。
fn flow_page_json(page: i32, page_size: i32, count: i32, data: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "Page": page,
        "PageSize": page_size,
        "Count": count,
        "Data": serde_json::Value::Array(data),
    })
}

fn firewall_search_from_json(
    v: &serde_json::Value,
) -> rlinker_core::firewall_signal::FirewallSearchInfo {
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    rlinker_core::firewall_signal::FirewallSearchInfo {
        group_id: gs("GroupId"),
        str_: v
            .get("Str")
            .or_else(|| v.get("str"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        disabled: v.get("Disabled").and_then(|x| x.as_i64()).unwrap_or(-1) as i32,
        protocol: v.get("Protocol").and_then(|x| x.as_u64()).unwrap_or(3) as u8,
        action: v.get("Action").and_then(|x| x.as_i64()).unwrap_or(3) as i32,
    }
}

/// `/api/socks5/{run,stop}` 的目标机：body 可以是裸串、带引号串或 `{"machine_id": "..."}`。
fn socks5_target_of(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(s) = v
            .get("machine_id")
            .or_else(|| v.get("MachineId"))
            .and_then(|x| x.as_str())
        {
            return s.to_string();
        }
        if let Some(s) = v.as_str() {
            return s.to_string();
        }
    }
    body.trim().trim_matches('"').to_string()
}

/// 第 176 步：`TunnelRouteLevelInfo` → JSON（字段名照 C# PascalCase）。
/// 对应 C# decenter `"tunnel"` 的整份 info（`TunnelDecenter.cs:13`）：
/// 面板「网络」列（C# `tunnel/Tunnel.vue`）读 `Net`（国家/ISP/NAT）、`RouteLevel`(+Plus)、
/// `NeedReboot`、`Mesh.Enabled`。
fn tunnel_route_info_json(
    i: &rlinker_core::tunnel_signal::TunnelRouteLevelInfo,
) -> serde_json::Value {
    serde_json::json!({
        "MachineId": i.machine_id,
        "RouteLevel": i.route_level,
        "RouteLevelPlus": i.route_level_plus,
        "NeedReboot": i.need_reboot,
        "PortMapWan": i.port_map_wan,
        "PortMapLan": i.port_map_lan,
        "InIp": i.in_ip.to_string(),
        "Net": {
            "City": i.net.city,
            "CountryCode": i.net.country_code,
            "Lat": i.net.lat,
            "Lon": i.net.lon,
            "Isp": i.net.isp,
            "Nat": i.net.nat,
        },
        "Mesh": {
            "Enabled": i.mesh.enabled,
            "Bandwidth": i.mesh.bandwidth,
            "MachineName": i.mesh.machine_name,
        },
    })
}

/// 第 177 步：C# 各 `ISync.SetData()`（收到同组配置同步后在本地落地）——
/// 成功返回一句中文说明（供日志），解析失败返回错误。未注册的同步项不算错误。
///
/// C# 依据（逐个 1:1）：
/// - `ActionSync.SetData` → `SetActionStaticArg(string)`；
/// - `FirewallSync.SetData` → 传来规则 `Id = ""` 后 `Add(list)`，再 `Remove(本地原有全部 Id)`；
/// - `RelaySyncDefault.SetData` → `SetDefaultNodeId/SetDefaultProtocol`；
/// - `SignInSyncServer.SetData` → `SetHost(host, host1)`；
/// - `SignInSyncSecretKey.SetData` → `SetSuper(key, password)`；
/// - `SignInSyncUserId.SetData` → `SetUserId(string)`；
/// - `SignInSyncGroupSecretKey.SetData` → `SetGroupPassword(string)`；
/// - `UpdaterConfigSyncSecretKey.SetData` → `SetSync2Server(bool)`；
/// - `TunnelSyncTransports.SetData` → 传输项表（第 78 步已接）。
pub async fn apply_sync_set_data(
    state: &Arc<AppState>,
    name: &str,
    data: &[u8],
) -> Result<String, String> {
    use rlinker_core::sync_signal as ss;
    let save = |state: &Arc<AppState>, f: &dyn Fn(&mut AgentConfig)| -> Result<(), String> {
        let snap = {
            let mut c = state.config.lock().unwrap();
            f(&mut c);
            c.clone()
        };
        save_agent_config(&snap)
            .map(|_| ())
            .map_err(|e| format!("写配置失败：{e}"))
    };
    match name {
        "TunnelTransports" => {
            let items = crate::tunnel_direct::parse_transport_items_payload(data);
            let n = items.len();
            crate::tunnel_direct::sync_set_transports_data(
                &mut state.tunnel_direct.lock().unwrap(),
                data,
            );
            Ok(format!("TunnelTransports 已更新 {n} 项"))
        }
        "ActionStatic" => {
            let s = ss::parse_string_payload(data)?;
            *state.action_arg.lock().unwrap() = s.clone();
            save(state, &|c| c.action_arg = s.clone())?;
            Ok(format!("ActionStatic 已更新（{} 字符）", s.chars().count()))
        }
        "Firewall" => {
            let incoming = ss::parse_firewall_rules_payload(data)?;
            let old_ids: Vec<String> = state
                .firewall_rules
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.id.clone())
                .collect();
            let n = incoming.len();
            for mut rule in incoming {
                rule.id.clear(); // C#：`rule.Id = string.Empty;` → `Add` 时生成新 Id
                firewall_add(state, rule);
            }
            for id in &old_ids {
                firewall_remove(state, id);
            }
            {
                let mut c = state.firewall_checked.lock().unwrap();
                for id in &old_ids {
                    c.remove(id);
                }
            }
            crate::web::flush_subsystems(state);
            Ok(format!(
                "Firewall 已按同组内容替换：新 {n} 条、删旧 {} 条",
                old_ids.len()
            ))
        }
        "RelayDefault" => {
            let (key, protocol) = rlinker_core::relay_signal::parse_kv_protocol_payload(data)?;
            *state.relay_default.lock().unwrap() = (key.clone(), protocol);
            save(state, &|c| {
                c.relay_default_node_id = key.clone();
                c.relay_default_protocol = protocol;
            })?;
            Ok(format!(
                "RelayDefault → node_id={key} protocol={protocol}"
            ))
        }
        "SignInServer" => {
            let (host, host1) = ss::parse_pair_string_payload(data)?;
            save(state, &|c| {
                c.server_host = host.clone();
                c.server_host1 = host1.clone();
            })?;
            // 热应用（与 `/api/config` 的信令地址变更同一条路径）：解析 → 改 signin_ctx / Transfer → resign_in
            let (cport, bport) = {
                let c = state.config.lock().unwrap();
                (c.control_port, c.beacon_port)
            };
            let resolved: Result<Vec<std::net::SocketAddr>, String> =
                match tokio::net::lookup_host((host.as_str(), cport)).await {
                    Ok(it) => Ok(it.collect()),
                    Err(e) => Err(e.to_string()),
                };
            match resolved {
                Ok(addrs) => match addrs.first() {
                    Some(sa) => {
                        let sa = *sa;
                        if let Some(ctx) = state.signin_ctx.lock().unwrap().as_mut() {
                            ctx.control_addr = std::net::SocketAddr::new(sa.ip(), cport);
                        }
                        *state.signal_ip.lock().unwrap() = Some(sa.ip());
                        if let Some(t) = state.transfer.lock().unwrap().as_ref() {
                            t.set_server(sa.ip(), bport);
                            t.set_control_port(cport);
                        }
                        let st = state.clone();
                        tokio::spawn(async move {
                            if st.ever_signed_in.load(Ordering::SeqCst) {
                                match st.resign_in().await {
                                    Ok(id) => log::info!("配置同步 SignInServer：已热重连（machine_id={id}）"),
                                    Err(e) => log::warn!(
                                        "配置同步 SignInServer：重连失败（后台每 10s 自动重试）：{e}"
                                    ),
                                }
                            }
                        });
                        Ok(format!("SignInServer → host={host} host1={host1}，已热重连"))
                    }
                    None => Ok(format!(
                        "SignInServer → host={host} host1={host1}（地址解析为空，重登后生效）"
                    )),
                },
                Err(e) => Ok(format!(
                    "SignInServer → host={host} host1={host1}（地址解析失败 {e}，重登后生效）"
                )),
            }
        }
        "SignInSuperKey" => {
            let (k, p) = rlinker_core::white_list::parse_kv_string_string(data)
                .ok_or_else(|| "SignInSuperKey 载荷解析失败".to_string())?;
            save(state, &|c| {
                c.super_key = k.clone();
                c.super_password = p.clone();
            })?;
            Ok(format!(
                "SignInSuperKey 已更新（super_key {} 字符）",
                k.chars().count()
            ))
        }
        "SignInUserId" => {
            let uid = ss::parse_string_payload(data)?;
            save(state, &|c| c.userid = uid.clone())?;
            Ok(format!("SignInUserId → {uid}"))
        }
        "GroupSecretKey" => {
            let pwd = ss::parse_string_payload(data)?;
            save(state, &|c| c.group_password = pwd.clone())?;
            Ok(format!(
                "GroupSecretKey 已更新（{} 字符）",
                pwd.chars().count()
            ))
        }
        "UpdaterSecretKey" => {
            let b = ss::parse_updater_sync_info_payload(data)?;
            state.updater.set_sync2_server(b);
            Ok(format!("UpdaterSecretKey → sync2_server={b}"))
        }
        other => Ok(format!(
            "忽略未注册的同步项 {other}（{} 字节）",
            data.len()
        )),
    }
}

/// 第 177 步：C# 各 `ISync.GetData()`（`Name` → 载荷），名字见 `core::sync_signal::SYNC_NAMES`。
/// 未注册的名字返回 `None`。
pub fn sync_data_of(state: &AppState, name: &str) -> Option<Vec<u8>> {
    use rlinker_core::sync_signal as ss;
    match name {
        // `TunnelSyncTransports`
        "TunnelTransports" => Some(crate::tunnel_direct::sync_transports_data(
            &state.tunnel_direct.lock().unwrap(),
        )),
        // `ActionSync`：`GetActionStaticArg()`
        "ActionStatic" => Some(ss::string_payload(&state.action_arg.lock().unwrap())),
        // `FirewallSync`：`Get().Where(c => c.Checked)`
        "Firewall" => {
            let checked = state.firewall_checked.lock().unwrap();
            let rules = state.firewall_rules.lock().unwrap();
            let picked: Vec<_> = rules
                .iter()
                .filter(|r| checked.contains(&r.id))
                .cloned()
                .collect();
            Some(ss::firewall_rules_payload(&picked))
        }
        // `RelaySyncDefault`：`KeyValuePair<string, TunnelProtocolType>(DefaultNodeId, DefaultProtocol)`
        "RelayDefault" => {
            let (id, p) = state.relay_default.lock().unwrap().clone();
            Some(rlinker_core::relay_signal::kv_protocol_payload(&id, p))
        }
        // `SignInSyncServer`：`(Server.Host, Server.Host1)`
        "SignInServer" => {
            let c = state.config.lock().unwrap();
            Some(ss::pair_string_payload(&c.server_host, &c.server_host1))
        }
        // `SignInSyncSecretKey`：`KeyValuePair<string, string>(SuperKey, SuperPassword)`
        "SignInSuperKey" => {
            let c = state.config.lock().unwrap();
            Some(rlinker_core::white_list::kv_string_string_payload(
                &c.super_key,
                &c.super_password,
            ))
        }
        // `SignInSyncUserId`：`Server.UserId`
        "SignInUserId" => {
            let c = state.config.lock().unwrap();
            Some(ss::string_payload(&c.userid))
        }
        // `SignInSyncGroupSecretKey`：`Group.Password`
        "GroupSecretKey" => {
            let c = state.config.lock().unwrap();
            Some(ss::string_payload(&c.group_password))
        }
        // `UpdaterConfigSyncSecretKey`：`UpdaterSyncInfo{Sync2Server}`
        "UpdaterSecretKey" => Some(ss::updater_sync_info_payload(state.updater.sync2_server())),
        _ => None,
    }
}

/// `Socks5Info` → JSON（字段名照 C# PascalCase）。
fn socks5_info_json(i: &rlinker_core::socks5_signal::Socks5Info) -> serde_json::Value {
    serde_json::json!({
        "MachineId": i.machine_id,
        "Status": i.status,
        "Port": i.port,
        "Lans": i.lans.iter().map(|l| serde_json::json!({
            "IP": l.ip.to_string(),
            "PrefixLength": l.prefix_length,
            "Disabled": l.disabled,
            "Exists": l.exists,
            "Error": l.error,
            "MapIP": l.map_ip.to_string(),
            "MapPrefixLength": l.map_prefix_length,
            "Remark": l.remark,
        })).collect::<Vec<_>>(),
        "SetupError": i.setup_error,
        "Wan": i.wan.to_string(),
    })
}

/// JSON → `Socks5Info`（C# PascalCase；缺字段用默认值）。
fn socks5_info_from_json(v: &serde_json::Value) -> rlinker_core::socks5_signal::Socks5Info {
    let gs = |x: &serde_json::Value, k: &str| {
        x.get(k).and_then(|y| y.as_str()).unwrap_or("").to_string()
    };
    let ip = |s: String| -> std::net::IpAddr {
        s.parse()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    };
    let lans = v
        .get("Lans")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .map(|l| rlinker_core::socks5_signal::Socks5LanInfo {
                    ip: ip(gs(l, "IP")),
                    prefix_length: l.get("PrefixLength").and_then(|x| x.as_u64()).unwrap_or(24)
                        as u8,
                    disabled: l.get("Disabled").and_then(|x| x.as_bool()).unwrap_or(false),
                    exists: l.get("Exists").and_then(|x| x.as_bool()).unwrap_or(false),
                    error: gs(l, "Error"),
                    map_ip: ip(gs(l, "MapIP")),
                    map_prefix_length: l
                        .get("MapPrefixLength")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(24) as u8,
                    remark: gs(l, "Remark"),
                })
                .collect()
        })
        .unwrap_or_default();
    rlinker_core::socks5_signal::Socks5Info {
        machine_id: gs(v, "MachineId"),
        status: v.get("Status").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        port: v.get("Port").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        lans,
        setup_error: gs(v, "SetupError"),
        wan: ip(gs(v, "Wan")),
    }
}

/// C# `AccessStore.AccessBits`：未显式设置时为 `new BitArray(Accesss.Count, FullAccess)`。
pub fn access_bits_now(state: &AppState) -> rlinker_core::access_signal::BitArrayWire {
    use std::sync::atomic::Ordering;
    if let Some(b) = state.access_bits.lock().unwrap().clone() {
        return b;
    }
    let n = rlinker_core::access_signal::ACCESS_VALUE_COUNT;
    if state.access_full.load(Ordering::Relaxed) {
        let all: Vec<usize> = (0..n).collect();
        rlinker_core::access_signal::BitArrayWire::from_bits(n as i32, &all)
    } else {
        rlinker_core::access_signal::BitArrayWire::from_bits(n as i32, &[])
    }
}

/// 请求体/查询里的「目标机 ID」（C# 各控制器的 `MachineId`/`Target`/`Id`）。
/// 空 / 没给 / 等于本机 ID → 视为**自己**（C# 的 `Self` 分档）；否则是「其它设备」（`Other` 分档）。
/// 第 192 步：`Wakeup.ComNames/HidIds` 的 `param.Content` 是**裸机 ID 文本**（非 JSON），这里也认。
fn request_target_is_self(state: &AppState, query: &str, body: &str) -> bool {
    let my_id = state.config.lock().unwrap().machine_id.clone();
    let mut target = String::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        for k in [
            "Target", "target", "MachineId", "machine_id", "Peer", "peer", "Id", "id",
        ] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                let s = s.trim();
                if !s.is_empty() {
                    target = s.to_string();
                    break;
                }
            }
        }
    } else {
        // 裸文本（可能带 JSON 引号）：`param.Content` = 机 ID
        let s = body.trim().trim_matches('"');
        if !s.is_empty() && !s.contains(' ') && !s.contains('\n') {
            target = s.to_string();
        }
    }
    if target.is_empty() {
        for k in ["target", "machine_id", "peer", "id"] {
            if let Some(s) = query_param(query, k) {
                let s = s.trim();
                if !s.is_empty() {
                    target = s.to_string();
                    break;
                }
            }
        }
    }
    target.is_empty() || target == my_id
}

/// 第 152 步：C# 权限位的**集中门控**（`[Access(AccessValue.X)]` 与 `accessStore.HasAccess(...)` 的逐条映射）。
///
/// 规则照 C#：
/// - `linker.messenger.api\Entry.cs:21`：`HasAccess(AccessValue.Web)` 才注册 API 插件 → 无 `Web` 不提供 `/api/*`；
/// - `linker.messenger.api\WebServer.cs:66`：`HasAccess(int access) = HasAccess(Api) && HasAccess((AccessValue)access)`
///   → 方法级权限之外还必须有 `Api`；
/// - 各控制器方法内的 `if (HasAccess(Self) == false) return …; else if (HasAccess(Other) == false) return …;`
///   → 按目标机 ID 在 `Self` / `Other` 两个位之间选一个（`request_target_is_self`）。
///
/// 返回 `Some(权限名)` = 拒绝（调用方回 403 + `no permission`）；`None` = 放行。
fn access_check(
    state: &AppState,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<&'static str> {
    use rlinker_core::access_signal::access_value as av;
    let is_self = request_target_is_self(state, query, body);
    let pick = |s: i32, sn: &'static str, o: i32, on: &'static str| -> (i32, &'static str) {
        if is_self {
            (s, sn)
        } else {
            (o, on)
        }
    };
    // 全局：`Web`（不注册 API 插件） + `Api`（`WebServer.HasAccess` 的第一个条件）
    let mut need: Vec<(i32, &'static str)> = vec![(av::WEB, "Web"), (av::API, "Api")];
    match path {
        // `ForwardApiController.cs:41/44`（Get）：`ForwardShowSelf` / `ForwardShowOther`
        "/api/forward/list" | "/api/forwards" => need.push(pick(
            av::FORWARD_SHOW_SELF,
            "ForwardShowSelf",
            av::FORWARD_SHOW_OTHER,
            "ForwardShowOther",
        )),
        // `ForwardApiController.cs:69/72/92/96`（Add/Remove）
        "/api/forward" | "/api/forward/add" | "/api/forward/remove" | "/api/forward/close"
        | "/api/forward/udp" | "/api/forward/test" | "/api/forward/subtest" => need.push(pick(
            av::FORWARD_SELF,
            "ForwardSelf",
            av::FORWARD_OTHER,
            "ForwardOther",
        )),
        // `ReverseApiController.cs:56/60`（Get）、`:84/87/107/110/129/133/152/156`（AddClient/RemoveClient/Start/Stop）
        // —— C# 反代控制器复用的是 `Forward` 系列权限位
        "/api/reverse/list" => need.push(pick(
            av::FORWARD_SHOW_SELF,
            "ForwardShowSelf",
            av::FORWARD_SHOW_OTHER,
            "ForwardShowOther",
        )),
        "/api/reverse/add" | "/api/reverse/remove" | "/api/reverse/start" | "/api/reverse/stop"
        | "/api/reverse/test" => need.push(pick(
            av::FORWARD_SELF,
            "ForwardSelf",
            av::FORWARD_OTHER,
            "ForwardOther",
        )),
        // `WakeupApiController.cs:41/44/69/72/92/96/166/171`（含第 192 步的 ComNames/HidIds）
        "/api/wakeup/list" | "/api/wakeup/add" | "/api/wakeup/remove" | "/api/wakeup/send"
        | "/api/wakeup/comnames" | "/api/wakeup/hidids" => {
            need.push(pick(
                av::WAKEUP_SELF,
                "WakeupSelf",
                av::WAKEUP_OTHER,
                "WakeupOther",
            ))
        }
        // `TuntapApiController.cs:121/129`（Run/Stop）
        "/api/tuntap/run" | "/api/tuntap/stop" => need.push(pick(
            av::TUNTAP_STATUS_SELF,
            "TuntapStatusSelf",
            av::TUNTAP_STATUS_OTHER,
            "TuntapStatusOther",
        )),
        // `TuntapApiController.cs:181/186`（Update）；`POST /api/vnet` 就是本项目的「更新虚拟网卡配置」
        "/api/tuntap/update" => need.push(pick(
            av::TUNTAP_CHANGE_SELF,
            "TuntapChangeSelf",
            av::TUNTAP_CHANGE_OTHER,
            "TuntapChangeOther",
        )),
        "/api/vnet" if method == "POST" => need.push(pick(
            av::TUNTAP_CHANGE_SELF,
            "TuntapChangeSelf",
            av::TUNTAP_CHANGE_OTHER,
            "TuntapChangeOther",
        )),
        // `TuntapApiController.cs:321`（AddNetwork `[Access(Lease)]`）
        "/api/lease/network" if method == "POST" => need.push((av::LEASE, "Lease")),
        // `SignInApiController.cs:59/66`（SetName 两支都只查 `RenameSelf`）
        "/api/signin/setname" => need.push((av::RENAME_SELF, "RenameSelf")),
        // `SignInApiController.cs:112`（Del `[Access(Config)]`）
        "/api/signin/delete" => need.push((av::CONFIG, "Config")),
        // 第 192 步：`SignInApiController.SetGroups`（`:82` `[Access(Group)]`）/ `SetServers`（`:90` `[Access(Config)]`）
        "/api/signin/setgroups" => need.push((av::GROUP, "Group")),
        "/api/signin/setservers" => need.push((av::CONFIG, "Config")),
        // `SignInApiController.cs:93`（SetServers `[Access(Config)]`）；分组段见 `:37/41/81`（`Group`）
        "/api/config" if method == "POST" => {
            need.push((av::CONFIG, "Config"));
            if body.contains("\"group_id\"")
                || body.contains("\"group_password\"")
                || body.contains("\"groups\"")
            {
                need.push((av::GROUP, "Group"));
            }
        }
        // `ConfigApiController.cs:121/143/165/303`（Copy / Save / Export / ShareGroup 都标 `[Access(Export)]`）
        "/api/config/copy" | "/api/config/save" | "/api/config/export"
        | "/api/config/sharegroup" => need.push((av::EXPORT, "Export")),
        // `SyncApiController.cs:33`（Sync `[Access(Sync)]`）
        "/api/sync/sync" => need.push((av::SYNC, "Sync")),
        // `TunnelApiController.cs:260`（SetTransports `[Access(Transport)]`）
        "/api/tunnel/settransports" => need.push((av::TRANSPORT, "Transport")),
        // `ChannelApiController.cs:46`（Remove `[Access(TunnelRemove)]`）
        "/api/tunnel/remove" => need.push((av::TUNNEL_REMOVE, "TunnelRemove")),
        // `FlowApiController.cs:177/227`（GetForwardFlows / GetSocks5Flows）
        "/api/flow/getforwardflows" => need.push((av::FORWARD_FLOW, "ForwardFlow")),
        "/api/flow/getsocks5flows" => need.push((av::SOCKS5_FLOW, "Socks5Flow")),
        // `LoggerApiController.cs:28/64`（`[Access(LoggerShow)]` / `[Access(LoggerLevel)]`）
        "/api/logger/get" => need.push((av::LOGGER_SHOW, "LoggerShow")),
        "/api/logger/config" if method == "POST" => need.push((av::LOGGER_LEVEL, "LoggerLevel")),
        _ => {}
    }
    for (v, name) in need {
        if !has_access(state, v as usize) {
            return Some(name);
        }
    }
    None
}

/// C# `logger\Entry.cs` 的 `UseLoggerClient`：
/// `if (accessStore.HasAccess(AccessValue.LoggerLevel) == false) { loggerStore.SetLevel(WARNING); loggerStore.Confirm(); }`
///
/// 启动时 + 权限位变化（`3003 Access` / `3009 AccessStrUpdate`）后调用；返回是否真的降级过。
pub fn apply_logger_access_guard(state: &AppState) -> bool {
    use rlinker_core::access_signal::access_value::LOGGER_LEVEL;
    use rlinker_core::logger_ring::LOGGER_WARNING;
    if has_access(state, LOGGER_LEVEL as usize) {
        return false;
    }
    let before = state.logger.logger_type();
    state.logger.set_logger_type(LOGGER_WARNING);
    let saved = {
        let mut cfg = state.config.lock().unwrap();
        cfg.log_level = LOGGER_WARNING;
        save_agent_config(&cfg)
    };
    log::warn!(
        "无 AccessValue.LoggerLevel 权限：日志级别 {} → WARNING（照 C# Entry.cs 强制降级；配置落盘 {}）",
        before,
        saved.is_ok()
    );
    before != LOGGER_WARNING
}

/// C# `AccessDecenter.GetData()`：`serialize(AccessBitsInfo{MachineId, Access: accessBits})`。
pub fn access_own_info(
    state: &AppState,
    my_id: &str,
) -> rlinker_core::access_signal::AccessBitsInfo {
    rlinker_core::access_signal::AccessBitsInfo {
        machine_id: my_id.to_string(),
        access: Some(access_bits_now(state)),
    }
}

/// C# `Socks5Decenter.GetData()`：`Socks5Info{Lans(去 0.0.0.0 且 Exists=false), MachineId, Status, Port, SetupError, Wan}`。
pub fn socks5_own_info(state: &AppState, my_id: &str) -> rlinker_core::socks5_signal::Socks5Info {
    use rlinker_core::socks5_signal::{Socks5Info, SOCKS5_STATUS_NORMAL, SOCKS5_STATUS_RUNNING};
    use std::net::{IpAddr, Ipv4Addr};
    let running = state.socks5_running.load(std::sync::atomic::Ordering::Relaxed);
    let mut lans: Vec<rlinker_core::socks5_signal::Socks5LanInfo> = state
        .socks5_lans
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .cloned()
        .collect();
    for c in lans.iter_mut() {
        c.exists = false;
    }
    Socks5Info {
        machine_id: my_id.to_string(),
        status: if running {
            SOCKS5_STATUS_RUNNING
        } else {
            SOCKS5_STATUS_NORMAL
        },
        port: *state.socks5_port.lock().unwrap(),
        lans,
        setup_error: String::new(),
        wan: state
            .wan_ip
            .lock()
            .unwrap()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    }
}

/// 第 165 步：从 `TunnelTransportInfo.Configure` 取 `MeshInfo.Key`（C# `Configure["mesh"].DeJson<MeshInfo>()`）。
/// 用于 `SignalEvent::Success` / `Fail` 臂唤醒 `mesh_waiting`（C# `TransportMesh.OnSuccess/OnFail`）。
pub fn mesh_key_of(info: &rlinker_core::model::TunnelTransportInfo) -> Option<String> {
    let raw = info.configure.get("mesh")?;
    let tag = rlinker_core::mesh_signal::MeshInfo::from_json(raw)?;
    if tag.key.is_empty() {
        return None;
    }
    Some(tag.key)
}

// ---------------------------------------------------------------------------
// 第 162 步：`CounterDecenter`（C# `linker.messenger.decenter\CounterDecenter.cs`）
// ---------------------------------------------------------------------------

/// C# `CounterDecenter`（name = `"counter"`）本机状态。
///
/// - `values`（C# `values: ConcurrentDictionary<string,int>`）：本机各「计数」项（`SetValue` 写入）
/// - `count_dic`（C# `CountDic: ConcurrentDictionary<string, ConcurrentDictionary<string,int>>`）：
///   汇总，第一层 = key，第二层 = 机 ID
/// - `data_version`（C# `DataVersion`）：`count_dic` 每变化一次 +1（`GetCounter` 增量判别）
/// - `push_seq`（C# `PushVersion`）：`Refresh()` / `SetValue()` 各 +1 → 同步循环据此再推一轮
#[derive(Default, Debug, Clone)]
pub struct CounterState {
    pub values: std::collections::BTreeMap<String, i32>,
    pub count_dic: std::collections::BTreeMap<String, std::collections::BTreeMap<String, i32>>,
    pub data_version: u64,
    pub push_seq: u64,
}

/// C# `CounterDecenter.SetValue(key, value)`：写本机值 + `PushVersion.Increment()`。
pub fn counter_set_value(state: &AppState, key: &str, value: i32) {
    let mut g = state.counter.lock().unwrap();
    g.values.insert(key.to_string(), value);
    g.push_seq = g.push_seq.wrapping_add(1);
}

/// C# `CounterDecenter.Refresh()` → `PushVersion.Increment()`（下一轮同步强制重推）。
pub fn counter_refresh(state: &AppState) {
    let mut g = state.counter.lock().unwrap();
    g.push_seq = g.push_seq.wrapping_add(1);
}

/// C# `IDecenter.Force`（第 190 步）：`TuntapDecenter.Force => tuntapInfos.Count < 2`；
/// `Socks5Decenter` / `AccessDecenter` / `TunnelDecenter` 同形（C# 的 `GetData()` 之后
/// `DecenterClientTransfer.GetData` 会 `AddData(本机数据)`，所以**自己也算一条**）。
///
/// 本项目各 `*_infos` / `peer_*` 表只放对端（自己不入表），故 `local_peers + 1 < 2` ⟺ `local_peers == 0`。
///
/// ★ 缺了它就会出「重启后同组在线对端的网卡 IP / 网络列 / socks5 全空」：
/// 服务端 `DecenterCache.seen[本机]` 记着上一条连接的版本，重启后 `Pull(force=false)` 判定
/// 「没变化」回 0 条 → 本机永远拿不到对端数据，要等对端数据变化或服务端重启才恢复。
pub fn decenter_force(local_peers: usize) -> bool {
    local_peers + 1 < 2
}

/// C# `CounterDecenter.Force => CountDic.Count < 2`（`CountDic` 第一层是**计数项名**，
/// 自己 `GetData → AddData` 也会进表，故等价「`values ∪ count_dic` 的不同 key 数 < 2」）。
pub fn counter_decenter_force(state: &AppState) -> bool {
    let g = state.counter.lock().unwrap();
    counter_force_of(&g)
}

pub fn counter_force_of(g: &CounterState) -> bool {
    let mut keys: std::collections::BTreeSet<&str> =
        g.values.keys().map(|k| k.as_str()).collect();
    keys.extend(g.count_dic.keys().map(|k| k.as_str()));
    keys.len() < 2
}

/// C# `CounterDecenter.GetData()`：`serialize(List<(string key, string ownId, int value)>)`
/// → 线格式 `[i32 count][string key][string machine_id][i32 value]…`（见 core `decenter_signal::counter_payload`）。
pub fn counter_own_payload(state: &AppState, my_id: &str) -> Vec<u8> {
    let items: Vec<(String, String, i32)> = {
        let g = state.counter.lock().unwrap();
        g.values
            .iter()
            .map(|(k, v)| (k.clone(), my_id.to_string(), *v))
            .collect()
    };
    rlinker_core::decenter_signal::counter_payload(&items)
}

/// C# `CounterDecenter.AddData`（→ `Addata`）：把对端上报的计数并入 `count_dic`。
/// 返回实际写入/改动的条数（0 = 无变化，`data_version` 不变）。
pub fn counter_apply_peer(state: &AppState, data: &[u8]) -> usize {
    let items = match rlinker_core::decenter_signal::parse_counter_payload(data) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("decenter counter 解析失败（{} 字节）: {e}", data.len());
            return 0;
        }
    };
    let mut g = state.counter.lock().unwrap();
    let mut changed = 0usize;
    for (key, machine_id, value) in items {
        // C# `Where(c => string.IsNullOrWhiteSpace(c.Item1) == false)`
        if key.trim().is_empty() {
            continue;
        }
        let e = g.count_dic.entry(key).or_default();
        if e.insert(machine_id, value) != Some(value) {
            changed += 1;
        }
    }
    if changed > 0 {
        g.data_version = g.data_version.wrapping_add(1);
    }
    changed
}

/// 第 166 步：值**变了才** bump（C# 的 `transport` / `upnp-d|r|l|w` / `reverse` 由变更事件驱动；
/// 我们是每轮重算 → 用「无变化不写不推」等价，避免 300ms 空转推送）。
pub fn counter_set_if_changed(state: &AppState, key: &str, value: i32) -> bool {
    let mut g = state.counter.lock().unwrap();
    if g.values.get(key) == Some(&value) {
        return false;
    }
    g.values.insert(key.to_string(), value);
    g.push_seq = g.push_seq.wrapping_add(1);
    true
}

/// C# `PortMappingUtility.WanCount` = `devices.Values.Count(c => IsPrivateIP(c.WanIp) == false)`。
/// `WanIp` 未知（`None`）时 C# 是 `IPAddress.Any`（`0.0.0.0`）→ 不算私有 → **计入**（照抄）。
pub fn counter_wan_count(
    upnp: &[rlinker_rt::portmap::UpnpDevice],
    pmp: &[rlinker_rt::portmap::PmpDevice],
) -> i32 {
    upnp.iter()
        .map(|d| d.wan_ip)
        .chain(pmp.iter().map(|d| d.wan_ip))
        .filter(|ip| match ip {
            Some(ip) => !rlinker_core::country::is_private_ip(*ip),
            None => true,
        })
        .count() as i32
}

/// 第 166 步：把 C# 由事件驱动的 5 类环境计数按当前状态重算写入（第 162 步只挂了
/// `firewall`/`forward`/`wakeup` 三个「带状态变更点」的）：
/// - `transport`：C# `TunnelClientMessengerAdapter.SetCounter` = `tunnelClientStore.TransportMachineIdCount`
///   = `Transports.Count(c => c.Value != null && c.Value.Count > 0)`（非空传输表的机数）；
/// - `upnp-d` / `upnp-r` / `upnp-w`：C# `PortMappingUtility.{DeviceCount, MappingCount, WanCount}`
///   （`upnp-d` = 发现的设备数、`upnp-r` = 枚举到的映射数）；
/// - `upnp-l`：C# `LocalMappingCount` = `localMappings.Where(c => c.Value.Deleted == false).Count()`；
/// - `reverse`：C# `ReverseClientTransfer.Count` = `ReverseClientStore.Count()`。
pub fn counter_sync_ambient(state: &AppState) {
    // `transport`（C# `runningConfig.Data.Tunnel.Transports`）
    let transport = {
        let g = state.tunnel_direct.lock().unwrap();
        g.transports.values().filter(|v| !v.is_empty()).count() as i32
    };
    // `upnp-l`（`TunnelDirectState.local_mappings`，先单独上锁 → 不与 portmap 嵌套，避免锁序反转）
    let local = {
        let d = state.tunnel_direct.lock().unwrap();
        d.local_mappings
            .values()
            .filter(|(_, deleted)| !*deleted)
            .count() as i32
    };
    // `upnp-d` / `upnp-r` / `upnp-w`
    let (devices, mappings, wan) = {
        let g = state.portmap.lock().unwrap();
        (
            (g.upnp.len() + g.pmp.len()) as i32,
            g.mappings.len() as i32,
            counter_wan_count(&g.upnp, &g.pmp),
        )
    };
    // `reverse`（`ReverseClientStore.Count()`，存在 `Transfer.signal.reverse()` 里）
    let reverse = state
        .get_transfer()
        .map(|t| t.signal.reverse().get_all().len() as i32)
        .unwrap_or(0);
    for (k, v) in [
        ("transport", transport),
        ("upnp-d", devices),
        ("upnp-r", mappings),
        ("upnp-l", local),
        ("upnp-w", wan),
        ("reverse", reverse),
    ] {
        counter_set_if_changed(state, k, v);
    }
}

/// C# `Socks5CidrDecenterManager.ParseIPs` + `AddRoute`：按同组对端上报的 `Socks5Info` 重建 CIDR→机 ID 表。
///
/// `excludeIps`：本机 `socks5Store.Lans` + `routeExclusionPolicyTransfer`（第 85 步已落 `route_exclusion_ips`，
/// 四类策略全接：SignIn / Socks5 / Tunnel（含 `RouteIPs`，第 169 步补）/ Tuntap）。
/// `wan`：本机 `SignInClientState.WanAddress`（登录响应 `IP` 的 IP），未登录时按 `0.0.0.0`（C# 同）。
pub fn socks5_cidr_rebuild(state: &AppState) {
    use rlinker_core::forward::ipv4_to_value;
    use rlinker_core::tuntap::to_prefix_value;
    use std::net::{IpAddr, Ipv4Addr};
    let my_id = state.config.lock().unwrap().machine_id.clone();
    let infos: Vec<rlinker_core::socks5_signal::Socks5Info> = {
        let g = state.socks5_infos.lock().unwrap();
        g.values().cloned().collect()
    };
    // C# `routeExclusionPolicyTransfer.Query().Concat(socks5Store.Lans.Select(c => c.IP))`
    let exclude: Vec<u32> = route_exclusion_ips(state, &my_id);
    // C# `OrderByDescending(Status).OrderByDescending(MachineId)`（LINQ 后者为主序）
    let mut list: Vec<rlinker_core::socks5_signal::Socks5Info> = infos
        .iter()
        .filter(|c| c.machine_id != my_id)
        .cloned()
        .collect();
    list.sort_by(|a, b| {
        a.machine_id
            .cmp(&b.machine_id)
            .then(a.status.cmp(&b.status))
    });
    let mut hash_set: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut routes: Vec<(u32, u8, String)> = Vec::new();
    // C# `signInClientState.WanAddress.Address`
    let own_wan: IpAddr = state
        .wan_ip
        .lock()
        .unwrap()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    for c in &list {
        for d in &c.lans {
            let IpAddr::V4(ip4) = d.ip else { continue };
            if d.disabled || ip4 == Ipv4Addr::UNSPECIFIED {
                continue;
            }
            let ip_int = ipv4_to_value(ip4);
            let mask = to_prefix_value(d.prefix_length);
            let network = ip_int & mask;
            let exists = if d.ip == d.map_ip {
                hash_set.contains(&network)
            } else {
                // C# `(wan.Equals(c.Wan) && IPAddress.Any.Equals(d.MapIP)) || excludeIps... || hashSet...`
                let map_any = matches!(d.map_ip, IpAddr::V4(v) if v == Ipv4Addr::UNSPECIFIED);
                (own_wan == c.wan && map_any)
                    || exclude.iter().any(|e| (e & mask) == network)
                    || hash_set.contains(&network)
            };
            hash_set.insert(network);
            if exists {
                continue;
            }
            if exclude.iter().any(|e| (e & mask) == network) {
                continue;
            }
            routes.push((network, d.prefix_length, c.machine_id.clone()));
        }
    }
    log::debug!(
        "Socks5 CIDR 表重建：{} 个对端，{} 条路由",
        list.len(),
        routes.len()
    );
    *state.socks5_cidr.lock().unwrap() = routes;
}

/// 目标 IP → 机 ID（最长前缀匹配；C# `IpCidrManager.FindValue`）。
pub fn socks5_find_machine(state: &AppState, ip: u32) -> Option<String> {
    use rlinker_core::tuntap::to_prefix_value;
    let g = state.socks5_cidr.lock().unwrap();
    let mut best: Option<(u8, String)> = None;
    for (net, plen, mid) in g.iter() {
        if *plen > 32 {
            continue;
        }
        let mask = to_prefix_value(*plen);
        if (ip & mask) == *net && best.as_ref().map(|(p, _)| *plen > *p).unwrap_or(true) {
            best = Some((*plen, mid.clone()));
        }
    }
    best.map(|(_, m)| m)
}

/// C# `AccessStore.HasAccess(AccessValue)`：`FullAccess || (bits.Count > idx && bits[idx])`。
///
/// 位运算统一走 `rlinker_core::access_signal::has_access`（有单测），这里只负责取本机状态。
fn has_access(state: &AppState, idx: usize) -> bool {
    use std::sync::atomic::Ordering;
    if state.access_full.load(Ordering::Relaxed) {
        return true;
    }
    let g = state.access_bits.lock().unwrap();
    rlinker_core::access_signal::has_access(false, g.as_ref(), idx as i32)
}

/// 解析 `"ip:port"` 为 IPv4 + 端口（`/api/forward/test` 的入参）。
fn parse_host_port(s: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = s.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let v: std::net::Ipv4Addr = ip.parse().ok()?;
    Some((v.octets(), port))
}

/// `ForwardInfo`（`linker.messenger.forward`）→ JSON（字段名照 C# PascalCase）。
fn forward_item_json(f: &rlinker_core::forward_signal::ForwardItemInfo) -> serde_json::Value {
    serde_json::json!({
        "Id": f.id,
        "Name": f.name,
        "MachineId": f.machine_id,
        "GroupId": f.group_id,
        "MachineName": f.machine_name,
        "BindIPAddress": f.bind_ip_address.map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        "Port": f.port,
        "TargetEP": f.target_ep.map(|(ip, port)| format!("{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port))
            .unwrap_or_default(),
        "Started": f.started,
        "BufferSize": f.buffer_size,
        "Msg": f.msg,
        "TargetMsg": f.target_msg,
    })
}

/// JSON → `ForwardInfo`（字段名照 C# PascalCase；缺字段用默认值）。
fn forward_item_from_json(
    v: &serde_json::Value,
) -> rlinker_core::forward_signal::ForwardItemInfo {
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut it = rlinker_core::forward_signal::ForwardItemInfo::default();
    it.id = v.get("Id").and_then(|x| x.as_i64()).unwrap_or(0);
    it.name = gs("Name");
    it.machine_id = gs("MachineId");
    it.group_id = gs("GroupId");
    it.machine_name = gs("MachineName");
    if let Some(b) = v.get("BindIPAddress").and_then(|x| x.as_str()) {
        if let Ok(ip) = b.parse::<std::net::Ipv4Addr>() {
            it.bind_ip_address = Some(ip.octets());
        }
    }
    it.port = v.get("Port").and_then(|x| x.as_i64()).unwrap_or(0) as i32;
    if let Some(t) = v.get("TargetEP").and_then(|x| x.as_str()) {
        it.target_ep = parse_host_port(t);
    }
    it.started = v.get("Started").and_then(|x| x.as_bool()).unwrap_or(false);
    it.buffer_size = v.get("BufferSize").and_then(|x| x.as_u64()).unwrap_or(3) as u8;
    it.msg = gs("Msg");
    it.target_msg = gs("TargetMsg");
    it
}

/// `WakeupInfo` → JSON（字段名照 C# PascalCase）。
fn wakeup_json(w: &rlinker_core::wakeup_signal::WakeupInfo) -> serde_json::Value {
    serde_json::json!({
        "Id": w.id,
        "Type": w.kind,
        "Name": w.name,
        "Value": w.value,
        "Content": w.content,
        "Remark": w.remark,
        "Running": w.running,
    })
}

/// JSON → `WakeupInfo`（缺字段用默认值）。
fn wakeup_from_json(v: &serde_json::Value) -> rlinker_core::wakeup_signal::WakeupInfo {
    let gs = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    rlinker_core::wakeup_signal::WakeupInfo {
        id: gs("Id"),
        kind: v.get("Type").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        name: gs("Name"),
        value: gs("Value"),
        content: gs("Content"),
        remark: gs("Remark"),
        running: v.get("Running").and_then(|x| x.as_bool()).unwrap_or(false),
    }
}

/// `PlanInfo` → JSON（字段名照 C# PascalCase）。
fn plan_json(p: &rlinker_core::plan_signal::PlanInfo) -> serde_json::Value {
    serde_json::json!({
        "Id": p.id,
        "Category": p.category,
        "Key": p.key,
        "Handle": p.handle,
        "Value": p.value,
        "Disabled": p.disabled,
        "TriggerHandle": p.trigger_handle,
        "Method": p.method,
        "Rule": p.rule,
    })
}

/// JSON → `PlanInfo`（缺字段用默认值）。
fn plan_from_json(v: &serde_json::Value) -> rlinker_core::plan_signal::PlanInfo {
    let gs = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    rlinker_core::plan_signal::PlanInfo {
        id: v.get("Id").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        category: gs("Category"),
        key: gs("Key"),
        handle: gs("Handle"),
        value: gs("Value"),
        disabled: v.get("Disabled").and_then(|x| x.as_bool()).unwrap_or(false),
        trigger_handle: gs("TriggerHandle"),
        method: v.get("Method").and_then(|x| x.as_u64()).unwrap_or(0) as u8,
        rule: gs("Rule"),
    }
}

/// 第 161 步：C# `WhiteListInfo` JSON → 结构（`System.Text.Json` PascalCase；`DateTime` 是 ISO-8601 字符串）。
fn wl_info_from_json(v: &serde_json::Value) -> rlinker_core::white_list::WhiteListInfo {
    use rlinker_core::white_list::{iso_to_ticks, DotNetDateTime, WhiteListInfo};
    let gs = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    let dt = |k: &str| -> DotNetDateTime {
        match v.get(k) {
            Some(serde_json::Value::String(s)) => match iso_to_ticks(s) {
                Some(t) => DotNetDateTime::utc(t),
                None => DotNetDateTime::default(),
            },
            Some(serde_json::Value::Number(n)) => DotNetDateTime::utc(n.as_i64().unwrap_or(0)),
            _ => DotNetDateTime::default(),
        }
    };
    WhiteListInfo {
        id: v.get("Id").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        r#type: gs("Type"),
        user_id: gs("UserId"),
        machine_id: gs("MachineId"),
        name: gs("Name"),
        remark: gs("Remark"),
        add_time: dt("AddTime"),
        use_time: dt("UseTime"),
        end_time: dt("EndTime"),
        trade_no: gs("TradeNo"),
        nodes: v
            .get("Nodes")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default(),
        bandwidth: v.get("Bandwidth").and_then(|x| x.as_f64()).unwrap_or(0.0),
    }
}

/// 第 161 步：C# `WhiteListInfo` → JSON（PascalCase；`DateTime` 用 ISO-8601）。
fn wl_info_json(i: &rlinker_core::white_list::WhiteListInfo) -> serde_json::Value {
    use rlinker_core::white_list::ticks_to_iso;
    serde_json::json!({
        "Id": i.id,
        "Type": i.r#type,
        "UserId": i.user_id,
        "MachineId": i.machine_id,
        "Name": i.name,
        "Remark": i.remark,
        "AddTime": ticks_to_iso(i.add_time.ticks),
        "UseTime": ticks_to_iso(i.use_time.ticks),
        "EndTime": ticks_to_iso(i.end_time.ticks),
        "TradeNo": i.trade_no,
        "Nodes": i.nodes,
        "Bandwidth": i.bandwidth,
    })
}

/// 端口映射状态快照（供 GET /api/portmap 与 /api/status 使用）。
fn portmap_snapshot(state: &Arc<AppState>) -> serde_json::Value {
    let pm = state.portmap.lock().unwrap();
    let mut devices: Vec<serde_json::Value> = pm
        .upnp
        .iter()
        .map(|d| {
            serde_json::json!({
                "kind": "Upnp",
                "gateway": d.gateway.to_string(),
                "wan_ip": d.wan_ip.map(|i| i.to_string()),
                "location": d.location,
                "control_url": d.control_url,
                "service_type": d.service_type,
                "local_ip": d.local_ip.to_string(),
            })
        })
        .collect();
    for d in &pm.pmp {
        devices.push(serde_json::json!({
            "kind": "Pmp",
            "gateway": d.gateway.to_string(),
            "wan_ip": d.wan_ip.map(|i| i.to_string()),
        }));
    }
    serde_json::json!({
        "ok": true,
        "gateways": rlinker_rt::portmap::default_gateways().iter().map(|g| g.to_string()).collect::<Vec<_>>(),
        "devices": devices,
        "mappings": pm.mappings,
        "added": pm.added,
    })
}

/// `/api/portmap` 动作：discover / add / delete / list。
async fn portmap_action(
    state: &Arc<AppState>,
    action: &str,
    v: &serde_json::Value,
) -> serde_json::Value {
    match action {
        "discover" => {
            if let Some(location) = v.get("location").and_then(|x| x.as_str()) {
                let gateway: Ipv4Addr = v
                    .get("gateway")
                    .and_then(|x| x.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
                let local_ip: Ipv4Addr = match v.get("local_ip").and_then(|x| x.as_str()) {
                    Some(s) => match s.parse() {
                        Ok(ip) => ip,
                        Err(_) => {
                            return serde_json::json!({
                                "ok": false,
                                "error": format!("local_ip 不是合法 IPv4: {s}"),
                            })
                        }
                    },
                    None => match rlinker_rt::net::egress_local_ip("8.8.8.8:53".parse().unwrap()).await {
                        Some(IpAddr::V4(ip)) => ip,
                        _ => Ipv4Addr::new(127, 0, 0, 1),
                    },
                };
                match rlinker_rt::portmap::upnp_probe_location(location, gateway, local_ip).await {
                    Some(dev) => {
                        let mut pm = state.portmap.lock().unwrap();
                        pm.upnp.retain(|d| d.control_url != dev.control_url);
                        log::info!(
                            "已探测 UPnP IGD（location={location}）：服务 {} 控制地址 {} 网关 {} 外网 IP {:?}",
                            dev.service_type,
                            dev.control_url,
                            dev.gateway,
                            dev.wan_ip
                        );
                        pm.upnp.push(dev);
                    }
                    None => {
                        return serde_json::json!({
                            "ok": false,
                            "error": format!("无法从 {location} 获取 UPnP 设备描述或未找到 WANIPConnection/WANPPPConnection 服务（检查地址与设备是否支持 IGD）"),
                        })
                    }
                }
            } else {
                let (upnp, pmp) = rlinker_rt::portmap::discover_all().await;
                let mut pm = state.portmap.lock().unwrap();
                for d in upnp {
                    if !pm.upnp.iter().any(|x| x.control_url == d.control_url) {
                        pm.upnp.push(d);
                    }
                }
                for d in pmp {
                    if !pm.pmp.iter().any(|x| x.gateway == d.gateway) {
                        pm.pmp.push(d);
                    }
                }
                log::info!(
                    "端口映射设备扫描完成：UPnP {} 个，NAT-PMP {} 个",
                    pm.upnp.len(),
                    pm.pmp.len()
                );
            }
            portmap_snapshot(state)
        }
        "add" => {
            let proto = match rlinker_core::portmap::PortProto::parse(
                v.get("protocol").and_then(|x| x.as_str()).unwrap_or("udp"),
            ) {
                Some(p) => p,
                None => {
                    return serde_json::json!({"ok": false, "error": "protocol 只能是 udp 或 tcp"})
                }
            };
            let internal: u16 = match v.get("internal_port").and_then(|x| x.as_u64()) {
                Some(n) if n > 0 && n <= 65535 => n as u16,
                _ => {
                    return serde_json::json!({"ok": false, "error": "internal_port 必须在 1..=65535"})
                }
            };
            let external: u16 = v
                .get("external_port")
                .and_then(|x| x.as_u64())
                .map(|n| n.clamp(1, 65535) as u16)
                .unwrap_or(internal);
            let lease: u32 = v.get("lease").and_then(|x| x.as_u64()).unwrap_or(3600) as u32;
            let client_ip = v
                .get("client_ip")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let (upnp, pmp) = {
                let pm = state.portmap.lock().unwrap();
                (pm.upnp.clone(), pm.pmp.clone())
            };
            if upnp.is_empty() && pmp.is_empty() {
                return serde_json::json!({
                    "ok": false,
                    "error": "尚未发现端口映射设备，请先 POST /api/portmap {\"action\":\"discover\"}"
                });
            }
            let mut results: Vec<serde_json::Value> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            let mut any = false;
            for dev in &upnp {
                let m = rlinker_core::portmap::PortMapping {
                    client_ip: if client_ip.is_empty() {
                        dev.local_ip.to_string()
                    } else {
                        client_ip.clone()
                    },
                    public_port: external,
                    private_port: internal,
                    protocol: proto,
                    enabled: true,
                    description: format!("rlinker tunnel {}", proto.as_str()),
                    lease_duration: lease,
                };
                let ok = rlinker_rt::portmap::upnp_add_mapping(dev, &m).await;
                if ok {
                    any = true;
                    state.portmap.lock().unwrap().added.push(m);
                } else {
                    errors.push(format!(
                        "UPnP 网关 {} 添加 {} {}:{} 失败",
                        dev.gateway,
                        proto.as_str(),
                        external,
                        internal
                    ));
                }
                results.push(serde_json::json!({
                    "kind": "Upnp",
                    "gateway": dev.gateway.to_string(),
                    "wan_ip": dev.wan_ip.map(|i| i.to_string()),
                    "internal_port": internal,
                    "external_port": external,
                    "protocol": proto.as_str(),
                    "ok": ok,
                }));
            }
            for dev in &pmp {
                match rlinker_rt::portmap::pmp_add_mapping(dev, proto, internal, external, lease).await {
                    Some(ext) => {
                        any = true;
                        state.portmap.lock().unwrap().added.push(
                            rlinker_core::portmap::PortMapping {
                                client_ip: client_ip.clone(),
                                public_port: ext,
                                private_port: internal,
                                protocol: proto,
                                enabled: true,
                                description: format!("rlinker tunnel {}", proto.as_str()),
                                lease_duration: lease,
                            },
                        );
                        results.push(serde_json::json!({
                            "kind": "Pmp",
                            "gateway": dev.gateway.to_string(),
                            "wan_ip": dev.wan_ip.map(|i| i.to_string()),
                            "internal_port": internal,
                            "external_port": ext,
                            "protocol": proto.as_str(),
                            "ok": true,
                        }));
                    }
                    None => {
                        errors.push(format!(
                            "NAT-PMP 网关 {} 添加 {} {}:{} 失败",
                            dev.gateway,
                            proto.as_str(),
                            external,
                            internal
                        ));
                        results.push(serde_json::json!({
                            "kind": "Pmp",
                            "gateway": dev.gateway.to_string(),
                            "wan_ip": dev.wan_ip.map(|i| i.to_string()),
                            "internal_port": internal,
                            "external_port": external,
                            "protocol": proto.as_str(),
                            "ok": false,
                        }));
                    }
                }
            }
            serde_json::json!({"ok": any, "results": results, "errors": errors})
        }
        "delete" => {
            let proto = match rlinker_core::portmap::PortProto::parse(
                v.get("protocol").and_then(|x| x.as_str()).unwrap_or("udp"),
            ) {
                Some(p) => p,
                None => {
                    return serde_json::json!({"ok": false, "error": "protocol 只能是 udp 或 tcp"})
                }
            };
            let external: u16 = match v.get("external_port").and_then(|x| x.as_u64()) {
                Some(n) if n > 0 && n <= 65535 => n as u16,
                _ => return serde_json::json!({"ok": false, "error": "external_port 必须在 1..=65535"}),
            };
            let (upnp, pmp) = {
                let pm = state.portmap.lock().unwrap();
                (pm.upnp.clone(), pm.pmp.clone())
            };
            let mut any = false;
            let mut results: Vec<serde_json::Value> = Vec::new();
            for dev in &upnp {
                let ok = rlinker_rt::portmap::upnp_delete_mapping(dev, external, proto).await;
                any = any || ok;
                results.push(serde_json::json!({"kind": "Upnp", "gateway": dev.gateway.to_string(), "ok": ok}));
            }
            for dev in &pmp {
                let ok = rlinker_rt::portmap::pmp_delete_mapping(dev, proto, external).await;
                any = any || ok;
                results.push(serde_json::json!({"kind": "Pmp", "gateway": dev.gateway.to_string(), "ok": ok}));
            }
            {
                let mut pm = state.portmap.lock().unwrap();
                pm.added.retain(|m| !(m.public_port == external && m.protocol == proto));
            }
            serde_json::json!({"ok": any, "results": results})
        }
        "list" => {
            let upnp = {
                let pm = state.portmap.lock().unwrap();
                pm.upnp.clone()
            };
            if upnp.is_empty() {
                return serde_json::json!({"ok": false, "error": "尚无 UPnP 设备，请先 POST /api/portmap {\"action\":\"discover\"}"});
            }
            let mut out = Vec::new();
            for dev in &upnp {
                out.extend(rlinker_rt::portmap::upnp_get_mappings(dev).await);
            }
            state.portmap.lock().unwrap().mappings = out.clone();
            serde_json::json!({"ok": true, "mappings": out})
        }
        other => serde_json::json!({
            "ok": false,
            "error": format!("未知 action: {other}（支持 discover / add / delete / list）")
        }),
    }
}

/// 运行期配置文件路径：**部署根**（影子目录安全，见 [`agent_base_dir`]）。
/// 文件缺失时按命令行/默认值跑，`/api/config` 保存会生成它。
pub(crate) fn agent_config_path() -> std::path::PathBuf {
    agent_base_dir().join("rlinker-agent.config.json")
}

/// 候选信令地址（C# `SignInClientTransfer.SignInTask`：`[Host, Host1, ..Hosts]`，空项跳过）。
/// 返回 `(host, port)`：主地址用 `server_host` + `control_port`；备用项可写 `ip`/`域名`/`ip:port`（无端口用 `control_port`）。
pub(crate) fn signin_endpoints(cfg: &AgentConfig) -> Vec<(String, u16)> {
    fn parse_one(s: &str, default_port: u16) -> Option<(String, u16)> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        match s.rsplit_once(':') {
            Some((h, ps)) if !h.contains(':') => match ps.parse::<u16>() {
                Ok(p) if p > 0 => Some((h.to_string(), p)),
                _ => Some((s.to_string(), default_port)),
            },
            _ => Some((s.to_string(), default_port)),
        }
    }
    let mut out: Vec<(String, u16)> = Vec::new();
    let primary = cfg.server_host.trim();
    if !primary.is_empty() {
        out.push((primary.to_string(), cfg.control_port));
    }
    if let Some(e) = parse_one(&cfg.server_host1, cfg.control_port) {
        out.push(e);
    }
    for h in &cfg.server_hosts {
        if let Some(e) = parse_one(h, cfg.control_port) {
            out.push(e);
        }
    }
    out
}

/// 第 183 步：C# `SignInClientServerInfo`（`linker.messenger.signin\Config.cs:39`，7 个成员）——
/// `rlinker-agent.config.json` 的 `Servers[]` 数组元素（字段名照 C# PascalCase）。
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AgentServerCfg {
    #[serde(default, rename = "Name")]
    pub name: String,
    #[serde(default, rename = "Host")]
    pub host: String,
    #[serde(default, rename = "Host1")]
    pub host1: String,
    #[serde(default, rename = "Hosts")]
    pub hosts: Vec<String>,
    #[serde(default, rename = "UserId")]
    pub user_id: String,
    #[serde(default, rename = "SuperKey")]
    pub super_key: String,
    #[serde(default, rename = "SuperPassword")]
    pub super_password: String,
}

/// 第 183 步：`Servers[0]` → 扁平字段（载入配置后调；`Servers[0]` 有值才覆盖）。
pub fn servers_apply_first(cfg: &mut AgentConfig) {
    let Some(s) = cfg.servers.first() else { return };
    if !s.host.trim().is_empty() {
        cfg.server_host = s.host.clone();
    }
    if !s.host1.trim().is_empty() {
        cfg.server_host1 = s.host1.clone();
    }
    if !s.hosts.is_empty() {
        cfg.server_hosts = s.hosts.clone();
    }
    if !s.user_id.trim().is_empty() {
        cfg.userid = s.user_id.clone();
    }
    if !s.super_key.is_empty() {
        cfg.super_key = s.super_key.clone();
        cfg.super_password = s.super_password.clone();
    }
}

/// 第 183 步：扁平字段 → `Servers[0]`（落盘前调；数组为空则新建一项）。
pub fn servers_sync_first(cfg: &mut AgentConfig) {
    if cfg.servers.is_empty() {
        cfg.servers.push(AgentServerCfg::default());
    }
    let s = &mut cfg.servers[0];
    s.host = cfg.server_host.clone();
    s.host1 = cfg.server_host1.clone();
    s.hosts = cfg.server_hosts.clone();
    s.user_id = cfg.userid.clone();
    s.super_key = cfg.super_key.clone();
    s.super_password = cfg.super_password.clone();
}

/// 写运行期配置（pretty JSON，无 BOM）：面板「保存配置」与「登录后回写服务端分配的机 ID」共用。
pub(crate) fn save_agent_config(cfg: &AgentConfig) -> Result<std::path::PathBuf, String> {
    let path = agent_config_path();
    // 第 183 步：落盘前先把扁平字段回写进 C# 形态的 `Servers[0]`
    let mut out = cfg.clone();
    servers_sync_first(&mut out);
    let text = serde_json::to_string_pretty(&out).map_err(|e| format!("序列化配置失败：{e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("写 {} 失败：{e}", path.display()))?;
    // 第 160 步：C# `config.Data.Update()` —— 配置每写一次 `DataVersion`（`VersionManager`）+1
    bump_config_data_version();
    Ok(path)
}

/// 第 160 步：C# `FileConfig.Data.DataVersion`（`VersionManager`，`linker.libs\VersionManager.cs`）。
/// `ConfigApiController.Get` 用它做「自上次拉取后有没有变」的判别（`Eq(hash)` → 没变的那段回 `null`）。
static CONFIG_DATA_VERSION: AtomicU64 = AtomicU64::new(1);
/// 第 160 步：C# `RunningConfigInfo.DataVersion`（运行期段：forward / firewall / socks5 …）。
static RUNNING_DATA_VERSION: AtomicU64 = AtomicU64::new(1);

/// C# `VersionManager.Value`
pub fn config_data_version() -> u64 {
    CONFIG_DATA_VERSION.load(Ordering::Relaxed)
}
pub fn running_data_version() -> u64 {
    RUNNING_DATA_VERSION.load(Ordering::Relaxed)
}
fn bump_config_data_version() {
    // C# `Increment`：`Interlocked.Increment` 超出 `ulong.MaxValue - ushort.MaxValue` 就回 1（这里同）
    let prev = CONFIG_DATA_VERSION.fetch_add(1, Ordering::Relaxed);
    if prev >= u64::MAX - u16::MAX as u64 {
        CONFIG_DATA_VERSION.store(1, Ordering::Relaxed);
    }
}
fn bump_running_data_version() {
    let prev = RUNNING_DATA_VERSION.fetch_add(1, Ordering::Relaxed);
    if prev >= u64::MAX - u16::MAX as u64 {
        RUNNING_DATA_VERSION.store(1, Ordering::Relaxed);
    }
}

/// 第 157 步：C# `ConfigApiController.GetConfig` 里用到的「本机客户端配置」快照
/// （`config.Data.Client` 的那几个字段 + `AccessStore` + `CApi` + `Updater`）。
pub fn export_source(state: &AppState) -> rlinker_core::config_export::ExportSource {
    use std::sync::atomic::Ordering;
    let c = state.config.lock().unwrap().clone();
    let api_password = state
        .api_password
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_default();
    rlinker_core::config_export::ExportSource {
        id: c.machine_id.clone(),
        name: c.machine_name.clone(),
        api_password,
        web_port: c.web_port as i32,
        // C# `ApiClientInfo.WebRoot` 默认 `./web/`；本项目内嵌前端没有 web 根 → 交给 core 填默认
        web_root: String::new(),
        full_access: state.access_full.load(Ordering::Relaxed),
        access_bits: state
            .access_bits
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default(),
        group_id: c.group_id.clone(),
        group_password: c.group_password.clone(),
        server_host: c.server_host.clone(),
        server_host1: c.server_host1.clone(),
        server_hosts: c.server_hosts.clone(),
        userid: c.userid.clone(),
        super_key: c.super_key.clone(),
        super_password: c.super_password.clone(),
        only_node: c.only_node,
        updater_sync2_server: state.updater.sync2_server(),
    }
}

/// 第 159 步：C# `ConfigApiController.Export`（`:165-207`）的打包部分 ——
/// 1) 把**部署根**下的程序文件复制到 `<base>/web/client-node-export/`；
///    ★ 与 C# 的偏差：C# 只排 `configs`/`logs`；我们把**运行期状态/密钥**（`Log`、`Config`（证书与会话）、`Upgrade`、
///      `web`、`*.config.json`、`*.db*`、`*.pem`/`*.key`、`*.log`）也排除 —— 导出包不能带本机证书/会话/口令；
/// 2) 写 `configs/client.json` + `configs/common.json`（明文 pretty JSON；C# Release 是 `base64(AES(json))`）；
/// 3) 用 `rlinker_rt::export_resolver::zip_dir` 打成 `<base>/web/client-node-export.zip`；
/// 4) 删临时目录；返回 `(zip 路径, entry 数)`。
fn export_zip(exported: &serde_json::Value) -> Result<(std::path::PathBuf, usize), String> {
    let base = agent_base_dir();
    let web = base.join("web");
    std::fs::create_dir_all(&web).map_err(|e| format!("创建 {} 失败：{e}", web.display()))?;
    let root = web.join("client-node-export");
    let zip_path = web.join("client-node-export.zip");
    let _ = std::fs::remove_dir_all(&root);
    if let Err(e) = std::fs::remove_file(&zip_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log::warn!("导出前删除旧 zip {} 失败（继续）：{e}", zip_path.display());
        }
    }
    std::fs::create_dir_all(&root).map_err(|e| format!("创建 {} 失败：{e}", root.display()))?;
    let copied = copy_program_dir(&base, &root)?;
    let cfg_dir = root.join("configs");
    std::fs::create_dir_all(&cfg_dir).map_err(|e| format!("创建 {} 失败：{e}", cfg_dir.display()))?;
    let client = exported
        .get("Client")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let common = exported
        .get("Common")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    for (name, val) in [("client.json", &client), ("common.json", &common)] {
        let text = serde_json::to_string_pretty(val)
            .map_err(|e| format!("序列化 configs/{name} 失败：{e}"))?;
        let p = cfg_dir.join(name);
        std::fs::write(&p, text).map_err(|e| format!("写 {} 失败：{e}", p.display()))?;
    }
    let entries = rlinker_rt::export_resolver::zip_dir(&root, &zip_path)?;
    let _ = std::fs::remove_dir_all(&root);
    log::debug!("配置导出 zip 完成：复制 {copied} 个文件，共 {entries} 个 entry");
    Ok((zip_path, entries))
}

/// 复制部署根下的程序文件（见 [`export_zip`] 的排除规则）。
fn copy_program_dir(base: &std::path::Path, dst: &std::path::Path) -> Result<usize, String> {
    fn skip_dir(name: &str) -> bool {
        matches!(
            name,
            "client-node-export" | "Config" | "configs" | "Log" | "logs" | "Upgrade" | "Update"
                | "web" | "run" | "target"
        )
    }
    fn skip_file(name: &str) -> bool {
        let l = name.to_ascii_lowercase();
        l.ends_with(".config.json")
            || l.ends_with(".db")
            || l.ends_with(".db-wal")
            || l.ends_with(".db-shm")
            || l.ends_with(".pem")
            || l.ends_with(".key")
            || l.ends_with(".log")
            || l.ends_with(".tmp")
    }
    fn walk(src: &std::path::Path, dst: &std::path::Path, n: &mut usize) -> Result<(), String> {
        let entries = std::fs::read_dir(src).map_err(|e| format!("读 {} 失败：{e}", src.display()))?;
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let from = e.path();
            let to = dst.join(&name);
            let meta = match e.metadata() {
                Ok(m) => m,
                Err(err) => {
                    log::warn!("导出时跳过 {}（取元数据失败：{err}）", from.display());
                    continue;
                }
            };
            if meta.is_dir() {
                if skip_dir(&name) {
                    continue;
                }
                std::fs::create_dir_all(&to)
                    .map_err(|err| format!("创建 {} 失败：{err}", to.display()))?;
                walk(&from, &to, n)?;
            } else {
                if skip_file(&name) {
                    continue;
                }
                std::fs::copy(&from, &to)
                    .map_err(|err| format!("复制 {} → {} 失败：{err}", from.display(), to.display()))?;
                *n += 1;
            }
        }
        Ok(())
    }
    let mut n = 0usize;
    walk(base, dst, &mut n)?;
    Ok(n)
}

/// 第 158 步：C# `ConfigApiController.InstallSave` 里「拿到导出的 `{Client, Common}` JSON 之后套进本机配置」的映射
/// （C# 那边是 `config.Save(json)` 按段覆盖 `client.json`/`common.json`；本项目是扁平一份配置，这里逐项映射）。
/// 返回被套用的字段名（日志用）。
pub fn apply_export_json(cfg: &mut AgentConfig, v: &serde_json::Value) -> Vec<&'static str> {
    let mut applied: Vec<&'static str> = Vec::new();
    let gs = |obj: &serde_json::Value, k: &str| -> String {
        obj.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
    };
    let Some(client) = v.get("Client") else {
        return applied;
    };
    let id = gs(client, "Id");
    if !id.trim().is_empty() {
        cfg.machine_id = id;
        applied.push("machine_id");
    }
    let name = gs(client, "Name");
    if !name.trim().is_empty() {
        cfg.machine_name = name;
        applied.push("machine_name");
    }
    if let Some(capi) = client.get("CApi") {
        let pw = gs(capi, "ApiPassword");
        if !pw.is_empty() {
            cfg.api_password = pw;
            applied.push("api_password");
        }
        if let Some(p) = capi.get("WebPort").and_then(|x| x.as_i64()) {
            if (1..=65535).contains(&p) {
                cfg.web_port = p as u16;
                applied.push("web_port");
            }
        }
    }
    if let Some(f) = client.get("FullAccess").and_then(|x| x.as_bool()) {
        cfg.access_full = f;
        applied.push("access_full");
    }
    if let Some(bits) = client
        .get("AccessBits")
        .and_then(rlinker_core::config_export::bit_array_from_json)
    {
        cfg.access_bits = Some(bits);
        applied.push("access_bits");
    }
    if let Some(g0) = client.get("Groups").and_then(|x| x.as_array()).and_then(|a| a.first()) {
        let gid = gs(g0, "Id");
        if !gid.trim().is_empty() {
            cfg.group_id = gid;
            cfg.group_password = gs(g0, "Password");
            applied.push("group");
        }
    }
    if let Some(s0) = client.get("Servers").and_then(|x| x.as_array()).and_then(|a| a.first()) {
        let host = gs(s0, "Host");
        if !host.trim().is_empty() {
            cfg.server_host = host;
            applied.push("server_host");
        }
        let host1 = gs(s0, "Host1");
        if !host1.trim().is_empty() {
            cfg.server_host1 = host1;
            applied.push("server_host1");
        }
        if let Some(hs) = s0.get("Hosts").and_then(|x| x.as_array()) {
            let list: Vec<String> = hs
                .iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_string())
                .collect();
            if !list.is_empty() {
                cfg.server_hosts = list;
                applied.push("server_hosts");
            }
        }
        let uid = gs(s0, "UserId");
        if !uid.trim().is_empty() {
            cfg.userid = uid;
            applied.push("userid");
        }
        let sk = gs(s0, "SuperKey");
        if !sk.is_empty() {
            cfg.super_key = sk;
            cfg.super_password = gs(s0, "SuperPassword");
            applied.push("super");
        }
    }
    applied
}

/// C# `SignInClientTransfer.GetNewId()`（`12 NewId`）：向服务端要 24 hex 新 Id；
/// 未登录/超时 → 本地生成**同形** ObjectId（C# 由服务端给，本条为偏差，见审计 §二）。
pub async fn new_machine_id(state: &Arc<AppState>) -> String {
    if let Some(t) = state.get_transfer() {
        let id = t.signal.signin_new_id().await;
        if !id.trim().is_empty() {
            return id;
        }
        log::warn!("配置导出：向服务端要新 Id 失败（未连接或 3s 超时），改本地生成同形 24 hex");
    } else {
        log::warn!("配置导出：尚未登录信令，新 Id 改本地生成同形 24 hex（C# 由服务端 NewId 给）");
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let rnd = rand::random::<u64>().to_le_bytes();
    rlinker_core::signin_signal::new_object_id(
        now_secs,
        [rnd[0], rnd[1], rnd[2], rnd[3], rnd[4]],
        rand::random::<u32>(),
    )
}

/// 第 169 步：C# `ActionClientStore.TryAddActionArg`（`ActionClientStore.cs:39`）的取值选择：
/// ① 动态参数 `Action.Arg` 非空白 → 用它；② 否则静态参数 `Action.Args[host]`（本项目单 host → `action_arg`）；
/// ③ 都没有 → `None`（登录 args 里不加 `SNLTTY_ACTION_ARGS`）。
pub fn action_arg_for_login_parts(dynamic: &str, static_arg: &str) -> Option<String> {
    if !dynamic.trim().is_empty() {
        return Some(dynamic.to_string());
    }
    if !static_arg.trim().is_empty() {
        return Some(static_arg.to_string());
    }
    None
}

/// 从 `AppState` 取两个动作参数并套 `action_arg_for_login_parts`（拼登录 args 时用）。
pub fn action_arg_for_login(state: &AppState) -> Option<String> {
    let d = state.action_dyn_arg.lock().unwrap().clone();
    let s = state.action_arg.lock().unwrap().clone();
    action_arg_for_login_parts(&d, &s)
}

/// 第 169 步：往登录 args 追加 `SNLTTY_ACTION_ARGS`（C# `SignInArgsAction.Invoke` → `TryAddActionArg`）。
/// 登录重试循环与 `ReSignIn` 两条路径都调它（C# 每次 `SignIn` 都跑 `SignInArgsTransfer.Invoke`）。
pub fn append_action_arg(state: &AppState, args: &mut Vec<(String, String)>) -> Option<String> {
    let a = action_arg_for_login(state)?;
    if rlinker_core::signin_signal::push_action_arg(args, &a) {
        log::info!(
            "登录参数已带 {}={}",
            rlinker_core::signin_signal::ACTION_ARG_KEY,
            a
        );
        Some(a)
    } else {
        None
    }
}

/// 第 208 步：往登录 args 追加 `appver`（程序版本 = `Cargo.toml` 的版本号，如 0.1.31）。
///
/// `SignInfo.Version` 是 C# 的 `VersionHelper.Version`（= 协议版本 v2.0.22），与程序版本是两回事；
/// C# 没有「程序版本」字段 → 这是本项目自加的 args 键（对 C# 服务端只是多一个字典键，无害）。
/// 服务端 `1 List` 回包保留它、面板「版本」列读 `args.appver` 显示程序版本。
pub fn append_appver(args: &mut Vec<(String, String)>) {
    if !args.iter().any(|(k, _)| k == "appver") {
        args.push(("appver".to_string(), env!("CARGO_PKG_VERSION").to_string()));
    }
}

/// C# 各 `*ClientStore` 里「运行时状态 = 落盘数据」的子系统（第 156 步）：
/// 启动时从 `AgentConfig` 灌进运行时（C# 构造时 `liteCollection.FindAll()` / `config.Data.Client.X`），
/// 变更后写回配置并落盘（C# 每次 `Insert/Update/UpdateMany` + `runningConfig.Data.Update()`）。
///
/// 覆盖：`forward_items`（LiteDB `forward`）、`firewall_rules`+`firewall_state`（LiteDB `firewall` +
/// `RunningConfigInfo.Firewall.State`）、`wakeups`（LiteDB `wakeup`）、`plans`（LiteDB `plan`）、
/// `action_arg`（`client.Action.Arg`）、`socks5_port`（`Socks5.Port`）、
/// `access_bits`+`access_full`（`AccessStore`）、`api_password`（`CApi.ApiPassword`）。
pub fn load_subsystems(state: &AppState) {
    use std::sync::atomic::Ordering;
    let c = state.config.lock().unwrap().clone();
    *state.forward_items.lock().unwrap() = c.forward_items.clone();
    *state.firewall_rules.lock().unwrap() = c.firewall_rules.clone();
    // 第 178 步：C# `FirewallRuleInfo.Checked`（本地持久态）
    *state.firewall_checked.lock().unwrap() = c.firewall_checked.iter().cloned().collect();
    state.firewall_state.store(c.firewall_state, Ordering::Relaxed);
    *state.wakeups.lock().unwrap() = c.wakeups.clone();
    *state.plans.lock().unwrap() = c.plans.clone();
    *state.action_arg.lock().unwrap() = c.action_arg.clone();
    *state.action_dyn_arg.lock().unwrap() = c.action_dyn_arg.clone();
    *state.socks5_port.lock().unwrap() = c.socks5_port;
    state.access_full.store(c.access_full, Ordering::Relaxed);
    *state.access_bits.lock().unwrap() = c.access_bits.clone();
    *state.api_password.lock().unwrap() = if c.api_password.is_empty() {
        None
    } else {
        Some(c.api_password.clone())
    };
    // 第 163 步：C# `meshStore.MeshHistory.History`（`RunningConfig.Data.MeshHistory`）
    *state.mesh_history.lock().unwrap() = c.mesh_history.clone();
    // C# `FirewallTransfer` 起手就把规则灌进引擎（`linkerFirewall.BuildRules` + `SetState`）
    firewall_rebuild_rules(state);
    log::info!(
        "子系统配置已载入：forward_items={} firewall_rules={} state={} wakeups={} plans={} socks5_port={}",
        c.forward_items.len(),
        c.firewall_rules.len(),
        c.firewall_state,
        c.wakeups.len(),
        c.plans.len(),
        c.socks5_port
    );
}

/// 把运行时子系统状态写回 `AgentConfig` 并落盘；**没有变化时立即返回 `false`、不写盘**
/// （每 5s 由 `spawn_subsystem_persist` 兜底调用，HTTP 端点变更后也会直接调一次）。
pub fn flush_subsystems(state: &AppState) -> bool {
    use std::sync::atomic::Ordering;
    // 先把运行时的值取出来（各自短暂上锁，**不在持有它们时**去拿 `config` 锁）
    let forward_items = state.forward_items.lock().unwrap().clone();
    let firewall_rules = state.firewall_rules.lock().unwrap().clone();
    // 第 178 步：勾选集合落盘（排序保证稳定，不会因为 HashSet 顺序每 5s 误判「有变化」）
    let firewall_checked: Vec<String> = {
        let mut v: Vec<String> = state.firewall_checked.lock().unwrap().iter().cloned().collect();
        v.sort();
        v
    };
    let firewall_state = state.firewall_state.load(Ordering::Relaxed);
    let wakeups = state.wakeups.lock().unwrap().clone();
    let plans = state.plans.lock().unwrap().clone();
    let action_arg = state.action_arg.lock().unwrap().clone();
    let action_dyn_arg = state.action_dyn_arg.lock().unwrap().clone();
    let socks5_port = *state.socks5_port.lock().unwrap();
    let access_full = state.access_full.load(Ordering::Relaxed);
    let access_bits = state.access_bits.lock().unwrap().clone();
    let api_password = state
        .api_password
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_default();
    // 第 163 步：mesh 历史（`MeshStore.RemoveHistorys` 后靠它落盘）
    let mesh_history = state.mesh_history.lock().unwrap().clone();

    let snapshot = {
        let mut c = state.config.lock().unwrap();
        if c.forward_items == forward_items
            && c.firewall_rules == firewall_rules
            && { let mut x = c.firewall_checked.clone(); x.sort(); x == firewall_checked }
            && c.firewall_state == firewall_state
            && c.wakeups == wakeups
            && c.plans == plans
            && c.action_arg == action_arg
            && c.action_dyn_arg == action_dyn_arg
            && c.socks5_port == socks5_port
            && c.access_full == access_full
            && c.access_bits == access_bits
            && c.api_password == api_password
            && c.mesh_history == mesh_history
        {
            return false;
        }
        c.forward_items = forward_items;
        c.firewall_rules = firewall_rules;
        c.firewall_checked = firewall_checked;
        c.firewall_state = firewall_state;
        c.wakeups = wakeups;
        c.plans = plans;
        c.action_arg = action_arg;
        c.action_dyn_arg = action_dyn_arg;
        c.socks5_port = socks5_port;
        c.access_full = access_full;
        c.access_bits = access_bits;
        c.api_password = api_password;
        c.mesh_history = mesh_history;
        c.clone()
    };
    match save_agent_config(&snapshot) {
        Ok(path) => {
            // 第 160 步：子系统的落盘字段就是 C# 的「运行期段」（`RunningConfigInfo`：Forwards/Firewall/Socks5）→ 运行期版本 +1
            bump_running_data_version();
            log::debug!("子系统配置已落盘：{}", path.display());
            true
        }
        Err(e) => {
            // 失败也要说清三要素：做什么 / 为什么 / 关键上下文
            log::warn!(
                "保存子系统配置失败（forward_items={} firewall={} wakeups={} plans={}）：{e}",
                snapshot.forward_items.len(),
                snapshot.firewall_rules.len(),
                snapshot.wakeups.len(),
                snapshot.plans.len()
            );
            false
        }
    }
}

/// 第 156 步：5s 一次的兜底落盘（只在真的变了才写盘）—— 覆盖没走 HTTP 端点的变更路径
/// （信令事件 `ForwardNotify`/`WakeupNotify`/`PlanAdd`/`AccessBitsUpdate` 等，C# 那边是直接写库）。
/// 每轮只做**内存比对**，无磁盘读、无网络；没变化时不写盘。
pub fn spawn_subsystem_persist(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            flush_subsystems(&state);
        }
    });
}

fn authorized(headers: &str, query: &str, token: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    if headers.contains(&format!("authorization: bearer {}", token.to_lowercase()))
        || headers.contains(&format!("x-token: {}", token.to_lowercase()))
    {
        return true;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" && v == token {
                return true;
            }
        }
    }
    false
}

async fn respond_json<S>(stream: &mut S, code: u16, body: &str) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

/// 静态资源（面板 css / js）：不缓存（面板随二进制更新）。
async fn respond_asset<S>(
    stream: &mut S,
    content_type: &str,
    body: &str,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

/// 文件下载（证书 PEM / 一键导入信任脚本）：`Content-Disposition: attachment`。
async fn respond_download<S>(
    stream: &mut S,
    filename: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

async fn respond_html<S>(stream: &mut S, html: &str) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

/// 管理面板静态资源（与同生态面板同套主题/弹窗范式：`Pek.RDbProxy/res`、`Pek.RPanlServer/web`）
const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_CSS: &str = include_str!("../web/app.css");
const APP_JS: &str = include_str!("../web/app.js");


#[cfg(test)]
mod tests {
    use super::*;

    /// 第 106 步：C# `NetworkHelper.GetEndPoint(host, 1802)` 的 host 拆分 ——
    /// 无 `:` → 默认端口 1802；`host:port` → 取该端口（C# `hostArr.Length == 2` 才拆）。
    #[test]
    fn relay_host_split_matches_csharp_get_endpoint() {
        assert_eq!(
            split_host_port("1.2.3.4", 1802),
            ("1.2.3.4".to_string(), 1802)
        );
        assert_eq!(
            split_host_port("1.2.3.4:1900", 1802),
            ("1.2.3.4".to_string(), 1900)
        );
        assert_eq!(
            split_host_port("relay.example.com", 1802),
            ("relay.example.com".to_string(), 1802)
        );
        assert_eq!(
            split_host_port("relay.example.com:1803", 1802),
            ("relay.example.com".to_string(), 1803)
        );
        // C# `host.Split(':')` 长度不是 2 时不拆（IPv6 字面量走这一支）
        assert_eq!(split_host_port("::1", 1802), ("::1".to_string(), 1802));
    }

    /// `/api/updater/*` 的 JSON 帮手：字段名跟 C# DTO 的 7 个成员一一对应（蛇形）；
    /// `UpdaterConfirmInfo` / `param.Content` 的解析容错。
    #[test]
    fn updater_json_helpers_match_csharp_fields() {
        let info = rlinker_core::updater_signal::UpdaterInfo170 {
            machine_id: Some("A".to_string()),
            version: Some("v1.0.0".to_string()),
            status: 3,
            length: 100,
            current: 40,
            server_version: Some("v2.0.22".to_string()),
            sync2_server: true,
        };
        let j = updater_info170_json(&info);
        assert_eq!(j["machine_id"], "A");
        assert_eq!(j["version"], "v1.0.0");
        assert_eq!(j["status"], 3);
        assert_eq!(j["length"], 100);
        assert_eq!(j["current"], 40);
        assert_eq!(j["server_version"], "v2.0.22");
        assert_eq!(j["sync2_server"], true);
        // 空对象（C# `new UpdaterInfo170{}`）→ 各字段 null / 0 / false
        let empty = updater_info170_json(&Default::default());
        assert!(empty["machine_id"].is_null() && empty["version"].is_null());
        assert_eq!(empty["status"], 0);
        assert_eq!(empty["sync2_server"], false);

        let msg = rlinker_core::updater_signal::UpdaterInfo {
            version: Some("v1.0.0".to_string()),
            msg: Some(vec!["a".to_string(), "b".to_string()]),
            date_time: Some("2026-12-24 00:00:00".to_string()),
            machine_id: None,
            status: 2,
            length: 0,
            current: 0,
        };
        let jm = updater_info_json(&msg);
        assert_eq!(jm["version"], "v1.0.0");
        assert_eq!(jm["msg"][1], "b");
        assert_eq!(jm["date_time"], "2026-12-24 00:00:00");
        assert!(jm["machine_id"].is_null(), "C# `Msg` 的 MachineId 未赋值 → null");

        let c = updater_confirm_from_json(&serde_json::json!({
            "machine_id": "B", "version": "v1", "all": true, "group_all": false
        }));
        assert_eq!(c.machine_id.as_deref(), Some("B"));
        assert_eq!(c.version.as_deref(), Some("v1"));
        assert!(c.all);
        assert!(!c.group_all);
        let d = updater_confirm_from_json(&serde_json::json!({}));
        assert!(d.machine_id.is_none() && d.version.is_none() && !d.all && !d.group_all);

        // C# `param.Content`：裸字符串 / 对象 / 缺省
        assert_eq!(updater_content_from_json(&serde_json::json!("X")), "X");
        assert_eq!(
            updater_content_from_json(&serde_json::json!({"machine_id": "Y"})),
            "Y"
        );
        assert_eq!(updater_content_from_json(&serde_json::json!({})), "");
    }

    /// 第 138 步：`effective_discoverys` = C# `TuntapDiscoveryTransfer.BuildDefaults`
    /// （空 → 全用预设；否则保存的 ∪ 预设，按 Name 去重，保存项优先）。
    #[test]
    fn effective_discoverys_matches_csharp_build_defaults() {
        let mut cfg: AgentConfig = serde_json::from_str(
            r#"{"machine_id":"A","server_host":"127.0.0.1","control_port":61802,"beacon_port":61803,"web_port":61804}"#,
        )
        .unwrap();
        assert!(cfg.vnet_discoverys.is_empty(), "默认配置没有保存过 discoverys");
        // 1) 空列表 → 6 个预设，全部 enabled、无 LanIps
        let got = effective_discoverys(&cfg);
        let names: Vec<&str> = got.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "mDNS",
                "SSDP",
                "LLMNR",
                "NBNS",
                "WS-Discovery",
                "Hikvision-SADP"
            ]
        );
        assert!(got.iter().all(|d| !d.disabled && d.lan_ips.is_empty()));

        // 2) 只保存了 mDNS（禁掉 + 指定网卡 IP）→ 保存项保留，其余预设补进来
        cfg.vnet_discoverys = vec![DiscoverySaveCfg {
            name: "mDNS".to_string(),
            disabled: true,
            lan_ips: vec!["192.168.1.5".to_string()],
        }];
        let got = effective_discoverys(&cfg);
        assert_eq!(got.len(), 6, "去重后仍是 6 项（保存项覆盖同名的预设）");
        assert_eq!(got[0].name, "mDNS");
        assert!(got[0].disabled);
        assert_eq!(got[0].lan_ips, vec!["192.168.1.5".to_string()]);
        assert!(got.iter().filter(|d| d.name == "mDNS").count() == 1);
        assert!(got.iter().any(|d| d.name == "SSDP" && !d.disabled));

        // 3) 空名字项被忽略
        cfg.vnet_discoverys = vec![DiscoverySaveCfg {
            name: "  ".to_string(),
            disabled: true,
            lan_ips: vec![],
        }];
        assert_eq!(effective_discoverys(&cfg).len(), 6);
    }

    /// 第 138 步：广播泛洪省流量护栏（同包 500ms 去重 + 每秒包数上限）。
    #[test]
    fn flood_guard_dedupes_and_rate_limits() {
        let mut g = FloodGuard::default();
        let pkt = b"broadcast-packet";
        let pkt2 = b"broadcast-packet-2";
        // 首包放行；同包 500ms 内再来 → 去重
        assert!(g.allow(pkt, 200, 1_000));
        assert!(!g.allow(pkt, 200, 1_200));
        assert!(!g.allow(pkt, 200, 1_499));
        // 超过 500ms 的同一包再放行
        assert!(g.allow(pkt, 200, 1_500));
        // 不同的包不受去重影响
        assert!(g.allow(pkt2, 200, 1_600));

        // 速率上限：pps=2 → 同一毫秒内第 3 个不同包被限（先补满令牌）
        let mut g2 = FloodGuard::default();
        let mut sent = 0;
        for i in 0..10u8 {
            // 用变化的第一个字节避免去重
            let mut p = vec![i; 32];
            p[1] = i;
            if g2.allow(&p, 2, 10_000) {
                sent += 1;
            }
        }
        assert_eq!(sent, 2, "同一毫秒内 pps=2 只放 2 个");

        // pps = 0 → 不限速（只去重）
        let mut g3 = FloodGuard::default();
        let mut sent3 = 0;
        for i in 0..10u8 {
            let mut p = vec![i; 32];
            p[1] = i;
            if g3.allow(&p, 0, 20_000) {
                sent3 += 1;
            }
        }
        assert_eq!(sent3, 10, "pps=0 不限速，全是不同包 → 全放行");
    }

    #[test]
    fn src_proxy_hash_is_stable_nonzero_and_distinct_per_peer() {
        // `test_ip` 的返回值：0 = 不支持源代理，所以哈希必须非零
        let a = src_proxy_hash("NODE-A");
        let b = src_proxy_hash("NODE-B");
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b, "不同机 ID 的哈希不同（同一哈希才能反查到唯一对端）");
        assert_eq!(a, src_proxy_hash("NODE-A"), "同机 ID 稳定");
        // 空机 ID 也不能回 0
        assert_ne!(src_proxy_hash(""), 0);
    }

    #[test]
    fn vnet_lans_and_nat_items_match_csharp_setnat_filter() {
        // DisableNat → 空
        assert!(nat_items_from_lans(&[], true).is_empty());
        let mk = |ip: &str, p: u8, map: &str, mp: u8, disabled: bool| VnetLanCfg {
            ip: ip.to_string(),
            prefix_length: p,
            disabled,
            map_ip: map.to_string(),
            map_prefix_length: mp,
            remark: String::new(),
        };
        let lans = vec![
            mk("192.168.1.0", 24, "", 0, false),        // MapIP = Any → 用 IP/PrefixLength
            mk("10.0.0.0", 8, "172.16.0.0", 12, false), // MapIP 非 Any → 用 MapIP/MapPrefixLength
            mk("0.0.0.0", 24, "", 0, false),            // IP = Any → 跳过
            mk("", 24, "", 0, false),                   // 空 → Any → 跳过
            mk("192.168.2.0", 24, "", 0, true),         // Disabled → 跳过
        ];
        let items = nat_items_from_lans(&lans, false);
        assert_eq!(
            items,
            vec![
                (Ipv4Addr::new(192, 168, 1, 0), 24),
                (Ipv4Addr::new(172, 16, 0, 0), 12),
            ]
        );
        // to_lan_info：前缀 0 → 24；map_prefix 缺省取 prefix
        let li = VnetLanCfg {
            ip: "10.1.2.0".into(),
            prefix_length: 16,
            ..Default::default()
        }
        .to_lan_info();
        assert_eq!(li.ip, Some([10, 1, 2, 0]));
        assert_eq!(li.prefix_length, 16);
        assert_eq!(li.map_prefix_length, 16, "map_prefix 0 → 取 prefix_length");
        assert_eq!(li.map_ip, Some([0, 0, 0, 0]), "空 map_ip → Any");
    }

    /// 第 155 步：C# `TuntapDiscoveryTransfer.BuildMaps` + `DiscoveryRelayTransfer.PrepareAddressMaps`
    /// —— `Lans.Where(MapIP != null && !Any)`，`MappedNetwork = IP`、`RealNetwork = MapIP`、`PrefixLength = PrefixLength`；
    /// **不筛 `Disabled`**（与 `SetMaps` 不同）；重叠项按顺序丢弃。
    #[test]
    fn discovery_maps_from_lans_matches_csharp_build_maps() {
        let mk = |ip: &str, p: u8, map: &str, mp: u8, disabled: bool| VnetLanCfg {
            ip: ip.to_string(),
            prefix_length: p,
            disabled,
            map_ip: map.to_string(),
            map_prefix_length: mp,
            remark: String::new(),
        };
        let lans = vec![
            // MapIP 非 Any → 收；前缀用 PrefixLength(24) 而不是 MapPrefixLength(16)
            mk("192.168.1.0", 24, "10.18.18.0", 16, false),
            // MapIP 空 / 0.0.0.0 = Any → 跳过
            mk("192.168.2.0", 24, "", 0, false),
            mk("192.168.3.0", 24, "0.0.0.0", 0, false),
            // Disabled 但 C# `BuildMaps` 不筛 → 仍收
            mk("192.168.4.0", 24, "10.19.0.0", 24, true),
            // IP = Any → 跳过
            mk("0.0.0.0", 24, "10.20.0.0", 24, false),
        ];
        let got = discovery_maps_from_lans(&lans);
        assert_eq!(got.len(), 2, "只有两条（含 Disabled 那条）");
        assert_eq!(got[0].mapped_network(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(got[0].real_network(), Ipv4Addr::new(10, 18, 18, 0));
        assert_eq!(got[0].prefix_length, 24, "用 LanInfo.PrefixLength");
        assert_eq!(got[1].mapped_network(), Ipv4Addr::new(192, 168, 4, 0));
        assert_eq!(got[1].real_network(), Ipv4Addr::new(10, 19, 0, 0));
        // PrepareAddressMaps：新加的 192.168.5.0 → 10.19.0.0 与 got[1] 的 real 重叠 → 丢弃
        let mut all = got.clone();
        all.push(
            rlinker_core::discovery::DiscoveryAddressMapEntry::create(
                Ipv4Addr::new(192, 168, 5, 0),
                Ipv4Addr::new(10, 19, 0, 0),
                24,
            )
            .unwrap(),
        );
        let prepared = rlinker_core::discovery::prepare_address_maps(&all);
        assert_eq!(prepared.len(), 2, "重叠的映射被跳过");
        assert_eq!(prepared[1].mapped_network(), Ipv4Addr::new(192, 168, 4, 0));
    }

    /// 第 151 步：C# `TuntapAdapter.SetMaps()` —— 数据源是**本机** `Lans`（不是对端），
    /// 过滤条件 `IP != Any && MapIP != Any && !Disabled`，`FakeIP = IP`、`RealIP = MapIP`。
    #[test]
    fn refresh_dst_map_uses_local_lans_like_csharp_setmaps() {
        use rlinker_core::tuntap_signal::LanInfo;
        let mut vn = VnetState::default();
        vn.local_lans = vec![
            // 有效：192.168.1.0/24 → 10.0.0.0/24（假网段 → 真网段）
            LanInfo {
                ip: Some([192, 168, 1, 0]),
                prefix_length: 24,
                map_ip: Some([10, 0, 0, 0]),
                map_prefix_length: 24,
                ..Default::default()
            },
            // MapIP == Any → 跳过
            LanInfo {
                ip: Some([192, 168, 2, 0]),
                prefix_length: 24,
                map_ip: Some([0, 0, 0, 0]),
                ..Default::default()
            },
            // Disabled → 跳过
            LanInfo {
                ip: Some([192, 168, 3, 0]),
                prefix_length: 24,
                map_ip: Some([10, 3, 0, 0]),
                map_prefix_length: 24,
                disabled: true,
                ..Default::default()
            },
        ];
        refresh_dst_map(&mut vn);
        // 命中映射：假 192.168.1.9 → 真 10.0.0.9
        assert_eq!(
            vn.dst_map.get_real_dst(Ipv4Addr::new(192, 168, 1, 9)),
            Ipv4Addr::new(10, 0, 0, 9)
        );
        // 未映射的网段原样返回
        assert_eq!(
            vn.dst_map.get_real_dst(Ipv4Addr::new(192, 168, 2, 9)),
            Ipv4Addr::new(192, 168, 2, 9)
        );
        assert_eq!(
            vn.dst_map.get_real_dst(Ipv4Addr::new(192, 168, 3, 9)),
            Ipv4Addr::new(192, 168, 3, 9)
        );

        // C# `RemoveMaps()`：停机后映射表清空
        remove_maps(&mut vn);
        assert!(vn.local_lans.is_empty());
        assert_eq!(
            vn.dst_map.get_real_dst(Ipv4Addr::new(192, 168, 1, 9)),
            Ipv4Addr::new(192, 168, 1, 9)
        );
    }

    /// 第 161 步：白名单 HTTP JSON（C# `WhiteListInfo`，PascalCase + `DateTime` 用 ISO-8601）→ 结构 → JSON 往返。
    #[test]
    fn wl_info_json_roundtrip_matches_csharp() {
        let v = serde_json::json!({
            "Id": 7, "Type": "all", "UserId": "u1", "MachineId": "M1", "Name": "n1", "Remark": "r",
            "AddTime": "2026-12-27T10:20:30", "UseTime": "2026-12-26T00:00:00",
            "EndTime": "2027-12-27T00:00:00.5", "TradeNo": "t1",
            "Nodes": ["a", "b"], "Bandwidth": 12.5
        });
        let info = wl_info_from_json(&v);
        assert_eq!(info.id, 7);
        assert_eq!(info.r#type, "all");
        assert_eq!(info.machine_id, "M1");
        assert_eq!(info.nodes, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(info.bandwidth, 12.5);
        let back = wl_info_json(&info);
        assert_eq!(back["Id"], 7);
        assert_eq!(back["Type"], "all");
        assert_eq!(back["AddTime"], "2026-12-27T10:20:30");
        assert_eq!(back["UseTime"], "2026-12-26T00:00:00");
        assert_eq!(back["EndTime"], "2027-12-27T00:00:00.5", "小数秒保留（去尾随 0）");
        assert_eq!(back["Nodes"], serde_json::json!(["a", "b"]));
        assert_eq!(back["Bandwidth"], 12.5);
        // 缺字段/坏时间 → 默认值（不 panic）
        let empty = wl_info_from_json(&serde_json::json!({"AddTime": "bad", "UseTime": 5}));
        assert_eq!(empty.id, 0);
        assert_eq!(empty.add_time.ticks, 0, "坏 ISO → 默认");
        assert_eq!(empty.use_time.ticks, 5, "数字按 ticks 收");
    }

    /// 第 160 步：C# `VersionManager`（`linker.libs\VersionManager.cs`）—— 配置/运行期各一个单调计数，
    /// `Eq(hash)` 就是 `hash == 当前值`（`ConfigApiController.Get` 的增量判别靠它）。
    #[test]
    fn data_version_counters_bump_monotonically() {
        let c0 = config_data_version();
        let r0 = running_data_version();
        bump_config_data_version();
        assert_eq!(config_data_version(), c0 + 1, "配置版本 +1");
        assert_eq!(running_data_version(), r0, "只动配置版本，运行期版本不变");
        bump_running_data_version();
        assert_eq!(running_data_version(), r0 + 1, "运行期版本 +1");
        // `Eq(hash)` 语义：等于当前值才算「没变」
        assert_eq!(config_data_version() == c0, false);
        assert_eq!(config_data_version() == c0 + 1, true);
    }

    /// 第 156 步：子系统配置统一落盘 —— 旧配置缺字段回落 C# 默认值；写→读字段不丢。
    #[test]
    fn agent_config_subsystem_fields_roundtrip() {
        // 旧配置（只有 5 个必填字段）→ 新字段回落默认
        let old = r#"{"machine_id":"","server_host":"127.0.0.1","control_port":61802,
            "beacon_port":61803,"web_port":61804}"#;
        let c: AgentConfig = serde_json::from_str(old).expect("旧配置应能解析");
        assert!(c.forward_items.is_empty());
        assert!(c.firewall_rules.is_empty());
        assert_eq!(c.firewall_state, 1, "C# `LinkerFirewallState.Disabled` = 1（恒放行）");
        assert!(c.wakeups.is_empty());
        assert!(c.plans.is_empty());
        assert_eq!(c.action_arg, "");
        assert_eq!(c.socks5_port, 1805, "C# `Socks5ConfigInfo.Port` 默认 1805");
        assert!(c.access_full, "C# `ConfigClientInfo.FullAccess` 默认 true");
        assert!(c.access_bits.is_none());
        assert_eq!(c.api_password, "");

        // 写→读：四张表 + 标量字段逐项比对
        let mut c = c;
        c.forward_items.push(rlinker_core::forward_signal::ForwardItemInfo {
            id: 7,
            name: "rdp".into(),
            machine_id: "NODE-B".into(),
            group_id: "default".into(),
            machine_name: "B".into(),
            bind_ip_address: Some([0, 0, 0, 0]),
            port: 3389,
            target_ep: Some(([192, 168, 1, 9], 3389)),
            started: true,
            buffer_size: 3,
            msg: String::new(),
            target_msg: String::new(),
        });
        c.firewall_rules.push(rlinker_core::firewall_signal::FirewallRuleInfo {
            id: "r1".into(),
            src_id: "NODE-A".into(),
            src_name: "A".into(),
            group_id: "default".into(),
            dst_cidr: "10.18.18.0/24".into(),
            dst_port: "80".into(),
            protocol: rlinker_core::firewall_signal::FIREWALL_PROTOCOL_TCP,
            action: 1,
            disabled: false,
            order_by: 1,
            remark: "web".into(),
        });
        c.firewall_state = 0;
        c.wakeups.push(rlinker_core::wakeup_signal::WakeupInfo {
            id: "w1".into(),
            kind: 1,
            name: "pc".into(),
            value: "00:11:22:33:44:55".into(),
            content: String::new(),
            remark: String::new(),
            running: false,
        });
        c.plans.push(rlinker_core::plan_signal::PlanInfo {
            id: 3,
            category: "ping".into(),
            key: "k".into(),
            handle: "h".into(),
            value: "v".into(),
            disabled: false,
            trigger_handle: "t".into(),
            method: 1,
            rule: "*/5 * * * *".into(),
        });
        c.action_arg = "arg-1".into();
        c.socks5_port = 1806;
        c.access_full = false;
        c.access_bits = Some(rlinker_core::access_signal::BitArrayWire::from_bits(
            66,
            &[0, 1, 25],
        ));
        c.api_password = "pw".into();

        let text = serde_json::to_string(&c).expect("序列化应成功");
        let back: AgentConfig = serde_json::from_str(&text).expect("反序列化应成功");
        assert_eq!(back.forward_items, c.forward_items);
        assert_eq!(back.firewall_rules, c.firewall_rules);
        assert_eq!(back.firewall_state, 0);
        assert_eq!(back.wakeups, c.wakeups);
        assert_eq!(back.plans, c.plans);
        assert_eq!(back.action_arg, "arg-1");
        assert_eq!(back.socks5_port, 1806);
        assert!(!back.access_full);
        assert_eq!(back.access_bits, c.access_bits);
        assert_eq!(back.api_password, "pw");
    }

    /// 第 162 步：C# `CounterDecenter.GetData()` / `AddData` 线格式与并入语义（向量来实测 `artifacts\s162-counter.txt`）。
    #[test]
    fn counter_payload_and_apply_matches_csharp() {
        use rlinker_core::decenter_signal::{counter_payload, parse_counter_payload};
        let data = counter_payload(&[
            ("firewall".to_string(), "NODE-A".to_string(), 3),
            ("forward".to_string(), "NODE-B".to_string(), 2),
        ]);
        assert_eq!(
            data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "02000000f7ffffff080000006669726577616c6cf9ffffff060000004e4f44452d4103000000\
             f8ffffff07000000666f7277617264f9ffffff060000004e4f44452d4202000000"
        );
        assert_eq!(counter_payload(&[]), vec![0, 0, 0, 0]);
        let back = parse_counter_payload(&data).expect("应能解析");
        assert_eq!(
            back,
            vec![
                ("firewall".to_string(), "NODE-A".to_string(), 3),
                ("forward".to_string(), "NODE-B".to_string(), 2),
            ]
        );
        assert!(parse_counter_payload(&[1, 0, 0]).is_err());
    }

    /// 第 166 步：`counter_wan_count` = C# `PortMappingUtility.WanCount`
    /// （`devices.Values.Count(c => IsPrivateIP(c.WanIp) == false)`，`WanIp` 未知按 `Any` → 计入）。
    #[test]
    fn counter_wan_count_matches_csharp_isprivateip() {
        let upnp = |wan: Option<Ipv4Addr>| rlinker_rt::portmap::UpnpDevice {
            location: String::new(),
            service_type: String::new(),
            control_url: String::new(),
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            local_ip: Ipv4Addr::new(192, 168, 1, 10),
            wan_ip: wan,
        };
        let pmp = |wan: Option<Ipv4Addr>| rlinker_rt::portmap::PmpDevice {
            gateway: "192.168.1.1:5351".parse().unwrap(),
            wan_ip: wan,
        };
        // 公网 IP → 计；私网 / CGNAT / 回环 / 未知 → 私网计 0、未知计 1
        let u = vec![
            upnp(Some(Ipv4Addr::new(1, 2, 3, 4))),      // 公网 → 计
            upnp(Some(Ipv4Addr::new(192, 168, 1, 1))),  // 私网
            upnp(Some(Ipv4Addr::new(100, 64, 1, 1))),   // CGNAT
            upnp(None),                                 // 未知 → C# `Any` → 计
        ];
        let p = vec![
            pmp(Some(Ipv4Addr::new(8, 8, 8, 8))),       // 公网 → 计
            pmp(Some(Ipv4Addr::new(10, 0, 0, 1))),      // 私网
            pmp(Some(Ipv4Addr::new(127, 0, 0, 1))),     // 回环
        ];
        assert_eq!(counter_wan_count(&u, &p), 3, "1.2.3.4 + None + 8.8.8.8");
        assert_eq!(counter_wan_count(&[], &[]), 0);
    }

    /// 第 165 步：`mesh_key_of`（= C# `Configure["mesh"].DeJson<MeshInfo>().Key`，唤醒 `watingDic` 用）。
    #[test]
    fn mesh_key_of_reads_configure_mesh_key() {
        let mut info = rlinker_core::model::TunnelTransportInfo::default();
        assert!(mesh_key_of(&info).is_none(), "没有 configure[\"mesh\"] → None");
        info.configure.insert(
            "mesh".to_string(),
            rlinker_core::mesh_signal::MeshInfo {
                node_id: "mid".to_string(),
                key: "A@B@t1".to_string(),
                t_id: "t1".to_string(),
            }
            .to_json(),
        );
        assert_eq!(mesh_key_of(&info).as_deref(), Some("A@B@t1"));
        // Key 空白 → None（不等价于任何等待者）
        info.configure.insert(
            "mesh".to_string(),
            rlinker_core::mesh_signal::MeshInfo::default().to_json(),
        );
        assert!(mesh_key_of(&info).is_none());
        // 坏 JSON → None
        info.configure.insert("mesh".to_string(), "oops".to_string());
        assert!(mesh_key_of(&info).is_none());
    }

    /// 第 169 步：C# `ActionClientStore.TryAddActionArg`（`ActionClientStore.cs:39`）的取值选择。
    #[test]
    fn action_arg_for_login_matches_csharp_try_add_action_arg() {
        // ① 动态参数非空 → 优先用动态
        assert_eq!(
            action_arg_for_login_parts("dyn", "stat"),
            Some("dyn".to_string())
        );
        // ② 动态为空 → 回退静态
        assert_eq!(
            action_arg_for_login_parts("", "stat"),
            Some("stat".to_string())
        );
        assert_eq!(
            action_arg_for_login_parts("   ", "stat"),
            Some("stat".to_string())
        );
        // ③ 都空/空白 → None（登录 args 里不加键）
        assert!(action_arg_for_login_parts("", "").is_none());
        assert!(action_arg_for_login_parts("  ", "  ").is_none());
    }

    /// 第 174 步：面板「管理」页（白名单 / 唤醒 / 防火墙）接线自检 ——
    /// 导航项、面板容器、以及 12 个已有 API 端点都要在资产里被引用（防止改面板时把入口丢了）。
    #[test]
    fn panel_manage_page_wires_wlist_wakeup_and_firewall() {
        let html = include_str!("../web/index.html");
        let js = include_str!("../web/app.js");
        assert!(html.contains("data-panel=\"manage\""), "导航要有「管理」页签");
        assert!(html.contains("id=\"panel-manage\""), "要有 panel-manage 容器");
        assert!(
            html.contains("/assets/app.js?v=") && html.contains("/assets/app.css?v="),
            "资产带版本号（浏览器缓存）"
        );
        for ep in [
            "/api/wlist/page",
            "/api/wlist/add",
            "/api/wlist/del",
            "/api/wakeup/list",
            "/api/wakeup/add",
            "/api/wakeup/remove",
            "/api/wakeup/send",
            "/api/firewall/get",
            "/api/firewall/add",
            "/api/firewall/remove",
            "/api/firewall/state",
        ] {
            assert!(js.contains(ep), "app.js 要调用 {ep}");
        }
        // 路由白名单（panelFromHash / switchPanel 都认 manage；第 175 步加了 sys）
        assert!(js.contains("'logs', 'manage'"));
        assert!(js.contains("name !== 'manage'"));
        assert!(js.contains("curPanel === 'manage'"));
    }

    /// 第 176 步：设备列表「网络」列改成 C# `tunnel/Tunnel.vue` 的形态（NAT 成功率% + 网关层级
    /// `RouteLevel+RouteLevelPlus` + ISP），不再显示误导性的「未打洞」；数据来自 `/api/status`
    /// 新增的 `tunnel_infos`（= C# decenter `"tunnel"` 的整份 `TunnelRouteLevelInfo`）。
    #[test]
    fn panel_network_column_matches_csharp_tunnel_vue() {
        let js = include_str!("../web/app.js");
        assert!(!js.contains("未打洞"), "网络列不再显示「未打洞」（C# 是 NAT% + 网关层级）");
        assert!(js.contains("function natParse(nat)"), "要有 C# tunnel.js 的 NAT 解析");
        assert!(js.contains("tunnel_infos"), "要用 /api/status 的 tunnel_infos");
        assert!(js.contains("csl-nat"), "NAT 成功率着色");
        assert!(js.contains("csl-rl"), "网关层级");
        // 第 180 步：国旗 emoji（离线替 unpkg flag-icons）+ C# `hook_counter['upnp-*']` 计数行
        assert!(js.contains("fromCodePoint(0x1F1E6"), "国家旗用 emoji 国旗");
        assert!(js.contains("csl-upnp") && js.contains("upnp-w") && js.contains("upnp-d"));
        assert!(js.contains("/api/decenter/getcounter"), "UPnP 计数来自 decenter getcounter");
        // 第 181 步：设备列表行白名单徽标（= C# `wlist/Device.vue` 的 `hook_wlist`：不限 / 禁止 / 限速 N Mbps）
        assert!(js.contains("_wlist") && js.contains("csl-wl"));
        assert!(js.contains("中继不限") && js.contains("中继禁止") && js.contains("中继限速"));
        // `/api/status` 要吐 `tunnel_infos`（含本机 + 对端）且带 C# 字段名
        let src = include_str!("web.rs");
        assert!(src.contains("\"tunnel_infos\": tunnel_infos"));
        assert!(src.contains("fn tunnel_route_info_json"));
        for k in ["RouteLevelPlus", "NeedReboot", "CountryCode", "\"Nat\"", "MachineName"] {
            assert!(src.contains(k), "字段名要照 C# PascalCase：{k}");
        }
        // 第 194 步：统计卡片不能超出框 —— `auto-fill` 会在右侧留空轨、把卡片压回 160px（本机虚拟 IP
        // 「10.18.18.3/24」在 26px 下撑出卡片外），改 `auto-fit` + 值加 `overflow-wrap:anywhere`
        // + 长值（IP/前缀）用 `.stat-val.ip` 小号字。
        let css = include_str!("../web/app.css");
        let scss = include_str!("../../rlinker-signal/web/app.css");
        assert!(!css.contains("auto-fill"), "统计卡片要用 auto-fit 铺满（否则右侧空轨导致卡片变窄）");
        assert!(!scss.contains("auto-fill"), "服务端面板同款 CSS 也要改");
        assert!(css.contains("overflow-wrap:anywhere"), "值太长要能换行而不是溢出去");
        assert!(css.contains(".stat .stat-val.ip{font-size:20px"), "IP/前缀这类长值用 20px");
        assert!(js.contains("class=\"stat-val ip mono\""), "本机虚拟 IP 卡片要加 ip 类");
        // 第 197 步：本机行不显示 ICMP 延迟（ping 自己恒 0ms 没意义）
        assert!(js.contains("本机这一行不显示 ICMP 延迟"), "本机行不要 csl-ms");
        assert!(
            js.contains("if (me) {\r\n        ipDelay = '';"),
            "me 分支不再拼 csl-ms"
        );
    }

    /// 第 177 步：配置同步 `ISync` 提供者补齐（9/9）—— 发送侧 `sync_data_of` / 接收侧
    /// `apply_sync_set_data` 都要覆盖 C# 的 9 个名字；面板有「配置同步」卡与防火墙「共享」勾选。
    #[test]
    fn config_sync_providers_cover_all_csharp_isync() {
        let src = include_str!("web.rs");
        let main_src = include_str!("lib.rs");
        let js = include_str!("../web/app.js");
        let html = include_str!("../web/index.html");
        for name in rlinker_core::sync_signal::SYNC_NAMES {
            assert!(
                src.contains(&format!("\"{name}\"")),
                "web.rs 要处理同步项 {name}（发送/接收两侧）"
            );
        }
        assert_eq!(rlinker_core::sync_signal::SYNC_NAMES.len(), 9);
        assert!(src.contains("pub async fn apply_sync_set_data"));
        assert!(src.contains("pub fn sync_data_of"));
        assert!(src.contains("\"list\": rlinker_core::sync_signal::SYNC_NAMES"));
        assert!(
            main_src.contains("web::apply_sync_set_data(&state, &info.name, &info.data)"),
            "main.rs 的 ConfigSync 要统一走 apply_sync_set_data"
        );
        // 面板：「配置同步」卡 + 防火墙「共享」勾选（= C# FirewallRuleInfo.Checked）
        assert!(js.contains("/api/sync/names") && js.contains("/api/sync/sync"));
        assert!(js.contains("function loadSysSync") && js.contains("function sysSyncAsk"));
        assert!(js.contains("/api/firewall/check") && js.contains("function fwCheck"));
        assert!(src.contains("\"Checked\".to_string()"), "firewall/get 要回 Checked");
        assert!(html.contains("/assets/app.js?v=") && html.contains("/assets/app.css?v="));
    }

    /// 第 186 步：面板「配置」页可以改**现在登录用的面板账号口令**（`web_user` / `web_password`）——
    /// 后端 `/api/config` 早已支持并热更新 `PanelSession`，缺的只是客户端面板的输入框；
    /// 另外首次随机生成的面板口令要落盘（与服务端 `load_or_init` 一致，不再每次重启换口令）。
    #[test]
    fn panel_config_page_allows_changing_panel_password() {
        let js = include_str!("../web/app.js");
        let html = include_str!("../web/index.html");
        let src = include_str!("web.rs");
        let main_src = include_str!("lib.rs");
        // 配置页有「客户端面板（本页面）」卡：账号 + 口令（生成/复制）
        assert!(js.contains("客户端面板（本页面）"), "配置页要有「客户端面板」卡");
        assert!(js.contains("id=\"cfg-webuser\""), "面板账号输入框");
        assert!(js.contains("id=\"cfg-webpwd\""), "面板口令输入框");
        assert!(js.contains("genSecret('cfg-webpwd'"), "面板口令可一键生成");
        assert!(js.contains("copyField('cfg-webpwd')"), "面板口令可复制");
        // 读：GET /api/config → 回填；写：POST /api/config 带 web_user / web_password
        assert!(js.contains("j.web_user"), "loadConfig 要回填 web_user");
        assert!(js.contains("j.web_password"), "loadConfig 要回填 web_password");
        assert!(
            js.contains("web_user: ($('cfg-webuser')"),
            "saveConfig 要提交 web_user"
        );
        assert!(
            js.contains("web_password: ($('cfg-webpwd')"),
            "saveConfig 要提交 web_password"
        );
        // 后端：认这两个键 + 保存后 set_account 热更新（已签发令牌不动）
        assert!(src.contains("v.get(\"web_user\")") && src.contains("v.get(\"web_password\")"));
        assert!(src.contains("state.panel.set_account("), "保存后要热更新面板账号");
        // 首次随机口令落盘
        assert!(
            main_src.contains("config.web_password = gen.clone()"),
            "随机生成的客户端面板口令要写回配置"
        );
        assert!(html.contains("/assets/app.js?v=") && html.contains("/assets/app.css?v="));
    }

    /// 第 179 步：白名单面板补齐 C# `WhiteListApiController` 的剩余 3 个入口
    /// （`Status` 3704 / `AddOrder` 3705 / `List` 3706）—— 6/6 端点都在 `app.js` 被引用。
    #[test]
    fn panel_wlist_entries_cover_all_six_endpoints() {
        let js = include_str!("../web/app.js");
        let html = include_str!("../web/index.html");
        for ep in [
            "/api/wlist/page",
            "/api/wlist/add",
            "/api/wlist/del",
            "/api/wlist/status",
            "/api/wlist/addorder",
            "/api/wlist/list",
        ] {
            assert!(js.contains(ep), "app.js 要调用白名单端点 {ep}");
        }
        assert!(js.contains("function wlStatusCheck") && js.contains("function wlOrderBuy"));
        assert!(js.contains("function wlListQuery") && js.contains("wl-status-out"));
        assert!(js.contains("使用订单（下单）"), "C# 面板的「使用订单」文案");
        assert!(html.contains("/assets/app.js?v=") && html.contains("/assets/app.css?v="));
    }

    /// 第 178 步：`Firewall.Checked` 持久化（C# 存 LiteDB）+ 配置同步按目标机定向（C# `sync/Index.vue`：
    /// 选目标机 → `setSync({names:[name], ids})`）。
    #[test]
    fn firewall_checked_persists_and_sync_targets_match_csharp() {
        let src = include_str!("web.rs");
        let js = include_str!("../web/app.js");
        // 配置字段 + 载入/落盘
        assert!(src.contains("pub firewall_checked: Vec<String>"));
        assert!(
            src.contains("*state.firewall_checked.lock().unwrap() = c.firewall_checked"),
            "load_subsystems 要把它灌进运行时"
        );
        assert!(src.contains("c.firewall_checked = firewall_checked;"), "flush_subsystems 要写回配置");
        assert!(src.contains("state.firewall_checked.lock().unwrap().remove(id)"), "删规则要清勾选");
        // 面板：每项一个「同步」按钮 → 选目标机弹窗（第 182 步改成 C# 的穿梭框）→ 发 Ids
        assert!(js.contains("function sysSyncAsk") && js.contains("tr-wrap"));
        assert!(js.contains("syncTrAdd") && js.contains("syncTrDel") && js.contains("syncTrMove"));
        assert!(js.contains("Names: [name], Ids: ids"), "要按 C# 一次同步一个名字 + 目标机 Ids");
        assert!(js.contains("/api/signin/names"), "目标机列表来自 14 Names");
        assert!(js.contains("一个也不选 = 发给同组全部在线端"));
        // 第 182 步：ISP 徽标（离线替 C# 的 isp svg）
        assert!(js.contains("function ispLabel") && js.contains("csl-isp"));
    }

    /// 第 183 步：C# `SignInClientServerInfo` 数组形态（`Servers[]`）与扁平字段互同步。
    #[test]
    fn servers_array_matches_csharp_signin_client_server_info() {
        let mut cfg: AgentConfig = serde_json::from_value(serde_json::json!({
            "machine_id": "A", "server_host": "", "control_port": 61802,
            "beacon_port": 61803, "web_port": 61804
        }))
        .expect("最小 AgentConfig 应可反序列化（其余字段都有 serde default）");
        cfg.server_host = "1.2.3.4".to_string();
        cfg.server_host1 = "5.6.7.8:61802".to_string();
        cfg.server_hosts = vec!["a.example.com".to_string(), "b.example.com:6001".to_string()];
        cfg.userid = "uid-1".to_string();
        cfg.super_key = "sk".to_string();
        cfg.super_password = "sp".to_string();
        servers_sync_first(&mut cfg);
        let v = serde_json::to_value(&cfg).unwrap();
        let arr = v.get("Servers").and_then(|x| x.as_array()).expect("要有 Servers 数组");
        let s0 = &arr[0];
        assert_eq!(s0.get("Host").unwrap(), "1.2.3.4");
        assert_eq!(s0.get("Host1").unwrap(), "5.6.7.8:61802");
        assert_eq!(s0.get("UserID").or(s0.get("UserId")).unwrap(), "uid-1");
        assert_eq!(s0.get("SuperKey").unwrap(), "sk");
        assert_eq!(s0.get("SuperPassword").unwrap(), "sp");
        assert_eq!(s0.get("Hosts").unwrap().as_array().unwrap().len(), 2);
        // 清空扁平字段后再 apply → 由 Servers[0] 补回
        let mut c2 = cfg.clone();
        c2.server_host = String::new();
        c2.server_host1 = String::new();
        c2.server_hosts = Vec::new();
        c2.userid = String::new();
        c2.super_key = String::new();
        c2.super_password = String::new();
        servers_apply_first(&mut c2);
        assert_eq!(c2.server_host, "1.2.3.4");
        assert_eq!(c2.server_host1, "5.6.7.8:61802");
        assert_eq!(c2.server_hosts.len(), 2);
        assert_eq!(c2.userid, "uid-1");
        assert_eq!(c2.super_key, "sk");
        assert_eq!(c2.super_password, "sp");
    }

    /// 第 198 步：**同一对端的新隧道替换旧隧道**时要「关旧连接 + 旧连接的收尾只摘自己」——
    /// 原来新建时既不关旧连接、旧连接收尾又无条件 `tuntap.remove_peer/remove` 把**新连接**摘掉 →
    /// 出包再按需建连 → 越建越多（现场：同一对端 103 条「虚拟网卡」连接、面板「与[x]的链接」一屏都是、对端 ICMP 不通）。
    #[test]
    fn channel_replace_closes_old_and_guards_cleanup() {
        let src = include_str!("web.rs");
        assert!(src.contains("虚拟网卡通道隧道已替换：对端 {peer}（已关闭旧连接；新连接 {transport}）"));
        assert!(
            src.contains("Arc::ptr_eq(&c.closed_flag(), &mark)"),
            "旧连接收尾要判是不是自己"
        );
        assert!(src.contains("旧虚拟网卡通道隧道收尾"), "不是自己就别摘 peer");
        assert!(src.contains("通道隧道已替换：对端 {peer}（已关闭旧连接；新连接 {transport}）"));
        assert!(src.contains("Arc::ptr_eq(&c, &mark)"), "forward/socks5 同样要判身份");
    }

    /// 第 193 步：Windows 防火墙放行（C# `linker.libs\FireWallHelper`）移植 ——
    /// 启动写 `program=` 规则（C# `Program.cs:18`），虚拟网卡起来后写 `localip=` 网段规则
    /// （C# `TuntapAdapter.SetupSuccess`）。不写这条，Windows 防火墙拦 wintun 上的入站 ICMP →
    /// 对端 `TuntapPingTransfer` ping 超时 → 面板显示「ICMP 不通」。
    #[test]
    fn firewall_rules_wired_at_startup_and_setup_success() {
        let src = include_str!("web.rs");
        let main_src = include_str!("lib.rs");
        // 两处调用点
        // 第 201 步：启动那次不再只写 program 规则（`firewall_write(&[])` 会先删掉上次的 `localip=` 规则），
        // 改成带本机网段（`firewall_nets_from_cfg`= 本机 VIP + LAN），不留「删了没补回」的空窗
        assert!(
            main_src.contains("rlinker_rt::tun::firewall_write(&startup_fw_nets)"),
            "启动要写 program + 本机网段规则（C# Program.cs:18 的超集，第 201 步）"
        );
        assert!(main_src.contains("web::firewall_nets_from_cfg(&config)"));
        assert!(
            src.contains("firewall_write_vnet(state).await;"),
            "虚拟网卡起来后要写网段规则（C# TuntapAdapter.SetupSuccess）"
        );
        // 虚拟 IP 到位（自动租约）与 `/api/vnet` 改配置后也要刷新 `localip=` 规则
        assert!(
            src.matches("firewall_write_vnet(state).await;").count() >= 2,
            "自动租约把 IP 配到网卡后要刷新防火墙规则"
        );
        assert!(
            src.contains("firewall_write_vnet(&state).await;"),
            "/api/vnet 保存后要刷新防火墙规则"
        );
        // 网段表：虚拟 IP 一条 + vnet_lans「有 IP、非 Any」每项（不筛 Disabled；MapIP 非 Any 取 MapIP；前缀用 PrefixLength）
        let lans = vec![
            VnetLanCfg {
                ip: "192.168.10.0".into(),
                prefix_length: 24,
                disabled: true, // 照 C# 不筛 Disabled
                map_ip: String::new(),
                map_prefix_length: 0,
                remark: String::new(),
            },
            VnetLanCfg {
                ip: "172.16.0.0".into(),
                prefix_length: 16,
                disabled: false,
                map_ip: "10.9.0.0".into(),
                map_prefix_length: 30, // 前缀要取 PrefixLength(16) 不是 MapPrefixLength(30)
                remark: String::new(),
            },
            VnetLanCfg {
                ip: String::new(), // 空 IP / Any → 跳过
                prefix_length: 24,
                disabled: false,
                map_ip: "10.9.9.0".into(),
                map_prefix_length: 24,
                remark: String::new(),
            },
        ];
        let nets = firewall_nets_of(Some(IpAddr::V4(Ipv4Addr::new(10, 18, 18, 3))), 24, &lans);
        assert_eq!(
            nets,
            vec![
                (Ipv4Addr::new(10, 18, 18, 3), 24u8),
                (Ipv4Addr::new(192, 168, 10, 0), 24u8),
                (Ipv4Addr::new(10, 9, 0, 0), 16u8),
            ]
        );
        // 还没分配虚拟 IP → 只剩 LAN 项；没有任何项 → 空
        let only_lans = firewall_nets_of(None, 0, &lans);
        assert_eq!(only_lans.len(), 2);
        assert!(firewall_nets_of(Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0, &[]).is_empty());
        // rt 侧的 netsh 命令文本（6 delete + add）
        let cmds = rlinker_rt::tun::firewall_netsh_commands(
            r"C:\x\rlinker-agent.exe",
            &nets,
        );
        assert_eq!(cmds.len(), 6 + 1 + nets.len());
        assert!(cmds.iter().any(|c| c.contains(&"program=C:\\x\\rlinker-agent.exe".to_string())));
        assert!(cmds
            .iter()
            .any(|c| c.contains(&"localip=10.18.18.3/24".to_string())));
        // 第 194 步：同机网段冲突检测（本机另跑 C# linker 的 `linker` 网卡 10.18.18.x/24）+ ping 不通自修复
        assert!(src.contains("pub fn detect_vnet_conflicts"));
        assert!(src.contains("detect_vnet_conflicts(state);"));
        assert!(src.contains("detect_vnet_conflicts(&state);"));
        assert!(src.contains("\"conflicts\": &vn.conflicts"));
        assert!(src.contains("fn local_ipv4_subnet_conflicts"));
        assert!(src.contains("last_fw_repair_ms"), "ping 不通时的节流自修复");
        let js = include_str!("../web/app.js");
        assert!(js.contains("vn.conflicts"), "面板要显示网段冲突提示");
        assert!(js.contains("⚠ 网段冲突"));
        // 第 196 步：改网段要重新申请 IP（C# AddNetwork → LeaseChange → RefreshIP）+ 重复 VIP 自愈
        assert!(src.contains("let change_sent = t.signal.lease_change().await;"));
        assert!(src.contains("auto_lease_ip(&state, \"改网段\")"));
        assert!(src.contains("pub fn duplicate_vip_peer"));
        assert!(src.contains("pub fn pick_free_vip"));
        assert!(src.contains("pub async fn fix_duplicate_vip"));
        assert!(js.contains("本机新虚拟 IP "));
    }

    /// 第 199 步：**本组网段本地存档**（C# `leaseClientStore`）—— 服务端重启/丢了网段时客户端回推「存档的网段」，
    /// 而不是回退默认 `10.18.18.1/24`（用户现场「网段已经改过的，为什么重启又还原了」）。
    #[test]
    fn group_network_is_remembered_locally_and_repushed_when_server_lost_it() {
        let src = include_str!("web.rs");
        assert!(src.contains("pub vnet_network: Option<serde_json::Value>"));
        assert!(src.contains("fn remember_network"));
        assert!(src.contains("pub fn network_cfg_json"));
        // 缺网段时优先级：本地存档 → 由当前 VIP 反推 → DEFAULT_VNET_NETWORK
        assert!(src.contains("(i, \"本地存档的\")"));
        assert!(src.contains("由当前 VIP 反推的"));
        assert!(src.contains("let _ = remember_network(state, &def);"));
        // 三处记住：auto_lease 拿到网段、POST /api/lease/network、GET /api/lease/network
        assert!(src.matches("remember_network(").count() >= 4, "至少 3 处调用 + 定义");
        // 往返：network_cfg_json → lease_info_from_json
        let mut info = rlinker_core::tuntap_signal::LeaseInfo::default();
        info.ip = Some([10, 18, 19, 1]);
        info.prefix_length = 24;
        info.name = "rlinker".to_string();
        let j = network_cfg_json(&info);
        let back = lease_info_from_json(&j);
        assert_eq!(back.ip, Some([10, 18, 19, 1]));
        assert_eq!(back.prefix_length, 24);
        assert_eq!(back.name, "rlinker");
    }

    /// 第 200 步：一个客户端同一时间只能在一个分组（C# `Group => Groups[0]`），但**换组**时
    /// 网段存档（C# `Leases[groupId]`）与 IP 存档（C# `Group2IP[groupId]`）都按分组各存一份：
    /// 换到 B 组不会把 A 组网段推给 B 组，换回 A 组会套用 A 组上次的 IP。
    #[test]
    fn group_switch_keeps_per_group_network_and_ip_archive() {
        let mut c: AgentConfig = serde_json::from_str(
            r#"{"machine_id":"","server_host":"127.0.0.1","control_port":61802,"beacon_port":61803,"web_port":61804}"#,
        )
        .expect("旧配置应能解析（新字段有默认值）");
        assert!(c.vnet_networks.is_empty() && c.vnet_group_ip.is_empty());

        c.group_id = "A".into();
        c.vnet_vip = "10.18.18.2".into();
        c.vnet_prefix = 24;
        c.vnet_name = "rlinker".into();
        // A 组网段存档（= `remember_network` 写进 `vnet_networks[A]` 的形态）
        let mut net_a = rlinker_core::tuntap_signal::LeaseInfo::default();
        net_a.ip = Some([10, 18, 18, 1]);
        net_a.prefix_length = 24;
        c.vnet_networks.insert("A".into(), network_cfg_json(&net_a));
        let mut net_b = rlinker_core::tuntap_signal::LeaseInfo::default();
        net_b.ip = Some([10, 18, 19, 1]);
        net_b.prefix_length = 24;
        c.vnet_networks.insert("B".into(), network_cfg_json(&net_b));

        // 在 A 组 → 只看到 A 组网段（不会看到 B 组）
        assert_eq!(
            archived_network_of(&c).and_then(|i| i.ip),
            Some([10, 18, 18, 1])
        );

        // A → B：A 组 IP 入档、B 组还没存档 → 保持当前 IP（C# `LoadGroupIP` 无记录不改），
        // 且换组后取到的是 B 组网段
        let loaded = switch_group(&mut c, "B", "pwd-b");
        assert!(!loaded, "B 组没存过 IP 存档 → 保持当前 IP");
        assert_eq!(c.group_id, "B");
        assert_eq!(c.group_password, "pwd-b");
        assert_eq!(c.vnet_vip, "10.18.18.2", "无存档时保留当前 IP（后续 LeaseIP 由服务端掩到新组网段）");
        assert_eq!(
            c.vnet_group_ip.get("A").and_then(|v| v.get("ip")).and_then(|x| x.as_str()),
            Some("10.18.18.2"),
            "旧组 IP 必须入档（C# SetGroupIP）"
        );
        assert_eq!(
            archived_network_of(&c).and_then(|i| i.ip),
            Some([10, 18, 19, 1]),
            "换到 B 组后网段存档读的是 B 组的"
        );

        // B 组拿到 10.18.19.2 后 → 换回 A：套用 A 组存档 10.18.18.2，B 组 IP 也入档
        c.vnet_vip = "10.18.19.2".into();
        let loaded = switch_group(&mut c, "A", "");
        assert!(loaded, "A 组有 IP 存档 → 套用");
        assert_eq!(c.vnet_vip, "10.18.18.2");
        assert_eq!(c.vnet_prefix, 24);
        assert_eq!(
            c.vnet_group_ip.get("B").and_then(|v| v.get("ip")).and_then(|x| x.as_str()),
            Some("10.18.19.2")
        );

        // 升级迁移：按组表还空时沿用旧版单值 `vnet_network`
        let mut old: AgentConfig = serde_json::from_str(
            r#"{"machine_id":"","server_host":"127.0.0.1","control_port":61802,"beacon_port":61803,"web_port":61804,
                "group_id":"A","vnet_network":{"ip":"10.18.19.1","prefix":24,"name":"rlinker","subs":[]}}"#,
        )
        .expect("0.1.24 的配置应能解析");
        assert_eq!(
            archived_network_of(&old).and_then(|i| i.ip),
            Some([10, 18, 19, 1]),
            "旧版单值存档迁移为当前分组存档"
        );
        // 一旦按组表有内容且当前组没有记录 → 不再回落到旧单值（换到新组时不能把 A 组网段推给 B 组）
        old.vnet_networks.insert("A".into(), network_cfg_json(&net_a));
        old.group_id = "B".into();
        assert!(
            archived_network_of(&old).is_none(),
            "B 组没存档时不能拿旧单值（A 组网段）去推"
        );
        // 源码检查：三个换组入口都走 `switch_group`
        let src = include_str!("web.rs");
        assert!(src.matches("switch_group(&mut c,").count() >= 2);
        assert!(src.contains("pub vnet_networks: HashMap<String, serde_json::Value>"));
        assert!(src.contains("pub vnet_group_ip: HashMap<String, serde_json::Value>"));
    }

    /// 第 196 步：重复虚拟 IP 检测（平局规则：machine_id 大的一侧迁走）+ 挑空闲 IP。
    #[test]
    fn duplicate_vip_peer_and_pick_free_vip_match_rules() {
        use rlinker_core::tuntap_signal::TuntapInfo;
        let mk = |id: &str, ip: [u8; 4]| {
            let mut i = TuntapInfo::default();
            i.machine_id = id.to_string();
            i.ip = Some(ip);
            i
        };
        let mut infos: HashMap<String, TuntapInfo> = HashMap::new();
        infos.insert("B".to_string(), mk("B", [10, 18, 18, 2]));
        infos.insert("C".to_string(), mk("C", [10, 18, 18, 4]));
        // A（小于 B）与 B 同 IP → A 不迁（让 B 迁）
        assert_eq!(
            duplicate_vip_peer(&infos, "A", Some(IpAddr::V4(Ipv4Addr::new(10, 18, 18, 2)))),
            None
        );
        // D（大于 B）与 B 同 IP → D 迁
        assert_eq!(
            duplicate_vip_peer(&infos, "D", Some(IpAddr::V4(Ipv4Addr::new(10, 18, 18, 2)))),
            Some("B".to_string())
        );
        // 不重复 → None；无 VIP → None
        assert_eq!(
            duplicate_vip_peer(&infos, "D", Some(IpAddr::V4(Ipv4Addr::new(10, 18, 18, 9)))),
            None
        );
        assert_eq!(duplicate_vip_peer(&infos, "D", None), None);
        // 挑空闲 IP：.2/.3 被占 → .4（.1 网关跳过）
        let used = vec![
            Ipv4Addr::new(10, 18, 18, 2),
            Ipv4Addr::new(10, 18, 18, 3),
        ];
        assert_eq!(
            pick_free_vip(Ipv4Addr::new(10, 18, 18, 1), 24, &used),
            Some(Ipv4Addr::new(10, 18, 18, 4))
        );
        // /30：只有 .2 一个可用 → 被占后 None
        assert_eq!(
            pick_free_vip(Ipv4Addr::new(10, 18, 19, 1), 30, &[]),
            Some(Ipv4Addr::new(10, 18, 19, 2))
        );
        assert_eq!(
            pick_free_vip(Ipv4Addr::new(10, 18, 19, 1), 30, &[Ipv4Addr::new(10, 18, 19, 2)]),
            None
        );
    }

    /// 第 175 步：面板「系统」页（更新 / 权限 / 动作参数）接线 + `GET /api/access/values` 载荷。
    #[test]
    fn panel_sys_page_wires_updater_access_and_action() {
        let html = include_str!("../web/index.html");
        let js = include_str!("../web/app.js");
        assert!(html.contains("data-panel=\"sys\""), "导航要有「系统」页签");
        assert!(html.contains("id=\"panel-sys\""), "要有 panel-sys 容器");
        assert!(
            html.contains("/assets/app.js?v=") && html.contains("/assets/app.css?v="),
            "资产带版本号"
        );
        for ep in [
            "/api/updater/secretkey",
            "/api/updater/setsync2server",
            "/api/updater/setinterval",
            "/api/updater/check",
            "/api/updater/subscribe",
            "/api/updater/current",
            "/api/updater/list",
            "/api/updater/confirm",
            "/api/updater/exit",
            "/api/updater/server",
            "/api/updater/msg",
            "/api/updater/confirmserver",
            "/api/updater/exitserver",
            "/api/access/values",
            "/api/access/getaccesss",
            "/api/access/setaccess",
            "/api/access/setapipassword",
            "/api/access/refresh",
            "/api/action/setargs",
            "/api/action/getserverargs",
            "/api/action/setserverargs",
        ] {
            assert!(js.contains(ep), "app.js 要调用 {ep}");
        }
        assert!(js.contains("'manage', 'sys'"), "panelFromHash 白名单含 sys");
        assert!(js.contains("name !== 'sys'"));
        assert!(js.contains("curPanel === 'sys'"));
        // 不能对「自己」提供升级退出（`/api/updater/exit` 空/自己是本进程 exit(1)）——
        // 面板里 exit 只按行里的 machine_id 发；本机退出按钮不存在
        assert!(!js.contains("本机退出"));

        // `/api/access/values` 载荷：66 项，序号连续，带枚举名与中文名
        let body = access_values_json();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["count"], 66);
        let list = v["list"].as_array().unwrap();
        assert_eq!(list.len(), 66);
        for (i, it) in list.iter().enumerate() {
            assert_eq!(it["Value"], i as i64, "Value 必须连续（第 {i} 项）");
            assert!(!it["Name"].as_str().unwrap().is_empty());
            assert!(!it["Text"].as_str().unwrap().is_empty());
        }
        assert_eq!(list[3]["Name"], "LoggerShow");
        assert_eq!(list[3]["Text"], "日志列表");
    }

    /// 第 188 步：`ping_targets` = C# `TuntapPingTransfer.Ping()` 的两段 `Where`（1:1）——
    /// 只 ping「上报 `Status` 含 `Running` 且有虚拟 IP」的对端（`own_tuntap_info` 已按真实设备状态上报）；
    /// 关掉 `AutoConnect` 时只留自己与已有隧道的对端。
    #[test]
    fn ping_targets_require_peer_status_running_like_csharp() {
        use rlinker_core::tuntap_signal::{TuntapInfo, STATUS_NORMAL, STATUS_RUNNING};
        let mut peers: HashMap<String, TuntapInfo> = HashMap::new();
        peers.insert(
            "B".to_string(),
            TuntapInfo {
                machine_id: "B".to_string(),
                status: STATUS_RUNNING,
                ip: Some([10, 18, 18, 3]),
                prefix_length: 24,
                ..Default::default()
            },
        );
        peers.insert(
            "C".to_string(),
            TuntapInfo {
                machine_id: "C".to_string(),
                status: STATUS_NORMAL,
                ip: Some([10, 18, 18, 4]),
                prefix_length: 24,
                ..Default::default()
            },
        );
        peers.insert(
            "D".to_string(),
            TuntapInfo {
                machine_id: "D".to_string(),
                status: STATUS_RUNNING,
                ip: Some([0, 0, 0, 0]),
                prefix_length: 24,
                ..Default::default()
            },
        );
        let my_vip = Some(IpAddr::V4(Ipv4Addr::new(10, 18, 18, 2)));
        let got = ping_targets(&peers, "A", my_vip, true, |_| false);
        let ids: Vec<&str> = got.iter().map(|(id, _)| id.as_str()).collect();
        assert!(ids.contains(&"A"), "自己总在目标里: {ids:?}");
        assert!(ids.contains(&"B"), "Running 且有 IP 的对端要 ping: {ids:?}");
        assert!(!ids.contains(&"C"), "Status 非 Running 的对端不 ping（C# 同款过滤）: {ids:?}");
        assert!(!ids.contains(&"D"), "IP=0.0.0.0 的对端不 ping: {ids:?}");
        assert_eq!(got.len(), 2);
        assert!(got
            .iter()
            .any(|(id, ip)| id == "B" && *ip == Ipv4Addr::new(10, 18, 18, 3)));

        // AutoConnect 关：只留自己 + 已有隧道的 B
        let got2 = ping_targets(&peers, "A", my_vip, false, |id| id == "B");
        let ids2: Vec<&str> = got2.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ids2.len(), 2);
        assert!(ids2.contains(&"A") && ids2.contains(&"B"));
        // 自己没虚拟 IP（未租约）→ 自己不入目标
        let got3 = ping_targets(&peers, "A", None, true, |_| false);
        assert_eq!(got3.len(), 1);
        assert_eq!(got3[0].0, "B");
    }

    /// 第 190 步：C# `IDecenter.Force`（`*Infos.Count < 2`，自己算一条）——
    /// 本机表没有对端 → `Pull(force=true)` 全量拉；已有对端 → `force=false`。
    /// 缺了它：客户端重启后服务端 `DecenterCache.seen[本机]` 仍是对端缓存的当前版本 →
    /// `Pull(force=false)` 回 0 条 → 面板上同组在线对端的网卡 IP / 网络列 / socks5 全空。
    #[test]
    fn decenter_force_matches_csharp_count_less_than_two() {
        // tuntap / socks5 / access / tunnel：`local_peers + 1 < 2` ⟺ 没有对端
        assert!(decenter_force(0), "本地表为空（只有自己）→ 强制全量拉");
        assert!(!decenter_force(1), "有一个对端 → 增量拉");
        assert!(!decenter_force(5));

        // counter：`CountDic.Count < 2` —— 第一层是计数项名（自己也会进表）
        let mut g = CounterState::default();
        assert!(counter_force_of(&g), "一项都没有 → 强制");
        g.values.insert("firewall".to_string(), 1);
        assert!(counter_force_of(&g), "只有 1 个计数项 → 强制");
        g.values.insert("wakeup".to_string(), 2);
        assert!(!counter_force_of(&g), "≥2 个计数项 → 增量");
        // 自己的 values 与对端 count_dic 同名（同一 key）只算 1 个
        let mut g2 = CounterState::default();
        g2.values.insert("firewall".to_string(), 1);
        g2.count_dic.insert(
            "firewall".to_string(),
            [("B".to_string(), 3)].into_iter().collect(),
        );
        assert!(counter_force_of(&g2), "同名 key 仍只算 1 项");
        g2.count_dic.insert("forward".to_string(), Default::default());
        assert!(!counter_force_of(&g2), "不同 key 共 2 项 → 增量");
    }

    /// 第 192 步：机械对账（`tools\audit-parity.py`）里 4 条「真缺」的 C# 端点补齐 ——
    /// `SignIn.SetGroups` / `SignIn.SetServers` / `Tunnel.Operating` / `Wakeup.ComNames`（+ `Wakeup.HidIds`），
    /// 且都挂了 C# 对应的 `[Access(...)]` 权限位。
    #[test]
    fn parity_gap_endpoints_from_audit_are_wired() {
        let src = include_str!("web.rs");
        for ep in [
            "/api/signin/setgroups",
            "/api/signin/setservers",
            "/api/tunnel/operating",
            "/api/wakeup/comnames",
            "/api/wakeup/hidids",
        ] {
            assert!(
                src.contains(&format!("path == \"{ep}\"")),
                "缺端点 {ep}（第 192 步机械对账补的）"
            );
        }
        // 权限位：SetGroups `[Access(Group)]`、SetServers `[Access(Config)]`、ComNames/HidIds → Wakeup 位
        assert!(
            src.contains("\"/api/signin/setgroups\" => need.push((av::GROUP"),
            "SetGroups 要挂 Group 权限位"
        );
        assert!(
            src.contains("\"/api/signin/setservers\" => need.push((av::CONFIG"),
            "SetServers 要挂 Config 权限位"
        );
        assert!(
            src.contains("\"/api/wakeup/comnames\" | \"/api/wakeup/hidids\" =>"),
            "ComNames/HidIds 要挂 Wakeup 位"
        );
        // C# `WakeupApiController.ComNames` 的 `param.Content` 是裸机 ID 文本 → 门控要认裸文本目标
        assert!(
            src.contains("param.Content` = 机 ID"),
            "request_target_is_self 要认裸机 ID 文本"
        );
    }

    /// 第 201 步：① 子进程不弹控制台窗口（powershell Get-NetNat 走 `hidden_tokio_command`）；
    /// ② 「对端 ICMP 不通但隧道在」的本端防火墙自修复加上限（不再每 60s 无限重跑 netsh）；
    /// ③ 面板「ICMP 不通」tooltip 区分「没隧道」与「隧道在但对端没回 ICMP」。
    #[test]
    fn console_windows_are_suppressed_and_firewall_repair_is_capped() {
        let src = include_str!("web.rs");
        assert!(src.contains("rlinker_rt::tun::hidden_tokio_command(\"powershell\")"));
        assert!(
            !src.contains("tokio::process::Command::new(\"powershell\")"),
            "Get-NetNat 不能再裸起 powershell（会弹控制台窗）"
        );
        assert!(src.contains("pub const FW_REPAIR_MAX: u32 = 3;"));
        assert!(src.contains("vn.fw_repair_count >= FW_REPAIR_MAX"));
        assert!(src.contains("对端 agent 需管理员权限才能写防火墙规则"));
        let js = include_str!("../web/app.js");
        assert!(js.contains("本机到该对端：隧道在（P2P）"));
        assert!(js.contains("对端防火墙未放行（对端 agent 需管理员"));
        assert!(include_str!("../web/index.html").contains("app.js?v=30"));
        // 第 201 步（ICMP 不通根治）：对端 agent 收到 ICMP Echo Request 后用户态直接回 Echo Reply
        assert!(src.contains("vnet::icmp_echo_reply(&pkt)"));
        assert!(src.contains("ICMP echo request → 本机直接回 Echo Reply"));
        assert!(src.contains("pub fn firewall_nets_from_cfg"));
    }

    /// 第 201 步：启动那一次防火墙写入就带本机网段（C# `Program.cs:18` 只写 program 规则 →
    /// 会把上次运行的 `localip=` 规则先删掉；若 `start_vnet_device` 没走到/失败，规则就永久丢了）。
    #[test]
    fn startup_firewall_write_includes_vnet_nets() {
        let src = include_str!("lib.rs");
        assert!(src.contains("web::firewall_nets_from_cfg(&config)"));
        assert!(src.contains("rlinker_rt::tun::firewall_write(&startup_fw_nets)"));
        assert!(
            !src.contains("firewall_write(&[])"),
            "启动不得只写 program 规则（会把 localip 规则删掉）"
        );
    }

    /// 第 203 步：「隧道在但 ICMP 一直不通」的自愈 —— 防火墙重写到上限后**关掉那条隧道并本端主动重建**
    /// （现场：对端机 ID 更小 → 一直由对端发起、本机作应答方；那条 UdpP2PNAT 单向半开 `tx=1018962 / rx=0`）。
    #[test]
    fn half_open_tuntap_tunnel_is_rebuilt_after_firewall_repairs_exhausted() {
        let src = include_str!("web.rs");
        assert!(src.contains("pub const TUNNEL_REBUILD_MAX: u32 = 3;"));
        assert!(src.contains("state.tuntap_tunnels.lock().unwrap().remove(&peer)"));
        assert!(src.contains("state.tuntap.remove_peer(&peer);"));
        assert!(src.contains(".ensure_channel(&peer, rlinker_rt::transfer::CHANNEL_TUNTAP)"));
        assert!(src.contains("关掉这条隧道并本端主动重建"));
        assert!(src.contains("n >= TUNNEL_REBUILD_MAX || now_ms.saturating_sub(last) < 60_000"));
    }

    /// 第 204 步：改名要落盘（C# `SignInClientStore.SetName/SetAvatar` 的 `config.Data.Update()`）——
    /// 否则重启 / 影子自升级 / 重置配置后名字丢回 hostname。
    #[test]
    fn set_name_persists_to_config_like_csharp_signin_client_store() {
        let src = include_str!("web.rs");
        assert!(src.contains("改名后写配置失败（重启会丢新名字）"));
        assert!(src.contains("c.machine_name = info.name.clone();"));
        let lib = include_str!("lib.rs");
        assert!(lib.contains("收到 3 SetName 写配置失败（重启会丢新名字）"));
        assert!(lib.contains("web::save_agent_config(&snapshot)"));
    }

    /// 第 206 步：「删除无效」—— ① 删除/改名后**立即**刷设备名单（原来 8s 缓存内看起来没变化）；
    /// ② `2 Delete` 是 SendOnly，发送失败不再假报 `ok:true`。
    #[test]
    fn delete_and_rename_refresh_device_list_immediately_and_report_send_failure() {
        let js = include_str!("../web/app.js");
        assert!(js.contains("function refreshSigninListNow()"), "要有立即刷新名单的 helper");
        assert!(js.contains("toast('已删除（移出名单）', 'success');"));
        assert!(
            js.contains("refreshSigninListNow();\n    loadStatus();")
                || js.contains("refreshSigninListNow();\r\n    loadStatus();"),
            "删除成功后要立即刷名单"
        );
        assert!(js.contains("toast('已改名', 'success'); refreshSigninListNow(); loadStatus();"));
        let src = include_str!("web.rs");
        assert!(src.contains("/api/signin/delete 发送 2 Delete 失败（machine_id={machine_id}）：信令写通道不可用"));
        assert!(include_str!("../web/index.html").contains("app.js?v=30"));
    }

    /// 第 207 步：每次登录成功（含断线重连）→ 5 个 decenter 立刻重推（= C# `OnSignInSuccess` → `PushVersion++`），
    /// 且重连路径**不调用** `auto_lease_ip`（不动虚拟 IP/网段/系统网卡；C# `OnSignInSuccess` 也只 `GetNetwork` 不 `LeaseIP`）。
    #[test]
    fn re_sign_in_repushes_decenter_without_touching_local_vnet() {
        let lib = include_str!("lib.rs");
        assert_eq!(
            lib.matches("st.decenter_repush.load").count(),
            10,
            "5 个 decenter 循环各 2 处（seen + 比较）"
        );
        let w = include_str!("web.rs");
        assert!(w.contains("self.decenter_repush"));
        assert!(w.contains(".fetch_add(1, std::sync::atomic::Ordering::Relaxed);"));
        assert!(w.contains("tokio::spawn(async move { tt.refresh().await; });"));
        // 重连路径（resign_in / after_sign_in）不得调 auto_lease_ip
        let snap = &w[w.find("pub async fn resign_in").unwrap()..];
        let end = snap.find("async fn after_sign_in").unwrap();
        let body = &snap[..end];
        assert!(!body.contains("auto_lease_ip("), "resign_in 不能重新申请 IP");
        let snap2 = &snap[end..];
        let end2 = snap2
            .find("pub fn forward_item_add")
            .unwrap_or(snap2.len().min(4000));
        assert!(!snap2[..end2].contains("auto_lease_ip("), "after_sign_in 不能重新申请 IP");
    }
    /// 第 208 步：3 处登录入口都带 `appver`（程序版本）→ 面板「版本」列显示程序版本。
    #[test]
    fn signin_args_carry_app_version_for_device_list() {
        let lib = include_str!("lib.rs");
        let lib_calls = lib.lines().filter(|l| l.trim() == "web::append_appver(&mut args);").count();
        assert_eq!(lib_calls, 1, "首登（lib.rs）要带 appver");
        let w = include_str!("web.rs");
        let w_calls = w.lines().filter(|l| l.trim() == "append_appver(&mut args);").count();
        assert_eq!(w_calls, 2, "web.rs：resign_in 与 ReSignIn 重试两处都要带 appver");
        // 调用本身只做「已存在不重复插」（= C# TryAdd 语义）
        let mut args: Vec<(String, String)> = vec![("userid".to_string(), "u1".to_string())];
        super::append_appver(&mut args);
        assert_eq!(
            args.iter().find(|(k, _)| k == "appver").map(|(_, v)| v.as_str()),
            Some(env!("CARGO_PKG_VERSION")),
            "appver = Cargo 版本号"
        );
        super::append_appver(&mut args);
        assert_eq!(args.iter().filter(|(k, _)| k == "appver").count(), 1, "不重复插入");
        // 面板版本列读 args.appver
        let js = include_str!("../web/app.js");
        assert!(js.contains("n.args.appver"), "面板要读 args.appver 显示程序版本");
        assert!(include_str!("../web/index.html").contains("app.js?v=30"));
    }
    /// 第 210 步：远程工具大流量时 ping 偶尔超时 → 不能单次就重写防火墙 / 重建隧道。
    #[test]
    fn ping_failures_need_consecutive_rounds_and_retry() {
        let src = include_str!("web.rs");
        assert!(src.contains("pub ping_fail_streak: HashMap<String, u32>"), "要有连续失败计数");
        assert!(src.contains("if streak >= 2 {"), "连续两轮才确认 ICMP 不通");
        assert!(
            src.contains("d = rlinker_rt::icmp::ping(ip, 1000).await;"),
            "500ms 失败后再补一次 1000ms 的 ping"
        );
        assert!(src.contains("一次 ICMP 不通"), "单次失败只记 debug");
    }
}
