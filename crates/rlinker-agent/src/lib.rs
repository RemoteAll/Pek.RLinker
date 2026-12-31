//! rlinker-agent：无头客户端（信令 + 打洞 + 隧道 + 内嵌 Web 配置）。
//!
//! 嵌入式/服务器/桌面共用：连接信令服务、与其他 agent 打洞、建立隧道并回显验证；
//! 同时启动 Web 配置面板（HTTP）供浏览器 / Tauri / 手机端统一配置。

mod auto_upgrade;
mod logger;
mod rapp;
mod tunnel_direct;
mod updater;
mod web;
mod wakeup;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::signin_signal::SignInfo;
use rlinker_rt::net;
use rlinker_rt::signaling::{self, SignalEvent};
use rlinker_rt::stun_client::StunServer;
use rlinker_rt::transfer::Transfer;

use web::{AgentConfig, AppState};

/// C# `SignInClientTransfer.SignInTask` 的定时器间隔（`SetIntervalLong(..., 10000)`）。
const SIGNIN_RETRY_INTERVAL: Duration = Duration::from_secs(10);

fn parse_args() -> AgentConfig {
    let mut cfg = AgentConfig {
        // C# `ConfigClientInfo.Id` 默认是空串：首次登录由服务端 `NewId()` 分配（24 位 ObjectId）
        // 并写回配置文件；之后每次启动用同一个 ID（面板里可手改或清空重分配）
        machine_id: String::new(),
        machine_name: String::new(),
        group_id: "default".to_string(),
        server_host: "127.0.0.1".to_string(),
        control_port: 61802,
        server_host1: String::new(),
        server_hosts: Vec::new(),
        beacon_port: 61803,
        web_port: 61804,
        // 面板 HTTPS（自签证书）：默认关；`--web-tls` 或面板「配置」页开
        web_tls: false,
        web_tls_sans: Vec::new(),
        // 面板登录账号（空口令 → 启动时随机生成并打印）
        web_user: "admin".to_string(),
        web_password: String::new(),
        kcp: false,
        fec: false,
        relay: true,
        relay_only: false,
        // C# DEBUG：`SignInClientServerInfo.SuperKey/SuperPassword = Helper.GlobalString`（"snltty"）
        super_key: "snltty".to_string(),
        super_password: "snltty".to_string(),
        // C# `SignInClientGroupInfo.Password` 默认是随机 Guid（并持久化到 client.json）；
        // 本项目无配置文件（纯 CLI），默认空 = 不改写分组（服务端 `IsNullOrWhiteSpace` 跳过）
        group_password: String::new(),
        userid: String::new(),
        avatar: String::new(),
        only_node: false,
        relay_default_node_id: String::new(),
        relay_default_protocol: 0,
        // 虚拟网卡默认启用（第 132 步）：启动即建虚拟网卡，免手动点「启动」
        vnet_auto: true,
        vnet_vip: String::new(),
        vnet_prefix: 24,
        vnet_name: String::new(),
        vnet_network: None,
        // 第 200 步：按分组的网段存档 / IP 存档（C# `RunningConfigInfo.Leases` / `TuntapConfigInfo.Group2IP`）
        vnet_networks: Default::default(),
        vnet_group_ip: Default::default(),
        // 默认组网（第 137 步）：默认打开 C# 的「自动连接」（同组设备自动打洞建隧道）
        vnet_auto_connect: true,
        // 广播/多播走发现中继（第 138 步；C# `TuntapSwitch.Multicast = 16`）：默认关，广播包 SendAll
        vnet_multicast: false,
        // 客户端自动升级（第 134 步）：默认启用；URL 空 = 按 server_host:61805 推导
        upgrade_url: String::new(),
        upgrade_interval: 1800,
        upgrade_auto: true,
        // 局域网发现中继（第 138 步）：空 = 用预设 6 协议（C# `BuildDefaults`）
        vnet_discoverys: Vec::new(),
        // 广播/多播泛洪省流量上限（第 138 步）：每秒最多多少个广播包
        vnet_broadcast_pps: web::DEFAULT_BROADCAST_PPS,
        // 源代理（第 146 步；C# `TuntapConfig.SrcProxy`）：默认关（需双方都开）
        vnet_src_proxy: false,
        // 本机 LAN 列表（第 149 步；C# `TuntapConfigInfo.Lans`）：默认空
        vnet_lans: Vec::new(),
        // 禁用 NAT（第 149 步；C# `TuntapSwitch.DisableNat`）：默认关（开着跑 `SetNat`）
        vnet_disable_nat: false,
        // 日志级别（第 150 步；C# `ConfigCommonInfo.LoggerType`）：-1 = 未设置（按 `RUST_LOG`/默认 Info）
        log_level: -1,
        // 内存环形日志条数上限（第 150 步；C# `LoggerSize` 默认 100）
        log_size: rlinker_core::logger_ring::DEFAULT_LOGGER_SIZE,
        // 第 156 步：子系统配置统一落盘（默认空表 / C# 默认值；落盘以配置文件为准）
        forward_items: Vec::new(),
        firewall_rules: Vec::new(),
        // 第 178 步：C# `FirewallRuleInfo.Checked`（勾选态的规则 Id，本地持久）
        firewall_checked: Vec::new(),
        // C# `LinkerFirewallState.Disabled` = 1（默认恒放行）
        firewall_state: 1,
        wakeups: Vec::new(),
        plans: Vec::new(),
        action_arg: String::new(),
        // 第 169 步：C# `Action.Arg`（动态参数，落盘）
        action_dyn_arg: String::new(),
        // C# `Socks5ConfigInfo.Port` 默认 1805
        socks5_port: 1805,
        access_full: true,
        access_bits: None,
        api_password: String::new(),
        // 第 163 步：C# `RunningConfig.Data.MeshHistory.History`
        mesh_history: Vec::new(),
        // 第 159 步：C# `ConfigCommonInfo.Install` / `Modes`
        install: false,
        modes: Vec::new(),
        // 第 183 步：C# `Servers[]` 数组形态（空 = 由扁平字段在落盘时回写）
        servers: Vec::new(),
    };
    // 运行期配置（面板「保存配置」写的 `rlinker-agent.config.json`，exe 同目录）：
    // 先读文件作默认，下面的命令行参数再覆盖（对齐 C# 启动时读配置 + 命令行优先）。
    // 文件不存在 / 读不动 → 用上面的默认值（能自生成、自愈）。
    {
        let cfg_path = web::agent_config_path();
        match std::fs::read_to_string(&cfg_path) {
            Ok(text) => match serde_json::from_str::<AgentConfig>(&text) {
                Ok(saved) => {
                    cfg = saved;
                    // 第 183 步：C# `Servers[]` 数组有值时补扁平字段
                    web::servers_apply_first(&mut cfg);
                    log::info!("已加载配置：{}", cfg_path.display());
                }
                Err(e) => log::warn!(
                    "配置文件解析失败（{}），改用命令行/默认值：{e}",
                    cfg_path.display()
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => log::warn!(
                "读配置文件失败（{}），改用命令行/默认值：{e}",
                cfg_path.display()
            ),
        }
    }
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--machine-id" => cfg.machine_id = args.next().unwrap_or(cfg.machine_id),
            "--machine-name" => cfg.machine_name = args.next().unwrap_or(cfg.machine_name),
            "--group" => cfg.group_id = args.next().unwrap_or(cfg.group_id),
            "--server" => cfg.server_host = args.next().unwrap_or(cfg.server_host),
            "--control-port" => {
                cfg.control_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(cfg.control_port)
            }
            "--beacon-port" => {
                cfg.beacon_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(cfg.beacon_port)
            }
            "--web-port" => {
                cfg.web_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(cfg.web_port)
            }
            // 面板 HTTPS（自签证书；同一端口同时接受 http/https）
            "--web-tls" => cfg.web_tls = true,
            "--web-user" => cfg.web_user = args.next().unwrap_or(cfg.web_user),
            "--web-password" => cfg.web_password = args.next().unwrap_or(cfg.web_password),
            // 写进证书 SAN 的额外名字（域名/公网 IP，可重复或逗号分隔）
            "--web-tls-san" => {
                if let Some(v) = args.next() {
                    for s in v.split(',') {
                        let s = s.trim();
                        if !s.is_empty() {
                            cfg.web_tls_sans.push(s.to_string());
                        }
                    }
                }
            }
            "--kcp" => cfg.kcp = true,
            "--fec" => cfg.fec = true,
            "--relay" => cfg.relay = true,
            "--relay-only" => cfg.relay_only = true,
            "--super-key" => cfg.super_key = args.next().unwrap_or(cfg.super_key),
            "--super-password" => cfg.super_password = args.next().unwrap_or(cfg.super_password),
            "--group-password" => cfg.group_password = args.next().unwrap_or(cfg.group_password),
            "--userid" => cfg.userid = args.next().unwrap_or(cfg.userid),
            "--avatar" => cfg.avatar = args.next().unwrap_or(cfg.avatar),
            // 客户端自动升级（第 134 步）：--upgrade-url http://host:61805 / --upgrade-interval 1800 / --no-upgrade
            "--upgrade-url" => cfg.upgrade_url = args.next().unwrap_or(cfg.upgrade_url),
            "--upgrade-interval" => {
                cfg.upgrade_interval = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(cfg.upgrade_interval)
            }
            "--no-upgrade" => cfg.upgrade_auto = false,
            // 默认组网开关（第 137 步）：--no-auto-connect 关掉自动连接（= C# 取消「自动连接」）
            "--no-auto-connect" => cfg.vnet_auto_connect = false,
            // 广播/多播走发现中继（第 138 步）：--vnet-multicast 开（= C# 勾上 `TuntapSwitch.Multicast`）
            "--vnet-multicast" => cfg.vnet_multicast = true,
            // 广播/多播泛洪省流量上限（第 138 步）：--broadcast-pps 200（0 = 不限）
            "--broadcast-pps" => {
                cfg.vnet_broadcast_pps = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(cfg.vnet_broadcast_pps)
            }
            // 源代理（第 146 步）：--src-proxy 开（= C# `TuntapConfig.SrcProxy`）
            "--src-proxy" => cfg.vnet_src_proxy = true,
            // 虚拟网卡适配器名（第 188 步：同机多实例各用一个名字，避免 wintun 适配器名冲突；默认 "rlinker"）
            "--vnet-name" => cfg.vnet_name = args.next().unwrap_or(cfg.vnet_name),
            _ => {}
        }
    }
    // 手机端（第 202 步）：没有 `/dev/net/tun` 权限 —— 虚拟网卡必须由平台层建好再交 fd
    // （`kind="fd"`），所以不能自动建 `os` 设备；也不做 exe 自升级。
    // 想强制打开用 `RLINKER_MOBILE_KEEP_AUTO=1`（调试）。
    if cfg!(any(target_os = "android", target_env = "ohos"))
        && std::env::var("RLINKER_MOBILE_KEEP_AUTO").map(|v| v == "1").unwrap_or(false)
            == false
    {
        cfg.vnet_auto = false;
        cfg.upgrade_auto = false;
    }
    cfg
}

/// Updater 客户端命令行参数（C# `ConfigCommonInfo` 默认值；`--no-update-check` 关掉服务端检查）。
struct UpdateCli {
    url: String,
    interval: u64,
    check: bool,
    sync2_server: bool,
}

fn parse_update_cli() -> UpdateCli {
    let mut cli = UpdateCli {
        url: rlinker_rt::updater::DEFAULT_UPDATE_URL.to_string(),
        interval: rlinker_rt::updater::DEFAULT_UPDATE_INTERVAL_SECONDS,
        check: true,
        sync2_server: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--update-url" => {
                if let Some(v) = args.next() {
                    cli.url = v;
                }
            }
            "--update-interval" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cli.interval = v;
                }
            }
            "--no-update-check" => cli.check = false,
            // C# `UpdaterConfigClientInfo.Sync2Server`（默认 false；客户端 Web 接口可改）
            "--sync2server" => cli.sync2_server = true,
            _ => {}
        }
    }
    cli
}

async fn resolve_ep(host: &str, port: u16) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port)).await.ok()?.next()
}

async fn resolve_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    tokio::net::lookup_host((host, 0)).await.ok()?.next().map(|a| a.ip())
}

fn parse_echo_port() -> Option<u16> {
    let mut args = std::env::args();
    while let Some(a) = args.next() {
        if a == "--echo-port" {
            return args.next().and_then(|v| v.parse().ok());
        }
    }
    None
}

fn parse_echo_udp_port() -> Option<u16> {
    let mut args = std::env::args();
    while let Some(a) = args.next() {
        if a == "--echo-udp-port" {
            return args.next().and_then(|v| v.parse().ok());
        }
    }
    None
}

/// 虚拟组网启动参数（命令行，供无头/嵌入式使用；也可改用 Web API 配置）。
struct VnetCli {
    vip: String,
    name: String,
    kind: String,
    /// `<cidr>=<peer>` 形式，可重复
    routes: Vec<String>,
    auto_config: bool,
}

fn parse_vnet_cli() -> Option<VnetCli> {
    let mut vip: Option<String> = None;
    let mut name = "rlinker".to_string();
    let mut kind = "os".to_string();
    let mut routes = Vec::new();
    let mut auto_config = true;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--vnet-ip" => vip = args.next(),
            "--vnet-name" => {
                if let Some(v) = args.next() {
                    name = v;
                }
            }
            "--vnet-kind" => {
                if let Some(v) = args.next() {
                    kind = v;
                }
            }
            "--vnet-route" => {
                if let Some(v) = args.next() {
                    routes.push(v);
                }
            }
            "--vnet-no-config" => auto_config = false,
            _ => {}
        }
    }
    vip.map(|vip| VnetCli {
        vip,
        name,
        kind,
        routes,
        auto_config,
    })
}

/// 星尘（Pek.RAgent）子服务注册 CLI：`-RegisterAgent <StarAgent.config>` /
/// `-UnregisterAgent <StarAgent.config>`（可带 `-AgentName <名>`）。
///
/// 复用公共库 `dhrust::staragent`（固定 `Mode=11` 影子模式 + `ReloadOnChange`：
/// 升级 = 直接覆盖实际目录的 exe，星尘自动重建影子副本并重启，无需停服）。
/// 返回 `Some(code)` = 已处理完（调用方直接 exit）；`None` = 正常业务逻辑。
fn staragent_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut register: Option<String> = None;
    let mut unregister: Option<String> = None;
    let mut name: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-RegisterAgent" | "--RegisterAgent" | "--register-agent" => {
                register = args.get(i + 1).cloned();
                i += 1;
            }
            "-UnregisterAgent" | "--UnregisterAgent" | "--unregister-agent" => {
                unregister = args.get(i + 1).cloned();
                i += 1;
            }
            "-AgentName" | "--AgentName" | "--agent-name" => {
                name = args.get(i + 1).cloned();
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    dhrust::staragent::handle_cli(
        register.as_deref(),
        unregister.as_deref(),
        name.as_deref(),
        "RLinkerAgent",
        // 星尘把 `Environments="RLINKER_AGENT_BASE=<部署根>"` 写进条目：影子目录下运行时
        // 配置/日志/证书/会话依旧落真实部署根（`dhrust::io::app_base_dir`）。
        Some("RLINKER_AGENT_BASE"),
    )
}

/// 启动 agent 引擎（阻塞到退出）：建 tokio 运行时 → 日志 → 配置 → Web 面板 → 信令登录 → 隧道/虚拟网卡。
///
/// - 可执行文件入口 `src/main.rs` 只是薄壳：`rlinker_agent::run()`（桌面 / Linux / 无头）。
/// - 手机端（第 202 步）：`crates/rlinker-mobile` 把本库链进 App 进程，起线程调 `run()`；
///   虚拟网卡走 `kind="fd"`（Android `VpnService` / 鸿蒙 `VpnExtensionAbility` 给的 tun fd）。
#[tokio::main]
pub async fn run() -> anyhow::Result<()> {
    // 日志：走项目自己的 `dhrust::logs`（控制台 + `Log/` 按天文件，`log` 门面桥接；级别 `RUST_LOG`，默认 Info）
    // —— 与其它 Rust 项目同一套（2026-12-04 规范）；不再用 env_logger，也不照 C# `LoggerHelper` 的级别处理。
    // 第 150 步：在既有两路输出之外再挂一路**内存环形**（C# `linker.messenger.logger`：
    // `LoggerApiController` 的 `loggers` 列表 + `ILoggerStore{LoggerType,LoggerSize}`），给 `/api/logger/*` 用。
    let log_base = web::agent_base_dir();
    // 第 168 步：C# `ConfigCommonInfo.LoggerType` 的默认值 = **Debug 档 `DEBUG` / Release 档 `WARNING`**
    // （`linker.messenger.store.file\logger\Config.cs:11-15`：`#if DEBUG loggerType = DEBUG; #else = WARNING; #endif`）；
    // 本项目保留 `RUST_LOG` 的显式覆盖（冒烟/排错用），只把「没设 RUST_LOG」时的默认对齐成构建档。
    let default_logger_type = if std::env::var_os("RUST_LOG").is_some() {
        logger::logger_type_of(dhrust::logs::level_from_env())
    } else if cfg!(debug_assertions) {
        rlinker_core::logger_ring::LOGGER_DEBUG
    } else {
        rlinker_core::logger_ring::LOGGER_WARNING
    };
    let logger_store = logger::LoggerStore::new(
        default_logger_type,
        rlinker_core::logger_ring::DEFAULT_LOGGER_SIZE,
    );
    logger::init(log_base.join("Log"), logger_store.clone());
    // 升级交接的「重启助手」（`dhrust::upgrade::handoff` 在 Windows 拉起）：
    // `--restart-helper <旧PID> [原参数…]` → 等旧进程退出后以原参数拉起新版本并退出。必须先于一切业务处理。
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(job) = dhrust::upgrade::helper_job(&raw_args) {
        let exe = std::env::current_exe()
            .unwrap_or_else(|_| std::path::PathBuf::from("rlinker-agent.exe"));
        dhrust::upgrade::run_helper(&job, &exe, std::time::Duration::from_secs(60));
    }
    // 升级前「影子自检」（`dhrust::upgrade::apply` 从暂存位置拉起）：只确认能启动，不碰业务/端口。
    if raw_args
        .iter()
        .any(|a| a == rlinker_rt::self_upgrade::SELFTEST_FLAG)
    {
        println!("rlinker-agent {} selftest ok", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    // 星尘（Pek.RAgent）子服务注册：`-RegisterAgent <StarAgent.config>` / `-UnregisterAgent ...`
    // （可带 `-AgentName <名>`）→ 注册/注销后直接退出，不进正常业务
    if let Some(code) = staragent_cli() {
        std::process::exit(code);
    }
    // C# `Program.Main` 一上来 `SetCurrentDirectory(AppContext.BaseDirectory)`：相对路径
    // 统一锚在**部署根**（影子目录模式下也是真实部署根，`dhrust::io::app_base_dir`）。
    let _ = std::env::set_current_dir(web::agent_base_dir());
    let mut config = parse_args();
    // 第 150 步：配置里的日志级别/条数覆盖启动默认值（`log_level = -1` = 保留 `RUST_LOG`/默认推导）
    if config.log_level >= 0 {
        logger_store.set_logger_type(config.log_level);
    }
    logger_store.set_size(config.log_size);
    // 第 193 步：C# `linker\Program.cs:18` → `FireWallHelper.Write(exe)`：启动即给本程序加 Windows 防火墙
    // 入站全协议放行（`program=` 规则）。没有这条，wintun 虚拟网卡上的入站 ICMP 被防火墙拦 →
    // 对端 `TuntapPingTransfer` ping 超时 → 面板显示「ICMP 不通」。
    // 虚拟网卡起来后 `SetupSuccess` 还会再补 `localip=` 网段规则（`web::firewall_write_vnet`）。
    // 第 201 步：启动这一下就把本机虚拟 IP / LAN 网段一起写进去（C# 只写 program 规则 → 会把上次
    // 留下的 `localip=` 规则先删掉；若 `start_vnet_device` 没走到 / 失败，规则就永久丢了 → 对端「ICMP 不通」）。
    let startup_fw_nets = web::firewall_nets_from_cfg(&config);
    let _ = rlinker_rt::tun::firewall_write(&startup_fw_nets).await;
    // 自升级（不依赖星尘）：把新版 exe 丢进 `{部署根}/Upgrade/` 即自动自检→替换→重启
    // 手机端（Android/鸿蒙）跳过：App 沙箱里没有独立 exe 可替换，`current_exe` 是 app_process。
    if !cfg!(any(target_os = "android", target_env = "ohos")) {
        let bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "rlinker-agent.exe".to_string());
        rlinker_rt::self_upgrade::spawn_watch(
            web::agent_base_dir(),
            bin,
            "RLINKER_AGENT_BASE",
            raw_args.clone(),
        );
    }
    // token：命令行 --token 指定；否则随机生成并打印
    let token = {
        let mut t = String::new();
        let mut args = std::env::args();
        while let Some(a) = args.next() {
            if a == "--token" {
                t = args.next().unwrap_or_default();
            }
        }
        if t.is_empty() {
            let gen = format!("{:016x}", rand::random::<u64>());
            log::warn!("未指定 --token，已随机生成 web 访问令牌: {gen}");
            gen
        } else {
            t
        }
    };

    // 面板账号登录（生态 `dhrust::net::panel::PanelSession`）：账号 + 口令 → 会话令牌（24h 滑动续期）。
    // 口令空 → 随机生成并打印（不写死弱口令）；会话落 `{exe}/Config/panel-sessions.json`（重启不掉线）。
    let panel = {
        let user = if config.web_user.trim().is_empty() {
            "admin".to_string()
        } else {
            config.web_user.trim().to_string()
        };
        let password = if config.web_password.trim().is_empty() {
            let gen = format!("{:016x}", rand::random::<u64>());
            log::warn!(
                "未指定 --web-password，已随机生成面板密码（账号 {user}）: {gen}（已写入配置，可到面板「配置 → 客户端面板」修改）"
            );
            // 第 186 步：随机生成的口令要落盘（与服务端 `config.rs::load_or_init` 一致）——
            // 以前不落盘 → 每次重启换一个口令，日志里旧口令就失效（用户找不到改密码的地方）。
            config.web_password = gen.clone();
            if let Err(e) = web::save_agent_config(&config) {
                log::warn!("面板随机口令写入配置失败：{e}");
            }
            gen
        } else {
            config.web_password.trim().to_string()
        };
        let session = dhrust::net::panel::PanelSession::new(
            user,
            password,
            dhrust::net::panel_auth::AuthLevel::Full,
            0,
        )
        .with_session_file(web::agent_base_dir().join("Config").join("panel-sessions.json"));
        session.restore_sessions();
        if session.uses_default_password() {
            log::warn!("面板仍是默认口令 admin/admin，请用 --web-password 修改");
        }
        log::info!("面板登录已启用（账号 {}，/api/panel/login）；--token 仍作为程序令牌可用", session.account().user);
        Arc::new(session)
    };

    let server_ip = resolve_ip(&config.server_host)
        .await
        .ok_or_else(|| anyhow::anyhow!("无法解析信令服务器地址 {}", config.server_host))?;
    let control_addr = SocketAddr::new(server_ip, config.control_port);

    // C# `SignInClientTransfer.SignIn2Server`：发包前先 `signInArgsTransfer.Invoke(host, args)` 组装登录参数
    // （Top `signin-gpwd` → `signin-key`/`signin-password` → `machineKey`/`machineStr` → `version` → `userid`/`avatar`）
    // 登录名：配置了就用配置值，没配就用计算机名（C# `SignInClientStore.Name` 默认 `Dns.GetHostName()`）
    let machine_name = if config.machine_name.trim().is_empty() {
        rlinker_rt::sys_id::hostname()
    } else {
        config.machine_name.clone()
    };
    // C# `DateTime.Now` 口径：`FlowInfo.Start/Now` 用 Local kind（本地墙钟 ticks）
    rlinker_core::flow_signal::set_local_tz_offset(rlinker_rt::tz::local_tz_offset_seconds());
    let machine_key = rlinker_rt::sys_id::system_id();
    let machine_str = rlinker_rt::sys_id::system_str();
    // C# `TunnelNetworkTransfer` 构造即 `Refresh()` → `RefreshNet()`：ISP / 位置 / NAT 三路外网查询，
    // 任一路本轮成功就 `UploadNet()`（`15 PushArg`，Key = "tunnelNet"）；三路全成功退出，否则 10s 重试。
    // 登录参数里的 `tunnelNet` 就是登录那一刻的快照（C# `SignInArgsNet`）。
    let net_state = Arc::new(Mutex::new(rlinker_core::net_info::TunnelNetInfo::default()));
    let net_signal: Arc<Mutex<Option<signaling::SignalClient>>> = Arc::new(Mutex::new(None));
    rlinker_rt::net_info::spawn_refresh_net(net_state.clone(), net_signal.clone());
    log::info!("登录参数：machineStr={machine_str} machineKey={machine_key}");
    // C# `LinkerMessengerEntry`：面板（`UseApiClient`）在登录（`UseSignInClient`）**之前**启动——
    // 先用 `connect_idle` 建未连接的 client，把 `Transfer`/`AppState`/Web 面板起好，
    // 再进登录重试循环（服务端没起时面板也能打开改配置，不会启动超时）。
    // messenger flow 统计（C# MessengerResolverFlow / MessengerSenderFlow）
    let flow_messenger = Arc::new(rlinker_core::flow_stats::MessengerFlowStats::new());
    let (signal, mut events) = signaling::connect_idle(control_addr);
    // 组建打洞编排器
    let mut transfer = Transfer::new(
        config.machine_id.clone(),
        signal.clone(),
        server_ip,
        config.beacon_port,
        Some(StunServer::new(server_ip.to_string(), config.beacon_port)),
    );
    transfer.set_machine_name(&machine_name);
    // C# `TunnelClientStore` + `networkInfo` + `TunnelUpnpTransfer` 的共享单元（`Transfer` 是 `Clone` 的，
    // 跨 clone 共享靠这个 `Arc`；agent 的 `TunnelDirectState.share` 也是它）
    let tunnel_share = transfer.share.clone();
    transfer.set_control_port(config.control_port);
    transfer.local_ip = net::egress_local_ip(control_addr).await;
    if let Some(ip) = transfer.local_ip {
        log::info!("egress local ip: {ip}");
    }
    transfer.kcp = config.kcp;
    transfer.fec = config.fec;
    transfer.relay = config.relay;
    transfer.relay_only = config.relay_only;
    if config.relay || config.relay_only {
        log::info!(
            "服务端中继已启用（relay={} relay_only={}）：P2P 失败或按要求时走 TcpRelay",
            config.relay,
            config.relay_only
        );
    }
    if config.kcp {
        log::info!("UDP 隧道启用 KCP 可靠层（conv=12138, mtu=1500, window=8192, nodelay=1, interval=10, resend=2, nc=1）");
    }
    if config.fec {
        let profile = rlinker_core::fec_linker::default_repair_profile();
        log::info!(
            "UDP 隧道启用 FEC（对齐 C# linker.fec：{} 源/块、{} 修复/块、符号 {}，configure[\"fec\"]={}）",
            rlinker_core::fec_linker::CONFIGURE_FEC_SOURCE_SYMBOLS_PER_BLOCK,
            rlinker_core::fec_linker::CONFIGURE_FEC_REPAIR_SYMBOLS_PER_BLOCK,
            rlinker_core::fec_linker::CONFIGURE_FEC_SYMBOL_SIZE,
            rlinker_core::fec_linker::profile_to_configure_value(&profile)
        );
        if config.kcp {
            log::warn!("同时启用了 KCP 与 FEC：按优先级 FEC 生效，KCP 将不启用");
        }
    }

    let forward_proxy = rlinker_rt::forward_proxy::ForwardProxy::new(config.machine_id.clone());
    let socks5_proxy = rlinker_rt::forward_proxy::ForwardProxy::new(config.machine_id.clone());
    if config.fec {
        // 偏差：C# 只对 `tuntap` 通道开 FEC（虚拟网卡 MTU 1420，正好装进一个符号），本项目 `--fec` 对所有通道生效；
        // FEC 单符号容量 1428，转发帧载 荷必须降到 1200（与旧 mux 转发一致），否则大帧会被 FEC 跳过。
        forward_proxy.set_read_chunk(1200);
        socks5_proxy.set_read_chunk(1200);
        log::info!("FEC 已启用：转发读块降为 1200 字节（对齐 FEC 单符号容量）");
    }
    let tuntap = rlinker_rt::tuntap_proxy::TuntapProxy::new(config.machine_id.clone());
    // Updater 客户端（C# `UpdaterClientTransfer` + `UpdaterHelper`：共用同一份 `updateInfo`）
    let upd_cli = parse_update_cli();
    let updater_state = Arc::new(Mutex::new(rlinker_rt::updater::UpdaterState::default()));
    let updater_config = Arc::new(Mutex::new(rlinker_rt::updater::UpdaterConfig {
        update_url: upd_cli.url,
        interval_seconds: upd_cli.interval,
        check_update: upd_cli.check,
    }));
    // C# `Program.Main` 一开始就 `SetCurrentDirectory(AppContext.BaseDirectory)`：updater 的工作目录是
    // **部署根**（影子目录安全），不是 shell 的 cwd。用 cwd 时 `UpdaterHelper::new` 的 `clear()`（递归删 `*.temp`）
    // 会把整个 cwd 走一遍 —— 从仓库根启动 agent 时实测要 ~5s，Web 面板跟着晚起（冒烟全被拖挂）。
    let app_dir = web::agent_base_dir();
    let updater_helper = rlinker_rt::updater::UpdaterHelper::new(
        updater_state.clone(),
        updater_config.clone(),
        app_dir,
    );
    let updater_helper_for_clear = updater_helper.clone();
    let updater =
        updater::UpdaterClient::new(updater_state.clone(), updater_helper, config.machine_id.clone());
    updater.set_sync2_server(upd_cli.sync2_server);
    // flow 统计（C# `AddFlowClient` 注册的 5 个 IFlow + `messenger.FlowMessenger`）
    let flow_forward = Arc::new(rlinker_core::flow_stats::FlowStats::new(
        rlinker_core::flow_stats::FlowKind::Forward,
    ));
    let flow_socks5 = Arc::new(rlinker_core::flow_stats::FlowStats::new(
        rlinker_core::flow_stats::FlowKind::Socks5,
    ));
    let flow_tunnel = Arc::new(rlinker_core::flow_stats::FlowStats::new(
        rlinker_core::flow_stats::FlowKind::Tunnel,
    ));
    let flow_reverse = Arc::new(rlinker_core::flow_stats::FlowStats::new(
        rlinker_core::flow_stats::FlowKind::Reverse,
    ));
    forward_proxy.set_flow_stats(flow_forward.clone());
    socks5_proxy.set_flow_stats(flow_socks5.clone());
    // 客户端自动升级（第 134 步）：定时问服务端「客户端升级包」，有新版本 → 下载 → `Upgrade/` → 自动替换重启
    let auto_upgrade = Arc::new(auto_upgrade::AutoUpgrade::new(web::agent_base_dir()));
    auto_upgrade.set_cfg(
        &config.upgrade_url,
        config.upgrade_interval,
        config.upgrade_auto,
    );
    let state = Arc::new(AppState {
        config: Mutex::new(config.clone()),
        logger: logger_store.clone(),
        // C# `IRelayClientStore`（`DefaultNodeId` / `DefaultProtocol`）：
        // 持久化在 `rlinker-agent.config.json`，启动时从配置载入
        relay_default: Mutex::new((
            config.relay_default_node_id.clone(),
            config.relay_default_protocol,
        )),
        // C# `RelayClientTestTransfer`：`Nodes` 缓存 + `lastTicksManager`（构造即 tick → 首轮必刷新）
        relay_nodes: Mutex::new(Vec::new()),
        relay_subscribe_ms: std::sync::atomic::AtomicU64::new(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        ),
        // C# `SignInClientTransfer.ReSignIn()` 要重组的登录上下文（第 104 步）
        signin_ctx: Mutex::new(Some(web::SignInCtx {
            control_addr,
            machine_key: machine_key.clone(),
            machine_str: machine_str.clone(),
            net_state: net_state.clone(),
        })),
        updater,
        connected: AtomicBool::new(false),
        web_tls_active: AtomicBool::new(false),
        panel,
        resign_retrying: AtomicBool::new(false),
        super_: AtomicBool::new(false),
        ever_signed_in: AtomicBool::new(false),
        decenter_repush: std::sync::atomic::AtomicU64::new(0),
        transfer: Mutex::new(None),
        connections: Mutex::new(Vec::new()),
        tuntap,
        tuntap_tunnels: Mutex::new(HashMap::new()),
        forward_proxy,
        forward_tunnels: Mutex::new(HashMap::new()),
        socks5_proxy,
        socks5_tunnels: Mutex::new(HashMap::new()),
        flow_messenger: flow_messenger.clone(),
        flow_forward,
        flow_socks5,
        flow_tunnel,
        flow_reverse,
        forwards: Mutex::new(Vec::new()),
        forward_items: Mutex::new(Vec::new()),
        forward_subing: std::sync::atomic::AtomicBool::new(false),
        vnet: Mutex::new(web::VnetState::default()),
        // 局域网发现中继（第 140 步）：虚拟网卡启停时起/停
        discovery_relay: rlinker_rt::discovery_relay::DiscoveryRelay::new(),
        // 源代理（第 146 步）：虚拟网卡启停时起/停
        src_proxy: rlinker_rt::src_proxy::SrcProxy::new(),
        // 目标代理（第 149 步）：虚拟网卡启停时起/停
        dst_proxy: rlinker_rt::dst_proxy::DstProxy::new(),
        portmap: Mutex::new(web::PortMapState::default()),
        tunnel_direct: Mutex::new(tunnel_direct::TunnelDirectState {
            net: net_state.clone(),
            share: tunnel_share.clone(),
            ..tunnel_direct::TunnelDirectState::new()
        }),
        mesh_history: Mutex::new(Vec::new()),
        // 第 165 步：C# `TransportMesh`
        mesh_swap: rlinker_rt::mesh_swap::MeshSwap::new(),
        mesh_waiting: Mutex::new(std::collections::HashMap::new()),
        access_bits: Mutex::new(None),
        api_password: Mutex::new(None),
        access_nodes: Mutex::new(std::collections::HashMap::new()),
        access_version: std::sync::atomic::AtomicU64::new(0),
        access_full: std::sync::atomic::AtomicBool::new(true),
        plans: Mutex::new(Vec::new()),
        wakeups: Mutex::new(Vec::new()),
        wakeup_running: Mutex::new(std::collections::HashSet::new()),
        // C# `Socks5ConfigInfo.Port` 默认 1805（`linker.messenger.store.file\socks5\Config.cs:11`）
        socks5_port: Mutex::new(1805),
        socks5_running: AtomicBool::new(false),
        socks5_infos: Mutex::new(std::collections::HashMap::new()),
        socks5_cidr: Mutex::new(Vec::new()),
        wan_ip: Mutex::new(None),
        socks5_lans: Mutex::new(Vec::new()),
        signal_ip: Mutex::new(None),
        socks5_version: std::sync::atomic::AtomicU64::new(0),
        socks5_push_seq: std::sync::atomic::AtomicU64::new(0),
        action_arg: Mutex::new(String::new()),
        action_dyn_arg: Mutex::new(String::new()),
        firewall_rules: Mutex::new(Vec::new()),
        // 防火墙规则引擎（第 142 步）：默认 Disabled，规则/状态一变就重建
        firewall: Mutex::new(rlinker_core::firewall::Firewall::new()),
        firewall_state: std::sync::atomic::AtomicI32::new(1),
        firewall_checked: Mutex::new(std::collections::HashSet::new()),
        // 第 162 步：C# `CounterDecenter`
        counter: Mutex::new(web::CounterState::default()),
        auto_upgrade: auto_upgrade.clone(),
        token,
    });
    // 虚拟网卡收包任务（TuntapProxy 的 ip_sink → 写设备 / 网对网转发）
    state.spawn_vnet_rx();
    // 第 156 步：子系统配置统一落盘 —— 启动时从 `rlinker-agent.config.json` 灌回运行时
    // （C# 各 `*ClientStore` 构造时 `FindAll()` / `config.Data.Client.X`），之后 5s 变化即写盘
    web::load_subsystems(&state);
    // 第 167 步：C# `logger\Entry.cs` 的 `UseLoggerClient` —— 没有 `AccessValue.LoggerLevel` 权限 → 级别强制 WARNING + 落盘
    // ★ 必须在 `load_subsystems` **之后**：权限位（`access_full`/`access_bits`）是那里才灌进运行时的，
    //   放前面会让启动时看到的还是默认 `access_full=true`，永远不降级（第 167 步实测发现）。
    web::apply_logger_access_guard(&state);
    web::spawn_subsystem_persist(state.clone());
    // 客户端自动升级定时任务（登录成功后才会真正去查：任务内部看 `connected`）
    state.auto_upgrade.spawn(state.clone());
    // 默认组网（第 137 步）：把配置里的 `vnet_auto_connect` 套到 C# `TuntapSwitch.AutoConnect`（位 8）
    // 广播/多播（第 138 步）：`vnet_multicast` → `TuntapSwitch.Multicast`（位 16）
    {
        let mut vn = state.vnet.lock().unwrap();
        let bit = rlinker_core::tuntap_signal::SWITCH_AUTO_CONNECT as i32;
        if config.vnet_auto_connect {
            vn.tuntap_switch |= bit;
        } else {
            vn.tuntap_switch &= !bit;
        }
        let mbit = rlinker_core::tuntap_signal::SWITCH_MULTICAST as i32;
        if config.vnet_multicast {
            vn.tuntap_switch |= mbit;
        } else {
            vn.tuntap_switch &= !mbit;
        }
        // 源代理（第 146 步）：`vnet_src_proxy` → `TuntapSwitch.SrcProxy`（位 1024）
        let sbit = rlinker_core::tuntap_signal::SWITCH_SRC_PROXY as i32;
        if config.vnet_src_proxy {
            vn.tuntap_switch |= sbit;
        } else {
            vn.tuntap_switch &= !sbit;
        }
        // 禁用 NAT（第 149 步）：`vnet_disable_nat` → `TuntapSwitch.DisableNat`（位 32）
        let dbit = rlinker_core::tuntap_signal::SWITCH_DISABLE_NAT as i32;
        if config.vnet_disable_nat {
            vn.tuntap_switch |= dbit;
        } else {
            vn.tuntap_switch &= !dbit;
        }
    }
    // 虚拟网卡默认启用（用户口径「虚拟网卡是要默认就启用吧」）：启动即建虚拟网卡并套用配置里的
    // `vnet_vip` / `vnet_prefix` / `vnet_name`（`rlinker-agent.config.json`），免每次手动点「启动」；
    // `vnet_auto=false` 或环境变量 `RLINKER_VNET_AUTO=0` 可关。
    // ★ 命令行已给 `--vnet-ip` 时跳过这里：否则本块与登录后的 `parse_vnet_cli` 分支会**并发**各跑
    //   一次 `start_vnet_device`（同一 tun 名）→ 第一个建好、第二个 `stop_vnet_device` 关掉它再
    //   `create` 时 Linux `TUNSETIFF` 回 EBUSY（设备 fd 还没释放）→ 两端互掐，最终虚拟网卡起不来。
    {
        let env_off = matches!(
            std::env::var("RLINKER_VNET_AUTO").ok().as_deref(),
            Some("0") | Some("false") | Some("off")
        );
        if config.vnet_auto && !env_off && parse_vnet_cli().is_none() {
            let st = state.clone();
            let name = {
                let n = config.vnet_name.trim();
                if n.is_empty() {
                    "rlinker".to_string()
                } else {
                    n.to_string()
                }
            };
            {
                let mut vn = st.vnet.lock().unwrap();
                if vn.device_kind.is_none() {
                    vn.device_kind = Some("os".to_string());
                }
                vn.device_name = Some(name.clone());
                let mut body = serde_json::json!({});
                let vip = config.vnet_vip.trim().to_string();
                if !vip.is_empty() {
                    body["vip"] = serde_json::json!(vip);
                }
                if config.vnet_prefix > 0 {
                    body["prefix"] = serde_json::json!(config.vnet_prefix);
                }
                if let Err(e) = web::apply_vnet_body(&mut vn, &body) {
                    log::warn!("虚拟网卡默认启用：套用 vnet_vip={vip:?} 失败：{e}");
                }
            }
            tokio::spawn(async move {
                match web::start_vnet_device(&st, "os", &name, true).await {
                    Ok(i) => log::info!("虚拟网卡默认启用：已建 {}（kind={}）", i.name, i.kind),
                    Err(e) => log::warn!(
                        "虚拟网卡默认启用失败（name={name}）：{e}；可到设备弹窗「虚拟网卡」手动启动"
                    ),
                }
            });
        }
    }
    state.set_transfer(transfer.clone());
    // C# `SignInClientState.Connection.Address`（`SignInRouteExclusionPolicy` 用）
    *state.signal_ip.lock().unwrap() = Some(server_ip);

    // C# `UpdaterHelper` 构造里的 `updaterInstaller.Clear()`（递归删 `*.temp`）：dev 下程序目录是
    // `target\debug`（2.7 万个文件，扫一遍 ~5s），放后台跑，别挡住 Web 面板起来（C# 程序目录很小，同步没关系）
    {
        let h = updater_helper_for_clear;
        tokio::task::spawn_blocking(move || h.clear());
    }
    // 启动 Web 配置
    {
        let st = state.clone();
        tokio::spawn(async move { web::serve(st).await });

    // SOCKS5 的「目标 IP → 机 ID」解析器（C# `Socks5CidrDecenterManager.FindValue`）
    {
        let st = state.clone();
        state
            .socks5_proxy
            .set_socks5_resolver(std::sync::Arc::new(move |ip: u32| {
                web::socks5_find_machine(&st, ip)
            }));
    }
    // SOCKS5 的「按需建连」（C# `Socks5Proxy.ConnectTunnel(machineId)` → `ensure_socks5_channel`）
    {
        let st = state.clone();
        state
            .socks5_proxy
            .set_socks5_connector(std::sync::Arc::new(move |machine_id: String| {
                let st = st.clone();
                let fut: std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> =
                    Box::pin(async move { st.ensure_socks5(&machine_id).await });
                fut
            }));
    }
    }

    // ── 连接信令服务（C# 对齐：TLS + `SignIn_V_1_3_1` 登录）──
    // Web 面板已在上面先起（C# `UseApiClient` 先于 `UseSignInClient`）；连不上每 10s 重试，
    // 不影响面板访问（服务端没起也能打开面板改 server_host 等）。
    {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            // 配置每次重取（面板「配置」页改过分组/口令/机 ID/地址时，本轮重试就用新值；C# 每次登录现读 store）
            let cur = state.config.lock().unwrap().clone();
            let cur_name = if cur.machine_name.trim().is_empty() {
                rlinker_rt::sys_id::hostname()
            } else {
                cur.machine_name.clone()
            };
            // 每次尝试都重新取一次 `tunnelNet` 快照（C# 每次登录都跑 `SignInArgsTransfer.Invoke`）
            let net_json = net_state.lock().unwrap().args_net_json();
            let mut args = match rlinker_core::signin_signal::signin_client_args(
                &cur.group_password,
                &cur.super_key,
                &cur.super_password,
                &machine_key,
                &machine_str,
                &cur.userid,
                &cur.avatar,
                &net_json,
            ) {
                Ok(v) => v,
                Err(e) => {
                    log::error!(
                        "登录参数组装失败（第 {attempt} 次）：{e}；{}s 后重试",
                        SIGNIN_RETRY_INTERVAL.as_secs()
                    );
                    tokio::time::sleep(SIGNIN_RETRY_INTERVAL).await;
                    continue;
                }
            };
            // 第 169 步：C# `SignInArgsAction`（Bottom）→ `ActionClientStore.TryAddActionArg`：
            // 动态参数 > 静态参数，非空就往登录 args 里塞 `SNLTTY_ACTION_ARGS`
            web::append_action_arg(&state, &mut args);
            web::append_appver(&mut args);
            let sign_info = SignInfo {
                machine_id: cur.machine_id.clone(),
                machine_name: cur_name.clone(),
                group_id: cur.group_id.clone(),
                version: rlinker_core::signin_signal::APP_VERSION.to_string(),
                args,
            };
            // C# `SignInClientTransfer.SignInTask` 未连接分支：按 `[Host, Host1, ..Hosts]` 顺序试，
            // 解析/连接/登录任一失败 → 换下一个候选；全部失败 → 等 10s 再来
            let mut ok = false;
            for (h, p) in web::signin_endpoints(&cur) {
                let Some(addr) = resolve_ep(&h, p).await else {
                    log::warn!("信令地址 {h}:{p} 解析失败，尝试下一个候选");
                    continue;
                };
                match signal.dial_login(addr, &sign_info).await {
                    // C# `SignInClientTransfer.SignIn2Server`：`signInClientStore.SetId(signResp.MachineId)`
                    Ok(resp) => {
                        if !resp.machine_id.is_empty() && resp.machine_id != config.machine_id {
                            log::info!(
                                "服务端分配本机唯一 ID：{}（原配置：{:?}）",
                                resp.machine_id,
                                config.machine_id
                            );
                            config.machine_id = resp.machine_id.clone();
                        }
                        // C# `clientSignInState.SignInHost = host`：记下实际连上的地址（ReSignIn 用它）
                        if let Some(ctx) = state.signin_ctx.lock().unwrap().as_mut() {
                            ctx.control_addr = addr;
                        }
                        if addr != control_addr {
                            log::info!("已连上备用信令地址 {addr}（主地址 {control_addr} 不可达）");
                        }
                        ok = true;
                        break;
                    }
                    Err(e) => {
                        log::warn!(
                            "连接信令服务 {addr} 失败（第 {attempt} 次）：{e}；尝试下一个候选"
                        );
                    }
                }
            }
            if ok {
                break;
            }
            log::warn!(
                "本轮所有信令候选地址都连不上（第 {attempt} 次）；{}s 后重试",
                SIGNIN_RETRY_INTERVAL.as_secs()
            );
            tokio::time::sleep(SIGNIN_RETRY_INTERVAL).await;
        }
    }
    // C# `SignInClientTransfer.SignIn2Server`：`signInClientStore.SetId(signResp.MachineId)` 后
    // 各处读到的都是同一个 ID（Transfer / Updater / AppState），并把新 ID 写回配置文件
    {
        let id = config.machine_id.clone();
        if !id.is_empty() {
            transfer.set_machine_id(&id);
            // ★ 第 167 步修：**只写 machine_id**，不能拿 `parse_args` 那份快照整份覆盖 `state.config`
            //   （C# 也只是 `signInClientStore.SetId(...)`）——整份覆盖会把启动后写进 `state.config` 的东西
            //   （`apply_logger_access_guard` 的无权限降级 `log_level`、`load_subsystems` 灌回的段落…）冲回旧值；
            //   实测：无 `LoggerLevel` 权限时守卫已把 `log_level` 置 2 并落盘，登录成功后这里又被写回 -1。
            state.config.lock().unwrap().machine_id = id.clone();
            state.updater.set_machine_id(&id);
            // 首次（或清空后）由服务端分配的 ID → 落盘，重启后保持不变（C# 写 client.json）
            if let Err(e) = web::save_agent_config(&state.config.lock().unwrap().clone()) {
                log::warn!("写回本机唯一 ID 到配置失败：{e}");
            } else {
                log::info!("本机唯一 ID（服务端分配/沿用）= {id}，已写入 rlinker-agent.config.json");
            }
        }
    }
    // 公网信息刷新任务拿到登录后的信令客户端（`UploadNet` 的 `15 PushArg` 用它；未登录前是 None）
    *net_signal.lock().unwrap() = Some(signal.clone());
    // C# `SignInClientTransfer`：`clientSignInState.WanAddress = signResp.IP`
    let local_wan = signal.local_wan_ip();
    log::info!("本端公网 IP（`SignInClientState.WanAddress`）：{local_wan:?}");
    log::info!(
        "agent {} connected to signal {} (beacon udp/tcp port {})",
        config.machine_id,
        control_addr,
        config.beacon_port
    );
    *state.wan_ip.lock().unwrap() = local_wan;
    state.connected.store(true, std::sync::atomic::Ordering::SeqCst);
    state.ever_signed_in.store(true, std::sync::atomic::Ordering::SeqCst);

    // C# `SignInClientTransfer.SignIn` 登录成功后：`GetServerVersion()`（`7 Version`）+ `CheckSuper()`（`19`）
    match signal.signin_server_version().await {
        Some(v) => log::info!("get server version:{v}"),
        None => log::warn!("取服务端版本失败（`7 Version` 无响应）"),
    }
    signal.set_messenger_flow_stats(flow_messenger.clone());
    let is_super = signal
        .signin_check_super(&config.super_key, &config.super_password)
        .await;
    log::info!("CheckSuper：super={is_super}");
    state.super_.store(is_super, std::sync::atomic::Ordering::SeqCst);

    // C# `SignInClientTransfer.SignInTask`（`SetIntervalLong(..., 10000)`）：
    // - 未连接 → 重新 `SignIn`（`resign_in`：失败时它自己在后台每 10s 重试，`resign_retrying` 防叠）
    // - 已连接 → `Exp()`（续期；C# `Exp` 只在连的是主服 `SignInHost == Server.Host` 时把服务端下发的
    //   `Hosts` 写回配置）+ `TestHost(Server.Host)`：当前不是主服、主服 5s 内能连 → `SignIn(Server.Host)` 切回主服
    {
        let st = state.clone();
        let sig = signal.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SIGNIN_RETRY_INTERVAL).await;
                if !sig.is_connected() {
                    st.connected.store(false, std::sync::atomic::Ordering::SeqCst);
                    log::warn!("信令连接已断开（C# SignInTask 未连接分支）：重新登录");
                    match st.resign_in().await {
                        Ok(id) => {
                            log::info!("重新登录成功：machine_id={id}");
                        }
                        Err(e) => log::warn!("重新登录失败：{e}"),
                    }
                    continue;
                }
                st.connected.store(true, std::sync::atomic::Ordering::SeqCst);
                // 主服地址（C# `Server.Host` + `control_port`）
                let cur = st.config.lock().unwrap().clone();
                let primary = resolve_ep(cur.server_host.trim(), cur.control_port).await;
                let cur_addr = st
                    .signin_ctx
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|c| c.control_addr);
                let on_primary = primary.is_some() && cur_addr == primary;
                // C# `Exp()`：续期 + （在主服时）把服务端 `Config.Hosts` 写回 `Hosts`
                let hosts = sig.signin_exp().await;
                if !hosts.is_empty() && on_primary {
                    let changed = {
                        let mut c = st.config.lock().unwrap();
                        if c.server_hosts == hosts {
                            None
                        } else {
                            c.server_hosts = hosts.clone();
                            Some(c.clone())
                        }
                    };
                    if let Some(snap) = changed {
                        match web::save_agent_config(&snap) {
                            Ok(_) => log::info!("Exp 回备用信令地址（Hosts）已写入配置：{hosts:?}"),
                            Err(e) => log::warn!("Exp 回备用信令地址写配置失败：{e}"),
                        }
                    }
                } else if !hosts.is_empty() {
                    log::info!("Exp 回备用信令地址（Hosts，当前非主服连接不写入）：{hosts:?}");
                }
                // C# `TestHost(Server.Host)`：已在主服 → 不测；否则 5s 内能 TCP 连上主服就切回
                if on_primary {
                    continue;
                }
                let Some(primary) = primary else {
                    log::warn!(
                        "主信令地址 {}:{} 解析失败（TestHost 跳过）",
                        cur.server_host,
                        cur.control_port
                    );
                    continue;
                };
                let reachable = matches!(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(primary)
                    )
                    .await,
                    Ok(Ok(_))
                );
                if !reachable {
                    continue;
                }
                log::info!(
                    "主信令 {primary} 已可连，切回主服（C# TestHost → SignIn(Server.Host)）"
                );
                if let Some(ctx) = st.signin_ctx.lock().unwrap().as_mut() {
                    ctx.control_addr = primary;
                }
                match st.resign_in().await {
                    Ok(id) => log::info!("切回主服登录成功：machine_id={id}"),
                    Err(e) => log::warn!("切回主服登录失败：{e}"),
                }
            }
        });
    }
    // C# `SignInClientState.OnSignInSuccessBefore`：`RefreshRouteLevel()` + `tunnelTransfer.Refresh()`
    // （C# `Refresh()` = `RefreshNet` + `RefreshRouteLevel` + `RefreshNetwork`；`RefreshNet` 那半在
    //  `rt::net_info::spawn_refresh_net` 的后台循环里，这里调 `Transfer::refresh` 做后两半）
    {
        let t = transfer.clone();
        tokio::spawn(async move { t.refresh().await; });
    }
    // C# `UpdaterClientTransfer.Init`（首次登录成功）：`UpdateTask()`（先跑一次 2620 再按 3s/15s 定时）
    // + `updateInfo.Update()`
    state.updater.spawn_update_task(signal.clone());
    state.updater.touch();
    // 自动申请虚拟 IP（第 136 步，对齐 C# `TuntapConfigTransfer.RefreshIPAsync`：登录后自动 `GetNetwork` + `LeaseIP`）
    {
        let st = state.clone();
        tokio::spawn(async move {
            match web::auto_lease_ip(&st, "登录成功").await {
                Ok(Some((v4, p))) => log::info!("自动租约：已拿到虚拟 IP {v4}/{p}"),
                Ok(None) => {}
                Err(e) => log::warn!("自动租约（登录成功）失败：{e}；60s 内无 IP 会继续重试"),
            }
        });
    }

    // 可选：按命令行启动虚拟网卡（--vnet-ip 10.0.0.1/24 [--vnet-route 10.0.1.0/24=B]）
    if let Some(cli) = parse_vnet_cli() {
        let mut body = serde_json::json!({ "vip": cli.vip });
        if !cli.routes.is_empty() {
            let mut arr = Vec::new();
            for r in &cli.routes {
                match r.split_once('=') {
                    Some((cidr, peer)) if !cidr.trim().is_empty() && !peer.trim().is_empty() => {
                        arr.push(serde_json::json!({ "cidr": cidr.trim(), "peer": peer.trim() }));
                    }
                    _ => log::warn!(
                        "--vnet-route 参数格式应为 <cidr>=<peer>（收到 {r:?}），已忽略"
                    ),
                }
            }
            body["routes"] = serde_json::Value::Array(arr);
        }
        {
            let mut vn = state.vnet.lock().unwrap();
            match web::apply_vnet_body(&mut vn, &body) {
                Ok(()) => {
                    let n = web::derive_lan_routes(&mut vn, &config.machine_id);
                    if n > 0 {
                        log::info!("从 --vnet-lan 派生子网路由 {n} 条");
                    }
                }
                Err(e) => log::error!("虚拟组网参数非法: {e}"),
            }
        }
        let st = state.clone();
        let kind = cli.kind;
        let name = cli.name;
        let auto_config = cli.auto_config;
        tokio::spawn(async move {
            match web::start_vnet_device(&st, &kind, &name, auto_config).await {
                Ok(info) => {
                    if info.config_errors.is_empty() {
                        log::info!("虚拟网卡已启动: kind={} name={}", info.kind, info.name);
                    } else {
                        log::warn!(
                            "虚拟网卡已启动: kind={} name={}，但地址/路由配置有错误: {:?}",
                            info.kind,
                            info.name,
                            info.config_errors
                        );
                    }
                }
                Err(e) => log::error!("虚拟网卡启动失败: {e}"),
            }
        });
    }

    // 可选：内置 TCP 回显服务（作为端口转发的目标服务，便于验证）
    if let Some(ep) = parse_echo_port() {
        tokio::spawn(async move {
            match tokio::net::TcpListener::bind(("0.0.0.0", ep)).await {
                Ok(listener) => {
                    log::info!("echo server (forward target) on 0.0.0.0:{ep}");
                    loop {
                        if let Ok((stream, _)) = listener.accept().await {
                            tokio::spawn(async move {
                                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                                let (mut rd, mut wr) = stream.into_split();
                                let mut buf = [0u8; 4096];
                                loop {
                                    match rd.read(&mut buf).await {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if wr.write_all(&buf[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });
                        }
                    }
                }
                Err(e) => log::warn!("echo server bind {ep} failed: {e}"),
            }
        });
    }

    // 可选：内置 UDP 回显服务（用于 UDP 转发验证）
    if let Some(ep) = parse_echo_udp_port() {
        tokio::spawn(async move {
            match tokio::net::UdpSocket::bind(("0.0.0.0", ep)).await {
                Ok(sock) => {
                    log::info!("echo UDP server (forward target) on 0.0.0.0:{ep}");
                    let mut buf = vec![0u8; 65536];
                    loop {
                        if let Ok((n, from)) = sock.recv_from(&mut buf).await {
                            let _ = sock.send_to(&buf[..n], from).await;
                        }
                    }
                }
                Err(e) => log::warn!("echo UDP server bind {ep} failed: {e}"),
            }
        });
    }

    // Radar 周期探测（喂端口预测）
    {
        let t = transfer.clone();
        tokio::spawn(async move {
            loop {
                t.radar_probe_once().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    // decenter 同步循环（对齐 C# `DecenterClientTransfer.SyncTask`）：
    // 每 300ms 检查本机 `TuntapInfo` 有无变化 → 有则 Push（2812）+ Pull（2813）；每 30s Check（2816）一次。
    {
        let st = state.clone();
        let t = transfer.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            use rlinker_core::decenter_signal::DECENTER_NAME_TUNTAP;
            use rlinker_core::tuntap_signal::TuntapInfo;
            let mut last_own: Option<Vec<u8>> = None;
            // 登录成功 → `PushVersion++`（这里直接置标志，首轮就会推一次）
            let mut need_push = true;
            let mut tick: u32 = 0;
            let mut repush_seen: u64 = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                // 第 207 步：每次「登录成功（含断线重连 ReSignIn）」都重推一次（= C# `OnSignInSuccess` 的
                // `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）——
                // 否则服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 对端看不到本机 → ICMP 不通。
                let repush_now = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
                if repush_now != repush_seen {
                    repush_seen = repush_now;
                    need_push = true;
                }
                let own = web::own_tuntap_info(&st, &my_id);
                let bytes = own.serialize();
                if last_own.as_deref() != Some(bytes.as_slice()) {
                    last_own = Some(bytes.clone());
                    need_push = true;
                }
                // C# `CheckData`（30s）：服务端没有本端缓存 → `PushVersion++`
                tick = tick.wrapping_add(1);
                // VLSM NAT 表清理（C# `LinkerTunPacketHookVlsm` 的 5s 定时器）：清掉 2 小时未用的五元组
                if tick % 17 == 0 {
                    let mut vn = st.vnet.lock().unwrap();
                    let n = vn.vlsm.cleanup(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or(0),
                        1,
                    );
                    if n > 0 {
                        log::debug!("VLSM NAT 表清理：删除 {n} 条过期记录");
                    }
                }
                if tick % 100 == 0
                    && t.signal.decenter_check(DECENTER_NAME_TUNTAP).await != Some(true)
                {
                    need_push = true;
                }
                if !need_push {
                    continue;
                }
                need_push = false;
                if !t
                    .signal
                    .decenter_push(DECENTER_NAME_TUNTAP, bytes)
                    .await
                {
                    log::warn!("decenter Push 失败（信令未连接），稍后重试");
                    need_push = true;
                    continue;
                }
                // C# `SyncData`：Push 后跟一次 Pull；`force` = C# `IDecenter.Force`
                // （`TuntapDecenter.Force => tuntapInfos.Count < 2`，第 190 步）——
                // 本机表还没有对端（重启/首启）→ 强制全量拉，否则服务端 `seen` 记着上条连接的版本会回 0 条。
                let force = web::decenter_force(st.vnet.lock().unwrap().peer_infos.len());
                match t.signal.decenter_pull(DECENTER_NAME_TUNTAP, force).await {
                    Some(list) => {
                        let mut changed = 0usize;
                        {
                            let mut vn = st.vnet.lock().unwrap();
                            for d in &list {
                                match TuntapInfo::deserialize(d) {
                                    Ok(Some(info)) => {
                                        if web::apply_peer_tuntap_info(&mut vn, info, &my_id) {
                                            changed += 1;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(e) => log::warn!(
                                        "decenter Pull 收到无法解析的 TuntapInfo（{} 字节）: {e}",
                                        d.len()
                                    ),
                                }
                            }
                            if changed > 0 {
                                web::derive_lan_routes(&mut vn, &my_id);
                            }
                        }
                        if changed > 0 {
                            log::info!("decenter Pull：更新 {changed} 个对端 TuntapInfo");
                            // 默认组网（第 137 步）：发现新对端 → 立刻发起自动连接（20s/端节流，无候选时 0 开销）
                            let n = web::auto_connect_peers(&st, &my_id);
                            if n > 0 {
                                log::info!("默认组网：Pull 发现对端后向 {n} 个端发起自动打洞");
                            }
                        }
                    }
                    None => {
                        log::debug!("decenter Pull：服务端暂无对端数据");
                        // C# `DecenterClientTransfer.SyncData`：Pull 回 `Helper.FalseArray` → `PushVersion.Increment()`（下一轮重来）
                        need_push = true;
                    }
                }
            }
        });
    }

    // socks5 decenter 同步循环（C# `Socks5Decenter` + `DecenterClientTransfer.SyncTask`，name = "socks5"）
    {
        let st = state.clone();
        let t = transfer.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            use rlinker_core::decenter_signal::DECENTER_NAME_SOCKS5;
            let mut last_own: Option<Vec<u8>> = None;
            let mut need_push = true;
            let mut tick: u32 = 0;
            let mut repush_seen: u64 = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
            let mut last_seq: u64 = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                // 第 207 步：每次「登录成功（含断线重连 ReSignIn）」都重推一次（= C# `OnSignInSuccess` 的
                // `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）——
                // 否则服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 对端看不到本机 → ICMP 不通。
                let repush_now = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
                if repush_now != repush_seen {
                    repush_seen = repush_now;
                    need_push = true;
                }
                // C# `Socks5Decenter.Refresh()` → `PushVersion.Increment()`（API `refresh` 递增 `socks5_push_seq`）
                let seq = st.socks5_push_seq.load(std::sync::atomic::Ordering::Relaxed);
                if seq != last_seq {
                    last_seq = seq;
                    need_push = true;
                }
                let own = web::socks5_own_info(&st, &my_id);
                let bytes = own.serialize();
                if last_own.as_deref() != Some(bytes.as_slice()) {
                    last_own = Some(bytes.clone());
                    need_push = true;
                }
                tick = tick.wrapping_add(1);
                if tick % 100 == 0
                    && t.signal.decenter_check(DECENTER_NAME_SOCKS5).await != Some(true)
                {
                    need_push = true;
                }
                if !need_push {
                    continue;
                }
                need_push = false;
                if !t.signal.decenter_push(DECENTER_NAME_SOCKS5, bytes).await {
                    need_push = true;
                    continue;
                }
                // C# `Socks5Decenter.Force => socks5Infos.Count < 2`（第 190 步）
                let force = web::decenter_force(st.socks5_infos.lock().unwrap().len());
                match t.signal.decenter_pull(DECENTER_NAME_SOCKS5, force).await {
                    Some(list) => {
                        let mut changed = 0usize;
                        for d in &list {
                            match rlinker_core::socks5_signal::Socks5Info::deserialize(d) {
                                Ok(Some(info)) => {
                                    let mid = info.machine_id.clone();
                                    let mut g = st.socks5_infos.lock().unwrap();
                                    let differ = g.get(&mid).map(|o| o != &info).unwrap_or(true);
                                    if differ {
                                        g.insert(mid, info);
                                        changed += 1;
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => log::warn!(
                                    "decenter Pull(socks5) 收到无法解析的 Socks5Info（{} 字节）: {e}",
                                    d.len()
                                ),
                            }
                        }
                        if changed > 0 {
                            web::socks5_cidr_rebuild(&st);
                            st.socks5_version
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            log::info!("decenter Pull(socks5)：更新 {changed} 个对端 Socks5Info");
                        }
                    }
                    None => {
                        log::debug!("decenter Pull(socks5)：服务端暂无对端数据");
                        need_push = true;
                    }
                }
            }
        });
    }

    // access decenter 同步循环（C# `AccessDecenter`，name = "access"）
    {
        let st = state.clone();
        let t = transfer.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            use rlinker_core::decenter_signal::DECENTER_NAME_ACCESS;
            let mut last_own: Option<Vec<u8>> = None;
            let mut need_push = true;
            let mut tick: u32 = 0;
            let mut repush_seen: u64 = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                // 第 207 步：每次「登录成功（含断线重连 ReSignIn）」都重推一次（= C# `OnSignInSuccess` 的
                // `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）——
                // 否则服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 对端看不到本机 → ICMP 不通。
                let repush_now = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
                if repush_now != repush_seen {
                    repush_seen = repush_now;
                    need_push = true;
                }
                let own = web::access_own_info(&st, &my_id);
                let bytes = own.serialize();
                if last_own.as_deref() != Some(bytes.as_slice()) {
                    last_own = Some(bytes.clone());
                    need_push = true;
                }
                tick = tick.wrapping_add(1);
                if tick % 100 == 0
                    && t.signal.decenter_check(DECENTER_NAME_ACCESS).await != Some(true)
                {
                    need_push = true;
                }
                if !need_push {
                    continue;
                }
                need_push = false;
                if !t.signal.decenter_push(DECENTER_NAME_ACCESS, bytes).await {
                    need_push = true;
                    continue;
                }
                // C# `AccessDecenter.Force => Accesss.Count < 2`（第 190 步）
                let force = web::decenter_force(st.access_nodes.lock().unwrap().len());
                match t.signal.decenter_pull(DECENTER_NAME_ACCESS, force).await {
                    Some(list) => {
                        let mut changed = 0usize;
                        for d in &list {
                            match rlinker_core::access_signal::AccessBitsInfo::deserialize(d) {
                                Ok(Some(info)) => {
                                    let mid = info.machine_id.clone();
                                    let bits = info.access.unwrap_or_else(|| {
                                        rlinker_core::access_signal::BitArrayWire::from_bits(0, &[])
                                    });
                                    let mut g = st.access_nodes.lock().unwrap();
                                    let differ = g.get(&mid).map(|o| o != &bits).unwrap_or(true);
                                    if differ {
                                        g.insert(mid, bits);
                                        changed += 1;
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => log::warn!(
                                    "decenter Pull(access) 收到无法解析的 AccessBitsInfo（{} 字节）: {e}",
                                    d.len()
                                ),
                            }
                        }
                        if changed > 0 {
                            st.access_version
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            log::info!("decenter Pull(access)：更新 {changed} 个对端权限位图");
                        }
                    }
                    None => {
                        log::debug!("decenter Pull(access)：服务端暂无对端数据");
                        need_push = true;
                    }
                }
            }
        });
    }

    // counter decenter 同步循环（C# `CounterDecenter`，name = "counter"，第 162 步）
    {
        let st = state.clone();
        let t = transfer.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            use rlinker_core::decenter_signal::DECENTER_NAME_COUNTER;
            let mut last_own: Option<Vec<u8>> = None;
            let mut last_seq: u64 = 0;
            let mut need_push = true;
            let mut tick: u32 = 0;
            let mut repush_seen: u64 = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                // 第 207 步：每次「登录成功（含断线重连 ReSignIn）」都重推一次（= C# `OnSignInSuccess` 的
                // `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）——
                // 否则服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 对端看不到本机 → ICMP 不通。
                let repush_now = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
                if repush_now != repush_seen {
                    repush_seen = repush_now;
                    need_push = true;
                }
                // 第 166 步：C# 由变更事件驱动的 5 类环境计数（transport / upnp-d|r|l|w / reverse）
                // 按当前状态重算（值没变就不写不推，见 `counter_set_if_changed`）
                web::counter_sync_ambient(&st);
                let bytes = web::counter_own_payload(&st, &my_id);
                let seq = st.counter.lock().unwrap().push_seq;
                if last_own.as_deref() != Some(bytes.as_slice()) || seq != last_seq {
                    last_own = Some(bytes.clone());
                    last_seq = seq;
                    need_push = true;
                }
                tick = tick.wrapping_add(1);
                if tick % 100 == 0
                    && t.signal.decenter_check(DECENTER_NAME_COUNTER).await != Some(true)
                {
                    need_push = true;
                }
                if !need_push {
                    continue;
                }
                need_push = false;
                if !t.signal.decenter_push(DECENTER_NAME_COUNTER, bytes).await {
                    need_push = true;
                    continue;
                }
                // C# `CounterDecenter.Force => CountDic.Count < 2`（第 190 步）
                let force = web::counter_decenter_force(&st);
                match t.signal.decenter_pull(DECENTER_NAME_COUNTER, force).await {
                    Some(list) => {
                        let mut changed = 0usize;
                        for d in &list {
                            changed += web::counter_apply_peer(&st, d);
                        }
                        if changed > 0 {
                            log::info!("decenter Pull(counter)：更新 {changed} 条对端计数");
                        }
                    }
                    None => {
                        log::debug!("decenter Pull(counter)：服务端暂无对端数据");
                        need_push = true;
                    }
                }
            }
        });
    }

    // tunnel decenter 同步循环（C# `TunnelDecenter`，name = "tunnel"，第 163 步）——
    // 载荷 = `TunnelRouteLevelInfo`（9 成员）；对本机只存 `Mesh`，供 `/api/mesh/nodes` 填 `NodeName/Enabled/Bandwidth`。
    {
        let st = state.clone();
        let t = transfer.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            use rlinker_core::decenter_signal::DECENTER_NAME_TUNNEL;
            let mut last_own: Option<Vec<u8>> = None;
            let mut need_push = true;
            let mut tick: u32 = 0;
            let mut repush_seen: u64 = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                // 第 207 步：每次「登录成功（含断线重连 ReSignIn）」都重推一次（= C# `OnSignInSuccess` 的
                // `DecenterClientTransfer` / `AccessDecenter` / `Socks5Decenter` → `PushVersion++`）——
                // 否则服务端临时重启/丢数据后要等 30s 的 `CheckData` 才重推，这 30s 对端看不到本机 → ICMP 不通。
                let repush_now = st.decenter_repush.load(std::sync::atomic::Ordering::Relaxed);
                if repush_now != repush_seen {
                    repush_seen = repush_now;
                    need_push = true;
                }
                let name = st.config.lock().unwrap().machine_name.clone();
                let bytes = st
                    .tunnel_direct
                    .lock()
                    .unwrap()
                    .own_route_level_info(&my_id, &name)
                    .serialize();
                if last_own.as_deref() != Some(bytes.as_slice()) {
                    last_own = Some(bytes.clone());
                    need_push = true;
                }
                tick = tick.wrapping_add(1);
                if tick % 100 == 0
                    && t.signal.decenter_check(DECENTER_NAME_TUNNEL).await != Some(true)
                {
                    need_push = true;
                }
                if !need_push {
                    continue;
                }
                need_push = false;
                if !t.signal.decenter_push(DECENTER_NAME_TUNNEL, bytes).await {
                    need_push = true;
                    continue;
                }
                // C# `TunnelDecenter.Force => Config.Count < 2`（第 190 步）
                let force = web::decenter_force(st.tunnel_direct.lock().unwrap().peer_tunnel.len());
                match t.signal.decenter_pull(DECENTER_NAME_TUNNEL, force).await {
                    Some(list) => {
                        let mut changed = 0usize;
                        for d in &list {
                            match rlinker_core::tunnel_signal::TunnelRouteLevelInfo::deserialize(d) {
                                Ok(Some(info)) => {
                                    let mid = info.machine_id.clone();
                                    let mut g = st.tunnel_direct.lock().unwrap();
                                    let differ = g
                                        .peer_mesh
                                        .get(&mid)
                                        .map(|o| o != &info.mesh)
                                        .unwrap_or(true);
                                    if differ && !mid.is_empty() {
                                        g.apply_route_level_info(&info);
                                        changed += 1;
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => log::warn!(
                                    "decenter Pull(tunnel) 收到无法解析的 TunnelRouteLevelInfo（{} 字节）: {e}",
                                    d.len()
                                ),
                            }
                        }
                        if changed > 0 {
                            log::info!("decenter Pull(tunnel)：更新 {changed} 个对端的 mesh 配置");
                        }
                    }
                    None => {
                        log::debug!("decenter Pull(tunnel)：服务端暂无对端数据");
                        need_push = true;
                    }
                }
            }
        });
    }

    // 中继节点订阅（C# `RelayClientTestTransfer.TestTask`：`SetIntervalLong(..., 3000)`）——
    // 只在「最近 3s 有人看（`/api/relay/subscribe` 刷新过时间戳）」或「表为空」时才 `2105 Nodes` 拉表，
    // 再逐节点 ping 1000ms 填 `Delay`（`c.Delay = rtt / -1`）。
    {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let touched = now.saturating_sub(
                    st.relay_subscribe_ms.load(std::sync::atomic::Ordering::Relaxed),
                ) <= 3000;
                let empty = st.relay_nodes.lock().unwrap().is_empty();
                if !(touched || empty) {
                    continue;
                }
                let Some(t) = st.get_transfer() else {
                    continue;
                };
                let mut nodes = t.signal.relay_nodes().await;
                let signal_ip = *st.signal_ip.lock().unwrap();
                for n in nodes.iter_mut() {
                    n.delay = web::relay_node_ping_delay(&n.host, signal_ip, n.delay).await;
                }
                log::debug!(
                    "relay 节点订阅：{} 个节点（delay={:?}）",
                    nodes.len(),
                    nodes.iter().map(|n| n.delay).collect::<Vec<_>>()
                );
                *st.relay_nodes.lock().unwrap() = nodes;
            }
        });
    }
    // 租约续期（C# `LeaseClientTreansfer.LeaseExpTask`：每 60s 发一次 `LeaseExp`）
    // 第 136 步：本机还没拿到虚拟 IP（首次失败/服务端网段刚配好）→ 顺带自动重试一次租约
    {
        let st = state.clone();
        let t = transfer.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if !st.connected.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                if !t.signal.lease_exp().await {
                    log::debug!("LeaseExp 未得到 OK 响应");
                }
                let no_vip = st.vnet.lock().unwrap().my_vip.is_none();
                if no_vip {
                    if let Err(e) = web::auto_lease_ip(&st, "无 VIP 重试").await {
                        log::warn!("自动租约（60s 重试）失败：{e}");
                    }
                }
            }
        });
    }
    // 默认组网：登录成功后立刻来一轮自动连接（不等 30s 周期；等 3s 让 decenter 同步先拿到对端 TuntapInfo）
    {
        let st = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let my_id = st.config.lock().unwrap().machine_id.clone();
            let n = web::auto_connect_peers(&st, &my_id);
            if n > 0 {
                log::info!("默认组网：登录后向 {n} 个对端发起自动打洞");
            }
        });
    }
    // 对端延迟（C# `TuntapPingTransfer.PingTask`：`TimerHelper.SetIntervalLong(..., 30000)`，
    // 只在 `tuntapTransfer.Status == TuntapStatus.Running` 时跑；本项目 Running = 虚拟网卡设备已启动）
    {
        let st = state.clone();
        let my_id = config.machine_id.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                // 默认组网（第 137 步）：自动连接每隔 30s 补一轮（不依赖系统虚拟网卡是否在跑）
                let my_id_now = st.config.lock().unwrap().machine_id.clone();
                let c = web::auto_connect_peers(&st, &my_id_now);
                if c > 0 {
                    log::info!("默认组网（30s）：向 {c} 个无隧道对端发起自动打洞");
                }
                let running = { st.vnet.lock().unwrap().device.is_some() };
                if !running {
                    continue;
                }
                let n = web::ping_peers(&st, &my_id).await;
                log::debug!("PingTask（30s）：ping 了 {n} 个端");
            }
        });
    }
    // 主循环：处理服务端推送 / 对端信令（messenger 事件 + 旧中继事件）
    while let Some(ev) = events.recv().await {
        match ev {
            SignalEvent::InfoRequest {
                from,
                protocol,
                respond,
            } => {
                let t = transfer.clone();
                tokio::spawn(async move {
                    t.handle_info_request(&from, protocol, respond).await;
                });
            }
            SignalEvent::Begin { info } => {
                let t = transfer.clone();
                let st = state.clone();
                let from = info.local.machine_id.clone();
                // 第 165 步：`TransportMesh`（`TunnelType.Mesh` 节点中继）——
                // `Configure["flag"] == "mesh"` 且 `mesh` 是 `MeshInfo` JSON 才算 mesh 流程
                let mesh_flag = info
                    .configure
                    .get("flag")
                    .map(|v| v == "mesh")
                    .unwrap_or(false);
                let mesh_tag = if mesh_flag {
                    info.configure
                        .get("mesh")
                        .and_then(|v| rlinker_core::mesh_signal::MeshInfo::from_json(v))
                } else {
                    None
                };
                if info.transport_name == "Mesh" && mesh_flag {
                    // C# `TransportMesh.OnBegin`：目标侧不答 P2P，而是**反过来去连中间节点**（同一份 configure）
                    let tag = mesh_tag.unwrap_or_default();
                    let configure: Vec<(String, String)> = info
                        .configure
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let txn = info.transaction_id.clone();
                    // 服务端 `SuccessForward/FailForward` 按 `remote.machine_id` 路由（见 `control.rs:3097`）
                    // → 回包前先对调 local/remote（与 `Transfer::on_begin` 里的 `swap` 同口径）
                    let mut info = info;
                    std::mem::swap(&mut info.local, &mut info.remote);
                    let my_id = st.config.lock().unwrap().machine_id.clone();
                    tokio::spawn(async move {
                        log::info!(
                            "mesh OnBegin：{from} 经中间节点 {} 连本机（key={} txn={txn}）→ 去连中间节点",
                            tag.node_id,
                            tag.key
                        );
                        if tag.node_id.is_empty() || tag.node_id == my_id {
                            log::warn!(
                                "mesh OnBegin：NodeId 为空或是本机（{}），回 Fail 给 {from}",
                                tag.node_id
                            );
                            t.signal.send_fail(&info).await;
                            return;
                        }
                        match t.connect_p2p_with_configure(&tag.node_id, "mesh", &configure).await {
                            Some((mut conn, conn_rx)) => {
                                // C#：`connection.RemoteMachineId = Remote.MachineId; TransactionId = …; Type = Mesh`
                                conn.remote_machine_id = from.clone();
                                conn.transaction_id = txn;
                                conn.transport_name = "Mesh".to_string();
                                conn.type_ = rlinker_core::tunnel_signal::TUNNEL_TYPE_MESH;
                                t.signal.send_success(&info).await;
                                log::info!(
                                    "mesh OnBegin：已连上中间节点 {}，已回 Success 给 {from}",
                                    tag.node_id
                                );
                                st.register_tunnel(from.clone(), conn, conn_rx);
                            }
                            None => {
                                log::warn!(
                                    "mesh OnBegin：连中间节点 {} 失败，回 Fail 给 {from}",
                                    tag.node_id
                                );
                                t.signal.send_fail(&info).await;
                            }
                        }
                    });
                    continue;
                }
                tokio::spawn(async move {
                    log::info!("收到 {from} 的打洞请求(Begin)，开始同时打开");
                    if let Some((conn, rx)) = t.on_begin(info).await {
                        log::info!(
                            "打洞成功(应答方) 对端={} 远端={} 协议={:?}",
                            conn.remote_machine_id,
                            conn.remote_addr,
                            conn.protocol
                        );
                        // 第 165 步：C# `TransportMesh._OnConnected`（回调键 "mesh"）——
                        // 中间节点：`MeshInfo.NodeId == 本机` → 进 `MeshSwap`（= `swapDic`）配对/对扣
                        if let Some(tag) = mesh_tag {
                            let my_id = st.config.lock().unwrap().machine_id.clone();
                            if tag.node_id == my_id && !tag.key.is_empty() {
                                let limit = rlinker_rt::mesh_swap::swap_limit_bytes(
                                    st.tunnel_direct.lock().unwrap().mesh.bandwidth,
                                );
                                let paired = st.mesh_swap.accept(&tag.key, conn, rx, limit);
                                log::info!(
                                    "mesh 中间节点：key={} {}（pending={}，limit={limit} B/s）",
                                    tag.key,
                                    if paired { "已配对并起 swap" } else { "先到一半，挂表等待" },
                                    st.mesh_swap.pending_len()
                                );
                                return;
                            }
                        }
                        st.register_tunnel(from.clone(), conn, rx);
                    } else {
                        log::warn!("打洞失败(应答方) 对端={from}");
                    }
                });
            }
            SignalEvent::Success { from, info } => {
                log::info!("对端 {from} 打洞成功");
                // 第 165 步：C# `TransportMesh.OnSuccess` → `watingDic[info.Key]` 置 true
                if let Some(key) = web::mesh_key_of(&info) {
                    if let Some(tx) = state.mesh_waiting.lock().unwrap().remove(&key) {
                        let _ = tx.send(true);
                        log::info!("mesh OnSuccess：key={key} 唤醒 mesh Connect（来自 {from}）");
                    }
                }
            }
            SignalEvent::Fail { from, info } => {
                log::warn!("对端 {from} 打洞失败");
                // 第 165 步：C# `TransportMesh.OnFail` → `watingDic[info.Key]` 置 false
                if let Some(key) = web::mesh_key_of(&info) {
                    if let Some(tx) = state.mesh_waiting.lock().unwrap().remove(&key) {
                        let _ = tx.send(false);
                        log::warn!("mesh OnFail：key={key} 唤醒 mesh Connect（失败，来自 {from}）");
                    }
                }
            }
            SignalEvent::LeaseChange => {
                // C# `TuntapClientMessenger.LeaseChange`（2211）→ `tuntapConfigTransfer.RefreshIP()`：重新申请 IP
                // 第 136 步：改走 `auto_lease_ip`（同一条自动租约链路，本机没 VIP 时也能拿到）
                let st = state.clone();
                tokio::spawn(async move {
                    match web::auto_lease_ip(&st, "LeaseChange").await {
                        Ok(Some((v4, p))) => log::info!("LeaseChange：重新申请到 {v4}/{p}"),
                        Ok(None) => {}
                        Err(e) => log::warn!("LeaseChange：重新申请 IP 失败：{e}"),
                    }
                });
            }
            SignalEvent::TuntapRun => {
                // C# `TuntapClientMessenger.Run`（2200）→ `tuntapAdapter.RetstartDevice()`
                let st = state.clone();
                tokio::spawn(async move {
                    let (kind, name) = {
                        let vn = st.vnet.lock().unwrap();
                        (vn.device_kind.clone(), vn.device_name.clone())
                    };
                    match kind {
                        Some(k) => {
                            let name = name.unwrap_or_else(|| "rlinker".to_string());
                            match web::start_vnet_device(&st, &k, &name, true).await {
                                Ok(i) => log::info!(
                                    "TuntapRun：已重启虚拟网卡 {} ({})",
                                    i.name,
                                    i.kind
                                ),
                                Err(e) => log::warn!("TuntapRun：重启虚拟网卡失败: {e}"),
                            }
                        }
                        None => log::info!("TuntapRun：当前没有虚拟网卡设备，忽略"),
                    }
                });
            }
            SignalEvent::TuntapStop => {
                // C# `TuntapClientMessenger.Stop`（2202）→ `tuntapAdapter.StopDevice()`
                let closed = web::stop_vnet_device(&state);
                log::info!("TuntapStop：stop_vnet_device={closed}");
            }
            SignalEvent::TuntapUpdate { info } => {
                // C# `TuntapClientMessenger.Update`（2204）→ `tuntapConfigTransfer.Update(info)`
                let my_id = state.config.lock().unwrap().machine_id.clone();
                let changed = {
                    let mut vn = state.vnet.lock().unwrap();
                    let changed = web::apply_remote_update(&mut vn, &info, &my_id);
                    if changed {
                        web::derive_lan_routes(&mut vn, &my_id);
                    }
                    changed
                };
                log::info!("TuntapUpdate：已收到远端下发的 TuntapInfo（变更={changed}）");
            }
            SignalEvent::TuntapRoutes { respond } => {
                // C# `TuntapClientMessenger.Routes`（2216）：`connection.Write(serialize(CidrRoutes))`
                let payload = {
                    let vn = state.vnet.lock().unwrap();
                    rlinker_core::tuntap_signal::routes_payload(&vn.decenter.cidr_routes())
                };
                let n = {
                    let vn = state.vnet.lock().unwrap();
                    vn.decenter.cidr_routes().len()
                };
                log::debug!("TuntapRoutes：回 CidrRoutes {n} 条");
                let _ = respond.send(payload);
            }
            SignalEvent::TuntapId { respond } => {
                // C# `TuntapClientMessenger.ID`（2218）：`connection.Write(serialize(Info.Guid))`
                let g = state.vnet.lock().unwrap().tuntap_id;
                let _ = respond.send(g);
            }
            SignalEvent::TuntapForwardTest { wrap, respond } => {
                // C# `TuntapClientMessenger.SubscribeForwardTest`（2214）→ `TuntapPingTransfer.SubscribeForwardTest(List)`：
                // 逐项做 TCP 连通测试（500ms 超时），把填好 `Error` 的同一个 Wrap 序列化回去
                let mut w = wrap;
                tokio::spawn(async move {
                    let n = w.list.len();
                    web::run_forward_test(&mut w).await;
                    let failed = w.list.iter().filter(|it| !it.error.is_empty()).count();
                    log::info!("SubscribeForwardTest：本机跑了 {n} 项转发连通测试，失败 {failed} 项");
                    let _ = respond.send(w.serialize());
                });
            }
            SignalEvent::TuntapSetId { guid } => {
                // C# `TuntapClientMessenger.SetID`（2220）→ `tuntapConfigTransfer.SetID(guid)`
                state.vnet.lock().unwrap().tuntap_id = guid;
                log::info!(
                    "TuntapSetId：已设为 {}",
                    rlinker_core::tuntap_signal::guid_to_string(&guid)
                );
            }
            SignalEvent::DecenterNotify { name, data } => {
                // C# `DecenterClientMessenger.Notify` → `DecenterClientTransfer.Notify` → `IDecenter.AddData`
                if name == rlinker_core::decenter_signal::DECENTER_NAME_SOCKS5 {
                    match rlinker_core::socks5_signal::Socks5Info::deserialize(&data) {
                        Ok(Some(info)) => {
                            let mid = info.machine_id.clone();
                            state.socks5_infos.lock().unwrap().insert(mid.clone(), info);
                            web::socks5_cidr_rebuild(&state);
                            state
                                .socks5_version
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            log::info!("decenter Notify(socks5)：更新对端 {mid} 的 Socks5Info");
                        }
                        Ok(None) => log::warn!("decenter Notify(socks5)：载荷为 null"),
                        Err(e) => log::warn!(
                            "decenter Notify(socks5) 解析失败（{} 字节）: {e}",
                            data.len()
                        ),
                    }
                    continue;
                }
                if name == rlinker_core::decenter_signal::DECENTER_NAME_ACCESS {
                    match rlinker_core::access_signal::AccessBitsInfo::deserialize(&data) {
                        Ok(Some(info)) => {
                            let mid = info.machine_id.clone();
                            state.access_nodes.lock().unwrap().insert(mid.clone(), info.access.clone().unwrap_or_else(|| {
                                rlinker_core::access_signal::BitArrayWire::from_bits(0, &[])
                            }));
                            state
                                .access_version
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            log::info!("decenter Notify(access)：更新对端 {mid} 的权限位图");
                        }
                        Ok(None) => log::warn!("decenter Notify(access)：载荷为 null"),
                        Err(e) => log::warn!(
                            "decenter Notify(access) 解析失败（{} 字节）: {e}",
                            data.len()
                        ),
                    }
                    continue;
                }
                if name == rlinker_core::decenter_signal::DECENTER_NAME_COUNTER {
                    // C# `CounterDecenter.AddData`
                    let n = web::counter_apply_peer(&state, &data);
                    log::info!("decenter Notify(counter)：更新 {n} 条对端计数");
                    continue;
                }
                if name == rlinker_core::decenter_signal::DECENTER_NAME_TUNNEL {
                    // C# `TunnelDecenter.AddData` → `Config.AddOrUpdate(MachineId, info)`
                    match rlinker_core::tunnel_signal::TunnelRouteLevelInfo::deserialize(&data) {
                        Ok(Some(info)) => {
                            let mid = info.machine_id.clone();
                            state
                                .tunnel_direct
                                .lock()
                                .unwrap()
                                .apply_route_level_info(&info);
                            log::info!("decenter Notify(tunnel)：更新对端 {mid} 的 mesh 配置");
                        }
                        Ok(None) => log::warn!("decenter Notify(tunnel)：载荷为 null"),
                        Err(e) => log::warn!(
                            "decenter Notify(tunnel) 解析失败（{} 字节）: {e}",
                            data.len()
                        ),
                    }
                    continue;
                }
                if name != rlinker_core::decenter_signal::DECENTER_NAME_TUNTAP {
                    log::debug!("decenter Notify：忽略未知 decenter 名 {name}");
                    continue;
                }
                let my_id = state.config.lock().unwrap().machine_id.clone();
                match rlinker_core::tuntap_signal::TuntapInfo::deserialize(&data) {
                    Ok(Some(info)) => {
                        let machine = info.machine_id.clone();
                        let changed = {
                            let mut vn = state.vnet.lock().unwrap();
                            let changed = web::apply_peer_tuntap_info(&mut vn, info, &my_id);
                            if changed {
                                web::derive_lan_routes(&mut vn, &my_id);
                            }
                            changed
                        };
                        if changed {
                            log::info!("decenter Notify：更新对端 {machine} 的 TuntapInfo");
                            // 默认组网（第 137 步）：Notified 到新对端 → 立刻发起自动连接（20s/端节流）
                            let n = web::auto_connect_peers(&state, &my_id);
                            if n > 0 {
                                log::info!("默认组网：Notify 发现对端后向 {n} 个端发起自动打洞");
                            }
                        }
                    }
                    Ok(None) => log::warn!("decenter Notify：TuntapInfo 为 null"),
                    Err(e) => log::warn!(
                        "decenter Notify：TuntapInfo 解析失败（{} 字节）: {e}",
                        data.len()
                    ),
                }
            }
            // Updater 客户端事件（C# `UpdaterClientMessenger`：2604/2602/2616/2606/2610/2612）
            SignalEvent::UpdaterConfirm { info } => {
                log::info!(
                    "UpdaterConfirm：version={:?} machine_id={:?}",
                    info.version,
                    info.machine_id
                );
                state
                    .updater
                    .confirm(info.version.as_deref().unwrap_or_default());
            }
            SignalEvent::UpdaterUpdate { info } => {
                log::debug!(
                    "UpdaterUpdate：machine_id={:?} status={}",
                    info.machine_id,
                    info.status
                );
                state.updater.update(&info);
            }
            SignalEvent::UpdaterUpdate170 { info } => {
                log::debug!(
                    "UpdaterUpdate170：machine_id={:?} status={}",
                    info.machine_id,
                    info.status
                );
                state.updater.update170(&info);
            }
            SignalEvent::UpdaterExit => {
                log::warn!("UpdaterExit：收到重启指令（C# `Helper.AppExit(1)`）");
                std::process::exit(1);
            }
            SignalEvent::UpdaterSubscribe { machine_id } => {
                log::debug!("UpdaterSubscribe：{machine_id} 订阅了本机更新状态");
                state.updater.subscribe_machine(&machine_id);
            }
            SignalEvent::Socks5Run => {
                // C# `Socks5ClientMessenger.Run` → `Socks5Transfer.Retstart()`
                let ok = state.socks5_restart().await;
                log::info!("Socks5 Run：同组节点要求启动监听，结果={ok}");
            }
            SignalEvent::Socks5Stop => {
                // C# `Socks5ClientMessenger.Stop` → `Socks5Transfer.Stop()`
                let ok = state.socks5_stop();
                log::info!("Socks5 Stop：同组节点要求停止监听，关闭={ok}");
            }
            SignalEvent::Socks5Update { info } => {
                // C# `Socks5ClientMessenger.Update` → `Socks5Transfer.UpdateConfig(info)`
                let restarted = state.socks5_update_config(&info).await;
                log::info!(
                    "Socks5 Update：来自 {} 的配置 port={} lans={} status={}（重启={restarted}）",
                    info.machine_id,
                    info.port,
                    info.lans.len(),
                    info.status
                );
            }
            SignalEvent::ActionGet { respond } => {
                // C# `ActionClientMessenger.Get`(3601)：`connection.Write(serialize(GetActionStaticArg()))`
                let arg = state.action_arg.lock().unwrap().clone();
                log::info!("Action Get：回静态验证参数（{} 字符）", arg.len());
                let _ = respond.send(Some(rlinker_core::tuntap_signal::string_payload(&arg)));
            }
            SignalEvent::ActionSet { arg } => {
                // C# `ActionClientMessenger.Set`(3603)：`SetActionStaticArg(...)`
                log::info!("Action Set：收到新的静态验证参数（{} 字符）", arg.len());
                *state.action_arg.lock().unwrap() = arg;
            }
            SignalEvent::FlowRequest {
                id,
                payload,
                respond,
            } => {
                // C# `FlowClientMessenger` 7 个本地 handler（本实现未做逐 flow 字节统计 → 计数一律 0，
                // 分页一律回空 `Data`，Page/PageSize 原样回显）
                use rlinker_core::flow_signal as fl;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                let out: Option<Vec<u8>> = match id {
                    fl::FLOW_LIST => {
                        // C# `FlowClientMessenger.List`：`flowTransfer.GetFlows()`（客户端 5 个 IFlow，**无 `"_"`**）
                        let mut items: Vec<(String, fl::FlowItemInfo)> = Vec::new();
                        let pairs: Vec<(&str, (i64, i64))> = vec![
                            ("Messenger", state.flow_messenger.totals()),
                            ("Reverse", state.flow_reverse.totals()),
                            ("Forward", state.flow_forward.totals()),
                            ("Socks5", state.flow_socks5.totals()),
                            ("Tunnel", state.flow_tunnel.totals()),
                        ];
                        for (name, (r, s)) in pairs {
                            items.push((
                                name.to_string(),
                                fl::FlowItemInfo {
                                    receive_bytes: r,
                                    sendt_bytes: s,
                                },
                            ));
                        }
                        Some(
                            fl::FlowInfo {
                                items,
                                start: fl::process_start_binary(),
                                now: fl::now_datetime_binary(),
                            }
                            .serialize(),
                        )
                    }
                    fl::FLOW_MESSENGER => Some(fl::flow_usize_dict_payload(&state.flow_messenger.flows())),
                    fl::FLOW_STOPWATCH => {
                        Some(fl::flow_usize_dict_payload(&state.flow_messenger.stopwatch()))
                    }
                    fl::FLOW_REVERSE => {
                        let i = fl::ReverseFlowRequestInfo::deserialize(&payload)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        state.flow_reverse.update(now);
                        Some(fl::reverse_flow_response(&state.flow_reverse, &i, "").serialize())
                    }
                    fl::FLOW_FORWARD => {
                        let i = fl::ForwardFlowRequestInfo::deserialize(&payload)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        state.flow_forward.update(now);
                        Some(fl::forward_flow_response(&state.flow_forward, &i, "").serialize())
                    }
                    fl::FLOW_SOCKS5 => {
                        let i = fl::Socks5FlowRequestInfo::deserialize(&payload)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        state.flow_socks5.update(now);
                        Some(fl::socks5_flow_response(&state.flow_socks5, &i, "").serialize())
                    }
                    fl::FLOW_TUNNEL => {
                        let i = fl::TunnelFlowRequestInfo::deserialize(&payload)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        state.flow_tunnel.update(now);
                        Some(fl::tunnel_flow_response(&state.flow_tunnel, &i, "").serialize())
                    }
                    other => {
                        log::warn!("Flow 未知请求 id={other}");
                        None
                    }
                };
                let _ = respond.send(out);
            }
            SignalEvent::FirewallRequest {
                id,
                payload,
                respond,
            } => {
                let out: Option<Vec<u8>> = if id == rlinker_core::firewall_signal::FIREWALL_GET {
                    let search = rlinker_core::firewall_signal::FirewallSearchInfo::deserialize(&payload)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let list = web::firewall_get_list(&state, &search);
                    log::info!(
                        "Firewall Get：回 {} 条规则（state={}，protocol={} action={} disabled={} str={:?}）",
                        list.list.len(),
                        list.state,
                        search.protocol,
                        search.action,
                        search.disabled,
                        search.str_
                    );
                    Some(list.serialize())
                } else {
                    log::warn!("Firewall 未知请求 id={id}");
                    None
                };
                let _ = respond.send(out);
            }
            SignalEvent::FirewallNotify { id, payload } => {
                // C# `FirewallClientMessenger.{Add,Remove,State}`（都不回包）
                if id == rlinker_core::firewall_signal::FIREWALL_ADD {
                    match rlinker_core::firewall_signal::FirewallRuleInfo::deserialize(&payload) {
                        Ok(Some(rule)) => {
                            let (rid, cidr, disabled) =
                                (rule.id.clone(), rule.dst_cidr.clone(), rule.disabled);
                            let ok = web::firewall_add(&state, rule);
                            log::info!("Firewall Add：id={rid:?} dst={cidr} disabled={disabled} → {ok}");
                        }
                        _ => log::warn!("Firewall Add 载荷解析失败（{} 字节）", payload.len()),
                    }
                } else if id == rlinker_core::firewall_signal::FIREWALL_REMOVE {
                    match rlinker_core::tuntap_signal::parse_string_payload(&payload) {
                        Ok(rid) => {
                            let ok = web::firewall_remove(&state, &rid);
                            log::info!("Firewall Remove：id={rid} → {ok}");
                        }
                        Err(e) => log::warn!("Firewall Remove 载荷解析失败（{} 字节）: {e}", payload.len()),
                    }
                } else if id == rlinker_core::firewall_signal::FIREWALL_STATE {
                    if payload.len() >= 4 {
                        let st = i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        web::firewall_set_state(&state, st);
                    } else {
                        log::warn!("Firewall State 载荷长度不足：{} 字节", payload.len());
                    }
                }
            }
            SignalEvent::ForwardRequest {
                id,
                payload,
                respond,
            } => {
                // C# `ForwardClientMessenger.{Get,Test}`
                let out: Option<Vec<u8>> = if id == rlinker_core::forward_signal::FORWARD_GET {
                    let list = state.forward_items.lock().unwrap().clone();
                    log::info!("Forward Get：回 {} 条本机转发记录", list.len());
                    Some(rlinker_core::forward_signal::forward_list_payload(&list))
                } else {
                    // `2409 Test`：C# `ForwardTransfer.Test` 对每个 `TargetEP` 建 TCP（100ms 超时），
                    // 成功 `Msg = ""`、失败 `Msg = "【TCP】" + 异常消息`
                    let list = match rlinker_core::forward_signal::parse_forward_test_list(&payload) {
                        Ok(v) => v,
                        Err(e) => {
                            log::warn!(
                                "Forward Test 载荷解析失败（{} 字节）: {e}",
                                payload.len()
                            );
                            Vec::new()
                        }
                    };
                    let mut handles = Vec::with_capacity(list.len());
                    for info in list {
                        handles.push(tokio::spawn(async move {
                            let msg = match info.target {
                                Some((b, port)) => {
                                    let addr = std::net::SocketAddr::from((b, port));
                                    match tokio::time::timeout(
                                        std::time::Duration::from_millis(100),
                                        tokio::net::TcpStream::connect(addr),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => String::new(),
                                        Ok(Err(e)) => format!("【TCP】{e}"),
                                        Err(_) => "【TCP】操作已取消。".to_string(),
                                    }
                                }
                                None => "【TCP】未指定目标".to_string(),
                            };
                            rlinker_core::forward_signal::ForwardTestInfo {
                                target: info.target,
                                msg,
                            }
                        }));
                    }
                    let mut res = Vec::new();
                    for h in handles {
                        if let Ok(v) = h.await {
                            res.push(v);
                        }
                    }
                    log::info!("Forward Test：测了 {} 个目标", res.len());
                    Some(rlinker_core::forward_signal::forward_test_list_payload(&res))
                };
                let _ = respond.send(out);
            }
            SignalEvent::ForwardNotify { id, payload } => {
                // C# `ForwardClientMessenger.{Add,Remove,SubTest}`（都不回包）
                if id == rlinker_core::forward_signal::FORWARD_ADD {
                    match rlinker_core::forward_signal::ForwardItemInfo::deserialize(&payload) {
                        Ok(Some(info)) => {
                            let (fid, port, mid) = (info.id, info.port, info.machine_id.clone());
                            // C# `ForwardClientMessenger.Add` → `ForwardTransfer.Add`：写库 + `Start()`
                            if state.forward_item_add(info) {
                                log::info!(
                                    "Forward Add：id={fid} port={port} machine={mid}（写表后同步监听）"
                                );
                                state.forward_items_start_all().await;
                            } else {
                                log::warn!(
                                    "Forward Add：同机同端口冲突（id={fid} port={port} machine={mid}），忽略"
                                );
                            }
                        }
                        _ => log::warn!("Forward Add 载荷解析失败（{} 字节）", payload.len()),
                    }
                } else if id == rlinker_core::forward_signal::FORWARD_REMOVE {
                    if payload.len() >= 4 {
                        let rid =
                            i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        // C# `ForwardTransfer.Remove(id)`：先 `Update(id, false)` → `Start()`（停监听）→ 摘记录
                        {
                            let mut g = state.forward_items.lock().unwrap();
                            if let Some(x) = g.iter_mut().find(|f| f.id == rid as i64) {
                                x.started = false;
                            }
                        }
                        state.forward_items_start_all().await;
                        let mut g = state.forward_items.lock().unwrap();
                        let before = g.len();
                        g.retain(|f| f.id != rid as i64);
                        log::info!("Forward Remove：id={rid}（删掉 {} 条）", before - g.len());
                        drop(g);
                        web::flush_subsystems(&state);
                    } else {
                        log::warn!("Forward Remove 载荷长度不足：{} 字节", payload.len());
                    }
                } else if id == rlinker_core::forward_signal::FORWARD_SUB_TEST {
                    // C# `ForwardClientMessenger.SubTest` → `ForwardTransfer.SubscribeTest()`
                    log::info!("Forward SubTest：同组节点要求订阅测试结果 → 发 2410 TestForward");
                    let ran = state.forward_subscribe_test().await;
                    log::info!("Forward SubTest：SubscribeTest ran={ran}");
                }
            }
            SignalEvent::WakeupRequest {
                id,
                payload,
                respond,
            } => {
                // C# `WakeupClientMessenger.{Get,Coms,Hids}`
                let out: Option<Vec<u8>> =
                    if id == rlinker_core::wakeup_signal::WAKEUP_GET {
                        let search = rlinker_core::wakeup_signal::WakeupSearchInfo::deserialize(&payload)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let all = state.wakeups.lock().unwrap().clone();
                        let running = state.wakeup_running.lock().unwrap().clone();
                        let items: Vec<rlinker_core::wakeup_signal::WakeupInfo> = all
                            .into_iter()
                            .filter(|w| search.kind == 0 || w.kind == search.kind)
                            .filter(|w| {
                                search.str_.is_empty()
                                    || w.name.contains(&search.str_)
                                    || w.value.contains(&search.str_)
                                    || w.remark.contains(&search.str_)
                            })
                            .map(|mut w| {
                                w.running = running.contains(&w.id);
                                w
                            })
                            .collect();
                        log::info!(
                            "Wakeup Get：type={} str={:?} 回 {} 条",
                            search.kind,
                            search.str_,
                            items.len()
                        );
                        Some(rlinker_core::wakeup_signal::wakeup_list_payload(&items))
                    } else if id == rlinker_core::wakeup_signal::WAKEUP_COMS {
                        // C# `WakeupTransfer.ComNames()`
                        let list = crate::wakeup::com_names();
                        log::info!("Wakeup Coms：本机串口 {} 个", list.len());
                        Some(rlinker_core::mesh_signal::mesh_nodes_payload(&list))
                    } else {
                        // C# `WakeupTransfer.HidIds()`
                        let list = crate::wakeup::hid_ids();
                        log::info!("Wakeup Hids：本机 HID {} 个", list.len());
                        Some(rlinker_core::mesh_signal::mesh_nodes_payload(&list))
                    };
                let _ = respond.send(out);
            }
            SignalEvent::WakeupNotify { id, payload } => {
                // C# `WakeupClientMessenger.{Add,Remove,Send}`（都不回包）
                if id == rlinker_core::wakeup_signal::WAKEUP_ADD {
                    if let Ok(Some(info)) =
                        rlinker_core::wakeup_signal::WakeupInfo::deserialize(&payload)
                    {
                        log::info!("Wakeup Add：id={} type={} name={:?}", info.id, info.kind, info.name);
                        state.wakeups.lock().unwrap().push(info);
                        web::flush_subsystems(&state);
                    }
                } else if id == rlinker_core::wakeup_signal::WAKEUP_REMOVE {
                    if let Ok(id_str) =
                        rlinker_core::tuntap_signal::parse_string_payload(&payload)
                    {
                        let mut g = state.wakeups.lock().unwrap();
                        let before = g.len();
                        g.retain(|w| w.id != id_str);
                        log::info!("Wakeup Remove：id={id_str}（删掉 {} 条）", before - g.len());
                        drop(g);
                        web::flush_subsystems(&state);
                    }
                } else if id == rlinker_core::wakeup_signal::WAKEUP_SEND {
                    match rlinker_core::wakeup_signal::WakeupSendInfo::deserialize(&payload) {
                        Ok(Some(send)) => {
                            // C# `WakeupClientMessenger.Send` → `WakeupTransfer.Send`
                            let ok = crate::wakeup::wakeup_send_exec(&state, &send).await;
                            log::info!("Wakeup Send：id={} ok={ok}", send.id);
                        }
                        _ => log::warn!("Wakeup Send 载荷解析失败（{} 字节）", payload.len()),
                    }
                }
            }
            SignalEvent::PlanGet { info, respond } => {
                // C# `PlanClientMessenger.Get`：`planTransfer.Get(Category)` → `serialize(List<PlanInfo>)`
                let all = state.plans.lock().unwrap().clone();
                let items: Vec<rlinker_core::plan_signal::PlanInfo> = if info.category.is_empty() {
                    all
                } else {
                    all.into_iter().filter(|p| p.category == info.category).collect()
                };
                log::info!("Plan Get：分类={:?} 回 {} 条", info.category, items.len());
                let _ = respond.send(Some(rlinker_core::plan_signal::plan_list_payload(&items)));
            }
            SignalEvent::PlanAdd { info, respond } => {
                // C# `PlanClientMessenger.AddClient` → `planTransfer.Add(info.Plan)` → `[1]`
                if let Some(mut plan) = info.plan.map(|p| *p) {
                    {
                        let mut g = state.plans.lock().unwrap();
                        if plan.id <= 0 {
                            plan.id = g.iter().map(|p| p.id).max().unwrap_or(0) + 1;
                        }
                        log::info!(
                            "Plan Add：id={} category={:?} handle={:?}",
                            plan.id,
                            plan.category,
                            plan.handle
                        );
                        g.push(plan);
                    }
                    web::flush_subsystems(&state);
                }
                let _ = respond.send(Some(rlinker_core::tunnel_signal::HELPER_TRUE.to_vec()));
            }
            SignalEvent::PlanRemove { info, respond } => {
                // C# `PlanClientMessenger.RemoveClient` → `planTransfer.Remove(info.PlanId)` → `[1]`
                {
                    let mut g = state.plans.lock().unwrap();
                    let before = g.len();
                    g.retain(|p| p.id != info.plan_id);
                    log::info!("Plan Remove：id={}（删掉 {} 条）", info.plan_id, before - g.len());
                }
                web::flush_subsystems(&state);
                let _ = respond.send(Some(rlinker_core::tunnel_signal::HELPER_TRUE.to_vec()));
            }
            SignalEvent::SetApiPassword { password } => {
                // C# `AccessClientMessenger.SetApiPassword` → `apiStore.SetApiPassword` + `apiServer.SetPassword`
                log::info!("Access SetApiPassword：收到新的 API 口令（{} 字符）", password.len());
                *state.api_password.lock().unwrap() = Some(password);
                web::flush_subsystems(&state);
            }
            SignalEvent::AccessBitsUpdate { info } => {
                // C# `AccessClientMessenger.AccessStrUpdate` → `accessStore.SetAccess(info)`：
                // 真写 `FullAccess` 与 `AccessBits`（`/api/access/*` 与 `has_access` 用）
                state
                    .access_full
                    .store(info.full_access, std::sync::atomic::Ordering::Relaxed);
                if info.access.is_some() {
                    *state.access_bits.lock().unwrap() = info.access.clone();
                }
                let words = info
                    .access
                    .as_ref()
                    .map(|b| b.words.len())
                    .unwrap_or(0);
                log::info!(
                    "Access AccessStrUpdate：来自 {} 的权限位图（{} 个有效 word，full_access={}）",
                    info.from_machine_id,
                    words,
                    info.full_access
                );
                *state.access_bits.lock().unwrap() = info.access;
                // 权限位变了：重跑 C# `Entry.cs` 的「无 LoggerLevel 权限 → 级别降 WARNING」守卫
                web::apply_logger_access_guard(&state);
                // 第 156 步：`FullAccess`/`AccessBits` 落盘（C# `AccessStore.SetAccess` + `Update()`）
                web::flush_subsystems(&state);
            }
            SignalEvent::SignInSetName(info) => {
                // C# `SignInClientMessenger.Name`（客户端收 `3 SetName`）：改本机名/头像 → `ReSignIn()`
                let st = state.clone();
                tokio::spawn(async move {
                    // 第 204 步：C# `SignInClientStore.SetName/SetAvatar` 落盘（`config.Data.Update()`）——
                    // 原来只改内存 → 重启 / 影子自升级后名字丢回 hostname。
                    let snapshot = {
                        let mut c = st.config.lock().unwrap();
                        c.machine_name = info.name.clone();
                        c.avatar = info.avatar.clone();
                        c.clone()
                    };
                    if let Err(e) = web::save_agent_config(&snapshot) {
                        log::warn!("收到 3 SetName 写配置失败（重启会丢新名字）：{e}");
                    }
                    log::info!(
                        "收到 3 SetName（id={} name={}）：改名后重新登录",
                        info.id,
                        info.name
                    );
                    match st.resign_in().await {
                        Ok(id) => log::info!("3 SetName → ReSignIn 成功：machine_id={id}"),
                        Err(e) => log::warn!("3 SetName → ReSignIn 失败：{e}"),
                    }
                });
            }
            SignalEvent::MeshNodes { respond } => {
                // C# `MeshClientMessenger.Nodes`：`connection.Write(serialize(MeshHistory.History))`
                let list = state.mesh_history.lock().unwrap().clone();
                let _ = respond.send(Some(rlinker_core::mesh_signal::mesh_nodes_payload(&list)));
            }
            SignalEvent::ConfigSync { info } => {
                // C# `SyncClientMessenger.Sync/Sync184` → `SyncTreansfer.Sync(info)` → `ISync.SetData`
                // （第 177 步：9 个 `ISync` 全部接上，见 `web::apply_sync_set_data`）
                match web::apply_sync_set_data(&state, &info.name, &info.data).await {
                    Ok(msg) => log::info!("配置同步 ConfigSync：{msg}"),
                    Err(e) => log::warn!("配置同步 ConfigSync（{}）：{e}", info.name),
                }
            }
            SignalEvent::TunnelDirectNotify { id, payload } => {
                // C# `TunnelClientMessenger` 的通知类直连消息（2011 RouteLevel / 2023 UpnpAdd / 2025 UpnpDel）
                let msg = state
                    .tunnel_direct
                    .lock()
                    .unwrap()
                    .notify(id, &payload);
                log::info!("Tunnel 直连通知 {id}：{msg}");
                // C# `TunnelClientMessenger.RouteLevel`（2011）末尾：`tunnelNetworkTransfer.Refresh()`
                if id == rlinker_core::messenger::tunnel_messenger_ids::ROUTE_LEVEL {
                    if let Some(t) = state.get_transfer() {
                        tokio::spawn(async move { t.refresh().await; });
                    }
                }
            }
            SignalEvent::TunnelDirectRequest {
                id,
                payload,
                respond,
            } => {
                // C# `TunnelClientMessenger` 的请求类直连消息（2013/2015/2017/2019/2021/2028）：
                // 2019 UpnpGet 要拿 agent 端口映射状态里的「设备上报映射」，一起传进去
                let reply = {
                    let device = tunnel_direct::from_core_mappings(
                        &state.portmap.lock().unwrap().mappings,
                    );
                    let my_id = state.config.lock().unwrap().machine_id.clone();
                    let mut g = state.tunnel_direct.lock().unwrap();
                    g.request(id, &payload, &my_id, &device)
                };
                match &reply {
                    Some(p) => log::debug!("Tunnel 直连请求 {id} 已应答（{} 字节）", p.len()),
                    None => log::warn!(
                        "Tunnel 直连请求 {id} 无法应答（载荷 {} 字节，回 ERROR）",
                        payload.len()
                    ),
                }
                let _ = respond.send(reply);
            }
            SignalEvent::UpdaterCheck => {
                log::debug!("UpdaterCheck：服务端让本机马上查更新");
                if let Some(t) = state.get_transfer() {
                    state.updater.check(&t.signal);
                }
            }
        }
    }

    Ok(())
}

