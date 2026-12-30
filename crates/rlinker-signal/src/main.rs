//! rlinker-signal：信令 + 信标服务端。
//!
//! - TCP 控制端口：按首字节 `ResolverType` 分流（见 `control.rs`）——
//!   `1` = messenger（TLS + C# 对齐的登录/打洞信令转发），`2` = 旧中继（自创，待重做）；
//! - UDP/TCP 信标端口：回传客户端的公网 IP:端口（信标协议）；UDP 同端口兼作 STUN Binding 服务端

mod action;
mod config;
mod control;
// 国家过滤的 APNIC 下载/读文件任务（C# `CountryTransfer.Worker`，第 148 步）
mod country;
mod db;
mod lease_store;
mod reverse;
mod reverse_proxy;
mod sign_store;
mod web;
mod white_list;
mod wlist_order;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rlinker_core::beacon;
use rlinker_core::stun::message::{write_binding_success_response, BINDING_REQUEST, MAGIC_COOKIE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use control::{serve, SignalState};

/// 命令行参数覆盖配置文件（先读 `rlinker-signal.config.json`，再命令行覆盖；兼容旧参数名）。
fn apply_cli(cfg: &mut crate::config::SignalConfig) {
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--host" => {
                if let Some(v) = args.next() {
                    cfg.host = v;
                }
            }
            "--control-port" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.control_port = v;
                }
            }
            "--beacon-port" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.beacon_port = v;
                }
            }
            "--relay-port" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.relay_port = v;
                }
            }
            "--reverse-web-port" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.reverse_web_port = v;
                }
            }
            "--update-url" => {
                if let Some(v) = args.next() {
                    cfg.update_url = v;
                }
            }
            "--update-interval" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.update_interval = v;
                }
            }
            "--update-check" => {
                cfg.update_check = args
                    .next()
                    .map(|v| !matches!(v.as_str(), "0" | "false" | "off" | "no"))
                    .unwrap_or(cfg.update_check);
            }
            "--super-key" => {
                if let Some(v) = args.next() {
                    cfg.super_key = v;
                }
            }
            "--super-password" => {
                if let Some(v) = args.next() {
                    cfg.super_password = v;
                }
            }
            "--wlist-type" => {
                if let Some(v) = args.next() {
                    cfg.wlist_type = v;
                }
            }
            "--wlist-value" => {
                if let Some(v) = args.next() {
                    cfg.wlist_value = v;
                }
            }
            "--db" => {
                if let Some(v) = args.next() {
                    cfg.db = v;
                }
            }
            // 兼容第 66 步的旧参数名（与 `--db` 同一个值）
            "--wlist-db" => {
                if let Some(v) = args.next() {
                    cfg.db = v;
                }
            }
            "--sign-clean-days" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.sign_clean_days = v;
                }
            }
            // 服务端管理面板（同 agent 面板口径）
            "--web-port" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.web_port = v;
                }
            }
            "--web-tls" => cfg.web_tls = true,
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
            "--web-user" => {
                if let Some(v) = args.next() {
                    cfg.web_user = v;
                }
            }
            "--web-password" => {
                if let Some(v) = args.next() {
                    cfg.web_password = v;
                }
            }
            _ => {}
        }
    }
}

/// 信标 + STUN 服务端（UDP）。
async fn run_beacon_udp(addr: SocketAddr) -> std::io::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    log::info!("beacon/STUN UDP listening on {addr}");
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let data = &buf[..n];
        // STUN Binding 请求？
        if n >= 20
            && u16::from_be_bytes([data[0], data[1]]) == BINDING_REQUEST
            && u32::from_be_bytes([data[4], data[5], data[6], data[7]]) == MAGIC_COOKIE
        {
            let mut tid = [0u8; 12];
            tid.copy_from_slice(&data[8..20]);
            let resp = write_binding_success_response(&tid, from, None, None, None, None);
            let _ = sock.send_to(&resp, from).await;
            continue;
        }
        // 信标：回传观测到的源端点
        let resp = beacon::encode_response(from);
        let _ = sock.send_to(&resp, from).await;
    }
}

/// 信标服务端（TCP）。
async fn run_beacon_tcp(addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    log::info!("beacon TCP listening on {addr}");
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            // 读客户端探测包（忽略内容）
            let _ = stream.read(&mut buf).await;
            let resp = beacon::encode_response(peer);
            let _ = stream.write_all(&resp).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// 星尘（Pek.RAgent）子服务注册 CLI：`-RegisterAgent <StarAgent.config>` /
/// `-UnregisterAgent <StarAgent.config>`（可带 `-AgentName <名>`）。
///
/// 复用公共库 `dhrust::staragent`（固定 `Mode=11` 影子模式 + `ReloadOnChange`：
/// 升级 = 直接覆盖实际目录的 exe，星尘自动重建影子副本并重启，无需停服）。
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
        "RLinkerSignal",
        // 星尘把 `Environments="RLINKER_SIGNAL_BASE=<部署根>"` 写进条目：影子目录下运行时
        // 配置/日志/证书/会话/db 依旧落真实部署根（`dhrust::io::app_base_dir`）。
        Some("RLINKER_SIGNAL_BASE"),
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 日志：走项目自己的 `dhrust::logs`（控制台 + `Log/` 按天文件，`log` 门面桥接；级别 `RUST_LOG`，默认 Info）
    // —— 与其它 Rust 项目同一套（2026-12-04 规范）；不再用 env_logger，也不照 C# `LoggerHelper` 的级别处理。
    let log_base = web::base_dir();
    dhrust::logs::bridge::init(log_base.join("Log"), true, dhrust::logs::level_from_env());
    // 升级交接的「重启助手」（`dhrust::upgrade::handoff` 在 Windows 拉起）：
    // `--restart-helper <旧PID> [原参数…]` → 等旧进程退出后以原参数拉起新版本并退出。必须先于一切业务处理。
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(job) = dhrust::upgrade::helper_job(&raw_args) {
        let exe = std::env::current_exe()
            .unwrap_or_else(|_| std::path::PathBuf::from("rlinker-signal.exe"));
        dhrust::upgrade::run_helper(&job, &exe, std::time::Duration::from_secs(60));
    }
    // 升级前「影子自检」（`dhrust::upgrade::apply` 从暂存位置拉起）：只确认能启动，不碰业务/端口。
    if raw_args
        .iter()
        .any(|a| a == rlinker_rt::self_upgrade::SELFTEST_FLAG)
    {
        println!("rlinker-signal {} selftest ok", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    // 星尘（Pek.RAgent）子服务注册：`-RegisterAgent <StarAgent.config>` / `-UnregisterAgent ...`
    // （可带 `-AgentName <名>`）→ 注册/注销后直接退出，不进正常业务
    if let Some(code) = staragent_cli() {
        std::process::exit(code);
    }
    // C# `Program.Main` 一上来 `SetCurrentDirectory(AppContext.BaseDirectory)`：相对路径
    // 统一锚在**部署根**（影子目录模式下也是真实部署根，`dhrust::io::app_base_dir`）。
    let _ = std::env::set_current_dir(web::base_dir());
    // 自升级（不依赖星尘）：把新版程序丢进 `{部署根}/Upgrade/` 即自动自检→替换→重启
    {
        let bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "rlinker-signal.exe".to_string());
        rlinker_rt::self_upgrade::spawn_watch(
            web::base_dir(),
            bin,
            "RLINKER_SIGNAL_BASE",
            raw_args.clone(),
        );
    }
    // 配置：`rlinker-signal.config.json`（exe 同目录，自生成/自愈）→ 命令行覆盖 → 环境变量覆盖（兼容旧用法）
    let mut cfg = config::load_or_init();
    apply_cli(&mut cfg);
    {
        // C# `SignInConfigServerInfo.Enabled` / `.Anonymous`（默认都 true，同 `Config.cs:62-63`）；
        // 旧的环境变量开关继续生效（`RLINKER_SIGNIN_ENABLED=0` / `RLINKER_SIGNIN_ANONYMOUS=0`）
        let env_bool = |k: &str, d: bool| -> bool {
            std::env::var(k)
                .map(|v| {
                    !matches!(
                        v.to_ascii_lowercase().as_str(),
                        "0" | "false" | "off" | "no"
                    )
                })
                .unwrap_or(d)
        };
        cfg.sign_in_enabled = env_bool("RLINKER_SIGNIN_ENABLED", cfg.sign_in_enabled);
        cfg.sign_in_anonymous = env_bool("RLINKER_SIGNIN_ANONYMOUS", cfg.sign_in_anonymous);
        if let Ok(v) = std::env::var("RLINKER_FLOW_REPORT") {
            cfg.flow_report = v;
        }
    }
    let host = cfg.host.clone();
    let control_port = cfg.control_port;
    let beacon_port = cfg.beacon_port;
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    // 控制端口：TLS 证书进程启动时自签生成（对齐 C# `MessengerResolver`，两边都不校链）
    let acceptor = rlinker_rt::tls::acceptor()?;
    // C# `DateTime.Now` 口径：`FlowInfo.Start/Now` 用 Local kind（本地墙钟 ticks）
    rlinker_core::flow_signal::set_local_tz_offset(rlinker_rt::tz::local_tz_offset_seconds());
    let state = SignalState::new();
    state.set_super(&cfg.super_key, &cfg.super_password);
    state.set_sign_in_flags(cfg.sign_in_enabled, cfg.sign_in_anonymous);
    // 中继节点身份/主密钥（C# `RelayServerConfigInfo.{NodeId,Name,MasterKey}`）：
    // 持久化在配置里，重启后 shareKey 不变（之前每次启动随机 → 主控/客户端导入的 key 一重启就失效）
    state.set_relay_identity(&cfg.relay_node_id, &cfg.relay_name, &cfg.relay_master_key);
    // 第 154 步：C# `RelayServerNodeInfo` 其余属性（Protocol/Connections/Bandwidth/DataEachMonth/DataRemain/Url/Logo）
    state.set_relay_node_config(crate::config::relay_node_cfg_of(&cfg));
    // C# `ConfigServerInfo.Hosts`（`17 Exp` 下发给客户端的备用信令地址）
    state.set_hosts(cfg.hosts.clone());
    // 国家过滤（第 148 步；C# `IListenStore.GeoRegistry`）
    state.set_geo_registry(cfg.geo_registry.clone());
    // 第 170 步：C# `ActionServerStore.SignInActionUrl`（登录动作验证地址；空 = 不验证）
    state.set_action_signin_url(cfg.action_signin_url.clone());
    // 第 171 步：中继 / 穿透动作验证地址（`RelayActionUrl` / `ReverseActionUrl`；空 = 不验证）
    state.set_action_relay_url(cfg.action_relay_url.clone());
    state.set_action_reverse_url(cfg.action_reverse_url.clone());
    state.set_white_list_config(&cfg.wlist_type, &cfg.wlist_value);
    // SQLite 持久化（C# 用一个 LiteDB `configs/db.db`；这里一个 SQLite 文件，走 Pek.RCode）。
    // 空串 → 用默认路径 `signal.db`；**相对路径一律相对于部署根**（影子目录安全）。
    let db = {
        let s = cfg.db.trim();
        let p = std::path::PathBuf::from(if s.is_empty() { "signal.db" } else { s });
        let p = if p.is_absolute() { p } else { web::base_dir().join(p) };
        p.to_string_lossy().to_string()
    };
    state.open_white_list_db(&db);
    state.open_sign_db(&db);
    // 第 199 步：每分组网段也落盘（否则服务端重启后网段丢了，客户端会回推默认 10.18.18.1/24 → 「改过的网段重启又还原」）
    state.open_lease_db(&db);
    state.set_sign_clean_days(cfg.sign_clean_days);
    let control_listener = TcpListener::bind((host.as_str(), control_port)).await?;
    log::info!("control TCP listening on {host}:{control_port}（ResolverType 分流：1=messenger(TLS)）");
    tokio::spawn(serve(control_listener, acceptor, state.clone()));

    // 服务端管理面板（对齐 agent 面板范式：`PanelSession` 登录会话 + `panel_cert` 自签证书；
    // 默认 61805，同端口 HTTP/HTTPS；配置全落 `rlinker-signal.config.json`）
    let web_state: std::sync::Arc<web::WebState>;
    {
        let token = std::env::var("RLINKER_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        let token = if token.is_empty() {
            format!("{:016x}", rand::random::<u64>())
        } else {
            token
        };
        let panel_user = if cfg.web_user.trim().is_empty() {
            "admin".to_string()
        } else {
            cfg.web_user.trim().to_string()
        };
        let panel_pwd = cfg.web_password.trim().to_string();
        let session = dhrust::net::panel::PanelSession::new(
            panel_user.clone(),
            panel_pwd.clone(),
            dhrust::net::panel_auth::AuthLevel::Full,
            0,
        )
        .with_session_file(web::base_dir().join("Config").join("server-panel-sessions.json"));
        session.restore_sessions();
        if session.uses_default_password() {
            log::warn!("服务端面板仍是默认弱口令（{panel_user}），请尽快修改 web_password");
        }
        log::info!(
            "服务端面板已启用：http(s)://0.0.0.0:{}  账号 {}（口令见 {} 的 web_password）程序令牌 {}",
            cfg.web_port,
            panel_user,
            config::config_path().display(),
            token
        );
        log::info!(
            "端口提示：服务端对外必开 TCP {} / UDP+TCP {}；面板 {} 仅远程访问时才需开放（本机 127.0.0.1 不用）；客户端无需手开端口",
            cfg.control_port,
            cfg.beacon_port,
            cfg.web_port
        );
        if cfg.super_key == "snltty" && cfg.super_password == "snltty" {
            log::warn!("安全提示：super_key/super_password 仍是默认 snltty/snltty，公网部署请到服务端面板「配置」页修改");
        }
        if cfg.sign_in_anonymous {
            log::warn!("安全提示：当前允许匿名登录（sign_in_anonymous=true），任何人都可登录本服务端；可在面板「配置」页关闭");
        }
        let ws = std::sync::Arc::new(web::WebState {
            cfg: std::sync::Mutex::new(cfg.clone()),
            state: state.clone(),
            panel: std::sync::Arc::new(session),
            token,
            web_tls_active: std::sync::atomic::AtomicBool::new(false),
        });
        web_state = ws.clone();
        tokio::spawn(web::serve(ws));
    }

    // 第 172 步：中继节点流量结算（C# `NodeTransfer.TrafficTask`，3s 一轮：扣 DataRemain / 跨月重置 / 落盘）
    control::spawn_relay_traffic_task(state.clone(), web_state.clone());

    // 主控→节点拨号（C# `NodeReportTransfer.SignInTask`，10s 一轮）+ 节点上报（C# `ReportTask`，5s 一轮）
    control::spawn_node_dialer(state.clone());
    // 登录记录清理（C# `SignInServerCaching.ClearTask`，5 分钟一轮）
    control::spawn_sign_clean_task(state.clone());
    // 国家过滤（C# `CountryTransfer.Worker`：3s 一轮，仅元数据检查 + 必要时下载/读文件，第 148 步）
    country::spawn_country_task(state.clone());
    control::spawn_report_task(state.clone());
    // flow 统计（C# `FlowRelay`/`FlowReverse` 的 Diff 定时器 + `FlowResolver` 5s 汇总）+ 控制端口 UDP 的 FlowReport 接收
    control::spawn_flow_task(state.clone());
    control::spawn_flow_report_listener(state.clone(), host.clone(), control_port);
    // C# `FlowResolver.OnlineTask` 的上报半（配置 `flow_report`，**默认 `off` 关**；填 `ip:port` 自行开启）
    let flow_report_target = cfg.flow_report.clone();
    if !flow_report_target.is_empty() && flow_report_target != "off" {
        control::spawn_flow_report_task(state.clone(), flow_report_target.clone());
    }
    // Reverse 模块同一套任务（C# 是第二个 `NodeReportTransfer` 实例：2336 SignIn / 2337 Report）
    // Updater（C# `UpdaterServerTransfer.CheckTask`：`CheckUpdate` 时每 `UpdateIntervalSeconds` 秒查一次版本）
    state.set_updater_config(rlinker_rt::updater::UpdaterConfig {
        update_url: cfg.update_url.clone(),
        interval_seconds: cfg.update_interval,
        check_update: cfg.update_check,
    });
    state.spawn_updater_check_task();
    state.set_reverse_host(&format!("{host}:{control_port}"));
    control::spawn_reverse_node_dialer(state.clone());
    control::spawn_reverse_report_task(state.clone());
    state.spawn_reverse_udp_cleanup();
    state.spawn_reverse_traffic_task();
    // Reverse HTTP Host 路由（C# `UseReverseServer`：`Config.WebPort > 0` → `ReverseProxy.StartHttp(WebPort, 3)`）
    if cfg.reverse_web_port > 0 {
        let rw = cfg.reverse_web_port;
        match state.start_reverse_http(rw).await {
            Ok(()) => log::debug!("start web forward in {rw}"),
            Err(e) => log::warn!("start web forward in {rw} 失败: {e}"),
        }
    }

    // 中继节点（C# `RelayServerResolver`，`ResolverType.Relay = 2`）：
    // **控制端口**本来就会按首字节 2 分流当节点（`control.rs` 的 `RESOLVER_TYPE_RELAY` 分支），
    // `--relay-port` 只是额外的「只接 relay」监听（默认 0 = 不额外开）。
    // 本机节点必须**无条件**登记进中继主控的节点表（C# 启动即 `BuildShareKey` 把本机节点入表）：
    // 第 184 步修 —— 原先只在 `--relay-port != 0` 时才 `set_relay_host`，而默认 `relay_port = 0`
    // → 节点表恒空 → `2103 Ask` 的 `GetNodes` 回空 → 客户端日志「中继 Ask 被拒或主控无节点」
    // （默认配置下「打洞失败自动走中继」整个不可用）。只能放在 `set_relay_identity` 之后：
    // `apply_host` 要拿 node_id/name/master_key 算 shareKey。
    state.set_relay_host(&format!("{host}:{control_port}"));
    if cfg.relay_port != 0 {
        let rp = cfg.relay_port;
        match TcpListener::bind((host.as_str(), rp)).await {
            Ok(l) => {
                log::info!("relay node TCP listening on {host}:{rp}（ResolverType.Relay = 2）");
                tokio::spawn(state.relay_node().serve(l));
            }
            Err(e) => log::error!("中继节点端口 {host}:{rp} 监听失败: {e}"),
        }
    }

    // 信标 UDP（含 STUN）
    let udp_addr = SocketAddr::new(ip, beacon_port);
    tokio::spawn(async move {
        if let Err(e) = run_beacon_udp(udp_addr).await {
            log::error!("beacon udp failed: {e}");
        }
    });
    // 信标 TCP
    tokio::spawn(async move {
        if let Err(e) = run_beacon_tcp(udp_addr).await {
            log::error!("beacon tcp failed: {e}");
        }
    });

    tokio::signal::ctrl_c().await.ok();
    log::info!("shutting down");
    Ok(())
}
