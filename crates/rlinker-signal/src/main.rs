//! rlinker-signal：信令 + 信标服务端。
//!
//! - TCP 控制端口：按首字节 `ResolverType` 分流（见 `control.rs`）——
//!   `1` = messenger（TLS + C# 对齐的登录/打洞信令转发），`2` = 旧中继（自创，待重做）；
//! - UDP/TCP 信标端口：回传客户端的公网 IP:端口（信标协议）；UDP 同端口兼作 STUN Binding 服务端

mod control;
mod db;
mod reverse;
mod reverse_proxy;
mod sign_store;
mod white_list;
mod wlist_order;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rlinker_core::beacon;
use rlinker_core::stun::message::{write_binding_success_response, BINDING_REQUEST, MAGIC_COOKIE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use control::{serve, SignalState};

struct Args {
    host: String,
    control_port: u16,
    beacon_port: u16,
    relay_port: u16,
    reverse_web_port: u16,
    update_url: String,
    update_interval: u64,
    update_check: bool,
    super_key: String,
    super_password: String,
    wlist_type: String,
    wlist_value: String,
    /// SQLite 文件（C# 用一个 LiteDB `configs/db.db` 存 `signs` / `whiteList` 等表；
    /// 空串 = 用默认路径 `signal.db`）
    db: String,
    /// C# `SignInConfigServerInfo.CleanDays`（默认 7 天）
    sign_clean_days: i32,
}

fn parse_args() -> Args {
    let mut host = "0.0.0.0".to_string();
    let mut control_port = 61802u16;
    let mut beacon_port = 61803u16;
    // 中继节点端口（C# 中继节点默认 1802）；0 = 不启用
    let mut relay_port = 0u16;
    // Reverse HTTP Host 路由端口（C# `ReverseServerNodeInfo.WebPort`）；0 = 不启用
    let mut reverse_web_port = 0u16;
    // C# `ConfigCommonInfo`：Updater 的更新源 / 检查间隔 / 是否自动检查
    let mut update_url = rlinker_rt::updater::DEFAULT_UPDATE_URL.to_string();
    let mut update_interval = rlinker_rt::updater::DEFAULT_UPDATE_INTERVAL_SECONDS;
    let mut update_check = true;
    // C# `SignInConfigServerInfo.SuperKey/SuperPassword`（DEBUG 默认 `Helper.GlobalString` = "snltty"）
    let mut super_key = "snltty".to_string();
    let mut super_password = "snltty".to_string();
    // C# `server.json` 的 `WhiteList{Type,Value}`（`3704 Status` 的 Type / Enabled、`3705 AddOrder` 用）
    let mut wlist_type = "ifdian".to_string();
    let mut wlist_value = String::new();
    let mut db = "signal.db".to_string();
    // C# `SignInConfigServerInfo.CleanDays` = 7
    let mut sign_clean_days: i32 = crate::sign_store::DEFAULT_CLEAN_DAYS;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--host" => host = args.next().unwrap_or(host),
            "--control-port" => {
                control_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(control_port)
            }
            "--beacon-port" => {
                beacon_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(beacon_port)
            }
            "--relay-port" => {
                relay_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(relay_port)
            }
            "--reverse-web-port" => {
                reverse_web_port = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(reverse_web_port)
            }
            "--update-url" => update_url = args.next().unwrap_or(update_url),
            "--update-interval" => {
                update_interval = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(update_interval)
            }
            "--update-check" => {
                update_check = args
                    .next()
                    .map(|v| !matches!(v.as_str(), "0" | "false" | "off" | "no"))
                    .unwrap_or(update_check)
            }
            "--super-key" => super_key = args.next().unwrap_or(super_key),
            "--super-password" => super_password = args.next().unwrap_or(super_password),
            "--wlist-type" => wlist_type = args.next().unwrap_or(wlist_type),
            "--wlist-value" => wlist_value = args.next().unwrap_or(wlist_value),
            "--db" => db = args.next().unwrap_or(db),
            // 兼容第 66 步的旧参数名（与 `--db` 同一个值）
            "--wlist-db" => db = args.next().unwrap_or(db),
            "--sign-clean-days" => {
                sign_clean_days = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(sign_clean_days)
            }
            _ => {}
        }
    }
    Args {
        host,
        control_port,
        beacon_port,
        relay_port,
        reverse_web_port,
        update_url,
        update_interval,
        update_check,
        super_key,
        super_password,
        wlist_type,
        wlist_value,
        db,
        sign_clean_days,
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
        None,
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 日志：走项目自己的 `dhrust::logs`（控制台 + `Log/` 按天文件，`log` 门面桥接；级别 `RUST_LOG`，默认 Info）
    // —— 与其它 Rust 项目同一套（2026-12-04 规范）；不再用 env_logger，也不照 C# `LoggerHelper` 的级别处理。
    let log_base = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    dhrust::logs::bridge::init(log_base.join("Log"), true, dhrust::logs::level_from_env());
    // 星尘（Pek.RAgent）子服务注册：`-RegisterAgent <StarAgent.config>` / `-UnregisterAgent ...`
    // （可带 `-AgentName <名>`）→ 注册/注销后直接退出，不进正常业务
    if let Some(code) = staragent_cli() {
        std::process::exit(code);
    }
    let Args {
        host,
        control_port,
        beacon_port,
        relay_port,
        reverse_web_port,
        update_url,
        update_interval,
        update_check,
        super_key,
        super_password,
        wlist_type,
        wlist_value,
        db,
        sign_clean_days,
    } = parse_args();
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    // 控制端口：TLS 证书进程启动时自签生成（对齐 C# `MessengerResolver`，两边都不校链）
    let acceptor = rlinker_rt::tls::acceptor()?;
    // C# `DateTime.Now` 口径：`FlowInfo.Start/Now` 用 Local kind（本地墙钟 ticks）
    rlinker_core::flow_signal::set_local_tz_offset(rlinker_rt::tz::local_tz_offset_seconds());
    let state = SignalState::new();
    state.set_super(&super_key, &super_password);
    // C# `SignInConfigServerInfo.Enabled` / `.Anonymous`（默认都 true，同 `Config.cs:62-63`）；
    // 用环境变量开关：`RLINKER_SIGNIN_ENABLED=0` / `RLINKER_SIGNIN_ANONYMOUS=0`
    {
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
        state.set_sign_in_flags(
            env_bool("RLINKER_SIGNIN_ENABLED", true),
            env_bool("RLINKER_SIGNIN_ANONYMOUS", true),
        );
    }
    state.set_white_list_config(&wlist_type, &wlist_value);
    // SQLite 持久化（C# 用一个 LiteDB `configs/db.db`；这里一个 SQLite 文件，走 Pek.RCode）。
    // 没传 `--db` 或传空串 → 用默认路径 `signal.db`（不提供「关闭持久化」开关）
    let db = if db.trim().is_empty() {
        "signal.db".to_string()
    } else {
        db
    };
    state.open_white_list_db(&db);
    state.open_sign_db(&db);
    state.set_sign_clean_days(sign_clean_days);
    let control_listener = TcpListener::bind((host.as_str(), control_port)).await?;
    log::info!("control TCP listening on {host}:{control_port}（ResolverType 分流：1=messenger(TLS)）");
    tokio::spawn(serve(control_listener, acceptor, state.clone()));

    // 主控→节点拨号（C# `NodeReportTransfer.SignInTask`，10s 一轮）+ 节点上报（C# `ReportTask`，5s 一轮）
    control::spawn_node_dialer(state.clone());
    // 登录记录清理（C# `SignInServerCaching.ClearTask`，5 分钟一轮）
    control::spawn_sign_clean_task(state.clone());
    control::spawn_report_task(state.clone());
    // flow 统计（C# `FlowRelay`/`FlowReverse` 的 Diff 定时器 + `FlowResolver` 5s 汇总）+ 控制端口 UDP 的 FlowReport 接收
    control::spawn_flow_task(state.clone());
    control::spawn_flow_report_listener(state.clone(), host.clone(), control_port);
    // C# `FlowResolver.OnlineTask` 的上报半（默认 `linker.snltty.com:1802`；`RLINKER_FLOW_REPORT=off` 关）
    let flow_report_target =
        std::env::var("RLINKER_FLOW_REPORT").unwrap_or_else(|_| "linker.snltty.com:1802".to_string());
    if !flow_report_target.is_empty() && flow_report_target != "off" {
        control::spawn_flow_report_task(state.clone(), flow_report_target.clone());
    }
    // Reverse 模块同一套任务（C# 是第二个 `NodeReportTransfer` 实例：2336 SignIn / 2337 Report）
    // Updater（C# `UpdaterServerTransfer.CheckTask`：`CheckUpdate` 时每 `UpdateIntervalSeconds` 秒查一次版本）
    state.set_updater_config(rlinker_rt::updater::UpdaterConfig {
        update_url,
        interval_seconds: update_interval,
        check_update: update_check,
    });
    state.spawn_updater_check_task();
    state.set_reverse_host(&format!("{host}:{control_port}"));
    control::spawn_reverse_node_dialer(state.clone());
    control::spawn_reverse_report_task(state.clone());
    state.spawn_reverse_udp_cleanup();
    state.spawn_reverse_traffic_task();
    // Reverse HTTP Host 路由（C# `UseReverseServer`：`Config.WebPort > 0` → `ReverseProxy.StartHttp(WebPort, 3)`）
    if reverse_web_port > 0 {
        match state.start_reverse_http(reverse_web_port).await {
            Ok(()) => log::debug!("start web forward in {reverse_web_port}"),
            Err(e) => log::warn!("start web forward in {reverse_web_port} 失败: {e}"),
        }
    }

    // 中继节点（C# `RelayServerResolver`，`ResolverType.Relay = 2`）：`--relay-port` 非 0 才启用。
    // 许可表先放进程内（C# 是主控 `AddRelay` 下发 + 节点 `2112 GetCache` 拉）；主控 2103/2105 待下一步接。
    if relay_port != 0 {
        match TcpListener::bind((host.as_str(), relay_port)).await {
            Ok(l) => {
                log::info!("relay node TCP listening on {host}:{relay_port}（ResolverType.Relay = 2）");
                // 节点对外 `Host` 用**控制端口**：C# 一个 `ServicePort` 全角色（control 端口按首字节
                // 1/2/9 分流：messenger / relay / node-connection），主控拨节点（首字节 9）与客户端走中继
                // （首字节 2）都打这个端口；`--relay-port` 只是额外的只接 relay 的监听
                state.set_relay_host(&format!("{host}:{control_port}"));
                tokio::spawn(state.relay_node().serve(l));
            }
            Err(e) => log::error!("中继节点端口 {host}:{relay_port} 监听失败: {e}"),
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
