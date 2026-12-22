//! rlinker-agent：无头客户端（信令 + 打洞 + 隧道 + 内嵌 Web 配置）。
//!
//! 嵌入式/服务器/桌面共用：连接信令服务、与其他 agent 打洞、建立隧道并回显验证；
//! 同时启动 Web 配置面板（HTTP）供浏览器 / Tauri / 手机端统一配置。

mod web;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::signaling::ServerToClient;
use rlinker_rt::net;
use rlinker_rt::signaling;
use rlinker_rt::stun_client::StunServer;
use rlinker_rt::transfer::Transfer;

use web::{AgentConfig, AppState, ConnInfo};

fn parse_args() -> AgentConfig {
    let mut cfg = AgentConfig {
        machine_id: format!("agent-{:08x}", rand::random::<u32>()),
        server_host: "127.0.0.1".to_string(),
        control_port: 18080,
        beacon_port: 18081,
        web_port: 18090,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--machine-id" => cfg.machine_id = args.next().unwrap_or(cfg.machine_id),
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
            _ => {}
        }
    }
    cfg
}

async fn resolve_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    tokio::net::lookup_host((host, 0)).await.ok()?.next().map(|a| a.ip())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let config = parse_args();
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

    let server_ip = resolve_ip(&config.server_host)
        .await
        .ok_or_else(|| anyhow::anyhow!("无法解析信令服务器地址 {}", config.server_host))?;
    let control_addr = SocketAddr::new(server_ip, config.control_port);

    // 连接信令服务
    let (signal, mut incoming) =
        signaling::connect(control_addr, config.machine_id.clone()).await?;
    log::info!(
        "agent {} connected to signal {} (beacon udp/tcp port {})",
        config.machine_id,
        control_addr,
        config.beacon_port
    );

    // 组建打洞编排器
    let mut transfer = Transfer::new(
        config.machine_id.clone(),
        signal.clone(),
        server_ip,
        config.beacon_port,
        Some(StunServer::new(server_ip.to_string(), config.beacon_port)),
    );
    transfer.local_ip = net::egress_local_ip(control_addr).await;
    if let Some(ip) = transfer.local_ip {
        log::info!("egress local ip: {ip}");
    }

    let state = Arc::new(AppState {
        config: Mutex::new(config.clone()),
        connected: AtomicBool::new(true),
        transfer: Mutex::new(None),
        connections: Mutex::new(Vec::new()),
        token,
    });
    state.set_transfer(transfer.clone());

    // 启动 Web 配置
    {
        let st = state.clone();
        tokio::spawn(async move { web::serve(st).await });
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

    // 主循环：处理服务端推送
    while let Some(msg) = incoming.recv().await {
        match msg {
            ServerToClient::HelloOk => log::info!("信令登录成功"),
            ServerToClient::InfoRequest { from, protocol } => {
                let t = transfer.clone();
                tokio::spawn(async move {
                    t.handle_info_request(&from, protocol).await;
                });
            }
            ServerToClient::InfoReply { .. } => {}
            ServerToClient::Begin { from, info } => {
                let t = transfer.clone();
                let st = state.clone();
                tokio::spawn(async move {
                    log::info!("收到 {from} 的打洞请求(Begin)，开始同时打开");
                    if let Some((conn, rx)) = t.on_begin(*info).await {
                        log::info!(
                            "打洞成功(应答方) 对端={} 远端={} 协议={:?}",
                            conn.remote_machine_id,
                            conn.remote_addr,
                            conn.protocol
                        );
                        let ci = ConnInfo {
                            peer: from.clone(),
                            protocol: format!("{:?}", conn.protocol),
                            remote_addr: conn.remote_addr.to_string(),
                            transport: conn.transport_name.clone(),
                        };
                        st.connections.lock().unwrap().push(ci);
                        web::spawn_echo(conn, rx);
                    } else {
                        log::warn!("打洞失败(应答方) 对端={from}");
                    }
                });
            }
            ServerToClient::Success { from, .. } => log::info!("对端 {from} 打洞成功"),
            ServerToClient::Fail { from, .. } => log::warn!("对端 {from} 打洞失败"),
            ServerToClient::Error { message } => log::error!("服务端错误: {message}"),
        }
    }

    Ok(())
}

