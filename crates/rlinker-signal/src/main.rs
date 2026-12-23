//! rlinker-signal：信令 + 信标服务端。
//!
//! - TCP 控制端口：按首字节 `ResolverType` 分流（见 `control.rs`）——
//!   `1` = messenger（TLS + C# 对齐的登录/打洞信令转发），`2` = 旧中继（自创，待重做）；
//! - UDP/TCP 信标端口：回传客户端的公网 IP:端口（信标协议）；UDP 同端口兼作 STUN Binding 服务端

mod control;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rlinker_core::beacon;
use rlinker_core::stun::message::{write_binding_success_response, BINDING_REQUEST, MAGIC_COOKIE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use control::{serve, SignalState};

fn parse_args() -> (String, u16, u16) {
    let mut host = "0.0.0.0".to_string();
    let mut control_port = 18080u16;
    let mut beacon_port = 18081u16;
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
            _ => {}
        }
    }
    (host, control_port, beacon_port)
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let (host, control_port, beacon_port) = parse_args();
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    // 控制端口：TLS 证书进程启动时自签生成（对齐 C# `MessengerResolver`，两边都不校链）
    let acceptor = rlinker_rt::tls::acceptor()?;
    let state = SignalState::new();
    let control_listener = TcpListener::bind((host.as_str(), control_port)).await?;
    log::info!("control TCP listening on {host}:{control_port}（ResolverType 分流：1=messenger(TLS) 2=旧中继）");
    tokio::spawn(serve(control_listener, acceptor, state));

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
