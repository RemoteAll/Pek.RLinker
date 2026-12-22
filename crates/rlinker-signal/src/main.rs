//! rlinker-signal：信令 + 信标服务端。
//!
//! - TCP 控制端口：客户端登录、请求对端端点（Info）、转发打洞信令（Begin/Success/Fail）
//! - UDP/TCP 信标端口：回传客户端的公网 IP:端口（信标协议）；UDP 同端口兼作 STUN Binding 服务端

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rlinker_core::beacon;
use rlinker_core::signaling::{
    decode_control, encode_control, ClientToServer, ServerToClient,
};
use rlinker_core::stun::message::{
    write_binding_success_response, BINDING_REQUEST, MAGIC_COOKIE,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

type Registry = Arc<Mutex<HashMap<String, mpsc::Sender<ServerToClient>>>>;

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

async fn forward(registry: &Registry, to: &str, msg: ServerToClient) {
    let tx = {
        let map = registry.lock().unwrap();
        map.get(to).cloned()
    };
    if let Some(tx) = tx {
        let _ = tx.send(msg).await;
    } else {
        log::warn!("forward to {to} failed: peer not online");
    }
}

async fn handle_msg(
    msg: ClientToServer,
    machine_id: &mut Option<String>,
    tx: &mpsc::Sender<ServerToClient>,
    registry: &Registry,
) {
    match msg {
        ClientToServer::Hello { machine_id: id } => {
            registry.lock().unwrap().insert(id.clone(), tx.clone());
            *machine_id = Some(id);
            let _ = tx.send(ServerToClient::HelloOk).await;
        }
        ClientToServer::GetInfo { to, protocol } => {
            if let Some(from) = machine_id.clone() {
                forward(registry, &to, ServerToClient::InfoRequest { from, protocol }).await;
            }
        }
        ClientToServer::InfoAnswer { to, info } => {
            if let Some(from) = machine_id.clone() {
                forward(
                    registry,
                    &to,
                    ServerToClient::InfoReply {
                        from,
                        info: Some(info),
                    },
                )
                .await;
            }
        }
        ClientToServer::Begin { to, info } => {
            if let Some(from) = machine_id.clone() {
                forward(registry, &to, ServerToClient::Begin { from, info }).await;
            }
        }
        ClientToServer::Success { to, info } => {
            if let Some(from) = machine_id.clone() {
                forward(registry, &to, ServerToClient::Success { from, info }).await;
            }
        }
        ClientToServer::Fail { to, info } => {
            if let Some(from) = machine_id.clone() {
                forward(registry, &to, ServerToClient::Fail { from, info }).await;
            }
        }
    }
}

async fn handle_client(stream: TcpStream, registry: Registry) {
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<ServerToClient>(256);

    // 写任务
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let bytes = encode_control(&msg);
            if wr.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // 读任务
    let mut machine_id: Option<String> = None;
    let mut acc: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let n = match rd.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        acc.extend_from_slice(&tmp[..n]);
        loop {
            match decode_control::<ClientToServer>(&acc) {
                Some((msg, used)) => {
                    acc.drain(..used);
                    handle_msg(msg, &mut machine_id, &tx, &registry).await;
                }
                None => break,
            }
        }
    }
    if let Some(id) = machine_id {
        registry.lock().unwrap().remove(&id);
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let (host, control_port, beacon_port) = parse_args();
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let registry: Registry = Arc::new(Mutex::new(HashMap::new()));

    // 控制端口
    let control_listener = TcpListener::bind((host.as_str(), control_port)).await?;
    log::info!("control TCP listening on {host}:{control_port}");
    let reg = registry.clone();
    tokio::spawn(async move {
        loop {
            match control_listener.accept().await {
                Ok((stream, peer)) => {
                    log::debug!("client connected: {peer}");
                    let reg = reg.clone();
                    tokio::spawn(handle_client(stream, reg));
                }
                Err(_) => continue,
            }
        }
    });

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
