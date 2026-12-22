//! rlinker-signal：信令 + 信标服务端。
//!
//! - TCP 控制端口：客户端登录、请求对端端点（Info）、转发打洞信令（Begin/Success/Fail）
//! - UDP/TCP 信标端口：回传客户端的公网 IP:端口（信标协议）；UDP 同端口兼作 STUN Binding 服务端

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use rlinker_core::beacon;
use rlinker_core::signaling::{
    decode_relay_data, encode_control, next_frame, ClientToServer, ServerToClient,
};
use rlinker_core::stun::message::{
    write_binding_success_response, BINDING_REQUEST, MAGIC_COOKIE,
};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

type Registry = Arc<Mutex<HashMap<String, mpsc::Sender<Out>>>>;
type Relays = Arc<Mutex<HashMap<u64, RelaySession>>>;

/// 服务端写任务的输出：控制消息（JSON 帧）或中继数据原始帧（已含长度前缀）。
pub enum Out {
    Control(ServerToClient),
    Raw(Vec<u8>),
}

struct RelaySession {
    a_id: String,
    b_id: String,
    a_tx: mpsc::Sender<Out>,
    b_tx: mpsc::Sender<Out>,
}

/// 中继会话 ID 生成器（进程内单调递增，从 1 开始）。
static RELAY_SEQ: AtomicU64 = AtomicU64::new(1);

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
        let _ = tx.send(Out::Control(msg)).await;
    } else {
        log::warn!("forward to {to} failed: peer not online");
    }
}

async fn handle_msg(
    msg: ClientToServer,
    machine_id: &mut Option<String>,
    tx: &mpsc::Sender<Out>,
    registry: &Registry,
    relays: &Relays,
) {
    match msg {
        ClientToServer::Hello { machine_id: id } => {
            registry.lock().unwrap().insert(id.clone(), tx.clone());
            *machine_id = Some(id);
            let _ = tx.send(Out::Control(ServerToClient::HelloOk)).await;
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
        ClientToServer::RelayOpen { to, transaction_id } => {
            let Some(from) = machine_id.clone() else {
                log::warn!("relay open 未登录，已忽略");
                return;
            };
            let to_tx = {
                let map = registry.lock().unwrap();
                map.get(&to).cloned()
            };
            let Some(to_tx) = to_tx else {
                let _ = tx
                    .send(Out::Control(ServerToClient::Error {
                        message: format!("中继建立失败：对端 {to} 不在线（发起方 {from}）"),
                    }))
                    .await;
                return;
            };
            let relay_id = loop {
                let id = RELAY_SEQ.fetch_add(1, Ordering::Relaxed);
                if id != 0 && !relays.lock().unwrap().contains_key(&id) {
                    break id;
                }
            };
            relays.lock().unwrap().insert(
                relay_id,
                RelaySession {
                    a_id: from.clone(),
                    b_id: to.clone(),
                    a_tx: tx.clone(),
                    b_tx: to_tx.clone(),
                },
            );
            log::info!("relay open relay_id={relay_id} {from} <-> {to} transaction={transaction_id}");
            let _ = tx
                .send(Out::Control(ServerToClient::RelayReady {
                    relay_id,
                    peer: to.clone(),
                    transaction_id: transaction_id.clone(),
                }))
                .await;
            let _ = to_tx
                .send(Out::Control(ServerToClient::RelayOffer {
                    from: from.clone(),
                    relay_id,
                    transaction_id,
                }))
                .await;
        }
        ClientToServer::RelayClose { relay_id } => {
            let Some(from) = machine_id.clone() else {
                return;
            };
            let removed = relays.lock().unwrap().remove(&relay_id);
            if let Some(s) = removed {
                let peer_tx = if s.a_id == from {
                    Some(s.b_tx)
                } else if s.b_id == from {
                    Some(s.a_tx)
                } else {
                    None
                };
                if let Some(ptx) = peer_tx {
                    let _ = ptx
                        .send(Out::Control(ServerToClient::RelayClosed { relay_id }))
                        .await;
                }
                log::info!("relay close relay_id={relay_id} by {from}");
            }
        }
    }
}

async fn handle_client(stream: TcpStream, registry: Registry, relays: Relays) {
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Out>(1024);

    // 写任务
    tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let ok = match out {
                Out::Control(msg) => {
                    let bytes = encode_control(&msg);
                    wr.write_all(&bytes).await.is_ok()
                }
                Out::Raw(bytes) => wr.write_all(&bytes).await.is_ok(),
            };
            if !ok {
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
            let Some((body, used)) = next_frame(&acc) else {
                break;
            };
            let body = body.to_vec();
            acc.drain(..used);
            if body.first() == Some(&b'{') {
                match serde_json::from_slice::<ClientToServer>(&body) {
                    Ok(msg) => handle_msg(msg, &mut machine_id, &tx, &registry, &relays).await,
                    Err(e) => {
                        log::warn!("控制帧 JSON 解析失败（{} 字节）: {e}", body.len())
                    }
                }
            } else if let Some((relay_id, data)) = decode_relay_data(&body) {
                let peer = {
                    let map = relays.lock().unwrap();
                    map.get(&relay_id).and_then(|s| match machine_id.as_deref() {
                        Some(id) if id == s.a_id => Some(s.b_tx.clone()),
                        Some(id) if id == s.b_id => Some(s.a_tx.clone()),
                        _ => None,
                    })
                };
                match peer {
                    Some(ptx) => {
                        // 原样转发中继数据帧（重建长度前缀帧）
                        let body_len = 1 + 8 + data.len();
                        let mut frame = Vec::with_capacity(4 + body_len);
                        frame.extend_from_slice(&(body_len as u32).to_le_bytes());
                        frame.extend_from_slice(&body);
                        if ptx.send(Out::Raw(frame)).await.is_err() {
                            log::warn!(
                                "relay_id={relay_id} 转发失败（对端写通道已关闭，{} 字节）",
                                data.len()
                            );
                        }
                    }
                    None => log::debug!(
                        "relay_id={relay_id} 无会话或本方未绑定，丢弃 {} 字节",
                        data.len()
                    ),
                }
            } else {
                log::debug!(
                    "未知控制帧首字节 {:?}，忽略（{} 字节）",
                    body.first(),
                    body.len()
                );
            }
        }
    }
    // 清理：移除注册与中继会话，通知对端
    if let Some(id) = machine_id {
        registry.lock().unwrap().remove(&id);
        let removed: Vec<(u64, mpsc::Sender<Out>)> = {
            let mut map = relays.lock().unwrap();
            let ids: Vec<u64> = map
                .iter()
                .filter(|(_, s)| s.a_id == id || s.b_id == id)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter()
                .filter_map(|rid| {
                    map.remove(&rid).map(|s| {
                        let peer = if s.a_id == id { s.b_tx } else { s.a_tx };
                        (rid, peer)
                    })
                })
                .collect()
        };
        for (rid, ptx) in removed {
            let _ = ptx
                .send(Out::Control(ServerToClient::RelayClosed { relay_id: rid }))
                .await;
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let (host, control_port, beacon_port) = parse_args();
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

    let registry: Registry = Arc::new(Mutex::new(HashMap::new()));
    let relays: Relays = Arc::new(Mutex::new(HashMap::new()));

    // 控制端口
    let control_listener = TcpListener::bind((host.as_str(), control_port)).await?;
    log::info!("control TCP listening on {host}:{control_port}");
    let reg = registry.clone();
    let rel = relays.clone();
    tokio::spawn(async move {
        loop {
            match control_listener.accept().await {
                Ok((stream, peer)) => {
                    log::debug!("client connected: {peer}");
                    let reg = reg.clone();
                    let rel = rel.clone();
                    tokio::spawn(handle_client(stream, reg, rel));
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
