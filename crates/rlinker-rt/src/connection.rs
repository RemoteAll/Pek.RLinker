//! 隧道连接数据面（对齐 linker `TunnelConnectionUdp` / `TunnelConnectionTcp`）。
//!
//! - UDP 线格式：未加密 `[flag][rsv][data]`；加密 `[nonce:12][ct][tag:16]`
//!   （其中 ct = AESGCM(flag||rsv||data)）。
//! - TCP 线格式：`[len:2 LE][body]`，`body` 同上（明文为 `[flag][rsv][data]`，密文为加密整体）。
//! - 心跳：空闲 ≥3s 发 PING，对端回 PONG；收到 FIN 关闭。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::crypto::{SymmetricGcm, NONCE_SIZE};
use rlinker_core::model::TunnelProtocolType;
use rlinker_core::packet::*;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// 连接句柄（可克隆，用于发送）。
#[derive(Clone)]
pub struct TunnelConn {
    pub protocol: TunnelProtocolType,
    pub remote_addr: SocketAddr,
    pub remote_machine_id: String,
    pub transaction_id: String,
    pub transport_name: String,
    pub ssl: bool,
    tx: mpsc::Sender<Wire>,
    closed: Arc<AtomicBool>,
}

#[derive(Clone)]
enum Wire {
    /// 应用数据（DATA 帧）
    Data(Vec<u8>),
    /// 控制帧：flag + payload
    Ctrl(u8, Vec<u8>),
}

impl TunnelConn {
    /// 发送应用数据（DATA 帧）。
    pub async fn send(&self, data: Vec<u8>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx.send(Wire::Data(data)).await.is_ok()
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    pub fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

fn new_nonce() -> [u8; NONCE_SIZE] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let r: u32 = rand::random();
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[..8].copy_from_slice(&now.to_le_bytes());
    nonce[8..].copy_from_slice(&r.to_le_bytes());
    nonce
}

/// 构造完整载荷 `body`（含或不含加密）。
fn build_body(crypto: Option<&SymmetricGcm>, flag: u8, rsv: u8, data: &[u8]) -> Vec<u8> {
    let plain = encode_datagram(flag, rsv, data);
    match crypto {
        Some(c) => {
            let nonce = new_nonce();
            c.encode_with_nonce(&nonce, &plain)
        }
        None => plain,
    }
}

/// 由完整载荷 `body` 还原 `(flag, data)`。
fn parse_body(crypto: Option<&SymmetricGcm>, body: &[u8]) -> Option<(u8, Vec<u8>)> {
    let plain: Vec<u8> = match crypto {
        Some(c) => c.decode(body)?,
        None => body.to_vec(),
    };
    if plain.len() < PACKET_FLAG_SIZE {
        return None;
    }
    Some((plain[0], plain[PACKET_FLAG_SIZE..].to_vec()))
}

/// 启动 UDP 连接。
pub async fn start_udp(
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };

    // 发送任务
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, remote);
                if let Err(e) = sock.send_to(&body, dest).await {
                    log::warn!("udp writer send failed: {e}");
                    break;
                }
            }
            log::info!("udp writer task exit (closed={})", closed.load(Ordering::Relaxed));
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 接收任务
    {
        let sock = socket.clone();
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let (n, from) = match sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("udp recv failed: {e}");
                        break;
                    }
                };
                if n == 0 {
                    continue;
                }
                let Some((flag, data)) = parse_body(crypto.as_deref(), &buf[..n]) else {
                    continue;
                };
                match flag {
                    FLAG_DATA => {
                        if out_tx.send(data).await.is_err() {
                            break;
                        }
                    }
                    FLAG_PING => {
                        let payload = rand::random::<u64>().to_le_bytes().to_vec();
                        let pong = build_body(crypto.as_deref(), FLAG_PONG, 0, &payload);
                        let dest = crate::net::v4_to_v6_mapped_if_needed(&sock, from);
                        let _ = sock.send_to(&pong, dest).await;
                    }
                    FLAG_PONG => {}
                    FLAG_FIN => {
                        closed.store(true, Ordering::Relaxed);
                        break;
                    }
                    _ => {}
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 心跳任务
    {
        let htx = tx.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                if htx.send(Wire::Ctrl(FLAG_PING, payload)).await.is_err() {
                    return;
                }
            }
        });
    }

    let conn = TunnelConn {
        protocol: TunnelProtocolType::Udp,
        remote_addr: remote,
        remote_machine_id,
        transaction_id,
        transport_name,
        ssl,
        tx,
        closed,
    };
    (conn, out_rx)
}

/// 启动 TCP 连接（已建立的 TcpStream）。
pub async fn start_tcp(
    stream: TcpStream,
    remote_machine_id: String,
    transaction_id: String,
    transport_name: String,
    ssl: bool,
    password: Option<String>,
) -> (TunnelConn, mpsc::Receiver<Vec<u8>>) {
    let remote = stream.peer_addr().unwrap_or("0.0.0.0:0".parse().unwrap());
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Wire>(512);
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let crypto = if ssl {
        password.map(|p| Arc::new(SymmetricGcm::new(&p)))
    } else {
        None
    };

    // 发送任务：逐条写 `[len:2 LE][body]`
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Some(wire) = rx.recv().await {
                let (flag, data) = match wire {
                    Wire::Data(d) => (FLAG_DATA, d),
                    Wire::Ctrl(f, d) => (f, d),
                };
                let body = build_body(crypto.as_deref(), flag, 0, &data);
                let mut frame = Vec::with_capacity(2 + body.len());
                frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
                frame.extend_from_slice(&body);
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 接收任务：解粘包 + 解载荷
    {
        let crypto = crypto.clone();
        let closed = closed.clone();
        let ptx = tx.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut acc: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 16 * 1024];
            'outer: loop {
                if closed.load(Ordering::Relaxed) {
                    break;
                }
                let n = match rd.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                acc.extend_from_slice(&tmp[..n]);
                loop {
                    if acc.len() < PACKET_LENGTH_SIZE {
                        break;
                    }
                    let len = u16::from_le_bytes([acc[0], acc[1]]) as usize;
                    if acc.len() < PACKET_LENGTH_SIZE + len {
                        break;
                    }
                    let body = acc[PACKET_LENGTH_SIZE..PACKET_LENGTH_SIZE + len].to_vec();
                    acc.drain(..PACKET_LENGTH_SIZE + len);
                    let Some((flag, data)) = parse_body(crypto.as_deref(), &body) else {
                        continue;
                    };
                    match flag {
                        FLAG_DATA => {
                            if out_tx.send(data).await.is_err() {
                                break 'outer;
                            }
                        }
                        FLAG_PING => {
                            let payload = rand::random::<u64>().to_le_bytes().to_vec();
                            let _ = ptx.send(Wire::Ctrl(FLAG_PONG, payload)).await;
                        }
                        FLAG_PONG => {}
                        FLAG_FIN => {
                            closed.store(true, Ordering::Relaxed);
                            break 'outer;
                        }
                        _ => {}
                    }
                }
            }
            closed.store(true, Ordering::Relaxed);
        });
    }

    // 心跳任务
    {
        let htx = tx.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            loop {
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                if closed.load(Ordering::Relaxed) {
                    return;
                }
                let payload = rand::random::<u64>().to_le_bytes().to_vec();
                if htx.send(Wire::Ctrl(FLAG_PING, payload)).await.is_err() {
                    return;
                }
            }
        });
    }

    let conn = TunnelConn {
        protocol: TunnelProtocolType::Tcp,
        remote_addr: remote,
        remote_machine_id,
        transaction_id,
        transport_name,
        ssl,
        tx,
        closed,
    };
    (conn, out_rx)
}
