//! 端口转发（在已建立的隧道连接上做流多路复用，`core::mux` 帧）。
//!
//! 用法：`TunnelMux::start(conn, rx, peer)` 接管隧道数据通道的接收端做分发；
//! `add_listener(local_port, target)` 监听本地端口，把连接转发到对端 `target("host:port")`。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use rlinker_core::mux::{
    decode_mux, encode_mux, MuxFrame, MUX_CLOSE, MUX_DATA, MUX_IP_PACKET, MUX_OPEN, MUX_UDP_OPEN,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::connection::TunnelConn;

/// 单条隧道上的多路复用器（一条隧道可承载多个转发流）。
pub struct TunnelMux {
    conn: TunnelConn,
    /// stream_id → 目标 socket 写队列（收到对端 DATA 就写入）
    streams: Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>,
    next_sid: AtomicU16,
    /// stream_id 最高位：按机 ID 字典序双方各占一位，避免双侧同时发起时冲突
    side_bit: u16,
    /// 本地监听端口 → accept 循环任务句柄（用于关闭转发）
    listeners: Mutex<HashMap<u16, tokio::task::JoinHandle<()>>>,
    /// 收到的对端 IP 包（MUX_IP_PACKET）投递终点（虚拟网卡/路由）
    ip_sink: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pub peer: String,
}

impl TunnelMux {
    /// 接管隧道接收端，启动分发循环。`local_id` 为本端机 ID（与 `peer` 比较决定方向位）。
    pub fn start(
        conn: TunnelConn,
        mut rx: mpsc::Receiver<Vec<u8>>,
        peer: String,
        local_id: String,
    ) -> Arc<Self> {
        let side_bit = if local_id < peer { 0x0000 } else { 0x8000 };
        let mux = Arc::new(Self {
            conn,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU16::new(1),
            side_bit,
            listeners: Mutex::new(HashMap::new()),
            ip_sink: Mutex::new(None),
            peer,
        });
        let m = mux.clone();
        tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if let Some(frame) = decode_mux(&data) {
                    m.clone().handle_frame(frame).await;
                }
            }
        });
        mux
    }

    /// 分配本端发起的新 stream_id（带方向位）。
    fn alloc_sid(&self) -> u16 {
        loop {
            let n = self.next_sid.fetch_add(1, Ordering::Relaxed) & 0x7fff;
            if n != 0 {
                return self.side_bit | n;
            }
        }
    }

    async fn handle_frame(self: Arc<Self>, frame: MuxFrame) {
        match frame.kind {
            MUX_OPEN => {
                let sid = frame.stream_id;
                let target = String::from_utf8_lossy(&frame.payload).to_string();
                log::info!("forward OPEN sid={sid} target={target}");
                match TcpStream::connect(&target).await {
                    Ok(stream) => {
                        log::info!("forward OPEN connected sid={sid} target={target}");
                        let (mut rd, mut wr) = stream.into_split();
                        let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
                        self.streams.lock().unwrap().insert(sid, wtx);
                        // 目标 socket 写任务
                        tokio::spawn(async move {
                            while let Some(d) = wrx.recv().await {
                                if wr.write_all(&d).await.is_err() {
                                    break;
                                }
                            }
                            let _ = wr.shutdown().await;
                        });
                        // 目标 socket 读 → 隧道发回（读块 1200 ≤ FEC 单符号容量，确保数据帧可被 FEC 保护）
                        let mux = self.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 1200];
                            loop {
                                match rd.read(&mut buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if !mux.conn.send(encode_mux(sid, MUX_DATA, &buf[..n])).await {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let _ = mux.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
                            mux.streams.lock().unwrap().remove(&sid);
                        });
                    }
                    Err(e) => {
                        log::warn!("forward open {target} failed: {e}");
                        let _ = self.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
                    }
                }
            }
            MUX_DATA => {
                let wtx = self.streams.lock().unwrap().get(&frame.stream_id).cloned();
                if let Some(wtx) = wtx {
                    let _ = wtx.send(frame.payload).await;
                }
            }
            MUX_CLOSE => {
                log::info!("forward CLOSE sid={}", frame.stream_id);
                self.streams.lock().unwrap().remove(&frame.stream_id);
            }
            MUX_UDP_OPEN => {
                let sid = frame.stream_id;
                let target = String::from_utf8_lossy(&frame.payload).to_string();
                log::info!("forward UDP_OPEN sid={sid} target={target}");
                match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(udp) => {
                        if let Err(e) = udp.connect(&target).await {
                            log::warn!("forward UDP open {target} failed: {e}");
                            let _ = self.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
                        } else {
                            let udp = Arc::new(udp);
                            let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
                            self.streams.lock().unwrap().insert(sid, wtx);
                            let udp_w = udp.clone();
                            tokio::spawn(async move {
                                while let Some(d) = wrx.recv().await {
                                    if udp_w.send(&d).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            let mux = self.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                loop {
                                    match udp.recv(&mut buf).await {
                                        Ok(n) => {
                                            if !mux
                                                .conn
                                                .send(encode_mux(sid, MUX_DATA, &buf[..n]))
                                                .await
                                            {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                                let _ = mux.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
                                mux.streams.lock().unwrap().remove(&sid);
                            });
                        }
                    }
                    Err(e) => {
                        log::warn!("forward UDP bind failed: {e}");
                        let _ = self.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
                    }
                }
            }
            MUX_IP_PACKET => {
                let sink = self.ip_sink.lock().unwrap().clone();
                if let Some(tx) = sink {
                    let _ = tx.send(frame.payload).await;
                }
            }
            _ => {}
        }
    }

    /// 设置「收到对端 IP 包」的接收端（虚拟网卡/路由）。
    pub fn set_ip_sink(&self, tx: mpsc::Sender<Vec<u8>>) {
        *self.ip_sink.lock().unwrap() = Some(tx);
    }

    /// 经隧道发送一个虚拟网卡 IP 包（MUX_IP_PACKET，stream_id 固定 0）。
    pub async fn send_ip(&self, packet: Vec<u8>) -> bool {
        self.conn.send(encode_mux(0, MUX_IP_PACKET, &packet)).await
    }

    /// 监听本地端口，把连接转发到对端 `target("host:port")`。返回实际监听端口。
    pub fn add_listener(self: &Arc<Self>, local_port: u16, target: String) -> std::io::Result<u16> {
        let lst = std::net::TcpListener::bind(("0.0.0.0", local_port))?;
        let actual = lst.local_addr()?.port();
        lst.set_nonblocking(true)?;
        let mux = self.clone();
        let handle = tokio::spawn(async move {
            let Ok(listener) = TcpListener::from_std(lst) else {
                return;
            };
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let mux = mux.clone();
                        let target = target.clone();
                        tokio::spawn(async move {
                            mux.clone().open_stream(stream, target).await;
                        });
                    }
                    Err(_) => continue,
                }
            }
        });
        self.listeners.lock().unwrap().insert(actual, handle);
        Ok(actual)
    }

    /// 启动 SOCKS5 代理监听（经本隧道到对端出口），返回实际端口。
    pub fn add_socks5_listener(self: &Arc<Self>, local_port: u16) -> std::io::Result<u16> {
        let lst = std::net::TcpListener::bind(("0.0.0.0", local_port))?;
        let actual = lst.local_addr()?.port();
        lst.set_nonblocking(true)?;
        let mux = self.clone();
        let handle = tokio::spawn(async move {
            let Ok(listener) = TcpListener::from_std(lst) else {
                return;
            };
            loop {
                match listener.accept().await {
                    Ok((mut stream, _peer)) => {
                        let mux = mux.clone();
                        tokio::spawn(async move {
                            if let Some(target) = crate::socks5::handshake(&mut stream).await {
                                log::info!("socks5 -> {target}");
                                mux.open_stream(stream, target).await;
                            }
                        });
                    }
                    Err(_) => continue,
                }
            }
        });
        self.listeners.lock().unwrap().insert(actual, handle);
        Ok(actual)
    }

    /// 关闭一个本地监听端口（端口转发 / SOCKS5）。返回是否找到并关闭。
    pub fn close_listener(&self, local_port: u16) -> bool {
        if let Some(h) = self.listeners.lock().unwrap().remove(&local_port) {
            h.abort();
            true
        } else {
            false
        }
    }

    /// 当前活动流数量。
    pub fn active_streams(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    /// 当前监听端口列表。
    pub fn listener_ports(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self.listeners.lock().unwrap().keys().copied().collect();
        v.sort_unstable();
        v
    }

    /// 监听本地 UDP 端口，按来源地址建立流向对端 `target("host:port")` 的 UDP 转发。
    pub fn add_udp_listener(self: &Arc<Self>, local_port: u16, target: String) -> std::io::Result<u16> {
        let sock = std::net::UdpSocket::bind(("0.0.0.0", local_port))?;
        let actual = sock.local_addr()?.port();
        sock.set_nonblocking(true)?;
        let udp = Arc::new(UdpSocket::from_std(sock)?);
        let mux = self.clone();
        let handle = tokio::spawn(async move {
            let mut map: HashMap<std::net::SocketAddr, u16> = HashMap::new();
            let mut buf = vec![0u8; 65536];
            loop {
                let (n, from) = match udp.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let sid = match map.get(&from).copied() {
                    Some(s) if mux.streams.lock().unwrap().contains_key(&s) => s,
                    _ => {
                        let s = mux.alloc_sid();
                        map.insert(from, s);
                        let _ = mux
                            .conn
                            .send(encode_mux(s, MUX_UDP_OPEN, target.as_bytes()))
                            .await;
                        let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
                        mux.streams.lock().unwrap().insert(s, wtx);
                        let udp_w = udp.clone();
                        tokio::spawn(async move {
                            while let Some(d) = wrx.recv().await {
                                if udp_w.send_to(&d, from).await.is_err() {
                                    break;
                                }
                            }
                        });
                        s
                    }
                };
                let _ = mux.conn.send(encode_mux(sid, MUX_DATA, &buf[..n])).await;
            }
        });
        self.listeners.lock().unwrap().insert(actual, handle);
        Ok(actual)
    }

    /// 把一条本地 TCP 连接经隧道转发到对端 `target("host:port")`（供端口转发 / SOCKS5 复用）。
    pub async fn open_stream(self: Arc<Self>, stream: TcpStream, target: String) {
        let sid = self.alloc_sid();
        log::info!("forward dial sid={sid} target={target}");
        if !self.conn.send(encode_mux(sid, MUX_OPEN, target.as_bytes())).await {
            log::warn!("forward dial sid={sid} send OPEN failed");
            return;
        }
        let (mut rd, mut wr) = stream.into_split();
        let (wtx, mut wrx) = mpsc::channel::<Vec<u8>>(64);
        self.streams.lock().unwrap().insert(sid, wtx);
        // 本地客户端 socket 写任务（收到对端 DATA 就写回客户端）
        tokio::spawn(async move {
            while let Some(d) = wrx.recv().await {
                if wr.write_all(&d).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        // 本地客户端 socket 读 → 隧道发出（读块 1200 ≤ FEC 单符号容量）
        let mux = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1200];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => {
                        log::info!("forward local-read EOF sid={sid}");
                        break;
                    }
                    Ok(n) => {
                        if !mux.conn.send(encode_mux(sid, MUX_DATA, &buf[..n])).await {
                            log::warn!("forward sid={sid} send DATA failed");
                            break;
                        }
                    }
                    Err(e) => {
                        log::warn!("forward local-read err sid={sid}: {e}");
                        break;
                    }
                }
            }
            let _ = mux.conn.send(encode_mux(sid, MUX_CLOSE, &[])).await;
            mux.streams.lock().unwrap().remove(&sid);
        });
    }
}
