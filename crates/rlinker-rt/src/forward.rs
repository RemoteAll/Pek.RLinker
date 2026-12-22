//! 端口转发（在已建立的隧道连接上做流多路复用，`core::mux` 帧）。
//!
//! 用法：`TunnelMux::start(conn, rx, peer)` 接管隧道数据通道的接收端做分发；
//! `add_listener(local_port, target)` 监听本地端口，把连接转发到对端 `target("host:port")`。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use rlinker_core::mux::{decode_mux, encode_mux, MuxFrame, MUX_CLOSE, MUX_DATA, MUX_OPEN};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::connection::TunnelConn;

/// 单条隧道上的多路复用器（一条隧道可承载多个转发流）。
pub struct TunnelMux {
    conn: TunnelConn,
    /// stream_id → 目标 socket 写队列（收到对端 DATA 就写入）
    streams: Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>,
    next_sid: AtomicU16,
    pub peer: String,
}

impl TunnelMux {
    /// 接管隧道接收端，启动分发循环。
    pub fn start(
        conn: TunnelConn,
        mut rx: mpsc::Receiver<Vec<u8>>,
        peer: String,
    ) -> Arc<Self> {
        let mux = Arc::new(Self {
            conn,
            streams: Mutex::new(HashMap::new()),
            next_sid: AtomicU16::new(1),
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
                        // 目标 socket 读 → 隧道发回
                        let mux = self.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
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
            _ => {}
        }
    }

    /// 监听本地端口，把连接转发到对端 `target("host:port")`。返回实际监听端口。
    pub fn add_listener(self: &Arc<Self>, local_port: u16, target: String) -> std::io::Result<u16> {
        let lst = std::net::TcpListener::bind(("0.0.0.0", local_port))?;
        let actual = lst.local_addr()?.port();
        lst.set_nonblocking(true)?;
        let mux = self.clone();
        tokio::spawn(async move {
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
        Ok(actual)
    }

    /// 把一条本地 TCP 连接经隧道转发到对端 `target("host:port")`（供端口转发 / SOCKS5 复用）。
    pub async fn open_stream(self: Arc<Self>, stream: TcpStream, target: String) {
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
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
        // 本地客户端 socket 读 → 隧道发出
        let mux = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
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
