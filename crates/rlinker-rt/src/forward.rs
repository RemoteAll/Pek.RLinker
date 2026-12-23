//! 旧的自创 mux（`core::mux` 帧）：**仅剩虚拟网卡（`send_ip` / `set_ip_sink`）在用**。
//!
//! 端口转发（TCP/UDP）已改走 C# 对齐的 `crate::forward_proxy::ForwardProxy`（`forward` 通道）；
//! SOCKS5 已改走 `ForwardProxy` 的 `ListenMode::Socks5`（`socks5` 通道，对齐 C# `linker.messenger.socks5`）；
//! 本模块待虚拟网卡按 C# `linker.messenger.tuntap` 重做后整体删除（协议规范 §9.2）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rlinker_core::mux::{
    decode_mux, encode_mux, MuxFrame, MUX_CLOSE, MUX_DATA, MUX_IP_PACKET, MUX_OPEN, MUX_UDP_OPEN,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::connection::TunnelConn;

/// 单条隧道上的多路复用器（一条隧道可承载多个转发流）。
pub struct TunnelMux {
    conn: TunnelConn,
    /// stream_id → 目标 socket 写队列（收到对端 DATA 就写入）
    streams: Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>,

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
        let _ = local_id;
        let mux = Arc::new(Self {
            conn,
            streams: Mutex::new(HashMap::new()),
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

    /// 关闭一个本地监听端口（旧 mux 已无监听入口，保留方法供 API 兑底）。返回是否找到并关闭。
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

}
