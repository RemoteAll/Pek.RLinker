//! 信令客户端（连接信令服务，请求对端公网端点，转发打洞信令，服务端中继收发）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::model::{TunnelTransportInfo, WanPortInfo};
use rlinker_core::signaling::{
    decode_control_body, decode_relay_data, encode_control, encode_relay_data, next_frame,
    ClientToServer, ServerToClient, RELAY_DATA_TAG,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex};

type Pending = Arc<Mutex<HashMap<String, oneshot::Sender<Option<WanPortInfo>>>>>;
/// 等待服务端 `RelayReady` 的发起方（键 = transaction_id）。
type RelayWaiters = Arc<Mutex<HashMap<String, oneshot::Sender<Option<(u64, String)>>>>>;
/// 中继入站通道的发送端（relay_id → 入站数据队列）。
type RelaySlots = Arc<std::sync::Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>>;
/// 中继入站通道的接收端（relay_id → Receiver），由上层用 `take_relay_rx` 取走。
type RelayRxs = Arc<Mutex<HashMap<u64, mpsc::Receiver<Vec<u8>>>>>;

/// 客户端写任务的输出：控制消息（JSON 帧）或中继数据帧（已含长度前缀）。
enum ClientOut {
    Control(ClientToServer),
    Raw(Vec<u8>),
}

/// 信令客户端句柄。
#[derive(Clone)]
pub struct SignalClient {
    tx: mpsc::Sender<ClientOut>,
    pending: Pending,
    relay_slots: RelaySlots,
    relay_rxs: RelayRxs,
    relay_waiters: RelayWaiters,
}

impl SignalClient {
    /// 发送控制消息给服务端。
    async fn send(&self, msg: ClientToServer) -> bool {
        self.tx.send(ClientOut::Control(msg)).await.is_ok()
    }

    /// 请求对端公网端点信息（`protocol` 为端口协议位：1=TCP,2=UDP）。
    pub async fn get_remote_wan_port(&self, to: &str, protocol: u8) -> Option<WanPortInfo> {
        let (otx, orx) = oneshot::channel();
        self.pending.lock().await.insert(to.to_string(), otx);
        if !self
            .send(ClientToServer::GetInfo {
                to: to.to_string(),
                protocol,
            })
            .await
        {
            self.pending.lock().await.remove(to);
            return None;
        }
        match tokio::time::timeout(Duration::from_secs(3), orx).await {
            Ok(Ok(info)) => info,
            _ => {
                self.pending.lock().await.remove(to);
                None
            }
        }
    }

    pub async fn send_info_answer(&self, to: &str, info: WanPortInfo) -> bool {
        self.send(ClientToServer::InfoAnswer {
            to: to.to_string(),
            info,
        })
        .await
    }

    pub async fn send_begin(&self, to: &str, info: TunnelTransportInfo) -> bool {
        self.send(ClientToServer::Begin {
            to: to.to_string(),
            info: Box::new(info),
        })
        .await
    }

    pub async fn send_success(&self, to: &str, info: TunnelTransportInfo) -> bool {
        self.send(ClientToServer::Success {
            to: to.to_string(),
            info: Box::new(info),
        })
        .await
    }

    pub async fn send_fail(&self, to: &str, info: TunnelTransportInfo) -> bool {
        self.send(ClientToServer::Fail {
            to: to.to_string(),
            info: Box::new(info),
        })
        .await
    }

    /// 请求服务端与 `to` 建立中继会话，等待 `RelayReady` → 返回 `(relay_id, peer_machine_id)`。
    pub async fn relay_open(&self, to: &str, transaction_id: &str) -> Option<(u64, String)> {
        let (otx, orx) = oneshot::channel();
        self.relay_waiters
            .lock()
            .await
            .insert(transaction_id.to_string(), otx);
        if !self
            .send(ClientToServer::RelayOpen {
                to: to.to_string(),
                transaction_id: transaction_id.to_string(),
            })
            .await
        {
            self.relay_waiters.lock().await.remove(transaction_id);
            return None;
        }
        match tokio::time::timeout(Duration::from_secs(5), orx).await {
            Ok(Ok(v)) => v,
            _ => {
                self.relay_waiters.lock().await.remove(transaction_id);
                None
            }
        }
    }

    /// 取走某中继会话的入站数据通道（`RelayReady` / `RelayOffer` 到达时已建好槽位）。
    pub async fn take_relay_rx(&self, relay_id: u64) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.relay_rxs.lock().await.remove(&relay_id)
    }

    /// 发送一段中继数据（经服务端转发给对端）。
    pub async fn send_relay_data(&self, relay_id: u64, data: &[u8]) -> bool {
        let frame = encode_relay_data(relay_id, data);
        self.tx.send(ClientOut::Raw(frame)).await.is_ok()
    }

    /// 通知服务端关闭中继会话（并丢掉本地槽位与入站通道，读任务会随之释放）。
    pub async fn relay_close(&self, relay_id: u64) -> bool {
        let ok = self.send(ClientToServer::RelayClose { relay_id }).await;
        self.relay_slots.lock().unwrap().remove(&relay_id);
        self.relay_rxs.lock().await.remove(&relay_id);
        ok
    }
}

/// 确保某中继会话已有入站数据槽位（可重复调用）。
async fn ensure_relay_slot(slots: &RelaySlots, rxs: &RelayRxs, relay_id: u64) {
    {
        let map = slots.lock().unwrap();
        if map.contains_key(&relay_id) {
            return;
        }
    }
    let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
    slots.lock().unwrap().insert(relay_id, tx);
    rxs.lock().await.insert(relay_id, rx);
}

/// 连接信令服务：发送 Hello，返回 `(客户端句柄, 服务端推送消息接收器)`。
pub async fn connect(
    addr: SocketAddr,
    machine_id: String,
) -> std::io::Result<(SignalClient, mpsc::Receiver<ServerToClient>)> {
    let stream = TcpStream::connect(addr).await?;
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<ClientOut>(1024);
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let relay_slots: RelaySlots = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let relay_rxs: RelayRxs = Arc::new(Mutex::new(HashMap::new()));
    let relay_waiters: RelayWaiters = Arc::new(Mutex::new(HashMap::new()));
    let (incoming_tx, incoming_rx) = mpsc::channel::<ServerToClient>(256);

    // 先发送 Hello
    let hello = encode_control(&ClientToServer::Hello { machine_id });
    use tokio::io::AsyncWriteExt;
    wr.write_all(&hello).await?;

    // 写任务：控制帧 / 中继数据帧
    tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let ok = match out {
                ClientOut::Control(msg) => {
                    let bytes = encode_control(&msg);
                    wr.write_all(&bytes).await.is_ok()
                }
                ClientOut::Raw(bytes) => wr.write_all(&bytes).await.is_ok(),
            };
            if !ok {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // 读任务：长度前缀帧 → JSON 控制（`{` 开头）/ 中继数据（0x01 开头）
    let pending_reader = pending.clone();
    let slots_reader = relay_slots.clone();
    let rxs_reader = relay_rxs.clone();
    let waiters_reader = relay_waiters.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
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
                    let msg: ServerToClient = match decode_control_body(&body) {
                        Some(m) => m,
                        None => {
                            log::warn!("信令控制帧 JSON 解析失败（{} 字节）", body.len());
                            continue;
                        }
                    };
                    match msg {
                        ServerToClient::InfoReply { from, info } => {
                            let mut map = pending_reader.lock().await;
                            if let Some(tx) = map.remove(&from) {
                                let _ = tx.send(info);
                            }
                        }
                        ServerToClient::RelayReady {
                            relay_id,
                            peer,
                            transaction_id,
                        } => {
                            ensure_relay_slot(&slots_reader, &rxs_reader, relay_id).await;
                            if let Some(tx) = waiters_reader.lock().await.remove(&transaction_id) {
                                let _ = tx.send(Some((relay_id, peer)));
                            }
                        }
                        ServerToClient::RelayOffer {
                            from,
                            relay_id,
                            transaction_id,
                        } => {
                            ensure_relay_slot(&slots_reader, &rxs_reader, relay_id).await;
                            if incoming_tx
                                .send(ServerToClient::RelayOffer {
                                    from,
                                    relay_id,
                                    transaction_id,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        other => {
                            if incoming_tx.send(other).await.is_err() {
                                return;
                            }
                        }
                    }
                } else if body.first() == Some(&RELAY_DATA_TAG) {
                    if let Some((relay_id, data)) = decode_relay_data(&body) {
                        let slot = {
                            let map = slots_reader.lock().unwrap();
                            map.get(&relay_id).cloned()
                        };
                        match slot {
                            Some(s) => {
                                if s.send(data.to_vec()).await.is_err() {
                                    slots_reader.lock().unwrap().remove(&relay_id);
                                }
                            }
                            None => log::debug!(
                                "收到 relay_id={relay_id} 的数据但未注册槽位（{} 字节，忽略）",
                                data.len()
                            ),
                        }
                    }
                } else {
                    log::debug!(
                        "未知控制帧首字节 {:?}（{} 字节），忽略",
                        body.first(),
                        body.len()
                    );
                }
            }
        }
    });

    Ok((
        SignalClient {
            tx,
            pending,
            relay_slots,
            relay_rxs,
            relay_waiters,
        },
        incoming_rx,
    ))
}
