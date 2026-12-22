//! 信令客户端（连接信令服务，请求对端公网端点，转发打洞信令）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rlinker_core::model::{TunnelTransportInfo, WanPortInfo};
use rlinker_core::signaling::{
    decode_control, encode_control, ClientToServer, ServerToClient,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex};

type Pending = Arc<Mutex<HashMap<String, oneshot::Sender<Option<WanPortInfo>>>>>;

/// 信令客户端句柄。
#[derive(Clone)]
pub struct SignalClient {
    tx: mpsc::Sender<ClientToServer>,
    pending: Pending,
}

impl SignalClient {
    /// 发送控制消息给服务端。
    async fn send(&self, msg: ClientToServer) -> bool {
        self.tx.send(msg).await.is_ok()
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
}

/// 连接信令服务：发送 Hello，返回 `(客户端句柄, 服务端推送消息接收器)`。
pub async fn connect(
    addr: SocketAddr,
    machine_id: String,
) -> std::io::Result<(SignalClient, mpsc::Receiver<ServerToClient>)> {
    let stream = TcpStream::connect(addr).await?;
    let (mut rd, mut wr) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<ClientToServer>(256);
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let (incoming_tx, incoming_rx) = mpsc::channel::<ServerToClient>(256);

    // 先发送 Hello
    let hello = encode_control(&ClientToServer::Hello { machine_id });
    use tokio::io::AsyncWriteExt;
    wr.write_all(&hello).await?;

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
    let pending_reader = pending.clone();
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
                match decode_control::<ServerToClient>(&acc) {
                    Some((msg, used)) => {
                        acc.drain(..used);
                        match msg {
                            ServerToClient::InfoReply { from, info } => {
                                let mut map = pending_reader.lock().await;
                                if let Some(tx) = map.remove(&from) {
                                    let _ = tx.send(info);
                                }
                            }
                            other => {
                                if incoming_tx.send(other).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    });

    Ok((SignalClient { tx, pending }, incoming_rx))
}
