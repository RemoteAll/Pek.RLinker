//! 中继传输的两个方向（C# `TransportRelay.ConnectAsync` 发起 / `OnBegin` 应答）。
//!
//! 两端都先连中继节点做握手（`rt::relay_node::relay_handshake`），然后在**同一条 TCP** 上做 TLS：
//! 发起方当 **TLS 客户端**（C# `AuthenticateAsClientAsync`，不校链），应答方当 **TLS 服务端**
//! （C# `AuthenticateAsServerAsync`，5s 超时；非 Android 不要求客户端证书，本项目同）。
//! 之后这条 TLS 流就交给 `connection` 那套 `[u16 len][body]` 分帧当普通隧道用。

use std::net::SocketAddr;
use std::time::Duration;

use rlinker_core::relay_signal::{RelayMessageInfo, RELAY_TYPE_ANSWER, RELAY_TYPE_ASK};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTls;
use tokio_rustls::server::TlsStream as ServerTls;

/// 客户端 TLS 握手超时（C# `WaitSSL` 是 5s；发起方 `AuthenticateAsClientAsync` 无显式超时，这里同 5s）。
const TLS_TIMEOUT: Duration = Duration::from_millis(5000);

fn relay_msg(mtype: u8, flow_id: u64, from_id: &str, to_id: &str, master_id: &str) -> RelayMessageInfo {
    RelayMessageInfo {
        mtype,
        flow_id,
        from_id: from_id.to_string(),
        to_id: to_id.to_string(),
        master_id: master_id.to_string(),
    }
}

/// 发起方（C# `TransportRelay.ConnectAsync` / `ConnectNodeServer` + TLS 客户端握手）：
/// 连中继节点 → 发 `Type = Ask` 握手 → 等 `0x01` → TLS 客户端握手。
pub async fn relay_connect_initiator(
    node: SocketAddr,
    flow_id: u64,
    local_id: &str,
    remote_id: &str,
    master_id: &str,
) -> Result<ClientTls<TcpStream>, String> {
    let sock = relay_ask_handshake(node, flow_id, local_id, remote_id, master_id).await?;
    relay_tls_client(node, sock).await
}

/// 发起方第一步（C# `TransportRelay.ConnectNodeServer`）：连中继节点 → 发 `Type = Ask` 握手 → 等 `0x01`。
///
/// 第 172 步修正：C# 的顺序是 **先** `ConnectNodeServer`（把 Ask 侧登记进节点的 `relayDic`）
/// **再** `SendConnectBegin`（对端据此去连节点做 Answer 握手）；本项目原来先发 Begin 再握手 →
/// 对端的 Answer 常比 Ask 早到 2ms、节点按 C# 语义直接关连接（`relayDic.TryRemove` 失败 → close），
/// 中继连接随机失败。这里拆成两步，调用方按 C# 顺序串起来。
pub async fn relay_ask_handshake(
    node: SocketAddr,
    flow_id: u64,
    local_id: &str,
    remote_id: &str,
    master_id: &str,
) -> Result<TcpStream, String> {
    let msg = relay_msg(RELAY_TYPE_ASK, flow_id, local_id, remote_id, master_id);
    crate::relay_node::relay_handshake(node, &msg).await
}

/// 发起方第三步（C# `TransportRelay.ConnectAsync` 的 `AuthenticateAsClientAsync`）：
/// 在同一条已握手的 TCP 上做 TLS 客户端握手（不校链）。
pub async fn relay_tls_client(
    node: SocketAddr,
    sock: TcpStream,
) -> Result<ClientTls<TcpStream>, String> {
    let connector = crate::tls::connector().map_err(|e| format!("建 TLS 客户端配置失败: {e}"))?;
    match tokio::time::timeout(
        TLS_TIMEOUT,
        connector.connect(crate::tls::server_name(), sock),
    )
    .await
    {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(e)) => Err(format!("中继 TLS 客户端握手失败（{node}）: {e}")),
        Err(_) => Err(format!("中继 TLS 客户端握手超时（5s，{node}）")),
    }
}

/// 应答方（C# `TransportRelay.OnBegin` + `WaitSSL`）：连中继节点 → 发 `Type = Answer` 握手 →
/// 等 `0x01`（要等发起方配对成功）→ TLS 服务端握手（5s 超时）。
pub async fn relay_connect_answerer(
    node: SocketAddr,
    flow_id: u64,
    local_id: &str,
    remote_id: &str,
    master_id: &str,
) -> Result<ServerTls<TcpStream>, String> {
    let msg = relay_msg(RELAY_TYPE_ANSWER, flow_id, local_id, remote_id, master_id);
    let sock = crate::relay_node::relay_handshake(node, &msg).await?;
    let acceptor: tokio_rustls::TlsAcceptor =
        crate::tls::acceptor().map_err(|e| format!("建 TLS 服务端配置失败: {e}"))?;
    match tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(sock)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(e)) => Err(format!("中继 TLS 服务端握手失败（{node}）: {e}")),
        Err(_) => Err(format!("中继 TLS 服务端握手超时（5s，{node}）")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 中继节点 + 两端握手 + TLS + 数据双向（C# 的“两端在节点上做 TLS”那一段）。
    #[tokio::test]
    async fn relay_tls_pair_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = std::sync::Arc::new(crate::relay_node::RelayNode::new());
        node.add_cache("A", "B", 7);
        tokio::spawn(node.clone().serve(listener));

        let answerer = tokio::spawn(async move {
            let mut tls = relay_connect_answerer(addr, 7, "B", "A", "M")
                .await
                .expect("应答方中继 TLS 握手应成功");
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            tls.write_all(b"world").await.unwrap();
        });

        let mut tls = relay_connect_initiator(addr, 7, "A", "B", "M")
            .await
            .expect("发起方中继 TLS 握手应成功");
        tls.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        answerer.await.unwrap();
    }

    /// 第 24/25 步的组合验证：中继节点 + 两端握手 + TLS，然后用 `connection::start_stream`
    /// 把这条 TLS 流当成普通隧道（`[u16 len][body]` 分帧）双向收发。
    #[tokio::test]
    async fn relay_tls_stream_works_as_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = std::sync::Arc::new(crate::relay_node::RelayNode::new());
        node.add_cache("A", "B", 7);
        tokio::spawn(node.clone().serve(listener));

        let answerer = tokio::spawn(async move {
            let tls = relay_connect_answerer(addr, 7, "B", "A", "M")
                .await
                .expect("应答方中继 TLS 握手应成功");
            let (conn, mut rx) =
                crate::connection::start_stream(tls, addr, "A".to_string(), "t".to_string(), "TcpRelay".to_string(), false, None)
                    .await;
            let got = rx.recv().await.expect("应答方应收到数据");
            assert_eq!(got, b"hello".to_vec());
            assert!(conn.send(b"world".to_vec()).await);
            // 留点时间让对端读完
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });

        let tls = relay_connect_initiator(addr, 7, "A", "B", "M")
            .await
            .expect("发起方中继 TLS 握手应成功");
        let (conn, mut rx) =
            crate::connection::start_stream(tls, addr, "B".to_string(), "t".to_string(), "TcpRelay".to_string(), false, None)
                .await;
        assert!(conn.send(b"hello".to_vec()).await);
        let got = rx.recv().await.expect("发起方应收到数据");
        assert_eq!(got, b"world".to_vec());
        answerer.await.unwrap();
    }

    /// 没有许可时发起方应报错（节点回 0x00）。
    #[tokio::test]
    async fn relay_tls_initiator_rejected_without_cache() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = std::sync::Arc::new(crate::relay_node::RelayNode::new());
        tokio::spawn(node.clone().serve(listener));
        let err = relay_connect_initiator(addr, 42, "A", "B", "M")
            .await
            .unwrap_err();
        assert!(err.contains("拒绝"), "应被拒：{err}");
    }
}
