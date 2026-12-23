//! 旧的中继（Relay）控制通道：[长度前缀 JSON][中继数据帧]。
//!
//! **打洞信令已按 C# 对齐迁走**（`messenger.rs` / `tunnel_signal.rs` / `signin_signal.rs`，
//! TLS + messenger 帧）。本模块**只剩自创的中继承载**，属于待办（审计文档：按 C# `linker.messenger.relay`
//! 重做后删除）。
//!
//! 保留原因：P2P 兜底中继目前已能跑通（`tools/smoke-relay.ps1`），独立通道、与 messenger 帧互不干扰。

use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;

/// 客户端 → 服务端（仅中继）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum ClientToServer {
    /// 登录 / 注册机 ID（中继通道独立登录，用于给 `RelayOpen` 填发起方）
    Hello { machine_id: String },
    /// 请求与对端建立服务端中继会话（P2P 兜底）
    RelayOpen { to: String, transaction_id: String },
    /// 关闭中继会话
    RelayClose { relay_id: u64 },
}

/// 服务端 → 客户端（仅中继）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum ServerToClient {
    /// 登录成功
    HelloOk,
    /// 中继会话已就绪（发给发起方 A）
    RelayReady { relay_id: u64, peer: String, transaction_id: String },
    /// 对端请求中继（发给应答方 B）
    RelayOffer { from: String, relay_id: u64, transaction_id: String },
    /// 中继会话已关闭（对端关闭或离线）
    RelayClosed { relay_id: u64 },
    /// 错误
    Error { message: String },
}

/// 中继数据帧 body 的标签字节（长度前缀帧：控制 JSON 以 `{` 开头，中继数据以 `0x01` 开头）。
pub const RELAY_DATA_TAG: u8 = 0x01;

/// 读一个长度前缀帧：`[len:u32 LE][body]` → `(body, consumed)`，不足一帧返回 None。
pub fn next_frame(buf: &[u8]) -> Option<(&[u8], usize)> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    Some((&buf[4..4 + len], 4 + len))
}

/// 控制通道分帧编码：`[len:u32 LE][json]`。
pub fn encode_control<T: Serialize>(msg: &T) -> Vec<u8> {
    let json = serde_json::to_vec(msg).unwrap_or_default();
    let mut v = Vec::with_capacity(4 + json.len());
    v.extend_from_slice(&(json.len() as u32).to_le_bytes());
    v.extend_from_slice(&json);
    v
}

/// 中继数据帧：`[len:u32 LE][0x01][relay_id:u64 LE][data...]`。
pub fn encode_relay_data(relay_id: u64, data: &[u8]) -> Vec<u8> {
    let body_len = 1 + 8 + data.len();
    let mut v = Vec::with_capacity(4 + body_len);
    v.extend_from_slice(&(body_len as u32).to_le_bytes());
    v.push(RELAY_DATA_TAG);
    v.extend_from_slice(&relay_id.to_le_bytes());
    v.extend_from_slice(data);
    v
}

/// 解析中继数据帧 body（已剥长度前缀）→ `(relay_id, data)`。
pub fn decode_relay_data(body: &[u8]) -> Option<(u64, &[u8])> {
    if body.len() < 9 || body[0] != RELAY_DATA_TAG {
        return None;
    }
    let relay_id = u64::from_le_bytes([
        body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
    ]);
    Some((relay_id, &body[9..]))
}

/// 解一帧控制消息 body（已剥长度前缀，需 `{` 开头）。
pub fn decode_control_body<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    if body.first() != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// 尝试解一帧控制消息（JSON）：返回 `(消息, 消耗字节数)`，不足一帧或非 JSON 控制帧返回 None。
pub fn decode_control<T: DeserializeOwned>(buf: &[u8]) -> Option<(T, usize)> {
    let (body, used) = next_frame(buf)?;
    let msg = decode_control_body(body)?;
    Some((msg, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_roundtrip() {
        let msg = ClientToServer::RelayOpen {
            to: "peer-1".into(),
            transaction_id: "relay@1".into(),
        };
        let bytes = encode_control(&msg);
        let (decoded, used): (ClientToServer, usize) = decode_control(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        match decoded {
            ClientToServer::RelayOpen { to, transaction_id } => {
                assert_eq!(to, "peer-1");
                assert_eq!(transaction_id, "relay@1");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn partial_frame_none() {
        let msg = ServerToClient::HelloOk;
        let bytes = encode_control(&msg);
        assert!(decode_control::<ServerToClient>(&bytes[..bytes.len() - 1]).is_none());
    }

    #[test]
    fn relay_frame_roundtrip() {
        let frame = encode_relay_data(0x1122_3344_5566_7788, b"hello-relay");
        let (body, used) = next_frame(&frame).unwrap();
        assert_eq!(used, frame.len());
        let (relay_id, data) = decode_relay_data(body).unwrap();
        assert_eq!(relay_id, 0x1122_3344_5566_7788);
        assert_eq!(data, b"hello-relay");
        // 控制帧与中继帧互不误判
        assert!(decode_control::<ServerToClient>(&frame).is_none());
        let ctl = encode_control(&ClientToServer::RelayClose { relay_id: 7 });
        let (cbody, _) = next_frame(&ctl).unwrap();
        assert!(decode_relay_data(cbody).is_none());
    }

    #[test]
    fn relay_control_roundtrip() {
        let msg = ServerToClient::RelayOffer {
            from: "A".into(),
            relay_id: 42,
            transaction_id: "relay@1".into(),
        };
        let bytes = encode_control(&msg);
        let (decoded, _): (ServerToClient, usize) = decode_control(&bytes).unwrap();
        match decoded {
            ServerToClient::RelayOffer { from, relay_id, transaction_id } => {
                assert_eq!(from, "A");
                assert_eq!(relay_id, 42);
                assert_eq!(transaction_id, "relay@1");
            }
            _ => panic!("wrong variant"),
        }
    }
}
