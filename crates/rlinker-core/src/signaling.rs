//! 信令消息结构（服务端中转）+ 控制通道分帧（长度前缀 JSON）。
//!
//! 语义与 linker 的信令对应（Info/InfoForward、Begin/BeginForward、Success/Fail 等），
//! 但序列化用 JSON（自有端到端，可读、易调试、Zig 易实现；不影响打洞逻辑）。

use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;

use crate::model::{TunnelTransportInfo, WanPortInfo};

/// 客户端 → 服务端。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum ClientToServer {
    /// 登录 / 注册机 ID
    Hello { machine_id: String },
    /// 请求对端公网端点信息（`to` = 目标机 ID，`protocol` = 端口协议位）
    GetInfo { to: String, protocol: u8 },
    /// 回复对端的信息请求
    InfoAnswer { to: String, info: WanPortInfo },
    /// 打洞信令转发
    Begin { to: String, info: Box<TunnelTransportInfo> },
    Success { to: String, info: Box<TunnelTransportInfo> },
    Fail { to: String, info: Box<TunnelTransportInfo> },
}

/// 服务端 → 客户端。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum ServerToClient {
    /// 登录成功
    HelloOk,
    /// 转发来的信息请求（`from` = 请求方机 ID）
    InfoRequest { from: String, protocol: u8 },
    /// 转发来的信息回复
    InfoReply { from: String, info: Option<WanPortInfo> },
    /// 转发来的打洞信令
    Begin { from: String, info: Box<TunnelTransportInfo> },
    Success { from: String, info: Box<TunnelTransportInfo> },
    Fail { from: String, info: Box<TunnelTransportInfo> },
    /// 错误
    Error { message: String },
}

/// 控制通道分帧编码：`[len:u32 LE][json]`。
pub fn encode_control<T: Serialize>(msg: &T) -> Vec<u8> {
    let json = serde_json::to_vec(msg).unwrap_or_default();
    let mut v = Vec::with_capacity(4 + json.len());
    v.extend_from_slice(&(json.len() as u32).to_le_bytes());
    v.extend_from_slice(&json);
    v
}

/// 尝试解一帧：返回 `(消息, 消耗字节数)`，不足一帧返回 None。
pub fn decode_control<T: DeserializeOwned>(buf: &[u8]) -> Option<(T, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    let msg = serde_json::from_slice(&buf[4..4 + len]).ok()?;
    Some((msg, 4 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_roundtrip() {
        let msg = ClientToServer::GetInfo {
            to: "peer-1".into(),
            protocol: 2,
        };
        let bytes = encode_control(&msg);
        let (decoded, used): (ClientToServer, usize) = decode_control(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        match decoded {
            ClientToServer::GetInfo { to, protocol } => {
                assert_eq!(to, "peer-1");
                assert_eq!(protocol, 2);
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
}
