//! 隧道内多路复用帧（用于端口转发等流式功能复用单条隧道连接）。
//!
//! 帧格式（放在 TunnelConn 的 DATA 载荷里，每个 DATA 帧即一个 mux 帧）：
//! `[stream_id:u16 LE][kind:u8][payload...]`
//! `kind`：`0=OPEN`（TCP，payload = `"host:port"`）、`1=DATA`、`2=CLOSE`、`3=UDP_OPEN`（UDP 目标 `"host:port"`）。

pub const MUX_OPEN: u8 = 0;
pub const MUX_DATA: u8 = 1;
pub const MUX_CLOSE: u8 = 2;
pub const MUX_UDP_OPEN: u8 = 3;
/// 虚拟网卡 L3 IP 包（stream_id 固定 0，payload = 完整 IP 包）
pub const MUX_IP_PACKET: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxFrame {
    pub stream_id: u16,
    pub kind: u8,
    pub payload: Vec<u8>,
}

/// 编码一个 mux 帧。
pub fn encode_mux(stream_id: u16, kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(3 + payload.len());
    v.extend_from_slice(&stream_id.to_le_bytes());
    v.push(kind);
    v.extend_from_slice(payload);
    v
}

/// 解码一个 mux 帧（整段 DATA 载荷即一帧）。
pub fn decode_mux(buf: &[u8]) -> Option<MuxFrame> {
    if buf.len() < 3 {
        return None;
    }
    let stream_id = u16::from_le_bytes([buf[0], buf[1]]);
    let kind = buf[2];
    Some(MuxFrame {
        stream_id,
        kind,
        payload: buf[3..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_roundtrip() {
        let f = encode_mux(7, MUX_OPEN, b"127.0.0.1:19000");
        let d = decode_mux(&f).unwrap();
        assert_eq!(d.stream_id, 7);
        assert_eq!(d.kind, MUX_OPEN);
        assert_eq!(d.payload, b"127.0.0.1:19000");
    }

    #[test]
    fn data_and_close() {
        let d = decode_mux(&encode_mux(1, MUX_DATA, b"hello")).unwrap();
        assert_eq!(d.kind, MUX_DATA);
        assert_eq!(d.payload, b"hello");
        let c = decode_mux(&encode_mux(1, MUX_CLOSE, &[])).unwrap();
        assert_eq!(c.kind, MUX_CLOSE);
        assert!(c.payload.is_empty());
    }

    #[test]
    fn too_short_none() {
        assert!(decode_mux(&[1, 2]).is_none());
    }
}
