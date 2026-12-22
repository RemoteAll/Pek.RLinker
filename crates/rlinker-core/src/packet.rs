//! 隧道数据包分帧（对齐 linker `TunnelPacket`）。
//!
//! 载荷标志 `Flag`：DATA=0 / PING=1 / PONG=2 / FIN=4；`Rsv` 保留置 0。
//! - UDP 线格式（单报文）：`[Flag:1][Rsv:1][Data:N]`（无长度前缀）
//! - TCP 线格式（粘包）：`[Len:u16 LE][Flag:1][Rsv:1][Data:N]`，`Len = N + 2`

pub const PACKET_LENGTH_SIZE: usize = 2;
pub const PACKET_FLAG_SIZE: usize = 2;
pub const PACKET_HEADER_SIZE: usize = PACKET_LENGTH_SIZE + PACKET_FLAG_SIZE; // 4

pub const FLAG_DATA: u8 = 0;
pub const FLAG_PING: u8 = 1;
pub const FLAG_PONG: u8 = 2;
pub const FLAG_FIN: u8 = 4;

/// 构造长度前缀帧（TCP 线格式，LE）。
pub fn encode_frame(flag: u8, rsv: u8, data: &[u8]) -> Vec<u8> {
    let len = (data.len() + PACKET_FLAG_SIZE) as u16;
    let mut v = Vec::with_capacity(PACKET_HEADER_SIZE + data.len());
    v.extend_from_slice(&len.to_le_bytes());
    v.push(flag);
    v.push(rsv);
    v.extend_from_slice(data);
    v
}

/// 构造 UDP 线格式（无长度前缀）。
pub fn encode_datagram(flag: u8, rsv: u8, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(PACKET_FLAG_SIZE + data.len());
    v.push(flag);
    v.push(rsv);
    v.extend_from_slice(data);
    v
}

/// 解析 UDP 单报文 → `(flag, rsv, data)`。
pub fn decode_datagram(buf: &[u8]) -> Option<(u8, u8, &[u8])> {
    if buf.len() < PACKET_FLAG_SIZE {
        return None;
    }
    Some((buf[0], buf[1], &buf[2..]))
}

/// 读取帧长度（TCP 线格式头里的 `Len`，LE）。
pub fn read_length(buf: &[u8]) -> Option<usize> {
    if buf.len() < PACKET_LENGTH_SIZE {
        return None;
    }
    Some(u16::from_le_bytes([buf[0], buf[1]]) as usize)
}

/// 解一帧 TCP 线格式 → `(flag, rsv, data, consumed)`，不足一帧返回 None。
pub fn decode_frame(buf: &[u8]) -> Option<(u8, u8, &[u8], usize)> {
    let len = read_length(buf)?;
    if len < PACKET_FLAG_SIZE {
        return None;
    }
    let total = PACKET_LENGTH_SIZE + len;
    if buf.len() < total {
        return None;
    }
    let flag = buf[2];
    let rsv = buf[3];
    let data = &buf[PACKET_HEADER_SIZE..total];
    Some((flag, rsv, data, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let f = encode_frame(FLAG_DATA, 0, b"hello");
        // len = 5 + 2 = 7
        assert_eq!(&f[..2], &[7u8, 0]);
        let (flag, rsv, data, used) = decode_frame(&f).unwrap();
        assert_eq!(flag, FLAG_DATA);
        assert_eq!(rsv, 0);
        assert_eq!(data, b"hello");
        assert_eq!(used, f.len());
    }

    #[test]
    fn datagram_roundtrip() {
        let d = encode_datagram(FLAG_PING, 0, b"abc");
        let (flag, rsv, data) = decode_datagram(&d).unwrap();
        assert_eq!(flag, FLAG_PING);
        assert_eq!(rsv, 0);
        assert_eq!(data, b"abc");
    }

    #[test]
    fn partial_frame_returns_none() {
        let f = encode_frame(FLAG_DATA, 0, b"hello");
        assert!(decode_frame(&f[..f.len() - 1]).is_none());
    }
}
