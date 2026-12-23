//! 端口转发报头（对齐 C# `linker.forward\ForwardReadPacket.cs` / `ForwardWritePacket.cs` / `ForwardFlags.cs`）。
//!
//! C# `ForwardReadPacket` 的缓冲区前 4 字节是 `[u16 len = 总长-2][0][0]`——它们其实就是
//! `TunnelPacket` 的长度前缀与 `Flag = Data(0)` / `Rsv = 0`（`TunnelConnection.SendAsync` 会校验
//! `packet.Length == packet.Payload.Length`），真正交给上层的是 `PayloadData`（从 17 字节转发头开始）。
//!
//! 因此 Rust 侧：
//! - **发**：`TunnelConn::send(17 字节头 + 数据)`（隧道层自己补 `Flag/Rsv` 与长度前缀）；
//! - **收**：隧道 `out_rx` 拿到的就是 `17 字节头 + 数据`。
//!
//! 17 字节头（**小端**，字段位置照抄 C# 指针读 `*(ptr + n)`）：
//! `flag@0(u8)`、`protocol@1(u8)`、`bufferSize@2(u8)`、`port@3(u16)`、
//! `srcAddr@5(u32)`、`srcPort@9(u16)`、`dstAddr@11(u32)`、`dstPort@15(u16)`。

use std::net::Ipv4Addr;

/// 转发报头长度（C# `ForwardWritePacket.HeaderLength` / `ForwardReadPacket.HeaderLength - 4`）。
pub const HEADER_LEN: usize = 17;

// C# `ForwardFlags`（位标志，值照抄）
pub const FLAG_FIN: u8 = 0b0000_0001;
pub const FLAG_SYN: u8 = 0b0000_0010;
pub const FLAG_RST: u8 = 0b0000_0100;
pub const FLAG_PSH: u8 = 0b0000_1000;
pub const FLAG_ACK: u8 = 0b0001_0000;
pub const FLAG_URG: u8 = 0b0010_0000;

pub const FLAG_SYN_ACK: u8 = FLAG_SYN | FLAG_ACK;
pub const FLAG_PSH_ACK: u8 = FLAG_PSH | FLAG_ACK;
pub const FLAG_RST_ACK: u8 = FLAG_RST | FLAG_ACK;

/// C# `System.Net.Sockets.ProtocolType.Tcp` = 6。
pub const PROTOCOL_TCP: u8 = 6;
/// C# `System.Net.Sockets.ProtocolType.Udp` = 17。
pub const PROTOCOL_UDP: u8 = 17;

/// C# `NetworkHelper.ToValue(IPAddress)`：IPv4 四字节按**大端**读成 u32（`127.0.0.1` → `0x7F00_0001`）。
/// 该 u32 在报头里按主机字节序（小端）写入。
pub fn ipv4_to_value(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

/// C# `NetworkHelper.ToIP(uint)`：`ToValue` 的逆运算（`new IPAddress(ReverseEndianness(value))`）。
pub fn value_to_ipv4(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value.to_be_bytes())
}

/// 17 字节转发报头。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardHeader {
    pub flag: u8,
    pub protocol: u8,
    pub buffer_size: u8,
    /// TCP：客户端源端口（发起方的流键之一）；UDP：监听端口（见 `rt::forward_proxy` 说明）
    pub port: u16,
    pub src_addr: u32,
    pub src_port: u16,
    pub dst_addr: u32,
    pub dst_port: u16,
}

impl ForwardHeader {
    /// 从报文解析 17 字节头（报文不足 17 字节返回 None，对齐 C# 直接按偏移读）。
    pub fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < HEADER_LEN {
            return None;
        }
        Some(Self {
            flag: packet[0],
            protocol: packet[1],
            buffer_size: packet[2],
            port: u16::from_le_bytes([packet[3], packet[4]]),
            src_addr: u32::from_le_bytes([packet[5], packet[6], packet[7], packet[8]]),
            src_port: u16::from_le_bytes([packet[9], packet[10]]),
            dst_addr: u32::from_le_bytes([packet[11], packet[12], packet[13], packet[14]]),
            dst_port: u16::from_le_bytes([packet[15], packet[16]]),
        })
    }

    /// 写成 17 字节头。
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.flag;
        out[1] = self.protocol;
        out[2] = self.buffer_size;
        out[3..5].copy_from_slice(&self.port.to_le_bytes());
        out[5..9].copy_from_slice(&self.src_addr.to_le_bytes());
        out[9..11].copy_from_slice(&self.src_port.to_le_bytes());
        out[11..15].copy_from_slice(&self.dst_addr.to_le_bytes());
        out[15..17].copy_from_slice(&self.dst_port.to_le_bytes());
        out
    }

    /// 组转发报文 `[17 字节头][data]`（= `TunnelConn::send` 的载荷）。
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + data.len());
        out.extend_from_slice(&self.to_bytes());
        out.extend_from_slice(data);
        out
    }
}

/// 取转发报文的数据段（跳过 17 字节头）；不足一个头返回 None。
pub fn payload_data(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < HEADER_LEN {
        None
    } else {
        Some(&packet[HEADER_LEN..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_and_protocol_values_match_csharp() {
        assert_eq!(FLAG_FIN, 0x01);
        assert_eq!(FLAG_SYN, 0x02);
        assert_eq!(FLAG_RST, 0x04);
        assert_eq!(FLAG_PSH, 0x08);
        assert_eq!(FLAG_ACK, 0x10);
        assert_eq!(FLAG_URG, 0x20);
        assert_eq!(FLAG_SYN_ACK, 0x12);
        assert_eq!(FLAG_PSH_ACK, 0x18);
        assert_eq!(FLAG_RST_ACK, 0x14);
        assert_eq!(PROTOCOL_TCP, 6);
        assert_eq!(PROTOCOL_UDP, 17);
    }

    #[test]
    fn header_roundtrip_and_field_offsets() {
        let h = ForwardHeader {
            flag: FLAG_PSH,
            protocol: PROTOCOL_TCP,
            buffer_size: 3,
            port: 19001,
            src_addr: ipv4_to_value(Ipv4Addr::new(127, 0, 0, 1)),
            src_port: 50000,
            dst_addr: ipv4_to_value(Ipv4Addr::new(127, 0, 0, 1)),
            dst_port: 19000,
        };
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), HEADER_LEN);
        // 字段偏移：flag@0 proto@1 bufsize@2 port@3(u16 le) srcAddr@5(u32 le) srcPort@9 dstAddr@11 dstPort@15
        assert_eq!(bytes[0], 0x08);
        assert_eq!(bytes[1], 6);
        assert_eq!(bytes[2], 3);
        assert_eq!(&bytes[3..5], &19001u16.to_le_bytes());
        assert_eq!(&bytes[5..9], &0x7F00_0001u32.to_le_bytes());
        assert_eq!(&bytes[9..11], &50000u16.to_le_bytes());
        assert_eq!(&bytes[11..15], &0x7F00_0001u32.to_le_bytes());
        assert_eq!(&bytes[15..17], &19000u16.to_le_bytes());
        assert_eq!(ForwardHeader::parse(&bytes).unwrap(), h);

        // 报文 = 头 + 数据
        let pkt = h.encode(b"ping");
        assert_eq!(pkt.len(), HEADER_LEN + 4);
        assert_eq!(payload_data(&pkt).unwrap(), b"ping");
        assert!(ForwardHeader::parse(&pkt[..HEADER_LEN - 1]).is_none());
        assert!(payload_data(&pkt[..HEADER_LEN - 1]).is_none());
        // 只有头（窗口帧）的 payload_data 是空
        assert_eq!(payload_data(&bytes).unwrap(), b"");
    }

    #[test]
    fn ip_value_matches_csharp_networkhelper() {
        // NetworkHelper.ToValue(127.0.0.1) = ReadUInt32BigEndian([127,0,0,1]) = 0x7F000001
        assert_eq!(ipv4_to_value(Ipv4Addr::new(127, 0, 0, 1)), 0x7F00_0001);
        assert_eq!(value_to_ipv4(0x7F00_0001), Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(ipv4_to_value(Ipv4Addr::new(192, 168, 1, 10)), 0xC0A8_010A);
        assert_eq!(value_to_ipv4(0xC0A8_010A), Ipv4Addr::new(192, 168, 1, 10));
    }
}
