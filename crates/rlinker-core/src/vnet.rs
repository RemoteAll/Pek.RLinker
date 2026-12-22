//! 虚拟网卡 L3 包工具（纯逻辑、IPv4）。供虚拟组网路由与 Zig 端对齐。

use std::net::{IpAddr, Ipv4Addr};

/// IPv4 头最短长度。
pub const IPV4_MIN_HEADER: usize = 20;

fn is_ipv4(packet: &[u8]) -> bool {
    packet.len() >= IPV4_MIN_HEADER && (packet[0] >> 4) == 4
}

/// 取 IPv4 源地址。
pub fn ipv4_src(packet: &[u8]) -> Option<IpAddr> {
    if !is_ipv4(packet) {
        return None;
    }
    Some(IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    )))
}

/// 取 IPv4 目的地址。
pub fn ipv4_dest(packet: &[u8]) -> Option<IpAddr> {
    if !is_ipv4(packet) {
        return None;
    }
    Some(IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    )))
}

/// 取 IPv4 载荷（按 IHL 跳过头部）。
pub fn ipv4_payload(packet: &[u8]) -> Option<&[u8]> {
    if !is_ipv4(packet) {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl {
        return None;
    }
    Some(&packet[ihl..])
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 构造最小 IPv4 数据包（20 字节头 + payload，头校验和已计算）。
pub fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = IPV4_MIN_HEADER + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45; // version 4, IHL 5
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; // TTL
    p[9] = 253; // 实验协议号
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..].copy_from_slice(payload);
    let csum = checksum(&p[..IPV4_MIN_HEADER]);
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_roundtrip() {
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let pkt = build_ipv4(src, dst, b"hello-vnet");
        assert_eq!(ipv4_src(&pkt), Some(IpAddr::V4(src)));
        assert_eq!(ipv4_dest(&pkt), Some(IpAddr::V4(dst)));
        assert_eq!(ipv4_payload(&pkt), Some(&b"hello-vnet"[..]));
        // 校验和应为 0（正确构造后整体校验为 0）
        assert_eq!(checksum(&pkt[..IPV4_MIN_HEADER]), 0);
    }

    #[test]
    fn short_or_non_v4_none() {
        assert!(ipv4_dest(&[0u8; 10]).is_none());
        let mut p = build_ipv4(Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8), b"");
        p[0] = 0x60; // 非 IPv4
        assert!(ipv4_dest(&p).is_none());
    }
}
