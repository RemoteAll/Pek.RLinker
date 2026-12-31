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

/// 构造最小 IPv4 数据包（20 字节头 + payload，头校验和已计算）；协议号固定 253（实验）。
pub fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    build_ipv4_proto(src, dst, 253, payload)
}

/// 构造最小 IPv4 数据包（指定 IP 协议号，如 1=ICMP、17=UDP、253=实验）。
pub fn build_ipv4_proto(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = IPV4_MIN_HEADER + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45; // version 4, IHL 5
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; // TTL
    p[9] = protocol;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..].copy_from_slice(payload);
    let csum = checksum(&p[..IPV4_MIN_HEADER]);
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p
}

/// 取 IPv4 协议号（如 1=ICMP、17=UDP）。
pub fn ipv4_protocol(packet: &[u8]) -> Option<u8> {
    if !is_ipv4(packet) {
        return None;
    }
    Some(packet[9])
}

/// 前缀长度转 IPv4 掩码（超过 32 按 32 处理）。
pub fn prefix_to_mask(prefix_len: u8) -> Ipv4Addr {
    let bits = prefix_len.min(32);
    let mask: u32 = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    Ipv4Addr::from(mask)
}

/// 计算 network/prefix_len 的网络地址（主机位清零）。
pub fn ipv4_network(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let bits = prefix_len.min(32);
    let mask: u32 = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
    Ipv4Addr::from(u32::from(ip) & mask)
}

/// ip 是否位于 network/prefix_len 子网内（prefix_len 超过 32 返回 false）。
pub fn ipv4_in_prefix(ip: Ipv4Addr, network: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len > 32 {
        return false;
    }
    let mask: u32 = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    };
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

/// 最长前缀匹配：routes 为 `(network, prefix_len, 任意值)`，返回命中项下标；无命中返回 None。
pub fn match_route<T>(dst: Ipv4Addr, routes: &[(Ipv4Addr, u8, T)]) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (i, (net, prefix, _)) in routes.iter().enumerate() {
        if *prefix <= 32 && ipv4_in_prefix(dst, *net, *prefix) {
            match best {
                Some((_, bp)) if bp >= *prefix => {}
                _ => best = Some((i, *prefix)),
            }
        }
    }
    best.map(|(i, _)| i)
}

/// 取 IPv4 TTL。
pub fn ipv4_ttl(packet: &[u8]) -> Option<u8> {
    if !is_ipv4(packet) {
        return None;
    }
    Some(packet[8])
}

/// 目的地址是否为广播/多播 —— **C# `IPEndPointExtends.IsCast`**（`IsBroadcast || IsMulticast`）。
/// `IsBroadcast` = `address[3] == 255 || ReadUInt32BigEndian(address) == 0xFFFFFFFF`，
/// 所以**定向子网广播**（如 `10.18.18.255`）也算广播；`IsMulticast` = `224/4`。
///
/// 第 138 步修正：此前这里只认 `255.255.255.255` 与 `224/4`，与 C# `LinkerTunDevicPacket.IPV4Broadcast`
/// （`Version == 4 && DstIp.IsCast()`）不一致 —— `10.18.18.255` 被当单播、查不到路由就丢了。
pub fn ipv4_is_broadcast(packet: &[u8]) -> bool {
    match ipv4_dest(packet) {
        Some(IpAddr::V4(d)) => crate::tuntap::is_cast(&d.octets()),
        _ => false,
    }
}

/// 校验 IPv4 头校验和。
pub fn ipv4_checksum_valid(packet: &[u8]) -> bool {
    if !is_ipv4(packet) {
        return false;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl {
        return false;
    }
    checksum(&packet[..ihl]) == 0
}

/// 第 201 步：若 `packet` 是 **ICMPv4 Echo Request**（IPv4 协议 1、ICMP type 8 code 0），
/// 返回对应的 **Echo Reply**（源/目的互换、type 改 0、TTL 128、重算 IPv4 头校验和与 ICMP 校验和）。
///
/// 用途（agent 在对端侧**用户态直接回包**）：C# 靠 `FireWallHelper` 给虚拟 IP 写 `localip=` 防火墙规则，
/// 让 Windows 内核替它回 ICMP；规则没写进去（对端没管理员 / 版本旧 / 防火墙被别的策略盖住）时，
/// 对端 `TuntapPingTransfer` ping 本机超时 → 面板显示「ICMP 不通」。用户态回包不依赖任何系统防火墙。
pub fn icmp_echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    if !is_ipv4(packet) {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl + 8 {
        return None;
    }
    if packet[9] != 1 {
        return None; // 不是 ICMP
    }
    // 总长度以 IP 头的 total_length 为准（wintun 读出的缓冲可能带尾部填充）
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = if total >= ihl + 8 && total <= packet.len() {
        total
    } else {
        packet.len()
    };
    // ICMP type 8 = Echo Request，code 0
    if packet[ihl] != 8 || packet[ihl + 1] != 0 {
        return None;
    }
    let mut out = packet[..end].to_vec();
    out[8] = 128; // TTL（Windows 回包同值）
    out[12..16].copy_from_slice(&packet[16..20]); // src = 原 dst（本机虚拟 IP）
    out[16..20].copy_from_slice(&packet[12..16]); // dst = 原 src（请求方）
    // ICMP：type 0（Echo Reply），校验和重算
    out[ihl] = 0;
    out[ihl + 2] = 0;
    out[ihl + 3] = 0;
    let ic = checksum(&out[ihl..end]);
    out[ihl + 2..ihl + 4].copy_from_slice(&ic.to_be_bytes());
    // IPv4 头校验和重算
    out[10] = 0;
    out[11] = 0;
    let csum = checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// 递减 IPv4 TTL 并重算头校验和；TTL<=1 或非法包返回 false（应丢弃）。
pub fn decrement_ttl(packet: &mut [u8]) -> bool {
    if !is_ipv4(packet) {
        return false;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl {
        return false;
    }
    if packet[8] <= 1 {
        return false;
    }
    packet[8] -= 1;
    packet[10] = 0;
    packet[11] = 0;
    let csum = checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&csum.to_be_bytes());
    true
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

    #[test]
    fn prefix_and_route_match() {
        let a = Ipv4Addr::new(10, 0, 0, 0);
        let b = Ipv4Addr::new(10, 0, 1, 0);
        assert!(ipv4_in_prefix(Ipv4Addr::new(10, 0, 1, 5), b, 24));
        assert!(!ipv4_in_prefix(Ipv4Addr::new(10, 0, 2, 5), b, 24));
        assert!(ipv4_in_prefix(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::UNSPECIFIED,
            0
        ));
        assert!(ipv4_in_prefix(
            Ipv4Addr::new(10, 0, 1, 5),
            Ipv4Addr::new(10, 0, 1, 5),
            32
        ));
        assert!(!ipv4_in_prefix(Ipv4Addr::new(10, 0, 1, 5), a, 33));
        assert_eq!(prefix_to_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(prefix_to_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(prefix_to_mask(33), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(
            ipv4_network(Ipv4Addr::new(10, 0, 1, 5), 24),
            Ipv4Addr::new(10, 0, 1, 0)
        );

        let routes = [(a, 16u8, "GW"), (b, 24u8, "LAN")];
        assert_eq!(match_route(Ipv4Addr::new(10, 0, 1, 5), &routes), Some(1));
        assert_eq!(match_route(Ipv4Addr::new(10, 0, 2, 5), &routes), Some(0));
        assert_eq!(match_route(Ipv4Addr::new(192, 168, 1, 1), &routes), None);
    }

    #[test]
    fn ttl_decrement_and_checksum() {
        let mut pkt = build_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), b"x");
        assert!(ipv4_checksum_valid(&pkt));
        assert_eq!(ipv4_ttl(&pkt), Some(64));
        assert!(decrement_ttl(&mut pkt));
        assert_eq!(ipv4_ttl(&pkt), Some(63));
        assert!(ipv4_checksum_valid(&pkt));
        pkt[8] = 1;
        pkt[10] = 0;
        pkt[11] = 0;
        let c = checksum(&pkt[..IPV4_MIN_HEADER]);
        pkt[10..12].copy_from_slice(&c.to_be_bytes());
        assert!(!decrement_ttl(&mut pkt));

        let b = build_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::BROADCAST, b"");
        assert!(ipv4_is_broadcast(&b));
        let m = build_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(224, 0, 0, 5), b"");
        assert!(ipv4_is_broadcast(&m));
        let u = build_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), b"");
        assert!(!ipv4_is_broadcast(&u));
        // 第 138 步：定向子网广播（C# `IsBroadcast` = 末字节 255）与 239/8 多播同样算 Cast
        let d = build_ipv4(Ipv4Addr::new(10, 18, 18, 2), Ipv4Addr::new(10, 18, 18, 255), b"");
        assert!(ipv4_is_broadcast(&d));
        let m2 = build_ipv4(
            Ipv4Addr::new(10, 18, 18, 2),
            Ipv4Addr::new(239, 255, 255, 250),
            b"",
        );
        assert!(ipv4_is_broadcast(&m2));

        // 指定协议号（ICMP=1）与校验和
        let icmp = build_ipv4_proto(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            1,
            b"ping",
        );
        assert_eq!(ipv4_protocol(&icmp), Some(1));
        assert!(ipv4_checksum_valid(&icmp));
        assert_eq!(ipv4_ttl(&icmp), Some(64));
    }

    /// 第 201 步：ICMP Echo Request → Echo Reply（agent 用户态直接回包，不依赖对端防火墙）。
    #[test]
    fn icmp_echo_request_becomes_valid_echo_reply() {
        // 手工造一个 Echo Request：type=8 code=0 checksum=? id=0x1234 seq=1 + 4 字节载荷
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g'];
        let c = checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let pkt = build_ipv4_proto(
            Ipv4Addr::new(10, 18, 19, 4),
            Ipv4Addr::new(10, 18, 19, 2),
            1,
            &icmp,
        );
        let reply = icmp_echo_reply(&pkt).expect("echo request 应能回 reply");
        assert_eq!(ipv4_src(&reply), Some(IpAddr::V4(Ipv4Addr::new(10, 18, 19, 2))), "源 = 原目的");
        assert_eq!(ipv4_dest(&reply), Some(IpAddr::V4(Ipv4Addr::new(10, 18, 19, 4))), "目的 = 原源");
        assert!(ipv4_checksum_valid(&reply), "IPv4 头校验和必须合法");
        assert_eq!(ipv4_ttl(&reply), Some(128));
        let body = ipv4_payload(&reply).expect("载荷");
        assert_eq!(body[0], 0, "type=0 Echo Reply");
        assert_eq!(body[1], 0);
        assert_eq!(checksum(body), 0, "ICMP 校验和必须合法（含校验和字段整体算为 0）");
        assert_eq!(&body[4..], &[0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g'], "id/seq/载荷原样带回");
        // 不是 Echo Request 的包（Echo Reply / 非 ICMP / 太短）→ None
        assert!(icmp_echo_reply(&reply).is_none(), "reply 不应再被当成 request");
        let udp = build_ipv4_proto(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2), 17, b"x");
        assert!(icmp_echo_reply(&udp).is_none());
        assert!(icmp_echo_reply(&[0u8; 4]).is_none());
    }
}
