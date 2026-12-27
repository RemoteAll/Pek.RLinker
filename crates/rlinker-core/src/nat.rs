//! 网段映射（对齐 C# `linker.nat\LinkerDstMapping.cs`）。
//!
//! 语义（照抄 C# 注释）：**写入网卡前**用 `to_real_dst` 把「假 IP 网段」换成「真实 IP 网段」
//! （并记 NAT 表 `real → fake`）；**从网卡读出来后**用 `to_fake_dst` 把源地址换回假 IP，回复才对得上。
//!
//! 对应 C# 的钩子：`linker.tun\hook\LinkerTunPacketHookLanMap.cs`（Read = `ToFakeDst`、Write = `ToRealDst`，
//! `ReadLevel = Highest`、`WriteLevel = Lowest`）。

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::tuntap::{is_cast, to_prefix_value, to_value};

/// C# `LinkerDstMapping.DstMapInfo`（`FakeIP` = 假 IP、`RealIP` = 真实 IP、`PrefixLength` = 前缀）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DstMapInfo {
    pub fake_ip: Ipv4Addr,
    pub real_ip: Ipv4Addr,
    pub prefix_length: u8,
}

/// C# `TuntapAdapter.SetMaps()`：从 `TuntapLanInfo` 里挑出「有 IP、有 MapIP、非 Any、未禁用」的项，
/// 组成 `DstMapInfo { FakeIP = IP, RealIP = MapIP, PrefixLength = MapPrefixLength }`。
pub fn dst_maps_from_lans(lans: &[crate::tuntap_signal::LanInfo]) -> Vec<DstMapInfo> {
    let mut out = Vec::new();
    for c in lans {
        if c.disabled {
            continue;
        }
        let (Some(ip), Some(map_ip)) = (c.ip, c.map_ip) else {
            continue;
        };
        if ip == [0, 0, 0, 0] || map_ip == [0, 0, 0, 0] {
            continue;
        }
        out.push(DstMapInfo {
            fake_ip: Ipv4Addr::from(ip),
            real_ip: Ipv4Addr::from(map_ip),
            prefix_length: c.map_prefix_length,
        });
    }
    out
}

/// C# `LinkerDstMapping`：假网段 ↔ 真网段的地址映射 + `real → fake` 的 NAT 表。
#[derive(Debug, Default)]
pub struct LinkerDstMapping {
    /// 假网段（`fake & mask`）→ 真网段（`real & mask`）
    map: HashMap<u32, u32>,
    /// 每个映射项的前缀掩码（按 `set_dsts` 的输入顺序，命中即 break —— C# 同样按顺序试）
    masks: Vec<u32>,
    /// `real dst → fake dst`（回程 `to_fake_dst` 查）
    nat: HashMap<u32, u32>,
    nat_count: usize,
}

impl LinkerDstMapping {
    pub fn new() -> Self {
        Self::default()
    }

    /// C# `SetDsts`：空数组 = 清空（映射表、掩码、NAT 表、计数）。
    pub fn set_dsts(&mut self, maps: &[DstMapInfo]) {
        self.map.clear();
        self.masks.clear();
        if maps.is_empty() {
            self.nat.clear();
            self.nat_count = 0;
            return;
        }
        for m in maps {
            let mask = to_prefix_value(m.prefix_length);
            let fake_net = to_value(&m.fake_ip.octets()) & mask;
            let real_net = to_value(&m.real_ip.octets()) & mask;
            self.map.insert(fake_net, real_net);
            self.masks.push(mask);
        }
    }

    /// C# `masks.Length == 0 || mapDic.Count == 0`。
    pub fn is_empty(&self) -> bool {
        self.masks.is_empty() || self.map.is_empty()
    }

    /// 当前 NAT 表里的更新次数（C# `natCount`；诊断用）。
    pub fn nat_count(&self) -> usize {
        self.nat_count
    }

    /// C# `GetRealDst(fakeIP)`：假 IP → 真 IP（查不到返回原值）。
    pub fn get_real_dst(&self, fake_ip: Ipv4Addr) -> Ipv4Addr {
        if self.is_empty() {
            return fake_ip;
        }
        let fake = to_value(&fake_ip.octets());
        for mask in &self.masks {
            if let Some(real_net) = self.map.get(&(fake & mask)) {
                let real = real_net | (fake & !mask);
                return Ipv4Addr::from(real);
            }
        }
        fake_ip
    }

    /// C# `ToFakeDst(buffer)`：从网卡读出的包，源地址命中 NAT 表 → 换回假 IP（只处理 IPv4）。
    pub fn to_fake_dst(&mut self, packet: &mut [u8]) {
        if self.nat_count == 0 || packet.len() < 20 {
            return;
        }
        if (packet[0] >> 4) & 0x0f != 4 {
            return;
        }
        let src = [packet[12], packet[13], packet[14], packet[15]];
        if let Some(fake) = self.nat.get(&to_value(&src)) {
            packet[12..16].copy_from_slice(&fake.to_be_bytes());
        }
    }

    /// C# `ToRealDst(buffer)`：写网卡前的包，目的地址命中假网段 → 换成真 IP 并记 NAT 表。
    /// 广播/多播目的地址不改（C# `packet.DstAddrSpan.IsCast()` 直接 return）。
    pub fn to_real_dst(&mut self, packet: &mut [u8]) {
        if self.is_empty() || packet.len() < 20 {
            return;
        }
        if (packet[0] >> 4) & 0x0f != 4 {
            return;
        }
        let dst = [packet[16], packet[17], packet[18], packet[19]];
        if is_cast(&dst) {
            return;
        }
        let fake_dst = to_value(&dst);
        for spec in 0..self.masks.len() {
            let mask = self.masks[spec];
            if let Some(real_net) = self.map.get(&(fake_dst & mask)) {
                let real_dst = real_net | (fake_dst & !mask);
                if real_dst != fake_dst {
                    packet[16..20].copy_from_slice(&real_dst.to_be_bytes());
                    if self.nat.get(&real_dst) != Some(&fake_dst) {
                        self.nat.insert(real_dst, fake_dst);
                        self.nat_count += 1;
                    }
                }
                break;
            }
        }
    }
}

// ==================== LinkerDstProxy（C# `linker.nat\LinkerDstProxy.cs` 的包级逻辑） ====================

/// C# `LinkerDstProxy.DstCacheInfo`（源端口 → 原目标）。
#[derive(Clone, Copy, Debug, Default)]
struct DstCacheInfo {
    last_time: u64,
    ip: u32,
    port: u16,
    fin: bool,
}

/// C# `LinkerDstProxy.IcmpState`（ICMP 探活状态）。
#[derive(Clone, Copy, Debug, Default)]
struct IcmpState {
    last_time: u64,
    times: u32,
    reachable: bool,
}

/// C# `LinkerDstProxy.DstProxyPacket`：按固定偏移读写 IPv4 包的字段（照抄 C# 的偏移，含 ICMP 的 `IcmpId`
/// 读的是 IP 头 offset 4..8 这个大端 u32，而不是 ICMP 头）。
struct DstProxyPacket<'a> {
    buf: &'a mut [u8],
}

impl<'a> DstProxyPacket<'a> {
    fn version(&self) -> u8 {
        (self.buf[0] >> 4) & 0x0f
    }
    fn protocol(&self) -> u8 {
        self.buf[9]
    }
    fn ihl(&self) -> usize {
        ((self.buf[0] & 0x0f) as usize) * 4
    }
    fn src_addr(&self) -> u32 {
        to_value(&[self.buf[12], self.buf[13], self.buf[14], self.buf[15]])
    }
    fn dst_addr(&self) -> u32 {
        to_value(&[self.buf[16], self.buf[17], self.buf[18], self.buf[19]])
    }
    fn dst_addr_bytes(&self) -> [u8; 4] {
        [self.buf[16], self.buf[17], self.buf[18], self.buf[19]]
    }
    fn set_src_addr(&mut self, v: u32) {
        self.buf[12..16].copy_from_slice(&v.to_be_bytes());
    }
    fn set_dst_addr(&mut self, v: u32) {
        self.buf[16..20].copy_from_slice(&v.to_be_bytes());
    }
    fn src_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p], self.buf[p + 1]])
    }
    fn set_src_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p..p + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn dst_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p + 2], self.buf[p + 3]])
    }
    fn set_dst_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p + 2..p + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn tcp_flag(&self) -> u8 {
        self.buf[self.ihl() + 13]
    }
    fn tcp_flag_fin(&self) -> bool {
        self.tcp_flag() & 0b000001 != 0
    }
    fn tcp_flag_rst(&self) -> bool {
        self.tcp_flag() & 0b000100 != 0
    }
    fn is_only_syn(&self) -> bool {
        self.tcp_flag() == 0b00000010
    }
    fn icmp_type(&self) -> u8 {
        self.buf[self.ihl()]
    }
    /// C# `IcmpId`：`ReverseEndianness(*(uint*)(ptr + 4))`（IP 头的 Identification+Flags 4 字节，照抄）。
    fn icmp_id(&self) -> u32 {
        to_value(&[self.buf[4], self.buf[5], self.buf[6], self.buf[7]])
    }
}

/// C# `LinkerDstProxy`（DNAT 式目标代理）的**包级逻辑**：
/// 写网卡前把「发往 LAN 网段的 TCP/UDP/ICMP」目的地址改成 `tunIp[:proxyPort]`（且 TCP 只在纯 SYN 时建映射、
/// UDP 每次都建、ICMP 先探活再放行），从网卡读出的回包再把源地址还原成原来的目标。
///
/// 与 C# 的分工：C# 在本类里同时做了 socket 监听（TCP/UDP 代理端）与系统 `Ping`；这里只保留**纯逻辑**
/// （`setup`/`shutdown`/`read`/`write`/`clear_expired`），探活由调用方传入 `ping` 闭包（rt 侧用 `rt::icmp` 实现），
/// socket 层留给后续步骤。
#[derive(Debug, Default)]
pub struct LinkerDstProxy {
    running: bool,
    proxy_port: u16,
    tun_ip: u32,
    /// 目标网段区间 `(network, broadcast)`
    lans: Vec<(u32, u32)>,
    /// 源（IP, 端口 或 ICMP id）→ 原目标
    dic: HashMap<(u32, u32), DstCacheInfo>,
    /// 目的 IP → ICMP 探活状态
    icmp_map: HashMap<u32, IcmpState>,
}

impl LinkerDstProxy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    /// C# `Setup(dstAddr, dsts, ref error)`：空列表 → 清 LAN 表并停下（返回 `false`）；
    /// 否则记 `tunIp`/`proxyPort` 与目标网段区间（`ToNetworkValue`..`ToBroadcastValue`）→ 运行。
    pub fn setup(&mut self, tun_ip: Ipv4Addr, proxy_port: u16, dsts: &[(Ipv4Addr, u8)]) -> bool {
        self.shutdown();
        if dsts.is_empty() {
            self.lans.clear();
            self.dic.clear();
            return false;
        }
        self.lans = dsts
            .iter()
            .map(|(ip, prefix)| {
                let mask = to_prefix_value(*prefix);
                let v = to_value(&ip.octets());
                (v & mask, v | !mask)
            })
            .collect();
        self.tun_ip = to_value(&tun_ip.octets());
        self.proxy_port = proxy_port;
        self.running = true;
        true
    }

    /// C# `Shutdown()`：停、清缓存（C# 还负责关 socket 与 `udpMap`）。
    pub fn shutdown(&mut self) {
        self.running = false;
        self.dic.clear();
        self.icmp_map.clear();
    }

    /// 当前映射表条目数（诊断用）。
    pub fn cache_len(&self) -> usize {
        self.dic.len()
    }

    /// C# `Read(packet)`：从网卡读出的**回包**，把源地址（以及 TCP/UDP 的源端口）还原成映射里记的原目标。
    pub fn read(&mut self, packet: &mut [u8], now_ms: u64) {
        if !self.running || packet.len() < 20 {
            return;
        }
        {
            let p = DstProxyPacket { buf: packet };
            if p.version() != 4 {
                return;
            }
            // C# `if (p.Version != 4 || p.SrcPort != proxyPort) return;`（先看是不是代理端口的包）
            let ihl = p.ihl();
            if ihl < 20 || p.buf.len() < ihl + 4 {
                return;
            }
            if p.src_port() != self.proxy_port {
                return;
            }
            let proto = p.protocol();
            if proto == 6 || proto == 17 {
                // C# `dic.TryGetValue(new SrcKey(p.DstAddr, p.DstPort), ...)`
                let key = (p.dst_addr(), p.dst_port() as u32);
                let tcp_fin_or_rst = proto == 6 && (p.tcp_flag_fin() || p.tcp_flag_rst());
                if let Some(cache) = self.dic.get_mut(&key) {
                    cache.last_time = now_ms;
                    let ip = cache.ip;
                    let port = cache.port;
                    if tcp_fin_or_rst {
                        cache.fin = true;
                    }
                    let mut p = DstProxyPacket { buf: packet };
                    p.set_src_addr(ip);
                    p.set_src_port(port);
                }
            } else if proto == 1 && p.icmp_type() == 0 {
                let key = (p.dst_addr(), p.icmp_id());
                if let Some(cache) = self.dic.get_mut(&key) {
                    cache.last_time = now_ms;
                    let ip = cache.ip;
                    let mut p = DstProxyPacket { buf: packet };
                    p.set_src_addr(ip);
                }
            }
        }
    }

    /// C# `Write(packet)`：返回 `true` = 放行（必要时已改写目的地址为 `tunIp[:proxyPort]`）；
    /// 返回 `false` = **丢**（只有 ICMP 探活不通时才会）。
    pub fn write<F: FnMut(Ipv4Addr) -> bool>(
        &mut self,
        packet: &mut [u8],
        now_ms: u64,
        ping: &mut F,
    ) -> bool {
        if !self.running || packet.len() < 20 {
            return true;
        }
        let dst_bytes;
        let proto;
        let (dst_addr, src_addr, src_port, dst_port, ihl);
        {
            let p = DstProxyPacket { buf: packet };
            if p.version() != 4 {
                return true;
            }
            dst_bytes = p.dst_addr_bytes();
            dst_addr = p.dst_addr();
            if dst_addr == self.tun_ip || is_cast(&dst_bytes) {
                return true;
            }
            if !self
                .lans
                .iter()
                .any(|(min, max)| dst_addr >= *min && dst_addr <= *max)
            {
                return true;
            }
            ihl = p.ihl();
            if ihl < 20 || packet.len() < ihl + 4 {
                return true;
            }
            let p = DstProxyPacket { buf: packet };
            proto = p.protocol();
            src_addr = p.src_addr();
            src_port = p.src_port();
            dst_port = p.dst_port();
        }
        match proto {
            6 => {
                // C# `WriteTcp`
                let key = (src_addr, src_port as u32);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr || c.port != dst_port,
                    None => true,
                };
                if need_new {
                    let p = DstProxyPacket { buf: packet };
                    // 仅纯 SYN 包建立映射
                    if !p.is_only_syn() {
                        return true;
                    }
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: dst_port,
                            fin: false,
                        },
                    );
                }
                let fin_or_rst = {
                    let p = DstProxyPacket { buf: packet };
                    p.tcp_flag_fin() || p.tcp_flag_rst()
                };
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                    if fin_or_rst {
                        c.fin = true;
                    }
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_port(self.proxy_port);
                p.set_dst_addr(self.tun_ip);
                true
            }
            17 => {
                // C# `WriteUdp`：UDP 每次都建映射（`Fin = true`）
                let key = (src_addr, src_port as u32);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr || c.port != dst_port,
                    None => true,
                };
                if need_new {
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: dst_port,
                            fin: true,
                        },
                    );
                }
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_port(self.proxy_port);
                p.set_dst_addr(self.tun_ip);
                true
            }
            1 => {
                // C# `WriteIcmp`：只有 echo request（type 8）处理，先探活，通不了就丢
                let (icmp_type, icmp_id) = {
                    let p = DstProxyPacket { buf: packet };
                    (p.icmp_type(), p.icmp_id())
                };
                if icmp_type != 8 {
                    return true;
                }
                let need_ping = match self.icmp_map.get(&dst_addr) {
                    None => true,
                    Some(st) => st.times > 5 || now_ms.saturating_sub(st.last_time) > 15_000,
                };
                if need_ping {
                    let ok = ping(Ipv4Addr::from(dst_addr));
                    let st = self.icmp_map.entry(dst_addr).or_default();
                    st.reachable = ok;
                    st.times = 0;
                }
                if let Some(st) = self.icmp_map.get_mut(&dst_addr) {
                    st.times += 1;
                    st.last_time = now_ms;
                    if !st.reachable {
                        return false; // C# `if (state.Status != IPStatus.Success) return false`
                    }
                }
                let key = (src_addr, icmp_id);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr,
                    None => true,
                };
                if need_new {
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: 0,
                            fin: true,
                        },
                    );
                }
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_addr(self.tun_ip);
                true
            }
            _ => true,
        }
    }

    /// C# `ClearTask`（30s 一轮）：`dic` 里 `Fin && 超过 TimeOut(60s)` 的删掉；`icmpMap` 里 30s 未更新的删掉。
    pub fn clear_expired(&mut self, now_ms: u64) {
        const TIME_OUT: u64 = 60 * 1000;
        self.dic
            .retain(|_, c| !(c.fin && now_ms.saturating_sub(c.last_time) > TIME_OUT));
        self.icmp_map
            .retain(|_, s| now_ms.saturating_sub(s.last_time) <= 30 * 1000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn mapping() -> LinkerDstMapping {
        let mut m = LinkerDstMapping::new();
        // 假网段 10.18.18.0/24 ↔ 真网段 192.168.1.0/24
        m.set_dsts(&[DstMapInfo {
            fake_ip: ip(10, 18, 18, 0),
            real_ip: ip(192, 168, 1, 0),
            prefix_length: 24,
        }]);
        m
    }

    #[test]
    fn set_dsts_and_get_real_dst_match_csharp() {
        let m = mapping();
        assert!(!m.is_empty());
        assert_eq!(m.get_real_dst(ip(10, 18, 18, 9)), ip(192, 168, 1, 9));
        // 不在假网段 → 原样返回
        assert_eq!(m.get_real_dst(ip(10, 18, 19, 9)), ip(10, 18, 19, 9));
        // 空映射表 → 原样
        let empty = LinkerDstMapping::new();
        assert!(empty.is_empty());
        assert_eq!(empty.get_real_dst(ip(10, 18, 18, 9)), ip(10, 18, 18, 9));
        // 再设空数组 = 清空
        let mut m2 = mapping();
        m2.set_dsts(&[]);
        assert!(m2.is_empty());
        assert_eq!(m2.nat_count(), 0);
    }

    #[test]
    fn to_real_dst_rewrites_and_records_nat() {
        let mut m = mapping();
        // 出向（写网卡前）：dst 10.18.18.9 → 192.168.1.9，并记 nat[192.168.1.9]=10.18.18.9
        let mut p = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        m.to_real_dst(&mut p);
        assert_eq!(&p[16..20], &[192, 168, 1, 9]);
        assert_eq!(m.nat_count(), 1);

        // 回程（从网卡读出）：src 192.168.1.9 → 10.18.18.9
        let mut r = ipv4_packet([192, 168, 1, 9], [10, 18, 18, 2]);
        m.to_fake_dst(&mut r);
        assert_eq!(&r[12..16], &[10, 18, 18, 9]);
        // 不在 NAT 表的源地址不动
        let mut other = ipv4_packet([192, 168, 1, 200], [10, 18, 18, 2]);
        m.to_fake_dst(&mut other);
        assert_eq!(&other[12..16], &[192, 168, 1, 200]);

        // 重复同一目的地址：nat_count 不再增长（已记过同一映射）
        let mut p2 = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        m.to_real_dst(&mut p2);
        assert_eq!(m.nat_count(), 1);
        assert_eq!(&p2[16..20], &[192, 168, 1, 9]);
    }

    #[test]
    fn to_real_dst_skips_cast_and_non_ipv4_and_empty() {
        // 广播/多播目的不改（C# `DstAddrSpan.IsCast()` 直接 return）
        let mut m = mapping();
        let mut b = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 255]);
        m.to_real_dst(&mut b);
        assert_eq!(&b[16..20], &[10, 18, 18, 255]);
        let mut mc = ipv4_packet([10, 18, 18, 2], [239, 255, 255, 250]);
        m.to_real_dst(&mut mc);
        assert_eq!(&mc[16..20], &[239, 255, 255, 250]);
        assert_eq!(m.nat_count(), 0);

        // 非 IPv4（version 6）不改
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[16..20].copy_from_slice(&[10, 18, 18, 9]);
        m.to_real_dst(&mut v6);
        assert_eq!(&v6[16..20], &[10, 18, 18, 9]);

        // 无映射表：出向/入向都不改
        let mut e = LinkerDstMapping::new();
        let mut p = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        e.to_real_dst(&mut p);
        assert_eq!(&p[16..20], &[10, 18, 18, 9]);
        let mut r = ipv4_packet([192, 168, 1, 9], [10, 18, 18, 2]);
        e.to_fake_dst(&mut r);
        assert_eq!(&r[12..16], &[192, 168, 1, 9]);
    }

    #[test]
    fn dst_maps_from_lans_matches_csharp_setmaps_filter() {
        use crate::tuntap_signal::LanInfo;
        let lan = |ip: [u8; 4], map_ip: [u8; 4], prefix: u8, map_prefix: u8, disabled: bool| LanInfo {
            ip: Some(ip),
            prefix_length: prefix,
            disabled,
            map_ip: Some(map_ip),
            map_prefix_length: map_prefix,
            ..Default::default()
        };
        let lans = vec![
            // 正常：假 10.18.18.0/24 → 真 192.168.1.0/24（前缀取 MapPrefixLength）
            lan([10, 18, 18, 0], [192, 168, 1, 0], 24, 24, false),
            // MapIP = Any → 跳过
            lan([10, 18, 19, 0], [0, 0, 0, 0], 24, 24, false),
            // 禁用 → 跳过
            lan([10, 18, 20, 0], [192, 168, 2, 0], 24, 16, true),
            // IP = Any → 跳过
            lan([0, 0, 0, 0], [192, 168, 3, 0], 24, 24, false),
        ];
        let maps = dst_maps_from_lans(&lans);
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].fake_ip, ip(10, 18, 18, 0));
        assert_eq!(maps[0].real_ip, ip(192, 168, 1, 0));
        assert_eq!(maps[0].prefix_length, 24);
    }
}

#[cfg(test)]
mod dst_proxy_tests {
    use super::*;

    const TUN: Ipv4Addr = Ipv4Addr::new(10, 18, 18, 2);
    const PROXY_PORT: u16 = 40000;

    fn pkt(protocol: u8, src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn tcp(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, flag: u8) -> Vec<u8> {
        let mut p = pkt(6, src, sp, dst, dp);
        p[20 + 13] = flag; // TCP flags（ihl=20）
        p
    }

    fn proxy() -> LinkerDstProxy {
        let mut d = LinkerDstProxy::new();
        assert!(d.setup(TUN, PROXY_PORT, &[(Ipv4Addr::new(192, 168, 1, 0), 24)]));
        d
    }

    #[test]
    fn setup_and_shutdown_match_csharp() {
        let mut d = LinkerDstProxy::new();
        assert!(!d.is_running());
        // 空目标列表 → 不起（C# 返回 false、清空 lans/dic）
        assert!(!d.setup(TUN, PROXY_PORT, &[]));
        assert!(!d.is_running());

        assert!(d.setup(TUN, PROXY_PORT, &[(Ipv4Addr::new(192, 168, 1, 0), 24)]));
        assert!(d.is_running());
        assert_eq!(d.proxy_port(), PROXY_PORT);
        d.shutdown();
        assert!(!d.is_running());
        assert_eq!(d.cache_len(), 0);
    }

    #[test]
    fn tcp_only_syn_creates_mapping_and_reply_restores_source() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let lan = [192, 168, 1, 9];
        let me = [10, 18, 18, 2];

        // 非纯 SYN（ACK）→ 不建映射、不改包、放行
        let mut p = tcp(me, 50000, lan, 80, 0x10);
        let before = p.clone();
        assert!(d.write(&mut p, 1_000, &mut ping));
        assert_eq!(p, before);
        assert_eq!(d.cache_len(), 0);

        // 纯 SYN → 建映射并把目的改成 tunIp:proxyPort
        let mut syn = tcp(me, 50000, lan, 80, 0x02);
        assert!(d.write(&mut syn, 1_000, &mut ping));
        assert_eq!(&syn[16..20], &[10, 18, 18, 2]);
        assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), PROXY_PORT);
        assert_eq!(d.cache_len(), 1);

        // 回包（从代理端口发出）→ Read 把源地址/源端口还原成原目标
        let mut reply = tcp(me, PROXY_PORT, me, 50000, 0x12);
        d.read(&mut reply, 1_100);
        assert_eq!(&reply[12..16], &lan);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 80);

        // 目的不在 LAN 网段 → 完全不碰
        let mut other = tcp(me, 50000, [8, 8, 8, 8], 80, 0x02);
        let before = other.clone();
        assert!(d.write(&mut other, 1_200, &mut ping));
        assert_eq!(other, before);
        // 目的 = tunIp 自身 / 广播 → 不碰（C# `DstAddr == tunIp || IsCast`）
        let mut selfp = tcp(me, 50000, [10, 18, 18, 2], 80, 0x02);
        let before = selfp.clone();
        assert!(d.write(&mut selfp, 1_200, &mut ping));
        assert_eq!(selfp, before);
        let mut bc = tcp(me, 50000, [192, 168, 1, 255], 80, 0x02);
        let before = bc.clone();
        assert!(d.write(&mut bc, 1_200, &mut ping));
        assert_eq!(bc, before);
    }

    #[test]
    fn udp_always_maps_and_marks_fin() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let me = [10, 18, 18, 2];
        let lan = [192, 168, 1, 7];

        let mut u = pkt(17, me, 51000, lan, 53);
        assert!(d.write(&mut u, 1_000, &mut ping));
        assert_eq!(&u[16..20], &[10, 18, 18, 2]);
        assert_eq!(u16::from_be_bytes([u[22], u[23]]), PROXY_PORT);
        assert_eq!(d.cache_len(), 1);

        // 同一源的第二包（即使不是"SYN"，UDP 没这概念）→ 仍是映射到 proxyPort
        let mut u2 = pkt(17, me, 51000, lan, 53);
        assert!(d.write(&mut u2, 1_100, &mut ping));
        assert_eq!(u16::from_be_bytes([u2[22], u2[23]]), PROXY_PORT);

        // 回包还原
        let mut reply = pkt(17, me, PROXY_PORT, me, 51000);
        d.read(&mut reply, 1_200);
        assert_eq!(&reply[12..16], &lan);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 53);
    }

    #[test]
    fn icmp_probe_gates_packet_and_rewrites_dst() {
        let me = [10, 18, 18, 2];
        let lan = [192, 168, 1, 20];

        // 1) 探活失败 → Write 返回 false（丢包）
        let mut d = proxy();
        let mut ping_fail = |_: Ipv4Addr| false;
        let mut e = pkt(1, me, 0, lan, 0);
        e[20] = 8; // echo request
        e[4..8].copy_from_slice(&[0, 0, 0, 0x12]); // C# `IcmpId` 读的是 IP 头 offset 4..8
        assert!(!d.write(&mut e, 1_000, &mut ping_fail), "探活不通 → 丢");

        // 2) 探活成功 → 放行并把目的改成 tunIp（端口不动）
        let mut d2 = proxy();
        let mut ping_ok = |_: Ipv4Addr| true;
        let mut e2 = pkt(1, me, 0, lan, 0);
        e2[20] = 8;
        e2[4..8].copy_from_slice(&[0, 0, 0, 0x12]);
        assert!(d2.write(&mut e2, 1_000, &mut ping_ok));
        assert_eq!(&e2[16..20], &[10, 18, 18, 2]);
        assert_eq!(d2.cache_len(), 1, "ICMP 也进 dic（key = 源 IP + IcmpId）");

        // 3) 非 echo request（type 0 = reply）→ 不处理，原样放行
        let mut d3 = proxy();
        let mut e3 = pkt(1, me, 0, lan, 0);
        e3[20] = 0;
        let before = e3.clone();
        assert!(d3.write(&mut e3, 1_000, &mut ping_ok));
        assert_eq!(e3, before);
        assert_eq!(d3.cache_len(), 0);
    }

    #[test]
    fn clear_expired_drops_finished_and_icmp_entries() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let me = [10, 18, 18, 2];

        // UDP → 建映射且 `Fin = true`（60s 过期）
        let mut u = pkt(17, me, 52000, [192, 168, 1, 7], 53);
        assert!(d.write(&mut u, 1_000, &mut ping));
        assert_eq!(d.cache_len(), 1);
        d.clear_expired(1_000 + 60_001);
        assert_eq!(d.cache_len(), 0, "Fin 且超过 60s → 摘掉");

        // 未 Fin 的 TCP 映射（还没 FIN/RST）→ 不按 60s 摘
        let mut syn = tcp(me, 52001, [192, 168, 1, 9], 80, 0x02);
        assert!(d.write(&mut syn, 1_000, &mut ping));
        assert_eq!(d.cache_len(), 1);
        d.clear_expired(1_000 + 10 * 60_000);
        assert_eq!(d.cache_len(), 1, "未 Fin 的映射保留");
        // 收到 FIN 后 → 下次清理摘掉
        let mut fin = tcp(me, 52001, [192, 168, 1, 9], 80, 0x11);
        assert!(d.write(&mut fin, 2_000, &mut ping));
        d.clear_expired(2_000 + 60_001);
        assert_eq!(d.cache_len(), 0);

        // ICMP 状态 30s 未更新 → 摘掉
        let mut e = pkt(1, me, 0, [192, 168, 1, 20], 0);
        e[20] = 8;
        e[4..8].copy_from_slice(&[0, 0, 0, 0x33]);
        assert!(d.write(&mut e, 10_000, &mut ping));
        assert_eq!(d.icmp_map.len(), 1);
        d.clear_expired(10_000 + 30_001);
        assert!(d.icmp_map.is_empty(), "icmp 30s 过期");
    }
}
