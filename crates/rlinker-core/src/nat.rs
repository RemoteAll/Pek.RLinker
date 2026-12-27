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
