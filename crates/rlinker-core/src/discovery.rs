//! 局域网发现中继（对齐 C# `linker.discovery`）。
//!
//! 参考文件（C# 侧 `src/linker.discovery/`）：
//! - `DiscoveryProtocolPresets.cs`：6 个预设（mDNS / SSDP / LLMNR / NBNS / WS-Discovery / Hikvision-SADP）；
//! - `DiscoveryProtocolInfo.cs` / `DiscoveryProtocolType.cs`：协议描述（`Type` 枚举 `Multicast = 0` / `Broadcast = 1`）；
//! - `DiscoveryProtocolHelper.cs`：`IsAny` / `IsMulticast` / `IsLinkLocal` 等地址判定。
//!
//! 第 138 步：先落「协议目录 + 地址判定」的纯逻辑部分（1:1 照抄常量与判定）；
//! `DiscoveryRelaySession`（真实 UPD 收发 + 载荷地址重写）在后续步骤接入。

use std::net::Ipv4Addr;

/// C# `DiscoveryProtocolType`（`Multicast = 0` / `Broadcast = 1`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryProtocolType {
    Multicast,
    Broadcast,
}

impl DiscoveryProtocolType {
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Multicast => 0,
            Self::Broadcast => 1,
        }
    }
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Multicast),
            1 => Some(Self::Broadcast),
            _ => None,
        }
    }
}

/// C# `DiscoveryProtocolInfo`（`Handler` 是运行期对象，不在此列）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProtocolInfo {
    pub name: String,
    pub address: Ipv4Addr,
    pub port: u16,
    pub type_: DiscoveryProtocolType,
    /// 默认 255（C# `Ttl { get; set; } = 255`）
    pub ttl: u8,
    pub disabled: bool,
    pub lan_ips: Vec<Ipv4Addr>,
    pub remark: String,
}

/// C# `DiscoveryProtocolHelper.IsAny`：`IPAddress.Any`（0.0.0.0）或 `IPAddress.None`（255.255.255.255）。
pub fn is_any(addr: Ipv4Addr) -> bool {
    addr == Ipv4Addr::UNSPECIFIED || addr == Ipv4Addr::BROADCAST
}

/// C# `DiscoveryProtocolHelper.IsMulticast`：首字节 224..=239。
pub fn is_multicast(addr: Ipv4Addr) -> bool {
    (224..=239).contains(&addr.octets()[0])
}

/// C# `DiscoveryProtocolHelper.IsLinkLocal`：`169.254.0.0/16`。
pub fn is_link_local(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 169 && o[1] == 254
}

/// C# `DiscoveryProtocolPresets.CreateDefault()`（顺序 / 地址 / 端口 / 类型 / TTL / 备注逐项照抄）。
pub fn presets() -> Vec<DiscoveryProtocolInfo> {
    fn p(
        name: &str,
        address: [u8; 4],
        port: u16,
        type_: DiscoveryProtocolType,
        ttl: u8,
        remark: &str,
    ) -> DiscoveryProtocolInfo {
        DiscoveryProtocolInfo {
            name: name.to_string(),
            address: Ipv4Addr::new(address[0], address[1], address[2], address[3]),
            port,
            type_,
            ttl,
            disabled: false,
            lan_ips: Vec::new(),
            remark: remark.to_string(),
        }
    }
    use DiscoveryProtocolType::{Broadcast, Multicast};
    vec![
        p(
            "mDNS",
            [224, 0, 0, 251],
            5353,
            Multicast,
            255,
            "Bonjour, DNS-SD, printers, and local services",
        ),
        p(
            "SSDP",
            [239, 255, 255, 250],
            1900,
            Multicast,
            4,
            "UPnP, DLNA, routers, NAS, and media devices",
        ),
        p(
            "LLMNR",
            [224, 0, 0, 252],
            5355,
            Multicast,
            255,
            "Windows link-local multicast name resolution",
        ),
        p(
            "NBNS",
            [255, 255, 255, 255],
            137,
            Broadcast,
            255,
            "NetBIOS name service and legacy Windows discovery",
        ),
        p(
            "WS-Discovery",
            [239, 255, 255, 250],
            3702,
            Multicast,
            4,
            "ONVIF, printers, and Windows network discovery",
        ),
        p(
            "Hikvision-SADP",
            [239, 255, 255, 250],
            37020,
            Multicast,
            4,
            "Hikvision SADP transparent discovery relay",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_match_csharp_discovery_protocol_presets() {
        let list = presets();
        assert_eq!(list.len(), 6);
        let names: Vec<&str> = list.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "mDNS",
                "SSDP",
                "LLMNR",
                "NBNS",
                "WS-Discovery",
                "Hikvision-SADP"
            ]
        );
        let mdns = &list[0];
        assert_eq!(mdns.address, Ipv4Addr::new(224, 0, 0, 251));
        assert_eq!(mdns.port, 5353);
        assert_eq!(mdns.type_, DiscoveryProtocolType::Multicast);
        assert_eq!(mdns.ttl, 255);
        assert!(!mdns.disabled);
        assert!(mdns.lan_ips.is_empty());
        assert_eq!(mdns.remark, "Bonjour, DNS-SD, printers, and local services");

        let ssdp = &list[1];
        assert_eq!(ssdp.port, 1900);
        assert_eq!(ssdp.ttl, 4);

        let llmnr = &list[2];
        assert_eq!(llmnr.address, Ipv4Addr::new(224, 0, 0, 252));
        assert_eq!(llmnr.port, 5355);

        let nbns = &list[3];
        assert_eq!(nbns.address, Ipv4Addr::BROADCAST);
        assert_eq!(nbns.port, 137);
        assert_eq!(nbns.type_, DiscoveryProtocolType::Broadcast);
        assert_eq!(nbns.ttl, 255);

        let ws = &list[4];
        assert_eq!(ws.port, 3702);
        assert_eq!(ws.ttl, 4);

        let sadp = &list[5];
        assert_eq!(sadp.port, 37020);
    }

    #[test]
    fn helper_predicates_match_csharp() {
        assert!(is_any(Ipv4Addr::UNSPECIFIED));
        assert!(is_any(Ipv4Addr::BROADCAST));
        assert!(!is_any(Ipv4Addr::new(10, 0, 0, 1)));

        assert!(is_multicast(Ipv4Addr::new(224, 0, 0, 251)));
        assert!(is_multicast(Ipv4Addr::new(239, 255, 255, 250)));
        assert!(!is_multicast(Ipv4Addr::new(223, 255, 255, 255)));
        assert!(!is_multicast(Ipv4Addr::new(240, 0, 0, 1)));

        assert!(is_link_local(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!is_link_local(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn protocol_type_roundtrip() {
        assert_eq!(DiscoveryProtocolType::Multicast.as_i32(), 0);
        assert_eq!(DiscoveryProtocolType::Broadcast.as_i32(), 1);
        assert_eq!(
            DiscoveryProtocolType::from_i32(0),
            Some(DiscoveryProtocolType::Multicast)
        );
        assert_eq!(
            DiscoveryProtocolType::from_i32(1),
            Some(DiscoveryProtocolType::Broadcast)
        );
        assert_eq!(DiscoveryProtocolType::from_i32(2), None);
    }
}
