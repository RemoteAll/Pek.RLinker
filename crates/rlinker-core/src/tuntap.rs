//! 虚拟网卡（tuntap）纯逻辑：数据包解包 / 地址分类 / 前缀与子网换算 / IP→隧道连接表。
//!
//! 对齐 C#：
//! - `linker.tun\device\ILinkerTunDevice.cs` 的 `LinkerTunDevicPacket.Unpacket`（`pad` 预留头，默认 4）；
//! - `linker.libs\extends\IPEndPointExtends.cs` 的 `IsCast` / `IsBroadcast` / `IsMulticast`；
//! - `linker.libs\NetworkHelper.cs` 的 `ToValue` / `ToIP` / `ToPrefixValue` / `ToPrefixLength` /
//!   `ToNetworkValue` / `FindNearestMultiple` / `FindSubNetworkCidr`；
//! - `linker.messenger.tuntap\cidr\TuntapCidrConnectionManager.cs`（IP → 隧道连接的表，带版本号）。
//!
//! 与 C# 的已知差异：`to_prefix_value` 对 `prefix_len > 32` 直接钳到 `u32::MAX`（C# 的移位会绕回低位）。

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// C# `LinkerTunDevicPacket.Unpacket` 默认的预留头（wintun 需要 4 字节）。
pub const DEFAULT_PAD: usize = 4;

/// C# `LinkerTunDevicPacket.Unpacket` 的解包结果（只保留线格式需要的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunPacket {
    /// IP 版本（`span[0] >> 4 & 0xF`）
    pub version: u8,
    /// 协议号（`span[9]`；IPv4 头里的 `Protocol`）
    pub protocol_type: u8,
    /// 源 IP（`span[12..16]`）
    pub src_ip: [u8; 4],
    /// 目标 IP（`span[16..20]`）
    pub dst_ip: [u8; 4],
    /// 传入的长度（含 `pad`；C# `LinkerTunDevicPacket.Length`）
    pub length: usize,
    /// `RawPacket.Length`（C# 里固定按 `Length - 4` 算，与 `pad` 无关）
    pub raw_len: usize,
}

impl TunPacket {
    /// C# `LinkerTunDevicPacket.Unpacket(buffer, offset, length, pad)`。
    ///
    /// 注意 C# 这里**总是按 IPv4 偏移**取 `ProtocolType` / `SrcIp` / `DstIp`（IPv6 包也只是读前 20 字节），
    /// 照抄这个行为：IPv6 的 `version` 会正确得到 6，`dst_ip[0] == 0xFF` 时 `ipv6_multicast()` 为真。
    pub fn unpack(buf: &[u8], pad: usize) -> Option<Self> {
        let length = buf.len();
        let ip_packet = buf.get(pad..length)?;
        if ip_packet.len() < 20 {
            return None;
        }
        let mut src_ip = [0u8; 4];
        let mut dst_ip = [0u8; 4];
        src_ip.copy_from_slice(&ip_packet[12..16]);
        dst_ip.copy_from_slice(&ip_packet[16..20]);
        Some(Self {
            version: (ip_packet[0] >> 4) & 0x0f,
            protocol_type: ip_packet[9],
            src_ip,
            dst_ip,
            length,
            raw_len: length.saturating_sub(4),
        })
    }

    /// C# `IPV4Broadcast`：`Version == 4 && DstIp.IsCast()`。
    pub fn ipv4_broadcast(&self) -> bool {
        self.version == 4 && is_cast(&self.dst_ip)
    }

    /// C# `IPV6Multicast`：`Version == 6 && DstIp[0] == 0xFF`。
    pub fn ipv6_multicast(&self) -> bool {
        self.version == 6 && self.dst_ip[0] == 0xFF
    }

    /// 目标 IP 的 big-endian 数值（C# `BinaryPrimitives.ReadUInt32BigEndian(packet.DstIp.Span[^4..])`）。
    pub fn dst_value(&self) -> u32 {
        to_value(&self.dst_ip)
    }
}

/// C# `IsBroadcast`：`address[3] == 255 || ReadUInt32BigEndian(address) == 0xFFFFFFFF`。
pub fn is_broadcast(addr: &[u8; 4]) -> bool {
    addr[3] == 255 || to_value(addr) == 0xffff_ffff
}

/// C# `IsMulticast`：`address[0] >= 0xE0 && address[0] <= 0xEF`。
pub fn is_multicast(addr: &[u8; 4]) -> bool {
    (0xE0..=0xEF).contains(&addr[0])
}

/// C# `IsCast`：`IsBroadcast || IsMulticast`。
pub fn is_cast(addr: &[u8; 4]) -> bool {
    is_broadcast(addr) || is_multicast(addr)
}

/// C# `NetworkHelper.ToValue`：四字节大端当 `u32`。
pub fn to_value(addr: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*addr)
}

/// C# `NetworkHelper.ToIP(uint)`：`new IPAddress(ReverseEndianness(value))`（打印成 value 的大端四字节）。
pub fn to_ip(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value)
}

/// C# `NetworkHelper.ToPrefixValue(prefixLength)`：`0` → 0；否则 `0xffffffff << (32 - prefixLength)`。
pub fn to_prefix_value(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        // C# 对 32 也是 0xffffffff；> 32 时 C# 移位会绕回，这里钳到全 1（偏差，已记模块注释）
        u32::MAX
    } else {
        0xffff_ffffu32 << (32 - prefix_len)
    }
}

/// C# `NetworkHelper.ToPrefixLength(uint)`：`PopCount`。
pub fn to_prefix_length(prefix_value: u32) -> u8 {
    prefix_value.count_ones() as u8
}

/// C# `NetworkHelper.ToNetworkValue(uint ip, byte prefixLength)`。
pub fn to_network_value(ip: u32, prefix_len: u8) -> u32 {
    ip & to_prefix_value(prefix_len)
}

/// C# `NetworkHelper.FindNearestMultiple(originStart, prefixLength)`。
pub fn find_nearest_multiple(origin_start: u32, prefix_len: u8) -> u32 {
    let ratio = 1u32 << (32 - prefix_len as u32);
    if ratio == 0 {
        return origin_start & !(ratio - 1);
    }
    let lower = (origin_start / ratio) * ratio;
    let upper = lower.wrapping_add(ratio);
    if origin_start - lower <= upper - origin_start {
        lower
    } else {
        upper
    }
}

/// C# `NetworkHelper.FindNearestPowerOfTwo`（私有）：找最近的 2 的幂（`<= 1` 返回 1）。
pub fn find_nearest_power_of_two(number: u32) -> u32 {
    if number <= 1 {
        return 1;
    }
    let highest_bit = 31 - number.leading_zeros();
    let lower = 1u32 << highest_bit;
    if highest_bit >= 31 {
        return lower;
    }
    let upper = 1u32 << (highest_bit + 1);
    if number - lower <= upper - number {
        lower
    } else {
        upper
    }
}

/// C# `NetworkHelper.FindSubNetworkCidr(mainPrefixLength, start, end)`：
/// 在主网段内按 `[start, end]` 找最接近的子网段，返回 `(网络号, 前缀长度)`。
pub fn find_sub_network_cidr(
    main_prefix_len: u8,
    start: &[u8; 4],
    end: &[u8; 4],
) -> ([u8; 4], u8) {
    let main_prefix_value = to_prefix_value(main_prefix_len);
    let start_value = to_value(start);
    let end_value = to_value(end);
    let origin_start = start_value & !main_prefix_value;
    let origin_end = end_value & !main_prefix_value;

    let nearest_pow2 = find_nearest_power_of_two(origin_end.wrapping_sub(origin_start).wrapping_add(1));
    let prefix_len = 32u32.saturating_sub(nearest_pow2.trailing_zeros()) as u8;
    let sub_value = find_nearest_multiple(origin_start, prefix_len);
    let network_value = (start_value & main_prefix_value) | sub_value;
    (to_ip(network_value).octets(), prefix_len)
}

/// C# `linker.messenger.tuntap\cidr\TuntapCidrConnectionManager`：
/// **IP 值 → 对端机 ID** 的表（C# 存的是 `ITunnelConnection`；这里只留机 ID，连接本体在 rt 层保管）。
///
/// 关键语义照抄：每次改动都 `bump()` 版本号（C# `VersionManager`，供上层做缓存失效）。
#[derive(Default, Debug)]
pub struct CidrConnectionTable {
    connections: HashMap<u32, String>,
    version: u64,
}

impl CidrConnectionTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// C# `Version.Increment()`：每次改动 +1（`Clear` 也算，与 C# 一致）。
    pub fn version(&self) -> u64 {
        self.version
    }
    fn bump(&mut self) {
        self.version = self.version.wrapping_add(1);
    }

    /// C# `Add(ip, connection)`：`AddOrUpdate`（同 key 覆盖）。
    pub fn add(&mut self, ip: u32, machine_id: &str) {
        self.connections.insert(ip, machine_id.to_string());
        self.bump();
    }

    /// C# `Update(connection)`：把属于该机的所有 key 改指向新连接。
    pub fn update(&mut self, machine_id: &str) {
        for v in self.connections.values_mut() {
            if v == machine_id {
                *v = machine_id.to_string();
            }
        }
        self.bump();
    }

    /// C# `Remove(ip)`。
    pub fn remove_ip(&mut self, ip: u32) {
        self.connections.remove(&ip);
        self.bump();
    }

    /// C# `Remove(machineId)`。
    pub fn remove_machine(&mut self, machine_id: &str) {
        self.connections.retain(|_, v| v != machine_id);
        self.bump();
    }

    /// C# `RemoveNotMachine(ip, machineId)`：该 IP 若属于别的机器就删掉。
    pub fn remove_not_machine(&mut self, ip: u32, machine_id: &str) {
        if let Some(v) = self.connections.get(&ip) {
            if v != machine_id {
                self.connections.remove(&ip);
            }
        }
        self.bump();
    }

    /// C# `RemoveNotMachine(network, maskValue, machineId)`：网段内属于别的机器的条目删掉。
    pub fn remove_not_machine_network(&mut self, network: u32, mask_value: u32, machine_id: &str) {
        self.connections
            .retain(|k, v| (*k & mask_value) != network || v == machine_id);
        self.bump();
    }

    /// C# `TryGet(ip, out connection)`。
    pub fn try_get(&self, ip: u32) -> Option<&str> {
        self.connections.get(&ip).map(|s| s.as_str())
    }

    /// C# `Clear()`。
    pub fn clear(&mut self) {
        self.connections.clear();
        self.bump();
    }

    pub fn len(&self) -> usize {
        self.connections.len()
    }
    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_classification_matches_csharp() {
        assert!(is_cast(&[255, 255, 255, 255]));
        assert!(is_broadcast(&[192, 168, 1, 255]));
        assert!(is_multicast(&[224, 0, 0, 1]));
        assert!(is_cast(&[239, 255, 255, 255]));
        assert!(!is_cast(&[240, 0, 0, 1]));
        assert!(!is_cast(&[10, 0, 0, 1]));
    }

    #[test]
    fn prefix_and_network_math_matches_csharp() {
        assert_eq!(to_prefix_value(0), 0);
        assert_eq!(to_prefix_value(24), 4_294_967_040);
        assert_eq!(to_prefix_value(32), 4_294_967_295);
        assert_eq!(to_prefix_length(to_prefix_value(24)), 24);
        assert_eq!(to_value(&[10, 0, 0, 1]), 167_772_161);
        assert_eq!(to_ip(167_772_161), Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(to_network_value(to_value(&[192, 168, 1, 130]), 24), 3_232_235_776);
        assert_eq!(find_nearest_multiple(0x00a8_0182, 25), 11_010_432);
    }

    #[test]
    fn find_sub_network_cidr_matches_csharp() {
        assert_eq!(
            find_sub_network_cidr(24, &[192, 168, 1, 1], &[192, 168, 1, 10]),
            ([192, 168, 1, 0], 29)
        );
        assert_eq!(
            find_sub_network_cidr(24, &[192, 168, 1, 0], &[192, 168, 1, 255]),
            ([192, 168, 1, 0], 24)
        );
        assert_eq!(
            find_sub_network_cidr(16, &[10, 0, 5, 1], &[10, 0, 5, 200]),
            ([10, 0, 5, 0], 24)
        );
        assert_eq!(
            find_sub_network_cidr(24, &[172, 16, 3, 64], &[172, 16, 3, 191]),
            ([172, 16, 3, 0], 25)
        );
    }

    #[test]
    fn tun_packet_unpack_matches_csharp() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 255]);
        let mut buf = vec![0x11u8, 0x22, 0x33, 0x44];
        buf.extend_from_slice(&pkt);
        let p = TunPacket::unpack(&buf, DEFAULT_PAD).unwrap();
        assert_eq!(p.version, 4);
        assert_eq!(p.protocol_type, 6);
        assert_eq!(p.src_ip, [10, 0, 0, 1]);
        assert_eq!(p.dst_ip, [10, 0, 0, 255]);
        assert_eq!(p.length, 24);
        assert_eq!(p.raw_len, 20);
        assert!(p.ipv4_broadcast());
        assert!(!p.ipv6_multicast());
        // IPv6 多播：version=6 且 dst[0]=0xFF
        let mut v6 = vec![0u8; 4 + 24];
        v6[4] = 0x60;
        v6[4 + 16..4 + 20].copy_from_slice(&[0xff, 0x02, 0, 0]);
        let p6 = TunPacket::unpack(&v6, 4).unwrap();
        assert_eq!(p6.version, 6);
        assert!(p6.ipv6_multicast());
        assert!(!p6.ipv4_broadcast());
    }

    #[test]
    fn cidr_connection_table_semantics() {
        let mut t = CidrConnectionTable::new();
        t.add(1, "A");
        t.add(2, "A");
        t.add(3, "B");
        assert_eq!(t.version(), 3);
        assert_eq!(t.try_get(1), Some("A"));
        t.update("A");
        t.remove_not_machine(3, "A");
        assert_eq!(t.len(), 2, "3 属于 B，应被 remove_not_machine 删掉；1/2 仍属 A");
        t.remove_machine("A");
        assert!(t.is_empty());
        t.add(0x0a00_0001, "B");
        // 10.0.0.0/24 里属于 B 的保留，其它机器的删掉
        t.remove_not_machine_network(0x0a00_0000, to_prefix_value(24), "C");
        assert_eq!(t.len(), 0);
        t.add(5, "C");
        t.remove_machine("C");
        assert!(t.is_empty());
        t.clear();
    }
}
