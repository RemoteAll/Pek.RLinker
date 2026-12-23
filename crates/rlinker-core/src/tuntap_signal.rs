//! 虚拟网卡（tuntap）消息层：messenger id 表、开关/状态枚举、配置交换消息体的 MemoryPack 线格式。
//!
//! 对齐 C#：
//! - `linker.messenger.tuntap\messenger\TuntapMessengerIds.cs`（2200~2221 + None 2299）
//! - `linker.messenger.tuntap\Config.cs`（`TuntapStatus` / `TuntapSwitch` / `TuntapVlsmStatus`
//!   / `TuntapVeaLanIPAddress` / `TuntapVeaLanIPAddressList`）
//! - `linker.messenger.tuntap\lease\LeaseServerTreansfer.cs`（`LeaseInfo` / `LeaseSubInfo`）
//! - `linker.messenger.serializer.memorypack\TuntapSerializer.cs`（各 Formatter 的字段顺序与 member 数）
//!
//! 已实现线格式（其余类型沿用 C# 字段顺序后再补）：
//! - `TuntapVeaLanIPAddress`（5 成员）——`TuntapCidrDecenterManager.SetIPs` 用
//! - `TuntapVeaLanIPAddressList`（4 成员）
//! - `LeaseInfo`（8 成员）/ `LeaseSubInfo`（3 成员）——租约分配结果

use crate::memorypack::{MpReader, MpWriter};

// ---------------- TuntapMessengerIds ----------------

pub const TT_RUN: u16 = 2200;
pub const TT_RUN_FORWARD: u16 = 2201;
pub const TT_STOP: u16 = 2202;
pub const TT_STOP_FORWARD: u16 = 2203;
pub const TT_UPDATE: u16 = 2204;
pub const TT_UPDATE_FORWARD: u16 = 2205;
pub const TT_LEASE_ADD_NETWORK: u16 = 2208;
pub const TT_LEASE_GET_NETWORK: u16 = 2209;
pub const TT_LEASE_IP: u16 = 2210;
pub const TT_LEASE_CHANGE: u16 = 2211;
pub const TT_LEASE_CHANGE_FORWARD: u16 = 2212;
pub const TT_LEASE_EXP: u16 = 2213;
pub const TT_SUBSCRIBE_FORWARD_TEST: u16 = 2214;
pub const TT_SUBSCRIBE_FORWARD_TEST_FORWARD: u16 = 2215;
pub const TT_ROUTES: u16 = 2216;
pub const TT_ROUTES_FORWARD: u16 = 2217;
pub const TT_ID: u16 = 2218;
pub const TT_ID_FORWARD: u16 = 2219;
pub const TT_SET_ID: u16 = 2220;
pub const TT_SET_ID_FORWARD: u16 = 2221;
pub const TT_NONE: u16 = 2299;

// ---------------- TuntapStatus / TuntapSwitch / TuntapVlsmStatus ----------------

pub const STATUS_NORMAL: u8 = 0;
pub const STATUS_OPERATING: u8 = 1;
pub const STATUS_RUNNING: u8 = 2;

/// C# `TuntapSwitch`（`int` 位标志）。
pub const SWITCH_GATEWAY: u32 = 1;
pub const SWITCH_SHOW_DELAY: u32 = 2;
pub const SWITCH_UPGRADE: u32 = 4;
pub const SWITCH_AUTO_CONNECT: u32 = 8;
pub const SWITCH_MULTICAST: u32 = 16;
pub const SWITCH_DISABLE_NAT: u32 = 32;
pub const SWITCH_TCP_MERGE: u32 = 64;
pub const SWITCH_INTERFACE_ORDER: u32 = 128;
pub const SWITCH_APP_NAT: u32 = 256;
pub const SWITCH_FAKE_ACK: u32 = 512;
pub const SWITCH_SRC_PROXY: u32 = 1024;

/// C# `TuntapVlsmStatus`（`byte`）。
pub const VLSM_NONE: u8 = 0;
pub const VLSM_DROP: u8 = 1;
pub const VLSM_ONE_WAY: u8 = 2;
pub const VLSM_TWO_WAY: u8 = 4;

// ---------------- TuntapVeaLanIPAddress ----------------

/// C# `TuntapVeaLanIPAddress`（`TuntapSerializer.cs` 的字段顺序：5 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanIpAddress {
    /// IP（小端存值：`NetworkHelper.ToValue` 的 big-endian 读法；C# 注释写「存小端」，实际就是 `ToValue` 的结果）
    pub ip_address: u32,
    pub prefix_length: u8,
    pub mask_value: u32,
    pub network: u32,
    pub broadcast: u32,
}

impl LanIpAddress {
    /// 对应 `TuntapVeaLanIPAddressFormatter.Serialize`（`WriteObjectHeader(5)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(5));
        w.u32(self.ip_address);
        w.u8(self.prefix_length);
        w.u32(self.mask_value);
        w.u32(self.network);
        w.u32(self.broadcast);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TuntapVeaLanIPAddressFormatter.Deserialize`。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            ip_address: r.u32()?,
            prefix_length: r.u8()?,
            mask_value: r.u32()?,
            network: r.u32()?,
            broadcast: r.u32()?,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapVeaLanIPAddressList ----------------

/// C# `TuntapVeaLanIPAddressList`（4 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanIpAddressList {
    pub machine_id: String,
    pub ips: Vec<LanIpAddress>,
    pub dst_ip: u32,
    pub dst_prefix_value: u32,
}

impl LanIpAddressList {
    /// 对应 `TuntapVeaLanIPAddressListFormatter.Serialize`（`WriteObjectHeader(4)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.machine_id));
        w.collection_header(Some(self.ips.len()));
        for ip in &self.ips {
            ip.serialize_into(w);
        }
        w.u32(self.dst_ip);
        w.u32(self.dst_prefix_value);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TuntapVeaLanIPAddressListFormatter.Deserialize`。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let machine_id = r.string()?.unwrap_or_default();
        let mut ips = Vec::new();
        if let Some(n) = r.collection_header()? {
            ips.reserve(n);
            for _ in 0..n {
                if let Some(v) = LanIpAddress::deserialize_from(r)? {
                    ips.push(v);
                }
            }
        }
        let dst_ip = r.u32()?;
        let dst_prefix_value = r.u32()?;
        Ok(Some(Self {
            machine_id,
            ips,
            dst_ip,
            dst_prefix_value,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- LeaseSubInfo / LeaseInfo ----------------

/// C# `LeaseSubInfo`（3 个成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseSubInfo {
    /// `IPAddress`（见 `crate::tunnel_signal` 的地址编码）；`None` = C# 的 `null`，`Some([0,0,0,0])` = `IPAddress.Any`
    pub ip: Option<[u8; 4]>,
    pub prefix_length: u8,
    pub name: String,
}

impl Default for LeaseSubInfo {
    fn default() -> Self {
        // C# `LeaseSubInfo` 默认 `IP = IPAddress.Any`、`PrefixLength = 32`
        Self {
            ip: Some([0, 0, 0, 0]),
            prefix_length: 32,
            name: String::new(),
        }
    }
}

impl LeaseSubInfo {
    /// 对应 `LeaseSubInfoFormatter.Serialize`（`WriteObjectHeader(3)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        write_ipv4(w, self.ip.as_ref());
        w.u8(self.prefix_length);
        w.string(Some(&self.name));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let ip = read_ipv4(r)?;
        let prefix_length = r.u8()?;
        let name = r.string()?.unwrap_or_default();
        Ok(Some(Self {
            ip,
            prefix_length,
            name,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `LeaseInfo`（8 个成员；`count > 3..7` 才读后续字段）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseInfo {
    pub ip: Option<[u8; 4]>,
    pub prefix_length: u8,
    pub name: String,
    pub sub_name: String,
    pub subs: Vec<LeaseSubInfo>,
    pub mtu: i32,
    pub mss_fix: i32,
    pub vlsm_status: u8,
}

impl Default for LeaseInfo {
    fn default() -> Self {
        Self {
            // C# `LeaseInfo` 默认 `IP = IPAddress.Any`
            ip: Some([0, 0, 0, 0]),
            prefix_length: 24,
            name: "linker".to_string(),
            sub_name: String::new(),
            subs: Vec::new(),
            mtu: 1420,
            mss_fix: 0,
            vlsm_status: VLSM_ONE_WAY,
        }
    }
}

impl LeaseInfo {
    /// 对应 `LeaseInfoFormatter.Serialize`（`WriteObjectHeader(8)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(8));
        write_ipv4(w, self.ip.as_ref());
        w.u8(self.prefix_length);
        w.string(Some(&self.name));
        w.string(Some(&self.sub_name));
        w.collection_header(Some(self.subs.len()));
        for s in &self.subs {
            s.serialize_into(w);
        }
        w.i32(self.mtu);
        w.i32(self.mss_fix);
        w.u8(self.vlsm_status);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `LeaseInfoFormatter.Deserialize`：`count > 3` 才读 `SubName`，`> 4` 读 `Subs`，`> 5` 读 `Mtu`，
    /// `> 6` 读 `MssFix`，`> 7` 读 `VlsmStatus`。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let ip = read_ipv4(r)?;
        let prefix_length = r.u8()?;
        let name = r.string()?.unwrap_or_default();
        let mut v = Self {
            ip,
            prefix_length,
            name,
            ..Default::default()
        };
        if count > 3 {
            v.sub_name = r.string()?.unwrap_or_default();
        }
        if count > 4 {
            if let Some(n) = r.collection_header()? {
                v.subs.reserve(n);
                for _ in 0..n {
                    if let Some(s) = LeaseSubInfo::deserialize_from(r)? {
                        v.subs.push(s);
                    }
                }
            }
        }
        if count > 5 {
            v.mtu = r.i32()?;
        }
        if count > 6 {
            v.mss_fix = r.i32()?;
        }
        if count > 7 {
            v.vlsm_status = r.u8()?;
        }
        Ok(Some(v))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- IPv4 的 MemoryPack 编码（`IPAddressFormatter`） ----------------

/// C# `IPAddressFormatter`：`WriteCollectionHeader(4+4)` + `WriteSpan([4][addr 4])`；`null` → `-1`。
fn write_ipv4(w: &mut MpWriter, ip: Option<&[u8; 4]>) {
    match ip {
        Some(b) => {
            w.collection_header(Some(8));
            let span = [4u8, b[0], b[1], b[2], b[3]];
            w.span(&span);
        }
        None => w.i32(-1),
    }
}

fn read_ipv4(r: &mut MpReader) -> Result<Option<[u8; 4]>, String> {
    if r.collection_header()?.is_none() {
        return Ok(None);
    }
    let span = r.span()?;
    if span.len() >= 5 && span[0] == 4 {
        let mut out = [0u8; 4];
        out.copy_from_slice(&span[1..5]);
        Ok(Some(out))
    } else {
        Err(format!("IPAddress span 非 IPv4：{:?}", span))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messenger_ids_match_csharp() {
        assert_eq!((TT_RUN, TT_RUN_FORWARD), (2200, 2201));
        assert_eq!((TT_UPDATE, TT_UPDATE_FORWARD), (2204, 2205));
        assert_eq!((TT_LEASE_ADD_NETWORK, TT_LEASE_GET_NETWORK, TT_LEASE_IP), (2208, 2209, 2210));
        assert_eq!((TT_LEASE_CHANGE, TT_LEASE_CHANGE_FORWARD, TT_LEASE_EXP), (2211, 2212, 2213));
        assert_eq!((TT_ROUTES, TT_ROUTES_FORWARD), (2216, 2217));
        assert_eq!((TT_ID, TT_ID_FORWARD, TT_SET_ID, TT_SET_ID_FORWARD), (2218, 2219, 2220, 2221));
        assert_eq!(TT_NONE, 2299);
    }

    #[test]
    fn switch_and_vlsm_flags_match_csharp() {
        assert_eq!(
            [
                SWITCH_GATEWAY,
                SWITCH_SHOW_DELAY,
                SWITCH_UPGRADE,
                SWITCH_AUTO_CONNECT,
                SWITCH_MULTICAST,
                SWITCH_DISABLE_NAT,
                SWITCH_TCP_MERGE,
                SWITCH_INTERFACE_ORDER,
                SWITCH_APP_NAT,
                SWITCH_FAKE_ACK,
                SWITCH_SRC_PROXY
            ],
            [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]
        );
        assert_eq!((VLSM_NONE, VLSM_DROP, VLSM_ONE_WAY, VLSM_TWO_WAY), (0, 1, 2, 4));
        assert_eq!((STATUS_NORMAL, STATUS_OPERATING, STATUS_RUNNING), (0, 1, 2));
    }

    #[test]
    fn lan_ip_address_roundtrip() {
        let v = LanIpAddress {
            ip_address: 0xc0a8_010a,
            prefix_length: 24,
            mask_value: 0xffff_ff00,
            network: 0xc0a8_0100,
            broadcast: 0xc0a8_01ff,
        };
        let bytes = v.serialize();
        // 1 字节成员数 5
        assert_eq!(bytes[0], 5);
        assert_eq!(LanIpAddress::deserialize(&bytes).unwrap(), Some(v));
    }

    #[test]
    fn lan_ip_address_list_and_null_roundtrip() {
        let list = LanIpAddressList {
            machine_id: "B".to_string(),
            ips: vec![
                LanIpAddress {
                    ip_address: 1,
                    prefix_length: 24,
                    mask_value: 2,
                    network: 3,
                    broadcast: 4,
                },
                LanIpAddress {
                    ip_address: 5,
                    prefix_length: 16,
                    mask_value: 6,
                    network: 7,
                    broadcast: 8,
                },
            ],
            dst_ip: 0x0a00_0002,
            dst_prefix_value: 0xffff_ff00,
        };
        let bytes = list.serialize();
        assert_eq!(bytes[0], 4);
        assert_eq!(LanIpAddressList::deserialize(&bytes).unwrap(), Some(list));
        // null 对象头 0xFF
        assert_eq!(LanIpAddressList::deserialize(&[0xff]).unwrap(), None);
    }

    #[test]
    fn lease_info_roundtrip() {
        let v = LeaseInfo {
            ip: Some([10, 0, 0, 7]),
            prefix_length: 24,
            name: "linker".to_string(),
            sub_name: "sub".to_string(),
            subs: vec![LeaseSubInfo {
                ip: Some([192, 168, 1, 0]),
                prefix_length: 32,
                name: "lan".to_string(),
            }],
            mtu: 1420,
            mss_fix: 1380,
            vlsm_status: VLSM_TWO_WAY,
        };
        let bytes = v.serialize();
        assert_eq!(bytes[0], 8);
        assert_eq!(LeaseInfo::deserialize(&bytes).unwrap(), Some(v));
        // 默认值
        let d = LeaseInfo::default();
        assert_eq!((d.prefix_length, d.mtu, d.vlsm_status), (24, 1420, VLSM_ONE_WAY));
        assert_eq!(d.name, "linker");
    }
}
