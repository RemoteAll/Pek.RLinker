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

// ---------------- TuntapForwardInfo (6) ----------------

/// C# `TuntapForwardInfo`（6 个成员：`ListenAddr/ListenPort/ConnectAddr/ConnectPort/Remark/Disabled`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardInfo {
    pub listen_addr: Option<[u8; 4]>,
    pub listen_port: i32,
    pub connect_addr: Option<[u8; 4]>,
    pub connect_port: i32,
    pub remark: String,
    pub disabled: bool,
}

impl Default for ForwardInfo {
    fn default() -> Self {
        // C# 默认 `ListenAddr = ConnectAddr = IPAddress.Any`
        Self {
            listen_addr: Some([0, 0, 0, 0]),
            listen_port: 0,
            connect_addr: Some([0, 0, 0, 0]),
            connect_port: 0,
            remark: String::new(),
            disabled: false,
        }
    }
}

impl ForwardInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(6));
        write_ipv4(w, self.listen_addr.as_ref());
        w.i32(self.listen_port);
        write_ipv4(w, self.connect_addr.as_ref());
        w.i32(self.connect_port);
        w.string(Some(&self.remark));
        w.boolean(self.disabled);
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
        Ok(Some(Self {
            listen_addr: read_ipv4(r)?,
            listen_port: r.i32()?,
            connect_addr: read_ipv4(r)?,
            connect_port: r.i32()?,
            remark: r.string()?.unwrap_or_default(),
            disabled: r.boolean()?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapForwardTestInfo (4) ----------------

/// C# `TuntapForwardTestInfo`（4 个成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardTestInfo {
    pub listen_port: i32,
    pub connect_addr: Option<[u8; 4]>,
    pub connect_port: i32,
    pub error: String,
}

impl Default for ForwardTestInfo {
    fn default() -> Self {
        Self {
            listen_port: 0,
            connect_addr: Some([0, 0, 0, 0]),
            connect_port: 0,
            error: String::new(),
        }
    }
}

impl ForwardTestInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.i32(self.listen_port);
        write_ipv4(w, self.connect_addr.as_ref());
        w.i32(self.connect_port);
        w.string(Some(&self.error));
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
        Ok(Some(Self {
            listen_port: r.i32()?,
            connect_addr: read_ipv4(r)?,
            connect_port: r.i32()?,
            error: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapForwardTestWrapInfo (2) ----------------

/// C# `TuntapForwardTestWrapInfo`（2 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardTestWrapInfo {
    pub machine_id: String,
    pub list: Vec<ForwardTestInfo>,
}

impl ForwardTestWrapInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.collection_header(Some(self.list.len()));
        for it in &self.list {
            it.serialize_into(w);
        }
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
        let machine_id = r.string()?.unwrap_or_default();
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                if let Some(v) = ForwardTestInfo::deserialize_from(r)? {
                    list.push(v);
                }
            }
        }
        Ok(Some(Self { machine_id, list }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapLanInfo (8) ----------------

/// C# `TuntapLanInfo`（8 个成员；`count > 7` 才读 `Remark`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanInfo {
    pub ip: Option<[u8; 4]>,
    pub prefix_length: u8,
    pub disabled: bool,
    pub exists: bool,
    pub error: String,
    pub map_ip: Option<[u8; 4]>,
    pub map_prefix_length: u8,
    pub remark: String,
}

impl Default for LanInfo {
    fn default() -> Self {
        // C# 默认 `IP = MapIP = IPAddress.Any`、`PrefixLength = MapPrefixLength = 24`
        Self {
            ip: Some([0, 0, 0, 0]),
            prefix_length: 24,
            disabled: false,
            exists: false,
            error: String::new(),
            map_ip: Some([0, 0, 0, 0]),
            map_prefix_length: 24,
            remark: String::new(),
        }
    }
}

impl LanInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(8));
        write_ipv4(w, self.ip.as_ref());
        w.u8(self.prefix_length);
        w.boolean(self.disabled);
        w.boolean(self.exists);
        w.string(Some(&self.error));
        write_ipv4(w, self.map_ip.as_ref());
        w.u8(self.map_prefix_length);
        w.string(Some(&self.remark));
    }
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let ip = read_ipv4(r)?;
        let prefix_length = r.u8()?;
        let disabled = r.boolean()?;
        let exists = r.boolean()?;
        let error = r.string()?.unwrap_or_default();
        let map_ip = read_ipv4(r)?;
        let map_prefix_length = r.u8()?;
        let remark = if count > 7 {
            r.string()?.unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Some(Self {
            ip,
            prefix_length,
            disabled,
            exists,
            error,
            map_ip,
            map_prefix_length,
            remark,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapFecProfileInfo (2) ----------------

/// C# `TuntapFecProfileInfo`（formatter 只写 2 个成员：`SourceSymbols` / `RepairSymbols`；`Disabled` 不上线）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FecProfileInfo {
    pub source_symbols: i32,
    pub repair_symbols: i32,
}

impl FecProfileInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.i32(self.source_symbols);
        w.i32(self.repair_symbols);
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
        Ok(Some(Self {
            source_symbols: r.i32()?,
            repair_symbols: r.i32()?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- DiscoveryProtocolSaveInfo (3) ----------------

/// C# `DiscoveryProtocolSaveInfo`（3 个成员；`LanIps` 是 `List<IPAddress>`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryInfo {
    pub name: String,
    pub disabled: bool,
    pub lan_ips: Vec<Option<[u8; 4]>>,
}

impl Default for DiscoveryInfo {
    fn default() -> Self {
        // C# 默认 `Disabled = true`
        Self {
            name: String::new(),
            disabled: true,
            lan_ips: Vec::new(),
        }
    }
}

impl DiscoveryInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.string(Some(&self.name));
        w.boolean(self.disabled);
        w.collection_header(Some(self.lan_ips.len()));
        for ip in &self.lan_ips {
            write_ipv4(w, ip.as_ref());
        }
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
        let name = r.string()?.unwrap_or_default();
        let disabled = r.boolean()?;
        let mut lan_ips = Vec::new();
        if let Some(n) = r.collection_header()? {
            lan_ips.reserve(n);
            for _ in 0..n {
                lan_ips.push(read_ipv4(r)?);
            }
        }
        Ok(Some(Self {
            name,
            disabled,
            lan_ips,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapInfo (18) ----------------

/// C# `TuntapInfo`（18 个成员；`count > 12..17` 才读尾部 6 个字段）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuntapInfo {
    pub machine_id: String,
    /// `TuntapStatus`（`byte`）
    pub status: u8,
    pub ip: Option<[u8; 4]>,
    pub prefix_length: u8,
    pub name: String,
    pub lans: Vec<LanInfo>,
    pub wan: Option<[u8; 4]>,
    pub setup_error: String,
    pub nat_error: String,
    pub system_info: String,
    pub forwards: Vec<ForwardInfo>,
    /// `TuntapSwitch`（`int` 位标志）
    pub switch: i32,
    pub network_name: String,
    pub mtu: i32,
    pub mss_fix: i32,
    /// `TuntapVlsmStatus`（`byte`）
    pub vlsm_status: u8,
    pub fec_profile: Vec<FecProfileInfo>,
    pub discoverys: Vec<DiscoveryInfo>,
    /// C# `TuntapInfo.Available`（默认 `true`）；**不上线**（formatter 里没有这个成员）
    pub available: bool,
    /// C# `TuntapInfo.Exists`（冲突标志，默认 `false`）；**不上线**（formatter 里没有这个成员）；
    /// C# 在 `TuntapDecenter` 里只置回 `false`，`TuntapCidrDecenterManager.AddRoute` 用它决定 `SetIP` / `RemoveIP`
    pub exists: bool,
}

impl Default for TuntapInfo {
    fn default() -> Self {
        // C# `TuntapInfo` 默认：`IP = Wan = IPAddress.Any`、`PrefixLength = 24`、其余取类型默认值
        Self {
            machine_id: String::new(),
            status: STATUS_NORMAL,
            ip: Some([0, 0, 0, 0]),
            prefix_length: 24,
            name: String::new(),
            lans: Vec::new(),
            wan: Some([0, 0, 0, 0]),
            setup_error: String::new(),
            nat_error: String::new(),
            system_info: String::new(),
            forwards: Vec::new(),
            switch: 0,
            network_name: String::new(),
            mtu: 0,
            mss_fix: 0,
            vlsm_status: VLSM_NONE,
            fec_profile: Vec::new(),
            discoverys: Vec::new(),
            available: true,
            exists: false,
        }
    }
}

impl TuntapInfo {
    /// 对应 `TuntapInfoFormatter.Serialize`（`WriteObjectHeader(18)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(18));
        w.string(Some(&self.machine_id));
        w.u8(self.status);
        write_ipv4(w, self.ip.as_ref());
        w.u8(self.prefix_length);
        w.string(Some(&self.name));
        w.collection_header(Some(self.lans.len()));
        for v in &self.lans {
            v.serialize_into(w);
        }
        write_ipv4(w, self.wan.as_ref());
        w.string(Some(&self.setup_error));
        w.string(Some(&self.nat_error));
        w.string(Some(&self.system_info));
        w.collection_header(Some(self.forwards.len()));
        for v in &self.forwards {
            v.serialize_into(w);
        }
        w.i32(self.switch);
        w.string(Some(&self.network_name));
        w.i32(self.mtu);
        w.i32(self.mss_fix);
        w.u8(self.vlsm_status);
        w.collection_header(Some(self.fec_profile.len()));
        for v in &self.fec_profile {
            v.serialize_into(w);
        }
        w.collection_header(Some(self.discoverys.len()));
        for v in &self.discoverys {
            v.serialize_into(w);
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TuntapInfoFormatter.Deserialize`：`count > 12` 读 `NetworkName`，`> 13` `Mtu`，`> 14` `MssFix`，
    /// `> 15` `VlsmStatus`，`> 16` `FecProfile`，`> 17` `Discoverys`。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let status = r.u8()?;
        let ip = read_ipv4(r)?;
        let prefix_length = r.u8()?;
        let name = r.string()?.unwrap_or_default();
        let mut lans = Vec::new();
        if let Some(n) = r.collection_header()? {
            lans.reserve(n);
            for _ in 0..n {
                if let Some(x) = LanInfo::deserialize_from(r)? {
                    lans.push(x);
                }
            }
        }
        let wan = read_ipv4(r)?;
        let setup_error = r.string()?.unwrap_or_default();
        let nat_error = r.string()?.unwrap_or_default();
        let system_info = r.string()?.unwrap_or_default();
        let mut forwards = Vec::new();
        if let Some(n) = r.collection_header()? {
            forwards.reserve(n);
            for _ in 0..n {
                if let Some(x) = ForwardInfo::deserialize_from(r)? {
                    forwards.push(x);
                }
            }
        }
        let switch = r.i32()?;
        let network_name = if count > 12 {
            r.string()?.unwrap_or_default()
        } else {
            String::new()
        };
        let mtu = if count > 13 { r.i32()? } else { 0 };
        let mss_fix = if count > 14 { r.i32()? } else { 0 };
        let vlsm_status = if count > 15 { r.u8()? } else { VLSM_NONE };
        let mut fec_profile = Vec::new();
        if count > 16 {
            if let Some(n) = r.collection_header()? {
                fec_profile.reserve(n);
                for _ in 0..n {
                    if let Some(x) = FecProfileInfo::deserialize_from(r)? {
                        fec_profile.push(x);
                    }
                }
            }
        }
        let mut discoverys = Vec::new();
        if count > 17 {
            if let Some(n) = r.collection_header()? {
                discoverys.reserve(n);
                for _ in 0..n {
                    if let Some(x) = DiscoveryInfo::deserialize_from(r)? {
                        discoverys.push(x);
                    }
                }
            }
        }
        Ok(Some(Self {
            machine_id,
            status,
            ip,
            prefix_length,
            name,
            lans,
            wan,
            setup_error,
            nat_error,
            system_info,
            forwards,
            switch,
            network_name,
            mtu,
            mss_fix,
            vlsm_status,
            fec_profile,
            discoverys,
            // C# `Available` / `Exists` 都不上线，反序列化后取默认值（true / false）
            available: true,
            exists: false,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- TuntapMessengerIds 2200~2221 的载荷 ----------------
//
// Payload 类型（照 C# `TuntapMessenger.cs`）：
// - `RunForward`(2201)/`StopForward`(2203)/`RoutesForward`(2217)/`IDForward`(2219)：`string`（目标机 ID）；
// - `Run`(2200)/`Stop`(2202)/`Routes`(2216)/`ID`(2218)：空 payload（响应由对端自己写）；
// - `Update`(2204)/`UpdateForward`(2205)：`TuntapInfo`（`TuntapInfo::serialize` 已有）；
// - `Routes` 的**响应**：`Dictionary<string, string>`（`CidrRoutes`：`"IP/前缀" → 机 ID`）；
// - `ID` 的**响应** / `SetID`(2220) 的载荷：`Guid`（.NET 16 字节序，无长度头）；
// - `SetIDForward`(2221)：`KeyValuePair<string, Guid>`（机 ID + Guid）。

/// C# `Guid` 字符串（`0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`）→ .NET 字节序 16 字节。
/// 前 3 段小端（data1 u32 / data2 u16 / data3 u16），后 8 字节原样（与 `Guid.ToByteArray()` 一致）。
pub fn guid_from_str(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let mut raw = [0u8; 16];
    for i in 0..16 {
        raw[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    Some(out)
}

/// C# `Guid.ToString()`（小写、带 `-`、无花括号）。
pub fn guid_to_string(g: &[u8; 16]) -> String {
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&[g[3], g[2], g[1], g[0]]);
    raw[4..6].copy_from_slice(&[g[5], g[4]]);
    raw[6..8].copy_from_slice(&[g[7], g[6]]);
    raw[8..16].copy_from_slice(&g[8..16]);
    let h: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// 载荷：`string`（目标机 ID）。
pub fn string_payload(s: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(s));
    w.into_vec()
}

/// 解析 `string` 载荷。
pub fn parse_string_payload(data: &[u8]) -> Result<String, String> {
    let mut r = MpReader::new(data);
    Ok(r.string()?.unwrap_or_default())
}

/// 载荷：`Dictionary<string, string>`（`Routes` 响应 = `CidrRoutes`）。
pub fn routes_payload(items: &[(String, String)]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string_map(items);
    w.into_vec()
}

/// 解析 `Dictionary<string, string>` 载荷。
pub fn parse_routes_payload(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut r = MpReader::new(data);
    Ok(r.string_map()?.unwrap_or_default())
}

/// 载荷：`Guid`（`SetID` 的 payload / `ID` 的响应）。
pub fn guid_payload(g: &[u8; 16]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.guid(g);
    w.into_vec()
}

/// 解析 `Guid` 载荷。
pub fn parse_guid_payload(data: &[u8]) -> Result<[u8; 16], String> {
    let mut r = MpReader::new(data);
    r.guid()
}

/// 载荷：`KeyValuePair<string, Guid>`（`SetIDForward` = 机 ID + Guid）。
pub fn kv_string_guid_payload(name: &str, g: &[u8; 16]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(name));
    w.guid(g);
    w.into_vec()
}

/// 解析 `KeyValuePair<string, Guid>` 载荷。
pub fn parse_kv_string_guid_payload(data: &[u8]) -> Result<(String, [u8; 16]), String> {
    let mut r = MpReader::new(data);
    let name = r.string()?.unwrap_or_default();
    let g = r.guid()?;
    Ok((name, g))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messenger_payloads_match_csharp() {
        let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
        // Dictionary<string,string>
        let items = vec![
            ("10.0.0.1/32".to_string(), "A".to_string()),
            ("192.168.50.0/24".to_string(), "B".to_string()),
        ];
        let b = routes_payload(&items);
        assert_eq!(
            hex(&b),
            "02000000f4ffffff0b00000031302e302e302e312f3332feffffff0100000041f0ffffff0f0000003139322e3136382e35302e302f3234feffffff0100000042"
        );
        assert_eq!(parse_routes_payload(&b).unwrap(), items);
        assert_eq!(hex(&routes_payload(&[])), "00000000");
        // Guid（.NET 字节序）
        let g = guid_from_str("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();
        assert_eq!(hex(&guid_payload(&g)), "3c2d1e0f5a4b78698796a5b4c3d2e1f0");
        assert_eq!(guid_to_string(&g), "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        assert_eq!(
            hex(&guid_payload(&[0u8; 16])),
            "00000000000000000000000000000000"
        );
        // KeyValuePair<string, Guid>
        let kv = kv_string_guid_payload("B", &g);
        assert_eq!(
            hex(&kv),
            "feffffff01000000423c2d1e0f5a4b78698796a5b4c3d2e1f0"
        );
        assert_eq!(parse_kv_string_guid_payload(&kv).unwrap(), ("B".to_string(), g));
        // string 载荷
        assert_eq!(parse_string_payload(&string_payload("B")).unwrap(), "B");
        assert_eq!(parse_guid_payload(&guid_payload(&g)).unwrap(), g);
    }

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

    #[test]
    fn lan_info_forward_fec_discovery_roundtrip() {
        let lan = LanInfo {
            ip: Some([192, 168, 1, 0]),
            prefix_length: 24,
            disabled: false,
            exists: true,
            error: "e".to_string(),
            map_ip: Some([0, 0, 0, 0]),
            map_prefix_length: 24,
            remark: "lan".to_string(),
        };
        let b = lan.serialize();
        assert_eq!(b[0], 8);
        assert_eq!(LanInfo::deserialize(&b).unwrap(), Some(lan));

        let fwd = ForwardInfo {
            listen_addr: Some([0, 0, 0, 0]),
            listen_port: 8080,
            connect_addr: Some([192, 168, 1, 10]),
            connect_port: 80,
            remark: "web".to_string(),
            disabled: true,
        };
        let b = fwd.serialize();
        assert_eq!(b[0], 6);
        assert_eq!(ForwardInfo::deserialize(&b).unwrap(), Some(fwd));

        let fti = ForwardTestInfo {
            listen_port: 8080,
            connect_addr: Some([192, 168, 1, 10]),
            connect_port: 80,
            error: "ok".to_string(),
        };
        let wrap = ForwardTestWrapInfo {
            machine_id: "B".to_string(),
            list: vec![fti.clone()],
        };
        let b = wrap.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(ForwardTestWrapInfo::deserialize(&b).unwrap(), Some(wrap));

        // `TuntapFecProfileInfo` 只有 2 个成员上线（Disabled 不上线）
        let fec = FecProfileInfo {
            source_symbols: 10,
            repair_symbols: 2,
        };
        let b = fec.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(FecProfileInfo::deserialize(&b).unwrap(), Some(fec));

        let disc = DiscoveryInfo {
            name: "mdns".to_string(),
            disabled: false,
            lan_ips: vec![Some([224, 0, 0, 251])],
        };
        let b = disc.serialize();
        assert_eq!(b[0], 3);
        assert_eq!(DiscoveryInfo::deserialize(&b).unwrap(), Some(disc));
        // C# 默认 `Disabled = true`
        assert!(DiscoveryInfo::default().disabled);
    }

    #[test]
    fn tuntap_info_roundtrip_and_defaults() {
        let info = TuntapInfo {
            machine_id: "B".to_string(),
            status: STATUS_RUNNING,
            ip: Some([10, 0, 0, 2]),
            prefix_length: 24,
            name: "linker".to_string(),
            lans: vec![LanInfo::default()],
            wan: Some([192, 168, 1, 10]),
            setup_error: String::new(),
            nat_error: String::new(),
            system_info: "win".to_string(),
            forwards: vec![ForwardInfo::default()],
            switch: (SWITCH_GATEWAY | SWITCH_AUTO_CONNECT) as i32,
            network_name: "net".to_string(),
            mtu: 1420,
            mss_fix: 1380,
            vlsm_status: VLSM_TWO_WAY,
            fec_profile: vec![FecProfileInfo {
                source_symbols: 10,
                repair_symbols: 2,
            }],
            discoverys: vec![DiscoveryInfo::default()],
            available: true,
            exists: false,
        };
        let bytes = info.serialize();
        assert_eq!(bytes[0], 18);
        assert_eq!(TuntapInfo::deserialize(&bytes).unwrap(), Some(info));

        let d = TuntapInfo::default();
        assert_eq!(d.ip, Some([0, 0, 0, 0]));
        assert_eq!(d.prefix_length, 24);
        assert_eq!(d.wan, Some([0, 0, 0, 0]));
        assert_eq!((d.status, d.switch), (STATUS_NORMAL, 0));
        // null 对象头
        assert_eq!(TuntapInfo::deserialize(&[0xff]).unwrap(), None);
    }
}
