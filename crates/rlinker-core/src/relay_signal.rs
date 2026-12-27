//! 中继（relay）线格式（对照 C# `linker.messenger.relay`）。
//!
//! 覆盖：
//! - `RelayMessengerIds`（2100~2199）常量；
//! - 数据面握手的 `RelayMessageInfo`（5 成员）、`RelayAskResultInfo`（2 成员）、`RelayServerNodeStoreInfo`（20 成员）
//!   的 MemoryPack 编解码（C# `RelaySerializer.cs` 逐成员照抄）；
//! - 握手报文加密：C# `CryptoFactory.CreateSymmetric(Helper.GlobalString)` = `AesCrypto("snltty", ANSIX923)`
//!   —— **AES-128-CBC + ANSIX923 填充**，Key = SHA384(UTF8(password))[0..16]、IV = SHA384(...)[16..32]；
//! - 握手帧：`[ResolverType.Relay(2)][enc.len u32 LE][enc]`（C# `TransportRelay.SendMessage`）。
//!
//! 还没做（后续步骤）：`RelayInfo`（`configure["relay"]` 的 JSON）、`RelayAsk` 的 ValueTuple 请求体、
//! 服务端 2103/2105 与中继节点角色、客户端 `TransportRelay` 两个方向。

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use sha2::{Digest, Sha384};

use std::net::{IpAddr, SocketAddr};

use crate::memorypack::{MpReader, MpWriter};
use crate::tunnel_signal::IpEndPoint;

// ---------------- RelayMessengerIds（C# `RelayMessengerIds`） ----------------

pub const RELAY_MIN: u16 = 2100;
pub const RELAY_ASK: u16 = 2103;
pub const RELAY_NODES: u16 = 2105;
pub const RELAY_GET_CACHE: u16 = 2112;
pub const RELAY_NODE_REPORT: u16 = 2128;
pub const RELAY_SIGNIN: u16 = 2134;
pub const RELAY_REPORT: u16 = 2135;
pub const RELAY_SHARE: u16 = 2136;
pub const RELAY_SHARE_FORWARD: u16 = 2137;
pub const RELAY_IMPORT: u16 = 2138;
pub const RELAY_REMOVE: u16 = 2139;
pub const RELAY_UPDATE_FORWARD: u16 = 2140;
pub const RELAY_UPDATE: u16 = 2141;
pub const RELAY_EXIT_FORWARD: u16 = 2142;
pub const RELAY_EXIT: u16 = 2143;
pub const RELAY_UPGRADE_FORWARD: u16 = 2144;
pub const RELAY_UPGRADE: u16 = 2145;
pub const RELAY_MASTERS_FORWARD: u16 = 2146;
pub const RELAY_MASTERS: u16 = 2147;
pub const RELAY_DENYS_FORWARD: u16 = 2148;
pub const RELAY_DENYS: u16 = 2149;
pub const RELAY_DENYS_ADD_FORWARD: u16 = 2150;
pub const RELAY_DENYS_ADD: u16 = 2151;
pub const RELAY_DENYS_DEL_FORWARD: u16 = 2152;
pub const RELAY_DENYS_DEL: u16 = 2153;
pub const RELAY_MAX: u16 = 2199;

/// C# `ResolverType.Relay`（首字节）。
pub const RESOLVER_TYPE_RELAY: u8 = 2;

/// C# `ResolverType.NodeConnection`（`linker.messenger/IResolver.cs`）：节点联机（主控拨节点 SignIn 用）。
pub const RESOLVER_TYPE_NODE_CONNECTION: u8 = 9;
/// C# `RelayMessengerType.Ask` / `Answer`（`byte`）。
pub const RELAY_TYPE_ASK: u8 = 0;
pub const RELAY_TYPE_ANSWER: u8 = 1;

/// C# `Helper.GlobalString`（`linker.libs\Helper.cs`）。
pub const RELAY_PASSWORD: &str = "snltty";

/// C# `TunnelProtocolType`（`[Flags] enum : byte`）：`Tcp = 1`、`Udp = 2`、`All = 255`。
pub const TUNNEL_PROTOCOL_TCP: u8 = 1;
pub const TUNNEL_PROTOCOL_UDP: u8 = 2;

// ---------------- RelayMessageInfo（5） ----------------

/// C# `RelayMessageInfo`（`TransportRelay.cs` 的 partial 类，5 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayMessageInfo {
    /// `RelayMessengerType`（`byte`）：0 = Ask、1 = Answer
    pub mtype: u8,
    pub flow_id: u64,
    pub from_id: String,
    pub to_id: String,
    pub master_id: String,
}

impl RelayMessageInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(5));
        w.u8(self.mtype);
        w.u64(self.flow_id);
        w.string(Some(&self.from_id));
        w.string(Some(&self.to_id));
        w.string(Some(&self.master_id));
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
            mtype: r.u8()?,
            flow_id: r.u64()?,
            from_id: r.string()?.unwrap_or_default(),
            to_id: r.string()?.unwrap_or_default(),
            master_id: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- RelayServerNodeStoreInfo（20） ----------------

/// C# `RelayServerNodeStoreInfo`（`IRelayServerConfigStore.cs`；formatter 只写 20 个成员）。
///
/// 第 100 步补上 `RelayServerNodeReportInfoOld`（`2128 NodeReport` 旧版上报的载荷）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RelayServerNodeStoreInfo {
    pub node_id: String,
    pub name: String,
    pub host: String,
    /// `TunnelProtocolType`（`byte`）
    pub protocol: u8,
    pub connections: i32,
    pub bandwidth: i32,
    pub data_each_month: i32,
    pub data_remain: i64,
    pub url: String,
    pub logo: String,
    pub master_key: String,
    pub version: String,
    pub connections_ratio: i32,
    pub bandwidth_ratio: f64,
    pub master_count: i32,
    pub id: i32,
    pub bandwidth_each: i32,
    pub public: bool,
    pub last_ticks: i64,
    pub manageable: bool,
    /// C# `RelayServerNodeStoreInfo.Delay`（继承自 `RelayServerNodeReportInfo`；**不上线**——
    /// 客户端 `RelayClientTestTransfer` ping 后填，`/api/relay/subscribe` 回的就是带 Delay 的缓存表）
    pub delay: i32,
    /// C# `RelayServerNodeStoreInfo.ShareKey`（**不上线**：formatter 只写 20 个成员）
    pub share_key: String,
}

impl RelayServerNodeStoreInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(20));
        w.string(Some(&self.node_id));
        w.string(Some(&self.name));
        w.string(Some(&self.host));
        w.u8(self.protocol);
        w.i32(self.connections);
        w.i32(self.bandwidth);
        w.i32(self.data_each_month);
        w.i64(self.data_remain);
        w.string(Some(&self.url));
        w.string(Some(&self.logo));
        w.string(Some(&self.master_key));
        w.string(Some(&self.version));
        w.i32(self.connections_ratio);
        w.f64(self.bandwidth_ratio);
        w.i32(self.master_count);
        w.i32(self.id);
        w.i32(self.bandwidth_each);
        w.boolean(self.public);
        w.i64(self.last_ticks);
        w.boolean(self.manageable);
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
            node_id: r.string()?.unwrap_or_default(),
            name: r.string()?.unwrap_or_default(),
            host: r.string()?.unwrap_or_default(),
            protocol: r.u8()?,
            connections: r.i32()?,
            bandwidth: r.i32()?,
            data_each_month: r.i32()?,
            data_remain: r.i64()?,
            url: r.string()?.unwrap_or_default(),
            logo: r.string()?.unwrap_or_default(),
            master_key: r.string()?.unwrap_or_default(),
            version: r.string()?.unwrap_or_default(),
            connections_ratio: r.i32()?,
            bandwidth_ratio: r.f64()?,
            master_count: r.i32()?,
            id: r.i32()?,
            bandwidth_each: r.i32()?,
            public: r.boolean()?,
            last_ticks: r.i64()?,
            manageable: r.boolean()?,
            // 不上线（C# formatter 不写 Delay / ShareKey）：Delay 由客户端 ping 后填
            delay: 0,
            share_key: String::new(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- NodeShareInfo（4）与 shareKey（C# `BuildShareKey` / `Import`） ----------------

/// C# `NodeShareInfo`（`linker.messenger.node/INodeConfigStore.cs`；formatter 写 4 个成员，
/// 顺序 **NodeId, Name, Host, MasterKey** —— 注意 Name 在 Host 之前）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeShareInfo {
    pub node_id: String,
    pub name: String,
    pub host: String,
    pub master_key: String,
}

impl NodeShareInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.node_id));
        w.string(Some(&self.name));
        w.string(Some(&self.host));
        w.string(Some(&self.master_key));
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
            node_id: r.string()?.unwrap_or_default(),
            name: r.string()?.unwrap_or_default(),
            host: r.string()?.unwrap_or_default(),
            master_key: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 标准 base64（带 `=` 填充），与 C# `Convert.ToBase64String` 一致。
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 标准 base64 解码（与 C# `Convert.FromBase64String` 同规则：长度须 4 的倍数、`=` 只在末尾）。
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        let mut pad = 0usize;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                if i < 2 {
                    return None;
                }
                pad += 1;
                n <<= 6;
            } else {
                if pad > 0 {
                    return None;
                }
                n = (n << 6) | val(c)?;
            }
        }
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

/// C# `NodeReportTransfer.BuildShareKey`：`Convert.ToBase64String(crypto.Encode(serializer.Serialize(info)))`，
/// `crypto = CryptoFactory.CreateSymmetric("snltty")`（与中继握手同一个 `AesCrypto`：AES-128-CBC + ANSIX923）。
pub fn node_share_key(info: &NodeShareInfo) -> String {
    b64_encode(&relay_encode(RELAY_PASSWORD, &info.serialize()))
}

/// 逆向（C# `NodeReportTransfer.Import`）：base64 解码 → `AesCrypto` 解密 → `NodeShareInfo`。
pub fn parse_node_share_key(share_key: &str) -> Option<NodeShareInfo> {
    let raw = b64_decode(share_key)?;
    let plain = relay_decode(RELAY_PASSWORD, &raw)?;
    NodeShareInfo::deserialize(&plain).ok().flatten()
}

// ---------------- RelayServerNodeReportInfo（15） ----------------

/// C# `RelayServerNodeReportInfo`（`IRelayServerConfigStore.cs`，`INodeReportBase`）：
/// formatter 写 **15** 个成员（= `RelayServerNodeStoreInfo` 的前 15 个字段）。`2135 Report` 的载荷。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RelayServerNodeReportInfo {
    pub node_id: String,
    pub name: String,
    pub host: String,
    /// `TunnelProtocolType`（`byte`）
    pub protocol: u8,
    pub connections: i32,
    pub bandwidth: i32,
    pub data_each_month: i32,
    pub data_remain: i64,
    pub url: String,
    pub logo: String,
    pub master_key: String,
    pub version: String,
    pub connections_ratio: i32,
    pub bandwidth_ratio: f64,
    pub master_count: i32,
}

impl RelayServerNodeReportInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(15));
        w.string(Some(&self.node_id));
        w.string(Some(&self.name));
        w.string(Some(&self.host));
        w.u8(self.protocol);
        w.i32(self.connections);
        w.i32(self.bandwidth);
        w.i32(self.data_each_month);
        w.i64(self.data_remain);
        w.string(Some(&self.url));
        w.string(Some(&self.logo));
        w.string(Some(&self.master_key));
        w.string(Some(&self.version));
        w.i32(self.connections_ratio);
        w.f64(self.bandwidth_ratio);
        w.i32(self.master_count);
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
            node_id: r.string()?.unwrap_or_default(),
            name: r.string()?.unwrap_or_default(),
            host: r.string()?.unwrap_or_default(),
            protocol: r.u8()?,
            connections: r.i32()?,
            bandwidth: r.i32()?,
            data_each_month: r.i32()?,
            data_remain: r.i64()?,
            url: r.string()?.unwrap_or_default(),
            logo: r.string()?.unwrap_or_default(),
            master_key: r.string()?.unwrap_or_default(),
            version: r.string()?.unwrap_or_default(),
            connections_ratio: r.i32()?,
            bandwidth_ratio: r.f64()?,
            master_count: r.i32()?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- RelayServerNodeReportInfoOld（2128 旧版节点上报） ----------------

/// C# `RelayServerNodeReportInfoOld`（`IRelayServerConfigStore.cs:95`；formatter
/// `RelayServerNodeReportInfoFormatterOld` 写 **17** 个成员，后 4 个读时带 `count > 13/14/15/16` 门槛）。
/// `2128 NodeReport`（旧版节点上报）的载荷。
#[derive(Clone, Debug, PartialEq)]
pub struct RelayServerNodeReportInfoOld {
    pub id: String,
    pub name: String,
    pub max_connection: i32,
    pub max_bandwidth: f64,
    pub max_bandwidth_total: f64,
    pub max_gb_total: f64,
    pub max_gb_total_last_bytes: i64,
    pub connection_ratio: f64,
    pub bandwidth_ratio: f64,
    pub public: bool,
    pub delay: i32,
    pub end_point: Option<IpEndPoint>,
    pub last_ticks: i64,
    pub url: String,
    /// `TunnelProtocolType`（`byte`：None=0 / Tcp=1 / Udp=2 / All=255；C# 默认 `Tcp`）
    pub allow_protocol: u8,
    pub sync2_server: bool,
    pub version: String,
}

impl Default for RelayServerNodeReportInfoOld {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            max_connection: 0,
            max_bandwidth: 0.0,
            max_bandwidth_total: 0.0,
            max_gb_total: 0.0,
            max_gb_total_last_bytes: 0,
            connection_ratio: 0.0,
            bandwidth_ratio: 0.0,
            public: false,
            delay: 0,
            end_point: None,
            last_ticks: 0,
            // C# `RelayServerNodeReportInfoOld.Url` 的默认值
            url: "https://linker-doc.snltty.com".to_string(),
            // C# `AllowProtocol = TunnelProtocolType.Tcp`
            allow_protocol: 1,
            sync2_server: false,
            version: String::new(),
        }
    }
}

impl RelayServerNodeReportInfoOld {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(17));
        w.string(Some(&self.id));
        w.string(Some(&self.name));
        w.i32(self.max_connection);
        w.f64(self.max_bandwidth);
        w.f64(self.max_bandwidth_total);
        w.f64(self.max_gb_total);
        w.i64(self.max_gb_total_last_bytes);
        w.f64(self.connection_ratio);
        w.f64(self.bandwidth_ratio);
        w.boolean(self.public);
        w.i32(self.delay);
        write_ip_endpoint(w, self.end_point.as_ref());
        w.i64(self.last_ticks);
        w.string(Some(&self.url));
        w.u8(self.allow_protocol);
        w.boolean(self.sync2_server);
        w.string(Some(&self.version));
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
        let mut v = Self::default();
        v.id = r.string()?.unwrap_or_default();
        v.name = r.string()?.unwrap_or_default();
        v.max_connection = r.i32()?;
        v.max_bandwidth = r.f64()?;
        v.max_bandwidth_total = r.f64()?;
        v.max_gb_total = r.f64()?;
        v.max_gb_total_last_bytes = r.i64()?;
        v.connection_ratio = r.f64()?;
        v.bandwidth_ratio = r.f64()?;
        v.public = r.boolean()?;
        v.delay = r.i32()?;
        v.end_point = read_ip_endpoint(r)?;
        v.last_ticks = r.i64()?;
        // C#：`if (count > 13) Url; if (count > 14) AllowProtocol; if (count > 15) Sync2Server; if (count > 16) Version`
        if count > 13 {
            v.url = r.string()?.unwrap_or_default();
        }
        if count > 14 {
            v.allow_protocol = r.u8()?;
        }
        if count > 15 {
            v.sync2_server = r.boolean()?;
        }
        if count > 16 {
            v.version = r.string()?.unwrap_or_default();
        }
        Ok(Some(v))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

impl From<&RelayServerNodeReportInfo> for RelayServerNodeStoreInfo {
    fn from(v: &RelayServerNodeReportInfo) -> Self {
        Self {
            node_id: v.node_id.clone(),
            name: v.name.clone(),
            host: v.host.clone(),
            protocol: v.protocol,
            connections: v.connections,
            bandwidth: v.bandwidth,
            data_each_month: v.data_each_month,
            data_remain: v.data_remain,
            url: v.url.clone(),
            logo: v.logo.clone(),
            master_key: v.master_key.clone(),
            version: v.version.clone(),
            connections_ratio: v.connections_ratio,
            bandwidth_ratio: v.bandwidth_ratio,
            master_count: v.master_count,
            ..Default::default()
        }
    }
}

// ---------------- RelayAskResultInfo（2） ----------------

/// C# `RelayAskResultInfo`（`TransportRelay.cs`；formatter 只写 `MasterId` 与 `Nodes`，`Info` 不上线）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RelayAskResultInfo {
    pub master_id: String,
    pub nodes: Vec<RelayServerNodeStoreInfo>,
}

impl RelayAskResultInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.master_id));
        w.collection_header(Some(self.nodes.len()));
        for n in &self.nodes {
            n.serialize_into(w);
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
        let master_id = r.string()?.unwrap_or_default();
        let mut nodes = Vec::new();
        if let Some(n) = r.collection_header()? {
            nodes.reserve(n);
            for _ in 0..n {
                if let Some(v) = RelayServerNodeStoreInfo::deserialize_from(r)? {
                    nodes.push(v);
                }
            }
        }
        Ok(Some(Self { master_id, nodes }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- RelayInfo（`configure["relay"]` 的 JSON） ----------------

/// C# `RelayInfo`（`TransportRelay.cs` 的 partial 类）：`NodeId` / `MasterId` / `Node`(`IPEndPoint`) / `Host`。
///
/// 它**不走 MemoryPack**：C# 用 `ask.Info.ToJson()` 放进 `TunnelTransportInfo.Configure["relay"]`
/// （`linker.libs\extends\SerialzeExtends.cs` 的 `jsonSerializerOptions1` 注册了 `IPEndpointJsonConverter`，
/// 所以 `IPEndPoint` 是 `"ip:port"` 字符串；属性名 PascalCase，顺序同声明：NodeId、MasterId、Node、Host）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayInfo {
    pub node_id: String,
    pub master_id: String,
    /// `"ip:port"`（C# `IPEndPoint` 经 `IPEndpointJsonConverter`）；未知为 `None`（JSON `null`）
    pub node: Option<String>,
    pub host: String,
}

impl RelayInfo {
    /// 序列化成 C# `ToJson()` 的形状：`{"Host":"h","MasterId":"M","Node":"1.2.3.4:1802","NodeId":"N1"}`。
    ///
    /// ★ 第 156 步改：**不能依赖 `serde_json::Map` 的遍历顺序**。workspace 里别的 crate 开了
    /// `serde_json/preserve_order`，`cargo test -p rlinker-core -p rlinker-agent` 这类联合构建下
    /// feature 统一会让 `Map` 从 `BTreeMap`（键排序）变成 `IndexMap`（插入序），
    /// 于是同一份代码「单测过、联编后输出顺序就变了」（第 156 步实测：单跑 core 212 ok，
    /// 联合跑 `relay_info_json_matches_csharp_shape` 失败）。这里按 C# `System.Text.Json`
    /// 的键排序（`Host`/`MasterId`/`Node`/`NodeId`）手工拼，值仍走 `serde_json::to_string` 保证转义。
    pub fn to_csharp_json(&self) -> String {
        let q = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".to_string());
        let node = match &self.node {
            Some(s) => q(s),
            None => "null".to_string(),
        };
        format!(
            r#"{{"Host":{},"MasterId":{},"Node":{},"NodeId":{}}}"#,
            q(&self.host),
            q(&self.master_id),
            node,
            q(&self.node_id)
        )
    }

    /// C# `TransportRelay.GetEndpoint(relay)`（节点地址解析）：
    /// 1. `Host` 非空白 → 用它（`NetworkHelper.GetEndPoint(host, 1802)`：无端口时默认 **1802**）；
    /// 2. 否则用 `Node`（`"ip:port"`）；
    /// 3. 结果为空、或地址是 `0.0.0.0` / `127.0.0.1` → 退回信令连接地址 `fallback`（C# 的
    ///    `signInClientState.Connection.Address`）。
    ///
    /// `Host` 允许是 `"ip"`、`"ip:port"`、`"host:port"`（主机名用 `ToSocketAddrs` 解析时由调用方传入解析结果；
    /// 这里只接受可直接解析成 IP 的形式，其余返回 `None`，由调用方决定如何处理）。
    pub fn resolve_node(&self, fallback: Option<SocketAddr>) -> Option<SocketAddr> {
        let parse = |s: &str| -> Option<SocketAddr> {
            let s = s.trim();
            if s.is_empty() {
                return None;
            }
            if let Ok(a) = s.parse::<SocketAddr>() {
                return Some(a);
            }
            let ip: IpAddr = s.parse().ok()?;
            Some(SocketAddr::new(ip, 1802))
        };
        let mut addr = if !self.host.trim().is_empty() {
            parse(&self.host)
        } else {
            None
        };
        if addr.is_none() {
            addr = self.node.as_deref().and_then(parse);
        }
        match addr {
            Some(a) if !a.ip().is_unspecified() && !a.ip().is_loopback() => Some(a),
            // C#：`Node == null || Any || Loopback` → 用信令连接地址
            _ => fallback,
        }
    }

    /// 解析 C# `ToJson()` 的输出（属性名大小写不敏感；`Node` 允许 `"ip:port"` 或 `null`）。
    pub fn from_csharp_json(s: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(s).map_err(|e| format!("RelayInfo JSON 解析失败: {e}"))?;
        let get = |k: &str| -> String {
            for (kk, vv) in v.as_object().into_iter().flatten() {
                if kk.eq_ignore_ascii_case(k) {
                    return vv.as_str().unwrap_or_default().to_string();
                }
            }
            String::new()
        };
        let mut node = None;
        for (kk, vv) in v.as_object().into_iter().flatten() {
            if kk.eq_ignore_ascii_case("Node") {
                if let Some(s) = vv.as_str() {
                    if !s.is_empty() {
                        node = Some(s.to_string());
                    }
                }
            }
        }
        Ok(Self {
            node_id: get("NodeId"),
            master_id: get("MasterId"),
            node,
            host: get("Host"),
        })
    }
}

// ---------------- RelayCacheInfo（9） ----------------

/// C# `RelayCacheInfo`（`RelayServerResolver.cs` 的 partial 类 + 基类 `CacheInfo`；formatter 写 9 个成员）。
///
/// 主控 `AddRelay` 建、节点用 `2112 GetCache` 取（键 `{from}->{to}->{flow}`）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RelayCacheInfo {
    pub flow_id: u64,
    pub from_id: String,
    pub from_name: String,
    pub to_id: String,
    pub to_name: String,
    pub group_id: String,
    pub super_: bool,
    pub bandwidth: f64,
    pub user_id: String,
}

impl RelayCacheInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(9));
        w.u64(self.flow_id);
        w.string(Some(&self.from_id));
        w.string(Some(&self.from_name));
        w.string(Some(&self.to_id));
        w.string(Some(&self.to_name));
        w.string(Some(&self.group_id));
        w.boolean(self.super_);
        w.f64(self.bandwidth);
        w.string(Some(&self.user_id));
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
            flow_id: r.u64()?,
            from_id: r.string()?.unwrap_or_default(),
            from_name: r.string()?.unwrap_or_default(),
            to_id: r.string()?.unwrap_or_default(),
            to_name: r.string()?.unwrap_or_default(),
            group_id: r.string()?.unwrap_or_default(),
            super_: r.boolean()?,
            bandwidth: r.f64()?,
            user_id: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- Masters（C# `INodeMasterDenyStore.cs` + `NodeSerializer.cs`） ----------------

/// C# `IPEndPointFormatter`（`linker.messenger.serializer.memorypack/IPEndPointFormatter.cs`）：
/// `WriteCollectionHeader(index + 4)` 再 `WriteSpan([addrLen][addr][port u16 LE])`
/// （IPv4 → 头 11 + 长 7；IPv6 → 头 23 + 长 19；null → 单个 `-1` 头）。
fn write_ip_endpoint(w: &mut MpWriter, ep: Option<&IpEndPoint>) {
    let Some(ep) = ep else {
        w.collection_header(None);
        return;
    };
    let addr_bytes: Vec<u8> = match ep.addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let mut span = Vec::with_capacity(1 + addr_bytes.len() + 2);
    span.push(addr_bytes.len() as u8);
    span.extend_from_slice(&addr_bytes);
    span.extend_from_slice(&ep.port.to_le_bytes());
    w.collection_header(Some(span.len() + 4));
    w.span(&span);
}

fn read_ip_endpoint(r: &mut MpReader) -> Result<Option<IpEndPoint>, String> {
    let Some(_h) = r.collection_header()? else {
        return Ok(None);
    };
    let span = r.span()?;
    if span.is_empty() {
        return Err("IPEndPoint span 为空".to_string());
    }
    let n = span[0] as usize;
    if span.len() < 1 + n + 2 {
        return Err(format!(
            "IPEndPoint 字节不足：声明 {n} 字节地址，span 共 {} 字节",
            span.len()
        ));
    }
    let addr: IpAddr = match n {
        4 => IpAddr::V4(std::net::Ipv4Addr::new(span[1], span[2], span[3], span[4])),
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&span[1..17]);
            IpAddr::V6(std::net::Ipv6Addr::from(b))
        }
        other => return Err(format!("IPEndPoint 地址长度非法：{other}")),
    };
    let port = u16::from_le_bytes([span[1 + n], span[1 + n + 1]]);
    Ok(Some(IpEndPoint { addr, port }))
}

/// C# `linker.messenger.node.MastersRequestInfo`（`INodeMasterDenyStore.cs`；formatter 3：NodeId, Page, Size）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MastersRequestInfo {
    pub node_id: String,
    pub page: i32,
    pub size: i32,
}

impl MastersRequestInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.string(Some(&self.node_id));
        w.i32(self.page);
        w.i32(self.size);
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
            node_id: r.string()?.unwrap_or_default(),
            page: r.i32()?,
            size: r.i32()?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterConnInfo`（formatter 2：NodeId, Addr(IPEndPoint)）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterConnInfo {
    pub node_id: String,
    pub addr: Option<IpEndPoint>,
}

impl MasterConnInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.node_id));
        write_ip_endpoint(w, self.addr.as_ref());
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
            node_id: r.string()?.unwrap_or_default(),
            addr: read_ip_endpoint(r)?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MastersResponseInfo`（formatter 4：Page, Size, Count, List<MasterConnInfo>）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MastersResponseInfo {
    pub page: i32,
    pub size: i32,
    pub count: i32,
    pub list: Vec<MasterConnInfo>,
}

impl MastersResponseInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.i32(self.page);
        w.i32(self.size);
        w.i32(self.count);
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
        let page = r.i32()?;
        let size = r.i32()?;
        let count = r.i32()?;
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                if let Some(v) = MasterConnInfo::deserialize_from(r)? {
                    list.push(v);
                }
            }
        }
        Ok(Some(Self {
            page,
            size,
            count,
            list,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterDenyStoreRequestInfo`（formatter 4：NodeId, Page, Size, Str）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterDenyStoreRequestInfo {
    pub node_id: String,
    pub page: i32,
    pub size: i32,
    pub str_: String,
}

impl MasterDenyStoreRequestInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.node_id));
        w.i32(self.page);
        w.i32(self.size);
        w.string(Some(&self.str_));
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
            node_id: r.string()?.unwrap_or_default(),
            page: r.i32()?,
            size: r.i32()?,
            str_: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterDenyStoreInfo`（formatter 5：Id, Ip, Plus, Str, Remark）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterDenyStoreInfo {
    pub id: i32,
    pub ip: u32,
    pub plus: u32,
    pub str_: String,
    pub remark: String,
}

impl MasterDenyStoreInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(5));
        w.i32(self.id);
        w.u32(self.ip);
        w.u32(self.plus);
        w.string(Some(&self.str_));
        w.string(Some(&self.remark));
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
            id: r.i32()?,
            ip: r.u32()?,
            plus: r.u32()?,
            str_: r.string()?.unwrap_or_default(),
            remark: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterDenyStoreResponseInfo`（formatter 4：Page, Size, Count, List<MasterDenyStoreInfo>）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterDenyStoreResponseInfo {
    pub page: i32,
    pub size: i32,
    pub count: i32,
    pub list: Vec<MasterDenyStoreInfo>,
}

impl MasterDenyStoreResponseInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.i32(self.page);
        w.i32(self.size);
        w.i32(self.count);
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
        let page = r.i32()?;
        let size = r.i32()?;
        let count = r.i32()?;
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                if let Some(v) = MasterDenyStoreInfo::deserialize_from(r)? {
                    list.push(v);
                }
            }
        }
        Ok(Some(Self {
            page,
            size,
            count,
            list,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterDenyAddInfo`（formatter 4：NodeId, Id, Str, Remark）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterDenyAddInfo {
    pub node_id: String,
    pub id: i32,
    pub str_: String,
    pub remark: String,
}

impl MasterDenyAddInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.node_id));
        w.i32(self.id);
        w.string(Some(&self.str_));
        w.string(Some(&self.remark));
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
            node_id: r.string()?.unwrap_or_default(),
            id: r.i32()?,
            str_: r.string()?.unwrap_or_default(),
            remark: r.string()?.unwrap_or_default(),
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `MasterDenyDelInfo`（formatter 2：NodeId, Id）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterDenyDelInfo {
    pub node_id: String,
    pub id: i32,
}

impl MasterDenyDelInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.node_id));
        w.i32(self.id);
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
            node_id: r.string()?.unwrap_or_default(),
            id: r.i32()?,
        }))
    }
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

// ---------------- 载荷助手（列表 / Ask 请求体） ----------------

/// `List<RelayServerNodeStoreInfo>`（`2105 Nodes` 响应）：i32 数量 + 每项。
pub fn nodes_payload(nodes: &[RelayServerNodeStoreInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(nodes.len()));
    for n in nodes {
        n.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<RelayServerNodeStoreInfo>`。
pub fn parse_nodes_payload(data: &[u8]) -> Result<Vec<RelayServerNodeStoreInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(v) = RelayServerNodeStoreInfo::deserialize_from(&mut r)? {
                out.push(v);
            }
        }
    }
    Ok(out)
}

/// `2103 Ask` 请求体：C# `(string toMachineId, string transactionId, uint flowId)` 的 MemoryPack
/// （ValueTuple 无对象头：2 个字符串 + u32）。注意 `FlowId` 是 **uint**（`ITunnelTransport.cs` 的
/// `TunnelTransportInfo.FlowId`），不是 `RelayMessageInfo.FlowId` 的 `ulong`。
pub fn relay_ask_request(remote_machine_id: &str, transaction_id: &str, flow_id: u32) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(remote_machine_id));
    w.string(Some(transaction_id));
    w.u32(flow_id);
    w.into_vec()
}

/// 解析 `2103 Ask` 请求体。
pub fn parse_relay_ask_request(data: &[u8]) -> Result<(String, String, u32), String> {
    let mut r = MpReader::new(data);
    let to = r.string()?.unwrap_or_default();
    let transaction = r.string()?.unwrap_or_default();
    let flow = r.u32()?;
    Ok((to, transaction, flow))
}

/// `2112 GetCache` 请求体：C# `(string key, string nodeId)` 的 MemoryPack（ValueTuple 无对象头：2 个字符串）。
/// 键由中继节点按握手报文算：Ask → `{FromId}->{ToId}->{FlowId}`，Answer → `{ToId}->{FromId}->{FlowId}`。
pub fn relay_get_cache_request(key: &str, node_id: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(key));
    w.string(Some(node_id));
    w.into_vec()
}

/// 解析 `2112 GetCache` 请求体 → `(key, nodeId)`。
pub fn parse_relay_get_cache_request(data: &[u8]) -> Result<(String, String), String> {
    let mut r = MpReader::new(data);
    let key = r.string()?.unwrap_or_default();
    let node = r.string()?.unwrap_or_default();
    Ok((key, node))
}

/// `RelayDefault` 配置同步（C# `RelaySyncDefault.GetData`）的载荷：
/// `KeyValuePair<string, TunnelProtocolType>` → MemoryPack 只写 Key 串 + Value（枚举底层 `byte`）。
pub fn kv_protocol_payload(node_id: &str, protocol: u8) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(node_id));
    w.u8(protocol);
    w.into_vec()
}

/// 解析 `RelayDefault` 同步载荷 → `(nodeId, protocol)`。
pub fn parse_kv_protocol_payload(data: &[u8]) -> Result<(String, u8), String> {
    let mut r = MpReader::new(data);
    let key = r.string()?.unwrap_or_default();
    let protocol = r.u8()?;
    Ok((key, protocol))
}

/// `2134 SignIn` 请求体：C# `(string serverId, string masterKey, string shareKey)` 的 MemoryPack
/// （ValueTuple 无对象头：3 个字符串）。节点用 `MasterKey` 或 `ShareKey` 向主控自报身份。
pub fn relay_signin_request(server_id: &str, master_key: &str, share_key: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(server_id));
    w.string(Some(master_key));
    w.string(Some(share_key));
    w.into_vec()
}

/// 解析 `2134 SignIn` 请求体 → `(serverId, masterKey, shareKey)`。
pub fn parse_relay_signin_request(data: &[u8]) -> Result<(String, String, String), String> {
    let mut r = MpReader::new(data);
    let a = r.string()?.unwrap_or_default();
    let b = r.string()?.unwrap_or_default();
    let c = r.string()?.unwrap_or_default();
    Ok((a, b, c))
}

// ---------------- 握手报文加密（C# `AesCrypto(password, PaddingMode.ANSIX923)`） ----------------

/// C# `AesCrypto.GenerateKeyAndIV`：`SHA384(UTF8(password))` 的前 16 字节作 Key、接着 16 字节作 IV。
pub fn relay_key_iv(password: &str) -> ([u8; 16], [u8; 16]) {
    let hash = Sha384::digest(password.as_bytes());
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&hash[0..16]);
    iv.copy_from_slice(&hash[16..32]);
    (key, iv)
}

/// ANSIX923 填充：末尾补 `n-1` 个 `0x00`，再补一个 `n`（`1..=16`）。
fn ansi_x923_pad(plain: &[u8]) -> Vec<u8> {
    let pad = 16 - (plain.len() % 16);
    let mut buf = Vec::with_capacity(plain.len() + pad);
    buf.extend_from_slice(plain);
    buf.extend(std::iter::repeat(0u8).take(pad - 1));
    buf.push(pad as u8);
    buf
}

fn ansi_x923_unpad(buf: &[u8]) -> Option<Vec<u8>> {
    let n = *buf.last()? as usize;
    if n == 0 || n > 16 || n > buf.len() {
        return None;
    }
    let body = &buf[..buf.len() - n];
    if buf[buf.len() - n..buf.len() - 1].iter().any(|b| *b != 0) {
        return None;
    }
    Some(body.to_vec())
}

/// C# `AesCrypto.Encode`：AES-128-CBC + ANSIX923 填充。
pub fn relay_encode(password: &str, plain: &[u8]) -> Vec<u8> {
    let (key, iv) = relay_key_iv(password);
    let cipher = Aes128::new(GenericArray::from_slice(&key));
    let buf = ansi_x923_pad(plain);
    let mut prev = iv;
    let mut out = Vec::with_capacity(buf.len());
    for chunk in buf.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        cipher.encrypt_block(&mut block);
        prev.copy_from_slice(&block);
        out.extend_from_slice(&block);
    }
    out
}

/// C# `AesCrypto.Decode`：AES-128-CBC 解密并去 ANSIX923 填充；密文长度非 16 倍数或填充非法 → `None`。
pub fn relay_decode(password: &str, cipher_text: &[u8]) -> Option<Vec<u8>> {
    if cipher_text.is_empty() || cipher_text.len() % 16 != 0 {
        return None;
    }
    let (key, iv) = relay_key_iv(password);
    let cipher = Aes128::new(GenericArray::from_slice(&key));
    let mut prev = iv;
    let mut out = Vec::with_capacity(cipher_text.len());
    for chunk in cipher_text.chunks(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        let mut this_ct = [0u8; 16];
        this_ct.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        prev.copy_from_slice(&this_ct);
        out.extend_from_slice(&block);
    }
    ansi_x923_unpad(&out)
}

// ---------------- 握手帧（C# `TransportRelay.SendMessage`） ----------------

/// C# `TransportRelay.SendMessage` 发出的首包：`[ResolverType.Relay(2)][密文长度 u32 LE][密文]`。
/// 密文 = `relay_encode(RELAY_PASSWORD, serialize(RelayMessageInfo))`。
pub fn relay_handshake_frame(msg: &RelayMessageInfo) -> Vec<u8> {
    let enc = relay_encode(RELAY_PASSWORD, &msg.serialize());
    let mut out = Vec::with_capacity(5 + enc.len());
    out.push(RESOLVER_TYPE_RELAY);
    out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    out.extend_from_slice(&enc);
    out
}

/// 解析本端收到的握手首包（与 `relay_handshake_frame` 对称）。返回 `(RelayMessageInfo, 帧总长度)`。
pub fn parse_relay_handshake_frame(buf: &[u8]) -> Result<Option<(RelayMessageInfo, usize)>, String> {
    if buf.len() < 5 {
        return Ok(None);
    }
    if buf[0] != RESOLVER_TYPE_RELAY {
        return Err(format!("首字节不是 ResolverType.Relay(2)：{}", buf[0]));
    }
    let len = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let plain = relay_decode(RELAY_PASSWORD, &buf[5..5 + len])
        .ok_or_else(|| format!("中继握手报文解密/去填充失败（{len} 字节密文）"))?;
    let msg = RelayMessageInfo::deserialize(&plain)?
        .ok_or_else(|| "中继握手报文为 null".to_string())?;
    Ok(Some((msg, 5 + len)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_message_roundtrip() {
        let m = RelayMessageInfo {
            mtype: RELAY_TYPE_ASK,
            flow_id: 0x0102_0304_0506_0708,
            from_id: "A".to_string(),
            to_id: "B".to_string(),
            master_id: "M".to_string(),
        };
        let b = m.serialize();
        assert_eq!(RelayMessageInfo::deserialize(&b).unwrap(), Some(m));
        assert_eq!(RelayMessageInfo::deserialize(&[0xff]), Ok(None));
    }

    #[test]
    fn relay_ask_result_roundtrip() {
        let node = RelayServerNodeStoreInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            host: "1.2.3.4:1802".to_string(),
            protocol: TUNNEL_PROTOCOL_TCP,
            connections: 3,
            bandwidth: 100,
            data_each_month: 1024,
            data_remain: 1 << 40,
            url: "https://u".to_string(),
            logo: "https://l".to_string(),
            master_key: "k".to_string(),
            version: "1.0".to_string(),
            connections_ratio: 1,
            bandwidth_ratio: 0.5,
            master_count: 2,
            id: 7,
            bandwidth_each: 50,
            public: true,
            last_ticks: 123456,
            manageable: false,
            delay: 0,
            share_key: String::new(),
        };
        let ask = RelayAskResultInfo {
            master_id: "M".to_string(),
            nodes: vec![node],
        };
        let b = ask.serialize();
        assert_eq!(RelayAskResultInfo::deserialize(&b).unwrap(), Some(ask));
        // 空列表
        let empty = RelayAskResultInfo::default();
        assert_eq!(
            RelayAskResultInfo::deserialize(&empty.serialize()).unwrap(),
            Some(empty)
        );
    }

    #[test]
    fn relay_crypto_matches_aes_cbc() {
        let (key, iv) = relay_key_iv(RELAY_PASSWORD);
        assert_eq!(key.len(), 16);
        assert_eq!(iv.len(), 16);
        // 明文 16 字节 → 填充整块 → 密文 32 字节
        let plain = b"0123456789abcdef";
        let ct = relay_encode(RELAY_PASSWORD, plain);
        assert_eq!(ct.len(), 32);
        assert_eq!(relay_decode(RELAY_PASSWORD, &ct).unwrap(), plain);
        // 空明文 → 16 字节（整块填充 0x10）
        let ct0 = relay_encode(RELAY_PASSWORD, b"");
        assert_eq!(ct0.len(), 16);
        assert_eq!(relay_decode(RELAY_PASSWORD, &ct0).unwrap(), Vec::<u8>::new());
        // 非法密文
        assert!(relay_decode(RELAY_PASSWORD, &ct[..15]).is_none());
    }

    #[test]
    fn relay_info_resolve_node_like_csharp_get_endpoint() {
        let fb: SocketAddr = "10.0.0.1:18080".parse().unwrap();
        // Host 优先，无端口补 1802
        let a = RelayInfo {
            node_id: String::new(),
            master_id: String::new(),
            node: Some("1.2.3.4:9999".to_string()),
            host: "5.6.7.8".to_string(),
        };
        assert_eq!(a.resolve_node(Some(fb)), Some("5.6.7.8:1802".parse().unwrap()));
        // Host 空 → 用 Node
        let b = RelayInfo {
            host: String::new(),
            ..a.clone()
        };
        assert_eq!(b.resolve_node(Some(fb)), Some("1.2.3.4:9999".parse().unwrap()));
        // Node 是回环 → 退回信令地址
        let c = RelayInfo {
            node: Some("127.0.0.1:1802".to_string()),
            host: String::new(),
            ..a.clone()
        };
        assert_eq!(c.resolve_node(Some(fb)), Some(fb));
        // 都没有 → fallback
        let d = RelayInfo {
            node: None,
            host: String::new(),
            ..a.clone()
        };
        assert_eq!(d.resolve_node(Some(fb)), Some(fb));
        assert_eq!(d.resolve_node(None), None);
    }

    #[test]
    fn relay_info_json_matches_csharp_shape() {
        let info = RelayInfo {
            node_id: "N1".to_string(),
            master_id: "M".to_string(),
            node: Some("1.2.3.4:1802".to_string()),
            host: "h".to_string(),
        };
        let s = info.to_csharp_json();
        assert_eq!(
            s,
            r#"{"Host":"h","MasterId":"M","Node":"1.2.3.4:1802","NodeId":"N1"}"#
        );
        assert_eq!(RelayInfo::from_csharp_json(&s).unwrap(), info);
        // Node 为 null
        let none = RelayInfo {
            node: None,
            ..info.clone()
        };
        let s2 = none.to_csharp_json();
        assert!(s2.contains(r#""Node":null"#));
        assert_eq!(RelayInfo::from_csharp_json(&s2).unwrap(), none);
        // 属性名大小写不敏感
        let lower = r#"{"nodeId":"N1","masterId":"M","node":"1.2.3.4:1802","host":"h"}"#;
        assert_eq!(RelayInfo::from_csharp_json(lower).unwrap(), info);
    }

    #[test]
    fn relay_cache_info_roundtrip() {
        let c = RelayCacheInfo {
            flow_id: 7,
            from_id: "A".to_string(),
            from_name: "na".to_string(),
            to_id: "B".to_string(),
            to_name: "nb".to_string(),
            group_id: "g".to_string(),
            super_: true,
            bandwidth: 1.5,
            user_id: "u".to_string(),
        };
        assert_eq!(RelayCacheInfo::deserialize(&c.serialize()).unwrap(), Some(c));
    }

    #[test]
    fn nodes_payload_and_ask_request_roundtrip() {
        let n = RelayServerNodeStoreInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            protocol: TUNNEL_PROTOCOL_TCP,
            bandwidth_each: 50,
            ..Default::default()
        };
        let b = nodes_payload(&[n.clone()]);
        assert_eq!(parse_nodes_payload(&b).unwrap(), vec![n]);
        assert!(parse_nodes_payload(&nodes_payload(&[])).unwrap().is_empty());

        let req = relay_ask_request("B", "tuntap@1", 0x0506_0708);
        assert_eq!(
            parse_relay_ask_request(&req).unwrap(),
            ("B".to_string(), "tuntap@1".to_string(), 0x0506_0708)
        );
    }

    #[test]
    fn relay_default_kv_matches_csharp_vector() {
        // C# 向量（`tools/cs-relay-vectors` 的 `relay.defaultkv.hex`）："NODE-1" + Udp(2)
        let b = kv_protocol_payload("NODE-1", TUNNEL_PROTOCOL_UDP);
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(hex, "f9ffffff060000004e4f44452d3102");
        let (k, p) = parse_kv_protocol_payload(&b).unwrap();
        assert_eq!((k.as_str(), p), ("NODE-1", TUNNEL_PROTOCOL_UDP));
        // 空串 + None(0)
        let b0 = kv_protocol_payload("", 0);
        let (k0, p0) = parse_kv_protocol_payload(&b0).unwrap();
        assert_eq!((k0.as_str(), p0), ("", 0));
    }

    #[test]
    fn relay_get_cache_request_roundtrip() {
        let b = relay_get_cache_request("A->B->7", "node-1");
        assert_eq!(
            parse_relay_get_cache_request(&b).unwrap(),
            ("A->B->7".to_string(), "node-1".to_string())
        );
        // MemoryPack 字符串头：非空 = -(utf8字节数+1) 的 i32 + utf16 长度 + 字节
        assert_eq!(&b[..4], &(-8i32).to_le_bytes());
    }

    #[test]
    fn node_share_info_and_key_roundtrip() {
        // base64 与 C# `Convert.ToBase64String` 对拍
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"a"), "YQ==");
        assert_eq!(b64_encode(b"ab"), "YWI=");
        assert_eq!(b64_encode(b"abc"), "YWJj");
        assert_eq!(b64_decode("YWJj").unwrap(), b"abc");
        assert!(b64_decode("abc").is_none());

        let info = NodeShareInfo {
            node_id: "node-1".into(),
            name: "n1".into(),
            host: "1.2.3.4:1802".into(),
            master_key: String::new(),
        };
        let b = info.serialize();
        assert_eq!(b[0], 4, "对象头应为 4 个成员");
        assert_eq!(NodeShareInfo::deserialize(&b).unwrap().unwrap(), info);
        // shareKey：base64(AesCrypto(ser(info))) 往返
        let sk = node_share_key(&info);
        assert_eq!(parse_node_share_key(&sk).unwrap(), info);
        assert!(parse_node_share_key("not-base64!!").is_none());
    }

    #[test]
    fn masters_dto_roundtrip() {
        use crate::tunnel_signal::IpEndPoint;
        // MastersRequestInfo（3 成员：NodeId, Page, Size）
        let req = MastersRequestInfo {
            node_id: "node-1".into(),
            page: 1,
            size: 10,
        };
        let b = req.serialize();
        assert_eq!(b[0], 3, "对象头应为 3 个成员");
        assert_eq!(MastersRequestInfo::deserialize(&b).unwrap().unwrap(), req);

        // MasterConnInfo（2 成员：NodeId, Addr）：IPEndPoint = 两个 collection header（IPv4 11 + 7）
        let mc = MasterConnInfo {
            node_id: "M1".into(),
            addr: Some(IpEndPoint {
                addr: "127.0.0.1".parse().unwrap(),
                port: 1802,
            }),
        };
        let b = mc.serialize();
        assert_eq!(b[0], 2, "对象头应为 2 个成员");
        assert_eq!(MasterConnInfo::deserialize(&b).unwrap().unwrap(), mc);
        // IPv6 往返（头 23 + 长 19）
        let mc6 = MasterConnInfo {
            node_id: "M1".into(),
            addr: Some(IpEndPoint {
                addr: "::1".parse().unwrap(),
                port: 1802,
            }),
        };
        assert_eq!(
            MasterConnInfo::deserialize(&mc6.serialize()).unwrap().unwrap(),
            mc6
        );
        // Addr = null → collection header -1
        let mc_null = MasterConnInfo {
            node_id: "M1".into(),
            addr: None,
        };
        let b = mc_null.serialize();
        assert_eq!(&b[b.len() - 4..], &(-1i32).to_le_bytes());
        assert_eq!(
            MasterConnInfo::deserialize(&b).unwrap().unwrap(),
            mc_null
        );

        // MastersResponseInfo（4 成员：Page, Size, Count, List<MasterConnInfo>）
        let resp = MastersResponseInfo {
            page: 1,
            size: 10,
            count: 1,
            list: vec![mc],
        };
        let b = resp.serialize();
        assert_eq!(b[0], 4, "对象头应为 4 个成员");
        assert_eq!(MastersResponseInfo::deserialize(&b).unwrap().unwrap(), resp);
    }

    #[test]
    fn deny_dto_roundtrip() {
        let req = MasterDenyStoreRequestInfo {
            node_id: "node-1".into(),
            page: 1,
            size: 10,
            str_: "1.2".into(),
        };
        let b = req.serialize();
        assert_eq!(b[0], 4, "MasterDenyStoreRequestInfo 应为 4 个成员");
        assert_eq!(
            MasterDenyStoreRequestInfo::deserialize(&b).unwrap().unwrap(),
            req
        );

        let info = MasterDenyStoreInfo {
            id: 3,
            ip: 0x0102_0300,
            plus: 255,
            str_: "1.2.3.0/24".into(),
            remark: "rm".into(),
        };
        let b = info.serialize();
        assert_eq!(b[0], 5, "MasterDenyStoreInfo 应为 5 个成员");
        assert_eq!(MasterDenyStoreInfo::deserialize(&b).unwrap().unwrap(), info);

        let resp = MasterDenyStoreResponseInfo {
            page: 1,
            size: 10,
            count: 1,
            list: vec![info],
        };
        let b = resp.serialize();
        assert_eq!(b[0], 4, "MasterDenyStoreResponseInfo 应为 4 个成员");
        assert_eq!(
            MasterDenyStoreResponseInfo::deserialize(&b).unwrap().unwrap(),
            resp
        );

        let add = MasterDenyAddInfo {
            node_id: "node-1".into(),
            id: 0,
            str_: "1.2.3.0/24".into(),
            remark: "rm".into(),
        };
        let b = add.serialize();
        assert_eq!(b[0], 4, "MasterDenyAddInfo 应为 4 个成员");
        assert_eq!(MasterDenyAddInfo::deserialize(&b).unwrap().unwrap(), add);

        let del = MasterDenyDelInfo {
            node_id: "node-1".into(),
            id: 3,
        };
        let b = del.serialize();
        assert_eq!(b[0], 2, "MasterDenyDelInfo 应为 2 个成员");
        assert_eq!(MasterDenyDelInfo::deserialize(&b).unwrap().unwrap(), del);
    }

    #[test]
    fn relay_node_report_and_signin_roundtrip() {
        let info = RelayServerNodeReportInfo {
            node_id: "node-1".into(),
            name: "n1".into(),
            host: "1.2.3.4:1802".into(),
            protocol: 1,
            connections: 10,
            bandwidth: 100,
            data_each_month: 200,
            data_remain: 123456789,
            url: "https://u".into(),
            logo: "https://l".into(),
            master_key: "mk".into(),
            version: "1.2.3".into(),
            connections_ratio: 2,
            bandwidth_ratio: 0.5,
            master_count: 3,
        };
        let b = info.serialize();
        assert_eq!(b[0], 15, "对象头应为 15 个成员");
        let back = RelayServerNodeReportInfo::deserialize(&b).unwrap().unwrap();
        assert_eq!(back, info);
        // 转成 StoreInfo（前 15 个字段照抄，其余默认）
        let store = RelayServerNodeStoreInfo::from(&info);
        assert_eq!(store.node_id, "node-1");
        assert_eq!(store.bandwidth_each, 0);

        let s = relay_signin_request("node-1", "mk", "sk");
        assert_eq!(
            parse_relay_signin_request(&s).unwrap(),
            ("node-1".to_string(), "mk".to_string(), "sk".to_string())
        );
    }

    #[test]
    fn relay_handshake_frame_roundtrip() {
        let m = RelayMessageInfo {
            mtype: RELAY_TYPE_ANSWER,
            flow_id: 9,
            from_id: "B".to_string(),
            to_id: "A".to_string(),
            master_id: "M".to_string(),
        };
        let frame = relay_handshake_frame(&m);
        assert_eq!(frame[0], RESOLVER_TYPE_RELAY);
        assert_eq!(
            u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize,
            frame.len() - 5
        );
        let (got, n) = parse_relay_handshake_frame(&frame).unwrap().unwrap();
        assert_eq!(got, m);
        assert_eq!(n, frame.len());
        // 数据不够 → Ok(None)
        assert!(parse_relay_handshake_frame(&frame[..frame.len() - 1])
            .unwrap()
            .is_none());
        // 首字节不对 → Err
        let mut bad = frame.clone();
        bad[0] = 1;
        assert!(parse_relay_handshake_frame(&bad).is_err());
    }

    /// 第 100 步：`RelayServerNodeReportInfoOld`（17 成员；后 4 个带 `count > 13/14/15/16` 门槛）。
    #[test]
    fn relay_report_info_old_roundtrip_and_count_gates() {
        let v = RelayServerNodeReportInfoOld {
            id: "NODE-OLD".to_string(),
            name: "old-node".to_string(),
            max_connection: 100,
            max_bandwidth: 12.5,
            max_bandwidth_total: 50.0,
            max_gb_total: 1000.0,
            max_gb_total_last_bytes: 1234567,
            connection_ratio: 0.25,
            bandwidth_ratio: 1.5,
            public: true,
            delay: 30,
            end_point: Some(IpEndPoint {
                addr: "203.0.113.7".parse().unwrap(),
                port: 1802,
            }),
            last_ticks: 123456789,
            url: "https://linker-doc.snltty.com".to_string(),
            allow_protocol: 1,
            sync2_server: true,
            version: "v2.0.22".to_string(),
        };
        let b = v.serialize();
        assert_eq!(b[0], 17, "对象头 = 成员数 17");
        assert_eq!(
            RelayServerNodeReportInfoOld::deserialize(&b).unwrap(),
            Some(v.clone())
        );
        // 默认值照 C#：Url / AllowProtocol=Tcp
        let d = RelayServerNodeReportInfoOld::default();
        assert_eq!(d.url, "https://linker-doc.snltty.com");
        assert_eq!(d.allow_protocol, 1);
        // null → 0xff
        assert_eq!(
            RelayServerNodeReportInfoOld::deserialize(&[0xff]).unwrap(),
            None
        );
        // 老版本少写字段（count=13）：url/allow_protocol/sync2_server/version 保持默认
        let mut w = MpWriter::new();
        w.object_header(Some(13));
        w.string(Some("N13"));
        w.string(Some("n13"));
        w.i32(0);
        w.f64(0.0);
        w.f64(0.0);
        w.f64(0.0);
        w.i64(0);
        w.f64(0.0);
        w.f64(0.0);
        w.boolean(false);
        w.i32(0);
        w.collection_header(None);
        w.i64(0);
        let old = RelayServerNodeReportInfoOld::deserialize(&w.into_vec())
            .unwrap()
            .unwrap();
        assert_eq!(old.id, "N13");
        assert_eq!(old.url, RelayServerNodeReportInfoOld::default().url);
        assert_eq!(old.allow_protocol, 1);
        assert_eq!(old.version, String::new());
    }
}
