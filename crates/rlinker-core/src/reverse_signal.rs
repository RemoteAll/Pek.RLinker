//! 内网穿透（reverse）：对齐 C# `linker.messenger.reverse`（`ReverseMessengerIds` / `ReverseSerializer.cs`）。
//!
//! 本轮只放**线格式**：消息 id 常量 + `2328 Nodes` 要用的两个节点 DTO（`ReverseServerNodeStoreInfo` 22 成员、
//! `ReverseServerNodeReportInfo` 17 成员）+ `List<...>` 的编解码。成员顺序照 `ReverseSerializer.cs` 的
//! `WriteValue` 顺序（注意 StoreInfo 的 `Delay` / `ShareKey` **不上线**）。

use std::net::IpAddr;

use crate::memorypack::{MpReader, MpWriter};
use crate::tunnel_signal::{
    read_ip_address, read_ip_endpoint, write_ip_address, write_ip_endpoint, IpEndPoint,
};

/// C# `ReverseMessengerIds`（`linker.messenger.reverse\messenger\ReverseMessengerIds.cs`）。
pub mod reverse_messenger_ids {
    pub const GET_FORWARD: u16 = 2305;
    pub const GET: u16 = 2306;
    pub const ADD_CLIENT: u16 = 2307;
    pub const ADD_CLIENT_FORWARD: u16 = 2308;
    pub const REMOVE_CLIENT: u16 = 2309;
    pub const REMOVE_CLIENT_FORWARD: u16 = 2310;
    pub const TEST_CLIENT: u16 = 2311;
    pub const TEST_CLIENT_FORWARD: u16 = 2312;
    pub const START_CLIENT: u16 = 2313;
    pub const START_CLIENT_FORWARD: u16 = 2314;
    pub const STOP_CLIENT: u16 = 2315;
    pub const STOP_CLIENT_FORWARD: u16 = 2316;
    pub const NODE_REPORT: u16 = 2321;
    pub const NODES: u16 = 2328;
    pub const HEART: u16 = 2334;
    pub const SIGNIN: u16 = 2336;
    pub const REPORT: u16 = 2337;
    pub const SHARE: u16 = 2338;
    pub const SHARE_FORWARD: u16 = 2339;
    pub const IMPORT: u16 = 2340;
    pub const REMOVE: u16 = 2341;
    pub const UPDATE_FORWARD: u16 = 2342;
    pub const UPDATE: u16 = 2343;
    pub const EXIT_FORWARD: u16 = 2344;
    pub const EXIT: u16 = 2345;
    pub const UPGRADE_FORWARD: u16 = 2346;
    pub const UPGRADE: u16 = 2347;
    pub const START: u16 = 2348;
    pub const START_FORWARD: u16 = 2349;
    pub const STOP: u16 = 2350;
    pub const STOP_FORWARD: u16 = 2351;
    pub const PROXY: u16 = 2352;
    pub const PROXY_FORWARD: u16 = 2353;
    pub const MASTER_REVERSE: u16 = 2354;
    pub const MASTERS: u16 = 2355;
    pub const DENY_REVERSE: u16 = 2356;
    pub const DENYS: u16 = 2357;
    pub const DENYS_ADD_FORWARD: u16 = 2358;
    pub const DENYS_ADD: u16 = 2359;
    pub const DENYS_DEL_FORWARD: u16 = 2360;
    pub const DENYS_DEL: u16 = 2361;
}

/// C# `ReverseServerNodeReportInfo`（17 个成员）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseServerNodeReportInfo {
    pub node_id: String,
    pub name: String,
    pub host: String,
    pub domain: String,
    pub web_port: i32,
    pub tunnel_ports: String,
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

impl ReverseServerNodeReportInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(17));
        w.string(Some(&self.node_id));
        w.string(Some(&self.name));
        w.string(Some(&self.host));
        w.string(Some(&self.domain));
        w.i32(self.web_port);
        w.string(Some(&self.tunnel_ports));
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
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            node_id: r.string()?.unwrap_or_default(),
            name: r.string()?.unwrap_or_default(),
            host: r.string()?.unwrap_or_default(),
            domain: r.string()?.unwrap_or_default(),
            web_port: r.i32()?,
            tunnel_ports: r.string()?.unwrap_or_default(),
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

/// C# `ReverseServerNodeStoreInfo`（22 个成员；`Delay` / `ShareKey` 不上线）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseServerNodeStoreInfo {
    pub node_id: String,
    pub name: String,
    pub host: String,
    pub domain: String,
    pub web_port: i32,
    pub tunnel_ports: String,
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
    /// 不上线（C# MemoryPack formatter 只写 22 个成员）——本地保留，`GetNodes` 输出前清空。
    pub share_key: String,
    pub delay: i32,
}

impl ReverseServerNodeStoreInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(22));
        w.string(Some(&self.node_id));
        w.string(Some(&self.name));
        w.string(Some(&self.host));
        w.string(Some(&self.domain));
        w.i32(self.web_port);
        w.string(Some(&self.tunnel_ports));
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
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            node_id: r.string()?.unwrap_or_default(),
            name: r.string()?.unwrap_or_default(),
            host: r.string()?.unwrap_or_default(),
            domain: r.string()?.unwrap_or_default(),
            web_port: r.i32()?,
            tunnel_ports: r.string()?.unwrap_or_default(),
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
            share_key: String::new(),
            delay: 0,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<ReverseServerNodeStoreInfo>`（`2328 Nodes` 的回应）。
pub fn reverse_nodes_payload(nodes: &[ReverseServerNodeStoreInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(nodes.len()));
    for n in nodes {
        n.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<ReverseServerNodeStoreInfo>`。
pub fn parse_reverse_nodes_payload(data: &[u8]) -> Result<Vec<ReverseServerNodeStoreInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(v) = ReverseServerNodeStoreInfo::deserialize_from(&mut r)? {
                out.push(v);
            }
        }
    }
    Ok(out)
}


/// C# `ReverseServerNodeReportInfoOld`（17 个成员；`2321 NodeReport` 的旧上报体，
/// 成员顺序照 `ReverseSerializer.cs` 的 `ReverseServerNodeReportInfoOldFormatter`）。
#[derive(Clone, Debug, PartialEq)]
pub struct ReverseServerNodeReportInfoOld {
    pub id: String,
    pub max_bandwidth: f64,
    pub max_bandwidth_total: f64,
    pub max_gb_total: f64,
    pub max_gb_total_last_bytes: i64,
    pub bandwidth_ratio: f64,
    pub name: String,
    pub public: bool,
    pub delay: i32,
    pub domain: String,
    pub address: Option<IpAddr>,
    pub last_ticks: i64,
    pub url: String,
    pub sync2_server: bool,
    pub version: String,
    pub web_port: i32,
    pub port_range: Vec<i32>,
}

impl Default for ReverseServerNodeReportInfoOld {
    fn default() -> Self {
        Self {
            id: String::new(),
            max_bandwidth: 0.0,
            max_bandwidth_total: 0.0,
            max_gb_total: 0.0,
            max_gb_total_last_bytes: 0,
            bandwidth_ratio: 0.0,
            name: String::new(),
            public: false,
            delay: 0,
            domain: String::new(),
            address: None,
            last_ticks: 0,
            // C# 类默认值
            url: "https://linker-doc.snltty.com".to_string(),
            sync2_server: false,
            version: String::new(),
            web_port: 0,
            port_range: vec![1025, 65535],
        }
    }
}

impl ReverseServerNodeReportInfoOld {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(17));
        w.string(Some(&self.id));
        w.f64(self.max_bandwidth);
        w.f64(self.max_bandwidth_total);
        w.f64(self.max_gb_total);
        w.i64(self.max_gb_total_last_bytes);
        w.f64(self.bandwidth_ratio);
        w.string(Some(&self.name));
        w.boolean(self.public);
        w.i32(self.delay);
        w.string(Some(&self.domain));
        match &self.address {
            Some(a) => write_ip_address(w, a),
            // C# `IPAddressFormatter`：null → collection header -1
            None => w.collection_header(None),
        }
        w.i64(self.last_ticks);
        w.string(Some(&self.url));
        w.boolean(self.sync2_server);
        w.string(Some(&self.version));
        w.i32(self.web_port);
        w.collection_header(Some(self.port_range.len()));
        for v in &self.port_range {
            w.i32(*v);
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let mut d = Self::default();
        d.id = r.string()?.unwrap_or_default();
        d.max_bandwidth = r.f64()?;
        d.max_bandwidth_total = r.f64()?;
        d.max_gb_total = r.f64()?;
        d.max_gb_total_last_bytes = r.i64()?;
        d.bandwidth_ratio = r.f64()?;
        d.name = r.string()?.unwrap_or_default();
        d.public = r.boolean()?;
        d.delay = r.i32()?;
        d.domain = r.string()?.unwrap_or_default();
        d.address = read_ip_address(r)?;
        d.last_ticks = r.i64()?;
        d.url = r.string()?.unwrap_or_default();
        d.sync2_server = r.boolean()?;
        d.version = r.string()?.unwrap_or_default();
        d.web_port = r.i32()?;
        let mut range = Vec::new();
        if let Some(n) = r.collection_header()? {
            range.reserve(n);
            for _ in 0..n {
                range.push(r.i32()?);
            }
        }
        d.port_range = range;
        Ok(Some(d))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}


/// C# `System.Net.Sockets.ProtocolType`（`ReverseProxyInfo.ProtocolType`；MemoryPack 按 int32 写枚举）。
pub const PROTOCOL_TYPE_TCP: i32 = 6;
pub const PROTOCOL_TYPE_UDP: i32 = 17;

/// C# `ReverseAddInfo`（7 成员；`2308 StartForward` / `2310 StopForward` / `2348 Start` / `2350 Stop`）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseAddInfo {
    pub domain: String,
    pub remote_port: i32,
    pub node_id: String,
    pub machine_id: String,
    pub group_id: String,
    pub super_: bool,
    pub bandwidth: f64,
}

impl ReverseAddInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(7));
        w.string(Some(&self.domain));
        w.i32(self.remote_port);
        w.string(Some(&self.node_id));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.group_id));
        w.boolean(self.super_);
        w.f64(self.bandwidth);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            domain: r.string()?.unwrap_or_default(),
            remote_port: r.i32()?,
            node_id: r.string()?.unwrap_or_default(),
            machine_id: r.string()?.unwrap_or_default(),
            group_id: r.string()?.unwrap_or_default(),
            super_: r.boolean()?,
            bandwidth: r.f64()?,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `ReverseAddResultInfo`（3 成员；`Start/Stop` 的回执）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseAddResultInfo {
    pub success: bool,
    pub message: String,
    pub buffer_size: u8,
}

impl ReverseAddResultInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.boolean(self.success);
        w.string(Some(&self.message));
        w.u8(self.buffer_size);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            success: r.boolean()?,
            message: r.string()?.unwrap_or_default(),
            buffer_size: r.u8()?,
        }))
    }
}

/// C# `ReverseInfo`（12 成员；客户端侧的穿透条目，`2306 Get` 回 `List<ReverseInfo>`）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseInfo {
    pub id: i64,
    pub name: String,
    pub domain: String,
    pub remote_port: i32,
    pub buffer_size: u8,
    pub local_ep: Option<IpEndPoint>,
    pub started: bool,
    pub msg: String,
    pub local_msg: String,
    pub remote_port_min: i32,
    pub remote_port_max: i32,
    pub node_id: String,
    /// C# `ReverseInfo.NodeId1`（**不上线**：formatter 只写 12 个成员；客户端记住「上次 Start 用的节点」）
    pub node_id1: String,
}

impl ReverseInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(12));
        w.i64(self.id);
        w.string(Some(&self.name));
        w.string(Some(&self.domain));
        w.i32(self.remote_port);
        w.u8(self.buffer_size);
        write_ip_endpoint(w, self.local_ep.as_ref());
        w.boolean(self.started);
        w.string(Some(&self.msg));
        w.string(Some(&self.local_msg));
        w.i32(self.remote_port_min);
        w.i32(self.remote_port_max);
        w.string(Some(&self.node_id));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: r.i64()?,
            name: r.string()?.unwrap_or_default(),
            domain: r.string()?.unwrap_or_default(),
            remote_port: r.i32()?,
            buffer_size: r.u8()?,
            local_ep: read_ip_endpoint(r)?,
            started: r.boolean()?,
            msg: r.string()?.unwrap_or_default(),
            local_msg: r.string()?.unwrap_or_default(),
            remote_port_min: r.i32()?,
            remote_port_max: r.i32()?,
            node_id: r.string()?.unwrap_or_default(),
            node_id1: String::new(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<ReverseInfo>`（`2306 Get` 的回应）。
pub fn reverse_infos_payload(list: &[ReverseInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(list.len()));
    for i in list {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// C# `ReverseAddForwardInfo`（2 成员；`2308 AddClientForward`：MachineId + 嵌套 `ReverseInfo`）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseAddForwardInfo {
    pub machine_id: String,
    pub data: Option<ReverseInfo>,
}

impl ReverseAddForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => d.serialize_into(&mut w),
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            data: ReverseInfo::deserialize_from(&mut r)?,
        }))
    }
}

/// C# `ReverseRemoveForwardInfo`（2 成员；`2310/2314/2316`：MachineId + Id）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseRemoveForwardInfo {
    pub machine_id: String,
    pub id: i32,
}

impl ReverseRemoveForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.i32(self.id);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            id: r.i32()?,
        }))
    }
}

/// C# `ReverseProxyInfo`（8 成员；`2352 Proxy` / `2353 ProxyForward`）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReverseProxyInfo {
    pub id: u64,
    pub domain: String,
    pub remote_port: i32,
    pub buffer_size: u8,
    pub machine_id: String,
    pub node_id: String,
    /// C# `ProtocolType`（枚举按 int32 写：`Tcp` = 6、`Udp` = 17）
    pub protocol_type: i32,
    pub addr: Option<IpAddr>,
}

impl ReverseProxyInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(8));
        w.u64(self.id);
        w.string(Some(&self.domain));
        w.i32(self.remote_port);
        w.u8(self.buffer_size);
        w.string(Some(&self.machine_id));
        w.string(Some(&self.node_id));
        w.i32(self.protocol_type);
        match &self.addr {
            Some(a) => write_ip_address(&mut w, a),
            None => w.collection_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_c) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: r.u64()?,
            domain: r.string()?.unwrap_or_default(),
            remote_port: r.i32()?,
            buffer_size: r.u8()?,
            machine_id: r.string()?.unwrap_or_default(),
            node_id: r.string()?.unwrap_or_default(),
            protocol_type: r.i32()?,
            addr: read_ip_address(&mut r)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 22 成员的对象头 + 字段顺序（黄金向量见 `tools/cs-relay-vectors` 的 `relay.rev.node.hex`）。
    #[test]
    fn reverse_node_store_info_matches_csharp_layout() {
        let n = ReverseServerNodeStoreInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            host: "1.2.3.4:1802".to_string(),
            domain: "d".to_string(),
            web_port: 8080,
            tunnel_ports: "1024-65535".to_string(),
            connections: 3,
            bandwidth: 100,
            data_each_month: 1024,
            data_remain: 1099511627776,
            url: "https://u".to_string(),
            logo: "https://l".to_string(),
            master_key: "k".to_string(),
            version: "v2.0.22".to_string(),
            connections_ratio: 1,
            bandwidth_ratio: 0.5,
            master_count: 2,
            id: 7,
            bandwidth_each: 50,
            public: true,
            last_ticks: 123456,
            manageable: false,
            share_key: "SHOULD-NOT-APPEAR".to_string(),
            delay: 99,
        };
        let b = n.serialize();
        let h = hex(&b);
        // 对象头 22 = 16；"N1" = fdffffff（= -(2+1)）+ utf16 长 2（02000000）+ 4e31
        assert!(h.starts_with("16fdffffff020000004e31"), "对象头 22 + \"N1\"");
        // ShareKey / Delay 不上线 → 序列化后的长度不含它们
        assert!(!h.contains(&hex("SHOULD-NOT-APPEAR".as_bytes())));
        let back = ReverseServerNodeStoreInfo::deserialize(&b).unwrap().unwrap();
        assert_eq!(back.node_id, "N1");
        assert_eq!(back.web_port, 8080);
        assert_eq!(back.data_remain, 1099511627776);
        assert_eq!(back.bandwidth_ratio, 0.5);
        assert_eq!(back.id, 7);
        assert_eq!(back.bandwidth_each, 50);
        assert!(back.public);
        assert_eq!(back.last_ticks, 123456);
        assert!(!back.manageable);
        assert!(back.share_key.is_empty());
        assert_eq!(back.delay, 0);
        // 列表编解码
        let payload = reverse_nodes_payload(std::slice::from_ref(&n));
        let list = parse_reverse_nodes_payload(&payload).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].node_id, "N1");
        // 空列表 = 00000000（collection_header 0）
        assert_eq!(hex(&reverse_nodes_payload(&[])), "00000000");
    }

    #[test]
    fn reverse_node_report_info_roundtrip() {
        let r = ReverseServerNodeReportInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            host: "h".to_string(),
            domain: "d".to_string(),
            web_port: 80,
            tunnel_ports: "1024-65535".to_string(),
            connections: 1,
            bandwidth: 2,
            data_each_month: 3,
            data_remain: 4,
            url: "u".to_string(),
            logo: "l".to_string(),
            master_key: "k".to_string(),
            version: "v".to_string(),
            connections_ratio: 5,
            bandwidth_ratio: 0.25,
            master_count: 6,
        };
        let b = r.serialize();
        assert_eq!(b[0], 17);
        assert_eq!(ReverseServerNodeReportInfo::deserialize(&b).unwrap().unwrap(), r);
    }

    /// `ReverseServerNodeReportInfoOld`（`2321 NodeReport` 的旧上报体，17 成员）：
    /// 对象头 17 + 字段顺序 + `IPAddress`（MemoryPack `[n][addr]` span）+ `int[] PortRange`，roundtrip 一致。
    #[test]
    fn reverse_node_report_old_roundtrip() {
        let mut o = ReverseServerNodeReportInfoOld {
            id: "N2".to_string(),
            max_bandwidth: 1.5,
            max_bandwidth_total: 2.5,
            max_gb_total: 3.5,
            max_gb_total_last_bytes: 4,
            bandwidth_ratio: 0.75,
            name: "n2".to_string(),
            public: true,
            delay: 7,
            domain: "dd".to_string(),
            address: Some("1.2.3.4".parse().unwrap()),
            last_ticks: 99,
            url: "https://u2".to_string(),
            sync2_server: true,
            version: "v2.0.22".to_string(),
            web_port: 8081,
            port_range: vec![1025, 65535],
        };
        let b = o.serialize();
        let h = hex(&b);
        // 对象头 17 = 0x11；"N2" = fdffffff（= -(2+1)）+ utf16 长 2 + 4e32
        assert!(h.starts_with("11fdffffff020000004e32"), "对象头 17 + \"N2\"");
        let back = ReverseServerNodeReportInfoOld::deserialize(&b).unwrap().unwrap();
        assert_eq!(back, o);
        // 空 Address（null）也能 roundtrip；PortRange 空数组
        o.address = None;
        o.port_range = Vec::new();
        let b = o.serialize();
        assert_eq!(ReverseServerNodeReportInfoOld::deserialize(&b).unwrap().unwrap(), o);
    }

    /// 控制面 6 个 DTO（`ReverseAddInfo`7 / `ReverseAddResultInfo`3 / `ReverseInfo`12 /
    /// `ReverseAddForwardInfo`2 / `ReverseRemoveForwardInfo`2 / `ReverseProxyInfo`8）roundtrip +
    /// 对象头（黄金向量见 `relay.rev.{add,result,info,addfwd,removefwd,proxy}.hex`）。
    #[test]
    fn reverse_control_dtos_roundtrip() {
        let add = ReverseAddInfo {
            domain: "d.example".to_string(),
            remote_port: 8080,
            node_id: "N1".to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            super_: true,
            bandwidth: 12.5,
        };
        let b = add.serialize();
        assert_eq!(b[0], 7, "ReverseAddInfo 对象头 7");
        assert_eq!(ReverseAddInfo::deserialize(&b).unwrap().unwrap(), add);

        let res = ReverseAddResultInfo {
            success: true,
            message: "ok".to_string(),
            buffer_size: 3,
        };
        let b = res.serialize();
        assert_eq!(b[0], 3);
        assert_eq!(ReverseAddResultInfo::deserialize(&b).unwrap().unwrap(), res);

        let info = ReverseInfo {
            id: 9,
            name: "r1".to_string(),
            domain: "d2".to_string(),
            remote_port: 8081,
            buffer_size: 3,
            local_ep: Some(IpEndPoint {
                addr: "127.0.0.1".parse().unwrap(),
                port: 22,
            }),
            started: true,
            msg: "m".to_string(),
            local_msg: "lm".to_string(),
            remote_port_min: 1025,
            remote_port_max: 65535,
            node_id: "N1".to_string(),
            node_id1: String::new(),
        };
        let b = info.serialize();
        assert_eq!(b[0], 12);
        assert_eq!(ReverseInfo::deserialize(&b).unwrap().unwrap(), info);
        // LocalEP = null 也能 roundtrip
        let mut info2 = info.clone();
        info2.local_ep = None;
        let b = info2.serialize();
        assert_eq!(ReverseInfo::deserialize(&b).unwrap().unwrap(), info2);

        let addf = ReverseAddForwardInfo {
            machine_id: "M1".to_string(),
            data: Some(info.clone()),
        };
        let b = addf.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(ReverseAddForwardInfo::deserialize(&b).unwrap().unwrap(), addf);
        // data = null（C# `serialize(info.Data)` 写 0xFF）
        let addf2 = ReverseAddForwardInfo {
            machine_id: "M1".to_string(),
            data: None,
        };
        let b = addf2.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(ReverseAddForwardInfo::deserialize(&b).unwrap().unwrap(), addf2);

        let rmf = ReverseRemoveForwardInfo {
            machine_id: "M1".to_string(),
            id: 9,
        };
        let b = rmf.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(ReverseRemoveForwardInfo::deserialize(&b).unwrap().unwrap(), rmf);

        let px = ReverseProxyInfo {
            id: 7,
            domain: "dd".to_string(),
            remote_port: 8080,
            buffer_size: 3,
            machine_id: "M1".to_string(),
            node_id: "N1".to_string(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: Some("1.2.3.4".parse().unwrap()),
        };
        let b = px.serialize();
        assert_eq!(b[0], 8);
        assert_eq!(ReverseProxyInfo::deserialize(&b).unwrap().unwrap(), px);
        // ProtocolType 是 int32（C# 枚举按 int32 写：Tcp=6/Udp=17）
        assert_eq!(PROTOCOL_TYPE_TCP, 6);
        assert_eq!(PROTOCOL_TYPE_UDP, 17);
        // List<ReverseInfo>
        let list = reverse_infos_payload(&[info.clone(), info2]);
        let mut r = MpReader::new(&list);
        let n = r.collection_header().unwrap().unwrap();
        assert_eq!(n, 2);
    }
}
