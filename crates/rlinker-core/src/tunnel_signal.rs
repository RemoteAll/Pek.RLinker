//! 打洞信令 payload 的 MemoryPack 编解码（对齐 C# `linker.messenger.serializer.memorypack\TunnelSerializer.cs`
//! 里手写的 `MemoryPackFormatter<T>`）。
//!
//! 覆盖本轮已对齐的三个消息体：
//! - `TunnelWanPortProtocolInfo`（messenger 2001 `Info`）
//! - `TunnelTransportWanPortInfo`（打洞端点信息，嵌在 `TunnelTransportInfo` 的 Local/Remote）
//! - `TunnelTransportInfo`（messenger 2003 `Begin` / 2005 `Fail` / 2007 `Success`）
//!
//! IPEndPoint / IPAddress 的编码照抄 C# `IPEndPointFormatter.cs` / `IPAddressFormatter.cs`
//! （它们各写两个长度头：`collection header = 载荷 + 4`，随后 `WriteSpan` = `i32 长度 + 字节`）。

use std::net::IpAddr;

use crate::memorypack::{MpReader, MpWriter};

/// 对应 C# `System.Net.IPEndPoint`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpEndPoint {
    pub addr: IpAddr,
    pub port: u16,
}

fn ip_bytes(addr: &IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

pub(crate) fn write_ip_address(w: &mut MpWriter, addr: &IpAddr) {
    let bytes = ip_bytes(addr);
    // C#：WriteCollectionHeader(bytesWritten + 4); WriteSpan([bytesWritten][bytes])
    w.collection_header(Some(bytes.len() + 4));
    let mut span = Vec::with_capacity(1 + bytes.len());
    span.push(bytes.len() as u8);
    span.extend_from_slice(&bytes);
    w.span(&span);
}

pub(crate) fn read_ip_address(r: &mut MpReader) -> Result<Option<IpAddr>, String> {
    let Some(_header) = r.collection_header()? else {
        return Ok(None);
    };
    let span = r.span()?;
    if span.is_empty() {
        return Err("IPAddress span 为空".to_string());
    }
    let n = span[0] as usize;
    let body = &span[1..];
    if body.len() < n {
        return Err(format!(
            "IPAddress 字节不足：声明 {n} 字节，实际 {} 字节",
            body.len()
        ));
    }
    parse_ip(&body[..n]).map(Some)
}

fn parse_ip(bytes: &[u8]) -> Result<IpAddr, String> {
    match bytes.len() {
        4 => Ok(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(bytes);
            Ok(IpAddr::from(a))
        }
        other => Err(format!("IPAddress 长度非法：{other} 字节")),
    }
}

pub(crate) fn write_ip_endpoint(w: &mut MpWriter, ep: Option<&IpEndPoint>) {
    let Some(ep) = ep else {
        w.collection_header(None);
        return;
    };
    let bytes = ip_bytes(&ep.addr);
    // C#：span = [len][addr bytes][port u16 LE]（index = 1 + len + 2）；
    // WriteCollectionHeader(index + 4); WriteSpan(span)
    let inner = 1 + bytes.len() + 2;
    w.collection_header(Some(inner + 4));
    let mut span = Vec::with_capacity(inner);
    span.push(bytes.len() as u8);
    span.extend_from_slice(&bytes);
    span.extend_from_slice(&ep.port.to_le_bytes());
    w.span(&span);
}

pub(crate) fn read_ip_endpoint(r: &mut MpReader) -> Result<Option<IpEndPoint>, String> {
    let Some(_header) = r.collection_header()? else {
        return Ok(None);
    };
    let span = r.span()?;
    if span.is_empty() {
        return Err("IPEndPoint span 为空".to_string());
    }
    let n = span[0] as usize;
    if span.len() < 1 + n + 2 {
        return Err(format!(
            "IPEndPoint 字节不足：地址 {n} 字节，span {} 字节",
            span.len()
        ));
    }
    let addr = parse_ip(&span[1..1 + n])?;
    let port = u16::from_le_bytes([span[1 + n], span[2 + n]]);
    Ok(Some(IpEndPoint { addr, port }))
}

/// 对应 C# `linker.messenger.tunnel.TunnelWanPortProtocolInfo`。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelWanPortProtocolInfo {
    pub machine_id: String,
    /// C# `TunnelWanPortProtocolType`（byte：Tcp=1 / Udp=2 / Other=4）。
    pub protocol_type: u8,
}

impl TunnelWanPortProtocolInfo {
    /// 对应 `TunnelWanPortProtocolInfoFormatter.Serialize`（成员数 2）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.u8(self.protocol_type);
        w.into_vec()
    }

    /// 对应 `TunnelWanPortProtocolInfoFormatter.Deserialize`。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let protocol_type = r.u8()?;
        Ok(Some(Self {
            machine_id,
            protocol_type,
        }))
    }
}

/// 对应 C# `linker.tunnel.transport.TunnelTransportWanPortInfo`（9 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelTransportWanPortInfo {
    pub local: Option<IpEndPoint>,
    pub remote: Option<IpEndPoint>,
    pub local_ips: Vec<IpAddr>,
    pub route_level: i32,
    pub machine_id: String,
    pub machine_name: String,
    pub port_map_wan: i32,
    pub port_map_lan: i32,
    pub predict_ports: Vec<i32>,
}

impl TunnelTransportWanPortInfo {
    /// 对应 `TunnelTransportWanPortInfoFormatter.Serialize`（成员数 9）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(9));
        write_ip_endpoint(w, self.local.as_ref());
        write_ip_endpoint(w, self.remote.as_ref());
        w.collection_header(Some(self.local_ips.len()));
        for ip in &self.local_ips {
            write_ip_address(w, ip);
        }
        w.i32(self.route_level);
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
        w.i32(self.port_map_wan);
        w.i32(self.port_map_lan);
        w.collection_header(Some(self.predict_ports.len()));
        for p in &self.predict_ports {
            w.i32(*p);
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TunnelTransportWanPortInfoFormatter.Deserialize`（`count > 8` 才读 PredictPorts）。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let local = read_ip_endpoint(r)?;
        let remote = read_ip_endpoint(r)?;
        let local_ips = match r.collection_header()? {
            Some(n) => {
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    if let Some(ip) = read_ip_address(r)? {
                        v.push(ip);
                    }
                }
                v
            }
            None => Vec::new(),
        };
        let route_level = r.i32()?;
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        let port_map_wan = r.i32()?;
        let port_map_lan = r.i32()?;
        let mut predict_ports = Vec::new();
        if count > 8 {
            if let Some(n) = r.collection_header()? {
                predict_ports.reserve(n);
                for _ in 0..n {
                    predict_ports.push(r.i32()?);
                }
            }
        }
        Ok(Some(Self {
            local,
            remote,
            local_ips,
            route_level,
            machine_id,
            machine_name,
            port_map_wan,
            port_map_lan,
            predict_ports,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `linker.tunnel.transport.TunnelTransportInfo`（10 个成员；`RemoteEndPoints` 不在 formatter 里）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelTransportInfo {
    pub local: Option<Box<TunnelTransportWanPortInfo>>,
    pub remote: Option<Box<TunnelTransportWanPortInfo>>,
    pub transaction_id: String,
    /// C# `TunnelProtocolType`（byte：None=0 / Tcp=1 / Udp=2 / All=255）。
    pub transport_type: u8,
    pub transport_name: String,
    /// C# `TunnelDirection`（byte：Forward=0 / Reverse=1）。
    pub direction: u8,
    pub ssl: bool,
    pub buffer_size: u8,
    pub flow_id: u32,
    /// C# `Dictionary<string,string>`：按插入顺序写出（.NET Dictionary 无删除时按插入序枚举）。
    pub configure: Vec<(String, String)>,
}

impl TunnelTransportInfo {
    /// 对应 `TunnelTransportInfoFormatter.Serialize`（成员数 10）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(10));
        match &self.local {
            Some(v) => v.serialize_into(&mut w),
            None => w.object_header(None),
        }
        match &self.remote {
            Some(v) => v.serialize_into(&mut w),
            None => w.object_header(None),
        }
        w.string(Some(&self.transaction_id));
        w.u8(self.transport_type);
        w.string(Some(&self.transport_name));
        w.u8(self.direction);
        w.boolean(self.ssl);
        w.u8(self.buffer_size);
        w.u32(self.flow_id);
        w.collection_header(Some(self.configure.len()));
        for (k, v) in &self.configure {
            w.string(Some(k));
            w.string(Some(v));
        }
        w.into_vec()
    }

    /// 对应 `TunnelTransportInfoFormatter.Deserialize`（`count > 9` 才读 Configure）。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let local = TunnelTransportWanPortInfo::deserialize_from(&mut r)?.map(Box::new);
        let remote = TunnelTransportWanPortInfo::deserialize_from(&mut r)?.map(Box::new);
        let transaction_id = r.string()?.unwrap_or_default();
        let transport_type = r.u8()?;
        let transport_name = r.string()?.unwrap_or_default();
        let direction = r.u8()?;
        let ssl = r.boolean()?;
        let buffer_size = r.u8()?;
        let flow_id = r.u32()?;
        let mut configure = Vec::new();
        if count > 9 {
            if let Some(n) = r.collection_header()? {
                configure.reserve(n);
                for _ in 0..n {
                    let k = r.string()?.unwrap_or_default();
                    let v = r.string()?.unwrap_or_default();
                    configure.push((k, v));
                }
            }
        }
        Ok(Some(Self {
            local,
            remote,
            transaction_id,
            transport_type,
            transport_name,
            direction,
            ssl,
            buffer_size,
            flow_id,
            configure,
        }))
    }
}

// ---- 直连消息（2011/2013/2015/2017/2019/2021/2023/2025/2027）的 payload DTO ----
// 对应 C# `TunnelSerializer.cs`：`TunnelRelayInfoFormatter` = `TunnelMeshInfo`(3) /
// `TunnelSetRouteLevelInfoFormatter`(6) / `TunnelNetworkInfoFormatter` = `TunnelLocalNetworkInfo`(4) /
// `TunnelInterfaceInfoFormatter`(4) / `TunnelTransportItemInfoFormatter`(11) /
// `TunnelTransportItemSetInfoFormatter`(2) / `PortMappingInfoFormatter`(9)。

/// C# `Addrs`（`[Flags] byte`）：Ipv6=1 / Ipv4=2 / Lan=4。
pub const ADDRS_IPV6: u8 = 1;
pub const ADDRS_IPV4: u8 = 2;
pub const ADDRS_LAN: u8 = 4;
/// C# `TunnelTransportItemInfo.Addr` 默认值 = `Addrs.Ipv6 | Addrs.Ipv4 | Addrs.Lan`。
pub const ADDRS_DEFAULT: u8 = ADDRS_IPV6 | ADDRS_IPV4 | ADDRS_LAN;
/// C# `TunnelType`（byte）：P2P=0 / Relay=1 / Mesh=2。
pub const TUNNEL_TYPE_P2P: u8 = 0;
pub const TUNNEL_TYPE_RELAY: u8 = 1;
pub const TUNNEL_TYPE_MESH: u8 = 2;
/// C# `System.Net.Sockets.ProtocolType`（int）：Tcp=6 / Udp=17。
pub const PROTOCOL_TYPE_TCP: i32 = 6;
pub const PROTOCOL_TYPE_UDP: i32 = 17;
/// C# `DeviceType`（byte）：None=0 / Upnp=1 / Pmp=2 / Pcp=4 / All=255。
pub const DEVICE_TYPE_NONE: u8 = 0;
pub const DEVICE_TYPE_UPNP: u8 = 1;
pub const DEVICE_TYPE_PMP: u8 = 2;
pub const DEVICE_TYPE_PCP: u8 = 4;
pub const DEVICE_TYPE_ALL: u8 = 255;

/// 对应 C# `linker.messenger.tunnel.TunnelMeshInfo`（`TunnelRelayInfoFormatter`，3 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelMeshInfo {
    pub enabled: bool,
    pub bandwidth: i32,
    pub machine_name: String,
}

impl TunnelMeshInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.boolean(self.enabled);
        w.i32(self.bandwidth);
        w.string(Some(&self.machine_name));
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
            enabled: r.boolean()?,
            bandwidth: r.i32()?,
            machine_name: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `linker.messenger.tunnel.TunnelRouteLevelInfo`（`TunnelRouteLevelInfoFormatter`，9 成员）——
/// decenter `"tunnel"`（`TunnelDecenter.GetData/AddData`）的载荷；`MeshNodeTransfer.GetNodes` 读其中的 `Mesh`。
#[derive(Clone, Debug, PartialEq)]
pub struct TunnelRouteLevelInfo {
    pub machine_id: String,
    pub route_level: i32,
    pub route_level_plus: i32,
    pub need_reboot: bool,
    pub port_map_wan: i32,
    pub port_map_lan: i32,
    pub net: crate::net_info::TunnelNetInfo,
    pub in_ip: IpAddr,
    pub mesh: TunnelMeshInfo,
}

impl Default for TunnelRouteLevelInfo {
    fn default() -> Self {
        Self {
            machine_id: String::new(),
            route_level: 0,
            route_level_plus: 0,
            need_reboot: false,
            port_map_wan: 0,
            port_map_lan: 0,
            net: crate::net_info::TunnelNetInfo::default(),
            in_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            mesh: TunnelMeshInfo::default(),
        }
    }
}

impl TunnelRouteLevelInfo {
    /// 对应 `TunnelRouteLevelInfoFormatter.Serialize`（成员数 9，`TunnelSerializer.cs:193`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(9));
        w.string(Some(&self.machine_id));
        w.i32(self.route_level);
        w.i32(self.route_level_plus);
        w.boolean(self.need_reboot);
        w.i32(self.port_map_wan);
        w.i32(self.port_map_lan);
        self.net.serialize_into(w);
        write_ip_address(w, &self.in_ip);
        self.mesh.serialize_into(w);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TunnelRouteLevelInfoFormatter.Deserialize`（`count > 7` 才读 `InIp`、`count > 8` 才读 `Mesh`）。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let route_level = r.i32()?;
        let route_level_plus = r.i32()?;
        let need_reboot = r.boolean()?;
        let port_map_wan = r.i32()?;
        let port_map_lan = r.i32()?;
        let net = crate::net_info::TunnelNetInfo::deserialize_from(r)?.unwrap_or_default();
        let mut in_ip = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        if count > 7 {
            in_ip = read_ip_address(r)?.unwrap_or(in_ip);
        }
        let mut mesh = TunnelMeshInfo::default();
        if count > 8 {
            mesh = TunnelMeshInfo::deserialize_from(r)?.unwrap_or_default();
        }
        Ok(Some(Self {
            machine_id,
            route_level,
            route_level_plus,
            need_reboot,
            port_map_wan,
            port_map_lan,
            net,
            in_ip,
            mesh,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `linker.messenger.tunnel.TunnelSetRouteLevelInfo`（`2011 RouteLevel` 的载荷，6 成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelSetRouteLevelInfo {
    pub machine_id: String,
    pub route_level_plus: i32,
    pub port_map_wan: i32,
    pub port_map_lan: i32,
    /// C# `IPAddress InIp`（默认 `IPAddress.Any`）
    pub in_ip: IpAddr,
    pub mesh: Option<Box<TunnelMeshInfo>>,
}

impl Default for TunnelSetRouteLevelInfo {
    fn default() -> Self {
        Self {
            machine_id: String::new(),
            route_level_plus: 0,
            port_map_wan: 0,
            port_map_lan: 0,
            in_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            mesh: None,
        }
    }
}

impl TunnelSetRouteLevelInfo {
    /// 对应 `TunnelSetRouteLevelInfoFormatter.Serialize`（成员数 6）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(6));
        w.string(Some(&self.machine_id));
        w.i32(self.route_level_plus);
        w.i32(self.port_map_wan);
        w.i32(self.port_map_lan);
        write_ip_address(&mut w, &self.in_ip);
        match &self.mesh {
            Some(m) => m.serialize_into(&mut w),
            None => w.object_header(None),
        }
        w.into_vec()
    }

    /// 对应 `TunnelSetRouteLevelInfoFormatter.Deserialize`（`count > 4` 才读 InIp，`count > 5` 才读 Mesh）。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let route_level_plus = r.i32()?;
        let port_map_wan = r.i32()?;
        let port_map_lan = r.i32()?;
        let mut in_ip = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        if count > 4 {
            if let Some(ip) = read_ip_address(&mut r)? {
                in_ip = ip;
            }
        }
        let mut mesh = None;
        if count > 5 {
            mesh = TunnelMeshInfo::deserialize_from(&mut r)?.map(Box::new);
        }
        Ok(Some(Self {
            machine_id,
            route_level_plus,
            port_map_wan,
            port_map_lan,
            in_ip,
            mesh,
        }))
    }
}

/// 对应 C# `linker.messenger.tunnel.TunnelInterfaceInfo`（`TunnelInterfaceInfoFormatter`，4 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelInterfaceInfo {
    pub name: String,
    pub desc: String,
    pub mac: String,
    pub ips: Vec<IpAddr>,
}

impl TunnelInterfaceInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.name));
        w.string(Some(&self.desc));
        w.string(Some(&self.mac));
        w.collection_header(Some(self.ips.len()));
        for ip in &self.ips {
            write_ip_address(w, ip);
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
        let name = r.string()?.unwrap_or_default();
        let desc = r.string()?.unwrap_or_default();
        let mac = r.string()?.unwrap_or_default();
        let ips = read_ip_array(r)?;
        Ok(Some(Self {
            name,
            desc,
            mac,
            ips,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

fn read_ip_array(r: &mut MpReader) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(ip) = read_ip_address(r)? {
                out.push(ip);
            }
        }
    }
    Ok(out)
}

/// 对应 C# `linker.messenger.tunnel.TunnelLocalNetworkInfo`（`2013 Network` 的应答，4 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelLocalNetworkInfo {
    pub machine_id: String,
    pub host_name: String,
    pub lans: Vec<TunnelInterfaceInfo>,
    pub routes: Vec<IpAddr>,
}

impl TunnelLocalNetworkInfo {
    /// 对应 `TunnelNetworkInfoFormatter.Serialize`（成员数 4）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(4));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.host_name));
        w.collection_header(Some(self.lans.len()));
        for i in &self.lans {
            i.serialize_into(&mut w);
        }
        w.collection_header(Some(self.routes.len()));
        for ip in &self.routes {
            write_ip_address(&mut w, ip);
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let host_name = r.string()?.unwrap_or_default();
        let mut lans = Vec::new();
        if let Some(n) = r.collection_header()? {
            lans.reserve(n);
            for _ in 0..n {
                if let Some(i) = TunnelInterfaceInfo::deserialize_from(&mut r)? {
                    lans.push(i);
                }
            }
        }
        let routes = read_ip_array(&mut r)?;
        Ok(Some(Self {
            machine_id,
            host_name,
            lans,
            routes,
        }))
    }
}

/// 对应 C# `linker.tunnel.transport.TunnelTransportItemInfo`（`TunnelTransportItemInfoFormatter`，11 成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelTransportItemInfo {
    pub name: String,
    pub label: String,
    pub protocol_type: String,
    pub disabled: bool,
    pub reverse: bool,
    pub ssl: bool,
    pub buffer_size: u8,
    pub order: u8,
    /// C# `Addrs`（`[Flags] byte`，默认 `Ipv6|Ipv4|Lan`）
    pub addr: u8,
    /// C# `TunnelType`（byte）
    pub tunnel_type: u8,
    pub enable_addr: bool,
}

impl Default for TunnelTransportItemInfo {
    fn default() -> Self {
        Self {
            name: String::new(),
            label: String::new(),
            protocol_type: String::new(),
            disabled: false,
            reverse: true,
            ssl: true,
            buffer_size: 4,
            order: 0,
            addr: ADDRS_DEFAULT,
            tunnel_type: TUNNEL_TYPE_P2P,
            enable_addr: false,
        }
    }
}

impl TunnelTransportItemInfo {
    /// 对应 `TunnelTransportItemInfoFormatter.Serialize`（成员数 11）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(11));
        w.string(Some(&self.name));
        w.string(Some(&self.label));
        w.string(Some(&self.protocol_type));
        w.boolean(self.disabled);
        w.boolean(self.reverse);
        w.boolean(self.ssl);
        w.u8(self.buffer_size);
        w.u8(self.order);
        w.u8(self.addr);
        w.u8(self.tunnel_type);
        w.boolean(self.enable_addr);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 `TunnelTransportItemInfoFormatter.Deserialize`（`count > 8/9/10` 才读最后三项）。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let mut out = Self {
            name: r.string()?.unwrap_or_default(),
            label: r.string()?.unwrap_or_default(),
            protocol_type: r.string()?.unwrap_or_default(),
            disabled: r.boolean()?,
            reverse: r.boolean()?,
            ssl: r.boolean()?,
            buffer_size: r.u8()?,
            order: r.u8()?,
            ..Default::default()
        };
        if count > 8 {
            out.addr = r.u8()?;
        }
        if count > 9 {
            out.tunnel_type = r.u8()?;
        }
        if count > 10 {
            out.enable_addr = r.boolean()?;
        }
        Ok(Some(out))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `linker.messenger.tunnel.TunnelTransportItemSetInfo`（`2017 TransportSet` 的载荷，2 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelTransportItemSetInfo {
    pub machine_id: String,
    pub data: Vec<TunnelTransportItemInfo>,
}

impl TunnelTransportItemSetInfo {
    /// 对应 `TunnelTransportItemSetInfoFormatter.Serialize`（成员数 2）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.collection_header(Some(self.data.len()));
        for i in &self.data {
            i.serialize_into(&mut w);
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let mut items = Vec::new();
        if let Some(n) = r.collection_header()? {
            items.reserve(n);
            for _ in 0..n {
                if let Some(i) = TunnelTransportItemInfo::deserialize_from(&mut r)? {
                    items.push(i);
                }
            }
        }
        Ok(Some(Self {
            machine_id,
            data: items,
        }))
    }
}

/// 对应 C# `linker.upnp.PortMappingInfo`（`PortMappingInfoFormatter`，9 成员）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortMappingInfo {
    pub client_ip: IpAddr,
    pub public_port: i32,
    pub private_port: i32,
    /// C# `System.Net.Sockets.ProtocolType`（int：Tcp=6 / Udp=17）
    pub protocol_type: i32,
    pub enabled: bool,
    pub description: String,
    pub lease_duration: i32,
    /// C# `DeviceType`（byte）
    pub device_type: u8,
    pub deletable: bool,
}

impl Default for PortMappingInfo {
    fn default() -> Self {
        Self {
            client_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            public_port: 0,
            private_port: 0,
            protocol_type: 0,
            enabled: false,
            description: String::new(),
            lease_duration: 0,
            device_type: DEVICE_TYPE_NONE,
            deletable: false,
        }
    }
}

impl PortMappingInfo {
    /// 对应 `PortMappingInfoFormatter.Serialize`（成员数 9）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(9));
        write_ip_address(w, &self.client_ip);
        w.i32(self.public_port);
        w.i32(self.private_port);
        w.i32(self.protocol_type);
        w.boolean(self.enabled);
        w.string(Some(&self.description));
        w.i32(self.lease_duration);
        w.u8(self.device_type);
        w.boolean(self.deletable);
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
        let client_ip = read_ip_address(r)?
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        Ok(Some(Self {
            client_ip,
            public_port: r.i32()?,
            private_port: r.i32()?,
            protocol_type: r.i32()?,
            enabled: r.boolean()?,
            description: r.string()?.unwrap_or_default(),
            lease_duration: r.i32()?,
            device_type: r.u8()?,
            deletable: r.boolean()?,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `2023 UpnpAdd` 的载荷：C# `KeyValuePair<string, PortMappingInfo>`（struct，MemoryPack 直接写两个字段，
/// **没有对象头**）；`2024 UpnpAddForward` 也是同一个载荷（首个字符串 = 目标机 ID）。
pub fn kvp_port_mapping_payload(machine_id: &str, info: &PortMappingInfo) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(machine_id));
    info.serialize_into(&mut w);
    w.into_vec()
}

/// 解析 `KeyValuePair<string, PortMappingInfo>`（返回 `(machine_id, info)`）。
pub fn parse_kvp_port_mapping(data: &[u8]) -> Result<(String, PortMappingInfo), String> {
    let mut r = MpReader::new(data);
    let machine_id = r.string()?.unwrap_or_default();
    let info = PortMappingInfo::deserialize_from(&mut r)?
        .ok_or_else(|| "KeyValuePair<string, PortMappingInfo> 的 Value 为 null".to_string())?;
    Ok((machine_id, info))
}

/// `2025 UpnpDel` 的载荷：C# `KeyValuePair<string, KeyValuePair<int, ProtocolType>>`（两段 struct，无对象头）。
pub fn kvp_port_del_payload(machine_id: &str, public_port: i32, protocol_type: i32) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(machine_id));
    w.i32(public_port);
    w.i32(protocol_type);
    w.into_vec()
}

/// 解析 `KeyValuePair<string, KeyValuePair<int, ProtocolType>>`（返回 `(machine_id, 端口, 协议)`）。
pub fn parse_kvp_port_del(data: &[u8]) -> Result<(String, i32, i32), String> {
    let mut r = MpReader::new(data);
    let machine_id = r.string()?.unwrap_or_default();
    let port = r.i32()?;
    let protocol_type = r.i32()?;
    Ok((machine_id, port, protocol_type))
}

/// `2028 BindIps` 的应答：C# `serialize(NetworkHelper.GetIPV4())` → `List<string>`。
pub fn ip_strings_payload(ips: &[String]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(ips.len()));
    for ip in ips {
        w.string(Some(ip));
    }
    w.into_vec()
}

/// 解析 `List<string>`（`2028 BindIps` 的应答 / `2028 BindIpsForward` 要转发的应答）。
pub fn parse_ip_strings(data: &[u8]) -> Result<Vec<String>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            out.push(r.string()?.unwrap_or_default());
        }
    }
    Ok(out)
}

// ---- 消息级：MessageRequestWrap + MemoryPack payload 的整帧 ----
// 对齐 C# `TunnelClientMessengerAdapter`（客户端→服务端：XxxForward）与 `TunnelServerMessenger`（服务端→对端：Xxx）。

use crate::messenger::{tunnel_messenger_ids, MessageRequestWrap, MessageResponseWrap};

/// C# `Helper.TrueArray` = `[1]`（BeginForward 的回执载荷）。
pub const HELPER_TRUE: [u8; 1] = [1];

fn request_frame(messenger_id: u16, request_id: u32, reply: bool, payload: Vec<u8>) -> Vec<u8> {
    MessageRequestWrap {
        timeout: 0,
        messenger_id,
        request_id,
        reply,
        payload,
    }
    .to_array()
}

/// 客户端 → 服务端：`InfoForward`(2002)，C# `SendReply` → `Reply=true`。
pub fn info_forward_request(request_id: u32, info: &TunnelWanPortProtocolInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::INFO_FORWARD,
        request_id,
        true,
        info.serialize(),
    )
}

/// 客户端 → 服务端：`BeginForward`(2004)，C# `SendReply` → `Reply=true`。
pub fn begin_forward_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::BEGIN_FORWARD,
        request_id,
        true,
        info.serialize(),
    )
}

/// 客户端 → 服务端：`FailForward`(2006)，C# `SendOnly` → `Reply=false`。
pub fn fail_forward_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::FAIL_FORWARD,
        request_id,
        false,
        info.serialize(),
    )
}

/// 客户端 → 服务端：`SuccessForward`(2008)，C# `SendOnly` → `Reply=false`。
pub fn success_forward_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::SUCCESS_FORWARD,
        request_id,
        false,
        info.serialize(),
    )
}

/// 服务端 → 对端：`Info`(2001)，C# `SendReply` → `Reply=true`。
pub fn info_request(request_id: u32, info: &TunnelWanPortProtocolInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::INFO,
        request_id,
        true,
        info.serialize(),
    )
}

/// 服务端 → 对端：`Begin`(2003)，C# `SendOnly` → `Reply=false`。
pub fn begin_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::BEGIN,
        request_id,
        false,
        info.serialize(),
    )
}

/// 服务端 → 对端：`Fail`(2005)，C# `SendOnly` → `Reply=false`。
pub fn fail_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::FAIL,
        request_id,
        false,
        info.serialize(),
    )
}

/// 服务端 → 对端：`Success`(2007)，C# `SendOnly` → `Reply=false`。
pub fn success_request(request_id: u32, info: &TunnelTransportInfo) -> Vec<u8> {
    request_frame(
        tunnel_messenger_ids::SUCCESS,
        request_id,
        false,
        info.serialize(),
    )
}

/// 响应帧（`MessageResponseWrap.to_array()`）：`[u32 len][1][code][request_id][payload]`。
pub fn response_frame(request_id: u32, code: u8, payload: &[u8]) -> Vec<u8> {
    MessageResponseWrap {
        code,
        request_id,
        payload: payload.to_vec(),
    }
    .to_array()
}

// ---- 模型（`crate::model`）↔ 线上（MemoryPack）结构转换 ----
// `crate::model::*` 是各模块内部使用的模型（SocketAddr / HashMap / 枚举）；
// `tunnel_signal::*` 是 C# 线格式镜像（Option<IpEndPoint> / Vec<(String,String)> / u8 枚举）。
// 字段一一对应，转换集中在这里，I/O 层不各自手写。
// 枚举取值对齐 C# `ITunnelConnection.cs`：TunnelProtocolType{None=0,Tcp=1,Udp=2,All=255}、
// TunnelDirection{Forward=0,Reverse=1}。

use crate::model as mdl;
use std::net::SocketAddr;

fn addr_to_ep(addr: SocketAddr) -> IpEndPoint {
    IpEndPoint {
        addr: addr.ip(),
        port: addr.port(),
    }
}

fn ep_to_addr(ep: &IpEndPoint) -> SocketAddr {
    SocketAddr::new(ep.addr, ep.port)
}

impl From<&mdl::WanPortInfo> for TunnelTransportWanPortInfo {
    fn from(v: &mdl::WanPortInfo) -> Self {
        Self {
            local: Some(addr_to_ep(v.local)),
            remote: Some(addr_to_ep(v.remote)),
            local_ips: v.local_ips.clone(),
            route_level: v.route_level,
            machine_id: v.machine_id.clone(),
            machine_name: v.machine_name.clone(),
            port_map_wan: v.port_map_wan,
            port_map_lan: v.port_map_lan,
            predict_ports: v.predict_ports.iter().map(|p| *p as i32).collect(),
        }
    }
}

impl From<&TunnelTransportWanPortInfo> for mdl::WanPortInfo {
    fn from(v: &TunnelTransportWanPortInfo) -> Self {
        let zero: SocketAddr = "0.0.0.0:0".parse().unwrap();
        Self {
            local: v.local.as_ref().map(ep_to_addr).unwrap_or(zero),
            remote: v.remote.as_ref().map(ep_to_addr).unwrap_or(zero),
            local_ips: v.local_ips.clone(),
            route_level: v.route_level,
            machine_id: v.machine_id.clone(),
            machine_name: v.machine_name.clone(),
            port_map_lan: v.port_map_lan,
            port_map_wan: v.port_map_wan,
            predict_ports: v.predict_ports.iter().map(|p| *p as u16).collect(),
        }
    }
}

impl From<&mdl::TunnelTransportInfo> for TunnelTransportInfo {
    fn from(v: &mdl::TunnelTransportInfo) -> Self {
        Self {
            local: Some(Box::new(TunnelTransportWanPortInfo::from(&v.local))),
            remote: Some(Box::new(TunnelTransportWanPortInfo::from(&v.remote))),
            transaction_id: v.transaction_id.clone(),
            transport_type: match v.transport_type {
                mdl::TunnelProtocolType::Tcp => 1,
                mdl::TunnelProtocolType::Udp => 2,
            },
            transport_name: v.transport_name.clone(),
            direction: match v.direction {
                mdl::TunnelDirection::Forward => 0,
                mdl::TunnelDirection::Reverse => 1,
            },
            ssl: v.ssl,
            buffer_size: v.buffer_size,
            flow_id: v.flow_id,
            configure: v
                .configure
                .iter()
                .map(|(k, val)| (k.clone(), val.clone()))
                .collect(),
        }
    }
}

impl From<&TunnelTransportInfo> for mdl::TunnelTransportInfo {
    fn from(v: &TunnelTransportInfo) -> Self {
        Self {
            local: v
                .local
                .as_deref()
                .map(mdl::WanPortInfo::from)
                .unwrap_or_default(),
            remote: v
                .remote
                .as_deref()
                .map(mdl::WanPortInfo::from)
                .unwrap_or_default(),
            transaction_id: v.transaction_id.clone(),
            transport_type: if v.transport_type == 1 {
                mdl::TunnelProtocolType::Tcp
            } else {
                mdl::TunnelProtocolType::Udp
            },
            transport_name: v.transport_name.clone(),
            direction: if v.direction == 1 {
                mdl::TunnelDirection::Reverse
            } else {
                mdl::TunnelDirection::Forward
            },
            ssl: v.ssl,
            buffer_size: v.buffer_size,
            flow_id: v.flow_id,
            configure: v.configure.iter().cloned().collect(),
            // 候选端点不在线上（C# formatter 没有 RemoteEndPoints），接收方自行 ParseRemoteEndPoint
            remote_endpoints: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn frame_level_request_and_response_roundtrip() {
        let info = TunnelTransportInfo {
            local: Some(Box::new(TunnelTransportWanPortInfo {
                local: Some(IpEndPoint {
                    addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    port: 1024,
                }),
                machine_id: "B".to_string(),
                machine_name: "B-pc".to_string(),
                route_level: 1,
                ..Default::default()
            })),
            remote: None,
            transaction_id: "B@3735928559".to_string(),
            transport_type: 2,
            transport_name: "UdpP2PNAT".to_string(),
            direction: 0,
            ssl: true,
            buffer_size: 3,
            flow_id: 0xdead_beef,
            configure: vec![("kcp".to_string(), "1".to_string())],
        };
        // BeginForward(2004, reply=true)
        let frame = begin_forward_request(0x1122_3345, &info);
        let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(len, frame.len() - 4, "4 字节长度前缀应等于 body 长度");
        let wrap = MessageRequestWrap::from_array(&frame[4..]).unwrap();
        assert!(wrap.reply);
        assert_eq!(wrap.messenger_id, tunnel_messenger_ids::BEGIN_FORWARD);
        assert_eq!(wrap.request_id, 0x1122_3345);
        let back = TunnelTransportInfo::deserialize(&wrap.payload).unwrap().unwrap();
        assert_eq!(back, info);
        // Success(2007, reply=false)
        let frame = success_request(7, &info);
        let wrap = MessageRequestWrap::from_array(&frame[4..]).unwrap();
        assert!(!wrap.reply);
        assert_eq!(wrap.messenger_id, tunnel_messenger_ids::SUCCESS);
        // 响应帧：BeginForward 的回执 = [1]
        let rf = response_frame(0x1122_3345, 0, &HELPER_TRUE);
        let resp = crate::messenger::MessageResponseWrap::from_array(&rf[4..]).unwrap();
        assert_eq!(resp.code, 0);
        assert_eq!(resp.request_id, 0x1122_3345);
        assert_eq!(resp.payload, vec![1]);
    }

    #[test]
    fn wanport_protocol_info_matches_csharp_bytes() {
        let info = TunnelWanPortProtocolInfo {
            machine_id: "B".to_string(),
            protocol_type: 2,
        };
        // C# 实测：02 feffffff 01000000 42 02
        assert_eq!(hex(&info.serialize()), "02feffffff010000004202");
        let back = TunnelWanPortProtocolInfo::deserialize(&info.serialize()).unwrap().unwrap();
        assert_eq!(back, info);
        // null 对象头
        assert!(TunnelWanPortProtocolInfo::deserialize(&[0xff]).unwrap().is_none());
    }

    #[test]
    fn transport_wanport_info_matches_csharp_bytes() {
        let v = TunnelTransportWanPortInfo {
            local: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                port: 1024,
            }),
            remote: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                port: 5000,
            }),
            local_ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
            ],
            route_level: 2,
            machine_id: "B".to_string(),
            machine_name: "B-pc".to_string(),
            port_map_wan: 0,
            port_map_lan: 0,
            predict_ports: vec![5000, 5001, 5002],
        };
        let expected = "090b0000000700000004c0a8010a00040b0000000700000004cb007105881302000000080000000500000004c0a8010a140000001100000010fe80000000000000000000000000000102000000feffffff0100000042fbffffff04000000422d706300000000000000000300000088130000891300008a130000";
        assert_eq!(hex(&v.serialize()), expected);
        let back = TunnelTransportWanPortInfo::deserialize(&v.serialize()).unwrap().unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn transport_info_matches_csharp_bytes() {
        let local = TunnelTransportWanPortInfo {
            local: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                port: 1024,
            }),
            remote: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                port: 5000,
            }),
            local_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            route_level: 1,
            machine_id: "B".to_string(),
            machine_name: "B-pc".to_string(),
            port_map_wan: 0,
            port_map_lan: 0,
            predict_ports: vec![5001],
        };
        let info = TunnelTransportInfo {
            local: Some(Box::new(local)),
            remote: None,
            transaction_id: "B@3735928559".to_string(),
            transport_type: 2,
            transport_name: "UdpP2PNAT".to_string(),
            direction: 0,
            ssl: true,
            buffer_size: 3,
            flow_id: 0xdead_beef,
            configure: vec![
                (
                    "fec".to_string(),
                    "[{\"SourceSymbols\":10,\"RepairSymbols\":4}]".to_string(),
                ),
                ("kcp".to_string(), "1".to_string()),
            ],
        };
        let bytes = info.serialize();
        let h = hex(&bytes);
        // 与 C# 实测的前后缀对齐（完整比对由 tools/align-cs-payload.ps1 做）
        assert!(h.starts_with("0a090b0000000700000004c0a8010a0004"), "前缀不符：{h}");
        assert!(h.ends_with("fcffffff030000006b6370feffffff0100000031"), "后缀不符：{h}");
        let back = TunnelTransportInfo::deserialize(&bytes).unwrap().unwrap();
        assert_eq!(back, info);
        // null 对象
        assert!(TunnelTransportInfo::deserialize(&[0xff]).unwrap().is_none());
        // 截断要报错
        assert!(TunnelTransportInfo::deserialize(&bytes[..bytes.len() - 3]).is_err());
    }

    /// 直连消息 payload（2011/2013/2015/2017/2019/2021/2023/2025/2027）：
    /// 前后缀照 C# 实测（完整逐字节比对由 `tools/align-cs-payload.ps1` 的 11 条 `payload.tunnel.*` 做）+ 往返相等。
    #[test]
    fn direct_message_payloads_roundtrip() {
        let mesh = TunnelMeshInfo {
            enabled: true,
            bandwidth: 10,
            machine_name: "M1".to_string(),
        };
        let m = mesh.serialize();
        assert_eq!(hex(&m), "03010a000000fdffffff020000004d31");
        assert_eq!(TunnelMeshInfo::deserialize(&m).unwrap().unwrap(), mesh);

        // 6 成员：头 06 + MachineId + 三个 i32 + IPAddress + Mesh
        let set_route = TunnelSetRouteLevelInfo {
            machine_id: "A".to_string(),
            route_level_plus: 2,
            port_map_wan: 1,
            port_map_lan: 3,
            in_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            mesh: Some(Box::new(mesh.clone())),
        };
        let b = set_route.serialize();
        assert!(hex(&b).starts_with("06feffffff0100000041020000000100000003000000080000000500000004c0a8010a03"));
        assert_eq!(
            TunnelSetRouteLevelInfo::deserialize(&b).unwrap().unwrap(),
            set_route
        );
        // `count = 4`（C# 老版本不写 InIp/Mesh）→ 回落 IPAddress.Any + mesh=None
        let mut w = MpWriter::new();
        w.object_header(Some(4));
        w.string(Some("A"));
        w.i32(1);
        w.i32(2);
        w.i32(3);
        let old = TunnelSetRouteLevelInfo::deserialize(&w.into_vec())
            .unwrap()
            .unwrap();
        assert_eq!(old.in_ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert!(old.mesh.is_none());

        let iface = TunnelInterfaceInfo {
            name: "eth0".to_string(),
            desc: "Intel".to_string(),
            mac: "AA-BB-CC-DD-EE-FF".to_string(),
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                "fe80::1".parse::<Ipv6Addr>().unwrap().into(),
            ],
        };
        let b = iface.serialize();
        assert!(hex(&b).starts_with("04fbffffff0400000065746830faffffff05000000496e74656c"));
        assert_eq!(TunnelInterfaceInfo::deserialize(&b).unwrap().unwrap(), iface);

        let net = TunnelLocalNetworkInfo {
            machine_id: "A".to_string(),
            host_name: "A-pc".to_string(),
            lans: vec![iface],
            routes: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        };
        let b = net.serialize();
        assert!(hex(&b).ends_with("010000000800000005000000040a000001"), "路由数组结尾不符");
        assert_eq!(TunnelLocalNetworkInfo::deserialize(&b).unwrap().unwrap(), net);

        // 11 成员：Name/Label/ProtocolType + 3 bool + 2 byte + Addrs + TunnelType + EnableAddr
        let item = TunnelTransportItemInfo {
            name: "udp".to_string(),
            label: "UDP".to_string(),
            protocol_type: "udp".to_string(),
            disabled: false,
            reverse: true,
            ssl: true,
            buffer_size: 4,
            order: 1,
            addr: ADDRS_DEFAULT,
            tunnel_type: TUNNEL_TYPE_P2P,
            enable_addr: true,
        };
        let b = item.serialize();
        assert_eq!(
            hex(&b),
            "0bfcffffff03000000756470fcffffff03000000554450fcffffff030000007564700001010401070001"
        );
        assert_eq!(
            TunnelTransportItemInfo::deserialize(&b).unwrap().unwrap(),
            item
        );
        // 默认值照 C#（Reverse=true / SSL=true / BufferSize=4 / Addr=7）
        let d = TunnelTransportItemInfo::default();
        assert!(d.reverse && d.ssl && d.buffer_size == 4 && d.addr == ADDRS_DEFAULT);

        let set = TunnelTransportItemSetInfo {
            machine_id: "A".to_string(),
            data: vec![
                item,
                TunnelTransportItemInfo {
                    name: "tcp".to_string(),
                    label: "TCP".to_string(),
                    protocol_type: "tcp".to_string(),
                    disabled: true,
                    reverse: false,
                    ssl: false,
                    buffer_size: 2,
                    order: 9,
                    addr: ADDRS_IPV4,
                    tunnel_type: TUNNEL_TYPE_RELAY,
                    enable_addr: false,
                },
            ],
        };
        let b = set.serialize();
        assert!(hex(&b).starts_with("02feffffff0100000041020000000bfcffffff"));
        assert_eq!(
            TunnelTransportItemSetInfo::deserialize(&b).unwrap().unwrap(),
            set
        );

        let pm = PortMappingInfo {
            client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            public_port: 8080,
            private_port: 80,
            protocol_type: PROTOCOL_TYPE_TCP,
            enabled: true,
            description: "desc".to_string(),
            lease_duration: 3600,
            device_type: DEVICE_TYPE_UPNP,
            deletable: true,
        };
        let pb = pm.serialize();
        assert_eq!(
            hex(&pb),
            "09080000000500000004c0a80114901f0000500000000600000001fbffffff0400000064657363100e00000101"
        );
        assert_eq!(PortMappingInfo::deserialize(&pb).unwrap().unwrap(), pm);

        // KVP 两串（无对象头）：UpnpAdd / UpnpDel
        let add = kvp_port_mapping_payload("A", &pm);
        assert_eq!(
            hex(&add),
            format!("feffffff0100000041{}", hex(&pb)),
            "KeyValuePair<string, PortMappingInfo> = string + PortMappingInfo"
        );
        let (mid, got) = parse_kvp_port_mapping(&add).unwrap();
        assert_eq!(mid, "A");
        assert_eq!(got, pm);

        let del = kvp_port_del_payload("A", 8080, PROTOCOL_TYPE_UDP);
        assert_eq!(hex(&del), "feffffff0100000041901f000011000000");
        assert_eq!(
            parse_kvp_port_del(&del).unwrap(),
            ("A".to_string(), 8080, PROTOCOL_TYPE_UDP)
        );

        // BindIps：List<string>
        let ips = ip_strings_payload(&["192.168.1.10".to_string(), "10.0.0.1".to_string()]);
        assert!(hex(&ips).starts_with("02000000f3ffffff0c000000"));
        assert_eq!(
            parse_ip_strings(&ips).unwrap(),
            vec!["192.168.1.10".to_string(), "10.0.0.1".to_string()]
        );
    }

    #[test]
    fn model_wire_roundtrip() {
        use crate::model::{TunnelDirection, TunnelProtocolType, TunnelTransportInfo as ModelInfo, WanPortInfo};
        let mut local = WanPortInfo {
            local: "192.168.1.10:1024".parse().unwrap(),
            remote: "1.2.3.4:1024".parse().unwrap(),
            local_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            route_level: 1,
            machine_id: "A".into(),
            machine_name: "A-pc".into(),
            port_map_lan: 0,
            port_map_wan: 0,
            predict_ports: vec![5001, 5002],
        };
        let mut remote = local.clone();
        remote.machine_id = "B".into();
        remote.machine_name = "B-pc".into();
        local.machine_name = "A-pc".into();
        let mut model = ModelInfo::default();
        model.local = local;
        model.remote = remote;
        model.transaction_id = "B@1".into();
        model.transport_type = TunnelProtocolType::Tcp;
        model.transport_name = "TcpP2PNAT".into();
        model.direction = TunnelDirection::Reverse;
        model.ssl = true;
        model.buffer_size = 3;
        model.flow_id = 7;
        model.configure.insert("kcp".into(), "1".into());

        let wire = TunnelTransportInfo::from(&model);
        assert_eq!(wire.transport_type, 1, "Tcp -> 1");
        assert_eq!(wire.direction, 1, "Reverse -> 1");
        // 线上编码后解回来，字段语义一致（候选端点不在线上）
        let bytes = wire.serialize();
        let back_wire = TunnelTransportInfo::deserialize(&bytes).unwrap().unwrap();
        let back = ModelInfo::from(&back_wire);
        assert_eq!(back.local, model.local);
        assert_eq!(back.remote, model.remote);
        assert_eq!(back.transaction_id, model.transaction_id);
        assert_eq!(back.transport_type, model.transport_type);
        assert_eq!(back.transport_name, model.transport_name);
        assert_eq!(back.direction, model.direction);
        assert_eq!(back.ssl, model.ssl);
        assert_eq!(back.buffer_size, model.buffer_size);
        assert_eq!(back.flow_id, model.flow_id);
        assert_eq!(back.configure, model.configure);
        assert!(back.remote_endpoints.is_empty());
    }
}
