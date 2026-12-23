//! 核心数据模型（对齐 linker 的 `linker.tunnel` / `linker.messenger.tunnel`）。
//! 纯数据结构，无 I/O；可被 Rust / Zig 两端以相同字段与语义实现。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// 隧道协议（linker `TunnelProtocolType`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TunnelProtocolType {
    Tcp,
    Udp,
}

impl Default for TunnelProtocolType {
    fn default() -> Self {
        TunnelProtocolType::Udp
    }
}

/// 隧道模式（linker `TunnelMode`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelMode {
    Client,
    Server,
}

impl Default for TunnelMode {
    fn default() -> Self {
        TunnelMode::Client
    }
}

/// 隧道类型（linker `TunnelType`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelType {
    P2p,
    Relay,
    Mesh,
}

impl Default for TunnelType {
    fn default() -> Self {
        TunnelType::P2p
    }
}

/// 隧道方向（linker `TunnelDirection`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelDirection {
    Forward,
    Reverse,
}

impl Default for TunnelDirection {
    fn default() -> Self {
        TunnelDirection::Forward
    }
}

/// 外网端口探测的协议类型（linker `TunnelWanPortProtocolType`，位标志）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WanPortProtocolType(pub u8);

impl WanPortProtocolType {
    pub const TCP: WanPortProtocolType = WanPortProtocolType(1);
    pub const UDP: WanPortProtocolType = WanPortProtocolType(2);
    pub const OTHER: WanPortProtocolType = WanPortProtocolType(4);
    pub fn contains(self, other: WanPortProtocolType) -> bool {
        self.0 & other.0 == other.0
    }
}

/// 允许地址类型位标志（linker `Addrs`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addrs(pub u8);

impl Addrs {
    pub const IPV6: Addrs = Addrs(1);
    pub const IPV4: Addrs = Addrs(2);
    pub const LAN: Addrs = Addrs(4);
    pub const ALL: Addrs = Addrs(1 | 2 | 4);

    pub fn contains(self, other: Addrs) -> bool {
        self.0 & other.0 == other.0
    }
}

impl Default for Addrs {
    fn default() -> Self {
        Addrs::ALL
    }
}

/// 公网端点探测结果（linker `TunnelWanPortEndPoint`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanPortEndPoint {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

/// 网络信息（linker `TunnelTransportWanPortInfo`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WanPortInfo {
    /// 本机（内网）端点
    pub local: SocketAddr,
    /// 外网端点（公网 IP:端口）
    pub remote: SocketAddr,
    /// 本机局域网 IP 列表
    #[serde(default)]
    pub local_ips: Vec<IpAddr>,
    /// 本机与外网的距离（网关层数）
    #[serde(default)]
    pub route_level: i32,
    /// 机 ID
    #[serde(default)]
    pub machine_id: String,
    /// 机名（C# `TunnelTransportWanPortInfo.MachineName`；服务端转发打洞信令时填入双方机名）
    #[serde(default)]
    pub machine_name: String,
    /// 固定端口（内网，UPnP 映射）
    #[serde(default)]
    pub port_map_lan: i32,
    /// 固定端口（外网，UPnP 映射）
    #[serde(default)]
    pub port_map_wan: i32,
    /// Radar 预测的对端端口列表
    #[serde(default)]
    pub predict_ports: Vec<u16>,
}

impl Default for WanPortInfo {
    fn default() -> Self {
        let zero: SocketAddr = "0.0.0.0:0".parse().unwrap();
        Self {
            local: zero,
            remote: zero,
            local_ips: Vec::new(),
            route_level: 0,
            machine_id: String::new(),
            machine_name: String::new(),
            port_map_lan: 0,
            port_map_wan: 0,
            predict_ports: Vec::new(),
        }
    }
}

impl WanPortInfo {
    /// 是否本机回环/占位（remote 未探测到）
    pub fn has_remote(&self) -> bool {
        self.remote.port() > 0 && !self.remote.ip().is_unspecified()
    }
    pub fn has_local(&self) -> bool {
        self.local.port() > 0
    }
}

/// 打洞传输实例信息（linker `TunnelTransportInfo`，用于信令传递）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelTransportInfo {
    pub local: WanPortInfo,
    pub remote: WanPortInfo,
    #[serde(default)]
    pub transaction_id: String,
    #[serde(default)]
    pub transport_type: TunnelProtocolType,
    #[serde(default)]
    pub transport_name: String,
    #[serde(default)]
    pub direction: TunnelDirection,
    #[serde(default)]
    pub ssl: bool,
    #[serde(default = "default_buffer_size")]
    pub buffer_size: u8,
    #[serde(default)]
    pub flow_id: u32,
    #[serde(default)]
    pub configure: HashMap<String, String>,
    /// 候选端点（由 ParseRemoteEndPoint 计算得到）
    #[serde(default)]
    pub remote_endpoints: Vec<SocketAddr>,
}

fn default_buffer_size() -> u8 {
    3
}

impl Default for TunnelTransportInfo {
    fn default() -> Self {
        Self {
            local: WanPortInfo::default(),
            remote: WanPortInfo::default(),
            transaction_id: String::new(),
            transport_type: TunnelProtocolType::Udp,
            transport_name: String::new(),
            direction: TunnelDirection::Forward,
            ssl: false,
            buffer_size: 3,
            flow_id: 0,
            configure: HashMap::new(),
            remote_endpoints: Vec::new(),
        }
    }
}

/// 传输项配置（linker `TunnelTransportItemInfo`）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelTransportItemInfo {
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default = "default_true")]
    pub reverse: bool,
    #[serde(default)]
    pub disable_reverse: bool,
    #[serde(default = "default_true")]
    pub ssl: bool,
    #[serde(default)]
    pub disable_ssl: bool,
    #[serde(default = "default_buffer_size")]
    pub buffer_size: u8,
    #[serde(default)]
    pub order: u8,
    #[serde(default)]
    pub addr: Addrs,
    #[serde(default)]
    pub tunnel_type: TunnelType,
    #[serde(default)]
    pub enable_addr: bool,
}

fn default_true() -> bool {
    true
}

impl TunnelTransportItemInfo {
    pub fn new(name: &str, order: u8) -> Self {
        Self {
            name: name.to_string(),
            label: String::new(),
            disabled: false,
            reverse: true,
            disable_reverse: false,
            ssl: false,
            disable_ssl: false,
            buffer_size: 3,
            order,
            addr: Addrs::ALL,
            tunnel_type: TunnelType::P2p,
            enable_addr: true,
        }
    }
}
