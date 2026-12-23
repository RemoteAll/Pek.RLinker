//! 打洞编排（对齐 linker `TunnelTransfer`）。
//!
//! 职责：取本端/对端公网端点、生成候选端点、发起/响应 UDP/TCP 同时打开、收发打洞信令。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rlinker_core::candidates::parse_remote_endpoints;
use rlinker_core::model::{
    Addrs, TunnelDirection, TunnelProtocolType, TunnelTransportInfo, WanPortInfo,
    WanPortProtocolType,
};
use rlinker_core::radar::{PublicEndpointSample, RadarAnalyzer, RadarOptions};
use rlinker_core::relay_signal::RelayInfo;
use tokio::sync::mpsc;
use tokio::sync::Mutex as AsyncMutex;

use crate::connection::{start_relay, start_stream, TunnelConn};
use crate::relay_transport::{relay_connect_answerer, relay_connect_initiator};
use crate::signaling::SignalClient;
use crate::stun_client::{query_binding, StunServer};
use crate::transport::{tcp_p2p_nat, udp_p2p_nat};
use crate::wanport;

/// 默认通道名（`/api/connect` 建的隧道；对齐 C# `Channel.TransactionId` 的命名风格）。
pub const DEFAULT_CHANNEL: &str = "default";
/// 端口转发通道名（对齐 C# `linker.messenger.forward.ForwardProxy.TransactionId`）。
pub const CHANNEL_FORWARD: &str = "forward";
/// SOCKS5 代理通道名（对齐 C# `linker.messenger.socks5.Socks5Proxy` 的独立事务/通道）。
pub const CHANNEL_SOCKS5: &str = "socks5";
/// 虚拟网卡通道名（对齐 C# `linker.messenger.tuntap.client.TuntapProxy.TransactionId => "tuntap"`）。
pub const CHANNEL_TUNTAP: &str = "tuntap";

/// C# `TransportRelay.Name`（`TunnelConnectionTcp.TransportName` = `"TcpRelay"`）。
pub const TRANSPORT_RELAY: &str = "TcpRelay";
/// C# `NetworkHelper.GetEndPoint(host, 1802)` 的默认端口（中继节点）。
pub const RELAY_NODE_DEFAULT_PORT: u16 = 1802;

/// 解析中继节点 `Host`（C# `NetworkHelper.GetEndPoint(host, 1802)`）：`"ip:port"` 或 `"ip"`（补 1802）。
/// 主机名不解析（C# 的 `NetworkHelper` 也只接受 IP/已解析端点；这里返回 `None` 由调用方跳过）。
fn parse_relay_host(host: &str) -> Option<SocketAddr> {
    let s = host.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(SocketAddr::new(ip, RELAY_NODE_DEFAULT_PORT))
}

/// C# `TransportRelay.GetEndpoint(relay)`：`Host` 优先（覆盖 `Node`）→ 否则用 `Node` → 都没有用 `fallback`
/// （C# 的 `signInClientState.Connection.Address`）。
fn relay_node_addr(ri: &RelayInfo, fallback: Option<SocketAddr>) -> Option<SocketAddr> {
    if let Some(a) = parse_relay_host(&ri.host) {
        return Some(a);
    }
    if let Some(a) = ri.node.as_deref().and_then(parse_relay_host) {
        return Some(a);
    }
    fallback
}

/// 旧中继的 `transaction_id` 形如 `relay@{通道}@{rand}`：取回通道名。
fn relay_channel(transaction_id: &str) -> String {
    transaction_id
        .split('@')
        .nth(1)
        .unwrap_or(DEFAULT_CHANNEL)
        .to_string()
}

/// 打洞编排器。
#[derive(Clone)]
pub struct Transfer {
    pub machine_id: String,
    /// 机名（作为 `SignInfo.MachineName` 登录，并经服务端填到 `TunnelTransportWanPortInfo.MachineName`）
    pub machine_name: String,
    pub signal: SignalClient,
    pub server_ip: IpAddr,
    pub beacon_port: u16,
    pub stun_fallback: Option<StunServer>,
    pub local_ip: Option<IpAddr>,
    pub radar: Arc<AsyncMutex<RadarAnalyzer>>,
    /// UDP 隧道是否走 KCP 可靠层（在 `configure["kcp"]` 中随打洞信息传给对端）
    pub kcp: bool,
    /// UDP 隧道是否走块级 FEC（在 `configure["fec"]` 中随打洞信息传给对端；优先于 kcp）
    pub fec: bool,
    /// P2P 失败时是否回退到服务端中继（TcpRelay）
    pub relay: bool,
    /// 跳过 P2P，直接走服务端中继（验证/受限网络）
    pub relay_only: bool,
}

impl Transfer {
    pub fn new(
        machine_id: String,
        signal: SignalClient,
        server_ip: IpAddr,
        beacon_port: u16,
        stun_fallback: Option<StunServer>,
    ) -> Self {
        Self {
            machine_name: machine_id.clone(),
            machine_id,
            signal,
            server_ip,
            beacon_port,
            stun_fallback,
            local_ip: None,
            radar: Arc::new(AsyncMutex::new(RadarAnalyzer::new(RadarOptions::default()))),
            kcp: false,
            fec: false,
            relay: false,
            relay_only: false,
        }
    }

    fn beacon_addr(&self) -> SocketAddr {
        SocketAddr::new(self.server_ip, self.beacon_port)
    }

    /// 采集一次 STUN 样本喂给 Radar（用于端口预测）。
    pub async fn radar_probe_once(&self) {
        if let Some(stun) = &self.stun_fallback {
            if let Some(out) = query_binding(stun, std::time::Duration::from_millis(1200)).await {
                let mut r = self.radar.lock().await;
                r.add_sample(PublicEndpointSample {
                    address: out.reflexive.ip(),
                    port: out.reflexive.port(),
                    source: format!("{}:{}", stun.host, stun.port),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                });
            }
        }
    }

    /// 构造本端某协议的公网端点信息（用于回复对端 GetInfo 或自己打洞）。
    pub async fn build_wan_port_info(
        &self,
        protocol: WanPortProtocolType,
    ) -> Option<WanPortInfo> {
        let ep = wanport::get_wan_port(self.beacon_addr(), protocol, self.stun_fallback.as_ref())
            .await?;
        let predict_ports = {
            let r = self.radar.lock().await;
            r.predict(ep.remote.port(), 64)
        };
        let mut local_ips: Vec<IpAddr> = Vec::new();
        if let Some(ip) = self.local_ip {
            local_ips.push(ip);
        }
        Some(WanPortInfo {
            local: ep.local,
            remote: ep.remote,
            local_ips,
            route_level: 0,
            machine_id: self.machine_id.clone(),
            machine_name: self.machine_name.clone(),
            port_map_lan: 0,
            port_map_wan: 0,
            predict_ports,
        })
    }

    /// 处理对端的 `Info` 请求（C# `TunnelClientMessenger.Info`）：算出本端端点后经 `respond` 回给信令层。
    pub async fn handle_info_request(
        &self,
        from: &str,
        protocol: u8,
        respond: tokio::sync::oneshot::Sender<Option<WanPortInfo>>,
    ) {
        let proto = WanPortProtocolType(protocol);
        let info = self.build_wan_port_info(proto).await;
        log::debug!(
            "回复 {} 的 Info 请求：protocol={} 结果={}",
            from,
            protocol,
            if info.is_some() { "端点" } else { "无（回 ERROR）" }
        );
        let _ = respond.send(info);
    }

    fn build_transport_info(
        &self,
        local: WanPortInfo,
        remote: WanPortInfo,
        protocol: WanPortProtocolType,
        transaction_id: &str,
    ) -> TunnelTransportInfo {
        let transport_type = if protocol.contains(WanPortProtocolType::TCP) {
            TunnelProtocolType::Tcp
        } else {
            TunnelProtocolType::Udp
        };
        let transport_name = match transport_type {
            TunnelProtocolType::Tcp => "TcpP2PNAT".to_string(),
            TunnelProtocolType::Udp => "UdpP2PNAT".to_string(),
        };
        let mut info = TunnelTransportInfo::default();
        // 通道名（对齐 C# `Channel.TransactionId`："forward" / "socks5" / "tuntap" …）
        info.transaction_id = transaction_id.to_string();
        info.transport_type = transport_type;
        info.transport_name = transport_name;
        info.direction = TunnelDirection::Forward;
        info.ssl = true;
        info.buffer_size = 3;
        info.flow_id = rand::random::<u32>();
        info.remote_endpoints = parse_remote_endpoints(&local, &remote, transport_type, Addrs::ALL, &[]);
        if self.fec {
            // 对齐 C# `TuntapProxy.GetFecProfileInfo(machineId).ToJson()`：
            // configure["fec"] = repair profile 的 JSON 数组
            info.configure.insert(
                "fec".to_string(),
                rlinker_core::fec_linker::profile_to_configure_value(
                    &rlinker_core::fec_linker::default_repair_profile(),
                ),
            );
        } else if self.kcp {
            info.configure.insert("kcp".to_string(), "1".to_string());
        }
        info.local = local;
        info.remote = remote;
        info
    }

    /// 主动打洞连接 `remote_machine_id`（默认通道 `default`，供 `/api/connect`、旧 mux / socks5 / 虚拟网卡用）。
    /// P2P（UDP/TCP）失败且开启 `relay`（或 `relay_only`）时回退到服务端中继（TcpRelay）。
    pub async fn connect(
        &self,
        remote_machine_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        self.connect_channel(remote_machine_id, DEFAULT_CHANNEL).await
    }

    /// 按通道名（`transaction_id`）打洞：对齐 C# `Channel.ConnectTunnel(machineId)`（`forward` / `socks5` / `tuntap` …）。
    /// 两端都会在 `TunnelConn.transaction_id` 里看到同一个通道名，宿主机据此把隧道接到对应通道。
    pub async fn connect_channel(
        &self,
        remote_machine_id: &str,
        transaction_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        if !self.relay_only {
        for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
            let Some(local) = self.build_wan_port_info(proto).await else {
                continue;
            };
            let Some(remote) = self.signal.get_remote_wan_port(remote_machine_id, proto.0).await else {
                continue;
            };
            let info = self.build_transport_info(local, remote, proto, transaction_id);
            if info.remote_endpoints.is_empty() {
                continue;
            }
            // 通知对端开始（对端会作为应答方同时打洞）
            // 对齐 C# `TransportUdpP2PNAT.ConnectAsync`：`SendConnectBegin == false` → 该传输直接放弃
            if !self.signal.send_begin(&info).await {
                log::warn!(
                    "BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃该传输 {proto:?}"
                );
                continue;
            }
            // 主动方：加密口令 = 应答方机 ID（= remote.machine_id）
            let password = info.remote.machine_id.clone();
            let result = match proto {
                p if p.contains(WanPortProtocolType::TCP) => {
                    tcp_p2p_nat(&info, password, true).await
                }
                _ => udp_p2p_nat(&info, password).await,
            };
            match result {
                Some(conn) => {
                    self.signal.send_success(&info).await;
                    return Some(conn);
                }
                None => {
                    self.signal.send_fail(&info).await;
                }
            }
        }
        } // end if !relay_only
        if self.relay || self.relay_only {
            log::info!("P2P 未成功或按要求，尝试服务端中继（TcpRelay）-> {remote_machine_id}");
            if let Some(r) = self.relay_connect(remote_machine_id, transaction_id).await {
                return Some(r);
            }
            log::warn!("服务端中继建立失败（对端 {remote_machine_id}）");
        }
        None
    }

    /// 发起服务端中继（对齐 C# `TransportRelay.ConnectAsync`）：
    /// 主控 `Ask`(2103) → 选节点 → `Configure["relay"] = RelayInfo.ToJson()` → `BeginForward` →
    /// 连中继节点（Ask 握手）+ TLS 客户端 → `SuccessForward`。
    async fn relay_connect(
        &self,
        remote_machine_id: &str,
        channel: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let flow_id = rand::random::<u32>();
        let Some(ask) = self
            .signal
            .relay_ask(remote_machine_id, channel, flow_id)
            .await
        else {
            log::warn!(
                "中继 Ask（2103）无响应：对端={remote_machine_id} 通道={channel} flow={flow_id}"
            );
            return None;
        };
        if ask.nodes.is_empty() {
            log::warn!(
                "中继 Ask 被拒或主控无节点：对端={remote_machine_id} 通道={channel} flow={flow_id} master={}",
                ask.master_id
            );
            return None;
        }
        // C#：`Info.NodeId` 匹配的节点优先，其次其它节点；这里没有预置 NodeId，按返回顺序逐个尝试
        let fallback = Some(SocketAddr::new(self.server_ip, RELAY_NODE_DEFAULT_PORT));
        for node in &ask.nodes {
            let ri = RelayInfo {
                node_id: node.node_id.clone(),
                master_id: ask.master_id.clone(),
                node: None,
                host: node.host.clone(),
            };
            let Some(addr) = relay_node_addr(&ri, fallback) else {
                log::warn!(
                    "中继节点地址无法解析：node_id={} host={:?}（对端 {remote_machine_id}）",
                    node.node_id,
                    node.host
                );
                continue;
            };
            let ri = RelayInfo {
                node: Some(addr.to_string()),
                ..ri
            };
            let mut info = TunnelTransportInfo {
                transaction_id: channel.to_string(),
                transport_type: TunnelProtocolType::Tcp,
                transport_name: TRANSPORT_RELAY.to_string(),
                direction: TunnelDirection::Forward,
                ssl: true, // C# `TransportRelay.SSL => true`
                buffer_size: 3,
                flow_id,
                ..TunnelTransportInfo::default()
            };
            info.local.machine_id = self.machine_id.clone();
            info.local.machine_name = self.machine_name.clone();
            info.remote.machine_id = remote_machine_id.to_string();
            info.configure
                .insert("relay".to_string(), ri.to_csharp_json());
            // C#：`SendConnectBegin` 必须成功（对端据此去连同一个中继节点做 Answer 握手）
            if !self.signal.send_begin(&info).await {
                log::warn!(
                    "中继 BeginForward 未成功（对端 {remote_machine_id} 未回执 [1]），放弃该节点 {addr}"
                );
                self.signal.send_fail(&info).await;
                continue;
            }
            // 发起方：TLS 客户端，口令不参与（外层 TLS 已加密，C# `TunnelConnectionTcp` 不再叠包加密）
            match relay_connect_initiator(
                addr,
                flow_id as u64,
                &self.machine_id,
                remote_machine_id,
                &ask.master_id,
            )
            .await
            {
                Ok(tls) => {
                    let (conn, rx) = start_stream(
                        tls,
                        addr,
                        remote_machine_id.to_string(),
                        channel.to_string(),
                        TRANSPORT_RELAY.to_string(),
                        false,
                        None,
                    )
                    .await;
                    self.signal.send_success(&info).await;
                    log::info!(
                        "中继隧道已建立（发起方）：节点={addr} 对端={remote_machine_id} 通道={channel} flow={flow_id}"
                    );
                    return Some((conn, rx));
                }
                Err(e) => {
                    log::warn!(
                        "中继发起握手失败：节点={addr} 对端={remote_machine_id} 通道={channel} flow={flow_id} 原因={e}"
                    );
                    self.signal.send_fail(&info).await;
                }
            }
        }
        None
    }

    /// 应答方：收到服务端 RelayOffer 后接通中继隧道（口令 = 本端机 ID，与 P2P 约定一致）。
    pub async fn on_relay_offer(
        &self,
        relay_id: u64,
        from: String,
        transaction_id: String,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let relay_rx = self.signal.take_relay_rx(relay_id).await?;
        let password = self.machine_id.clone();
        let channel = relay_channel(&transaction_id);
        let (mut conn, rx) = start_relay(
            relay_rx,
            self.signal.clone(),
            relay_id,
            from.clone(),
            transaction_id,
            true,
            Some(password),
        )
        .await;
        conn.transaction_id = channel.clone();
        log::info!("服务端中继隧道已建立（应答方）relay_id={relay_id} 对端={from} 通道={channel}");
        Some((conn, rx))
    }

    /// 收到对端 Begin：作为应答方同时打洞。
    pub async fn on_begin(
        &self,
        mut info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        // 交换：本端成为 local，对端成为 remote
        std::mem::swap(&mut info.local, &mut info.remote);
        // 中继（C# `TunnelTransportInfo.Configure["relay"]` 存在 → `TransportRelay.OnBegin`）
        if info.configure.contains_key("relay") {
            return self.on_begin_relay(info).await;
        }
        let transport_type = info.transport_type;
        info.remote_endpoints =
            parse_remote_endpoints(&info.local, &info.remote, transport_type, Addrs::ALL, &[]);
        // 应答方：加密口令 = 本端机 ID（= local.machine_id）
        let password = info.local.machine_id.clone();
        let result = match transport_type {
            TunnelProtocolType::Tcp => tcp_p2p_nat(&info, password, false).await,
            TunnelProtocolType::Udp => udp_p2p_nat(&info, password).await,
        };
        match result {
            Some(conn) => {
                self.signal.send_success(&info).await;
                Some(conn)
            }
            None => {
                self.signal.send_fail(&info).await;
                None
            }
        }
    }

    /// 中继应答侧（对齐 C# `TransportRelay.OnBegin`）：读 `Configure["relay"]` → 解析节点地址 →
    /// 连节点发 Answer 握手（等发起方配对后得到回执）→ TLS 服务端握手 → `SuccessForward`。
    async fn on_begin_relay(
        &self,
        info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let local_id = info.local.machine_id.clone();
        let remote_id = info.remote.machine_id.clone();
        let Some(ri) = info
            .configure
            .get("relay")
            .and_then(|s| RelayInfo::from_csharp_json(s).ok())
        else {
            log::warn!(
                "中继应答：configure[\"relay\"] 解析失败（对端={remote_id} 通道={}）",
                info.transaction_id
            );
            self.signal.send_fail(&info).await;
            return None;
        };
        let fallback = Some(SocketAddr::new(self.server_ip, RELAY_NODE_DEFAULT_PORT));
        let Some(addr) = relay_node_addr(&ri, fallback) else {
            log::warn!(
                "中继应答：节点地址无法解析（host={:?} node={:?} 对端={remote_id} 通道={}）",
                ri.host,
                ri.node,
                info.transaction_id
            );
            self.signal.send_fail(&info).await;
            return None;
        };
        let flow_id = info.flow_id as u64;
        match relay_connect_answerer(addr, flow_id, &local_id, &remote_id, &ri.master_id).await {
            Ok(tls) => {
                let (conn, rx) = start_stream(
                    tls,
                    addr,
                    remote_id.clone(),
                    info.transaction_id.clone(),
                    TRANSPORT_RELAY.to_string(),
                    false,
                    None,
                )
                .await;
                self.signal.send_success(&info).await;
                log::info!(
                    "中继隧道已建立（应答方）：节点={addr} 对端={remote_id} 通道={} flow={flow_id}",
                    info.transaction_id
                );
                Some((conn, rx))
            }
            Err(e) => {
                log::warn!(
                    "中继应答握手失败：节点={addr} 对端={remote_id} 通道={} flow={flow_id} 原因={e}",
                    info.transaction_id
                );
                self.signal.send_fail(&info).await;
                None
            }
        }
    }
}
