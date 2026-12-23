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
use tokio::sync::mpsc;
use tokio::sync::Mutex as AsyncMutex;

use crate::connection::{start_relay, TunnelConn};
use crate::signaling::SignalClient;
use crate::stun_client::{query_binding, StunServer};
use crate::transport::{tcp_p2p_nat, udp_p2p_nat};
use crate::wanport;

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
        info.transaction_id = format!("{}@{}", remote.machine_id, rand::random::<u32>());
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

    /// 主动打洞连接 `remote_machine_id`。成功返回连接句柄与数据接收器。
    /// P2P（UDP/TCP）失败且开启 `relay`（或 `relay_only`）时回退到服务端中继（TcpRelay）。
    pub async fn connect(
        &self,
        remote_machine_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        if !self.relay_only {
        for proto in [WanPortProtocolType::UDP, WanPortProtocolType::TCP] {
            let Some(local) = self.build_wan_port_info(proto).await else {
                continue;
            };
            let Some(remote) = self.signal.get_remote_wan_port(remote_machine_id, proto.0).await else {
                continue;
            };
            let info = self.build_transport_info(local, remote, proto);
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
            if let Some(r) = self.relay_connect(remote_machine_id).await {
                return Some(r);
            }
            log::warn!("服务端中继建立失败（对端 {remote_machine_id}）");
        }
        None
    }

    /// 发起服务端中继连接（TcpRelay）：请求服务端配对，等 RelayReady 后接通中继隧道。
    async fn relay_connect(
        &self,
        remote_machine_id: &str,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        let transaction_id = format!(
            "relay@{}@{}",
            remote_machine_id,
            rand::random::<u32>()
        );
        let (relay_id, peer) = self
            .signal
            .relay_open(remote_machine_id, &transaction_id)
            .await?;
        let relay_rx = self.signal.take_relay_rx(relay_id).await?;
        // 主动方口令 = 应答方机 ID（与 P2P 约定一致）
        let password = peer.clone();
        let (conn, rx) = start_relay(
            relay_rx,
            self.signal.clone(),
            relay_id,
            remote_machine_id.to_string(),
            transaction_id,
            true,
            Some(password),
        )
        .await;
        log::info!("服务端中继隧道已建立 relay_id={relay_id} 对端={remote_machine_id}");
        Some((conn, rx))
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
        let (conn, rx) = start_relay(
            relay_rx,
            self.signal.clone(),
            relay_id,
            from.clone(),
            transaction_id,
            true,
            Some(password),
        )
        .await;
        log::info!("服务端中继隧道已建立（应答方）relay_id={relay_id} 对端={from}");
        Some((conn, rx))
    }

    /// 收到对端 Begin：作为应答方同时打洞。
    pub async fn on_begin(
        &self,
        mut info: TunnelTransportInfo,
    ) -> Option<(TunnelConn, mpsc::Receiver<Vec<u8>>)> {
        // 交换：本端成为 local，对端成为 remote
        std::mem::swap(&mut info.local, &mut info.remote);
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
}
