//! 端口转发代理（对齐 C# `linker.forward\ForwardProxy` + `ForwardProxyTcp.cs` / `ForwardProxyUdp.cs`
//! + `linker.messenger.forward\ForwardProxy.cs`）。
//!
//! 原理：一条隧道连接上跑「伪 TCP/UDP」报文（17 字节头见 `rlinker_core::forward`），
//! 每条本地连接/每个 UDP 流按四元组 `(srcAddr, srcPort, dstAddr, dstPort)` 在两端各自建表：
//! - 发起方（本地有监听端口）：accept → 发 `Syn` → 等 `SynAck`（15s）→ 双向 `Psh`/`PshAck`；
//! - 目标方（远端）：收 `Syn` → `TcpStream::connect(目标, 100ms)` → 回 `SynAck`（带自己连目标用的本地端点）→ 双向转发；
//! - 关闭：`Rst` / `RstAck`；流控：`BufferSize` 字段当窗口（0=暂停对端发送，1=恢复；阈值 512KB 暂停 / 128KB 恢复）。
//!
//! 与 C# 的已知偏差（都在注释里标了「偏差」）：
//! 1. UDP：C# `ForwardProxyUdp` 的回程与长度字段有缺陷（`Tunneling` 返回 0 把 `Length` 覆盖成 0、
//!    `HndlePshAckUdp` 用 `packet.Port` 查 `udpListens` 而发起方填的是 0、回包套了 SOCKS5 UDP 头）。
//!    Rust 侧按意图实现：发真实字节、清听端口回填到 `port` 字段、回程发裸数据报（不做 SOCKS5 包装）。
//! 2. 流键里带上了对端机 ID（C# 是全局四元组）；线上字节不变，只防不同对端的同四元组互相串流。
//! 3. SOCKS5/HTTP 入口：C# 在 `linker.messenger.socks5\Socks5Proxy`（独立进程/端口），用
//!    `Socks5CidrDecenterManager` 把目标 IP 的 CIDR 映射到机 ID、再选对端；本项目把它合进本代理的
//!    `ListenMode::Socks5`（多一个 `start_socks5` 入口），对端由 API 显式指定（不做 CIDR 重映射）。
//!    SOCKS5 协议解析/组装全部复用 `rlinker_core::socks5`（与 C# `Socks5Parser` 逐字节对齐）。

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::forward::{
    ipv4_to_value, value_to_ipv4, ForwardHeader, FLAG_PSH, FLAG_PSH_ACK, FLAG_RST, FLAG_RST_ACK,
    FLAG_SYN, FLAG_SYN_ACK, HEADER_LEN, PROTOCOL_TCP, PROTOCOL_UDP,
};
use rlinker_core::socks5 as s5;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};

/// 流控阈值（C# `AsyncUserToken.PauseWriterThreshold` 相关常量：暂停 512KB / 恢复 128KB）。
const PAUSE_THRESHOLD: i64 = 512 * 1024;
const RESUME_THRESHOLD: i64 = 128 * 1024;
/// `SynAck` 等待超时（C# `token.Tcs.WithTimeout(TimeSpan.FromMilliseconds(15000))`）。
const SYNACK_TIMEOUT: Duration = Duration::from_secs(15);
/// 目标侧 `TcpStream::connect` 超时（C# `new CancellationTokenSource(100)`）。
const CONNECT_TIMEOUT: Duration = Duration::from_millis(100);
/// UDP 流转发空闲超时（C# `AsyncUserToken.Timeout => LastTicks.Expired(60 * 1000)`，30s 扫一次）。
const UDP_IDLE: Duration = Duration::from_secs(60);
/// 传给 `TunnelConn::send` 的单帧载荷上限（与 C# `TunnelConnectionTcp.SendAsync` 的 `data.Length > 10*1024` 一致；
/// 转发层一次最多发 8KB 头+数据，远小于该上限）。
const READ_CHUNK: usize = 8 * 1024;

/// 本地监听端口的入口模式。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListenMode {
    /// 固定目标转发（`start_forward`）：目标写在 `ForwardCache`。
    Forward,
    /// SOCKS5 / HTTP 代理入口（`start_socks5`）：目标由客户端握手时给出。
    Socks5,
}

/// 本地转发配置（C# `messenger.forward.ForwardProxy.ForwardProxyCacheInfo`）。
#[derive(Clone)]
struct ForwardCache {
    dst_addr: u32,
    dst_port: u16,
    machine_id: String,
    buffer_size: u8,
    mode: ListenMode,
}

/// 发起方 UDP 监听（`udp_listens` 的值）：socket + 入口模式（决定回程是否套 SOCKS5 UDP 头）。
#[derive(Clone)]
struct UdpListen {
    sock: Arc<UdpSocket>,
    mode: ListenMode,
}

/// TCP 流键：`(对端, srcAddr, srcPort, dstAddr, dstPort)`。
/// 发起方插入时是 `(peer, 0, 客户端端口, 目标地址, 目标端口)`；目标方是 `(peer, 自己连目标的本地地址/端口, 目标)`。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct FlowKey {
    peer: String,
    src_addr: u32,
    src_port: u16,
    dst_addr: u32,
    dst_port: u16,
}

/// UDP 流键（C# `udpConnections` 的五元组，含对端机）。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct UdpKey {
    peer: String,
    src_addr: u32,
    src_port: u16,
    dst_addr: u32,
    dst_port: u16,
}

/// 每条 TCP 流的流控状态（C# `AsyncUserToken` 的 `Received` / `Sending` / `Receiving` / `ReadPacket.BufferSize`）。
struct FlowState {
    /// C# `received`：已从对端收到、尚未写进本端 socket 的字节数。
    received: AtomicI64,
    /// C# `Receiving`：本端是否允许对端继续发（窗口帧置 0/1）。
    receiving: AtomicBool,
    /// C# `ReadPacket.BufferSize`：本端发出的报文头里的窗口值（初始 = 配置的 bufferSize，窗口帧改 0/1）。
    buffer_size: AtomicU8,
    /// C# `Sending`：对端是否允许本端发（对端窗口帧的值）。
    sending_tx: watch::Sender<bool>,
}

impl FlowState {
    fn new(buffer_size: u8) -> Self {
        Self {
            received: AtomicI64::new(0),
            receiving: AtomicBool::new(true),
            buffer_size: AtomicU8::new(buffer_size),
            sending_tx: watch::channel(true).0,
        }
    }
    fn need_pause(&self) -> bool {
        self.received.load(Ordering::Relaxed) > PAUSE_THRESHOLD && self.receiving.load(Ordering::Relaxed)
    }
    fn need_resume(&self) -> bool {
        self.received.load(Ordering::Relaxed) < RESUME_THRESHOLD
            && !self.receiving.load(Ordering::Relaxed)
    }
}

/// 一条 TCP 转发流（C# `AsyncUserToken` + `ForwardReadPacket` 模板）。
struct TcpFlow {
    peer: String,
    /// 报文头模板：`flag`/`buffer_size` 会随发送/窗口帧更新，`src_addr/src_port` 在 `SynAck` 后回填（发起方）。
    header: Mutex<ForwardHeader>,
    /// 对端 `Psh` 数据写进本端 socket 的队列（C# `token.Pipe`）。
    pipe_tx: mpsc::Sender<Vec<u8>>,
    state: FlowState,
    /// 发起方等 `SynAck`。
    synack: Mutex<Option<oneshot::Sender<(u32, u16)>>>,
    /// 清理信号（`Rst` 或本端任务结束）。
    cancel: watch::Sender<bool>,
}

impl TcpFlow {
    fn new(
        peer: String,
        header: ForwardHeader,
        pipe_tx: mpsc::Sender<Vec<u8>>,
        synack: Option<oneshot::Sender<(u32, u16)>>,
    ) -> Self {
        Self {
            peer,
            state: FlowState::new(header.buffer_size),
            header: Mutex::new(header),
            pipe_tx,
            synack: Mutex::new(synack),
            cancel: watch::channel(false).0,
        }
    }
}

/// 一条 UDP 转发流（目标侧）：一个到真实目标的 UDP socket。
struct UdpFlow {
    socket: Arc<UdpSocket>,
    target: SocketAddr,
}

/// 端口转发代理（一个 agent 一个实例）。
pub struct ForwardProxy {
    /// 本端机 ID（仅日志）
    pub local_id: String,
    /// 对端机 ID → 隧道发送端（`TunnelConn::send` 的载荷 = `[17 字节头][data]`）
    peers: Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>,
    /// 本地监听端口 → 转发配置（`start_forward` 注册）
    caches: Mutex<HashMap<u16, ForwardCache>>,
    /// TCP 流表
    tcp_flows: Mutex<HashMap<FlowKey, Arc<TcpFlow>>>,
    /// UDP 流表（目标侧）
    udp_flows: Mutex<HashMap<UdpKey, Arc<UdpFlow>>>,
    /// 发起方 UDP 监听 socket（`PshAck` 回程按 `port` 字段找它），带入口模式
    udp_listens: Mutex<HashMap<u16, UdpListen>>,
    /// 监听/接收任务句柄（`stop_forward` 用）
    tasks: Mutex<HashMap<u16, Vec<tokio::task::JoinHandle<()>>>>,
    /// 单次从 socket 读取（= 一个 Psh 帧的载荷）的最大字节数
    ///
    /// C# 是 `8*1024 - 21`（约 8KB）；本项目 `--fec` 对所有通道生效，而 FEC 单符号容量 1428，
    /// 读块超了会被 FEC 跳过，所以开着 FEC 时宿主应改成 1200（与旧 mux 转发一致）。
    read_chunk: std::sync::atomic::AtomicUsize,
    /// SOCKS5 的「目标 IP → 目标机 ID」解析器（C# `Socks5CidrDecenterManager.FindValue`，由宿主注入）
    socks5_resolver: Mutex<Option<std::sync::Arc<dyn Fn(u32) -> Option<String> + Send + Sync>>>,
    /// SOCKS5 的「按需建连」回调（C# `Socks5Proxy.ConnectTunnel(machineId)`；宿主注入 `ensure_socks5_channel`）
    socks5_connector: Mutex<
        Option<std::sync::Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>>,
    >,
    /// flow 统计（C# `FlowForwardProxy` / `FlowSocks5Proxy` 的 `Add(key, target, recvBytes, sendtBytes)`）
    flow_stats: Mutex<Option<std::sync::Arc<rlinker_core::flow_stats::FlowStats>>>,
}

impl ForwardProxy {
    pub fn new(local_id: String) -> Arc<Self> {
        Arc::new(Self {
            local_id,
            peers: Mutex::new(HashMap::new()),
            caches: Mutex::new(HashMap::new()),
            tcp_flows: Mutex::new(HashMap::new()),
            udp_flows: Mutex::new(HashMap::new()),
            udp_listens: Mutex::new(HashMap::new()),
            tasks: Mutex::new(HashMap::new()),
            read_chunk: std::sync::atomic::AtomicUsize::new(READ_CHUNK),
            socks5_resolver: Mutex::new(None),
            socks5_connector: Mutex::new(None),
            flow_stats: Mutex::new(None),
        })
    }

    /// 设单帧最大载荷（读块）；宿主在 `--fec` 时设 1200（见 `read_chunk` 字段说明）。
    pub fn set_read_chunk(&self, n: usize) {
        self.read_chunk
            .store(n.clamp(256, READ_CHUNK), Ordering::Relaxed);
    }

    /// 设 SOCKS5 的「目标 IP → 目标机 ID」解析器（宿主按 C# `Socks5CidrDecenterManager.FindValue` 提供）。
    pub fn set_socks5_resolver(
        &self,
        f: std::sync::Arc<dyn Fn(u32) -> Option<String> + Send + Sync>,
    ) {
        *self.socks5_resolver.lock().unwrap() = Some(f);
    }

    /// 设 SOCKS5 的「按需建连」回调（C# `Socks5Proxy.ConnectTunnel(machineId)`，宿主提供
    /// `ensure_socks5_channel`；返回 true = 该机的 `socks5` 隧道已可用）。
    pub fn set_socks5_connector(
        &self,
        f: std::sync::Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>,
    ) {
        *self.socks5_connector.lock().unwrap() = Some(f);
    }

    /// 挂 flow 统计器（`Forward`/`Socks5` 两条通道各自一个：`add_endpoint(peer, ip, port, recv, sent)`）。
    pub fn set_flow_stats(&self, s: std::sync::Arc<rlinker_core::flow_stats::FlowStats>) {
        *self.flow_stats.lock().unwrap() = Some(s);
    }

    /// 记一笔转发字节（`recv` = 本端→隧道，`sent` = 隧道→本端）。
    fn flow_add_ip(&self, peer: &str, ip: [u8; 4], port: u16, recv: i64, sent: i64) {
        if let Some(s) = self.flow_stats.lock().unwrap().as_ref() {
            s.add_endpoint(peer, ip, port, recv, sent);
        }
    }

    /// SOCKS5/HTTP 入口的目标机：先问 CIDR 解析器（C# `Socks5Proxy.ConnectTunnel(ip)`），
    /// 否则回落监听时指定的固定 peer（本项目 `/api/socks5` 单对端用法）。
    /// 该机还没有 `socks5` 隧道时调 `socks5_connector` 按需建连（C# `ConnectTunnel(machineId)`）。
    async fn socks5_peer_for(&self, cache: &ForwardCache, ip: u32) -> Option<String> {
        let peer = self
            .socks5_resolver
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|f| f(ip))
            .or_else(|| {
                if cache.machine_id.is_empty() {
                    None
                } else {
                    Some(cache.machine_id.clone())
                }
            })?;
        if self.has_peer(&peer) {
            return Some(peer);
        }
        let conn = self.socks5_connector.lock().unwrap().clone();
        if let Some(c) = conn {
            log::debug!("SOCKS5 目标 {:?} → 机 {peer}：没有隧道，按需建连", value_to_ipv4(ip));
            if c(peer.clone()).await && self.has_peer(&peer) {
                return Some(peer);
            }
        }
        log::debug!(
            "SOCKS5 目标 {:?} → 机 {peer}，没有该机的隧道",
            value_to_ipv4(ip)
        );
        None
    }

    /// 登记对端的隧道发送端（隧道建好后由宿主调用）。
    pub fn add_peer(&self, machine_id: &str, tx: mpsc::Sender<Vec<u8>>) {
        self.peers.lock().unwrap().insert(machine_id.to_string(), tx);
    }

    /// 移除对端（隧道断开时由宿主调用）：顺手把这名下所有流关掉。
    pub fn remove_peer(&self, machine_id: &str) {
        self.peers.lock().unwrap().remove(machine_id);
        let keys: Vec<FlowKey> = self
            .tcp_flows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.peer == machine_id)
            .cloned()
            .collect();
        for key in keys {
            if let Some(f) = self.tcp_flows.lock().unwrap().remove(&key) {
                let _ = f.cancel.send(true);
            }
        }
        let ukeys: Vec<UdpKey> = self
            .udp_flows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.peer == machine_id)
            .cloned()
            .collect();
        for key in ukeys {
            self.udp_flows.lock().unwrap().remove(&key);
        }
    }

    fn has_peer(&self, machine_id: &str) -> bool {
        self.peers.lock().unwrap().contains_key(machine_id)
    }

    /// 发一个转发报文 `[17 字节头][data]` 给 `peer`。
    async fn send_packet(&self, peer: &str, header: &ForwardHeader, data: &[u8]) -> bool {
        let tx = self.peers.lock().unwrap().get(peer).cloned();
        match tx {
            Some(tx) => tx.send(header.encode(data)).await.is_ok(),
            None => {
                log::debug!("forward 发往 {peer} 失败：没有隧道通道");
                false
            }
        }
    }

    /// 用流头模板发一帧（`flag` 写入模板，`buffer_size` 取当前窗口值）。
    async fn send_with_flow(&self, flow: &TcpFlow, flag: u8, data: &[u8]) -> bool {
        let header = {
            let mut h = flow.header.lock().unwrap();
            h.flag = flag;
            h.buffer_size = flow.state.buffer_size.load(Ordering::Relaxed);
            *h
        };
        self.send_packet(&flow.peer, &header, data).await
    }

    /// C# `SendWindow`：改窗口值并发一个「只有头」的帧（`Length = 0`）通知对端暂停/恢复。
    async fn send_window(&self, flow: &TcpFlow, window: u8) {
        flow.state.buffer_size.store(window, Ordering::Relaxed);
        flow.state.receiving.store(window > 0, Ordering::Relaxed);
        let header = {
            let mut h = flow.header.lock().unwrap();
            h.buffer_size = window;
            *h
        };
        self.send_packet(&flow.peer, &header, &[]).await;
    }

    // ---------------- 监听（C# `messenger.forward.ForwardProxy.StartForward`） ----------------

    /// 起转发：本地 TCP+UDP 监听 `port`（0 = 随机），连接转发到 `machine_id` 上的 `target`。
    /// 返回实际监听端口。
    pub fn start_forward(
        self: &Arc<Self>,
        port: u16,
        target: SocketAddr,
        machine_id: String,
        buffer_size: u8,
    ) -> std::io::Result<u16> {
        let dst_v4 = match target.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("转发目标必须是 IPv4（C# 报头只有 4 字节地址）：{v6}"),
                ))
            }
        };
        self.start_listen(
            port,
            ListenMode::Forward,
            ipv4_to_value(dst_v4),
            target.port(),
            machine_id,
            buffer_size,
            format!("目标 {target}"),
        )
    }

    /// 起 SOCKS5（+HTTP 代理）监听：本地 TCP+UDP 监听 `port`（0 = 随机），
    /// 目标地址由客户端握手给出（C# `linker.messenger.socks5\Socks5Proxy`）。返回实际监听端口。
    pub fn start_socks5(
        self: &Arc<Self>,
        port: u16,
        machine_id: String,
        buffer_size: u8,
    ) -> std::io::Result<u16> {
        self.start_listen(
            port,
            ListenMode::Socks5,
            0,
            0,
            machine_id,
            buffer_size,
            "SOCKS5/HTTP 入口（目标由握手决定）".to_string(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_listen(
        self: &Arc<Self>,
        port: u16,
        mode: ListenMode,
        dst_addr: u32,
        dst_port: u16,
        machine_id: String,
        buffer_size: u8,
        desc: String,
    ) -> std::io::Result<u16> {
        // TCP+UDP 必须绑在同一端口上（C# `StartForward` 也是）；`port == 0` 由系统挑 TCP 随机端口后，
        // 该端口可能正被别人用作 UDP（且并发测试里更常见）→ 重挑，最多 32 次。
        let (tcp_std, udp_std, actual) = {
            let mut last_err: Option<std::io::Error> = None;
            let mut chosen = None;
            for _ in 0..32 {
                let tcp = std::net::TcpListener::bind(("0.0.0.0", port))?;
                let at = tcp.local_addr()?.port();
                match std::net::UdpSocket::bind(("0.0.0.0", at)) {
                    Ok(udp) => {
                        chosen = Some((tcp, udp, at));
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if port != 0 {
                            return Err(last_err.unwrap());
                        }
                    }
                }
            }
            match chosen {
                Some(v) => v,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("无法为转发监听分配 TCP+UDP 同端口（port={port}）"),
                        )
                    }))
                }
            }
        };
        tcp_std.set_nonblocking(true)?;
        udp_std.set_nonblocking(true)?;
        let tcp = TcpListener::from_std(tcp_std)?;
        let udp = Arc::new(UdpSocket::from_std(udp_std)?);

        self.caches.lock().unwrap().insert(
            actual,
            ForwardCache {
                dst_addr,
                dst_port,
                machine_id: machine_id.clone(),
                buffer_size,
                mode,
            },
        );
        self.udp_listens
            .lock()
            .unwrap()
            .insert(actual, UdpListen { sock: udp.clone(), mode });

        // TCP 监听（C# `StartAcceptTcp` → `ProcessAcceptTcp`）
        let proxy = self.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                match tcp.accept().await {
                    Ok((stream, _peer)) => {
                        let p = proxy.clone();
                        tokio::spawn(async move { p.accept_tcp(stream, actual).await });
                    }
                    Err(e) => {
                        log::debug!("forward TCP 监听 {actual} accept 失败: {e}");
                        break;
                    }
                }
            }
        });

        // UDP 监听（C# `StartUdp` → `ReceiveFromAsync`）
        let proxy = self.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, from) = match udp.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        log::debug!("forward UDP 监听 {actual} 收失败: {e}");
                        break;
                    }
                };
                if n == 0 {
                    continue;
                }
                let SocketAddr::V4(from4) = from else {
                    continue;
                };
                let cache = proxy.caches.lock().unwrap().get(&actual).cloned();
                let Some(cache) = cache else { continue };
                let pkt = &buf[..n];
                let (d_addr, d_port, payload): (u32, u16, Vec<u8>) = match cache.mode {
                    ListenMode::Forward => (cache.dst_addr, cache.dst_port, pkt.to_vec()),
                    ListenMode::Socks5 => {
                        // C# `Socks5Proxy.Tunneling` 的 UDP 分支：目标写在报文头里
                        // `[RSV 2][FRAG 1][ATYP][ADDR][PORT][DATA...]`；IPv6 不支持（C# 同样丢弃）。
                        let Some(ep) = s5::get_remote_endpoint(pkt) else { continue };
                        if ep.atyp == s5::ATYP_IPV6 {
                            continue;
                        }
                        let Some((a, p)) = endpoint_ipv4(&ep).await else { continue };
                        let data = s5::get_udp_data(pkt).unwrap_or(&[]).to_vec();
                        if data.is_empty() {
                            continue;
                        }
                        (a, p, data)
                    }
                };
                let header = ForwardHeader {
                    flag: FLAG_PSH,
                    protocol: PROTOCOL_UDP,
                    buffer_size: cache.buffer_size,
                    // 偏差：C# 此处 `port` 留在 0，回程 `HndlePshAckUdp` 就找不到监听；Rust 填监听端口
                    port: actual,
                    src_addr: ipv4_to_value(*from4.ip()),
                    src_port: from.port(),
                    dst_addr: d_addr,
                    dst_port: d_port,
                };
                let peer = if cache.mode == ListenMode::Socks5 {
                    match proxy.socks5_peer_for(&cache, d_addr).await {
                        Some(p) => p,
                        None => {
                            log::debug!(
                                "SOCKS5 UDP 目标 {:?}:{d_port} 解析不到目标机隧道，丢弃",
                                value_to_ipv4(d_addr)
                            );
                            continue;
                        }
                    }
                } else {
                    cache.machine_id.clone()
                };
                proxy.send_packet(&peer, &header, &payload).await;
            }
        });

        self.tasks
            .lock()
            .unwrap()
            .insert(actual, vec![tcp_task, udp_task]);
        log::info!(
            "forward 已启动：监听 {actual}（TCP+UDP）→ 对端 {machine_id} {desc}（buffer_size={buffer_size}）"
        );
        Ok(actual)
    }

    /// 停一个转发（C# `StopForward(port)`：删配置 + 关监听 + 关该端口相关流）。返回该端口是否确实在监听。
    pub fn stop_forward(&self, port: u16) -> bool {
        let existed = self.caches.lock().unwrap().remove(&port).is_some();
        self.udp_listens.lock().unwrap().remove(&port);
        if let Some(handles) = self.tasks.lock().unwrap().remove(&port) {
            for h in handles {
                h.abort();
            }
        }
        existed
    }

    /// 当前活动流数（TCP + UDP）。
    pub fn active_streams(&self) -> usize {
        self.tcp_flows.lock().unwrap().len() + self.udp_flows.lock().unwrap().len()
    }

    /// 当前正在监听的端口（升序）。
    pub fn listener_ports(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self.caches.lock().unwrap().keys().copied().collect();
        v.sort_unstable();
        v
    }

    // ---------------- 入站报文分发（C# `InputPacket`） ----------------

    /// 隧道 `out_rx` 收到对端数据时调用（`packet` = `[17 字节头][data]`）。
    pub async fn input(self: &Arc<Self>, machine_id: &str, packet: Vec<u8>) {
        let Some(header) = ForwardHeader::parse(&packet) else {
            log::warn!(
                "forward 报文不足 {HEADER_LEN} 字节（{} 字节，来自 {machine_id}），忽略",
                packet.len()
            );
            return;
        };
        let data = &packet[HEADER_LEN..];
        match header.protocol {
            PROTOCOL_TCP => match header.flag {
                FLAG_PSH => self.handle_psh_tcp(machine_id, header, data).await,
                FLAG_PSH_ACK => self.handle_psh_ack_tcp(machine_id, header, data).await,
                FLAG_SYN => {
                    let p = self.clone();
                    let peer = machine_id.to_string();
                    let data = data.to_vec();
                    tokio::spawn(async move { p.handle_syn_tcp(peer, header, data).await });
                }
                FLAG_SYN_ACK => self.handle_syn_ack_tcp(machine_id, header),
                FLAG_RST => self.handle_rst_tcp(machine_id, header),
                FLAG_RST_ACK => self.handle_rst_ack_tcp(machine_id, header),
                other => {
                    log::debug!("forward TCP 未知 flag=0x{other:02x}（来自 {machine_id}），忽略");
                }
            },
            PROTOCOL_UDP => match header.flag {
                FLAG_PSH => self.handle_psh_udp(machine_id, header, data).await,
                FLAG_PSH_ACK => self.handle_psh_ack_udp(machine_id, header, data).await,
                other => {
                    log::debug!("forward UDP 未知 flag=0x{other:02x}（来自 {machine_id}），忽略");
                }
            },
            other => log::debug!("forward 未知协议 {other}（来自 {machine_id}），忽略"),
        }
    }

    // ---------------- 发起方（本地监听端） ----------------

    /// C# `ProcessAcceptTcp`：本地 accept → 发 `Syn` → 等 `SynAck`（15s）→ 双向转发。
    async fn accept_tcp(self: Arc<Self>, mut stream: TcpStream, listen_port: u16) {
        let Some(cache) = self.caches.lock().unwrap().get(&listen_port).cloned() else {
            log::warn!("forward 端口 {listen_port} 已停止，关闭新连接");
            return;
        };
        let client = match stream.peer_addr() {
            Ok(a) => a,
            Err(e) => {
                log::warn!("forward 读本地连接对端地址失败: {e}");
                return;
            }
        };
        // C# `Tunneling` → `ConnectTunnel`：拿不到隧道就关掉本地连接
        if cache.mode == ListenMode::Forward && !self.has_peer(&cache.machine_id) {
            log::warn!(
                "forward 无到 {} 的隧道连接（目标 {:?}:{}），关闭本地连接",
                cache.machine_id,
                value_to_ipv4(cache.dst_addr),
                cache.dst_port
            );
            return;
        }
        // SOCKS5 / HTTP 入口：先握手得出目标（失败时无回执，直接关连接）
        let (peer, dst_addr, dst_port, early_data) = match cache.mode {
            ListenMode::Forward => (
                cache.machine_id.clone(),
                cache.dst_addr,
                cache.dst_port,
                Vec::new(),
            ),
            ListenMode::Socks5 => {
                // C# `Socks5Proxy.Tunneling` → `ConnectTunnel(dstAddr)`：按目标 IP 从 CIDR 表解析目标机
                let this = self.clone();
                let cc = cache.clone();
                let resolve =
                    move |ip: u32| -> Pin<Box<dyn Future<Output = Option<String>> + Send>> {
                        let this = this.clone();
                        let cc = cc.clone();
                        Box::pin(async move { this.socks5_peer_for(&cc, ip).await })
                    };
                match socks5_tcp_tunnel(&mut stream, listen_port, &resolve).await {
                    Some((a, p, early)) => {
                        let Some(peer) = resolve(a).await else {
                            log::warn!(
                                "SOCKS5 目标 {:?}:{p} 解析不到可用的目标机隧道，关闭",
                                value_to_ipv4(a)
                            );
                            return;
                        };
                        (peer, a, p, early)
                    }
                    None => return,
                }
            }
        };
        let header = ForwardHeader {
            flag: FLAG_SYN,
            protocol: PROTOCOL_TCP,
            buffer_size: cache.buffer_size,
            port: client.port(),
            src_addr: 0,
            src_port: 0,
            dst_addr,
            dst_port,
        };
        let key = FlowKey {
            peer: peer.clone(),
            src_addr: 0,
            src_port: client.port(),
            dst_addr,
            dst_port,
        };
        let (pipe_tx, pipe_rx) = mpsc::channel::<Vec<u8>>(64);
        let (syn_tx, syn_rx) = oneshot::channel();
        let flow = Arc::new(TcpFlow::new(
            peer.clone(),
            header,
            pipe_tx,
            Some(syn_tx),
        ));
        self.tcp_flows.lock().unwrap().insert(key.clone(), flow.clone());

        // 发 Syn（Length = 0，对齐 C# `token.ReadPacket.Length = length`；`Tunneling` 返回 0）
        // SOCKS5/HTTP 非 CONNECT 请求的请求头需要当成首包数据带过去（C# `return length`）
        log::debug!(
            "forward 发 Syn：对端 {} 目标 {:?}:{} 客户端端口 {}（buffer_size={}）",
            peer,
            value_to_ipv4(dst_addr),
            dst_port,
            client.port(),
            cache.buffer_size
        );
        let sent = self.send_with_flow(&flow, FLAG_SYN, &early_data).await;
        log::debug!("forward Syn 已投递：对端 {} 结果 {sent}", peer);

        let approved = match tokio::time::timeout(SYNACK_TIMEOUT, syn_rx).await {
            Ok(Ok(v)) => Some(v),
            _ => None,
        };
        let Some((src_addr, src_port)) = approved else {
            log::warn!(
                "forward SynAck 等待超时（对端 {}，目标 {:?}:{}，本地客户端端口 {}）",
                peer,
                value_to_ipv4(dst_addr),
                dst_port,
                client.port()
            );
            self.finish_flow(&key, &flow, FLAG_RST).await;
            return;
        };
        {
            let mut h = flow.header.lock().unwrap();
            h.src_addr = src_addr;
            h.src_port = src_port;
        }
        let (rd, wr) = stream.into_split();
        self.run_flow(key, flow, rd, wr, pipe_rx, FLAG_PSH).await;
    }

    /// C# `HandleSynAckTcp`：回填发起方流的 `SrcAddr/SrcPort`（对端连目标用的本地端点）并唤醒。
    fn handle_syn_ack_tcp(&self, peer: &str, header: ForwardHeader) {
        let key = FlowKey {
            peer: peer.to_string(),
            src_addr: 0,
            src_port: header.port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let flow = self.tcp_flows.lock().unwrap().get(&key).cloned();
        match flow {
            Some(flow) => {
                {
                    let mut h = flow.header.lock().unwrap();
                    h.src_addr = header.src_addr;
                    h.src_port = header.src_port;
                }
                if let Some(tx) = flow.synack.lock().unwrap().take() {
                    let _ = tx.send((header.src_addr, header.src_port));
                }
                log::debug!(
                    "forward 收到 SynAck：对端 {peer} 客户端端口 {} 目标端点 {:?}:{}",
                    header.port,
                    value_to_ipv4(header.dst_addr),
                    header.dst_port
                );
            }
            None => {
                log::debug!("forward SynAck 找不到流（对端 {peer}，键 {key:?}），丢弃");
            }
        }
    }

    // ---------------- 目标方（远端） ----------------

    /// C# `HandleSynTcp`：连真实目标（100ms 超时）→ 回 `SynAck` → 双向转发。
    async fn handle_syn_tcp(self: Arc<Self>, peer: String, header: ForwardHeader, data: Vec<u8>) {
        let target = SocketAddr::new(IpAddr::V4(value_to_ipv4(header.dst_addr)), header.dst_port);
        let stream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                log::warn!("forward 连真实目标 {target} 失败: {e}（不回 SynAck，对端 15s 超时）");
                return;
            }
            Err(_) => {
                log::warn!("forward 连真实目标 {target} 超时 100ms（不回 SynAck，对端 15s 超时）");
                return;
            }
        };
        let local = match stream.local_addr() {
            Ok(l) => l,
            Err(e) => {
                log::warn!("forward 读目标连接本地端点失败: {e}");
                return;
            }
        };
        let src_addr = match local.ip() {
            IpAddr::V4(v4) => ipv4_to_value(v4),
            IpAddr::V6(_) => {
                log::warn!("forward 目标连接本地端点是 IPv6（报头只支持 IPv4），回 src_addr=0");
                0
            }
        };
        let (rd, mut wr) = stream.into_split();
        if !data.is_empty() {
            if let Err(e) = wr.write_all(&data).await {
                log::warn!("forward 把 Syn 载荷写给目标 {target} 失败: {e}");
                return;
            }
        }
        let syn_ack = ForwardHeader {
            flag: FLAG_SYN_ACK,
            protocol: PROTOCOL_TCP,
            buffer_size: header.buffer_size,
            port: header.port,
            src_addr,
            src_port: local.port(),
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let key = FlowKey {
            peer: peer.clone(),
            src_addr,
            src_port: local.port(),
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let (pipe_tx, pipe_rx) = mpsc::channel::<Vec<u8>>(64);
        let flow = Arc::new(TcpFlow::new(peer, syn_ack, pipe_tx, None));
        self.tcp_flows.lock().unwrap().insert(key.clone(), flow.clone());
        self.send_with_flow(&flow, FLAG_SYN_ACK, &[]).await;
        self.run_flow(key, flow, rd, wr, pipe_rx, FLAG_PSH_ACK).await;
    }

    // ---------------- 双向数据 / 关闭 / 窗口 ----------------

    /// 起收发两个任务，任一结束即清理（C# `await Task.WhenAny(Sender, Recver)` + `finally`）。
    async fn run_flow(
        self: Arc<Self>,
        key: FlowKey,
        flow: Arc<TcpFlow>,
        rd: OwnedReadHalf,
        wr: OwnedWriteHalf,
        pipe_rx: mpsc::Receiver<Vec<u8>>,
        recv_flag: u8,
    ) {
        let rst_flag = if recv_flag == FLAG_PSH {
            FLAG_RST
        } else {
            FLAG_RST_ACK
        };
        let mut sender = tokio::spawn(sender_task(self.clone(), flow.clone(), wr, pipe_rx));
        let mut recver = tokio::spawn(recver_task(self.clone(), flow.clone(), rd, recv_flag));
        tokio::select! {
            _ = &mut sender => {}
            _ = &mut recver => {}
        }
        self.finish_flow(&key, &flow, rst_flag).await;
        sender.abort();
        recver.abort();
    }

    /// 清理一条流并（若本次是自己摘下来的）通知对端。
    async fn finish_flow(&self, key: &FlowKey, flow: &TcpFlow, rst_flag: u8) {
        let removed = self.tcp_flows.lock().unwrap().remove(key).is_some();
        let _ = flow.cancel.send(true);
        if removed {
            self.send_with_flow(flow, rst_flag, &[]).await;
        }
    }

    /// 处理对端 `Psh`：按完整四元组查流（C# `HandlePshTcp`）。
    async fn handle_psh_tcp(&self, peer: &str, header: ForwardHeader, data: &[u8]) {
        let key = FlowKey {
            peer: peer.to_string(),
            src_addr: header.src_addr,
            src_port: header.src_port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let flow = self.tcp_flows.lock().unwrap().get(&key).cloned();
        let Some(flow) = flow else {
            log::debug!("forward Psh 找不到流（对端 {peer}，键 {key:?}），丢弃 {} 字节", data.len());
            return;
        };
        log::debug!("forward 收到 Psh：对端 {peer} {} 字节（客户端端口 {}）", data.len(), header.port);
        let _ = flow.state.sending_tx.send(header.buffer_size > 0);
        if !data.is_empty() {
            if flow.pipe_tx.send(data.to_vec()).await.is_err() {
                return;
            }
            flow.state
                .received
                .fetch_add(data.len() as i64, Ordering::Relaxed);
        }
        if flow.state.need_pause() {
            self.send_window(&flow, 0).await;
        }
    }

    /// 处理对端 `PshAck`：发起方按 `(0, port, dst)` 查流（C# `HandlePshAckTcp`）。
    async fn handle_psh_ack_tcp(&self, peer: &str, header: ForwardHeader, data: &[u8]) {
        let key = FlowKey {
            peer: peer.to_string(),
            src_addr: 0,
            src_port: header.port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let flow = self.tcp_flows.lock().unwrap().get(&key).cloned();
        let Some(flow) = flow else {
            log::debug!(
                "forward PshAck 找不到流（对端 {peer}，客户端端口 {}，丢弃 {} 字节）",
                header.port,
                data.len()
            );
            return;
        };
        log::debug!("forward 收到 PshAck：对端 {peer} {} 字节（客户端端口 {}）", data.len(), header.port);
        let _ = flow.state.sending_tx.send(header.buffer_size > 0);
        if !data.is_empty() {
            if flow.pipe_tx.send(data.to_vec()).await.is_err() {
                return;
            }
            flow.state
                .received
                .fetch_add(data.len() as i64, Ordering::Relaxed);
        }
        if flow.state.need_pause() {
            self.send_window(&flow, 0).await;
        }
    }

    /// 处理对端 `Rst`：完整四元组查流并关闭（C# `HandleRstTcp`）。
    fn handle_rst_tcp(&self, peer: &str, header: ForwardHeader) {
        let key = FlowKey {
            peer: peer.to_string(),
            src_addr: header.src_addr,
            src_port: header.src_port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        if let Some(flow) = self.tcp_flows.lock().unwrap().remove(&key) {
            let _ = flow.cancel.send(true);
        }
    }

    /// 处理对端 `RstAck`：C# `HandleRstAckTcp` 用 `(0, packet.SrcPort, dstAddr, dstPort)` 查表
    /// （照抄：发起方流键里那一位是客户端端口，与 `SrcPort` 通常不等，所以这一帧一般查不中——C# 原样如此）。
    fn handle_rst_ack_tcp(&self, peer: &str, header: ForwardHeader) {
        let key = FlowKey {
            peer: peer.to_string(),
            src_addr: 0,
            src_port: header.src_port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        if let Some(flow) = self.tcp_flows.lock().unwrap().remove(&key) {
            let _ = flow.cancel.send(true);
        }
    }

    // ---------------- UDP ----------------

    /// 处理对端 UDP `Psh`（C# `HndlePshUdp`）：已有流直接转给目标，没有就建流。
    async fn handle_psh_udp(self: &Arc<Self>, peer: &str, header: ForwardHeader, data: &[u8]) {
        let key = UdpKey {
            peer: peer.to_string(),
            src_addr: header.src_addr,
            src_port: header.src_port,
            dst_addr: header.dst_addr,
            dst_port: header.dst_port,
        };
        let existing = self.udp_flows.lock().unwrap().get(&key).cloned();
        if let Some(flow) = existing {
            if let Err(e) = flow.socket.send_to(data, flow.target).await {
                log::debug!("forward UDP 转发到目标 {} 失败: {e}", flow.target);
            }
            return;
        }
        self.clone().connect_udp(key, header, data.to_vec()).await;
    }

    /// C# `ConnectUdp`：绑临时 socket → 发首包 → 起回程循环（目标回包 → `PshAck`）。
    async fn connect_udp(self: Arc<Self>, key: UdpKey, header: ForwardHeader, data: Vec<u8>) {
        let target = SocketAddr::new(IpAddr::V4(value_to_ipv4(header.dst_addr)), header.dst_port);
        let socket = match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::warn!("forward UDP 绑定临时 socket 失败: {e}");
                return;
            }
        };
        if let Err(e) = socket.send_to(&data, target).await {
            log::warn!("forward UDP 首包发往目标 {target} 失败: {e}");
            return;
        }
        let flow = Arc::new(UdpFlow {
            socket: socket.clone(),
            target,
        });
        self.udp_flows.lock().unwrap().insert(key.clone(), flow);
        let proxy = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match tokio::time::timeout(UDP_IDLE, socket.recv_from(&mut buf)).await {
                    Ok(Ok((n, _from))) if n > 0 => {
                        let mut reply = header;
                        reply.flag = FLAG_PSH_ACK;
                        reply.protocol = PROTOCOL_UDP;
                        proxy.send_packet(&key.peer, &reply, &buf[..n]).await;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(e)) => {
                        log::debug!("forward UDP 目标 socket 收失败: {e}");
                        break;
                    }
                    Err(_) => {
                        log::debug!(
                            "forward UDP 流转发空闲 {}s，清理（对端 {} 目标 {target}）",
                            UDP_IDLE.as_secs(),
                            key.peer
                        );
                        break;
                    }
                }
            }
            proxy.udp_flows.lock().unwrap().remove(&key);
        });
    }

    /// 处理对端 UDP `PshAck`（发起方，C# `HndlePshAckUdp`）：按 `port` 字段找本地监听 socket，回发给客户端。
    /// SOCKS5 入口（C# `ForwardProxyUdp` 调 `Socks5Parser.MakeUdpResponse`）：回程要套上
    /// `[RSV 2][FRAG 1][ATYP][ADDR][PORT]`（地址用原目标 = `header.dst_addr/dst_port`），
    /// 普通转发入口发裸数据报。
    async fn handle_psh_ack_udp(&self, peer: &str, header: ForwardHeader, data: &[u8]) {
        let listen = self.udp_listens.lock().unwrap().get(&header.port).cloned();
        let Some(listen) = listen else {
            log::debug!(
                "forward UDP PshAck 找不到监听端口 {}（对端 {peer}），丢弃 {} 字节",
                header.port,
                data.len()
            );
            return;
        };
        let src = SocketAddr::new(IpAddr::V4(value_to_ipv4(header.src_addr)), header.src_port);
        let payload = match listen.mode {
            ListenMode::Forward => data.to_vec(),
            ListenMode::Socks5 => {
                let target = SocketAddr::new(IpAddr::V4(value_to_ipv4(header.dst_addr)), header.dst_port);
                s5::make_udp_response(target, data)
            }
        };
        if let Err(e) = listen.sock.send_to(&payload, src).await {
            log::debug!("forward UDP 回发客户端 {src} 失败: {e}");
        }
    }
}

/// SOCKS5/HTTP 入口的握手结果：`(目标地址值, 目标端口, 随 Syn 首包带过去的数据)`。
///
/// C# `Socks5Proxy.Tunneling`：首包里含 `Host: ` → 当 HTTP 代代理（`ProcessHttp`），
/// 否则当 SOCKS5（`ProcessSocks5`）。返回 `None` = 关掉本地连接。
async fn socks5_tcp_tunnel(
    stream: &mut TcpStream,
    listen_port: u16,
    resolve: &(dyn Fn(u32) -> Pin<Box<dyn Future<Output = Option<String>> + Send>> + Send + Sync),
) -> Option<(u32, u16, Vec<u8>)> {
    let mut buf = vec![0u8; READ_CHUNK];
    // C# `ProcessReceiveTcp` 先收一块再分派；Rust 给 3s（对齐 `ReceiveCommandData` 的 3000ms）
    let n = match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return None,
    };
    let first = buf[..n].to_vec();
    // C#：`memory.Span.IndexOf("Host: ") >= 0` → HTTP
    if first.windows(6).any(|w| w == b"Host: ") {
        return http_tunnel(stream, &first, resolve).await;
    }
    socks5_handshake(stream, &first, listen_port, resolve).await
}

/// C# `Socks5Proxy.ProcessHttp`：从 `Host: ` 取主机（无端口补 80）→ DNS，`CONNECT` 回 200/502，
/// 其他方法把整个请求头和原始数据一起转（`Tunneling` 返回 length）。
async fn http_tunnel(
    stream: &mut TcpStream,
    first: &[u8],
    resolve: &(dyn Fn(u32) -> Pin<Box<dyn Future<Output = Option<String>> + Send>> + Send + Sync),
) -> Option<(u32, u16, Vec<u8>)> {
    let text = String::from_utf8_lossy(first);
    let host = text.split("Host: ").nth(1)?.split("\r\n").next()?.trim().to_string();
    let is_connect = first.starts_with(b"CONNECT");
    // C# `NetworkHelper.GetEndPointAsync(host, 80)`：host 没带端口就补 80
    let with_port = if host.contains(':') { host.clone() } else { format!("{host}:80") };
    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(with_port.as_str()),
    )
    .await
    .ok()?
    .ok()?
    .find(|a| a.is_ipv4())?;
    let IpAddr::V4(v4) = resolved.ip() else { return None };
    // C# `ConnectTunnel(dstAddr)`：解析出目标机（且该机有隧道）才算成功
    let dst_value = ipv4_to_value(v4);
    let peer_ok = resolve(dst_value).await.is_some();
    if is_connect {
        let resp: &[u8] = if peer_ok {
            b"HTTP/1.1 200 Connection Established\r\n\r\n"
        } else {
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
        };
        let _ = stream.write_all(resp).await;
    }
    if !peer_ok {
        return None;
    }
    let early = if is_connect { Vec::new() } else { first.to_vec() };
    Some((dst_value, resolved.port(), early))
}

/// C# `Socks5Proxy.ProcessSocks5`：
/// ① 问候（`ValidateRequestData`）→ 回 `[5, 0]`（只支持无认证，同 C#）；
/// ② 命令（`ValidateCommandData`）：`UDP_ASSOCIATE` → 回 `REP=0` + `0.0.0.0:监听端口` 后关 TCP（UDP 走同端口）；
/// ③ `CONNECT`：IPv6 → `REP=8`（`AddressNotAllow`）；域名 → DNS（失败 `REP=8`）；
/// 有到该对端的隧道 → `REP=0`，否则 `REP=3`（`NetworkError`）。
///
/// 偏差：C# 在 21 字节小窗口里做握手（长域名/长请求头会被截断）；Rust 用增长缓冲直到校验通过。
async fn socks5_handshake(
    stream: &mut TcpStream,
    first: &[u8],
    listen_port: u16,
    resolve: &(dyn Fn(u32) -> Pin<Box<dyn Future<Output = Option<String>> + Send>> + Send + Sync),
) -> Option<(u32, u16, Vec<u8>)> {
    let mut acc = first.to_vec();
    // ---- 步骤 1：问候 ----
    loop {
        match s5::validate_data(s5::STEP_REQUEST, &acc) {
            s5::VALIDATE_EQUAL => break,
            s5::VALIDATE_TOO_SHORT => {
                if !read_more(stream, &mut acc).await {
                    return None;
                }
            }
            v => {
                log::debug!("socks5 问候校验失败：{v}");
                return None;
            }
        }
    }
    // 把「问候之后多读到的那部分」当作命令的开头
    let greet_len = 2 + acc.get(1).copied().unwrap_or(0) as usize;
    let mut acc: Vec<u8> = if acc.len() > greet_len {
        acc[greet_len..].to_vec()
    } else {
        Vec::new()
    };
    stream.write_all(&[5u8, 0u8]).await.ok()?;

    // ---- 步骤 2：命令 ----
    loop {
        match s5::validate_data(s5::STEP_COMMAND, &acc) {
            s5::VALIDATE_EQUAL => break,
            s5::VALIDATE_TOO_SHORT => {
                if !read_more(stream, &mut acc).await {
                    return None;
                }
            }
            v => {
                log::debug!("socks5 命令校验失败：{v}");
                return None;
            }
        }
    }
    let cmd = acc[1];
    if cmd == s5::CMD_UDP_ASSOCIATE {
        // C#：回 `MakeConnectResponse(0, 0.0.0.0:LocalEndpoint.Port)` 后返回（连接为 null → 关 TCP）
        let resp = s5::make_connect_response(
            s5::REP_SUCCESS,
            SocketAddr::from(([0, 0, 0, 0], listen_port)),
        );
        let _ = stream.write_all(&resp).await;
        return None;
    }
    // 其余命令（CONNECT / BIND）同 C#：都走「取端点 → 连隧道」路径
    let ep = s5::get_remote_endpoint(&acc)?;
    if ep.atyp == s5::ATYP_IPV6 {
        let resp = s5::make_connect_response(
            s5::REP_ADDRESS_TYPE_NOT_SUPPORTED,
            SocketAddr::from(([0, 0, 0, 0], 0)),
        );
        let _ = stream.write_all(&resp).await;
        return None;
    }
    let Some((dst_addr, dst_port)) = endpoint_ipv4(&ep).await else {
        // 域名解析失败（C# `GetDomainIp == null` → `AddressNotAllow`）
        let resp = s5::make_connect_response(
            s5::REP_ADDRESS_TYPE_NOT_SUPPORTED,
            SocketAddr::from(([0, 0, 0, 0], 0)),
        );
        let _ = stream.write_all(&resp).await;
        return None;
    };
    let peer_ok = resolve(dst_addr).await.is_some();
    let rep = if peer_ok {
        s5::REP_SUCCESS
    } else {
        s5::REP_NETWORK_ERROR
    };
    let resp = s5::make_connect_response(rep, SocketAddr::from(([0, 0, 0, 0], 0)));
    let _ = stream.write_all(&resp).await;
    if !peer_ok {
        return None;
    }
    Some((dst_addr, dst_port, Vec::new()))
}

/// 再读一块追加到 `acc`；对端关闭或 3s 超时（C# `CancellationTokenSource(3000)`）返回 false。
async fn read_more(stream: &mut TcpStream, acc: &mut Vec<u8>) -> bool {
    let mut tmp = [0u8; 2048];
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp)).await {
        Ok(Ok(n)) if n > 0 => {
            acc.extend_from_slice(&tmp[..n]);
            true
        }
        Ok(Ok(_)) => false,
        _ => false,
    }
}

/// `Socks5Endpoint` → `(IPv4 值, 端口)`：IPv4 直接用；域名走 DNS（同 C# `GetDomainIp`）；
/// IPv6 / 解析失败返回 `None`。
async fn endpoint_ipv4(ep: &s5::Socks5Endpoint) -> Option<(u32, u16)> {
    match ep.atyp {
        s5::ATYP_IPV4 if ep.addr.len() == 4 => {
            let v4 = Ipv4Addr::new(ep.addr[0], ep.addr[1], ep.addr[2], ep.addr[3]);
            Some((ipv4_to_value(v4), ep.port))
        }
        s5::ATYP_DOMAIN => {
            let host = ep.domain()?;
            let sa = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((host.as_str(), ep.port)),
            )
            .await
            .ok()?
            .ok()?
            .find(|a| a.is_ipv4())?;
            match sa.ip() {
                IpAddr::V4(v4) => Some((ipv4_to_value(v4), sa.port())),
                _ => None,
            }
        }
        _ => None,
    }
}

/// 写本端 socket 任务（C# `Sender`）：对端 Psh 数据 → socket；写后扣 `received`、必要时发窗口恢复。
/// 流的「目标端点」（`forward` 报头里的 `dst_addr`/`dst_port`；flow 统计用）。
fn flow_ip_port(flow: &TcpFlow) -> ([u8; 4], u16) {
    let g = flow.header.lock().unwrap();
    (value_to_ipv4(g.dst_addr).octets(), g.dst_port)
}

async fn sender_task(
    proxy: Arc<ForwardProxy>,
    flow: Arc<TcpFlow>,
    mut wr: OwnedWriteHalf,
    mut pipe_rx: mpsc::Receiver<Vec<u8>>,
) {
    let mut cancel = flow.cancel.subscribe();
    loop {
        let data = tokio::select! {
            _ = cancel.changed() => break,
            d = pipe_rx.recv() => match d { Some(d) => d, None => break },
        };
        if *cancel.borrow() {
            break;
        }
        if let Err(e) = wr.write_all(&data).await {
            log::debug!("forward 写本端 socket 失败（{} 字节）: {e}", data.len());
            break;
        }
        proxy.flow_add_ip(&flow.peer, flow_ip_port(&flow).0, flow_ip_port(&flow).1, 0, data.len() as i64);
        flow.state
            .received
            .fetch_sub(data.len() as i64, Ordering::Relaxed);
        if flow.state.need_resume() {
            proxy.send_window(&flow, 1).await;
        }
    }
    let _ = wr.shutdown().await;
}

/// 读本端 socket 任务（C# `Recver`）：socket → 转发帧；发前等对端窗口（`Sending`）。
async fn recver_task(
    proxy: Arc<ForwardProxy>,
    flow: Arc<TcpFlow>,
    mut rd: OwnedReadHalf,
    flag: u8,
) {
    let mut cancel = flow.cancel.subscribe();
    let mut sending_rx = flow.state.sending_tx.subscribe();
    let mut buf = vec![0u8; proxy.read_chunk.load(Ordering::Relaxed)];
    let (fip, fport) = flow_ip_port(&flow);
    loop {
        let n = tokio::select! {
            _ = cancel.changed() => break,
            r = rd.read(&mut buf) => match r {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    log::debug!("forward 读本端 socket 失败: {e}");
                    break;
                }
            },
        };
        // C#：`if (token.Sending == false) { while (token.Sending == false) await Task.Delay(10); }`
        while !*sending_rx.borrow() {
            tokio::select! {
                _ = cancel.changed() => return,
                r = sending_rx.changed() => {
                    if r.is_err() {
                        return;
                    }
                }
            }
        }
        proxy.flow_add_ip(&flow.peer, fip, fport, n as i64, 0);
        if !proxy.send_with_flow(&flow, flag, &buf[..n]).await {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// 建一对「隧道通道」：A 发 → B 收；B 发 → A 收。
    fn tunnel_pair(
        a: &Arc<ForwardProxy>,
        b: &Arc<ForwardProxy>,
    ) -> (
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Vec<u8>>,
    ) {
        let (a_tx, a_rx) = mpsc::channel::<Vec<u8>>(256);
        let (b_tx, b_rx) = mpsc::channel::<Vec<u8>>(256);
        a.add_peer("B", b_tx.clone());
        b.add_peer("A", a_tx.clone());
        (b_tx, a_rx, a_tx, b_rx)
    }

    #[tokio::test]
    async fn tcp_forward_matches_csharp_state_machine() {
        // 真实回显服务（目标）
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // A = 发起方（有本地监听），B = 目标方
        let a = ForwardProxy::new("A".to_string());
        let b = ForwardProxy::new("B".to_string());
        let (_b_tx, mut a_rx, _a_tx, mut b_rx) = tunnel_pair(&a, &b);

        // 两个方向的隧道泵：收包 → input
        let a_in = a.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_rx.recv().await {
                a_in.input("B", pkt).await;
            }
        });
        let b_in = b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = b_rx.recv().await {
                b_in.input("A", pkt).await;
            }
        });

        // A 起转发：监听随机端口 → B 的 echo
        let port = a
            .start_forward(0, echo_addr, "B".to_string(), 3)
            .expect("start_forward");
        assert_eq!(a.listener_ports(), vec![port]);

        // 本地客户端连 A 的监听端口：写 "ping-forward" → 应原样回来（经 B → echo → B → A）
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"ping-forward").await.unwrap();
        let mut rbuf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rbuf))
            .await
            .expect("echo timeout")
            .unwrap();
        assert_eq!(&rbuf[..n], b"ping-forward");

        // 大一点的数据（多帧往返，验证背压路径不出错）
        let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&big).await.unwrap();
        let mut got = vec![0u8; big.len()];
        let mut off = 0;
        while off < big.len() {
            let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut got[off..]))
                .await
                .expect("big echo timeout")
                .unwrap();
            assert!(n > 0, "连接提前关闭 (已收 {off}/{})", big.len());
            off += n;
        }
        assert_eq!(got, big);

        // 客户端关闭 → A 发 Rst → B 关流
        drop(client);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(a.active_streams(), 0, "A 侧 TCP 流应已清理");
        assert_eq!(b.active_streams(), 0, "B 侧 TCP 流应已清理");

        a.stop_forward(port);
        assert!(a.listener_ports().is_empty());
    }

    #[tokio::test]
    async fn tcp_forward_no_peer_closes_local_connection() {
        let a = ForwardProxy::new("A".to_string());
        let port = a
            .start_forward(0, "127.0.0.1:9".parse().unwrap(), "B".to_string(), 3)
            .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // 没有到 B 的隧道：connect 后立即被关（读得 0）
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("应立即关闭")
            .unwrap();
        assert_eq!(n, 0);
        a.stop_forward(port);
    }

    #[tokio::test]
    async fn udp_forward_roundtrip() {
        // UDP 回显服务（目标）
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&buf[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let a = ForwardProxy::new("A".to_string());
        let b = ForwardProxy::new("B".to_string());
        let (_b_tx, mut a_rx, _a_tx, mut b_rx) = tunnel_pair(&a, &b);
        let a_in = a.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_rx.recv().await {
                a_in.input("B", pkt).await;
            }
        });
        let b_in = b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = b_rx.recv().await {
                b_in.input("A", pkt).await;
            }
        });

        let port = a.start_forward(0, echo_addr, "B".to_string(), 3).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"udp-via-forward", ("127.0.0.1", port))
            .await
            .unwrap();
        let mut buf = vec![0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("UDP 回包超时")
            .unwrap();
        assert_eq!(&buf[..n], b"udp-via-forward");
        assert_eq!(from.port(), port, "回包应来自转发的监听端口");

        a.stop_forward(port);
    }

    #[tokio::test]
    async fn header_roundtrip_via_input_is_symmetric() {
        // 纯函数级校验：value_to_ipv4 ∘ ipv4_to_value 恒等 + 报头编解码
        let ip = Ipv4Addr::new(10, 20, 30, 40);
        assert_eq!(value_to_ipv4(ipv4_to_value(ip)), ip);
        let h = ForwardHeader {
            flag: FLAG_PSH,
            protocol: PROTOCOL_TCP,
            buffer_size: 3,
            port: 1234,
            src_addr: ipv4_to_value(ip),
            src_port: 5678,
            dst_addr: ipv4_to_value(Ipv4Addr::new(192, 168, 1, 9)),
            dst_port: 9090,
        };
        let pkt = h.encode(b"abc");
        let parsed = ForwardHeader::parse(&pkt).unwrap();
        assert_eq!(parsed, h);
        assert_eq!(&pkt[HEADER_LEN..], b"abc");
    }

    #[tokio::test]
    async fn socks5_tcp_connect_roundtrip() {
        // 目标：回显服务
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let a = ForwardProxy::new("A".to_string());
        let b = ForwardProxy::new("B".to_string());
        let (_b_tx, mut a_rx, _a_tx, mut b_rx) = tunnel_pair(&a, &b);
        let a_in = a.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_rx.recv().await {
                a_in.input("B", pkt).await;
            }
        });
        let b_in = b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = b_rx.recv().await {
                b_in.input("A", pkt).await;
            }
        });

        // A 是 SOCKS5 入口（目标由客户端给），B 是出口（连目标）
        let port = a.start_socks5(0, "B".to_string(), 3).expect("start_socks5");
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

        // ① 问候 → [5, 0]
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greet = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut greet))
            .await
            .expect("问候回复超时")
            .unwrap();
        assert_eq!(greet, [5, 0]);

        // ② CONNECT 127.0.0.1:<echo> → REP=0
        let mut req = vec![5u8, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut rep))
            .await
            .expect("CONNECT 回复超时")
            .unwrap();
        assert_eq!(&rep[..2], &[5, 0], "REP 应为成功，实际 {:?}", rep);

        // ③ 数据往返（客户端 → A → B → echo → B → A → 客户端）
        client.write_all(b"ping-socks5").await.unwrap();
        let mut rbuf = vec![0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rbuf))
            .await
            .expect("echo 超时")
            .unwrap();
        assert_eq!(&rbuf[..n], b"ping-socks5");

        a.stop_forward(port);
    }

    #[tokio::test]
    async fn socks5_udp_associate_roundtrip() {
        // 目标：UDP 回显
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match echo.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&buf[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let a = ForwardProxy::new("A".to_string());
        let b = ForwardProxy::new("B".to_string());
        let (_b_tx, mut a_rx, _a_tx, mut b_rx) = tunnel_pair(&a, &b);
        let a_in = a.clone();
        tokio::spawn(async move {
            while let Some(pkt) = a_rx.recv().await {
                a_in.input("B", pkt).await;
            }
        });
        let b_in = b.clone();
        tokio::spawn(async move {
            while let Some(pkt) = b_rx.recv().await {
                b_in.input("A", pkt).await;
            }
        });

        let port = a.start_socks5(0, "B".to_string(), 3).expect("start_socks5");

        // 客户端发 SOCKS5 UDP 报文：`[RSV 2][FRAG 1][ATYP 1][127.0.0.1][echo port][data]`
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt: Vec<u8> = vec![0, 0, 0, 1, 127, 0, 0, 1];
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"udp-socks5");
        client
            .send_to(&pkt, ("127.0.0.1", port))
            .await
            .unwrap();

        let mut buf = vec![0u8; 128];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("UDP 回包超时")
            .unwrap();
        assert_eq!(from.port(), port, "回包应来自 SOCKS5 监听端口");
        // 回包应套上 SOCKS5 UDP 头，地址 = 原目标
        let mut expect = vec![0u8, 0, 0, 1, 127, 0, 0, 1];
        expect.extend_from_slice(&echo_addr.port().to_be_bytes());
        expect.extend_from_slice(b"udp-socks5");
        assert_eq!(&buf[..n], &expect[..]);

        a.stop_forward(port);
    }
}
