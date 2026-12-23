//! Reverse（内网穿透）**客户端**侧：C# `linker.messenger.reverse\client\ReverseClientStore` +
//! `ReverseClientTransfer`（`2349/2351`）+ `ReverseClientMessenger`（`2306/2307/2309/2311/2313/2315/2352`）+
//! `ReverseProxy.OnConnectTcp/OnConnectUdp`（`2352 Proxy` 的数据面）。
//!
//! 流程（C#）：主控把 `2352 Proxy`（`ReverseProxyInfo`）发给**穿透客户端** → 客户端按 `Domain` 或 `RemotePort`
//! 找到本机服务 `LocalEP` → 连「节点」（`info.Addr:info.RemotePort`）并先发 `snltty.Reverse + id(u64 LE)` 回连标记 →
//! 再连本机服务 → 双向透传（UDP 类似，首次收包时才建本机服务 socket）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::reverse_signal::{
    reverse_messenger_ids as rev, ReverseAddInfo, ReverseAddResultInfo, ReverseInfo, ReverseProxyInfo,
    PROTOCOL_TYPE_TCP,
};
use rlinker_core::tunnel_signal::IpEndPoint;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};

use crate::messenger_conn::MessengerConn;

/// C# `ReverseProxy.flagBytes = UTF8($"{Helper.GlobalString}.Reverse")` → `"snltty.Reverse"`（与节点侧同一个）。
pub const REVERSE_FLAG: &[u8] = b"snltty.Reverse";
/// C# `OnConnectTcp` 里连 server/service 的超时（`CancellationTokenSource(5000)`）。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// C# `ReverseClientTransfer.SubscribeTest` 的 500ms。
const TEST_TIMEOUT: Duration = Duration::from_millis(500);
/// `StartForward` 等回执超时（C# `messengerSender.SendReply` 默认超时）。
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// 穿透客户端状态（`Clone` 共享同一份列表）。
#[derive(Clone, Default)]
pub struct ReverseClient {
    store: Arc<Mutex<Vec<ReverseInfo>>>,
}

impl ReverseClient {
    pub fn new() -> Self {
        Self::default()
    }

    /// C# `ReverseClientStore.Get()`（`2306 Get` 的回应 / `/api/reverse/list`）。
    pub fn get_all(&self) -> Vec<ReverseInfo> {
        self.store.lock().unwrap().clone()
    }

    /// C# `ReverseClientStore.Add(info)`（`2307 AddClient`）：同 `Id` 覆盖，否则追加。
    pub fn add(&self, info: ReverseInfo) {
        let mut g = self.store.lock().unwrap();
        match g.iter().position(|c| c.id == info.id) {
            Some(pos) => g[pos] = info,
            None => g.push(info),
        }
    }

    /// C# `ReverseClientStore.Remove(id)`（`2309 RemoveClient`）：`Id` 是 `long`，线上传 `int`。
    pub fn remove(&self, id: i32) -> bool {
        let mut g = self.store.lock().unwrap();
        let before = g.len();
        g.retain(|c| c.id != id as i64);
        g.len() != before
    }

    /// C# `ReverseInfo` 的「名字 / 域名」查找（`2306 Get(domain)`）。
    pub fn get_by_domain(&self, domain: &str) -> Option<ReverseInfo> {
        self.store
            .lock()
            .unwrap()
            .iter()
            .find(|c| !c.domain.trim().is_empty() && c.domain == domain)
            .cloned()
    }

    /// C# `ReverseMessenger.GetLocalEP(info)`：按 `RemotePort` 精确命中，或 `RemotePortMin..=RemotePortMax` 区间；
    /// 命中区间时地址按 `ToValue(LocalEP.Address) + (RemotePort - RemotePortMin)` 推进（C# 同式）。
    fn local_ep_for(&self, info: &ReverseProxyInfo) -> Option<IpEndPoint> {
        let g = self.store.lock().unwrap();
        let hit = g.iter().find(|c| {
            c.remote_port == info.remote_port
                || (c.remote_port_min <= info.remote_port && c.remote_port_max >= info.remote_port)
        })?;
        let ep = hit.local_ep.clone()?;
        let mut out = ep.clone();
        if hit.remote_port_min != 0 && hit.remote_port_max != 0 {
            let plus = (info.remote_port - hit.remote_port_min) as u32;
            let new_ip = to_value(&ep.addr).wrapping_add(plus);
            out.addr = to_ip(new_ip);
        }
        Some(out)
    }

    /// C# `ReverseClientMessenger.Proxy`（`2352`）：按 `Domain` 或 `RemotePort` 找本机服务 → 起 Tcp/Udp 数据面。
    /// `conn_addr` 是「与信令服务那条连接的对端地址」（`info.Addr` 为空/Any/Loopback 时兜底，C# `connection.Address.Address`）。
    pub async fn handle_proxy(&self, info: &ReverseProxyInfo, conn_addr: IpAddr) {
        let server_ip = match info.addr {
            Some(a) if !a.is_unspecified() && !a.is_loopback() => a,
            _ => conn_addr,
        };
        let Some(server) = to_socket_addr(server_ip, info.remote_port) else {
            log::warn!(
                "reverse Proxy：端口非法（remote_port={}），忽略（id={}）",
                info.remote_port,
                info.id
            );
            return;
        };
        // 是 http（域名）
        if !info.domain.trim().is_empty() {
            match self.get_by_domain(&info.domain) {
                Some(r) => {
                    if let Some(local) = r.local_ep.clone() {
                        log::debug!(
                            "reverse Proxy（域名 {}）：id={} server={} service={}",
                            info.domain,
                            info.id,
                            server,
                            format_ep(&local)
                        );
                        let domain = info.domain.clone();
                        let id = info.id;
                        tokio::spawn(async move {
                            on_connect_tcp(domain, id, server, local).await;
                        });
                    } else {
                        log::warn!("reverse Proxy：域名 {} 的 ReverseInfo 没有 LocalEP", info.domain);
                    }
                }
                None => log::warn!("reverse Proxy：本机没有域名 {} 的穿透条目", info.domain),
            }
            return;
        }
        // 是端口
        if info.remote_port > 0 {
            let Some(local) = self.local_ep_for(info) else {
                log::warn!(
                    "reverse Proxy：本机没有 ports={} 对应的穿透条目（id={}）",
                    info.remote_port,
                    info.id
                );
                return;
            };
            let id = info.id;
            if info.protocol_type == PROTOCOL_TYPE_TCP {
                log::debug!(
                    "reverse Proxy（端口 {}）：id={} server={} service={}",
                    info.remote_port,
                    id,
                    server,
                    format_ep(&local)
                );
                // C# `proxy.OnConnectTcp(info.RemotePort.ToString(), …)`：`key` 就是端口串
                let key = info.remote_port.to_string();
                tokio::spawn(async move {
                    on_connect_tcp(key, id, server, local).await;
                });
            } else {
                log::debug!(
                    "reverse Proxy（UDP 端口 {}）：id={} server={} service={}",
                    info.remote_port,
                    id,
                    server,
                    format_ep(&local)
                );
                tokio::spawn(async move {
                    on_connect_udp(id, server, local).await;
                });
            }
        }
    }

    /// C# `ReverseClientTransfer.Start(id)`（`2313 StartClient` / `/api/reverse/start`）：
    /// 发 `2349 StartForward`（`ReverseAddInfo{Domain, RemotePort, NodeId=NodeId1}`）→ 按 `ReverseAddResultInfo` 更新条目。
    pub async fn start(&self, messenger: &MessengerConn, id: i32) {
        let Some(mut info) = self
            .store
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.id == id as i64)
            .cloned()
        else {
            log::warn!("reverse Start：找不到 id={id} 的穿透条目");
            return;
        };
        if info.remote_port == 0 && info.domain.trim().is_empty() {
            self.update(id as i64, false, "Please use port or domain");
            return;
        }
        // C# `NodeId1 = 空 / "*" ? ReverseClientTestTransfer.DefaultId() : NodeId`；
        // 本项目未接 Subscribe（节点候选表）→ 空则原样发空串（主控 `Start` 会回落到 `GetNodes()[0]`）
        let node_id1 = if info.node_id.trim().is_empty() || info.node_id == "*" {
            log::warn!(
                "reverse Start：id={id} 没指定 NodeId（C# 用 ReverseClientTestTransfer.DefaultId），发空串让主控选第一个节点"
            );
            String::new()
        } else {
            info.node_id.clone()
        };
        info.node_id1 = node_id1.clone();
        {
            let mut g = self.store.lock().unwrap();
            if let Some(pos) = g.iter().position(|c| c.id == info.id) {
                g[pos].node_id1 = node_id1.clone();
            }
        }
        let add = ReverseAddInfo {
            domain: info.domain.clone(),
            remote_port: info.remote_port,
            node_id: node_id1,
            ..Default::default()
        };
        let resp = messenger
            .send_reply(rev::START_FORWARD, add.serialize(), REPLY_TIMEOUT)
            .await;
        if resp.code != rlinker_core::messenger::RESPONSE_CODE_OK {
            log::warn!(
                "reverse Start：id={id} StartForward 回 code={}（{} 字节）",
                resp.code,
                resp.payload.len()
            );
            self.update(info.id, false, "");
            return;
        }
        match ReverseAddResultInfo::deserialize(&resp.payload) {
            Ok(Some(r)) => {
                log::debug!("reverse Start：id={id} 结果 success={} msg={}", r.success, r.message);
                {
                    let mut g = self.store.lock().unwrap();
                    if let Some(pos) = g.iter().position(|c| c.id == info.id) {
                        g[pos].buffer_size = r.buffer_size;
                    }
                }
                if r.success {
                    self.update(info.id, true, "");
                } else {
                    log::error!("reverse Start 失败：id={id} msg={}", r.message);
                    self.update(info.id, false, &r.message);
                }
            }
            Ok(None) => log::warn!("reverse Start：id={id} 回执为 null"),
            Err(e) => log::warn!(
                "reverse Start：id={id} 回执解析失败（{} 字节）: {e}",
                resp.payload.len()
            ),
        }
    }

    /// C# `ReverseClientTransfer.Stop(id)`（`2315 StopClient` / `/api/reverse/stop`）：发 `2351 StopForward`。
    pub async fn stop(&self, messenger: &MessengerConn, id: i32) {
        let Some(info) = self
            .store
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.id == id as i64)
            .cloned()
        else {
            log::warn!("reverse Stop：找不到 id={id} 的穿透条目");
            return;
        };
        let node_id = if info.node_id1.trim().is_empty() {
            if info.node_id == "*" {
                String::new()
            } else {
                info.node_id.clone()
            }
        } else {
            info.node_id1.clone()
        };
        let add = ReverseAddInfo {
            domain: info.domain.clone(),
            remote_port: info.remote_port,
            node_id,
            ..Default::default()
        };
        let resp = messenger
            .send_reply(rev::STOP_FORWARD, add.serialize(), REPLY_TIMEOUT)
            .await;
        log::debug!(
            "reverse Stop：id={id} StopForward 回 code={}（{} 字节）",
            resp.code,
            resp.payload.len()
        );
        // C# `Stop` 的 `ContinueWith`：不看结果，直接 `OnClose` + `Update(id, false, "")`
        self.update(info.id, false, "");
    }

    /// C# `ReverseClientTransfer.SubscribeTest`（`2311 TestClient`）：对每个条目 TCP 连本地服务（500ms 超时），
    /// 成功 → `LocalMsg = ""`，失败 → `LocalMsg = "【TCP】" + 错误`。
    pub async fn test_local(&self) {
        let list = self.get_all();
        for info in list {
            let Some(ep) = info.local_ep.clone() else {
                self.update_local_msg(info.id, "【TCP】LocalEP 为空");
                continue;
            };
            let Some(addr) = to_socket_addr(ep.addr, ep.port as i32) else {
                self.update_local_msg(info.id, "【TCP】LocalEP 非法");
                continue;
            };
            match tokio::time::timeout(TEST_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => self.update_local_msg(info.id, ""),
                Ok(Err(e)) => self.update_local_msg(info.id, &format!("【TCP】{e}")),
                Err(_) => self.update_local_msg(info.id, "【TCP】连接超时 500ms"),
            }
        }
    }

    /// C# `ReverseClientStore.Update(id, started, msg)`（`local_msg` 不动）。
    fn update(&self, id: i64, started: bool, msg: &str) {
        let mut g = self.store.lock().unwrap();
        if let Some(pos) = g.iter().position(|c| c.id == id) {
            g[pos].started = started;
            g[pos].msg = msg.to_string();
        }
    }

    fn update_local_msg(&self, id: i64, local_msg: &str) {
        let mut g = self.store.lock().unwrap();
        if let Some(pos) = g.iter().position(|c| c.id == id) {
            g[pos].local_msg = local_msg.to_string();
        }
    }
}

/// `IpAddr` → 4 字节大端 `u32`（C# `NetworkHelper.ToValue`）。
fn to_value(addr: &IpAddr) -> u32 {
    match addr {
        IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
        // C# `ToValue` 只认 IPv4；IPv6 → 0
        IpAddr::V6(_) => 0,
    }
}

/// `u32` → IPv4（C# `NetworkHelper.ToIP`）。
fn to_ip(v: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(v.to_be_bytes()))
}

fn to_socket_addr(ip: IpAddr, port: i32) -> Option<SocketAddr> {
    if !(0..=65535).contains(&port) {
        return None;
    }
    Some(SocketAddr::new(ip, port as u16))
}

fn format_ep(ep: &IpEndPoint) -> String {
    format!("{}:{}", ep.addr, ep.port)
}

/// C# `ReverseProxy.OnConnectTcp(key, bufferSize, id, server, service)`：
/// 连「节点」（`server`）→ 连本机服务（`service`）→ 先发 `snltty.Reverse + id(u64 LE)` 回连标记 → 双向透传。
async fn on_connect_tcp(key: String, id: u64, server: SocketAddr, service: IpEndPoint) {
    let Some(service_addr) = to_socket_addr(service.addr, service.port as i32) else {
        log::warn!("reverse OnConnectTcp：本机服务端点非法（{key}）");
        return;
    };
    let mut source = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(server)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("reverse OnConnectTcp（{key}）：连节点 {server} 失败: {e}");
            return;
        }
        Err(_) => {
            log::debug!("reverse OnConnectTcp（{key}）：连节点 {server} 超时");
            return;
        }
    };
    let mut target = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(service_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            log::debug!("reverse OnConnectTcp（{key}）：连本机服务 {service_addr} 失败: {e}");
            return;
        }
        Err(_) => {
            log::debug!("reverse OnConnectTcp（{key}）：连本机服务 {service_addr} 超时");
            return;
        }
    };
    // 给服务器回复，带上 id（C#：`flagBytes.CopyTo(buffer); id.ToBytes(buffer[flag..]); SendAsync(..flag+8)`)
    let mut head = Vec::with_capacity(REVERSE_FLAG.len() + 8);
    head.extend_from_slice(REVERSE_FLAG);
    head.extend_from_slice(&id.to_le_bytes());
    if let Err(e) = source.write_all(&head).await {
        log::debug!("reverse OnConnectTcp（{key}）：回连标记发送失败: {e}");
        return;
    }
    match tokio::io::copy_bidirectional(&mut source, &mut target).await {
        Ok((a, b)) => log::debug!("reverse OnConnectTcp（{key}）结束：c→s {a} / s→c {b} 字节"),
        Err(e) => log::debug!("reverse OnConnectTcp（{key}）中断: {e}"),
    }
}

/// C# `ReverseProxy.OnConnectUdp(bufferSize, id, server, service)`：
/// 发 `snltty.Reverse + id(u64 LE)` 给「节点」→ 收节点来的包 → 首次收包时才建本机服务 socket 并转发，
/// 之后两边直接互转（服务回包原路发回节点）。
async fn on_connect_udp(id: u64, server: SocketAddr, service: IpEndPoint) {
    let Some(service_addr) = to_socket_addr(service.addr, service.port as i32) else {
        log::warn!("reverse OnConnectUdp：本机服务端点非法");
        return;
    };
    let server_sock = match UdpSocket::bind(("0.0.0.0", 0)).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log::warn!("reverse OnConnectUdp：bind 失败: {e}");
            return;
        }
    };
    let mut head = Vec::with_capacity(REVERSE_FLAG.len() + 8);
    head.extend_from_slice(REVERSE_FLAG);
    head.extend_from_slice(&id.to_le_bytes());
    if let Err(e) = server_sock.send_to(&head, server).await {
        log::warn!("reverse OnConnectUdp：回连标记发送失败: {e}");
        return;
    }
    let mut buf = vec![0u8; 65535];
    let mut service_sock: Option<Arc<UdpSocket>> = None;
    loop {
        let (n, _from) = match server_sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::debug!("reverse OnConnectUdp：收节点数据失败: {e}");
                break;
            }
        };
        if n == 0 {
            continue;
        }
        match &service_sock {
            // 已建：直接转给本机服务
            Some(s) => {
                if let Err(e) = s.send_to(&buf[..n], service_addr).await {
                    log::debug!("reverse OnConnectUdp：转给本机服务 {service_addr} 失败: {e}");
                }
            }
            // 首次收包：建本机服务 socket（先把首包发过去），并起「服务 → 节点」回程
            None => {
                let s = match UdpSocket::bind(("0.0.0.0", 0)).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        log::warn!("reverse OnConnectUdp：本机服务 socket bind 失败: {e}");
                        break;
                    }
                };
                if let Err(e) = s.send_to(&buf[..n], service_addr).await {
                    log::debug!("reverse OnConnectUdp：首包发给本机服务 {service_addr} 失败: {e}");
                }
                let ss = s.clone();
                let srv = server_sock.clone();
                tokio::spawn(async move {
                    let mut b = vec![0u8; 65535];
                    loop {
                        match ss.recv_from(&mut b).await {
                            Ok((m, _)) => {
                                if m == 0 {
                                    continue;
                                }
                                if let Err(e) = srv.send_to(&b[..m], server).await {
                                    log::debug!("reverse OnConnectUdp：回程发回节点 {server} 失败: {e}");
                                }
                            }
                            Err(e) => {
                                log::debug!("reverse OnConnectUdp：收本机服务回包失败: {e}");
                                break;
                            }
                        }
                    }
                });
                service_sock = Some(s);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::reverse_signal::PROTOCOL_TYPE_UDP;
    use tokio::io::AsyncReadExt;

    fn ep(ip: &str, port: u16) -> Option<IpEndPoint> {
        Some(IpEndPoint {
            addr: ip.parse().unwrap(),
            port,
        })
    }

    /// C# `GetLocalEP`：`RemotePort` 精确命中；`RemotePortMin..=RemotePortMax` 区间命中时地址按
    /// `ToValue(LocalEP.Address) + (RemotePort - RemotePortMin)` 推进。
    #[test]
    fn local_ep_for_matches_port_and_advances_range_address() {
        let c = ReverseClient::new();
        let base = ReverseInfo {
            id: 1,
            name: "single".to_string(),
            domain: String::new(),
            remote_port: 8080,
            buffer_size: 3,
            local_ep: ep("127.0.0.1", 80),
            started: false,
            msg: String::new(),
            local_msg: String::new(),
            remote_port_min: 0,
            remote_port_max: 0,
            node_id: String::new(),
            node_id1: String::new(),
        };
        c.add(base.clone());
        let mut range = base.clone();
        range.id = 2;
        range.name = "range".to_string();
        range.remote_port = 0;
        range.local_ep = ep("10.0.0.1", 5000);
        range.remote_port_min = 9000;
        range.remote_port_max = 9002;
        c.add(range);

        let mk = |port: i32| ReverseProxyInfo {
            id: 1,
            domain: String::new(),
            remote_port: port,
            buffer_size: 3,
            machine_id: "M".to_string(),
            node_id: "N".to_string(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: None,
        };
        // 精确端口
        let e = c.local_ep_for(&mk(8080)).expect("精确命中");
        assert_eq!(format_ep(&e), "127.0.0.1:80");
        // 区间：9001 → 10.0.0.1 + (9001-9000) = 10.0.0.2
        let e = c.local_ep_for(&mk(9001)).expect("区间命中");
        assert_eq!(format_ep(&e), "10.0.0.2:5000", "区间命中应推进地址");
        let e = c.local_ep_for(&mk(9000)).expect("区间首端口");
        assert_eq!(format_ep(&e), "10.0.0.1:5000");
        // 没有的端口
        assert!(c.local_ep_for(&mk(1234)).is_none());
        // add/remove/get_by_domain
        let mut dom = base.clone();
        dom.id = 3;
        dom.domain = "a.example".to_string();
        c.add(dom);
        assert!(c.get_by_domain("a.example").is_some());
        assert!(c.remove(3));
        assert!(c.get_by_domain("a.example").is_none());
    }

    /// C# `OnConnectTcp`（`2352 Proxy` 的 TCP 数据面）：客户端连「节点」→ 发 `snltty.Reverse + id` →
    /// 连本机服务 → 双向透传。
    #[tokio::test]
    async fn handle_proxy_tcp_pairs_with_node_and_tunnels() {
        use tokio::net::TcpListener;

        // 假「节点」：accept 一次 → 读 14+8 字节标记 → 写 "from-node" → 读回显
        let node_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node_l.local_addr().unwrap();
        let node_port = node_addr.port() as i32; // C#：`server = IPEndPoint(addr, info.RemotePort)`
        let node_task = tokio::spawn(async move {
            let (mut s, _) = node_l.accept().await.unwrap();
            let mut head = [0u8; 22];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..14], REVERSE_FLAG, "回连标记前缀应是 snltty.Reverse");
            let id = u64::from_le_bytes(head[14..22].try_into().unwrap());
            s.write_all(b"from-node").await.unwrap();
            let mut b = [0u8; 8];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"from-svc", "本机服务的回包应透传到节点");
            id
        });

        // 假「本机服务」：accept 一次 → 读写
        let svc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let svc_addr = svc_l.local_addr().unwrap();
        let svc_task = tokio::spawn(async move {
            let (mut s, _) = svc_l.accept().await.unwrap();
            let mut b = [0u8; 9];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"from-node", "节点数据应透传到本机服务");
            s.write_all(b"from-svc").await.unwrap();
        });

        let c = ReverseClient::new();
        c.add(ReverseInfo {
            id: 7,
            name: "t".to_string(),
            domain: String::new(),
            remote_port: node_port,
            buffer_size: 3,
            local_ep: Some(IpEndPoint {
                addr: svc_addr.ip(),
                port: svc_addr.port(),
            }),
            started: true,
            msg: String::new(),
            local_msg: String::new(),
            remote_port_min: 0,
            remote_port_max: 0,
            node_id: String::new(),
            node_id1: String::new(),
        });
        let info = ReverseProxyInfo {
            id: 12345,
            domain: String::new(),
            remote_port: node_port,
            buffer_size: 3,
            machine_id: "M".to_string(),
            node_id: "N".to_string(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: Some(node_addr.ip()),
        };
        // C# `Proxy`：`info.Addr` 命中就用它，否则用连接地址；这里 addr 给了 127.0.0.1
        c.handle_proxy(&info, "127.0.0.1".parse().unwrap()).await;
        let id = tokio::time::timeout(Duration::from_secs(5), node_task)
            .await
            .expect("节点侧应在 5s 内收到连接")
            .unwrap();
        assert_eq!(id, 12345, "回连标记里的 id 应是 ReverseProxyInfo.Id");
        tokio::time::timeout(Duration::from_secs(5), svc_task)
            .await
            .expect("本机服务应在 5s 内收到数据")
            .unwrap();
    }

    /// C# `OnConnectUdp`（`2352 Proxy` 的 UDP 数据面）：发标记 → 节点回包 → 转发到本机服务 → 服务回包原路返回节点。
    #[tokio::test]
    async fn handle_proxy_udp_pairs_with_node_and_tunnels() {
        // 假「节点」UDP
        let node_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node_addr = node_sock.local_addr().unwrap();
        let node_port = node_addr.port() as i32;
        // 假「本机服务」UDP
        let svc_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let svc_addr = svc_sock.local_addr().unwrap();

        let c = ReverseClient::new();
        c.add(ReverseInfo {
            id: 8,
            name: "u".to_string(),
            domain: String::new(),
            remote_port: node_port,
            buffer_size: 3,
            local_ep: Some(IpEndPoint {
                addr: svc_addr.ip(),
                port: svc_addr.port(),
            }),
            started: true,
            msg: String::new(),
            local_msg: String::new(),
            remote_port_min: 0,
            remote_port_max: 0,
            node_id: String::new(),
            node_id1: String::new(),
        });
        let info = ReverseProxyInfo {
            id: 777,
            domain: String::new(),
            remote_port: node_port,
            buffer_size: 3,
            machine_id: "M".to_string(),
            node_id: "N".to_string(),
            protocol_type: PROTOCOL_TYPE_UDP,
            addr: Some(node_addr.ip()),
        };
        c.handle_proxy(&info, "127.0.0.1".parse().unwrap()).await;

        // 节点先收到回连标记（flag + id）
        let mut buf = [0u8; 64];
        let (n, from_client) = tokio::time::timeout(Duration::from_secs(3), node_sock.recv_from(&mut buf))
            .await
            .expect("3s 内应收到 UDP 回连标记")
            .unwrap();
        assert_eq!(&buf[..14], REVERSE_FLAG);
        assert_eq!(
            u64::from_le_bytes(buf[14..22].try_into().unwrap()),
            777,
            "标记里的 id"
        );
        assert_eq!(n, 22);
        // 节点发数据 → 客户端应转给本机服务
        node_sock.send_to(b"from-node-udp", from_client).await.unwrap();
        let (m, svc_from) = tokio::time::timeout(Duration::from_secs(3), svc_sock.recv_from(&mut buf))
            .await
            .expect("3s 内本机服务应收到 UDP 数据")
            .unwrap();
        assert_eq!(&buf[..m], b"from-node-udp");
        // 本机服务回包 → 客户端应发回节点
        svc_sock.send_to(b"from-svc-udp", svc_from).await.unwrap();
        let (k, _) = tokio::time::timeout(Duration::from_secs(3), node_sock.recv_from(&mut buf))
            .await
            .expect("3s 内节点应收到服务回包")
            .unwrap();
        assert_eq!(&buf[..k], b"from-svc-udp");
    }

    /// C# `ReverseClientTransfer.Start/Stop`（`2349 StartForward` / `2351 StopForward`）：
    /// 空端口+空域名 → `"Please use port or domain"`；正常 → 发 `2349` → 按 `ReverseAddResultInfo` 更新
    /// `started/buffer_size/msg`；`stop` → 发 `2351` → `started=false`。
    #[tokio::test]
    async fn start_stop_forward_roundtrip() {
        use rlinker_core::messenger::RESPONSE_CODE_OK;

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (client_conn, _ci) = MessengerConn::start(a);
        let (server_conn, mut server_inbound) = MessengerConn::start(b);

        let c = ReverseClient::new();
        // 空端口 + 空域名 → 本地直接报错（C# `Please use port or domain`）
        c.add(ReverseInfo {
            id: 1,
            name: "empty".to_string(),
            ..Default::default()
        });
        c.start(&client_conn, 1).await;
        let e = c.get_all().into_iter().find(|x| x.id == 1).unwrap();
        assert!(!e.started);
        assert_eq!(e.msg, "Please use port or domain");

        // 正常条目
        c.add(ReverseInfo {
            id: 2,
            name: "p".to_string(),
            remote_port: 8080,
            buffer_size: 3,
            ..Default::default()
        });
        // 服务端（假主控）：收 2349 → 回 `ReverseAddResultInfo{Success=true, BufferSize=3}`
        let srv = tokio::spawn(async move {
            let req = server_inbound.recv().await.unwrap();
            assert_eq!(req.wrap.messenger_id, rev::START_FORWARD, "应是 2349 StartForward");
            let add = rlinker_core::reverse_signal::ReverseAddInfo::deserialize(&req.wrap.payload)
                .unwrap()
                .unwrap();
            assert_eq!(add.remote_port, 8080);
            req.respond(
                RESPONSE_CODE_OK,
                ReverseAddResultInfo {
                    success: true,
                    message: String::new(),
                    buffer_size: 3,
                }
                .serialize(),
            );
            // 再收 2351 StopForward
            let req = server_inbound.recv().await.unwrap();
            assert_eq!(req.wrap.messenger_id, rev::STOP_FORWARD, "应是 2351 StopForward");
            req.respond(
                RESPONSE_CODE_OK,
                ReverseAddResultInfo {
                    success: true,
                    message: String::new(),
                    buffer_size: 0,
                }
                .serialize(),
            );
            let _ = server_conn;
        });
        c.start(&client_conn, 2).await;
        let e = c.get_all().into_iter().find(|x| x.id == 2).unwrap();
        assert!(e.started, "Start 成功应置 started=true（msg={:?}）", e.msg);
        assert_eq!(e.buffer_size, 3);
        assert_eq!(e.msg, "");
        c.stop(&client_conn, 2).await;
        let e = c.get_all().into_iter().find(|x| x.id == 2).unwrap();
        assert!(!e.started, "Stop 后应 started=false");
        tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .expect("假主控应在 3s 内处理完 2 条")
            .unwrap();
    }
}
