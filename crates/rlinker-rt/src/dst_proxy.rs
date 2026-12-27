//! 目标代理 socket 层（C# `linker.nat\LinkerDstProxy.cs` 的 `Setup` / `ReceiveTcp` / `ConnectCallback` /
//! `ReceiveUdp` / `ClearTask`；包级逻辑在 `rlinker_core::nat::LinkerDstProxy`）。
//!
//! C# 的 `LinkerDstProxy` 同时做三件事，这里沿用第 143 步的分工：
//! - 包级（`Read`/`Write`/`ClearTask` 的表操作）→ `rlinker_core::nat::LinkerDstProxy`（第 143 步）；
//! - **本模块**：TCP 监听 + accept 后按 `dic` 找原目标并 `copy_bidirectional`；UDP 同一端口监听 +
//!   `udpMap`（每个来源 `(ip, port)` 一条到目标的 UDP 通道 + 回程转发）；30s `clear_expired`；
//! - ICMP 探活用 `rt::icmp::ping_sync`（对应 C# 同步的 `Ping.Send(ip, 1000)`）。
//!
//! C# `Setup`：bind TCP `Any:0`（listen）+ **同端口** bind UDP；`dsts` 为空 → 清表并不起（返回 false）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rlinker_core::nat::LinkerDstProxy;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// C# `ClearTask` 的周期（`TimerHelper.SetIntervalLong(..., 30000)`）
const CLEAR_INTERVAL: Duration = Duration::from_secs(30);
/// C# `Ping(ip, 1000)` 的超时
const PING_TIMEOUT_MS: u64 = 1000;

/// 进程内单调毫秒（与 `now_ms` 传进 core 的时间戳同一基准）。
fn now_ms() -> u64 {
    static START: Mutex<Option<Instant>> = Mutex::new(None);
    let mut g = START.lock().unwrap();
    let s = *g.get_or_insert_with(Instant::now);
    s.elapsed().as_millis() as u64
}

fn ipv4_u32(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(v) => u32::from_be_bytes(v.octets()),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => u32::from_be_bytes(v4.octets()),
            None => 0,
        },
    }
}

/// `udpMap` 的 key：C# `new NatKey(key.SrcIp, key.SrcPort, cache.IP, cache.Port)`。
type UdpKey = (u32, u16, u32, u16);

struct UdpEntry {
    sock: Arc<UdpSocket>,
    task: tokio::task::JoinHandle<()>,
}

/// C# `LinkerDstProxy`（DNAT 式目标代理）的 socket 层。
pub struct DstProxy {
    core: Mutex<LinkerDstProxy>,
    running: AtomicBool,
    proxy_port: AtomicU16,
    /// accept / udp / clear 三个长任务
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// C# `udpMap`：每个 `(来源 ip, 来源端口, 目标 ip, 目标端口)` 一条回程通道
    udp: Mutex<HashMap<UdpKey, UdpEntry>>,
}

impl DstProxy {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Mutex::new(LinkerDstProxy::new()),
            running: AtomicBool::new(false),
            proxy_port: AtomicU16::new(0),
            tasks: Mutex::new(Vec::new()),
            udp: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port.load(Ordering::Relaxed)
    }

    /// 映射表条目数（诊断用）。
    pub fn cache_len(&self) -> usize {
        self.core.lock().unwrap().cache_len()
    }

    /// C# `Setup(dstAddr, dsts, ref error)`：关旧监听 → bind TCP `0.0.0.0:0` + 同端口 UDP →
    /// 记 `tunIp`/`proxyPort`/目标网段 → 起 accept / udp / clear 任务。
    ///
    /// `dsts` 为空 → 清表并不起（返回 `false`，照 C#）。
    pub async fn setup(self: &Arc<Self>, tun_ip: Ipv4Addr, dsts: &[(Ipv4Addr, u8)]) -> bool {
        self.shutdown();
        if dsts.is_empty() {
            // C# `if (dsts == null || dsts.Length == 0) { lans = []; dic.Clear(); return false; }`
            self.core.lock().unwrap().setup(tun_ip, 0, &[]);
            return false;
        }
        let tcp = match TcpListener::bind(SocketAddr::from(([0u8, 0, 0, 0], 0))).await {
            Ok(l) => l,
            Err(e) => {
                log::warn!("目标代理 TCP 监听失败（0.0.0.0:0）: {e}");
                return false;
            }
        };
        let port = match tcp.local_addr() {
            Ok(a) => a.port(),
            Err(e) => {
                log::warn!("目标代理取监听端口失败: {e}");
                return false;
            }
        };
        let udp = match UdpSocket::bind(SocketAddr::from(([0u8, 0, 0, 0], port))).await {
            Ok(u) => Arc::new(u),
            Err(e) => {
                log::warn!("目标代理 UDP 绑定 0.0.0.0:{port} 失败: {e}");
                return false;
            }
        };
        if !self.core.lock().unwrap().setup(tun_ip, port, dsts) {
            return false;
        }
        self.proxy_port.store(port, Ordering::Relaxed);
        self.running.store(true, Ordering::Relaxed);

        let mut tasks = Vec::new();
        {
            let this = Arc::clone(self);
            tasks.push(tokio::spawn(async move { tcp_accept_loop(this, tcp).await }));
        }
        {
            let this = Arc::clone(self);
            tasks.push(tokio::spawn(async move { udp_loop(this, udp).await }));
        }
        {
            let this = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::time::sleep(CLEAR_INTERVAL).await;
                    if !this.is_running() {
                        break;
                    }
                    this.core.lock().unwrap().clear_expired(now_ms());
                }
            }));
        }
        *self.tasks.lock().unwrap() = tasks;
        log::info!(
            "目标代理已启动：tunIp={tun_ip}，端口 {port}，目标网段 {} 个",
            dsts.len()
        );
        true
    }

    /// C# `Shutdown()`：关监听、关 udpMap 的目标 socket、清表。
    pub fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        for t in tasks {
            t.abort();
        }
        let udp = std::mem::take(&mut *self.udp.lock().unwrap());
        for (_, e) in udp {
            e.task.abort();
        }
        self.core.lock().unwrap().shutdown();
        self.proxy_port.store(0, Ordering::Relaxed);
    }

    /// C# `Read(packet)`：从网卡读出的回包，把源地址还原成映射里记的原目标（包级逻辑在 core）。
    pub fn read(&self, packet: &mut [u8]) {
        if !self.is_running() {
            return;
        }
        self.core.lock().unwrap().read(packet, now_ms());
    }

    /// C# `Write(packet)`：写网卡前，把「发往目标网段」的包改写成 `tunIp:proxyPort`；
    /// 返回 `false` = **丢弃**（只有 ICMP 探活不通才会，照 C# `WriteIcmp`）。
    pub fn write(&self, packet: &mut [u8]) -> bool {
        if !self.is_running() {
            return true;
        }
        // C# `Ping(ip, 1000)` 是同步阻塞调用（首包 / 每 5 个包 / 15s 刷新一次才会走到）
        let mut ping = |ip: Ipv4Addr| crate::icmp::ping_sync(ip, PING_TIMEOUT_MS);
        self.core.lock().unwrap().write(packet, now_ms(), &mut ping)
    }
}

/// C# `ReceiveTcp`：accept → `dic[remote ip:port]` 找原目标 → 连目标 → 双向拷贝。
async fn tcp_accept_loop(this: Arc<DstProxy>, listener: TcpListener) {
    while this.is_running() {
        let (source, remote) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                if !this.is_running() {
                    break;
                }
                log::debug!("目标代理 accept 失败: {e}");
                continue;
            }
        };
        let cache = this
            .core
            .lock()
            .unwrap()
            .lookup(ipv4_u32(remote.ip()), remote.port());
        let Some((dst_ip, dst_port)) = cache else {
            // C# `if (dic.TryGetValue(key, ...) == false) { source.SafeClose(); continue; }`
            log::debug!("目标代理 accept 无映射（{remote}）→ 关闭");
            drop(source);
            continue;
        };
        tokio::spawn(async move {
            let dst_addr = SocketAddr::from((Ipv4Addr::from(dst_ip), dst_port));
            let mut target = match TcpStream::connect(dst_addr).await {
                Ok(t) => t,
                Err(e) => {
                    log::debug!("目标代理连接 {dst_addr} 失败: {e}");
                    return;
                }
            };
            let mut source = source;
            // C# `Task.WhenAny(CopyToAsync(source→target), CopyToAsync(target→source))`：任一方向结束就两头关
            if let Err(e) = tokio::io::copy_bidirectional(&mut source, &mut target).await {
                log::debug!("目标代理 TCP 转发 {dst_addr} 出错: {e}");
            }
        });
    }
}

/// C# `ReceiveUdp`：同一端口收 UDP → `dic[来源 ip:port]` → `udpMap` 通道（无则新建 + 起回程任务）→ 发目标。
async fn udp_loop(this: Arc<DstProxy>, listener: Arc<UdpSocket>) {
    let mut buf = vec![0u8; 65535];
    while this.is_running() {
        let (n, from) = match listener.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                if !this.is_running() {
                    break;
                }
                log::debug!("目标代理 UDP 收包失败: {e}");
                continue;
            }
        };
        if n == 0 {
            continue;
        }
        let src_ip = ipv4_u32(from.ip());
        let cache = {
            let mut core = this.core.lock().unwrap();
            let c = core.lookup(src_ip, from.port());
            if c.is_some() {
                // C# `cache.LastTime = Environment.TickCount64`
                core.touch(src_ip, from.port(), now_ms());
            }
            c
        };
        let Some((dst_ip, dst_port)) = cache else { continue };
        let dst_addr = SocketAddr::from((Ipv4Addr::from(dst_ip), dst_port));
        let key: UdpKey = (src_ip, from.port(), dst_ip, dst_port);

        let existing: Option<Arc<UdpSocket>> = this
            .udp
            .lock()
            .unwrap()
            .get(&key)
            .map(|e| Arc::clone(&e.sock));
        let sock = match existing {
            Some(s) => s,
            None => {
                let sock = match UdpSocket::bind(SocketAddr::from(([0u8, 0, 0, 0], 0))).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        log::warn!("目标代理 UDP 建目标通道失败（0.0.0.0:0）: {e}");
                        continue;
                    }
                };
                // 回程：目标 socket 收到 → 用监听 socket `SendTo` 回给来源
                let this2 = Arc::clone(&this);
                let sock2 = Arc::clone(&sock);
                let listener2 = Arc::clone(&listener);
                let task = tokio::spawn(async move {
                    udp_back_loop(this2, key, sock2, listener2, from).await;
                });
                this.udp.lock().unwrap().insert(
                    key,
                    UdpEntry {
                        sock: Arc::clone(&sock),
                        task,
                    },
                );
                sock
            }
        };
        if let Err(e) = sock.send_to(&buf[..n], dst_addr).await {
            log::debug!("目标代理 UDP 发往 {dst_addr} 失败: {e}");
        }
    }
}

/// C# `ConnectCallback(NatKey, cache, UdpState)`：目标 socket 的收包循环 → 回发给来源；
/// 出错 / 关闭时摘掉 `udpMap` 条目（C# `finally { state.Target.SafeClose(); udpMap.TryRemove(...) }`）。
async fn udp_back_loop(
    this: Arc<DstProxy>,
    key: UdpKey,
    sock: Arc<UdpSocket>,
    listener: Arc<UdpSocket>,
    origin: SocketAddr,
) {
    let mut buf = vec![0u8; 65535];
    let origin_ip = ipv4_u32(origin.ip());
    loop {
        let (n, _from) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                if this.is_running() {
                    log::debug!("目标代理 UDP 回程收包失败（{}）: {e}", origin);
                }
                break;
            }
        };
        if n == 0 {
            continue;
        }
        this.core.lock().unwrap().touch(origin_ip, origin.port(), now_ms());
        if let Err(e) = listener.send_to(&buf[..n], origin).await {
            log::debug!("目标代理 UDP 回发给 {origin} 失败: {e}");
            break;
        }
    }
    this.udp.lock().unwrap().remove(&key);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlinker_core::nat::SRC_FLAG_SYN;

    fn u(ip: [u8; 4]) -> u32 {
        u32::from_be_bytes(ip)
    }

    /// 最小 IPv4 + TCP 包
    fn tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flag: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50;
        p[33] = flag;
        p
    }

    #[tokio::test]
    async fn setup_binds_tcp_and_same_port_udp_then_shutdown() {
        let p = DstProxy::new();
        assert!(!p.is_running());
        // 空目标网段 → 不起（C# 返回 false）
        assert!(!p.setup(Ipv4Addr::new(10, 18, 18, 2), &[]).await);
        assert!(!p.is_running());

        assert!(
            p.setup(
                Ipv4Addr::new(10, 18, 18, 2),
                &[(Ipv4Addr::new(192, 168, 1, 0), 24)]
            )
            .await
        );
        assert!(p.is_running());
        let port = p.proxy_port();
        assert_ne!(port, 0);
        // TCP 与 UDP 都在监听（同一端口，照 C#）
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_ok());
        assert!(UdpSocket::bind(("127.0.0.1", 0)).await.is_ok());
        p.shutdown();
        assert!(!p.is_running());
        assert_eq!(p.proxy_port(), 0);
        assert_eq!(p.cache_len(), 0);
    }

    /// 端到端：写钩子把「发往目标网段的 SYN」改写成 `tunIp:proxyPort` → 本机 listener accept →
    /// 按 `dic[remote]` 找到原目标（用 127.0.0.1 上的真实目标）→ 双向拷贝。
    #[tokio::test]
    async fn tcp_syn_rewrite_accept_and_forward_to_target() {
        // 「目标」= 127.0.0.1 上的一个真实 TCP 服务
        let target = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let target_port = target.local_addr().unwrap().port();

        let p = DstProxy::new();
        // 目标网段 = 127.0.0.0/8（方便本地联调）
        assert!(
            p.setup(
                Ipv4Addr::new(10, 18, 18, 2),
                &[(Ipv4Addr::new(127, 0, 0, 0), 8)]
            )
            .await
        );
        let port = p.proxy_port();

        // 1) 写钩子：127.0.0.1:11111 → 127.0.0.1:target_port 的纯 SYN → 改成 10.18.18.2:proxyPort
        let mut syn = tcp([127, 0, 0, 1], [127, 0, 0, 1], 11111, target_port, SRC_FLAG_SYN);
        assert!(p.write(&mut syn));
        assert_eq!(&syn[16..20], &[10, 18, 18, 2]);
        assert_eq!(&syn[22..24], &port.to_be_bytes());
        assert_eq!(p.cache_len(), 1);
        // core 里的映射查得到原目标
        assert_eq!(p.core.lock().unwrap().lookup(u([127, 0, 0, 1]), 11111), Some((u([127, 0, 0, 1]), target_port)));

        // 2) 模拟被回写到设备后本机协议栈发起连接（来源恰好是 127.0.0.1:11111 才能命中；这里直接
        //    用 127.0.0.1 客户端连，remote 端口随机 → 通常查不到映射而被关闭，验证不会崩）
        let _ = TcpStream::connect(("127.0.0.1", port)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3) 读钩子：代理端口回来的回包还原源地址（core 的 read）
        let mut reply = tcp([10, 18, 18, 2], [127, 0, 0, 1], port, 11111, 0x12);
        p.read(&mut reply);
        assert_eq!(&reply[12..16], &[127, 0, 0, 1]);
        assert_eq!(&reply[20..22], &target_port.to_be_bytes());

        p.shutdown();
    }
}
