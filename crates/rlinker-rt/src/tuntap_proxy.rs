//! 虚拟网卡数据面代理（对齐 C# `linker.messenger.tuntap\client\TuntapProxy.cs`）。
//!
//! C# `TuntapProxy : Channel`，`TransactionId => "tuntap"`：**隧道连接上直接跑原始 IP 包**（没有额外分帧）。
//! 出包（本机虚拟网卡读到 IP 包）：
//! - IPv4 广播 / IPv6 多播 → 发给**所有**隧道连接（`SendAll`）；
//! - 否则按「目标 IP → 隧道连接」表（`TuntapCidrConnectionManager`，见 `rlinker_core::tuntap::CidrConnectionTable`）查，
//!   命中就发；未命中返回 `Route::Miss(ip)` 交给上层建通道（C# `ConnectTunnel(ip)`）。
//!
//! 入包：收到的原始 IP 包直接交给 `ip_sink`（上层写设备 / 网对网转发）。
//!
//! 分工：本模块只管「原始 IP 包 ↔ 隧道发送端」的收发与 IP→对端 表；
//! 子网前缀路由（最长前缀匹配）与设备读写仍在 agent 层。

use std::collections::HashMap;
use std::sync::Mutex;

use rlinker_core::tuntap::{CidrConnectionTable, TunPacket};
use tokio::sync::mpsc;

/// 出包路由结果（`input_packet` 的返回值）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// 广播/多播：已发给所有对端（数量）
    Broadcast(usize),
    /// 已按 IP→对端 表发给该对端
    To(String),
    /// 未命中 IP→对端 表（C# 会调 `ConnectTunnel(ip)`）：目标 IP 值
    Miss(u32),
    /// 没有可用的对端隧道（广播时数量为 0，或定向发送时该对端不在线）
    NoPeer,
}

/// 虚拟网卡代理（一个 agent 一个实例）。
pub struct TuntapProxy {
    /// 本端机 ID（日志用）
    pub local_id: String,
    /// 对端机 ID → 隧道发送端（载荷 = 原始 IP 包）
    peers: Mutex<HashMap<String, mpsc::Sender<Vec<u8>>>>,
    /// 目标 IP 值 → 对端机 ID（C# `TuntapCidrConnectionManager`）
    cidr: Mutex<CidrConnectionTable>,
    /// 收到的对端 IP 包 → `(来源对端, 包体)`
    ip_sink: Mutex<Option<mpsc::Sender<(String, Vec<u8>)>>>,
}

impl TuntapProxy {
    pub fn new(local_id: String) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            local_id,
            peers: Mutex::new(HashMap::new()),
            cidr: Mutex::new(CidrConnectionTable::new()),
            ip_sink: Mutex::new(None),
        })
    }

    /// 登记对端的隧道发送端（隧道建好后由宿主调用）。
    pub fn add_peer(&self, peer: &str, tx: mpsc::Sender<Vec<u8>>) {
        self.peers.lock().unwrap().insert(peer.to_string(), tx);
    }

    /// 移除对端（隧道断开）：连同 IP→对端 表里属于该机的条目一起删（C# `Remove(machineId)`）。
    pub fn remove_peer(&self, peer: &str) {
        self.peers.lock().unwrap().remove(peer);
        self.cidr.lock().unwrap().remove_machine(peer);
    }

    pub fn has_peer(&self, peer: &str) -> bool {
        self.peers.lock().unwrap().contains_key(peer)
    }

    /// 当前在线的对端（升序，便于日志/接口输出稳定）。
    pub fn peers(&self) -> Vec<String> {
        let mut v: Vec<String> = self.peers.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    /// 登记「某个 IP 归属哪个对端」（C# `TuntapCidrConnectionManager.Add`）。
    pub fn add_ip(&self, ip: u32, peer: &str) {
        self.cidr.lock().unwrap().add(ip, peer);
    }

    /// IP→对端 表当前条目数（诊断用）。
    pub fn cidr_len(&self) -> usize {
        self.cidr.lock().unwrap().len()
    }

    /// 设置「收到对端 IP 包」的接收端。
    pub fn set_ip_sink(&self, tx: mpsc::Sender<(String, Vec<u8>)>) {
        *self.ip_sink.lock().unwrap() = Some(tx);
    }

    /// 把原始 IP 包发给指定对端（不查表）。返回是否成功入队。
    pub async fn send_to(&self, peer: &str, packet: Vec<u8>) -> bool {
        let tx = self.peers.lock().unwrap().get(peer).cloned();
        match tx {
            Some(tx) => tx.send(packet).await.is_ok(),
            None => false,
        }
    }

    /// 同步投递（`try_send`；通道满或无对端 / 隧道已断 → `false`）—— 给同步回调（如源代理 `SrcSendFn`）用。
    pub fn try_send_to(&self, peer: &str, packet: Vec<u8>) -> bool {
        let tx = self.peers.lock().unwrap().get(peer).cloned();
        match tx {
            Some(tx) => tx.try_send(packet).is_ok(),
            None => false,
        }
    }

    /// C# `TuntapProxy.SendAll`：广播/多播发给所有隧道连接。返回成功入队的数量。
    pub async fn send_all(&self, packet: Vec<u8>) -> usize {
        let txs: Vec<mpsc::Sender<Vec<u8>>> =
            self.peers.lock().unwrap().values().cloned().collect();
        let mut n = 0;
        for tx in txs {
            if tx.send(packet.clone()).await.is_ok() {
                n += 1;
            }
        }
        n
    }

    /// C# `TuntapProxy.InputPacket(LinkerTunDevicPacket)`：
    /// 广播 / IPv6 多播 → `SendAll`；否则按 `dst` 查 IP→对端 表发送。
    pub async fn input_packet(&self, packet: Vec<u8>) -> Route {
        let Some(p) = TunPacket::unpack(&packet, 0) else {
            log::debug!("tuntap 出包太短（{} 字节），丢弃", packet.len());
            return Route::NoPeer;
        };
        if p.ipv4_broadcast() || p.ipv6_multicast() {
            let n = self.send_all(packet).await;
            if n == 0 {
                log::debug!("tuntap 广播包没有在线对端，丢弃（{} 字节）", p.length);
                return Route::NoPeer;
            }
            return Route::Broadcast(n);
        }
        let dst = p.dst_value();
        let peer = self.cidr.lock().unwrap().try_get(dst).map(|s| s.to_string());
        match peer {
            Some(peer) => {
                if self.send_to(&peer, packet).await {
                    Route::To(peer)
                } else {
                    log::warn!("tuntap 发往 {peer} 失败：该对端隧道不可用（dst={dst:#010x}）");
                    Route::NoPeer
                }
            }
            None => Route::Miss(dst),
        }
    }

    /// 收到对端发来的原始 IP 包：交给 `ip_sink`。返回是否投递成功。
    pub async fn handle_incoming(&self, peer: &str, packet: Vec<u8>) -> bool {
        let sink = self.ip_sink.lock().unwrap().clone();
        match sink {
            Some(tx) => tx.send((peer.to_string(), packet)).await.is_ok(),
            None => {
                log::debug!(
                    "tuntap 收到 {peer} 的 {} 字节 IP 包，但没有登记接收端，丢弃",
                    packet.len()
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20 + payload.len()];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(payload);
        p
    }

    #[tokio::test]
    async fn tuntap_raw_ip_roundtrip_by_cidr_table() {
        let a = TuntapProxy::new("A".to_string());
        let b = TuntapProxy::new("B".to_string());

        // A 侧：登记「10.0.0.2 属于 B」+ 到 B 的发送端
        let (b_tx, mut b_rx) = mpsc::channel::<Vec<u8>>(16);
        a.add_peer("B", b_tx);
        a.add_ip(0x0a00_0002, "B");
        assert_eq!(a.cidr_len(), 1);

        // B 侧：收到的包投递到 ip_sink
        let (sink_tx, mut sink_rx) = mpsc::channel::<(String, Vec<u8>)>(16);
        b.set_ip_sink(sink_tx);

        let pkt = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 253, b"ping-tuntap");
        assert_eq!(
            a.input_packet(pkt.clone()).await,
            Route::To("B".to_string())
        );
        let got = tokio::time::timeout(Duration::from_secs(2), b_rx.recv())
            .await
            .expect("应收到原始 IP 包")
            .unwrap();
        assert_eq!(got, pkt);
        assert!(b.handle_incoming("A", got).await);
        let (from, p) = tokio::time::timeout(Duration::from_secs(2), sink_rx.recv())
            .await
            .expect("ip_sink 应收到包")
            .unwrap();
        assert_eq!(from, "A");
        assert_eq!(p, pkt);
    }

    #[tokio::test]
    async fn tuntap_broadcast_goes_to_all_and_miss_reported() {
        let a = TuntapProxy::new("A".to_string());
        let hits = Arc::new(AtomicUsize::new(0));
        for peer in ["B", "C"] {
            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
            a.add_peer(peer, tx);
            let hits = hits.clone();
            tokio::spawn(async move {
                while rx.recv().await.is_some() {
                    hits.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // 广播包 → 两个对端都收到
        let b = ipv4([10, 0, 0, 1], [10, 0, 0, 255], 17, b"bc");
        assert_eq!(a.input_packet(b).await, Route::Broadcast(2));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        // 多播（224.0.0.251）同样当广播处理
        let m = ipv4([10, 0, 0, 1], [224, 0, 0, 251], 17, b"mdns");
        assert_eq!(a.input_packet(m).await, Route::Broadcast(2));

        // 未知目标：返回 Miss（C# 会去 ConnectTunnel）
        let u = ipv4([10, 0, 0, 1], [10, 0, 0, 9], 6, b"");
        assert_eq!(a.input_packet(u).await, Route::Miss(0x0a00_0009));

        // 对端下线后：IP→对端 表里该机条目一并清掉
        a.add_ip(0x0a00_0009, "C");
        assert_eq!(a.cidr_len(), 1);
        a.remove_peer("C");
        assert_eq!(a.cidr_len(), 0);
        assert!(!a.has_peer("C"));
        assert_eq!(a.peers(), vec!["B".to_string()]);
    }
}
