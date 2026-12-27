//! 网段映射（对齐 C# `linker.nat\LinkerDstMapping.cs`）。
//!
//! 语义（照抄 C# 注释）：**写入网卡前**用 `to_real_dst` 把「假 IP 网段」换成「真实 IP 网段」
//! （并记 NAT 表 `real → fake`）；**从网卡读出来后**用 `to_fake_dst` 把源地址换回假 IP，回复才对得上。
//!
//! 对应 C# 的钩子：`linker.tun\hook\LinkerTunPacketHookLanMap.cs`（Read = `ToFakeDst`、Write = `ToRealDst`，
//! `ReadLevel = Highest`、`WriteLevel = Lowest`）。

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::tuntap::{is_cast, to_prefix_value, to_value};

/// C# `LinkerDstMapping.DstMapInfo`（`FakeIP` = 假 IP、`RealIP` = 真实 IP、`PrefixLength` = 前缀）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DstMapInfo {
    pub fake_ip: Ipv4Addr,
    pub real_ip: Ipv4Addr,
    pub prefix_length: u8,
}

/// C# `TuntapAdapter.SetMaps()`：从 `TuntapLanInfo` 里挑出「有 IP、有 MapIP、非 Any、未禁用」的项，
/// 组成 `DstMapInfo { FakeIP = IP, RealIP = MapIP, PrefixLength = MapPrefixLength }`。
pub fn dst_maps_from_lans(lans: &[crate::tuntap_signal::LanInfo]) -> Vec<DstMapInfo> {
    let mut out = Vec::new();
    for c in lans {
        if c.disabled {
            continue;
        }
        let (Some(ip), Some(map_ip)) = (c.ip, c.map_ip) else {
            continue;
        };
        if ip == [0, 0, 0, 0] || map_ip == [0, 0, 0, 0] {
            continue;
        }
        out.push(DstMapInfo {
            fake_ip: Ipv4Addr::from(ip),
            real_ip: Ipv4Addr::from(map_ip),
            prefix_length: c.map_prefix_length,
        });
    }
    out
}

/// C# `LinkerDstMapping`：假网段 ↔ 真网段的地址映射 + `real → fake` 的 NAT 表。
#[derive(Debug, Default)]
pub struct LinkerDstMapping {
    /// 假网段（`fake & mask`）→ 真网段（`real & mask`）
    map: HashMap<u32, u32>,
    /// 每个映射项的前缀掩码（按 `set_dsts` 的输入顺序，命中即 break —— C# 同样按顺序试）
    masks: Vec<u32>,
    /// `real dst → fake dst`（回程 `to_fake_dst` 查）
    nat: HashMap<u32, u32>,
    nat_count: usize,
}

impl LinkerDstMapping {
    pub fn new() -> Self {
        Self::default()
    }

    /// C# `SetDsts`：空数组 = 清空（映射表、掩码、NAT 表、计数）。
    pub fn set_dsts(&mut self, maps: &[DstMapInfo]) {
        self.map.clear();
        self.masks.clear();
        if maps.is_empty() {
            self.nat.clear();
            self.nat_count = 0;
            return;
        }
        for m in maps {
            let mask = to_prefix_value(m.prefix_length);
            let fake_net = to_value(&m.fake_ip.octets()) & mask;
            let real_net = to_value(&m.real_ip.octets()) & mask;
            self.map.insert(fake_net, real_net);
            self.masks.push(mask);
        }
    }

    /// C# `masks.Length == 0 || mapDic.Count == 0`。
    pub fn is_empty(&self) -> bool {
        self.masks.is_empty() || self.map.is_empty()
    }

    /// 当前 NAT 表里的更新次数（C# `natCount`；诊断用）。
    pub fn nat_count(&self) -> usize {
        self.nat_count
    }

    /// C# `GetRealDst(fakeIP)`：假 IP → 真 IP（查不到返回原值）。
    pub fn get_real_dst(&self, fake_ip: Ipv4Addr) -> Ipv4Addr {
        if self.is_empty() {
            return fake_ip;
        }
        let fake = to_value(&fake_ip.octets());
        for mask in &self.masks {
            if let Some(real_net) = self.map.get(&(fake & mask)) {
                let real = real_net | (fake & !mask);
                return Ipv4Addr::from(real);
            }
        }
        fake_ip
    }

    /// C# `ToFakeDst(buffer)`：从网卡读出的包，源地址命中 NAT 表 → 换回假 IP（只处理 IPv4）。
    pub fn to_fake_dst(&mut self, packet: &mut [u8]) {
        if self.nat_count == 0 || packet.len() < 20 {
            return;
        }
        if (packet[0] >> 4) & 0x0f != 4 {
            return;
        }
        let src = [packet[12], packet[13], packet[14], packet[15]];
        if let Some(fake) = self.nat.get(&to_value(&src)) {
            packet[12..16].copy_from_slice(&fake.to_be_bytes());
        }
    }

    /// C# `ToRealDst(buffer)`：写网卡前的包，目的地址命中假网段 → 换成真 IP 并记 NAT 表。
    /// 广播/多播目的地址不改（C# `packet.DstAddrSpan.IsCast()` 直接 return）。
    pub fn to_real_dst(&mut self, packet: &mut [u8]) {
        if self.is_empty() || packet.len() < 20 {
            return;
        }
        if (packet[0] >> 4) & 0x0f != 4 {
            return;
        }
        let dst = [packet[16], packet[17], packet[18], packet[19]];
        if is_cast(&dst) {
            return;
        }
        let fake_dst = to_value(&dst);
        for spec in 0..self.masks.len() {
            let mask = self.masks[spec];
            if let Some(real_net) = self.map.get(&(fake_dst & mask)) {
                let real_dst = real_net | (fake_dst & !mask);
                if real_dst != fake_dst {
                    packet[16..20].copy_from_slice(&real_dst.to_be_bytes());
                    if self.nat.get(&real_dst) != Some(&fake_dst) {
                        self.nat.insert(real_dst, fake_dst);
                        self.nat_count += 1;
                    }
                }
                break;
            }
        }
    }
}

// ==================== LinkerDstProxy（C# `linker.nat\LinkerDstProxy.cs` 的包级逻辑） ====================

/// C# `LinkerDstProxy.DstCacheInfo`（源端口 → 原目标）。
#[derive(Clone, Copy, Debug, Default)]
struct DstCacheInfo {
    last_time: u64,
    ip: u32,
    port: u16,
    fin: bool,
}

/// C# `LinkerDstProxy.IcmpState`（ICMP 探活状态）。
#[derive(Clone, Copy, Debug, Default)]
struct IcmpState {
    last_time: u64,
    times: u32,
    reachable: bool,
}

/// C# `LinkerDstProxy.DstProxyPacket`：按固定偏移读写 IPv4 包的字段（照抄 C# 的偏移，含 ICMP 的 `IcmpId`
/// 读的是 IP 头 offset 4..8 这个大端 u32，而不是 ICMP 头）。
struct DstProxyPacket<'a> {
    buf: &'a mut [u8],
}

impl<'a> DstProxyPacket<'a> {
    fn version(&self) -> u8 {
        (self.buf[0] >> 4) & 0x0f
    }
    fn protocol(&self) -> u8 {
        self.buf[9]
    }
    fn ihl(&self) -> usize {
        ((self.buf[0] & 0x0f) as usize) * 4
    }
    fn src_addr(&self) -> u32 {
        to_value(&[self.buf[12], self.buf[13], self.buf[14], self.buf[15]])
    }
    fn dst_addr(&self) -> u32 {
        to_value(&[self.buf[16], self.buf[17], self.buf[18], self.buf[19]])
    }
    fn dst_addr_bytes(&self) -> [u8; 4] {
        [self.buf[16], self.buf[17], self.buf[18], self.buf[19]]
    }
    fn set_src_addr(&mut self, v: u32) {
        self.buf[12..16].copy_from_slice(&v.to_be_bytes());
    }
    fn set_dst_addr(&mut self, v: u32) {
        self.buf[16..20].copy_from_slice(&v.to_be_bytes());
    }
    fn src_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p], self.buf[p + 1]])
    }
    fn set_src_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p..p + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn dst_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p + 2], self.buf[p + 3]])
    }
    fn set_dst_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p + 2..p + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn tcp_flag(&self) -> u8 {
        self.buf[self.ihl() + 13]
    }
    fn tcp_flag_fin(&self) -> bool {
        self.tcp_flag() & 0b000001 != 0
    }
    fn tcp_flag_rst(&self) -> bool {
        self.tcp_flag() & 0b000100 != 0
    }
    fn is_only_syn(&self) -> bool {
        self.tcp_flag() == 0b00000010
    }
    fn icmp_type(&self) -> u8 {
        self.buf[self.ihl()]
    }
    /// C# `IcmpId`：`ReverseEndianness(*(uint*)(ptr + 4))`（IP 头的 Identification+Flags 4 字节，照抄）。
    fn icmp_id(&self) -> u32 {
        to_value(&[self.buf[4], self.buf[5], self.buf[6], self.buf[7]])
    }
}

/// C# `LinkerDstProxy`（DNAT 式目标代理）的**包级逻辑**：
/// 写网卡前把「发往 LAN 网段的 TCP/UDP/ICMP」目的地址改成 `tunIp[:proxyPort]`（且 TCP 只在纯 SYN 时建映射、
/// UDP 每次都建、ICMP 先探活再放行），从网卡读出的回包再把源地址还原成原来的目标。
///
/// 与 C# 的分工：C# 在本类里同时做了 socket 监听（TCP/UDP 代理端）与系统 `Ping`；这里只保留**纯逻辑**
/// （`setup`/`shutdown`/`read`/`write`/`clear_expired`），探活由调用方传入 `ping` 闭包（rt 侧用 `rt::icmp` 实现），
/// socket 层留给后续步骤。
#[derive(Debug, Default)]
pub struct LinkerDstProxy {
    running: bool,
    proxy_port: u16,
    tun_ip: u32,
    /// 目标网段区间 `(network, broadcast)`
    lans: Vec<(u32, u32)>,
    /// 源（IP, 端口 或 ICMP id）→ 原目标
    dic: HashMap<(u32, u32), DstCacheInfo>,
    /// 目的 IP → ICMP 探活状态
    icmp_map: HashMap<u32, IcmpState>,
}

impl LinkerDstProxy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    /// C# `Setup(dstAddr, dsts, ref error)`：空列表 → 清 LAN 表并停下（返回 `false`）；
    /// 否则记 `tunIp`/`proxyPort` 与目标网段区间（`ToNetworkValue`..`ToBroadcastValue`）→ 运行。
    pub fn setup(&mut self, tun_ip: Ipv4Addr, proxy_port: u16, dsts: &[(Ipv4Addr, u8)]) -> bool {
        self.shutdown();
        if dsts.is_empty() {
            self.lans.clear();
            self.dic.clear();
            return false;
        }
        self.lans = dsts
            .iter()
            .map(|(ip, prefix)| {
                let mask = to_prefix_value(*prefix);
                let v = to_value(&ip.octets());
                (v & mask, v | !mask)
            })
            .collect();
        self.tun_ip = to_value(&tun_ip.octets());
        self.proxy_port = proxy_port;
        self.running = true;
        true
    }

    /// C# `Shutdown()`：停、清缓存（C# 还负责关 socket 与 `udpMap`）。
    pub fn shutdown(&mut self) {
        self.running = false;
        self.dic.clear();
        self.icmp_map.clear();
    }

    /// 当前映射表条目数（诊断用）。
    pub fn cache_len(&self) -> usize {
        self.dic.len()
    }

    /// C# `dic.TryGetValue(new SrcKey(srcIp, port))`：查映射的**原目标** `(cache.ip, cache.port)`。
    /// 供 rt 层 TCP accept / UDP 收包后按来源 `(ip, port)` 找到要拨的地址。
    pub fn lookup(&self, src_ip: u32, port: u16) -> Option<(u32, u16)> {
        self.dic
            .get(&(src_ip, port as u32))
            .map(|c| (c.ip, c.port))
    }

    /// C# `cache.LastTime = Environment.TickCount64`（rt 层 UDP 收包时刷新）。
    pub fn touch(&mut self, src_ip: u32, port: u16, now_ms: u64) {
        if let Some(c) = self.dic.get_mut(&(src_ip, port as u32)) {
            c.last_time = now_ms;
        }
    }

    /// C# `Read(packet)`：从网卡读出的**回包**，把源地址（以及 TCP/UDP 的源端口）还原成映射里记的原目标。
    pub fn read(&mut self, packet: &mut [u8], now_ms: u64) {
        if !self.running || packet.len() < 20 {
            return;
        }
        {
            let p = DstProxyPacket { buf: packet };
            if p.version() != 4 {
                return;
            }
            // C# `if (p.Version != 4 || p.SrcPort != proxyPort) return;`（先看是不是代理端口的包）
            let ihl = p.ihl();
            if ihl < 20 || p.buf.len() < ihl + 4 {
                return;
            }
            if p.src_port() != self.proxy_port {
                return;
            }
            let proto = p.protocol();
            if proto == 6 || proto == 17 {
                // C# `dic.TryGetValue(new SrcKey(p.DstAddr, p.DstPort), ...)`
                let key = (p.dst_addr(), p.dst_port() as u32);
                let tcp_fin_or_rst = proto == 6 && (p.tcp_flag_fin() || p.tcp_flag_rst());
                if let Some(cache) = self.dic.get_mut(&key) {
                    cache.last_time = now_ms;
                    let ip = cache.ip;
                    let port = cache.port;
                    if tcp_fin_or_rst {
                        cache.fin = true;
                    }
                    let mut p = DstProxyPacket { buf: packet };
                    p.set_src_addr(ip);
                    p.set_src_port(port);
                }
            } else if proto == 1 && p.icmp_type() == 0 {
                let key = (p.dst_addr(), p.icmp_id());
                if let Some(cache) = self.dic.get_mut(&key) {
                    cache.last_time = now_ms;
                    let ip = cache.ip;
                    let mut p = DstProxyPacket { buf: packet };
                    p.set_src_addr(ip);
                }
            }
        }
    }

    /// C# `Write(packet)`：返回 `true` = 放行（必要时已改写目的地址为 `tunIp[:proxyPort]`）；
    /// 返回 `false` = **丢**（只有 ICMP 探活不通时才会）。
    pub fn write<F: FnMut(Ipv4Addr) -> bool>(
        &mut self,
        packet: &mut [u8],
        now_ms: u64,
        ping: &mut F,
    ) -> bool {
        if !self.running || packet.len() < 20 {
            return true;
        }
        let dst_bytes;
        let proto;
        let (dst_addr, src_addr, src_port, dst_port, ihl);
        {
            let p = DstProxyPacket { buf: packet };
            if p.version() != 4 {
                return true;
            }
            dst_bytes = p.dst_addr_bytes();
            dst_addr = p.dst_addr();
            if dst_addr == self.tun_ip || is_cast(&dst_bytes) {
                return true;
            }
            if !self
                .lans
                .iter()
                .any(|(min, max)| dst_addr >= *min && dst_addr <= *max)
            {
                return true;
            }
            ihl = p.ihl();
            if ihl < 20 || packet.len() < ihl + 4 {
                return true;
            }
            let p = DstProxyPacket { buf: packet };
            proto = p.protocol();
            src_addr = p.src_addr();
            src_port = p.src_port();
            dst_port = p.dst_port();
        }
        match proto {
            6 => {
                // C# `WriteTcp`
                let key = (src_addr, src_port as u32);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr || c.port != dst_port,
                    None => true,
                };
                if need_new {
                    let p = DstProxyPacket { buf: packet };
                    // 仅纯 SYN 包建立映射
                    if !p.is_only_syn() {
                        return true;
                    }
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: dst_port,
                            fin: false,
                        },
                    );
                }
                let fin_or_rst = {
                    let p = DstProxyPacket { buf: packet };
                    p.tcp_flag_fin() || p.tcp_flag_rst()
                };
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                    if fin_or_rst {
                        c.fin = true;
                    }
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_port(self.proxy_port);
                p.set_dst_addr(self.tun_ip);
                true
            }
            17 => {
                // C# `WriteUdp`：UDP 每次都建映射（`Fin = true`）
                let key = (src_addr, src_port as u32);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr || c.port != dst_port,
                    None => true,
                };
                if need_new {
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: dst_port,
                            fin: true,
                        },
                    );
                }
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_port(self.proxy_port);
                p.set_dst_addr(self.tun_ip);
                true
            }
            1 => {
                // C# `WriteIcmp`：只有 echo request（type 8）处理，先探活，通不了就丢
                let (icmp_type, icmp_id) = {
                    let p = DstProxyPacket { buf: packet };
                    (p.icmp_type(), p.icmp_id())
                };
                if icmp_type != 8 {
                    return true;
                }
                let need_ping = match self.icmp_map.get(&dst_addr) {
                    None => true,
                    Some(st) => st.times > 5 || now_ms.saturating_sub(st.last_time) > 15_000,
                };
                if need_ping {
                    let ok = ping(Ipv4Addr::from(dst_addr));
                    let st = self.icmp_map.entry(dst_addr).or_default();
                    st.reachable = ok;
                    st.times = 0;
                }
                if let Some(st) = self.icmp_map.get_mut(&dst_addr) {
                    st.times += 1;
                    st.last_time = now_ms;
                    if !st.reachable {
                        return false; // C# `if (state.Status != IPStatus.Success) return false`
                    }
                }
                let key = (src_addr, icmp_id);
                let need_new = match self.dic.get(&key) {
                    Some(c) => c.ip != dst_addr,
                    None => true,
                };
                if need_new {
                    self.dic.insert(
                        key,
                        DstCacheInfo {
                            last_time: now_ms,
                            ip: dst_addr,
                            port: 0,
                            fin: true,
                        },
                    );
                }
                if let Some(c) = self.dic.get_mut(&key) {
                    c.last_time = now_ms;
                }
                let mut p = DstProxyPacket { buf: packet };
                p.set_dst_addr(self.tun_ip);
                true
            }
            _ => true,
        }
    }

    /// C# `ClearTask`（30s 一轮）：`dic` 里 `Fin && 超过 TimeOut(60s)` 的删掉；`icmpMap` 里 30s 未更新的删掉。
    pub fn clear_expired(&mut self, now_ms: u64) {
        const TIME_OUT: u64 = 60 * 1000;
        self.dic
            .retain(|_, c| !(c.fin && now_ms.saturating_sub(c.last_time) > TIME_OUT));
        self.icmp_map
            .retain(|_, s| now_ms.saturating_sub(s.last_time) <= 30 * 1000);
    }
}

// ==================== LinkerSrcProxy（C# `linker.nat\LinkerSrcProxy.cs` 的包级逻辑） ====================

/// C# `LinkerSrcProxyFlags`。
pub const SRC_FLAG_FIN: u8 = 0b0000_0001;
pub const SRC_FLAG_SYN: u8 = 0b0000_0010;
pub const SRC_FLAG_RST: u8 = 0b0000_0100;
pub const SRC_FLAG_PSH: u8 = 0b0000_1000;
pub const SRC_FLAG_ACK: u8 = 0b0001_0000;
pub const SRC_FLAG_URG: u8 = 0b0010_0000;
/// C# `LinkerSrcProxyFlags.SynAck` = `Syn | Ack`
pub const SRC_FLAG_SYN_ACK: u8 = SRC_FLAG_SYN | SRC_FLAG_ACK;

/// C# `LinkerSrcProxy.NatKey`：**相等判断是对称的**（`(src,dst)` 与 `(dst,src)` 算同一个 key），
/// Hash 也是四个字段异或（同样对称）—— 照抄 C# `NatKeyComparer`。
#[derive(Clone, Copy, Debug, Default)]
pub struct SrcNatKey {
    pub src_ip: u32,
    pub src_port: u16,
    pub dst_ip: u32,
    pub dst_port: u16,
}

impl SrcNatKey {
    /// 源/目的互换后的 key（C# 比较器的第二个条件）
    pub fn swapped(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

impl PartialEq for SrcNatKey {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (
            (self.src_ip, self.src_port, self.dst_ip, self.dst_port),
            (other.src_ip, other.src_port, other.dst_ip, other.dst_port),
        );
        a == b || (self.dst_ip, self.dst_port, self.src_ip, self.src_port) == b
    }
}
impl Eq for SrcNatKey {}
impl std::hash::Hash for SrcNatKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // C# `(int)obj.SrcIp ^ obj.SrcPort ^ (int)obj.DstIp ^ obj.DstPort`
        let x: u32 = self.src_ip ^ (self.src_port as u32) ^ self.dst_ip ^ (self.dst_port as u32);
        x.hash(state);
    }
}

/// C# `LinkerSrcProxy.SrcCacheInfo`（一条源代理映射）。
///
/// C# 里同一个对象挂在**两个字典 key** 下（`(srcIp, srcPort)` 与 `(srcIp, newPort)`）；这里用同一结构体
/// 放在 `Vec` 里、查表时按两个端口匹配，语义等价（`Fin`/`LastTime` 改动对两个 key 同时可见）。
#[derive(Clone, Copy, Debug, Default)]
pub struct SrcCacheInfo {
    pub last_time: u64,
    pub dst_addr: u32,
    pub dst_port: u16,
    pub src_port: u16,
    pub new_port: u16,
    pub fin: bool,
    pub hash_code: i32,
    /// 源 IP（C# 在字典 key 上；这里放进结构体便于查表）
    pub src_ip: u32,
}

/// C# `LinkerSrcProxy.ConnectionState` 的**纯状态**部分（socket / `Pipe` 留在 rt 层）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrcConnState {
    pub hash_code: i32,
    /// C# `ReadPacket` 的地址端口（要回给对端的读包头）
    pub read_src_addr: u32,
    pub read_dst_addr: u32,
    pub read_src_port: u16,
    pub read_dst_port: u16,
    /// C# `ReadPacket.Flags`
    pub flags: u8,
    /// C# `Sending`（默认 `true`；`HandlePsh` 里 `= window > 0`）
    pub sending: bool,
    /// C# `Receiving`（默认 `true`；`SendWindow` 里 `= window > 0`）
    pub receiving: bool,
    /// C# `Received`（累计未发出字节）
    pub received: i64,
    /// C# `Tcs` 是否已 `SetResult`（`HandleSynAck` 置位）
    pub acked: bool,
}

impl SrcConnState {
    /// C# `AddReceived(value)`（`Interlocked.Add`，这里单线程直接加）
    pub fn add_received(&mut self, value: i64) {
        self.received += value;
    }
    /// C# `NeedPause`：`Received > 512 * 1024 && Receiving`
    pub fn need_pause(&self) -> bool {
        self.received > 512 * 1024 && self.receiving
    }
    /// C# `NeedResume`：`Received < 128 * 1024 && Receiving == false`
    pub fn need_resume(&self) -> bool {
        self.received < 128 * 1024 && !self.receiving
    }
}

/// `write` 交给 rt 层的 **socket 动作**（C# 同名方法里直接 `await` 的部分）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrcWriteAction {
    /// 无动作（标志没命中任何 `Handle*`，或 `HandleSyn` 判定不支持代理）
    None,
    /// C# `HandleSyn`：rt 层拨号到 `(key.dst_ip, key.dst_port)`（5s 超时），成功后把 `syn_ack` 读包发回对端
    Dial {
        key: SrcNatKey,
        hash_code: i32,
        syn_ack: SrcConnState,
    },
    /// C# `HandlePsh`：把 `packet[40..]` 写入连接（`payload_len` 字节）；`need_pause` → rt 层回 `window = 0`
    Data {
        key: SrcNatKey,
        window: u16,
        payload_len: usize,
        need_pause: bool,
    },
    /// C# `HandleSynAck`：`Tcs.SetResult()`
    Acked { key: SrcNatKey },
    /// C# `HandleRst`：连接已被摘除
    Reset { key: SrcNatKey },
}

/// `SrcProxyPacket`（C# `LinkerSrcProxy` 内的只读视图，固定偏移）。
struct SrcProxyPacketView<'a> {
    buf: &'a [u8],
}

impl<'a> SrcProxyPacketView<'a> {
    fn protocol(&self) -> u8 {
        self.buf[9]
    }
    fn ihl(&self) -> usize {
        ((self.buf[0] & 0x0f) as usize) * 4
    }
    fn src_addr(&self) -> u32 {
        u32::from_be_bytes([self.buf[12], self.buf[13], self.buf[14], self.buf[15]])
    }
    fn dst_addr(&self) -> u32 {
        u32::from_be_bytes([self.buf[16], self.buf[17], self.buf[18], self.buf[19]])
    }
    fn src_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p], self.buf[p + 1]])
    }
    fn dst_port(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p + 2], self.buf[p + 3]])
    }
    fn seq(&self) -> u32 {
        let p = self.ihl();
        u32::from_be_bytes([
            self.buf[p + 4],
            self.buf[p + 5],
            self.buf[p + 6],
            self.buf[p + 7],
        ])
    }
    fn cq(&self) -> u32 {
        let p = self.ihl();
        u32::from_be_bytes([
            self.buf[p + 8],
            self.buf[p + 9],
            self.buf[p + 10],
            self.buf[p + 11],
        ])
    }
    fn flag(&self) -> u8 {
        self.buf[self.ihl() + 13]
    }
    fn window_size(&self) -> u16 {
        let p = self.ihl();
        u16::from_be_bytes([self.buf[p + 14], self.buf[p + 15]])
    }
    fn nat_key(&self) -> SrcNatKey {
        SrcNatKey {
            src_ip: self.src_addr(),
            src_port: self.src_port(),
            dst_ip: self.dst_addr(),
            dst_port: self.dst_port(),
        }
    }
}

/// `SrcProxyPacket` 的写访问（`Read` 里改写地址端口用）。
struct SrcProxyPacketMut<'a> {
    buf: &'a mut [u8],
}

impl<'a> SrcProxyPacketMut<'a> {
    fn ihl(&self) -> usize {
        ((self.buf[0] & 0x0f) as usize) * 4
    }
    fn set_src_addr(&mut self, v: u32) {
        self.buf[12..16].copy_from_slice(&v.to_be_bytes());
    }
    fn set_dst_addr(&mut self, v: u32) {
        self.buf[16..20].copy_from_slice(&v.to_be_bytes());
    }
    fn set_src_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p..p + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn set_dst_port(&mut self, v: u16) {
        let p = self.ihl();
        self.buf[p + 2..p + 4].copy_from_slice(&v.to_be_bytes());
    }
}

/// C# `LinkerSrcProxy`（「TUN 虚拟网卡自转发：TCP/IP 三层转四层代理」）的**包级逻辑**。
///
/// 语义：本机（`tunIp`）发出的 TCP 连接不是直接走隧道，而是被改写成
/// `proxySrc:newPort → tunIp:proxyPort`（`proxyPort` = 本机起的 TCP 监听端口，`proxySrc` = 网段网络号），
/// 由本机代理进程把它「接到本地 socket → 再按 44 字节读包头送回对端」；从代理端口回来的包再还原成
/// `原对端:原端口 → tunIp:原源端口`。
///
/// 与 C# 的分工（同第 143 步 `LinkerDstProxy`）：C# 在本类里同时做 `listenSocketTcp` 监听 / `AcceptAsync`、
/// `HandleSyn` 拨号、`Sender`/`Rcver` 双向管道；这里只保留**纯逻辑**：
/// `setup`（端口由调用方给，rt 侧负责 bind/listen）、`shutdown`、`read`、`write`（返回 `SrcWriteAction`
/// 让 rt 层做 socket 动作）、`clear_expired`、以及 `find_src_cache`/`add_accepted_connection` 两个
/// 供 rt 侧 `AcceptAsync`/`ConnectAsync` 使用的登记接口。
#[derive(Debug, Default)]
pub struct LinkerSrcProxy {
    running: bool,
    /// C# `proxyPort`
    proxy_port: u16,
    /// C# `tunIp`
    tun_ip: u32,
    /// C# `proxySrc` = `ToNetworkValue(srcAddr, prefixLength)`
    proxy_src: u32,
    /// C# `srcMap`（同一条目按 `(srcIp, srcPort)` 与 `(srcIp, newPort)` 两个 key 可查）
    src_map: Vec<SrcCacheInfo>,
    /// C# `connections`
    connections: HashMap<SrcNatKey, SrcConnState>,
}

impl LinkerSrcProxy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    pub fn src_cache_len(&self) -> usize {
        self.src_map.len()
    }

    pub fn connection_len(&self) -> usize {
        self.connections.len()
    }

    /// C# `Setup(srcAddr, prefixLength, callback, ref error)`：先 `Shutdown()`，再记
    /// `proxySrc = ToNetworkValue(srcAddr, prefixLength)` / `tunIp = ToValue(srcAddr)` / `proxyPort`
    /// （C# 里 `proxyPort` 来自新 bind 的监听 socket，这里由调用方传入）。
    pub fn setup(&mut self, src_addr: Ipv4Addr, prefix_len: u8, proxy_port: u16) -> bool {
        self.shutdown();
        let mask = to_prefix_value(prefix_len);
        let v = to_value(&src_addr.octets());
        self.proxy_src = v & mask;
        self.tun_ip = v;
        self.proxy_port = proxy_port;
        self.running = true;
        true
    }

    /// C# `Shutdown()`：停 + 清 `srcMap` / `connections`（C# 还负责关监听 socket 与各连接 socket）。
    pub fn shutdown(&mut self) {
        self.running = false;
        self.src_map.clear();
        self.connections.clear();
    }

    /// 查 `srcMap`：命中 `(src_ip, src_port)` 或 `(src_ip, new_port)` 的条目下标。
    fn find_cache_idx(&self, src_ip: u32, port: u16) -> Option<usize> {
        self.src_map
            .iter()
            .position(|c| c.src_ip == src_ip && (c.src_port == port || c.new_port == port))
    }

    /// C# `AcceptAsync` 里的 `srcMap.TryGetValue(new SrcKey(ToValue(local.Address), remote.Port))`。
    ///
    /// ★ 照抄 C# 的坑：`srcMap` 的 key 用的是**改写前**的 `SrcAddr`（`tunIp`），而 accept 出来的
    /// `local.Address` 是**改写后**的 `proxySrc`（`prefixLength < 32` 时二者不同）→ 查不到，C# 会直接关连接。
    pub fn find_src_cache(&self, local_ip: u32, remote_port: u16) -> Option<SrcCacheInfo> {
        self.find_cache_idx(local_ip, remote_port)
            .map(|i| self.src_map[i])
    }

    /// C# `ConnectAsync` 的连接登记：`key = (tunIp, cache.SrcPort, cache.DstAddr, cache.DstPort)`，
    /// 读包头 `SrcAddr = tunIp` / `DstAddr = cache.DstAddr` / `SrcPort = cache.SrcPort` / `DstPort = cache.DstPort`、
    /// `Flags = Syn`。rt 侧随后发这个 Syn 读包并等 15s 的 `SynAck`（`acked`）。
    pub fn add_accepted_connection(&mut self, cache: &SrcCacheInfo) -> SrcNatKey {
        let key = SrcNatKey {
            src_ip: self.tun_ip,
            src_port: cache.src_port,
            dst_ip: cache.dst_addr,
            dst_port: cache.dst_port,
        };
        let st = SrcConnState {
            hash_code: cache.hash_code,
            read_src_addr: self.tun_ip,
            read_dst_addr: cache.dst_addr,
            read_src_port: cache.src_port,
            read_dst_port: cache.dst_port,
            flags: SRC_FLAG_SYN,
            sending: true,
            receiving: true,
            received: 0,
            acked: false,
        };
        self.connections.insert(key, st);
        key
    }

    pub fn connection(&self, key: &SrcNatKey) -> Option<&SrcConnState> {
        self.connections.get(key)
    }

    pub fn connection_mut(&mut self, key: &SrcNatKey) -> Option<&mut SrcConnState> {
        self.connections.get_mut(key)
    }

    /// C# `Read(packet)`：**读网卡**时调用。返回 `true` = 不处理（C# 注释「往下走」）；`false` = 已改写。
    ///
    /// - 只处理「协议 = TCP 且 `SrcAddr == tunIp`」，否则返回 `true`。
    /// - `SrcPort == proxyPort`（从代理端口回来的）：按 `(SrcAddr, DstPort=newPort)` 查 `srcMap` 命中 →
    ///   改写成 `cache.DstAddr:cache.DstPort → SrcAddr(=tunIp):cache.SrcPort`。
    /// - 其它（从访问端来的）：按 `(SrcAddr, SrcPort)` 查；查不到且**不是纯 SYN** → 返回 `true`；
    ///   纯 SYN 时调 `hash_code(DstAddr)`，为 0（对端不支持 SRC 代理）→ 返回 `true`；否则建映射
    ///   （`new_port()` 提供随机新端口，对应 C# `NetworkHelper.ApplyNewPort()`）→ 改写成
    ///   `proxySrc:newPort → SrcAddr(=tunIp):proxyPort`。
    /// - `FIN`/`RST` 的包会给映射打 `fin = true` 并刷新 `last_time`。
    pub fn read<F: FnMut(u32) -> i32>(
        &mut self,
        packet: &mut [u8],
        now_ms: u64,
        new_port: &mut dyn FnMut() -> u16,
        hash_code: &mut F,
    ) -> bool {
        if !self.running || packet.len() < 20 {
            return true;
        }
        let (protocol, src_addr, ihl) = {
            let p = SrcProxyPacketView { buf: packet };
            (p.protocol(), p.src_addr(), p.ihl())
        };
        if protocol != 6 || src_addr != self.tun_ip {
            return true; // 往下走
        }
        if ihl < 20 || packet.len() < ihl + 4 {
            return true;
        }
        let (src_port, dst_port, flag, dst_addr) = {
            let p = SrcProxyPacketView { buf: packet };
            (p.src_port(), p.dst_port(), p.flag(), p.dst_addr())
        };
        let fin_or_rst = flag & (SRC_FLAG_FIN | SRC_FLAG_RST) != 0;

        if src_port == self.proxy_port {
            // 从代理端口回来的
            if let Some(idx) = self.find_cache_idx(src_addr, dst_port) {
                if fin_or_rst {
                    self.src_map[idx].fin = true;
                }
                self.src_map[idx].last_time = now_ms;
                let c = self.src_map[idx];
                let mut p = SrcProxyPacketMut { buf: packet };
                p.set_dst_addr(src_addr); // C# `DstAddr = SrcAddr`
                p.set_dst_port(c.src_port);
                p.set_src_addr(c.dst_addr);
                p.set_src_port(c.dst_port);
            }
        } else {
            // 从访问端来的
            let idx = match self.find_cache_idx(src_addr, src_port) {
                Some(i) => i,
                None => {
                    if flag != SRC_FLAG_SYN {
                        return true; // 只有纯 SYN 才建映射，其它继续走原路
                    }
                    let hc = hash_code(dst_addr);
                    if hc == 0 {
                        return true; // 不支持代理
                    }
                    self.src_map.push(SrcCacheInfo {
                        src_ip: src_addr,
                        last_time: now_ms,
                        dst_addr,
                        dst_port,
                        src_port,
                        new_port: new_port(),
                        fin: false,
                        hash_code: hc,
                    });
                    self.src_map.len() - 1
                }
            };
            if fin_or_rst {
                self.src_map[idx].fin = true;
            }
            self.src_map[idx].last_time = now_ms;
            let c = self.src_map[idx];
            let proxy_src = self.proxy_src;
            let proxy_port = self.proxy_port;
            let mut p = SrcProxyPacketMut { buf: packet };
            p.set_dst_addr(src_addr); // C# `DstAddr = SrcAddr`
            p.set_dst_port(proxy_port);
            p.set_src_addr(proxy_src);
            p.set_src_port(c.new_port);
        }
        false
    }

    /// C# `WriteAsync(packet, originDstIp)` 的包级部分。返回 `(已消费, 动作)`：
    /// 已消费 = `true` 表示钩子返回 `(None, None)`（不写设备）；`false` = `(None, Next | Write)`（继续往下）。
    ///
    /// 照抄 C# 的分派顺序：`GetKeyAndFlag` 得到 `(NatKey, flag, win, next)`，
    /// `next = (Seq == 0 && Cq == 0)`，`next == false` 直接返回「已消费」；否则按 flag：
    /// `Psh` → `HandlePsh`、`Syn` → `HandleSyn`、`SynAck` → `HandleSynAck`、`Rst` → `HandleRst`，其它无动作。
    pub fn write<F: FnMut(u32) -> i32>(
        &mut self,
        packet: &[u8],
        origin_dst_ip: u32,
        hash_code: &mut F,
    ) -> (bool, SrcWriteAction) {
        if packet.len() < 40 {
            return (false, SrcWriteAction::None);
        }
        let (key, flag, win, next) = {
            let p = SrcProxyPacketView { buf: packet };
            (p.nat_key(), p.flag(), p.window_size(), p.seq() == 0 && p.cq() == 0)
        };
        if !next {
            return (true, SrcWriteAction::None); // C# `if (next == false) return true;`
        }
        match flag {
            SRC_FLAG_PSH => (false, self.handle_psh(key, win, packet.len() - 40)),
            SRC_FLAG_SYN => (false, self.handle_syn(key, origin_dst_ip, hash_code)),
            SRC_FLAG_SYN_ACK => {
                self.handle_syn_ack(&key);
                (false, SrcWriteAction::Acked { key })
            }
            SRC_FLAG_RST => {
                self.handle_rst(&key);
                (false, SrcWriteAction::Reset { key })
            }
            _ => (false, SrcWriteAction::None),
        }
    }

    /// C# `HandleSyn`：`hashcode = callback(key.SrcIp)`（0 → 直接返回）；否则登记连接状态并返回 `Dial`。
    /// （C# 后面还有：拨号 5s 超时、发 `SynAck` 读包、双向 `Rcver`/`Sender` —— 留给 rt 层。）
    fn handle_syn<F: FnMut(u32) -> i32>(
        &mut self,
        key: SrcNatKey,
        origin_dst_ip: u32,
        hash_code: &mut F,
    ) -> SrcWriteAction {
        let hc = hash_code(key.src_ip);
        if hc == 0 {
            return SrcWriteAction::None;
        }
        let st = SrcConnState {
            hash_code: hc,
            read_src_addr: origin_dst_ip,
            read_dst_addr: key.src_ip,
            read_src_port: key.dst_port,
            read_dst_port: key.src_port,
            flags: SRC_FLAG_SYN_ACK,
            sending: true,
            receiving: true,
            received: 0,
            acked: false,
        };
        // C# `connections.AddOrUpdate(key, state, (a, b) => state)`
        self.connections.insert(key, st);
        SrcWriteAction::Dial {
            key,
            hash_code: hc,
            syn_ack: st,
        }
    }

    /// C# `HandleSynAck`：命中连接 → `Tcs.SetResult()`（这里只置 `acked`）。
    fn handle_syn_ack(&mut self, key: &SrcNatKey) {
        if let Some(st) = self.connections.get_mut(key) {
            st.acked = true;
        }
    }

    /// C# `HandlePsh`：命中连接 → `Sending = window > 0`、`AddReceived(payload.Length)`；
    /// 超过 512K 且仍在收 → 调用方（rt 层）要回 `window = 0`（`need_pause`）。
    fn handle_psh(&mut self, key: SrcNatKey, window: u16, payload_len: usize) -> SrcWriteAction {
        if let Some(st) = self.connections.get_mut(&key) {
            st.sending = window > 0;
            st.add_received(payload_len as i64);
            let need_pause = st.need_pause();
            SrcWriteAction::Data {
                key,
                window,
                payload_len,
                need_pause,
            }
        } else {
            SrcWriteAction::None
        }
    }

    /// C# `HandleRst`：`connections.TryRemove(key)` + 释放连接（socket 由 rt 层关）。
    fn handle_rst(&mut self, key: &SrcNatKey) {
        self.connections.remove(key);
    }

    /// C# `SrcMapClearTask`（30s 一轮）：`Fin && now - LastTime > 60s` 的映射摘掉（未 FIN 的不摘）。
    pub fn clear_expired(&mut self, now_ms: u64) {
        self.src_map
            .retain(|c| !(c.fin && now_ms.saturating_sub(c.last_time) > 60 * 1000));
    }

    /// C# `connections.TryRemove(key, out _)`（连接收尾 / `HandleRst`）。返回是否真的摘掉了。
    pub fn remove_connection(&mut self, key: &SrcNatKey) -> bool {
        self.connections.remove(key).is_some()
    }
}

// ==================== LinkerSrcProxyReadPacket（C# `linker.nat\LinkerSrcProxy.cs` 的读包） ====================

/// C# `LinkerSrcProxyReadPacket.HeaderSize` = **4 字节长度前缀 + IPv4 头 20 + TCP 头 20**。
///
/// ★ C# 构造里 `ptr = (byte*)handle.Pointer + 4`：**IP 包从偏移 4 起**；`buffer` 的空间按 `HeaderSize` 算，
/// 而 `Rcver` 把 socket 数据读进 `buffer[44..]` —— 所以载荷从 44 起。
pub const SRC_READ_HEADER_SIZE: usize = 44;

/// C# `LinkerSrcProxyReadPacket`：发给对端的「读包」帧（44 字节头 + 载荷）。
///
/// 字节布局（照 C# 构造函数 + `TotalLength` setter）：
/// - `[0..2]` = 长度前缀（`length - 2` = 载荷 + 42，大端）
/// - `[2..4]` = 0
/// - `[4..24]` = IPv4 头：`Version = 4`、`IPHeadLength = 20`（`0x45`）、`Dscp = 0`、`Identification = 0`、
///   `IpFlags = 0`、`FragmentOffset = 0`、`Ttl = 64`、`Protocol = TCP`、**`IPChecksum = 1`（照抄，不算校验和）**、
///   `SrcAddr`(+12) / `DstAddr`(+16)
/// - `[24..44]` = TCP 头：`SrcPort` / `DstPort` / `Seq = 0` / `Cq = 0` / `HeadLength = 20`（DataOffset 5）/
///   `Reserved = 0` / **`Flags = Syn`** / `WindowSize = 65535` / **`PayloadChecksum = 1`** / `UrgentPointer = 0`
/// - `[44..]` = 载荷
#[derive(Clone, Debug)]
pub struct SrcReadPacket {
    buf: Vec<u8>,
    /// C# `HashCode`（发给哪个对端隧道；`CallbackPacket` 失败时会被 `test_ip` 的结果改写）
    pub hash_code: i32,
}

impl Default for SrcReadPacket {
    fn default() -> Self {
        Self::new()
    }
}

impl SrcReadPacket {
    /// 照 C# 构造函数初始化好固定字段（IPv4/TCP/Ttl 64/Checksum 1/Syn/Window 65535）。
    pub fn new() -> Self {
        let mut buf = vec![0u8; SRC_READ_HEADER_SIZE];
        buf[4] = 0x45; // Version = 4 | IPHeadLength = 20
        buf[4 + 8] = 64; // Ttl
        buf[4 + 9] = 6; // ProtocolType.Tcp
        buf[4 + 10..4 + 12].copy_from_slice(&1u16.to_be_bytes()); // IPChecksum = 1
        buf[4 + 20 + 12] = 0x50; // HeadLength = 20 → DataOffset = 5
        buf[4 + 20 + 13] = SRC_FLAG_SYN;
        buf[4 + 20 + 14..4 + 20 + 16].copy_from_slice(&65535u16.to_be_bytes()); // WindowSize
        buf[4 + 20 + 16..4 + 20 + 18].copy_from_slice(&1u16.to_be_bytes()); // PayloadChecksum = 1
        Self { buf, hash_code: 0 }
    }

    fn set_u16(&mut self, off: usize, v: u16) {
        self.buf[4 + off..4 + off + 2].copy_from_slice(&v.to_be_bytes());
    }

    /// C# `SrcAddr = value`（IPv4 头 +12）
    pub fn set_src_addr(&mut self, v: u32) {
        self.buf[4 + 12..4 + 16].copy_from_slice(&v.to_be_bytes());
    }
    /// C# `DstAddr = value`（IPv4 头 +16）
    pub fn set_dst_addr(&mut self, v: u32) {
        self.buf[4 + 16..4 + 20].copy_from_slice(&v.to_be_bytes());
    }
    pub fn src_addr(&self) -> u32 {
        u32::from_be_bytes([
            self.buf[4 + 12],
            self.buf[4 + 13],
            self.buf[4 + 14],
            self.buf[4 + 15],
        ])
    }
    pub fn dst_addr(&self) -> u32 {
        u32::from_be_bytes([
            self.buf[4 + 16],
            self.buf[4 + 17],
            self.buf[4 + 18],
            self.buf[4 + 19],
        ])
    }
    /// C# `SrcPort = value`（TCP 头 +0）
    pub fn set_src_port(&mut self, v: u16) {
        self.set_u16(20, v);
    }
    /// C# `DstPort = value`（TCP 头 +2）
    pub fn set_dst_port(&mut self, v: u16) {
        self.set_u16(22, v);
    }
    /// C# `Flags = value`（TCP 头 +13）
    pub fn set_flags(&mut self, v: u8) {
        self.buf[4 + 20 + 13] = v;
    }
    pub fn flags(&self) -> u8 {
        self.buf[4 + 20 + 13]
    }
    /// C# `WindowSize = value`（TCP 头 +14）
    pub fn set_window_size(&mut self, v: u16) {
        self.set_u16(34, v);
    }
    pub fn window_size(&self) -> u16 {
        u16::from_be_bytes([self.buf[4 + 20 + 14], self.buf[4 + 20 + 15]])
    }

    /// C# `TotalLength = value`：`length = value + 44`；前缀写 `length - 2`、`buffer[2..4] = 0`、
    /// IP 头总长写 `length - 4`（= `value + 40`）。
    pub fn set_total_length(&mut self, payload_len: usize) {
        let length = payload_len + SRC_READ_HEADER_SIZE;
        self.buf[0..2].copy_from_slice(&((length - 2) as u16).to_be_bytes());
        self.buf[2] = 0;
        self.buf[3] = 0;
        self.buf[4 + 2..4 + 4].copy_from_slice(&((length - 4) as u16).to_be_bytes());
    }

    /// 设置载荷（同时 `TotalLength = payload.len()`）。
    pub fn set_payload(&mut self, payload: &[u8]) {
        self.buf.truncate(SRC_READ_HEADER_SIZE);
        self.buf.extend_from_slice(payload);
        self.set_total_length(payload.len());
    }

    /// 用连接状态填 `HashCode` / `SrcAddr` / `DstAddr` / `SrcPort` / `DstPort`，并清空载荷
    /// （C# `ConnectAsync`/`HandleSyn` 里对这一组字段的赋值 + `TotalLength = 0`）。
    /// `Flags` 由调用方再设（`Syn` / `SynAck` / `Psh` / `Rst`）。
    pub fn apply_conn(&mut self, st: &SrcConnState) {
        self.hash_code = st.hash_code;
        self.set_src_addr(st.read_src_addr);
        self.set_dst_addr(st.read_dst_addr);
        self.set_src_port(st.read_src_port);
        self.set_dst_port(st.read_dst_port);
        self.set_payload(&[]);
    }

    /// 整帧（44 字节头 + 载荷）—— C# `ReadPacket.Memory`。
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// 载荷部分（`[44..]`）。
    pub fn payload(&self) -> &[u8] {
        &self.buf[SRC_READ_HEADER_SIZE..]
    }
}

/// 识别「源代理读包帧」（`SrcReadPacket` 的线上形态）：4 字节前缀 == 长度 - 2，
/// 且偏移 4 起是 IPv4（`0x45`）/ TCP（proto 6）/ DataOffset 5 的头。
///
/// 用来在隧道收包侧把源代理帧与普通 IP 包区分开（普通 IPv4 包 `frame[0] == 0x45`，前缀校验不会通过）。
pub fn is_src_read_frame(frame: &[u8]) -> bool {
    frame.len() >= SRC_READ_HEADER_SIZE
        && frame[4] == 0x45
        && frame[4 + 9] == 6
        && frame[4 + 20 + 12] == 0x50
        && u16::from_be_bytes([frame[0], frame[1]]) as usize == frame.len() - 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn mapping() -> LinkerDstMapping {
        let mut m = LinkerDstMapping::new();
        // 假网段 10.18.18.0/24 ↔ 真网段 192.168.1.0/24
        m.set_dsts(&[DstMapInfo {
            fake_ip: ip(10, 18, 18, 0),
            real_ip: ip(192, 168, 1, 0),
            prefix_length: 24,
        }]);
        m
    }

    #[test]
    fn set_dsts_and_get_real_dst_match_csharp() {
        let m = mapping();
        assert!(!m.is_empty());
        assert_eq!(m.get_real_dst(ip(10, 18, 18, 9)), ip(192, 168, 1, 9));
        // 不在假网段 → 原样返回
        assert_eq!(m.get_real_dst(ip(10, 18, 19, 9)), ip(10, 18, 19, 9));
        // 空映射表 → 原样
        let empty = LinkerDstMapping::new();
        assert!(empty.is_empty());
        assert_eq!(empty.get_real_dst(ip(10, 18, 18, 9)), ip(10, 18, 18, 9));
        // 再设空数组 = 清空
        let mut m2 = mapping();
        m2.set_dsts(&[]);
        assert!(m2.is_empty());
        assert_eq!(m2.nat_count(), 0);
    }

    #[test]
    fn to_real_dst_rewrites_and_records_nat() {
        let mut m = mapping();
        // 出向（写网卡前）：dst 10.18.18.9 → 192.168.1.9，并记 nat[192.168.1.9]=10.18.18.9
        let mut p = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        m.to_real_dst(&mut p);
        assert_eq!(&p[16..20], &[192, 168, 1, 9]);
        assert_eq!(m.nat_count(), 1);

        // 回程（从网卡读出）：src 192.168.1.9 → 10.18.18.9
        let mut r = ipv4_packet([192, 168, 1, 9], [10, 18, 18, 2]);
        m.to_fake_dst(&mut r);
        assert_eq!(&r[12..16], &[10, 18, 18, 9]);
        // 不在 NAT 表的源地址不动
        let mut other = ipv4_packet([192, 168, 1, 200], [10, 18, 18, 2]);
        m.to_fake_dst(&mut other);
        assert_eq!(&other[12..16], &[192, 168, 1, 200]);

        // 重复同一目的地址：nat_count 不再增长（已记过同一映射）
        let mut p2 = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        m.to_real_dst(&mut p2);
        assert_eq!(m.nat_count(), 1);
        assert_eq!(&p2[16..20], &[192, 168, 1, 9]);
    }

    #[test]
    fn to_real_dst_skips_cast_and_non_ipv4_and_empty() {
        // 广播/多播目的不改（C# `DstAddrSpan.IsCast()` 直接 return）
        let mut m = mapping();
        let mut b = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 255]);
        m.to_real_dst(&mut b);
        assert_eq!(&b[16..20], &[10, 18, 18, 255]);
        let mut mc = ipv4_packet([10, 18, 18, 2], [239, 255, 255, 250]);
        m.to_real_dst(&mut mc);
        assert_eq!(&mc[16..20], &[239, 255, 255, 250]);
        assert_eq!(m.nat_count(), 0);

        // 非 IPv4（version 6）不改
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[16..20].copy_from_slice(&[10, 18, 18, 9]);
        m.to_real_dst(&mut v6);
        assert_eq!(&v6[16..20], &[10, 18, 18, 9]);

        // 无映射表：出向/入向都不改
        let mut e = LinkerDstMapping::new();
        let mut p = ipv4_packet([10, 18, 18, 2], [10, 18, 18, 9]);
        e.to_real_dst(&mut p);
        assert_eq!(&p[16..20], &[10, 18, 18, 9]);
        let mut r = ipv4_packet([192, 168, 1, 9], [10, 18, 18, 2]);
        e.to_fake_dst(&mut r);
        assert_eq!(&r[12..16], &[192, 168, 1, 9]);
    }

    #[test]
    fn dst_maps_from_lans_matches_csharp_setmaps_filter() {
        use crate::tuntap_signal::LanInfo;
        let lan = |ip: [u8; 4], map_ip: [u8; 4], prefix: u8, map_prefix: u8, disabled: bool| LanInfo {
            ip: Some(ip),
            prefix_length: prefix,
            disabled,
            map_ip: Some(map_ip),
            map_prefix_length: map_prefix,
            ..Default::default()
        };
        let lans = vec![
            // 正常：假 10.18.18.0/24 → 真 192.168.1.0/24（前缀取 MapPrefixLength）
            lan([10, 18, 18, 0], [192, 168, 1, 0], 24, 24, false),
            // MapIP = Any → 跳过
            lan([10, 18, 19, 0], [0, 0, 0, 0], 24, 24, false),
            // 禁用 → 跳过
            lan([10, 18, 20, 0], [192, 168, 2, 0], 24, 16, true),
            // IP = Any → 跳过
            lan([0, 0, 0, 0], [192, 168, 3, 0], 24, 24, false),
        ];
        let maps = dst_maps_from_lans(&lans);
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].fake_ip, ip(10, 18, 18, 0));
        assert_eq!(maps[0].real_ip, ip(192, 168, 1, 0));
        assert_eq!(maps[0].prefix_length, 24);
    }
}

#[cfg(test)]
mod dst_proxy_tests {
    use super::*;

    const TUN: Ipv4Addr = Ipv4Addr::new(10, 18, 18, 2);
    const PROXY_PORT: u16 = 40000;

    fn pkt(protocol: u8, src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    fn tcp(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, flag: u8) -> Vec<u8> {
        let mut p = pkt(6, src, sp, dst, dp);
        p[20 + 13] = flag; // TCP flags（ihl=20）
        p
    }

    fn proxy() -> LinkerDstProxy {
        let mut d = LinkerDstProxy::new();
        assert!(d.setup(TUN, PROXY_PORT, &[(Ipv4Addr::new(192, 168, 1, 0), 24)]));
        d
    }

    #[test]
    fn setup_and_shutdown_match_csharp() {
        let mut d = LinkerDstProxy::new();
        assert!(!d.is_running());
        // 空目标列表 → 不起（C# 返回 false、清空 lans/dic）
        assert!(!d.setup(TUN, PROXY_PORT, &[]));
        assert!(!d.is_running());

        assert!(d.setup(TUN, PROXY_PORT, &[(Ipv4Addr::new(192, 168, 1, 0), 24)]));
        assert!(d.is_running());
        assert_eq!(d.proxy_port(), PROXY_PORT);
        d.shutdown();
        assert!(!d.is_running());
        assert_eq!(d.cache_len(), 0);
    }

    #[test]
    fn tcp_only_syn_creates_mapping_and_reply_restores_source() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let lan = [192, 168, 1, 9];
        let me = [10, 18, 18, 2];

        // 非纯 SYN（ACK）→ 不建映射、不改包、放行
        let mut p = tcp(me, 50000, lan, 80, 0x10);
        let before = p.clone();
        assert!(d.write(&mut p, 1_000, &mut ping));
        assert_eq!(p, before);
        assert_eq!(d.cache_len(), 0);

        // 纯 SYN → 建映射并把目的改成 tunIp:proxyPort
        let mut syn = tcp(me, 50000, lan, 80, 0x02);
        assert!(d.write(&mut syn, 1_000, &mut ping));
        assert_eq!(&syn[16..20], &[10, 18, 18, 2]);
        assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), PROXY_PORT);
        assert_eq!(d.cache_len(), 1);

        // 回包（从代理端口发出）→ Read 把源地址/源端口还原成原目标
        let mut reply = tcp(me, PROXY_PORT, me, 50000, 0x12);
        d.read(&mut reply, 1_100);
        assert_eq!(&reply[12..16], &lan);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 80);

        // 目的不在 LAN 网段 → 完全不碰
        let mut other = tcp(me, 50000, [8, 8, 8, 8], 80, 0x02);
        let before = other.clone();
        assert!(d.write(&mut other, 1_200, &mut ping));
        assert_eq!(other, before);
        // 目的 = tunIp 自身 / 广播 → 不碰（C# `DstAddr == tunIp || IsCast`）
        let mut selfp = tcp(me, 50000, [10, 18, 18, 2], 80, 0x02);
        let before = selfp.clone();
        assert!(d.write(&mut selfp, 1_200, &mut ping));
        assert_eq!(selfp, before);
        let mut bc = tcp(me, 50000, [192, 168, 1, 255], 80, 0x02);
        let before = bc.clone();
        assert!(d.write(&mut bc, 1_200, &mut ping));
        assert_eq!(bc, before);
    }

    #[test]
    fn udp_always_maps_and_marks_fin() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let me = [10, 18, 18, 2];
        let lan = [192, 168, 1, 7];

        let mut u = pkt(17, me, 51000, lan, 53);
        assert!(d.write(&mut u, 1_000, &mut ping));
        assert_eq!(&u[16..20], &[10, 18, 18, 2]);
        assert_eq!(u16::from_be_bytes([u[22], u[23]]), PROXY_PORT);
        assert_eq!(d.cache_len(), 1);

        // 同一源的第二包（即使不是"SYN"，UDP 没这概念）→ 仍是映射到 proxyPort
        let mut u2 = pkt(17, me, 51000, lan, 53);
        assert!(d.write(&mut u2, 1_100, &mut ping));
        assert_eq!(u16::from_be_bytes([u2[22], u2[23]]), PROXY_PORT);

        // 回包还原
        let mut reply = pkt(17, me, PROXY_PORT, me, 51000);
        d.read(&mut reply, 1_200);
        assert_eq!(&reply[12..16], &lan);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 53);
    }

    #[test]
    fn icmp_probe_gates_packet_and_rewrites_dst() {
        let me = [10, 18, 18, 2];
        let lan = [192, 168, 1, 20];

        // 1) 探活失败 → Write 返回 false（丢包）
        let mut d = proxy();
        let mut ping_fail = |_: Ipv4Addr| false;
        let mut e = pkt(1, me, 0, lan, 0);
        e[20] = 8; // echo request
        e[4..8].copy_from_slice(&[0, 0, 0, 0x12]); // C# `IcmpId` 读的是 IP 头 offset 4..8
        assert!(!d.write(&mut e, 1_000, &mut ping_fail), "探活不通 → 丢");

        // 2) 探活成功 → 放行并把目的改成 tunIp（端口不动）
        let mut d2 = proxy();
        let mut ping_ok = |_: Ipv4Addr| true;
        let mut e2 = pkt(1, me, 0, lan, 0);
        e2[20] = 8;
        e2[4..8].copy_from_slice(&[0, 0, 0, 0x12]);
        assert!(d2.write(&mut e2, 1_000, &mut ping_ok));
        assert_eq!(&e2[16..20], &[10, 18, 18, 2]);
        assert_eq!(d2.cache_len(), 1, "ICMP 也进 dic（key = 源 IP + IcmpId）");

        // 3) 非 echo request（type 0 = reply）→ 不处理，原样放行
        let mut d3 = proxy();
        let mut e3 = pkt(1, me, 0, lan, 0);
        e3[20] = 0;
        let before = e3.clone();
        assert!(d3.write(&mut e3, 1_000, &mut ping_ok));
        assert_eq!(e3, before);
        assert_eq!(d3.cache_len(), 0);
    }

    #[test]
    fn clear_expired_drops_finished_and_icmp_entries() {
        let mut d = proxy();
        let mut ping = |_: Ipv4Addr| true;
        let me = [10, 18, 18, 2];

        // UDP → 建映射且 `Fin = true`（60s 过期）
        let mut u = pkt(17, me, 52000, [192, 168, 1, 7], 53);
        assert!(d.write(&mut u, 1_000, &mut ping));
        assert_eq!(d.cache_len(), 1);
        d.clear_expired(1_000 + 60_001);
        assert_eq!(d.cache_len(), 0, "Fin 且超过 60s → 摘掉");

        // 未 Fin 的 TCP 映射（还没 FIN/RST）→ 不按 60s 摘
        let mut syn = tcp(me, 52001, [192, 168, 1, 9], 80, 0x02);
        assert!(d.write(&mut syn, 1_000, &mut ping));
        assert_eq!(d.cache_len(), 1);
        d.clear_expired(1_000 + 10 * 60_000);
        assert_eq!(d.cache_len(), 1, "未 Fin 的映射保留");
        // 收到 FIN 后 → 下次清理摘掉
        let mut fin = tcp(me, 52001, [192, 168, 1, 9], 80, 0x11);
        assert!(d.write(&mut fin, 2_000, &mut ping));
        d.clear_expired(2_000 + 60_001);
        assert_eq!(d.cache_len(), 0);

        // ICMP 状态 30s 未更新 → 摘掉
        let mut e = pkt(1, me, 0, [192, 168, 1, 20], 0);
        e[20] = 8;
        e[4..8].copy_from_slice(&[0, 0, 0, 0x33]);
        assert!(d.write(&mut e, 10_000, &mut ping));
        assert_eq!(d.icmp_map.len(), 1);
        d.clear_expired(10_000 + 30_001);
        assert!(d.icmp_map.is_empty(), "icmp 30s 过期");
    }
}

#[cfg(test)]
mod src_proxy_tests {
    use super::*;

    const TUN: [u8; 4] = [10, 18, 18, 2];
    const PEER: [u8; 4] = [10, 18, 18, 3];
    const PROXY_PORT: u16 = 33333;
    const NEW_PORT: u16 = 22222;

    fn u(ip: [u8; 4]) -> u32 {
        u32::from_be_bytes(ip)
    }

    /// 建一个最小的 IPv4 + TCP 包（40 字节头 + 载荷），字段顺序照 `LinkerSrcProxy.SrcProxyPacket`。
    #[allow(clippy::too_many_arguments)]
    fn tcp(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        flag: u8,
        seq: u32,
        ack: u32,
        window: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut p = vec![0u8; 40 + payload.len()];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50; // data offset = 5
        p[33] = flag;
        p[34..36].copy_from_slice(&window.to_be_bytes());
        p[40..].copy_from_slice(payload);
        p
    }

    fn proxy() -> LinkerSrcProxy {
        let mut p = LinkerSrcProxy::new();
        // 10.18.18.2/24 → proxySrc = 10.18.18.0，tunIp = 10.18.18.2
        assert!(p.setup(Ipv4Addr::new(10, 18, 18, 2), 24, PROXY_PORT));
        p
    }

    #[test]
    fn setup_records_proxy_src_tun_ip_and_port() {
        let p = proxy();
        assert!(p.is_running());
        assert_eq!(p.proxy_port(), PROXY_PORT);
        assert_eq!(p.proxy_src, u([10, 18, 18, 0]));
        assert_eq!(p.tun_ip, u(TUN));
        assert_eq!(p.src_cache_len(), 0);
        assert_eq!(p.connection_len(), 0);
        // shutdown 清空并停
        let mut p = proxy();
        let mut syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 65535, &[]);
        assert!(!p.read(&mut syn, 1_000, &mut || NEW_PORT, &mut |_| 7));
        assert_eq!(p.src_cache_len(), 1);
        p.shutdown();
        assert!(!p.is_running());
        assert_eq!(p.src_cache_len(), 0);
        // 停之后 read 直接放行
        let mut syn2 = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 65535, &[]);
        assert!(p.read(&mut syn2, 1_000, &mut || NEW_PORT, &mut |_| 7));
    }

    #[test]
    fn syn_from_tun_is_rewritten_to_proxy_port() {
        let mut p = proxy();
        // 10.18.18.2:11111 → 10.18.18.3:5201 [SYN]
        let mut syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 100, 0, 65535, &[]);
        let mut hash_calls = 0;
        let mut hc = |ip: u32| {
            hash_calls += 1;
            assert_eq!(ip, u(PEER)); // C# 调的是 `callback.Callback(srcProxyPacket.DstAddr)`
            7
        };
        let r = p.read(&mut syn, 1_000, &mut || NEW_PORT, &mut hc);
        assert!(!r, "已改写 → 返回 false");
        let v = SrcProxyPacketView { buf: &syn };
        assert_eq!(v.src_addr(), u([10, 18, 18, 0])); // proxySrc
        assert_eq!(v.src_port(), NEW_PORT); // cache.NewPort
        assert_eq!(v.dst_addr(), u(TUN)); // tunIp
        assert_eq!(v.dst_port(), PROXY_PORT); // proxyPort
        assert_eq!(hash_calls, 1);
        assert_eq!(p.src_cache_len(), 1);
        let c = p.src_map[0];
        assert_eq!(c.src_ip, u(TUN));
        assert_eq!(c.src_port, 11111);
        assert_eq!(c.new_port, NEW_PORT);
        assert_eq!(c.dst_addr, u(PEER));
        assert_eq!(c.dst_port, 5201);
        assert_eq!(c.hash_code, 7);
        assert!(!c.fin);
        assert_eq!(c.last_time, 1_000);
    }

    #[test]
    fn reply_from_proxy_port_restores_original_peer() {
        let mut p = proxy();
        let mut syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 65535, &[]);
        assert!(!p.read(&mut syn, 1_000, &mut || NEW_PORT, &mut |_| 7));

        // 代理端口回来的：10.18.18.2:33333 → 10.18.18.2:22222 [PSH+ACK]
        let mut reply = tcp(
            TUN,
            TUN,
            PROXY_PORT,
            NEW_PORT,
            SRC_FLAG_PSH | SRC_FLAG_ACK,
            1,
            1,
            65535,
            b"hi",
        );
        assert!(!p.read(&mut reply, 2_000, &mut || 0, &mut |_| 0));
        let v = SrcProxyPacketView { buf: &reply };
        assert_eq!(v.src_addr(), u(PEER)); // cache.DstAddr
        assert_eq!(v.src_port(), 5201); // cache.DstPort
        assert_eq!(v.dst_addr(), u(TUN)); // 原 SrcAddr
        assert_eq!(v.dst_port(), 11111); // cache.SrcPort
        assert_eq!(p.src_map[0].last_time, 2_000);

        // 查不到的代理端口回包：不改写但仍返回 false（照抄 C#）
        let mut miss = tcp(TUN, TUN, PROXY_PORT, 44444, SRC_FLAG_ACK, 1, 1, 65535, &[]);
        assert!(!p.read(&mut miss, 2_500, &mut || 0, &mut |_| 0));
        let v = SrcProxyPacketView { buf: &miss };
        assert_eq!(v.src_addr(), u(TUN));
        assert_eq!(v.dst_port(), 44444);
    }

    #[test]
    fn non_tcp_unknown_source_and_non_syn_pass_through() {
        let mut p = proxy();

        // UDP → true（往下走）
        let mut udp = vec![0u8; 28];
        udp[0] = 0x45;
        udp[9] = 17;
        udp[12..16].copy_from_slice(&TUN);
        udp[16..20].copy_from_slice(&PEER);
        assert!(p.read(&mut udp, 0, &mut || NEW_PORT, &mut |_| 7));

        // 源不是 tunIp → true
        let mut other = tcp([10, 18, 18, 9], PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        assert!(p.read(&mut other, 0, &mut || NEW_PORT, &mut |_| 7));

        // 未知连接的非 SYN → true（继续走原路）
        let mut ack = tcp(TUN, PEER, 11112, 5201, SRC_FLAG_ACK, 1, 1, 100, &[]);
        assert!(p.read(&mut ack, 0, &mut || NEW_PORT, &mut |_| 7));

        // 纯 SYN 但 `callback(ip) == 0`（对端不支持 SRC 代理）→ true
        let mut syn = tcp(TUN, PEER, 11113, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        assert!(p.read(&mut syn, 0, &mut || NEW_PORT, &mut |_| 0));
        assert_eq!(p.src_cache_len(), 0);
    }

    #[test]
    fn fin_marks_cache_and_clear_expired_drops_after_60s() {
        let mut p = proxy();
        let mut syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        assert!(!p.read(&mut syn, 1_000, &mut || NEW_PORT, &mut |_| 7));

        // FIN（访问端来的）→ fin = true、last_time 刷新
        let mut fin = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_FIN, 2, 1, 100, &[]);
        assert!(!p.read(&mut fin, 2_000, &mut || 0, &mut |_| 7));
        assert!(p.src_map[0].fin);
        assert_eq!(p.src_map[0].last_time, 2_000);

        // 正好 60s 不算过；60s + 1ms 才摘
        p.clear_expired(2_000 + 60_000);
        assert_eq!(p.src_cache_len(), 1);
        p.clear_expired(2_000 + 60_001);
        assert_eq!(p.src_cache_len(), 0);

        // 未 FIN 的映射不因超时被清（C# 只清 `Fin` 的）
        let mut p2 = proxy();
        let mut syn2 = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        assert!(!p2.read(&mut syn2, 1_000, &mut || NEW_PORT, &mut |_| 7));
        p2.clear_expired(1_000 + 10 * 60 * 1000);
        assert_eq!(p2.src_cache_len(), 1);
    }

    #[test]
    fn write_dispatch_matches_csharp() {
        let mut p = proxy();
        let origin = u([10, 18, 18, 7]);

        // seq != 0（`next == false`）→ C# 直接 `return true`（已消费），无动作
        let pkt = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        let (consumed, act) = p.write(&pkt, origin, &mut |_| 7);
        assert!(consumed);
        assert_eq!(act, SrcWriteAction::None);

        // seq == 0 && ack == 0 && 纯 SYN，但 `callback(srcIp) == 0` → 不拨号
        let syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 0, 0, 100, &[]);
        let (consumed, act) = p.write(&syn, origin, &mut |_| 0);
        assert!(!consumed);
        assert_eq!(act, SrcWriteAction::None);
        assert_eq!(p.connection_len(), 0);

        // 纯 SYN + 回调命中 → Dial，读包头照 HandleSyn 填
        let (consumed, act) = p.write(&syn, origin, &mut |_| 7);
        assert!(!consumed);
        let SrcWriteAction::Dial {
            key,
            hash_code,
            syn_ack,
        } = act
        else {
            panic!("expected Dial, got {act:?}");
        };
        assert_eq!(hash_code, 7);
        assert_eq!(key.src_ip, u(TUN));
        assert_eq!(key.src_port, 11111);
        assert_eq!(key.dst_ip, u(PEER));
        assert_eq!(key.dst_port, 5201);
        assert_eq!(syn_ack.hash_code, 7);
        assert_eq!(syn_ack.read_src_addr, origin); // originDstIp
        assert_eq!(syn_ack.read_dst_addr, u(TUN)); // key.SrcIp
        assert_eq!(syn_ack.read_src_port, 5201); // key.DstPort
        assert_eq!(syn_ack.read_dst_port, 11111); // key.SrcPort
        assert_eq!(syn_ack.flags, SRC_FLAG_SYN_ACK);
        assert!(!syn_ack.acked);
        assert_eq!(p.connection_len(), 1);

        // SynAck（源目的反过来）→ NatKey 对称相等 → 命中并置 acked
        let synack = tcp(PEER, TUN, 5201, 11111, SRC_FLAG_SYN_ACK, 0, 0, 100, &[]);
        let (consumed, act) = p.write(&synack, 0, &mut |_| 7);
        assert!(!consumed);
        assert_eq!(act, SrcWriteAction::Acked { key });
        assert!(p.connection(&key).unwrap().acked);

        // Psh（window = 0）→ sending = false，Received += 载荷长度
        let psh = tcp(PEER, TUN, 5201, 11111, SRC_FLAG_PSH, 0, 0, 0, b"hello");
        let (consumed, act) = p.write(&psh, 0, &mut |_| 7);
        assert!(!consumed);
        let SrcWriteAction::Data {
            key: dkey,
            window,
            payload_len,
            need_pause,
        } = act
        else {
            panic!("expected Data, got {act:?}");
        };
        assert_eq!(dkey, key);
        assert_eq!(window, 0);
        assert_eq!(payload_len, 5);
        assert!(!need_pause);
        let st = p.connection(&key).unwrap();
        assert!(!st.sending);
        assert_eq!(st.received, 5);

        // 连接不存在时的 Psh → 无动作（C# `if (connections.TryGetValue(...))`）
        let orphan = tcp(PEER, TUN, 9999, 11111, SRC_FLAG_PSH, 0, 0, 100, b"x");
        let (consumed, act) = p.write(&orphan, 0, &mut |_| 7);
        assert!(!consumed);
        assert_eq!(act, SrcWriteAction::None);

        // 其它标志（ACK）→ 无动作
        let ack = tcp(PEER, TUN, 5201, 11111, SRC_FLAG_ACK, 0, 0, 100, &[]);
        let (consumed, act) = p.write(&ack, 0, &mut |_| 7);
        assert!(!consumed);
        assert_eq!(act, SrcWriteAction::None);

        // Rst → 摘除连接
        let rst = tcp(PEER, TUN, 5201, 11111, SRC_FLAG_RST, 0, 0, 100, &[]);
        let (consumed, act) = p.write(&rst, 0, &mut |_| 7);
        assert!(!consumed);
        assert_eq!(act, SrcWriteAction::Reset { key });
        assert_eq!(p.connection_len(), 0);
    }

    #[test]
    fn nat_key_equality_and_hash_are_symmetric() {
        let a = SrcNatKey {
            src_ip: 0x0a1212_02,
            src_port: 11111,
            dst_ip: 0x0a1212_03,
            dst_port: 5201,
        };
        let b = a.swapped();
        assert_eq!(a, b);
        assert_eq!(b, a);
        let mut m: HashMap<SrcNatKey, u32> = HashMap::new();
        m.insert(a, 1);
        assert_eq!(m.get(&b), Some(&1)); // 对称 key 能查到同一个条目
        // 不同连接不相等
        let c = SrcNatKey {
            dst_port: 5202,
            ..a
        };
        assert_ne!(a, c);
    }

    #[test]
    fn accepted_connection_and_pause_resume_thresholds() {
        let mut p = proxy();
        let mut syn = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 100, &[]);
        assert!(!p.read(&mut syn, 1_000, &mut || NEW_PORT, &mut |_| 7));

        // C# `AcceptAsync`：key = `SrcKey(ToValue(local.Address), remote.Port)`
        // 按 newPort 能查到（local.Address 恰为 tunIp 时）
        let cache = p.find_src_cache(u(TUN), NEW_PORT).unwrap();
        assert_eq!(cache.dst_port, 5201);
        // ★ 照抄的 C# 坑：accept 的 local.Address 是 proxySrc(10.18.18.0) → 查不到
        assert!(p.find_src_cache(u([10, 18, 18, 0]), NEW_PORT).is_none());

        // C# `ConnectAsync` 的登记：读包头 SrcAddr = tunIp / DstAddr = cache.DstAddr / Flags = Syn
        let key = p.add_accepted_connection(&cache);
        assert_eq!(key.src_port, 11111);
        assert_eq!(key.dst_port, 5201);
        let st = *p.connection(&key).unwrap();
        assert_eq!(st.hash_code, 7);
        assert_eq!(st.read_src_addr, u(TUN));
        assert_eq!(st.read_dst_addr, u(PEER));
        assert_eq!(st.read_src_port, 11111);
        assert_eq!(st.read_dst_port, 5201);
        assert_eq!(st.flags, SRC_FLAG_SYN);

        // 512K / 128K 门槛（严格大于 / 严格小于）
        let st = p.connection_mut(&key).unwrap();
        st.add_received(512 * 1024);
        assert!(!st.need_pause(), "正好 512K 不算 >");
        st.add_received(1);
        assert!(st.need_pause());
        st.receiving = false;
        assert!(!st.need_pause());
        assert!(!st.need_resume(), "512K+1 不小于 128K");
        st.received = 128 * 1024;
        assert!(!st.need_resume(), "正好 128K 不算 <（C# `Received < 128 * 1024`）");
        st.received = 128 * 1024 - 1;
        assert!(st.need_resume());
    }

    #[test]
    fn read_packet_header_layout_matches_csharp() {
        let p = SrcReadPacket::new();
        let b = p.as_bytes();
        assert_eq!(b.len(), SRC_READ_HEADER_SIZE);
        // 4 字节前缀在 TotalLength 设置前是 0
        assert_eq!(&b[0..4], &[0, 0, 0, 0]);
        // IPv4 头（ptr = buf+4）
        assert_eq!(b[4], 0x45, "Version=4 / IPHeadLength=20");
        assert_eq!(b[4 + 1], 0, "Dscp");
        assert_eq!(&b[4 + 4..4 + 8], &[0, 0, 0, 0], "Identification/Flags/FragOffset");
        assert_eq!(b[4 + 8], 64, "Ttl");
        assert_eq!(b[4 + 9], 6, "ProtocolType.Tcp");
        assert_eq!(&b[4 + 10..4 + 12], &[0x00, 0x01], "IPChecksum = 1");
        // TCP 头
        assert_eq!(&b[4 + 20 + 4..4 + 20 + 12], &[0u8; 8], "Seq = 0 / Cq = 0");
        assert_eq!(b[4 + 20 + 12], 0x50, "HeadLength = 20（DataOffset 5）");
        assert_eq!(b[4 + 20 + 13], SRC_FLAG_SYN, "Flags = Syn");
        assert_eq!(&b[4 + 20 + 14..4 + 20 + 16], &[0xff, 0xff], "WindowSize = 65535");
        assert_eq!(&b[4 + 20 + 16..4 + 20 + 18], &[0x00, 0x01], "PayloadChecksum = 1");

        // TotalLength = 0 → 前缀 42、IP 总长 40
        let mut p = SrcReadPacket::new();
        p.set_payload(&[]);
        assert_eq!(&p.as_bytes()[0..2], &42u16.to_be_bytes());
        assert_eq!(&p.as_bytes()[2..4], &[0, 0]);
        assert_eq!(&p.as_bytes()[6..8], &40u16.to_be_bytes());

        // 带 5 字节载荷 → 前缀 47(0x2F)、IP 总长 45
        p.set_payload(b"hello");
        let b = p.as_bytes();
        assert_eq!(b.len(), SRC_READ_HEADER_SIZE + 5);
        assert_eq!(&b[0..2], &(42u16 + 5).to_be_bytes());
        assert_eq!(&b[6..8], &(40u16 + 5).to_be_bytes());
        assert_eq!(p.payload(), b"hello");
    }

    #[test]
    fn read_packet_apply_conn_and_callback_retest_fields() {
        let st = SrcConnState {
            hash_code: 7,
            read_src_addr: u([10, 18, 18, 7]),
            read_dst_addr: u([10, 18, 18, 2]),
            read_src_port: 5201,
            read_dst_port: 11111,
            flags: SRC_FLAG_SYN_ACK,
            sending: true,
            receiving: true,
            received: 0,
            acked: false,
        };
        let mut p = SrcReadPacket::new();
        p.set_payload(b"stale");
        p.apply_conn(&st);
        p.set_flags(SRC_FLAG_SYN_ACK);
        assert_eq!(p.hash_code, 7);
        assert_eq!(p.src_addr(), u([10, 18, 18, 7]));
        assert_eq!(p.dst_addr(), u([10, 18, 18, 2]));
        assert_eq!(&p.as_bytes()[4 + 20..4 + 20 + 2], &5201u16.to_be_bytes());
        assert_eq!(&p.as_bytes()[4 + 20 + 2..4 + 20 + 4], &11111u16.to_be_bytes());
        assert_eq!(p.flags(), SRC_FLAG_SYN_ACK);
        assert!(p.payload().is_empty(), "apply_conn 清空载荷");
        assert_eq!(&p.as_bytes()[0..2], &42u16.to_be_bytes());
        // WindowSize 单独设（SendWindow）
        p.set_window_size(0);
        assert_eq!(p.window_size(), 0);
        p.set_window_size(1);
        assert_eq!(p.window_size(), 1);
    }

    #[test]
    fn is_src_read_frame_separates_read_frames_from_plain_ip_packets() {
        // 源代理读包帧（44 字节头 + 载荷、前缀 = 长度 - 2）→ true
        let mut p = SrcReadPacket::new();
        p.set_payload(b"hello");
        assert!(is_src_read_frame(p.as_bytes()));
        // TotalLength = 0 的空载荷帧也算
        p.set_payload(&[]);
        assert!(is_src_read_frame(p.as_bytes()));

        // 普通 IPv4/TCP 包（`frame[0] == 0x45`）→ false（前缀校验不过）
        let tcp = tcp(TUN, PEER, 11111, 5201, SRC_FLAG_SYN, 1, 0, 65535, &[]);
        assert!(!is_src_read_frame(&tcp));
        // 前缀被改坏 → false
        let mut bad = p.as_bytes().to_vec();
        bad[1] ^= 0xff;
        assert!(!is_src_read_frame(&bad));
        // 太短 → false
        assert!(!is_src_read_frame(&[0u8; 43]));
    }
}
