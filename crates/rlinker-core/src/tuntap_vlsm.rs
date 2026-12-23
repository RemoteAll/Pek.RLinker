//! VLSM（可变长子网）包钩子（对齐 C# `linker.messenger.tuntap\cidr\LinkerTunPacketHookVlsm.cs`）。
//!
//! 场景：两端网段大小不一（例：我方 10.0.0.0/24，对端 10.0.0.0/8）时，决定一个**收到的包**要不要写进本机网卡、
//! 以及一个**发出去的包**要不要发给对端（`Read` 钩子记录 NAT 反查表，`WriteAsync` 钩子做判决）。
//!
//! C# 侧的规则（照抄）：
//! - `Read(packet)`：仅当 `status == OneWay && enableSub` 且是 IPv4 的 UDP/TCP 时，
//!   把 `(srcIp, srcPort, dstIp, dstPort)` 记进 `natDic`（`LastTime = now`，已存在则刷新）；
//! - `WriteAsync(packet, originDstIp, srcId)`：`enableSub == false` → 放行（`None`）；
//!   否则 `Check`：
//!   - `networkDic[srcId]`（对端 `TuntapInfo` 的 vip/前缀）→ 对端网络 `srcNetwork/srcBroadcast`；
//!     我方 `ip/prefix` → `dstNetwork/dstBroadcast`；
//!   - `srcRange = srcNetwork <= dstNetwork && srcBroadcast >= dstBroadcast`（对端网段更大/覆盖我方）；
//!     `dstRange = dstNetwork <= srcNetwork && dstBroadcast >= srcBroadcast`（我方更大/覆盖对端）；
//!   - `eq = srcNetwork == dstNetwork`；
//!   - `eq` → 放行；`TwoWay` 且任一 Range → 放行；
//!     `OneWay`：`srcRange` → 放行；`dstRange` 且 `natDic` 里有反向键（`dst↔src`）→ 刷新时间并放行；
//!   - 其余 → 返回 `(add = None, del = Next | Write)`（= `(0, 9)`）：调用方把 `Next` 与 `Write` 清掉，
//!     循环 `break` 且**不写进网卡**（`ExecWriteHook`：`flags |= add; flags &= ~del;`，`Next` 没了就 break）。
//! - 每 5s 清一次 `natDic`：`now - LastTime > 2 小时` 的删掉。

use std::collections::HashMap;

use crate::tuntap_signal::{VLSM_ONE_WAY, VLSM_TWO_WAY};

/// C# `LinkerTunPacketHookFlags`。
pub const FLAG_NONE: u8 = 0;
/// 继续下一个钩子
pub const FLAG_NEXT: u8 = 1;
/// 读取端：发送到对端
pub const FLAG_SEND: u8 = 2;
/// 读取端：写回网卡
pub const FLAG_WRITE_BACK: u8 = 4;
/// 接收端：写入网卡
pub const FLAG_WRITE: u8 = 8;

/// C# `NatKey`（`(srcIp, srcPort, dstIp, dstPort)`，值都是 `NetworkHelper.ToValue` 语义的 u32）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NatKey {
    pub src_ip: u32,
    pub src_port: u16,
    pub dst_ip: u32,
    pub dst_port: u16,
}

impl NatKey {
    pub fn reverse(&self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

/// C# `CheckResult`（`Eq/SrcRange` 默认都是 `true` —— 解析不出包头时就落到「放行 + 相等」）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub eq: bool,
    pub src_range: bool,
    pub dst_range: bool,
    pub src_ip: u32,
    pub src_port: u16,
    pub dst_ip: u32,
    pub dst_port: u16,
}

impl Default for CheckResult {
    fn default() -> Self {
        Self {
            eq: true,
            src_range: true,
            dst_range: true,
            src_ip: 0,
            src_port: 0,
            dst_ip: 0,
            dst_port: 0,
        }
    }
}

/// 从 IPv4 的 UDP/TCP 包里取 `(srcIp, dstIp, srcPort, dstPort)`；非 IPv4 或非 UDP/TCP → `None`。
fn parse_tuple(packet: &[u8]) -> Option<(u32, u32, u16, u16)> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    let protocol = packet[9];
    if version != 4 || (protocol != 6 && protocol != 17) {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 4 {
        return None;
    }
    let src_ip = u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
    let dst_ip = u32::from_be_bytes([packet[16], packet[17], packet[18], packet[19]]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    Some((src_ip, dst_ip, src_port, dst_port))
}

/// C# `LinkerTunPacketHookVlsm` 的纯逻辑部分。
#[derive(Clone, Default)]
pub struct VlsmHook {
    /// 我方虚拟 IP（`NetworkHelper.ToValue`）
    pub ip: u32,
    /// 我方前缀值（掩码）
    pub prefix: u32,
    /// `TuntapVlsmStatus`
    pub status: u8,
    /// C# `enableSub`：VLSM 子网数量 > 0（`tuntapConfigTransfer.SubCount > 0`）
    pub enable_sub: bool,
    /// `networkDic`：对端机 ID → (它的 vip 值, 它的前缀值)
    pub networks: HashMap<String, (u32, u32)>,
    /// `natDic`：五元组 → `LastTime`（Unix 毫秒或秒，与调用方一致即可）
    pub nat: HashMap<NatKey, i64>,
}

impl VlsmHook {
    pub fn new() -> Self {
        Self::default()
    }

    /// `tuntapConfigTransfer.OnUpdate`：更新我方 ip/前缀/状态；`status` 变了就清 `natDic`。
    pub fn update_config(&mut self, ip: u32, prefix: u32, status: u8, enable_sub: bool) {
        if status != self.status {
            self.nat.clear();
        }
        self.ip = ip;
        self.prefix = prefix;
        self.status = status;
        self.enable_sub = enable_sub;
    }

    /// C# `Clear()`（`TuntapDecenter.OnClear`）。
    pub fn clear(&mut self) {
        self.networks.clear();
        self.nat.clear();
    }

    /// C# `AddRoute()`（`TuntapDecenter.OnChanged`）：用 decenter 的对端表重建 `networkDic`。
    /// 入参：`(机 ID, 它的 vip 值, 它的前缀值)`。
    pub fn add_route(&mut self, infos: &[(String, u32, u32)]) {
        let new_keys: Vec<&str> = infos.iter().map(|(id, _, _)| id.as_str()).collect();
        for (id, ip, prefix) in infos {
            self.networks.insert(id.clone(), (*ip, *prefix));
        }
        let stale: Vec<String> = self
            .networks
            .keys()
            .filter(|k| !new_keys.contains(&k.as_str()))
            .cloned()
            .collect();
        for k in stale {
            self.networks.remove(&k);
        }
    }

    /// C# `Read(packet)`：仅 `OneWay && enableSub` 时记录 NAT 五元组；返回值恒为 `None`。
    pub fn read(&mut self, packet: &[u8], now: i64) -> u8 {
        if self.status == VLSM_ONE_WAY && self.enable_sub {
            if let Some((src_ip, dst_ip, src_port, dst_port)) = parse_tuple(packet) {
                let key = NatKey {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                };
                self.nat.insert(key, now);
            }
        }
        FLAG_NONE
    }

    /// C# `Check(packet, originDstIp, srcId)`。
    pub fn check(&self, packet: &[u8], src_id: &str) -> CheckResult {
        if let (Some((src_ip, dst_ip, src_port, dst_port)), Some(&(peer_ip, peer_prefix))) =
            (parse_tuple(packet), self.networks.get(src_id))
        {
            let src_network = peer_ip & peer_prefix;
            let src_broadcast = peer_ip | !peer_prefix;
            let dst_network = self.ip & self.prefix;
            let dst_broadcast = self.ip | !self.prefix;
            let src_range = src_network <= dst_network && src_broadcast >= dst_broadcast;
            let dst_range = dst_network <= src_network && dst_broadcast >= src_broadcast;
            return CheckResult {
                eq: src_network == dst_network,
                src_range,
                dst_range,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            };
        }
        CheckResult::default()
    }

    /// C# `WriteAsync(packet, originDstIp, srcId)`：返回 `(add, del)` 钩子标志。
    /// 放行 = `(0, 0)`；拦下（不写网卡）= `(0, NEXT | WRITE)`。
    pub fn write(&mut self, packet: &[u8], src_id: &str, now: i64) -> (u8, u8) {
        if !self.enable_sub {
            return (FLAG_NONE, FLAG_NONE);
        }
        let r = self.check(packet, src_id);
        if r.eq {
            return (FLAG_NONE, FLAG_NONE);
        }
        if self.status == VLSM_TWO_WAY && (r.src_range || r.dst_range) {
            return (FLAG_NONE, FLAG_NONE);
        }
        if self.status == VLSM_ONE_WAY {
            if r.src_range {
                return (FLAG_NONE, FLAG_NONE);
            }
            if r.dst_range {
                let rev = NatKey {
                    src_ip: r.dst_ip,
                    src_port: r.dst_port,
                    dst_ip: r.src_ip,
                    dst_port: r.src_port,
                };
                if self.nat.contains_key(&rev) {
                    self.nat.insert(rev, now);
                    return (FLAG_NONE, FLAG_NONE);
                }
            }
        }
        (FLAG_NONE, FLAG_NEXT | FLAG_WRITE)
    }

    /// C# `ClearTask`（每 5s）：清掉 2 小时没动的 `natDic` 条目。返回清掉的条数。
    pub fn cleanup(&mut self, now: i64, unit_ms: i64) -> usize {
        if self.nat.is_empty() {
            return 0;
        }
        let limit = 60 * 60 * 2 * 1000 / unit_ms.max(1);
        let before = self.nat.len();
        self.nat.retain(|_, t| now - *t <= limit);
        before - self.nat.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vnet;

    fn v(s: &str) -> u32 {
        let p: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
        u32::from_be_bytes([p[0], p[1], p[2], p[3]])
    }

    /// 造一个 IPv4 TCP/UDP 包（20 字节 IP 头 + 8 字节 UDP 头，端口取自参数）。
    fn pkt(src: &str, dst: &str, sport: u16, dport: u16, proto: u8) -> Vec<u8> {
        let s: Vec<u8> = src.split('.').map(|x| x.parse().unwrap()).collect();
        let d: Vec<u8> = dst.split('.').map(|x| x.parse().unwrap()).collect();
        let mut payload = Vec::new();
        payload.extend_from_slice(&sport.to_be_bytes());
        payload.extend_from_slice(&dport.to_be_bytes());
        payload.extend_from_slice(&[0, 0, 0, 0]); // 长度 + 校验和占位
        vnet::build_ipv4_proto(
            std::net::Ipv4Addr::new(s[0], s[1], s[2], s[3]),
            std::net::Ipv4Addr::new(d[0], d[1], d[2], d[3]),
            proto,
            &payload,
        )
    }

    #[test]
    fn vlsm_one_way_blocks_and_nat_reverse_allows() {
        // ① 对端网段更大：我方 10.1.0.1/24（网络 10.1.0.0），对端 10.1.0.2/8（网络 10.0.0.0）
        //   → eq=false、srcRange=true → OneWay 放行（None）
        let mut h = VlsmHook::new();
        h.update_config(v("10.1.0.1"), 0xffff_ff00, VLSM_ONE_WAY, true);
        h.add_route(&[("B".to_string(), v("10.1.0.2"), 0xff00_0000)]);
        let p_in = pkt("10.1.0.2", "10.1.0.1", 1234, 5678, 17);
        assert_eq!(h.write(&p_in, "B", 1000), (FLAG_NONE, FLAG_NONE));

        // ② 我方网段更大：我方 10.0.0.1/8（网络 10.0.0.0），对端 10.1.0.2/16（网络 10.1.0.0）
        //   → eq=false（网络号不同）、dstRange=true → 无 NAT 反查则 Next|Write（9，不写网卡）
        let mut h2 = VlsmHook::new();
        h2.update_config(v("10.0.0.1"), 0xff00_0000, VLSM_ONE_WAY, true);
        h2.add_route(&[("B".to_string(), v("10.1.0.2"), 0xffff_0000)]);
        let p = pkt("10.1.0.2", "10.0.0.1", 1234, 5678, 17);
        assert_eq!(h2.write(&p, "B", 1000), (FLAG_NONE, FLAG_NEXT | FLAG_WRITE));

        // ③ 如果之前我们发给过对端，Read 记下正向五元组 → 回包的反向键命中 → 放行并刷新时间
        let mut h3 = h2.clone();
        let p_out = pkt("10.0.0.1", "10.1.0.2", 5678, 1234, 17);
        h3.read(&p_out, 900);
        assert_eq!(h3.nat.len(), 1);
        assert_eq!(h3.write(&p, "B", 1000), (FLAG_NONE, FLAG_NONE));
        assert_eq!(h3.nat.values().next().copied(), Some(1000));
    }

    #[test]
    fn vlsm_two_way_and_eq_and_disabled() {
        let mut h = VlsmHook::new();
        h.update_config(v("10.0.0.1"), 0xffff_ff00, VLSM_TWO_WAY, true);
        h.add_route(&[("B".to_string(), v("10.0.0.2"), 0xff00_0000)]);
        // TwoWay：任一 Range → 放行
        let p = pkt("10.0.0.2", "10.0.0.1", 1, 2, 6);
        assert_eq!(h.write(&p, "B", 1000), (FLAG_NONE, FLAG_NONE));
        // 同网络号 → 放行
        h.add_route(&[("B".to_string(), v("10.0.0.2"), 0xffff_ff00)]);
        assert_eq!(h.write(&p, "B", 1000), (FLAG_NONE, FLAG_NONE));
        // enable_sub 关掉 → 一律放行
        h.enable_sub = false;
        h.update_config(v("10.0.0.1"), 0xffff_ff00, VLSM_ONE_WAY, false);
        h.add_route(&[("B".to_string(), v("10.0.0.2"), 0xffff_ff00)]);
        assert_eq!(h.write(&p, "B", 1000), (FLAG_NONE, FLAG_NONE));
        // 非法包（非 IPv4 / 非 UDP/TCP）→ Check 默认 (eq=true) → 放行
        let bad = vec![0u8; 20];
        assert_eq!(h.check(&bad, "B"), CheckResult::default());
        assert_eq!(h.write(&bad, "B", 1000), (FLAG_NONE, FLAG_NONE));
    }

    #[test]
    fn vlsm_nat_cleanup_after_two_hours() {
        let mut h = VlsmHook::new();
        h.update_config(v("10.0.0.1"), 0xffff_ff00, VLSM_ONE_WAY, true);
        let p = pkt("10.0.0.1", "10.0.0.2", 1000, 2000, 17);
        h.read(&p, 0);
        assert_eq!(h.nat.len(), 1);
        // 单位 ms：2 小时 = 7200000ms；没超就留着
        assert_eq!(h.cleanup(7_199_999, 1), 0);
        assert_eq!(h.nat.len(), 1);
        // 超了 → 删掉
        assert_eq!(h.cleanup(7_200_001, 1), 1);
        assert!(h.nat.is_empty());
    }
}
