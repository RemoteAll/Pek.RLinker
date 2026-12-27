//! 防火墙规则引擎（对齐 C# `linker.nat\LinkerFirewall.cs`）。
//!
//! C# 注释：**开启后默认阻止** —— 规则按顺序匹配，命中取 `Action`（`Allow = 1` / `Deny = 2`）；
//! 一条都不中 → `false`（拒绝）；`state != Enabled` 时 `Check` 恒 `true`（放行）。
//!
//! 对应 C# 的调用点：
//! - `Check(srcId, packet)`：入向（对端发来的包）先看「出站标记缓存」`cacheSrcMap` 是否 `Out`（= 本机先发起的连接，
//!   由 `AddAllow(packet)` 记），否则再按规则查；
//! - `Check(srcId, ip, port, protocol)`：`forward` / `socks5` 目标检查（本模块提供，接线在后续步骤）。

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use crate::firewall_signal::{
    FirewallRuleInfo, FIREWALL_ACTION_ALLOW, FIREWALL_PROTOCOL_TCP, FIREWALL_PROTOCOL_UDP,
    FIREWALL_STATE_DISABLED, FIREWALL_STATE_ENABLED,
};
use crate::tuntap::{to_prefix_value, to_value};

/// C# `DstKey(srcId, dstIp, dstPort, protocol)`。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DstKey {
    src_id: String,
    dst_ip: u32,
    dst_port: u16,
    protocol: u8,
}

/// C# `SrcKey(srcIp, srcPort, dstIp, dstPort, protocol)`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SrcKey {
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    protocol: u8,
}

/// C# `SrcCacheType`（`In = 0` / `Out = 1`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SrcCacheType {
    In,
    Out,
}

/// C# `LinkerFirewallRuleBuildInfo`（`BuildRules` 解析后的形态）。
#[derive(Clone, Debug)]
struct RuleBuild {
    src_id: String,
    src_ids: Option<HashSet<String>>,
    dst_network: u32,
    dst_prefix_mask: u32,
    dst_port_start: i32,
    dst_port_end: i32,
    dst_ports: HashSet<i32>,
    protocol: u8,
    action: i32,
}

impl RuleBuild {
    /// C# `BuildRules` 里的 `rules.Select(...)` 主体（解析失败返回 `None` = C# 的 catch → null）。
    fn compile(c: &FirewallRuleInfo) -> Option<Self> {
        let mut port_start: i32 = 0;
        let mut port_end: i32 = 65535;
        let mut ports: HashSet<i32> = HashSet::new();
        let dp = c.dst_port.trim();
        if dp != "0" && dp != "*" {
            if dp.contains('-') {
                let mut it = dp.split('-');
                port_start = it.next()?.trim().parse().ok()?;
                port_end = it.next()?.trim().parse().ok()?;
            } else if dp.contains(',') {
                for s in dp.split(',') {
                    ports.insert(s.trim().parse().ok()?);
                }
                // ★ 与 C# 的**有意差异**（C# 缺陷，不照抄）：C# 逗号列表时 `portStart/portEnd` 仍是默认
                // `0/65535`，而匹配条件是 `(范围内) || DstPorts.Contains(port)` → 逗号列表等于**全部端口**。
                // 这里把“范围”清空（`0..=-1`），只靠 `dst_ports` 命中（已记审计 §五）。
                port_start = 0;
                port_end = -1;
            } else {
                let p: i32 = dp.parse().ok()?;
                port_start = p;
                port_end = p;
            }
        }

        let mut ip = [0u8, 0, 0, 0];
        let mut prefix_length: u8 = 0;
        let dc = c.dst_cidr.trim();
        if dc != "0" && dc != "*" {
            let mut it = dc.split('/');
            let addr: Ipv4Addr = it.next()?.trim().parse().ok()?;
            ip = addr.octets();
            prefix_length = 32;
            if let Some(p) = it.next() {
                prefix_length = p.trim().parse().ok()?;
                if prefix_length > 32 {
                    prefix_length = 32;
                }
            }
        }

        // C# `c.SrcId.Split(',').Distinct()`：> 1 个 → 用集合（`SrcId` 置空）；否则单值
        let mut ids: Vec<&str> = Vec::new();
        for s in c.src_id.split(',') {
            if !ids.contains(&s) {
                ids.push(s);
            }
        }
        let (src_id, src_ids) = if ids.len() > 1 {
            (
                String::new(),
                Some(ids.iter().map(|s| s.to_string()).collect::<HashSet<_>>()),
            )
        } else {
            (c.src_id.clone(), None)
        };

        let mask = to_prefix_value(prefix_length);
        Some(Self {
            src_id,
            src_ids,
            dst_network: to_value(&ip) & mask,
            dst_prefix_mask: mask,
            dst_port_start: port_start,
            dst_port_end: port_end,
            dst_ports: ports,
            protocol: c.protocol,
            action: c.action,
        })
    }
}

/// 从 IPv4 包取 `(src, dst, src_port, dst_port)`（TCP/UDP 才有端口；返回 `None` 表示不是 IPv4 TCP/UDP）。
fn tcp_udp_tuple(packet: &[u8]) -> Option<([u8; 4], [u8; 4], u16, u16, u8)> {
    if packet.len() < 20 {
        return None;
    }
    let version = (packet[0] >> 4) & 0x0f;
    let protocol = packet[9];
    if version != 4 || (protocol != 6 && protocol != 17) {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 4 {
        return None;
    }
    let src = [packet[12], packet[13], packet[14], packet[15]];
    let dst = [packet[16], packet[17], packet[18], packet[19]];
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    Some((src, dst, src_port, dst_port, protocol))
}

/// C# `LinkerFirewall`。
#[derive(Debug)]
pub struct Firewall {
    cache_dst: HashMap<DstKey, bool>,
    cache_src: HashMap<SrcKey, (SrcCacheType, u64)>,
    rules: Vec<RuleBuild>,
    state: i32,
    version: u64,
}

impl Default for Firewall {
    fn default() -> Self {
        Self::new()
    }
}

impl Firewall {
    pub fn new() -> Self {
        Self {
            cache_dst: HashMap::new(),
            cache_src: HashMap::new(),
            rules: Vec::new(),
            // C# `LinkerFirewall.state = LinkerFirewallState.Disabled`（默认关）
            state: FIREWALL_STATE_DISABLED,
            version: 1,
        }
    }

    /// C# `SetState(state)`（`0 = Enabled` / `1 = Disabled`）+ 版本号 +1。
    pub fn set_state(&mut self, state: i32) {
        self.state = state;
        self.version += 1;
    }

    pub fn state(&self) -> i32 {
        self.state
    }

    /// C# `VersionManager.Version` 的等价计数（每次 `SetState`/`BuildRules` +1）。
    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn is_enabled(&self) -> bool {
        self.state == FIREWALL_STATE_ENABLED
    }

    /// C# `BuildRules(rules)`：解析规则（解析失败的跳过），清两张缓存，版本 +1。
    pub fn build_rules(&mut self, rules: &[FirewallRuleInfo]) {
        self.cache_dst.clear();
        self.cache_src.clear();
        self.version += 1;
        if rules.is_empty() {
            self.rules.clear();
            return;
        }
        self.rules = rules.iter().filter_map(RuleBuild::compile).collect();
    }

    /// C# `AddAllow(packet)`：本机发起的连接（出向）记进 `cacheSrcMap`（`Type = Out`），回程放行。
    pub fn add_allow(&mut self, packet: &[u8], now_ms: u64) {
        if self.state != FIREWALL_STATE_ENABLED {
            return;
        }
        let Some((src, dst, src_port, dst_port, protocol)) = tcp_udp_tuple(packet) else {
            return;
        };
        let key = SrcKey {
            src_ip: to_value(&src),
            src_port,
            dst_ip: to_value(&dst),
            dst_port,
            protocol,
        };
        let e = self
            .cache_src
            .entry(key)
            .or_insert((SrcCacheType::Out, now_ms));
        // C# `AddAllow`：`TryAdd` 只在新键时写入 `Type = Out`；已存在只刷新 `LastTime`
        e.1 = now_ms;
    }

    /// C# `Check(srcId, packet)`：入向包检查（非 IPv4 TCP/UDP 直接放行）。
    pub fn check_packet(&mut self, src_id: &str, packet: &[u8], now_ms: u64) -> bool {
        if self.state != FIREWALL_STATE_ENABLED {
            return true;
        }
        let Some((src, dst, src_port, dst_port, protocol)) = tcp_udp_tuple(packet) else {
            return true;
        };
        let dst_addr = to_value(&dst);
        // C# `SrcKey key = new SrcKey(DstAddr, DstPort, SrcAddr, SrcPort, Protocol)`：
        // 入向的「源」是包的目的地址/端口（对端视角的那次连接）
        let key = SrcKey {
            src_ip: dst_addr,
            src_port: dst_port,
            dst_ip: to_value(&src),
            dst_port: src_port,
            protocol,
        };
        let (kind, _) = {
            let e = self
                .cache_src
                .entry(key)
                .or_insert((SrcCacheType::In, now_ms));
            e.1 = now_ms;
            *e
        };
        if kind == SrcCacheType::Out {
            return true;
        }
        self.check(src_id, dst_addr, dst_port, protocol)
    }

    /// C# 私有 `Check(srcId, ip, port, protocol)`：按顺序匹配规则，结果进 `cacheDstMap`。
    pub fn check(&mut self, src_id: &str, ip: u32, port: u16, protocol: u8) -> bool {
        if self.state != FIREWALL_STATE_ENABLED {
            return true;
        }
        let proto_bit = match protocol {
            6 => FIREWALL_PROTOCOL_TCP,
            17 => FIREWALL_PROTOCOL_UDP,
            _ => 0,
        };
        let key = DstKey {
            src_id: src_id.to_string(),
            dst_ip: ip,
            dst_port: port,
            protocol,
        };
        if let Some(v) = self.cache_dst.get(&key) {
            return *v;
        }
        let mut matched: Option<bool> = None;
        for item in &self.rules {
            let src_ok = match &item.src_ids {
                None => item.src_id == "*" || item.src_id == src_id,
                Some(set) => set.contains("*") || set.contains(src_id),
            };
            let net_ok = (ip & item.dst_prefix_mask) == item.dst_network;
            let p = port as i32;
            let port_ok = (p >= item.dst_port_start && p <= item.dst_port_end)
                || item.dst_ports.contains(&p);
            let proto_ok = (item.protocol & proto_bit) == proto_bit;
            if src_ok && net_ok && port_ok && proto_ok {
                matched = Some(item.action == FIREWALL_ACTION_ALLOW);
                break;
            }
        }
        let value = matched.unwrap_or(false); // C# 一条都不中 → false（默认阻止）
        self.cache_dst.insert(key, value);
        value
    }

    /// C# `ClearTask`：`cacheSrcMap` 里超过 **2 小时** 没刷新的项删掉。
    pub fn clear_expired_src_cache(&mut self, now_ms: u64) {
        const TTL: u64 = 2 * 60 * 60 * 1000;
        self.cache_src.retain(|_, (_, last)| now_ms.saturating_sub(*last) <= TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall_signal::{FIREWALL_ACTION_DENY, FIREWALL_PROTOCOL_ALL};

    fn rule(src_id: &str, cidr: &str, port: &str, protocol: u8, action: i32) -> FirewallRuleInfo {
        FirewallRuleInfo {
            src_id: src_id.to_string(),
            dst_cidr: cidr.to_string(),
            dst_port: port.to_string(),
            protocol,
            action,
            ..Default::default()
        }
    }

    fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from_be_bytes([a, b, c, d])
    }

    fn tcp_packet(src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16, protocol: u8) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[9] = protocol;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn disabled_passes_everything_and_enabled_defaults_to_deny() {
        let mut fw = Firewall::new();
        assert_eq!(fw.state(), FIREWALL_STATE_DISABLED);
        assert!(fw.check("A", ip(192, 168, 1, 9), 80, 6), "未开启防火墙 → 恒放行");
        assert!(fw.check_packet("A", &tcp_packet([1, 1, 1, 1], 1234, [10, 18, 18, 2], 80, 6), 0));

        fw.set_state(FIREWALL_STATE_ENABLED);
        assert!(fw.is_enabled());
        assert!(!fw.check("A", ip(192, 168, 1, 9), 80, 6), "开启后无规则 → 默认阻止");
    }

    #[test]
    fn rules_match_in_order_with_cidr_port_protocol_and_srcid() {
        let mut fw = Firewall::new();
        fw.set_state(FIREWALL_STATE_ENABLED);
        fw.build_rules(&[
            rule("A", "192.168.1.0/24", "80", FIREWALL_PROTOCOL_TCP, FIREWALL_ACTION_ALLOW),
            rule("*", "10.0.0.0/8", "8000-8080", FIREWALL_PROTOCOL_UDP, FIREWALL_ACTION_ALLOW),
            rule("A,B", "172.16.0.0/16", "80,443", FIREWALL_PROTOCOL_ALL, FIREWALL_ACTION_ALLOW),
            // 同网段但 Deny：排在前面的 Allow 命中就不会走到这里（顺序敏感）
            rule("A", "192.168.1.0/24", "80", FIREWALL_PROTOCOL_TCP, FIREWALL_ACTION_DENY),
        ]);
        // 基本命中
        assert!(fw.check("A", ip(192, 168, 1, 9), 80, 6));
        // 端口不匹配
        assert!(!fw.check("A", ip(192, 168, 1, 9), 81, 6));
        // 源 ID 不匹配（规则只给 A）
        assert!(!fw.check("B", ip(192, 168, 1, 9), 80, 6));
        // 协议不匹配：TCP 规则对 UDP 不生效
        assert!(!fw.check("A", ip(192, 168, 1, 9), 80, 17));
        // 端口区间 + 通配源 ID（UDP 8000-8080）
        assert!(fw.check("谁", ip(10, 1, 2, 3), 8000, 17));
        assert!(fw.check("谁", ip(10, 1, 2, 3), 8080, 17));
        assert!(!fw.check("谁", ip(10, 1, 2, 3), 8081, 17));
        // 多源 ID（A,B）+ 端口列表（80,443）+ 协议 All
        assert!(fw.check("B", ip(172, 16, 5, 5), 443, 6));
        assert!(fw.check("A", ip(172, 16, 5, 5), 80, 17));
        assert!(!fw.check("C", ip(172, 16, 5, 5), 80, 6));
        assert!(!fw.check("A", ip(172, 16, 5, 5), 8080, 6));
    }

    #[test]
    fn wildcard_rule_and_deny_action() {
        let mut fw = Firewall::new();
        fw.set_state(FIREWALL_STATE_ENABLED);
        fw.build_rules(&[
            rule("*", "0.0.0.0/0", "0", FIREWALL_PROTOCOL_ALL, FIREWALL_ACTION_ALLOW),
            rule("A", "10.0.0.0/8", "*", FIREWALL_PROTOCOL_ALL, FIREWALL_ACTION_DENY),
        ]);
        // 第一条通配 Allow 先命中 → 哪怕第二条 Deny 更具体，也按顺序 Allow
        assert!(fw.check("A", ip(10, 0, 0, 1), 12345, 6));
        // 仅 Deny 规则（把通配 Allow 拿掉）→ 命中 Deny → false
        fw.build_rules(&[rule("A", "10.0.0.0/8", "*", FIREWALL_PROTOCOL_ALL, FIREWALL_ACTION_DENY)]);
        assert!(!fw.check("A", ip(10, 0, 0, 1), 12345, 6));
        assert!(!fw.check("A", ip(11, 0, 0, 1), 12345, 6), "不命中 → 默认阻止");
    }

    #[test]
    fn add_allow_marks_outbound_and_check_packet_allows_reply() {
        let mut fw = Firewall::new();
        fw.set_state(FIREWALL_STATE_ENABLED);
        fw.build_rules(&[]); // 无规则 = 默认拒绝
        let inbound = tcp_packet([192, 168, 1, 9], 50000, [10, 18, 18, 2], 80, 6);
        // 本机出向先发生（AddAllow 记成 Out）
        let outbound = tcp_packet([10, 18, 18, 2], 80, [192, 168, 1, 9], 50000, 6);
        fw.add_allow(&outbound, 1_000);
        // 回程入向 → 命中 Out 缓存 → 放行（即使没有规则）
        assert!(fw.check_packet("A", &inbound, 1_100));
        // 别的流仍拒绍（没有标记、也没有规则）
        let other = tcp_packet([192, 168, 1, 9], 50001, [10, 18, 18, 2], 80, 6);
        assert!(!fw.check_packet("A", &other, 1_100));
        // 非 IPv4 TCP/UDP（ICMP 1）直接放行
        let icmp = tcp_packet([192, 168, 1, 9], 0, [10, 18, 18, 2], 0, 1);
        assert!(fw.check_packet("A", &icmp, 1_100));
    }

    #[test]
    fn caches_and_version_behave_like_csharp() {
        let mut fw = Firewall::new();
        fw.set_state(FIREWALL_STATE_ENABLED);
        let v1 = fw.version();
        fw.build_rules(&[rule("*", "10.0.0.0/8", "0", FIREWALL_PROTOCOL_ALL, FIREWALL_ACTION_ALLOW)]);
        let v2 = fw.version();
        assert!(v2 > v1, "BuildRules 让版本号 +1");
        assert!(fw.check("A", ip(10, 0, 0, 1), 1234, 6));
        // 缓存命中：改规则（清缓存）才生效
        fw.build_rules(&[]);
        assert!(fw.version() > v2);
        assert!(!fw.check("A", ip(10, 0, 0, 1), 1234, 6));

        // `clear_expired_src_cache`：2 小时内的保留、超过的删掉
        fw.build_rules(&[]);
        let out = tcp_packet([10, 18, 18, 2], 80, [192, 168, 1, 9], 50000, 6);
        fw.add_allow(&out, 1_000);
        let inbound = tcp_packet([192, 168, 1, 9], 50000, [10, 18, 18, 2], 80, 6);
        let t1 = 1_000 + 60 * 60 * 1000;
        assert!(fw.check_packet("A", &inbound, t1), "2 小时内 → Out 标记还在");
        // 注意 `check_packet` 会把该条目的 LastTime 刷成 t1，所以要再等 2 小时才过期
        fw.clear_expired_src_cache(t1 + 2 * 60 * 60 * 1000 + 1);
        assert!(
            !fw.check_packet("A", &inbound, t1 + 2 * 60 * 60 * 1000 + 2),
            "过期后 Out 标记被清 → 回到默认阻止"
        );
    }
}
