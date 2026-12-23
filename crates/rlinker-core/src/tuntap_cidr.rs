//! 虚拟网卡的 CIDR 分发（对齐 C# `linker.messenger.tuntap\cidr\TuntapCidrDecenterManager.cs`）。
//!
//! 两张表：
//! - `cidr: IpCidrManager<String>`（`TuntapCidrDecenterManager.cidrManager`）：网段 → 机 ID，
//!   附带 `DstIp`（对端虚拟 IP）与 `DstPrefixValue`（对端前缀值）；
//! - `conns: CidrConnectionTable`（`tuntapCidrConnectionManager`）：IP → 机 ID（已建立的隧道表）。
//!
//! 关键方法（语义照抄 C#）：
//! - `set_ips(&ips)`：先按每条 LAN 的 `(network, mask, machine)` 清掉别的机器的旧条目，再把它们加进 CIDR 表；
//! - `set_ip(machine, ip, prefix_value)`：把某机虚拟 IP 以 `/32` 加进 CIDR 表，并清掉表里属于别的机器的同 IP；
//! - `remove_ip(machine)`：删掉该机的所有 CIDR 条目 + 隧道表里该机的条目；
//! - `find_value(ip)`：按 CIDR 表查 `(机 ID, DstIp, DstPrefixValue)`。

use crate::cidr::{CidrAddInfo, IpCidrManager};
use crate::tuntap::{
    to_network_value, to_prefix_value, to_value, CidrConnectionTable,
};
use crate::tuntap_signal::{LanIpAddress, LanIpAddressList, TuntapInfo};

/// C# `TuntapCidrDecenterManager` 的纯逻辑部分。
#[derive(Default, Debug)]
pub struct TuntapCidrDecenter {
    cidr: IpCidrManager<String>,
    conns: CidrConnectionTable,
}

impl TuntapCidrDecenter {
    pub fn new() -> Self {
        Self::default()
    }

    /// C# `SetIPs(List<TuntapVeaLanIPAddressList>)`。
    pub fn set_ips(&mut self, ips: &[LanIpAddressList]) {
        // ① 把「网段内属于别的机器」的隧道表条目删掉
        for list in ips {
            for item in &list.ips {
                self.conns
                    .remove_not_machine_network(item.network, item.mask_value, &list.machine_id);
            }
        }
        // ② 加进 CIDR 表
        for list in ips {
            let items: Vec<CidrAddInfo<String>> = list
                .ips
                .iter()
                .map(|c| CidrAddInfo {
                    ip_address: c.ip_address,
                    prefix_length: c.prefix_length,
                    dst_ip: list.dst_ip,
                    dst_prefix_value: list.dst_prefix_value,
                    value: list.machine_id.clone(),
                })
                .collect();
            self.cidr.add_many(items);
        }
    }

    /// C# `SetIP(machineId, ip, prefixValue)`：虚拟 IP 以 `/32` 加表。
    pub fn set_ip(&mut self, machine_id: &str, ip: u32, prefix_value: u32) {
        self.cidr.add(CidrAddInfo {
            ip_address: ip,
            prefix_length: 32,
            dst_ip: ip,
            dst_prefix_value: prefix_value,
            value: machine_id.to_string(),
        });
        self.conns.remove_not_machine(ip, machine_id);
    }

    /// C# `RemoveIP(machineId)`：删掉该机的 CIDR 条目与隧道表条目。
    pub fn remove_ip(&mut self, machine_id: &str) {
        self.cidr.delete(&machine_id.to_string(), |a, b| a == b);
        self.conns.remove_machine(machine_id);
    }

    /// C# `FindValue(ip, out value, out dst, out prefix)`。
    pub fn find_value(&self, ip: u32) -> Option<(String, u32, u32)> {
        let item = self.cidr.find_value(ip)?;
        Some((item.value.clone(), item.dst_ip, item.dst_prefix_value))
    }

    /// C# `CidrRoutes`（`cidrManager.Routes` 的键 → 机 ID）。
    pub fn cidr_routes(&self) -> Vec<(String, String)> {
        self.cidr
            .routes()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// C# `Clear()`：两张表都清。
    pub fn clear(&mut self) {
        self.cidr.clear();
        self.conns.clear();
    }

    /// 隧道表（`TuntapCidrConnectionManager`）的只读访问（`try_get` 用）。
    pub fn tunnel_lookup(&self, ip: u32) -> Option<&str> {
        self.conns.try_get(ip)
    }

    /// 登记「该 IP 走哪个对端」（宿主在隧道建立后调用，C# `TuntapCidrConnectionManager.Add`）。
    pub fn add_ip(&mut self, ip: u32, machine_id: &str) {
        self.conns.add(ip, machine_id);
    }
}

/// C# `TuntapCidrDecenterManager.AddRoute` 的系统路由差异（`LinkerTunDeviceRouteItemComparer`
/// 比 `Address && PrefixLength`）：
/// `remove = 上次有、这次没有`（`routeItems.Except(_routeItems)` → `RemoveRoute`）；
/// `add = 这次有、上次没有`（C# 是 `AddRoute(_routeItems)` 整表重加，这里只加新增项，效果等价且不刷重复路由错误）。
///
/// 参数为 `(网段, 前缀)`（网段即 C# `ToNetworkIP(Address, PrefixLength)` 的结果）。
pub fn route_items_diff(
    old: &[(u32, u8)],
    new: &[(u32, u8)],
) -> (Vec<(u32, u8)>, Vec<(u32, u8)>) {
    let remove: Vec<(u32, u8)> = old.iter().filter(|x| !new.contains(x)).cloned().collect();
    let add: Vec<(u32, u8)> = new.iter().filter(|x| !old.contains(x)).cloned().collect();
    (remove, add)
}

/// C# `TuntapCidrDecenterManager.ParseIPs(infos)`：按对端上报的 `TuntapInfo` 生成每机的 LAN 列表。
///
/// 规则（逐条照抄 C#）：
/// 1. `hashSet` 先放 `wan`，再放所有（含自己）的 `IP` 与其 `ToNetworkValue(IP, PrefixLength)`；
/// 2. 取 `MachineId != my_id` 且 `Available` 的，先按 IP 升序、再按 `Status` 降序（两次稳定排序）；
/// 3. 每个 LAN：`Disabled == false && IP != 0.0.0.0` 才考虑；
///    `sameWan = wan == c.wan && d.MapIP == 0.0.0.0 && d.IP != d.MapIP`（后者已由 IP != 0 保证）；
///    `exclude = exclude 里有 e 使 ToNetworkValue(e, d.PrefixLength) == network`；
///    `exists = hashSet 里有 network 或 ip`；
///    `d.exists = sameWan || exclude || exists`，**并把 network/ip 加入 hashSet**（无论是否冲突）；
/// 4. 只把 `!d.exists` 的 LAN 转成 `LanIpAddress`（掩码/网络号/广播按 C# `ParseIPAddress`）。
pub fn parse_ips(
    infos: &mut [TuntapInfo],
    my_id: &str,
    wan: u32,
    exclude: &[u32],
) -> Vec<LanIpAddressList> {
    use std::collections::HashSet;

    let mut set: HashSet<u32> = HashSet::new();
    set.insert(wan);
    for info in infos.iter() {
        let v = to_value(&info.ip.unwrap_or([0, 0, 0, 0]));
        set.insert(v);
        set.insert(to_network_value(v, info.prefix_length));
    }

    // 先按 IP 升序，再按 Status 降序（稳定排序 → 同 Status 保持 IP 升序）
    let mut order: Vec<usize> = (0..infos.len()).collect();
    order.sort_by_key(|i| to_value(&infos[*i].ip.unwrap_or([0, 0, 0, 0])));
    order.sort_by(|a, b| infos[*b].status.cmp(&infos[*a].status));

    let mut out = Vec::new();
    for idx in order {
        let c = &mut infos[idx];
        if c.machine_id == my_id || !c.available {
            continue;
        }
        let c_wan = to_value(&c.wan.unwrap_or([0, 0, 0, 0]));
        let mut ips = Vec::new();
        for d in c.lans.iter_mut() {
            let d_ip = d.ip.unwrap_or([0, 0, 0, 0]);
            if d.disabled || d_ip == [0, 0, 0, 0] {
                continue;
            }
            let ipv = to_value(&d_ip);
            let mask = to_prefix_value(d.prefix_length);
            let network = ipv & mask;
            let map_ip = d.map_ip.unwrap_or([0, 0, 0, 0]);
            let same_wan = wan == c_wan && map_ip == [0, 0, 0, 0] && d_ip != map_ip;
            let excluded = exclude
                .iter()
                .any(|e| to_network_value(*e, d.prefix_length) == network);
            let exists = set.contains(&network) || set.contains(&ipv);
            d.exists = same_wan || excluded || exists;
            set.insert(network);
            set.insert(ipv);
            if !d.exists {
                ips.push(LanIpAddress {
                    ip_address: ipv,
                    prefix_length: d.prefix_length,
                    mask_value: mask,
                    network,
                    broadcast: ipv | !mask,
                });
            }
        }
        let vip = to_value(&c.ip.unwrap_or([0, 0, 0, 0]));
        out.push(LanIpAddressList {
            machine_id: c.machine_id.clone(),
            ips,
            dst_ip: vip,
            dst_prefix_value: to_prefix_value(c.prefix_length),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuntap_signal::LanInfo;

    fn v(s: &str) -> u32 {
        let p: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
        to_value(&[p[0], p[1], p[2], p[3]])
    }

    fn lan(ip: &str, prefix: u8, disabled: bool, map_ip: &str) -> LanInfo {
        LanInfo {
            ip: Some({
                let p = ip.split('.').map(|x| x.parse::<u8>().unwrap()).collect::<Vec<_>>();
                [p[0], p[1], p[2], p[3]]
            }),
            prefix_length: prefix,
            disabled,
            exists: false,
            error: String::new(),
            map_ip: Some({
                let p = map_ip.split('.').map(|x| x.parse::<u8>().unwrap()).collect::<Vec<_>>();
                [p[0], p[1], p[2], p[3]]
            }),
            map_prefix_length: 24,
            remark: String::new(),
        }
    }

    fn peer(id: &str, ip: &str, status: u8, wan: &str, lans: Vec<LanInfo>) -> TuntapInfo {
        let p: Vec<u8> = ip.split('.').map(|x| x.parse().unwrap()).collect();
        let w: Vec<u8> = wan.split('.').map(|x| x.parse().unwrap()).collect();
        TuntapInfo {
            machine_id: id.to_string(),
            status,
            ip: Some([p[0], p[1], p[2], p[3]]),
            prefix_length: 24,
            wan: Some([w[0], w[1], w[2], w[3]]),
            lans,
            available: true,
            ..Default::default()
        }
    }

    #[test]
    fn parse_ips_matches_csharp_rules() {
        let mut infos = vec![
            peer(
                "A",
                "10.0.0.1",
                2,
                "203.0.113.5",
                vec![lan("192.168.10.0", 24, false, "0.0.0.0")],
            ),
            peer(
                "B",
                "10.0.0.2",
                2,
                "198.51.100.7",
                vec![
                    lan("192.168.20.0", 24, false, "0.0.0.0"),
                    lan("10.0.0.0", 24, false, "0.0.0.0"),
                    lan("192.168.30.0", 24, true, "0.0.0.0"),
                    lan("192.168.40.0", 24, false, "10.9.9.1"),
                ],
            ),
            peer(
                "C",
                "10.0.0.3",
                2,
                "203.0.113.5",
                vec![lan("172.16.5.0", 24, false, "0.0.0.0")],
            ),
            peer(
                "D",
                "10.0.0.4",
                1,
                "203.0.113.9",
                vec![lan("192.168.20.0", 24, false, "0.0.0.0")],
            ),
        ];
        let wan = v("203.0.113.5");
        let exclude = vec![v("192.168.77.0")];
        let lists = parse_ips(&mut infos, "A", wan, &exclude);
        assert_eq!(lists.len(), 3);
        assert_eq!(
            lists.iter().map(|l| l.machine_id.as_str()).collect::<Vec<_>>(),
            vec!["B", "C", "D"]
        );
        // B 只剩 192.168.20.0 与 192.168.40.0（10.0.0.0 冲突、192.168.30.0 被禁用）
        assert_eq!(lists[0].ips.len(), 2);
        assert_eq!(lists[0].ips[0].ip_address, v("192.168.20.0"));
        assert_eq!(lists[0].ips[0].broadcast, v("192.168.20.255"));
        assert_eq!(lists[0].ips[1].ip_address, v("192.168.40.0"));
        // B 的 Exists 标记
        assert_eq!(
            infos[1].lans.iter().map(|d| d.exists).collect::<Vec<_>>(),
            vec![false, true, false, false]
        );
        // C 同外网（wan）→ 冲突；D 的 LAN 与 B 重复 → 冲突
        assert!(infos[2].lans[0].exists);
        assert!(infos[3].lans[0].exists);
        assert!(lists[1].ips.is_empty());
        assert!(lists[2].ips.is_empty());
    }

    #[test]
    fn decenter_set_ips_find_and_remove() {
        let mut d = TuntapCidrDecenter::new();
        let list = LanIpAddressList {
            machine_id: "B".to_string(),
            dst_ip: v("10.0.0.2"),
            dst_prefix_value: to_prefix_value(24),
            ips: vec![LanIpAddress {
                ip_address: v("192.168.20.0"),
                prefix_length: 24,
                mask_value: to_prefix_value(24),
                network: v("192.168.20.0"),
                broadcast: v("192.168.20.255"),
            }],
        };
        d.set_ips(&[list]);
        assert_eq!(
            d.find_value(v("192.168.20.9")),
            Some(("B".to_string(), v("10.0.0.2"), to_prefix_value(24)))
        );
        // 虚拟 IP 以 /32 加入
        d.set_ip("E", v("10.0.0.5"), to_prefix_value(24));
        assert_eq!(
            d.find_value(v("10.0.0.5")),
            Some(("E".to_string(), v("10.0.0.5"), to_prefix_value(24)))
        );
        // 隧道表：set_ip 也会清掉属于别的机器的同 IP 条目（C# `RemoveNotMachine`）
        d.add_ip(v("10.0.0.5"), "X");
        assert_eq!(d.tunnel_lookup(v("10.0.0.5")), Some("X"));
        d.set_ip("E", v("10.0.0.5"), to_prefix_value(24));
        assert_eq!(d.tunnel_lookup(v("10.0.0.5")), None);
        // remove_ip 删掉该机所有条目
        d.remove_ip("E");
        assert_eq!(d.find_value(v("10.0.0.5")), None);
        assert_eq!(d.tunnel_lookup(v("10.0.0.5")), None);
        d.clear();
        assert_eq!(d.find_value(v("192.168.20.9")), None);
    }

    #[test]
    fn route_items_diff_matches_csharp_except() {
        let a = (v("192.168.20.0"), 24u8);
        let b = (v("192.168.30.0"), 24u8);
        let c = (v("172.16.5.0"), 16u8);
        // 上次 a+b，这次 b+c：删 a（旧有新无），加 c（新有旧无）；b 不变
        let (remove, add) = route_items_diff(&[a, b], &[b, c]);
        assert_eq!(remove, vec![a]);
        assert_eq!(add, vec![c]);
        // 完全相同 → 无增无删
        let (remove, add) = route_items_diff(&[a, b], &[a, b]);
        assert!(remove.is_empty() && add.is_empty());
        // 空 → 有；有 → 空
        let (remove, add) = route_items_diff(&[], &[a]);
        assert!(remove.is_empty());
        assert_eq!(add, vec![a]);
        let (remove, add) = route_items_diff(&[a], &[]);
        assert_eq!(remove, vec![a]);
        assert!(add.is_empty());
        // 同网段不同前缀视为不同条目（C# `LinkerTunDeviceRouteItemComparer` 比 Address && PrefixLength）
        let (remove, add) = route_items_diff(&[(a.0, 24)], &[(a.0, 16)]);
        assert_eq!(remove, vec![(a.0, 24)]);
        assert_eq!(add, vec![(a.0, 16)]);
    }
}
