//! 虚拟网卡的 IP 租约（对齐 C# `linker.messenger.tuntap\lease\LeaseServerTreansfer.cs`）。
//!
//! 纯逻辑：不读盘、不取系统时间 —— 「现在」由调用方传 `now`（Unix 秒），
//! 这样 C# 里的 `DateTime.Now`（`.TotalDays` / `.Days`）在测试里可复现。
//!
//! C# 侧默认：`TuntapLeaseConfigServerInfo { IPDays = 7, NetworkDays = 30 }`。

use std::collections::HashMap;

use crate::tuntap::{to_ip, to_network_value, to_prefix_length, to_prefix_value, to_value};
use crate::tuntap_signal::{LeaseInfo, LeaseSubInfo};

/// C# `TuntapLeaseConfigServerInfo.IPDays` 默认值（租出去的 IP 多久算过期）。
pub const DEFAULT_IP_DAYS: i64 = 7;
/// C# `TuntapLeaseConfigServerInfo.NetworkDays` 默认值（网段多久没活动就清掉）。
pub const DEFAULT_NETWORK_DAYS: i64 = 30;

/// C# `LeaseCacheUserInfo`。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseCacheUserInfo {
    pub id: String,
    pub ip: u32,
    /// Unix 秒（C# `DateTime LastTime`）
    pub last_time: i64,
}

/// C# `LeaseCacheInfo`（含 `Intersect/InRange/InSub/InLease` 四个判定）。
#[derive(Clone, Debug, Default)]
pub struct LeaseCacheInfo {
    /// 持久化标识（C# `Id`；`LeaseServer` 里按需生成，本项目只做内存态）
    pub id: String,
    /// 键（分组 ID，或 `"{分组}-{子网名}"`）
    pub key: String,
    pub ip: u32,
    pub prefix_value: u32,
    pub network: u32,
    pub broadcast: u32,
    pub last_time: i64,
    pub users: Vec<LeaseCacheUserInfo>,
    pub cache_subs: Vec<LeaseCacheInfo>,
    pub info: LeaseInfo,
}

impl LeaseCacheInfo {
    /// C# `Intersect(ip, prefixLength)`：两个网段的可用区间是否相交。
    pub fn intersect(&self, ip: u32, prefix_length: u8) -> bool {
        let prefix = to_prefix_value(prefix_length);
        let network = to_network_value(ip, prefix_length);
        let broadcast = ip | !prefix;
        std::cmp::max(network, self.network.saturating_add(2))
            <= std::cmp::min(broadcast, self.broadcast.saturating_sub(1))
    }
    /// C# `InRange(ip)`：`Network+2 .. Broadcast-1`（不含网络号与广播）。
    pub fn in_range(&self, ip: u32) -> bool {
        ip >= self.network.saturating_add(2) && ip <= self.broadcast.saturating_sub(1)
    }
    /// C# `InSub(ip)`：落在任一子网（`CacheSubs`）的可用区间内。
    pub fn in_sub(&self, ip: u32) -> bool {
        self.cache_subs
            .iter()
            .any(|c| ip >= c.network.saturating_add(2) && ip <= c.broadcast.saturating_sub(1))
    }
    /// C# `InLease(userid, ip, days)`：这个 IP 是否被**别的**用户占着（没超 `days` 天）；
    /// 超过 `days` 天的那个占用记录会被顺手删掉（C# 里就是带副作用的）。
    pub fn in_lease(&mut self, user_id: &str, ip: u32, days: i64, now: i64) -> bool {
        if let Some(idx) = self
            .users
            .iter()
            .position(|c| c.ip == ip && c.id != user_id)
        {
            let other = self.users[idx].clone();
            // C#：`(DateTime.Now - other.LastTime).Days <= days`（整数天）
            if (now - other.last_time) / 86_400 <= days {
                return true;
            }
            self.users.remove(idx);
        }
        false
    }
}

/// C# `LeaseServerTreansfer` 的纯逻辑部分（`caches` + 五个操作）。
#[derive(Default, Clone)]
pub struct LeaseServer {
    pub caches: HashMap<String, LeaseCacheInfo>,
    pub ip_days: i64,
    pub network_days: i64,
    seq: u64,
}

impl LeaseServer {
    pub fn new() -> Self {
        Self {
            caches: HashMap::new(),
            ip_days: DEFAULT_IP_DAYS,
            network_days: DEFAULT_NETWORK_DAYS,
            seq: 0,
        }
    }

    fn next_id(&mut self) -> String {
        self.seq += 1;
        format!("lease-{}", self.seq)
    }

    /// C# `AddNetwork(key, info)`。
    pub fn add_network(&mut self, key: &str, info: &LeaseInfo, now: i64) {
        // C#：`if (info.PrefixLength < 16 || info.PrefixLength >= 32) return;`
        if info.prefix_length < 16 || info.prefix_length >= 32 {
            return;
        }
        let ip_bytes = info.ip.unwrap_or([0, 0, 0, 0]);
        if ip_bytes == [0, 0, 0, 0] {
            // `IPAddress.Any` → 删掉该网络的配置
            self.caches.remove(key);
            return;
        }
        let ip_value = to_value(&ip_bytes);
        let prefix_value = to_prefix_value(info.prefix_length);
        let network = ip_value & prefix_value;
        let broadcast = ip_value | !prefix_value;

        if !self.caches.contains_key(key) {
            let id = self.next_id();
            self.caches.insert(
                key.to_string(),
                LeaseCacheInfo {
                    id,
                    key: key.to_string(),
                    ..Default::default()
                },
            );
        }
        // 先算子网缓存键（C# 用 `"{key}-{sub.Name}"`）
        let sub_keys: Vec<String> = info
            .subs
            .iter()
            .filter(|c| c.ip.unwrap_or([0, 0, 0, 0]) != [0, 0, 0, 0])
            .map(|c| format!("{key}-{}", c.name))
            .collect();

        // C#：清掉 `key-` 前缀的旧子网缓存（先清后建，避免旧子网残留）
        let drop_keys: Vec<String> = self
            .caches
            .keys()
            .filter(|k| k.starts_with(&format!("{key}-")) && !sub_keys.contains(k))
            .cloned()
            .collect();
        for k in drop_keys {
            self.caches.remove(&k);
        }

        let cache = self.caches.get_mut(key).expect("刚插入");
        let old_ip = cache.ip;
        let old_prefix = cache.prefix_value;
        cache.ip = ip_value;
        cache.prefix_value = prefix_value;
        cache.network = network;
        cache.broadcast = broadcast;
        cache.info = info.clone();
        cache.last_time = now;

        let mut subs: Vec<LeaseCacheInfo> = Vec::new();
        for c in info
            .subs
            .iter()
            .filter(|c| c.ip.unwrap_or([0, 0, 0, 0]) != [0, 0, 0, 0])
        {
            let sub_key = format!("{key}-{}", c.name);
            let c_ip = to_value(&c.ip.unwrap_or([0, 0, 0, 0]));
            let c_prefix = to_prefix_value(c.prefix_length);
            let c_network = c_ip & c_prefix;
            let c_broadcast = c_ip | !c_prefix;
            let entry = self.caches.entry(sub_key.clone()).or_insert_with(|| {
                LeaseCacheInfo {
                    key: sub_key.clone(),
                    ..Default::default()
                }
            });
            entry.ip = c_ip;
            entry.prefix_value = c_prefix;
            entry.network = c_network;
            entry.broadcast = c_broadcast;
            // C# 的 `LeaseCacheInfo.LastTime` 默认值是 `DateTime.Now`（新建即当前时间）；
            // 本项目默认是 0，不补上会被 `cleanup` 当成 30 天前的旧条目直接删掉
            entry.last_time = now;
            entry.id = format!("{}-sub-{}", key, c.name);
            subs.push(entry.clone());
        }
        let cache = self.caches.get_mut(key).expect("刚插入");
        cache.cache_subs = subs;

        // 网络配置有变化 → 清掉已分配，让大家重新申请（C# 原样）
        if old_ip != ip_value || old_prefix != prefix_value {
            cache.users.clear();
        }
    }

    /// C# `GetNetwork(key)`：没配就回 `LeaseInfo{ IP = 0.0.0.0, PrefixLength = 24 }`。
    pub fn get_network(&self, key: &str) -> LeaseInfo {
        match self.caches.get(key) {
            Some(c) => c.info.clone(),
            None => LeaseInfo {
                ip: Some([0, 0, 0, 0]),
                prefix_length: 24,
                ..Default::default()
            },
        }
    }

    /// C# `LeaseIP(userId, key, info)`。
    pub fn lease_ip(&mut self, user_id: &str, key: &str, info: &LeaseInfo, now: i64) -> LeaseInfo {
        let mut out = info.clone();
        // 未设置网络 → 怎么来的怎么回去
        if key.trim().is_empty() || !self.caches.contains_key(key) {
            return out;
        }
        let ip_days = self.ip_days;
        let top_key = key.to_string();
        // 记录顶层网络活动时间
        if let Some(c) = self.caches.get_mut(&top_key) {
            c.last_time = now;
            out.name = c.info.name.clone();
        }
        // 选了子网 → 用子网那条缓存（共用上级网络的 Users）
        let mut target_key = top_key.clone();
        if !out.sub_name.trim().is_empty() {
            let sub_key = format!("{key}-{}", out.sub_name);
            if self.caches.contains_key(&sub_key) {
                let users = self
                    .caches
                    .get(&top_key)
                    .map(|c| c.users.clone())
                    .unwrap_or_default();
                if let Some(sc) = self.caches.get_mut(&sub_key) {
                    sc.users = users;
                }
                target_key = sub_key;
            }
        }
        let (prefix_value, network, broadcast) = match self.caches.get(&target_key) {
            Some(c) => (c.prefix_value, c.network, c.broadcast),
            None => return out,
        };
        out.prefix_length = to_prefix_length(prefix_value);
        let in_ip = to_value(&out.ip.unwrap_or([0, 0, 0, 0]));

        let cache = self.caches.get_mut(&target_key).expect("上面已检查");
        // 已有 IP（自己的）
        let existing = Self::exists_ip(user_id, in_ip, cache, now);
        if existing != 0 {
            out.ip = Some(to_ip(existing).octets());
            return out;
        }
        // 0.0.0.0 → 动态分配；否则先试静态分配，失败（不在范围/落在子网 = 1；**已被别人占用 = 0**）再动态
        let mut new_ip_value = if in_ip == 0 {
            Self::dynamic_ip(user_id, cache, now, ip_days)
        } else {
            let s = Self::static_ip(user_id, in_ip, cache, ip_days, now);
            // 第 196 步（**故意偏离 C#**）：C# 在「请求的静态 IP 已被其它端占用」时 `StaticIp` 返回 0，
            // 不进动态分配，而是在 `newIPValue <= 1` 里把**那个被占用的 IP 原样回给请求方** ——
            // 现场就是这样多台机器都拿到了同一个虚拟 IP（同 config 部署 / 租约表丢失后再次申请）。
            // 这里改成和「不在范围 / 落在子网」一样：回退动态分配（第一台空闲 IP）。
            if s <= 1 {
                Self::dynamic_ip(user_id, cache, now, ip_days)
            } else {
                s
            }
        };
        if new_ip_value <= 1 {
            // 还是失败 → 只更新一下网络号
            let fixed = (in_ip & !prefix_value) | network;
            let _ = broadcast;
            out.ip = Some(to_ip(fixed).octets());
            return out;
        }
        let _ = &mut new_ip_value;
        cache.users.push(LeaseCacheUserInfo {
            id: user_id.to_string(),
            ip: new_ip_value,
            last_time: now,
        });
        out.ip = Some(to_ip(new_ip_value).octets());
        out
    }

    /// C# `ExistsIp(userId, ip, cache)`。
    fn exists_ip(user_id: &str, ip: u32, cache: &mut LeaseCacheInfo, now: i64) -> u32 {
        if let Some(idx) = cache.users.iter().position(|c| c.id == user_id) {
            let self_ip = cache.users[idx].ip;
            // 第 196 步：我的记录与**别的用户重复**（历史遗留的重复 IP / 同 config 部署）→ 丢掉我的记录，
            // 走下面的重新分配（C# 没有这一段，C# 会把重复的 IP 一直原样回给你，永远不会自愈）。
            let dup = cache
                .users
                .iter()
                .enumerate()
                .any(|(i, c)| i != idx && c.id != user_id && c.ip == self_ip);
            if dup {
                cache.users.remove(idx);
                return 0;
            }
            let valid = ip == self_ip && cache.in_range(ip) && !cache.in_sub(ip);
            if valid || ip == 0 {
                let u = &mut cache.users[idx];
                u.last_time = now;
                u.ip = (u.ip & !cache.prefix_value) | cache.network;
                return u.ip;
            }
            cache.users.remove(idx);
        }
        0
    }

    /// C# `StaticIp(userId, ip, cache)`：返回 `1` 表示失败（改走动态）。
    fn static_ip(
        user_id: &str,
        ip: u32,
        cache: &mut LeaseCacheInfo,
        ip_days: i64,
        now: i64,
    ) -> u32 {
        let value = (ip & !cache.prefix_value) | cache.network;
        if !cache.in_range(value) {
            return 1;
        }
        if cache.in_sub(value) {
            return 1;
        }
        // 已被分配
        if cache.in_lease(user_id, value, ip_days, now) {
            return 0;
        }
        value
    }

    /// C# `DynamicIp(userId, cache)`：第一个空闲 IP（`Network+2` 起），没有空闲就抢一个过期的。
    fn dynamic_ip(user_id: &str, cache: &mut LeaseCacheInfo, now: i64, ip_days: i64) -> u32 {
        let _ = user_id;
        let first = cache.network.saturating_add(2);
        let last = cache.broadcast.saturating_sub(1);
        if last < first {
            return 0;
        }
        let length = last - first + 1;

        // 子网占用的 IP 段（排除）
        let in_subs = |v: u32| -> bool {
            cache
                .cache_subs
                .iter()
                .any(|c| v >= c.network.saturating_add(2) && v <= c.broadcast.saturating_sub(1))
        };
        let used: Vec<u32> = cache.users.iter().map(|c| c.ip).collect();

        // 空闲 IP：`first..first+length` 里既没被占用也不在子网里的第一个
        let mut idle: u32 = 0;
        for i in 0..length {
            let v = first + i;
            if !used.contains(&v) && !in_subs(v) {
                idle = v;
                break;
            }
        }
        if idle != 0 {
            return idle;
        }
        // 没找到空闲的 → 抢一个过期的（`(now - LastTime).TotalDays > ip_days`，按 LastTime 最早优先）
        let mut expire: Vec<LeaseCacheUserInfo> = cache
            .users
            .iter()
            .filter(|c| ((now - c.last_time) as f64) / 86_400.0 > ip_days as f64)
            .cloned()
            .collect();
        expire.retain(|c| !in_subs(c.ip));
        expire.sort_by_key(|c| c.last_time);
        if let Some(victim) = expire.first() {
            let ip = victim.ip;
            cache.users.retain(|c| c.ip != ip);
            return ip;
        }
        0
    }

    /// C# `LeaseExp(userid, key)`：续期。
    pub fn lease_exp(&mut self, user_id: &str, key: &str, now: i64) {
        if let Some(c) = self.caches.get_mut(key) {
            c.last_time = now;
            if let Some(u) = c.users.iter_mut().find(|c| c.id == user_id) {
                u.last_time = now;
            }
        }
    }

    /// C# `ClearTask` 的清理部分：超过 `NetworkDays` 天没活动的网络整条删掉。返回删掉的键。
    pub fn cleanup(&mut self, now: i64) -> Vec<String> {
        let days = self.network_days;
        let dead: Vec<String> = self
            .caches
            .iter()
            .filter(|(_, c)| ((now - c.last_time) as f64) / 86_400.0 > days as f64)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &dead {
            self.caches.remove(k);
        }
        dead
    }
}

/// 便捷：把 `(ip, prefix_length)` 记成 `LeaseSubInfo`（测试/调用方用）。
pub fn sub_info(ip: &[u8; 4], prefix_length: u8, name: &str) -> LeaseSubInfo {
    LeaseSubInfo {
        ip: Some(*ip),
        prefix_length,
        name: name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> u32 {
        let p: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
        to_value(&[p[0], p[1], p[2], p[3]])
    }

    fn network_info(ip: &str, prefix_length: u8) -> LeaseInfo {
        let p: Vec<u8> = ip.split('.').map(|x| x.parse().unwrap()).collect();
        LeaseInfo {
            ip: Some([p[0], p[1], p[2], p[3]]),
            prefix_length,
            ..Default::default()
        }
    }

    #[test]
    fn add_network_and_lease_dynamic() {
        let mut s = LeaseServer::new();
        // 前缀 <16 或 >=32 不收（C# 原样）
        s.add_network("g", &network_info("10.10.0.1", 12), 1000);
        assert!(s.caches.is_empty());
        s.add_network("g", &network_info("10.10.0.1", 32), 1000);
        assert!(s.caches.is_empty());

        s.add_network("g", &network_info("10.10.0.1", 24), 1000);
        let c = s.caches.get("g").unwrap();
        assert_eq!((c.network, c.broadcast), (v("10.10.0.0"), v("10.10.0.255")));

        // 0.0.0.0 → 动态分配：第一个可用是 Network+2
        let got = s.lease_ip("u1", "g", &network_info("0.0.0.0", 24), 1000);
        assert_eq!(got.ip, Some([10, 10, 0, 2]));
        let got2 = s.lease_ip("u2", "g", &network_info("0.0.0.0", 24), 1000);
        assert_eq!(got2.ip, Some([10, 10, 0, 3]));
        // u1 再来（带自己的已有 IP）→ 原样拿回 10.10.0.2
        let again = s.lease_ip("u1", "g", &network_info("10.10.0.2", 24), 1000);
        assert_eq!(again.ip, Some([10, 10, 0, 2]));
        // u1 带 0.0.0.0 再来 → ExistsIp 走 `value == 0` 分支，还是拿回自己的 10.10.0.2
        let zero = s.lease_ip("u1", "g", &network_info("0.0.0.0", 24), 1001);
        assert_eq!(zero.ip, Some([10, 10, 0, 2]));
    }

    #[test]
    fn lease_static_conflict_and_subnet_exclusion() {
        let mut s = LeaseServer::new();
        // 网段 + 子网（子网 10.10.0.128/25 里的地址不给动态分配）
        let mut info = network_info("10.10.0.1", 24);
        info.subs.push(sub_info(&[10, 10, 0, 128], 25, "sub1"));
        s.add_network("g", &info, 1000);
        assert!(s.caches.contains_key("g-sub1"));
        let sub = s.caches.get("g-sub1").unwrap();
        assert_eq!((sub.network, sub.broadcast), (v("10.10.0.128"), v("10.10.0.255")));

        // 静态申请到子网里的地址 → 失败，改动态（10.10.0.2）
        let a = s.lease_ip("u1", "g", &network_info("10.10.0.130", 24), 1000);
        assert_eq!(a.ip, Some([10, 10, 0, 2]));
        // 静态申请一个别人占着的地址：第 196 步起**回退动态分配**（C# 原样是把 .2 原样回给请求方 → 重复 IP）
        let b = s.lease_ip("u2", "g", &network_info("10.10.0.2", 24), 1000);
        assert_eq!(b.ip, Some([10, 10, 0, 3]));
        // 动态到 10.10.0.4（u1 占了 .2、u2 占了 .3）；之后再往后的地址不会进子网段（128/25）
        let c = s.lease_ip("u3", "g", &network_info("0.0.0.0", 24), 1000);
        assert_eq!(c.ip, Some([10, 10, 0, 4]));
        // 子网里选子网申请 → 用子网缓存，前缀变成 25
        let mut sub_req = network_info("0.0.0.0", 24);
        sub_req.sub_name = "sub1".to_string();
        let d = s.lease_ip("u4", "g", &sub_req, 1000);
        assert_eq!(d.prefix_length, 25);
        assert_eq!(d.ip, Some([10, 10, 0, 130]));
    }

    /// 第 196 步：**重复 IP 自愈** —— 历史遗留的「两个用户同 IP」记录，任一方再申请时丢掉自己的重复记录并
    /// 重新动态分配（现场：多台机器同一个虚拟 IP；C# 会一直把重复 IP 原样回给你）。
    #[test]
    fn legacy_duplicate_vip_self_heals_on_next_lease() {
        let mut s = LeaseServer::new();
        s.add_network("g", &network_info("10.10.0.1", 24), 1000);
        let a = s.lease_ip("u1", "g", &network_info("10.10.0.2", 24), 1000);
        assert_eq!(a.ip, Some([10, 10, 0, 2]));
        // 手工造一条「历史遗留」的重复记录：u3 也是 10.10.0.2（模拟升级前 C# 行为留下的脏数据）
        s.caches.get_mut("g").unwrap().users.push(LeaseCacheUserInfo {
            id: "u3".to_string(),
            ip: v("10.10.0.2"),
            last_time: 1000,
        });
        // u3 再申请（带着自己的重复 IP）→ 丢掉自己的重复记录 → .2 被 u1 占着 → 回退动态 → 拿到 .3
        let b = s.lease_ip("u3", "g", &network_info("10.10.0.2", 24), 1001);
        assert_eq!(b.ip, Some([10, 10, 0, 3]));
        // 表里不再有重复：u1=.2、u3=.3
        let users = &s.caches["g"].users;
        assert_eq!(users.iter().filter(|u| u.ip == v("10.10.0.2")).count(), 1);
        assert!(users.iter().any(|u| u.id == "u3" && u.ip == v("10.10.0.3")));
    }

    #[test]
    fn lease_exp_and_cleanup() {
        let mut s = LeaseServer::new();
        s.add_network("g", &network_info("10.10.0.1", 24), 1000);
        let _ = s.lease_ip("u1", "g", &network_info("0.0.0.0", 24), 1000);
        // 续期
        s.lease_exp("u1", "g", 2000);
        assert_eq!(s.caches["g"].last_time, 2000);
        assert_eq!(s.caches["g"].users[0].last_time, 2000);

        // cleanup：30 天没活动才删（网络）
        assert!(s.cleanup(2000 + 29 * 86_400).is_empty());
        let dead = s.cleanup(2000 + 31 * 86_400);
        assert_eq!(dead, vec!["g".to_string()]);
        assert!(s.caches.is_empty());

        // 网络清空后：LeaseIP / GetNetwork 原样返回
        let e = s.lease_ip("u1", "g", &network_info("0.0.0.0", 24), 5000);
        assert_eq!(e.ip, Some([0, 0, 0, 0]));
        assert_eq!(s.get_network("g").ip, Some([0, 0, 0, 0]));
    }

    #[test]
    fn lease_ip_expired_can_be_stolen() {
        let mut s = LeaseServer::new();
        // /29：network .0 / broadcast .7 → 可用区间 `Network+2 .. Broadcast-1` = .2..6（5 个）
        s.add_network("g", &network_info("10.10.0.1", 29), 1000);
        for i in 0..5 {
            let got = s.lease_ip(&format!("u{i}"), "g", &network_info("0.0.0.0", 29), 1000);
            assert_eq!(got.ip, Some([10, 10, 0, 2 + i as u8]));
        }
        // 第 6 个用户：没空闲、也没过期 → C# 回落到「只修网络号」（10.10.0.0，不发租）
        let sixth = s.lease_ip("u6", "g", &network_info("0.0.0.0", 29), 1000);
        assert_eq!(sixth.ip, Some([10, 10, 0, 0]));
        assert_eq!(s.caches["g"].users.len(), 5);

        // 8 天后（超 IPDays=7）：全部过期 → 新申请抢到 LastTime 最早的那个（u0 的 .2）
        let now = 1000 + 8 * 86_400;
        let stolen = s.lease_ip("u7", "g", &network_info("0.0.0.0", 29), now);
        assert_eq!(stolen.ip, Some([10, 10, 0, 2]));
        // 抢占会把原占用者从表里删掉，再写进新用户
        assert!(s.caches["g"].users.iter().any(|u| u.id == "u7" && u.ip == v("10.10.0.2")));
        assert!(!s.caches["g"].users.iter().any(|u| u.id == "u0"));

        // /30 只有一个可用地址（.2）
        let mut s2 = LeaseServer::new();
        s2.add_network("g", &network_info("10.10.0.1", 30), 1000);
        assert_eq!(
            s2.lease_ip("u1", "g", &network_info("0.0.0.0", 30), 1000).ip,
            Some([10, 10, 0, 2])
        );
        assert_eq!(
            s2.lease_ip("u2", "g", &network_info("0.0.0.0", 30), 1000).ip,
            Some([10, 10, 0, 0])
        );
    }

    /// 与 `tools/smoke-lease.ps1` 完全相同的流程（含 `LeaseInfo` 线格式往返），用来定位「冒烟与单测不一致」。
    #[test]
    fn lease_flow_like_smoke_with_roundtrip() {
        let mut info = network_info("10.20.0.1", 24);
        info.subs.push(sub_info(&[10, 20, 0, 128], 25, "sub1"));
        // 走一遍序列化/反序列化（服务端收到的是线格式）
        let info = LeaseInfo::deserialize(&info.serialize()).unwrap().unwrap();
        assert_eq!(info.subs.len(), 1, "LeaseInfo 往返后 subs 丢了");

        let mut s = LeaseServer::new();
        s.add_network("default", &info, 1000);
        assert!(s.caches.contains_key("default-sub1"), "子网缓存没建起来");

        let req = |sub_name: &str| {
            let mut r = network_info("0.0.0.0", 24);
            r.sub_name = sub_name.to_string();
            LeaseInfo::deserialize(&r.serialize()).unwrap().unwrap()
        };
        let b = s.lease_ip("B", "default", &req(""), 1000);
        assert_eq!(b.ip, Some([10, 20, 0, 2]));
        let a = s.lease_ip("A", "default", &req(""), 1000);
        assert_eq!(a.ip, Some([10, 20, 0, 3]));
        let b2 = s.lease_ip("B", "default", &req(""), 1000);
        assert_eq!(b2.ip, Some([10, 20, 0, 2]));
        // B 选子网：切到子网缓存后 `ExistsIp` 走 `value == 0` 分支 →
        // `(10.20.0.2 & !255.255.255.128) | 10.20.0.128 = 10.20.0.130`（子网号 + 原主机位），前缀 25
        let sub = s.lease_ip("B", "default", &req("sub1"), 1000);
        assert_eq!(sub.prefix_length, 25);
        assert_eq!(sub.ip, Some([10, 20, 0, 130]));

        // cleanup：子网缓存的 last_time 必须在建表时补上，否则会被当成 30 天前删掉
        // （冒烟上踩过：没补时子网查不到 → 回退到顶层网络 */24）
        assert!(s.cleanup(1000 + 30 * 86_400).is_empty());
        assert!(s.caches.contains_key("default-sub1"));
    }

    #[test]
    fn intersect_and_in_range() {
        let mut c = LeaseCacheInfo::default();
        c.network = v("10.10.0.0");
        c.broadcast = v("10.10.0.255");
        c.prefix_value = to_prefix_value(24);
        assert!(c.in_range(v("10.10.0.2")));
        assert!(!c.in_range(v("10.10.0.1")));
        assert!(!c.in_range(v("10.10.0.255")));
        assert!(c.intersect(v("10.10.0.77"), 24));
        assert!(!c.intersect(v("10.11.0.77"), 24));
    }
}
