//! CIDR 表（对齐 C# `linker.libs\IPAddessCidrManager.cs`）：网段 → 值 的查找表。
//!
//! C# 有两个字典：
//! - `ip2value`：`网络号（IPAddress & PrefixValue）→ CidrAddInfo<T>`；
//! - `routes`：`"{IP}/{PrefixLength}" → T`（给上层当「当前已知路由」列表用）。
//!
//! `FindValue(ip)`：先查「精确 IP」命中，再按 `masks`（出现过的掩码集合）逐个 `ip & mask` 查网段。
//!
//! **偏差（已记录）**：C# 的 `masks` 是 `HashSet<uint>`，多个掩码都能命中时结果取决于迭代顺序；
//! Rust 侧按**前缀长度从长到短**遍历（最长前缀优先），结果确定。
//! 另：C# `Clear()` 只清 `ip2value` / `routes`，**不清 `masks`**；Rust 照抄这一点。

use std::collections::{BTreeMap, HashMap};

use crate::tuntap::{to_ip, to_prefix_value};

/// C# `CidrAddInfo<T>`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CidrAddInfo<T> {
    /// IP（`NetworkHelper.ToValue` 的值）
    pub ip_address: u32,
    pub prefix_length: u8,
    /// 目标（`TuntapVeaLanIPAddressList.DstIp`）：对端虚拟 IP
    pub dst_ip: u32,
    /// 目标前缀值（`TuntapVeaLanIPAddressList.DstPrefixValue`）
    pub dst_prefix_value: u32,
    /// 归属（机 ID 等）
    pub value: T,
}

/// C# `IPAddessCidrManager<T>`。
#[derive(Clone, Debug)]
pub struct IpCidrManager<T> {
    ip2value: HashMap<u32, CidrAddInfo<T>>,
    routes: BTreeMap<String, T>,
    /// 出现过的掩码（前缀长度 → 掩码值）
    masks: BTreeMap<u8, u32>,
}

impl<T: Clone> Default for IpCidrManager<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> IpCidrManager<T> {
    pub fn new() -> Self {
        Self {
            ip2value: HashMap::new(),
            routes: BTreeMap::new(),
            masks: BTreeMap::new(),
        }
    }

    pub fn add_many(&mut self, items: Vec<CidrAddInfo<T>>) {
        for it in items {
            self.add(it);
        }
    }

    /// C# `Add(item)`：`ip2value[network] = item`、`routes["{ip}/{prefix}"] = value`、登记掩码。
    pub fn add(&mut self, item: CidrAddInfo<T>) {
        let mask_value = to_prefix_value(item.prefix_length);
        let network = item.ip_address & mask_value;
        let key = format!("{}/{}", to_ip(item.ip_address), item.prefix_length);
        self.routes.insert(key, item.value.clone());
        self.masks.insert(item.prefix_length, mask_value);
        self.ip2value.insert(network, item);
    }

    /// C# `Delete(value, compare)`：删掉 `compare(entry.value, value)` 为真的条目（连带 `routes` 键）。
    pub fn delete<F>(&mut self, value: &T, compare: F)
    where
        F: Fn(&T, &T) -> bool,
    {
        let keys: Vec<u32> = self
            .ip2value
            .iter()
            .filter(|(_, v)| compare(&v.value, value))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            if let Some(item) = self.ip2value.remove(&k) {
                let key = format!("{}/{}", to_ip(item.ip_address), item.prefix_length);
                self.routes.remove(&key);
            }
        }
    }

    /// C# `Clear()`：只清 `ip2value` 与 `routes`（`masks` 保留——C# 就是这样）。
    pub fn clear(&mut self) {
        self.ip2value.clear();
        self.routes.clear();
    }

    /// C# `FindValue(ip)`：先精确 IP，再按掩码找网段（Rust 按最长前缀优先，见模块注释）。
    pub fn find_value(&self, ip: u32) -> Option<&CidrAddInfo<T>> {
        if let Some(item) = self.ip2value.get(&ip) {
            return Some(item);
        }
        // 前缀长度从长到短（掩码 1 多 → 24 比 16 优先）
        for (_len, mask) in self.masks.iter().rev() {
            let network = ip & *mask;
            if let Some(item) = self.ip2value.get(&network) {
                return Some(item);
            }
        }
        None
    }

    /// C# `Routes`：`"{ip}/{prefix}" → value`（按 key 排序，便于稳定输出）。
    pub fn routes(&self) -> &BTreeMap<String, T> {
        &self.routes
    }

    pub fn len(&self) -> usize {
        self.ip2value.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ip2value.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuntap::{to_network_value, to_value};

    fn ip(s: &str) -> u32 {
        let v: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
        to_value(&[v[0], v[1], v[2], v[3]])
    }

    fn info(cidr_ip: &str, prefix: u8, value: &str) -> CidrAddInfo<String> {
        let ipv = ip(cidr_ip);
        CidrAddInfo {
            ip_address: ipv,
            prefix_length: prefix,
            dst_ip: ip("10.0.0.2"),
            dst_prefix_value: to_prefix_value(24),
            value: value.to_string(),
        }
    }

    #[test]
    fn cidr_add_find_and_delete() {
        let mut t: IpCidrManager<String> = IpCidrManager::new();
        t.add_many(vec![
            info("192.168.1.0", 24, "B"),
            info("10.0.5.0", 24, "C"),
            info("10.0.0.2", 32, "D"),
        ]);
        assert_eq!(t.len(), 3);
        // 精确命中（/32 的单个 IP）
        assert_eq!(t.find_value(ip("10.0.0.2")).unwrap().value, "D");
        // 网段命中
        assert_eq!(t.find_value(ip("192.168.1.99")).unwrap().value, "B");
        assert_eq!(t.find_value(ip("10.0.5.7")).unwrap().value, "C");
        // 未命中
        assert!(t.find_value(ip("10.0.6.7")).is_none());
        // routes 键 = "{IP}/{PrefixLength}"（IP 是 Add 时给的原始 IP）
        let keys: Vec<&String> = t.routes().keys().collect();
        assert_eq!(
            keys,
            vec!["10.0.0.2/32", "10.0.5.0/24", "192.168.1.0/24"]
        );
        // 删除某值
        t.delete(&"B".to_string(), |a, b| a == b);
        assert_eq!(t.len(), 2);
        assert!(t.find_value(ip("192.168.1.99")).is_none());
        assert!(!t.routes().contains_key("192.168.1.0/24"));
        // clear 后为空
        t.clear();
        assert!(t.is_empty());
        assert!(t.routes().is_empty());
    }

    #[test]
    fn cidr_longest_prefix_wins() {
        let mut t: IpCidrManager<String> = IpCidrManager::new();
        t.add(info("10.0.0.0", 8, "wide"));
        t.add(info("10.0.5.0", 24, "narrow"));
        // 10.0.5.9 同时落在 /8 与 /24 里 → 取最长前缀 /24
        assert_eq!(t.find_value(ip("10.0.5.9")).unwrap().value, "narrow");
        // 10.0.6.9 只落在 /8
        assert_eq!(t.find_value(ip("10.0.6.9")).unwrap().value, "wide");
        // 网络号计算与 tuntap 工具一致
        assert_eq!(to_network_value(ip("10.0.5.9"), 24), ip("10.0.5.0"));
    }
}
