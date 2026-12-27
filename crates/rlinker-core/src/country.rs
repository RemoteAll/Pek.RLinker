//! 国家过滤（对齐 C# `linker.messenger.listen\CountryTransfer.cs` + `IListenStore.cs` 的 `GeoRegistryInfo`）。
//!
//! 语义：服务端控制端口在读到首字节 `ResolverType` 后调 `Test(type, remoteIp)` ——
//! 只有「`records` 非空 && `BlackMessengers` 含该 type && (WhiteCountry 或 BlackCountry 非空)」才做判定：
//! IP 落在 APNIC `delegated-apnic-latest` 记录的某条网段 → 查该网段的国家码 →
//! 黑名单 → 拒；白名单为空或命中白名单 → 放行；否则拒。私网 / 非 IPv4 一律放行。
//!
//! 文件解析、判定、是否要更新（`NeedUpdate`）；下载与文件读写留给 I/O 层。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

/// C# `GeoRegistryInfo.Url` 默认值。
pub const DEFAULT_URL: &str = "http://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest";

/// C# `GeoRegistryInfo`（`linker.messenger.listen\IListenStore.cs`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoRegistryInfo {
    pub url: String,
    pub white_country: Vec<String>,
    pub black_country: Vec<String>,
    pub black_messengers: Vec<u16>,
}

impl Default for GeoRegistryInfo {
    fn default() -> Self {
        Self {
            url: DEFAULT_URL.to_string(),
            white_country: Vec::new(),
            black_country: Vec::new(),
            black_messengers: Vec::new(),
        }
    }
}

/// C# `CountryTransfer.countryCodes`（**下标就是 `CidrRecord.Country`**；下标 0 = `--`）。
pub const COUNTRY_CODES: &[&str] = &[
    "--", "AF", "AX", "AL", "DZ", "AS", "AD", "AO", "AI", "AQ", "AG", "AR", "AM", "AW", "AU", "AT", "AZ", "BS", "BH",
    "BD", "BB", "BY", "BE", "BZ", "BJ", "BM", "BT", "BO", "BQ", "BA", "BW", "BV", "BR", "IO", "BN", "BG", "BF", "BI",
    "CV", "KH", "CM", "CA", "KY", "CF", "TD", "CL", "CN", "CX", "CC", "CO", "KM", "CG", "CD", "CK", "CR", "CI", "HR",
    "CU", "CW", "CY", "CZ", "DK", "DJ", "DM", "DO", "EC", "EG", "SV", "GQ", "ER", "EE", "SZ", "ET", "FK", "FO", "FJ",
    "FI", "FR", "GF", "PF", "TF", "GA", "GM", "GE", "DE", "GH", "GI", "GR", "GL", "GD", "GP", "GU", "GT", "GG", "GN",
    "GW", "GY", "HT", "HM", "VA", "HN", "HK", "HU", "IS", "IN", "ID", "IR", "IQ", "IE", "IM", "IL", "IT", "JM", "JP",
    "JE", "JO", "KZ", "KE", "KI", "KP", "KR", "KW", "KG", "LA", "LV", "LB", "LS", "LR", "LY", "LI", "LT", "LU", "MO",
    "MG", "MW", "MY", "MV", "ML", "MT", "MH", "MQ", "MR", "MU", "YT", "MX", "FM", "MD", "MC", "MN", "ME", "MS", "MA",
    "MZ", "MM", "NA", "NR", "NP", "NL", "NC", "NZ", "NI", "NE", "NG", "NU", "NF", "MK", "MP", "NO", "OM", "PK", "PW",
    "PS", "PA", "PG", "PY", "PE", "PH", "PN", "PL", "PT", "PR", "QA", "RE", "RO", "RU", "RW", "BL", "SH", "KN", "LC",
    "MF", "PM", "VC", "WS", "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SX", "SK", "SI", "SB", "SO", "ZA", "GS",
    "SS", "ES", "LK", "SD", "SR", "SJ", "SE", "CH", "SY", "TW", "TJ", "TZ", "TH", "TL", "TG", "TK", "TO", "TT", "TN",
    "TR", "TM", "TC", "TV", "UG", "UA", "AE", "GB", "US", "UM", "UY", "UZ", "VU", "VE", "VN", "VG", "VI", "WF", "EH",
    "YE", "ZM", "ZW",
];

/// C# `CidrRecord`（`Country` 是 `COUNTRY_CODES` 下标）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CidrRecord {
    pub country: u8,
    pub start: u32,
    pub end: u32,
}

/// C# `IPEndPointExtends.IsPrivateIP` 的 IPv4 部分（`privateNetworks` 前 6 条）。
pub fn is_private_ip(ip: Ipv4Addr) -> bool {
    let v = u32::from_be_bytes(ip.octets());
    let in_net = |net: [u8; 4], mask: [u8; 4]| {
        let n = u32::from_be_bytes(net);
        let m = u32::from_be_bytes(mask);
        v & m == n & m
    };
    in_net([127, 0, 0, 0], [255, 0, 0, 0])        // 回环
        || in_net([10, 0, 0, 0], [255, 0, 0, 0])   // 私有 A
        || in_net([172, 16, 0, 0], [255, 240, 0, 0]) // 私有 B
        || in_net([192, 168, 0, 0], [255, 255, 0, 0]) // 私有 C
        || in_net([169, 254, 0, 0], [255, 255, 0, 0]) // 链路本地
        || in_net([100, 64, 0, 0], [255, 192, 0, 0]) // CGNAT
}

/// C# `CountryTransfer`。
#[derive(Debug)]
pub struct CountryTransfer {
    /// 国家码 → 下标（`COUNTRY_CODES`）
    code_map: HashMap<&'static str, u8>,
    records: Vec<CidrRecord>,
    /// C# `DateTime? last`（这里存 `yyyyMMdd` 字符串）
    last: Option<String>,
    ip_caches: HashMap<u32, bool>,
}

impl Default for CountryTransfer {
    fn default() -> Self {
        Self::new()
    }
}

impl CountryTransfer {
    pub fn new() -> Self {
        let mut code_map = HashMap::with_capacity(COUNTRY_CODES.len());
        for (i, c) in COUNTRY_CODES.iter().enumerate() {
            code_map.entry(*c).or_insert(i as u8);
        }
        Self {
            code_map,
            records: Vec::new(),
            last: None,
            ip_caches: HashMap::new(),
        }
    }

    pub fn records_len(&self) -> usize {
        self.records.len()
    }

    /// C# `last`（`DateTime?`）：最近一次从 apnic 头部 `apnic|YYYYMMDD|...` 读到的日期。
    pub fn last(&self) -> Option<&str> {
        self.last.as_deref()
    }

    /// C# `Read()` 的解析部分：`apnic|日期|...` 行取 `last`；`其它|国家码|ipv4|起始ip|数量|...`
    /// 变成 `CidrRecord{ start, end = start + 数量 - 1 }`；结果按 `start` 升序，清 `ipCaches`。
    pub fn load_text(&mut self, text: &str) {
        let mut recs: Vec<CidrRecord> = Vec::new();
        let mut last: Option<String> = self.last.clone();
        for line in text.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() < 7 {
                continue;
            }
            if parts[1] == "apnic" {
                last = Some(parts[2].to_string());
                continue;
            }
            if parts[2] != "ipv4" {
                continue;
            }
            let Some(country) = self.code_map.get(parts[1]).copied() else {
                continue;
            };
            let Ok(ip) = parts[3].parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(count) = parts[4].parse::<u32>() else {
                continue;
            };
            let start = u32::from_be_bytes(ip.octets());
            recs.push(CidrRecord {
                country,
                start,
                end: start.wrapping_add(count).wrapping_sub(1),
            });
        }
        recs.sort_by_key(|r| r.start);
        self.records = recs;
        self.last = last;
        self.ip_caches.clear();
    }

    /// C# `Test(byte type, IPAddress ip)`：返回 `false` = 拒绝。
    pub fn test(&mut self, type_: u8, ip: IpAddr, cfg: &GeoRegistryInfo) -> bool {
        if self.records.is_empty()
            || !cfg.black_messengers.contains(&(type_ as u16))
            || (cfg.white_country.is_empty() && cfg.black_country.is_empty())
        {
            return true;
        }
        let IpAddr::V4(v4) = ip else {
            return true; // 非 IPv4 一律放行
        };
        if is_private_ip(v4) {
            return true;
        }
        let value = u32::from_be_bytes(v4.octets());
        if let Some(r) = self.ip_caches.get(&value) {
            return *r;
        }
        // C# `records.FirstOrDefault(c => value >= c.Start && value <= c.End)`：查不到是 default(CidrRecord) →
        // `Country = 0` → 国家码 `"--"`
        let country_idx = self
            .records
            .iter()
            .find(|c| value >= c.start && value <= c.end)
            .map(|c| c.country as usize)
            .unwrap_or(0);
        let country = COUNTRY_CODES.get(country_idx).copied().unwrap_or("--");
        if cfg.black_country.iter().any(|c| c == country) {
            self.ip_caches.insert(value, false);
            return false;
        }
        if cfg.white_country.is_empty() || cfg.white_country.iter().any(|c| c == country) {
            self.ip_caches.insert(value, true);
            return true;
        }
        self.ip_caches.insert(value, false);
        false
    }

    /// C# `NeedRead()`：文件在 && 还没读过（`last == null`）。
    pub fn need_read(&self, file_exists: bool) -> bool {
        file_exists && self.last.is_none()
    }

    /// C# `NeedUpdate()`：`(文件不在 || 没读过 `last` || (`last` 日期 != 今天 && 现在 > 4 点))`
    /// 且 `(WhiteCountry 或 BlackCountry 非空)`。
    pub fn need_update(&self, file_exists: bool, today_ymd: &str, hour: u32, cfg: &GeoRegistryInfo) -> bool {
        (file_exists == false
            || self.last.is_none()
            || (self.last.as_deref() != Some(today_ymd) && hour > 4))
            && (!cfg.white_country.is_empty() || !cfg.black_country.is_empty())
    }

    /// 缓存条目数（诊断用）
    pub fn cache_len(&self) -> usize {
        self.ip_caches.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment
2|apnic|20261225|1234|19890101|20261225|+0800
apnic|CN|ipv4|1.2.3.0|256|20110101|allocated
apnic|JP|ipv4|5.6.7.0|1024|20110101|allocated
apnic|ZZ|ipv4|9.9.9.0|256|20110101|allocated
apnic|CN|ipv6|2400:da00::|32|20110101|allocated
not-enough-parts
";

    fn cfg() -> GeoRegistryInfo {
        GeoRegistryInfo {
            url: DEFAULT_URL.to_string(),
            white_country: Vec::new(),
            black_country: Vec::new(),
            black_messengers: Vec::new(),
        }
    }

    #[test]
    fn country_codes_index_matches_csharp() {
        assert_eq!(COUNTRY_CODES.len(), 250);
        assert_eq!(COUNTRY_CODES[0], "--");
        assert_eq!(COUNTRY_CODES[1], "AF");
        assert_eq!(COUNTRY_CODES[248], "ZM");
        assert_eq!(COUNTRY_CODES[249], "ZW");
        // 常用码
        let cn = COUNTRY_CODES.iter().position(|c| *c == "CN").unwrap();
        assert_eq!(cn, 46);
    }

    #[test]
    fn load_text_parses_apnic_file_like_csharp() {
        let mut t = CountryTransfer::new();
        t.load_text(SAMPLE);
        // apnic 头 → last = yyyyMMdd
        assert_eq!(t.last(), Some("20261225"));
        // 只保留「国家码认识 && ipv4」的记录（ZZ 不认识 → 跳过；ipv6 跳过）
        assert_eq!(t.records_len(), 2);
        let cn = t.records[0];
        assert_eq!(COUNTRY_CODES[cn.country as usize], "CN");
        assert_eq!(cn.start, u32::from_be_bytes([1, 2, 3, 0]));
        assert_eq!(cn.end, u32::from_be_bytes([1, 2, 3, 0]) + 255);
        // 按 start 升序
        assert_eq!(t.records[1].start, u32::from_be_bytes([5, 6, 7, 0]));
        assert_eq!(t.records[1].end, u32::from_be_bytes([5, 6, 7, 0]) + 1023);
    }

    #[test]
    fn test_requires_all_three_conditions_then_filters_by_country() {
        let mut t = CountryTransfer::new();
        let mut c = cfg();
        // records 为空 → 全放行
        let ip_cn = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert!(t.test(1, ip_cn, &c));

        t.load_text(SAMPLE);
        // BlackMessengers 不含该 type → 放行
        c.black_country = vec!["CN".to_string()];
        assert!(t.test(1, ip_cn, &c));

        c.black_messengers = vec![1];
        // 黑名单命中 → 拒
        assert!(!t.test(1, ip_cn, &c));
        // 别的国家（JP 1.2.3.x 之外）：5.6.7.1 属 JP → 不在黑名单 → 白名单为空 → 放行
        let ip_jp = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 1));
        assert!(t.test(1, ip_jp, &c));
        // 查不到任何记录 → 国家码 "--" → 不在黑名单 → 白名单空 → 放行
        let ip_none = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(t.test(1, ip_none, &c));

        // 白名单非空：JP 在 → 放行；CN 不在且未命中黑 → 拒（但 CN 已在黑名单）
        // ★ 照抄 C# 的坑：`ipCaches` **只按 IP 缓存**（不看配置），所以上面已被判「放行」的
        // `ip_none` 在这里会直接命中缓存返回 `true`；要测白名单判定得用新实例
        let mut c2 = cfg();
        c2.black_messengers = vec![1];
        c2.white_country = vec!["JP".to_string()];
        assert!(t.test(1, ip_none, &c2), "ipCaches 只按 IP 缓存（C# 同款）");
        let mut t2 = CountryTransfer::new();
        t2.load_text(SAMPLE);
        assert!(t2.test(1, ip_jp, &c2));
        assert!(!t2.test(1, ip_cn, &c2));
        // 查不到记录 → "--" 不在白名单 → 拒
        assert!(!t2.test(1, ip_none, &c2));

        // 私网 / IPv6 一律放行
        let mut t3 = CountryTransfer::new();
        t3.load_text(SAMPLE);
        let mut c3 = cfg();
        c3.black_messengers = vec![1];
        c3.white_country = vec!["JP".to_string()];
        assert!(t3.test(1, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), &c3));
        assert!(t3.test(1, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), &c3));
        assert!(t3.test(1, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), &c3));
        assert!(t3.test(1, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), &c3));
        assert!(t3.test(1, IpAddr::V6("2400:da00::1".parse().unwrap()), &c3));
        // 私网 / IPv6 不进 ipCaches
        assert_eq!(t3.cache_len(), 0);
    }

    #[test]
    fn need_read_and_need_update_follow_csharp() {
        let mut t = CountryTransfer::new();
        let mut c = cfg();
        // 文件在但没读过 → need_read
        assert!(t.need_read(true));
        assert!(!t.need_read(false));
        // 没有任何国家配置 → need_update 恒 false（即使文件不在）
        assert!(!t.need_update(false, "20261227", 10, &c));

        c.white_country = vec!["JP".to_string()];
        // 文件不在 → 要更新
        assert!(t.need_update(false, "20261227", 10, &c));
        // 读过（last 有）且同一天 → 不更新（即使已过 4 点）
        t.load_text(SAMPLE);
        assert!(!t.need_read(true));
        assert!(!t.need_update(true, "20261225", 10, &c));
        // 不是同一天：4 点前不更新，4 点后更新
        assert!(!t.need_update(true, "20261227", 4, &c));
        assert!(t.need_update(true, "20261227", 5, &c));
    }
}
