//! 局域网发现中继（对齐 C# `linker.discovery`）。
//!
//! 参考文件（C# 侧 `src/linker.discovery/`）：
//! - `DiscoveryProtocolPresets.cs`：6 个预设（mDNS / SSDP / LLMNR / NBNS / WS-Discovery / Hikvision-SADP）；
//! - `DiscoveryProtocolInfo.cs` / `DiscoveryProtocolType.cs`：协议描述（`Type` 枚举 `Multicast = 0` / `Broadcast = 1`）；
//! - `DiscoveryProtocolHelper.cs`：`IsAny` / `IsMulticast` / `IsLinkLocal` 等地址判定。
//!
//! 第 138 步：先落「协议目录 + 地址判定」的纯逻辑部分（1:1 照抄常量与判定）；
//! `DiscoveryRelaySession`（真实 UPD 收发 + 载荷地址重写）在后续步骤接入。

use std::net::Ipv4Addr;

/// C# `DiscoveryProtocolType`（`Multicast = 0` / `Broadcast = 1`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryProtocolType {
    Multicast,
    Broadcast,
}

impl DiscoveryProtocolType {
    pub fn as_i32(self) -> i32 {
        match self {
            Self::Multicast => 0,
            Self::Broadcast => 1,
        }
    }
    pub fn from_i32(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Multicast),
            1 => Some(Self::Broadcast),
            _ => None,
        }
    }
}

/// C# `DiscoveryProtocolInfo`（`Handler` 是运行期对象，不在此列）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryProtocolInfo {
    pub name: String,
    pub address: Ipv4Addr,
    pub port: u16,
    pub type_: DiscoveryProtocolType,
    /// 默认 255（C# `Ttl { get; set; } = 255`）
    pub ttl: u8,
    pub disabled: bool,
    pub lan_ips: Vec<Ipv4Addr>,
    pub remark: String,
}

/// C# `DiscoveryProtocolHelper.IsAny`：`IPAddress.Any`（0.0.0.0）或 `IPAddress.None`（255.255.255.255）。
pub fn is_any(addr: Ipv4Addr) -> bool {
    addr == Ipv4Addr::UNSPECIFIED || addr == Ipv4Addr::BROADCAST
}

/// C# `DiscoveryProtocolHelper.IsMulticast`：首字节 224..=239。
pub fn is_multicast(addr: Ipv4Addr) -> bool {
    (224..=239).contains(&addr.octets()[0])
}

/// C# `DiscoveryProtocolHelper.IsLinkLocal`：`169.254.0.0/16`。
pub fn is_link_local(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 169 && o[1] == 254
}

/// C# `DiscoveryProtocolPresets.CreateDefault()`（顺序 / 地址 / 端口 / 类型 / TTL / 备注逐项照抄）。
pub fn presets() -> Vec<DiscoveryProtocolInfo> {
    fn p(
        name: &str,
        address: [u8; 4],
        port: u16,
        type_: DiscoveryProtocolType,
        ttl: u8,
        remark: &str,
    ) -> DiscoveryProtocolInfo {
        DiscoveryProtocolInfo {
            name: name.to_string(),
            address: Ipv4Addr::new(address[0], address[1], address[2], address[3]),
            port,
            type_,
            ttl,
            disabled: false,
            lan_ips: Vec::new(),
            remark: remark.to_string(),
        }
    }
    use DiscoveryProtocolType::{Broadcast, Multicast};
    vec![
        p(
            "mDNS",
            [224, 0, 0, 251],
            5353,
            Multicast,
            255,
            "Bonjour, DNS-SD, printers, and local services",
        ),
        p(
            "SSDP",
            [239, 255, 255, 250],
            1900,
            Multicast,
            4,
            "UPnP, DLNA, routers, NAS, and media devices",
        ),
        p(
            "LLMNR",
            [224, 0, 0, 252],
            5355,
            Multicast,
            255,
            "Windows link-local multicast name resolution",
        ),
        p(
            "NBNS",
            [255, 255, 255, 255],
            137,
            Broadcast,
            255,
            "NetBIOS name service and legacy Windows discovery",
        ),
        p(
            "WS-Discovery",
            [239, 255, 255, 250],
            3702,
            Multicast,
            4,
            "ONVIF, printers, and Windows network discovery",
        ),
        p(
            "Hikvision-SADP",
            [239, 255, 255, 250],
            37020,
            Multicast,
            4,
            "Hikvision SADP transparent discovery relay",
        ),
    ]
}

// ==================== 包哈希 / 键 ====================

/// C# `DiscoveryProtocolPacketHash.Compute`（FNV-1a 变体，`Offset` 与 `Prime` 逐位照抄）。
pub fn packet_hash(payload: &[u8]) -> u64 {
    const OFFSET: u64 = 14_695_981_039_346_656_037;
    const PRIME: u64 = 1_099_511_628_211;
    let mut hash = OFFSET;
    for &value in payload {
        hash ^= value as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash ^= payload.len() as u32 as u64;
    hash = hash.wrapping_mul(PRIME);
    hash
}

/// C# `DiscoveryProtocolKeyHelper.AddPayloadHashKey`：`"payload:" + hash.ToString("x16")`。
pub fn payload_hash_key(hash: u64) -> String {
    format!("payload:{hash:016x}")
}

/// C# `DiscoveryProtocolKeyHelper.AddDistinct`：已存在就不再加。
pub fn add_distinct(keys: &mut Vec<String>, key: String) {
    if !keys.contains(&key) {
        keys.push(key);
    }
}

/// C# `DiscoveryProtocolKeyHelper.AddLowerAsciiKey`。
pub fn add_lower_ascii_key(keys: &mut Vec<String>, prefix: &str, value: &[u8]) {
    let mut s = String::with_capacity(prefix.len() + value.len());
    s.push_str(prefix);
    for &b in value {
        if (b'A'..=b'Z').contains(&b) {
            s.push((b + 32) as char);
        } else {
            s.push(b as char);
        }
    }
    add_distinct(keys, s);
}

/// C# `DiscoveryProtocolKeyHelper.AddLowerUtf8Key`（先去首尾空白；纯 ASCII 走小写 ASCII，否则 UTF-8 小写）。
pub fn add_lower_utf8_key(keys: &mut Vec<String>, prefix: &str, value: &[u8]) {
    let v = trim_utf8_whitespace(value);
    if v.is_empty() {
        return;
    }
    if v.iter().all(|b| *b <= 0x7f) {
        add_lower_ascii_key(keys, prefix, v);
        return;
    }
    let normalized = String::from_utf8_lossy(v).to_lowercase();
    add_distinct(keys, format!("{prefix}{normalized}"));
}

/// C# `TrimUtf8Whitespace`（`<= 0x20` 视为空白）。
fn trim_utf8_whitespace(value: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = value.len() as isize - 1;
    while (start as isize) <= end && value[start] <= 0x20 {
        start += 1;
    }
    while end >= start as isize && value[end as usize] <= 0x20 {
        end -= 1;
    }
    if end < start as isize {
        return &[];
    }
    &value[start..=(end as usize)]
}

// ==================== HTTP 风格头 / XML 轻量解析 ====================

/// C# `DiscoveryProtocolHttpLikeHeaders.TrimAscii`（首尾 `<= 0x20` 去掉）。
pub fn trim_ascii(value: &[u8]) -> &[u8] {
    trim_utf8_whitespace(value)
}

/// C# `DiscoveryProtocolHttpLikeHeaders.AsciiEqualsIgnoreCase`。
pub fn ascii_equals_ignore_case(left: &[u8], right: &str) -> bool {
    let rb = right.as_bytes();
    if left.len() != rb.len() {
        return false;
    }
    for (a, b) in left.iter().zip(rb.iter()) {
        let a = if (b'A'..=b'Z').contains(a) { a + 32 } else { *a };
        let b = if (b'A'..=b'Z').contains(b) { b + 32 } else { *b };
        if a != b {
            return false;
        }
    }
    true
}

fn index_of_line_end(value: &[u8]) -> Option<usize> {
    let lf = value.iter().position(|b| *b == b'\n')?;
    if lf > 0 && value[lf - 1] == b'\r' {
        Some(lf - 1)
    } else {
        Some(lf)
    }
}

fn line_break_length(value: &[u8]) -> usize {
    if value.len() >= 2 && value[0] == b'\r' && value[1] == b'\n' {
        return 2;
    }
    if !value.is_empty() && value[0] == b'\n' {
        return 1;
    }
    0
}

/// C# `DiscoveryProtocolHttpLikeHeaders.TryGetHeader`（返回已 trim 的值字节）。
pub fn http_try_get_header<'a>(payload: &'a [u8], header_name: &str) -> Option<&'a [u8]> {
    let mut offset = 0usize;
    while offset < payload.len() {
        let rest = &payload[offset..];
        let line_end = index_of_line_end(rest);
        let line = match line_end {
            Some(e) => &rest[..e],
            None => rest,
        };
        offset += match line_end {
            Some(e) => e + line_break_length(&rest[e..]),
            None => payload.len() - offset,
        };
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        if colon == 0 {
            continue;
        }
        let name = trim_ascii(&line[..colon]);
        if !ascii_equals_ignore_case(name, header_name) {
            continue;
        }
        return Some(trim_ascii(&line[colon + 1..]));
    }
    None
}

/// C# `DiscoveryProtocolXmlLite.TryGetElementText`（去首尾空白后的元素文本）。
pub fn xml_try_get_element_text(payload: &[u8], local_name: &str) -> Option<Vec<u8>> {
    let mut offset = 0usize;
    while offset < payload.len() {
        let open_rel = payload[offset..].iter().position(|b| *b == b'<')?;
        let open = offset + open_rel;
        if open + 1 >= payload.len() {
            break;
        }
        let marker = payload[open + 1];
        if marker == b'/' || marker == b'!' || marker == b'?' {
            offset = open + 1;
            continue;
        }
        let name_start = open + 1;
        let mut name_end = name_start;
        while name_end < payload.len() {
            let current = payload[name_end];
            if current == b'>' || current == b'/' || current <= 0x20 {
                break;
            }
            name_end += 1;
        }
        let mut element_name = &payload[name_start..name_end];
        if let Some(colon) = element_name.iter().rposition(|b| *b == b':') {
            element_name = &element_name[colon + 1..];
        }
        let Some(tag_rel) = payload[name_end..].iter().position(|b| *b == b'>') else {
            break;
        };
        let tag_end = name_end + tag_rel;
        if element_name != local_name.as_bytes() {
            offset = tag_end + 1;
            continue;
        }
        let Some(close) = payload[tag_end + 1..].iter().position(|b| *b == b'<') else {
            break;
        };
        let raw = &payload[tag_end + 1..tag_end + 1 + close];
        return Some(trim_utf8_whitespace(raw).to_vec());
    }
    None
}

// ==================== DNS 风格包（mDNS / LLMNR / NBNS） ====================

/// C# `DiscoveryProtocolDnsPacket.ReadUInt16`（越界返回 0）。
pub fn dns_read_u16(payload: &[u8], offset: usize) -> u16 {
    match (payload.get(offset), payload.get(offset + 1)) {
        (Some(a), Some(b)) => ((*a as u16) << 8) | (*b as u16),
        _ => 0,
    }
}

/// C# `DiscoveryProtocolDnsPacket.TryReadName`：`.name`（压缩指针最多跳 16 次；ASCII 转小写，
/// 非可打印字节写 `\ddd`；返回 `(name, nextOffset)`）。
pub fn dns_try_read_name(payload: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut current = offset;
    let mut jumps = 0usize;
    let mut jumped = false;
    let mut next_offset: Option<usize> = None;
    while current < payload.len() {
        let length = payload[current];
        if length == 0 {
            if !jumped {
                next_offset = Some(current + 1);
            }
            return Some((name, next_offset.unwrap_or(offset)));
        }
        if (length & 0xc0) == 0xc0 {
            if current + 1 >= payload.len() {
                break;
            }
            let pointer = (((length & 0x3f) as usize) << 8) | payload[current + 1] as usize;
            if pointer >= payload.len() {
                break;
            }
            if !jumped {
                next_offset = Some(current + 2);
            }
            current = pointer;
            jumped = true;
            jumps += 1;
            if jumps > 16 {
                break;
            }
            continue;
        }
        if (length & 0xc0) != 0 {
            break;
        }
        current += 1;
        let len = length as usize;
        if current + len > payload.len() {
            break;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in &payload[current..current + len] {
            if (b'A'..=b'Z').contains(&b) {
                name.push((b + 32) as char);
            } else if (0x20..=0x7e).contains(&b) {
                name.push(b as char);
            } else {
                name.push('\\');
                name.push_str(&format!("{b:03}"));
            }
        }
        current += len;
    }
    None
}

/// C# `DiscoveryProtocolDnsPacket.TryReadQuestion`：返回 `(name, type, class)`，成功时推进 `offset`。
pub fn dns_try_read_question(payload: &[u8], offset: &mut usize) -> Option<(String, u16, u16)> {
    let (name, next) = dns_try_read_name(payload, *offset)?;
    if next + 4 > payload.len() {
        return None;
    }
    let type_ = dns_read_u16(payload, next);
    let class = dns_read_u16(payload, next + 2);
    *offset = next + 4;
    Some((name, type_, class))
}

/// C# `DiscoveryProtocolDnsPacket.TryReadResourceRecordHeader`：返回 `(name, type, class, dataLength)`。
pub fn dns_try_read_rr_header(
    payload: &[u8],
    offset: &mut usize,
) -> Option<(String, u16, u16, u16)> {
    let (name, next) = dns_try_read_name(payload, *offset)?;
    if next + 10 > payload.len() {
        return None;
    }
    let type_ = dns_read_u16(payload, next);
    let class = dns_read_u16(payload, next + 2);
    let data_length = dns_read_u16(payload, next + 8);
    *offset = next + 10;
    Some((name, type_, class, data_length))
}

fn dns_like_add_keys(
    prefix: &str,
    name: &str,
    type_: u16,
    class: u16,
    keys: &mut Vec<String>,
) -> usize {
    if name.is_empty() {
        return 0;
    }
    let normalized_class = class & 0x7fff;
    let before = keys.len();
    add_distinct(keys, format!("{prefix}:{name}:*"));
    add_distinct(
        keys,
        format!("{prefix}:{name}:{type_}:{normalized_class}"),
    );
    keys.len() - before
}

/// C# `DiscoveryProtocolHandlerDnsLike.GetQueryKeys`。
pub fn dns_like_query_keys(payload: &[u8], keys: &mut Vec<String>, prefix: &str) -> usize {
    if payload.len() < 12 {
        return 0;
    }
    let question_count = dns_read_u16(payload, 4) as usize;
    let mut offset = 12usize;
    let mut added = 0usize;
    for _ in 0..question_count {
        let Some((name, type_, class)) = dns_try_read_question(payload, &mut offset) else {
            break;
        };
        added += dns_like_add_keys(prefix, &name, type_, class, keys);
    }
    added
}

/// C# `DiscoveryProtocolHandlerDnsLike.GetResponseKeys`（QR 位为 0 不算响应 → 0）。
pub fn dns_like_response_keys(payload: &[u8], keys: &mut Vec<String>, prefix: &str) -> usize {
    if payload.len() < 12 {
        return 0;
    }
    if (payload[2] & 0x80) == 0 {
        return 0;
    }
    let question_count = dns_read_u16(payload, 4) as usize;
    let answer_count = dns_read_u16(payload, 6) as usize;
    let authority_count = dns_read_u16(payload, 8) as usize;
    let additional_count = dns_read_u16(payload, 10) as usize;
    let mut offset = 12usize;
    for _ in 0..question_count {
        if dns_try_read_question(payload, &mut offset).is_none() {
            return 0;
        }
    }
    let mut added = 0usize;
    let record_count = answer_count + authority_count + additional_count;
    for _ in 0..record_count {
        let Some((name, type_, class, data_length)) = dns_try_read_rr_header(payload, &mut offset)
        else {
            break;
        };
        added += dns_like_add_keys(prefix, &name, type_, class, keys);
        if offset + data_length as usize > payload.len() {
            break;
        }
        offset += data_length as usize;
    }
    added
}

// ==================== 协议处理器（C# `DiscoveryProtocolHandler*`） ====================

/// C# `DiscoveryProtocolHandlerSelector.Select` 的 7 个处理器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoveryHandler {
    Mdns,
    Llmnr,
    Nbns,
    Ssdp,
    WsDiscovery,
    Sadp,
    PayloadHash,
}

impl DiscoveryHandler {
    /// C# `DiscoveryProtocolHandlerSelector.Select`（端口优先，其次名字包含，顺序照抄）。
    pub fn select(protocol: &DiscoveryProtocolInfo) -> Self {
        let name = protocol.name.to_lowercase();
        if protocol.port == 5353 || name.contains("mdns") {
            return Self::Mdns;
        }
        if protocol.port == 5355 || name.contains("llmnr") {
            return Self::Llmnr;
        }
        if protocol.port == 137 || name.contains("nbns") || name.contains("netbios") {
            return Self::Nbns;
        }
        if protocol.port == 1900 || name.contains("ssdp") || name.contains("upnp") {
            return Self::Ssdp;
        }
        if protocol.port == 3702 || name.contains("ws-discovery") || name.contains("onvif") {
            return Self::WsDiscovery;
        }
        if protocol.port == 37020 || name.contains("sadp") || name.contains("hikvision") {
            return Self::Sadp;
        }
        Self::PayloadHash
    }

    /// C# `ReceiveLanResponsesOnForwardSockets`：只有 `Llmnr/Nbns/Sadp/Ssdp/Ws` 覆写为 `true`
    /// （`IDiscoveryProtocolHandler.cs:8` 默认 `false`；`Mdns` 显式 false；`PayloadHash` **不覆写** → false）。
    ///
    /// 第 153 步修正：之前写成 `!matches!(self, Self::Mdns)` → 把 `PayloadHash`(SADP 外的哈希类) 误判为 true。
    pub fn receive_lan_responses_on_forward_sockets(self) -> bool {
        matches!(
            self,
            Self::Llmnr | Self::Nbns | Self::Sadp | Self::Ssdp | Self::WsDiscovery
        )
    }

    /// C# `AllowRecentResponseFallback`（只有 `DiscoveryProtocolHandlerPayloadHash` 为 true）。
    pub fn allow_recent_response_fallback(self) -> bool {
        matches!(self, Self::PayloadHash)
    }

    /// C# `GetQueryKeys`：把这条报文能匹配到的「查询键」加进 `keys`，返回新增数量。
    pub fn query_keys(self, payload: &[u8], keys: &mut Vec<String>) -> usize {
        match self {
            Self::Mdns => dns_like_query_keys(payload, keys, "mdns"),
            Self::Llmnr => dns_like_query_keys(payload, keys, "llmnr"),
            Self::Nbns => dns_like_query_keys(payload, keys, "nbns"),
            Self::Ssdp => {
                let Some(st) = http_try_get_header(payload, "ST") else {
                    return 0;
                };
                let before = keys.len();
                ssdp_add_keys(st, keys, true);
                keys.len() - before
            }
            Self::WsDiscovery => {
                let Some(v) = xml_try_get_element_text(payload, "MessageID") else {
                    return 0;
                };
                let before = keys.len();
                add_lower_utf8_key(keys, "wsd:", &v);
                keys.len() - before
            }
            Self::Sadp | Self::PayloadHash => {
                add_distinct(keys, payload_hash_key(packet_hash(payload)));
                1
            }
        }
    }

    /// C# `GetResponseKeys`：把这条响应能匹配到的「查询键」加进 `keys`。
    pub fn response_keys(self, payload: &[u8], keys: &mut Vec<String>) -> usize {
        match self {
            Self::Mdns => dns_like_response_keys(payload, keys, "mdns"),
            Self::Llmnr => dns_like_response_keys(payload, keys, "llmnr"),
            Self::Nbns => dns_like_response_keys(payload, keys, "nbns"),
            Self::Ssdp => {
                if !ssdp_is_http_response(payload) {
                    return 0;
                }
                let Some(st) = http_try_get_header(payload, "ST") else {
                    return 0;
                };
                let before = keys.len();
                ssdp_add_keys(st, keys, false);
                keys.len() - before
            }
            Self::WsDiscovery => {
                let Some(v) = xml_try_get_element_text(payload, "RelatesTo") else {
                    return 0;
                };
                let before = keys.len();
                add_lower_utf8_key(keys, "wsd:", &v);
                keys.len() - before
            }
            Self::Sadp | Self::PayloadHash => {
                add_distinct(keys, payload_hash_key(packet_hash(payload)));
                1
            }
        }
    }
}

fn ssdp_add_keys(value: &[u8], keys: &mut Vec<String>, query: bool) {
    let v = trim_ascii(value);
    if v.is_empty() {
        return;
    }
    add_lower_ascii_key(keys, "ssdp:", v);
    if !query || ascii_equals_ignore_case(v, "ssdp:all") {
        add_distinct(keys, "ssdp:*".to_string());
    }
}

fn ssdp_is_http_response(payload: &[u8]) -> bool {
    let line = match payload.iter().position(|b| *b == b'\n') {
        Some(lf) => &payload[..lf],
        None => payload,
    };
    let line = trim_ascii(line);
    ascii_starts_with_ignore_case(line, "HTTP/")
}

fn ascii_starts_with_ignore_case(value: &[u8], prefix: &str) -> bool {
    let pb = prefix.as_bytes();
    if value.len() < pb.len() {
        return false;
    }
    for (a, b) in value.iter().zip(pb.iter()) {
        let a = if (b'A'..=b'Z').contains(a) { a + 32 } else { *a };
        let b = if (b'A'..=b'Z').contains(b) { b + 32 } else { *b };
        if a != b {
            return false;
        }
    }
    true
}

// ==================== 最近包缓存（C# `DiscoveryProtocolRecentPacketCache`） ====================

/// C# `DiscoveryProtocolRecentPacketCache`：`hash → 过期毫秒`，每 32 次写清理一次过期项。
#[derive(Debug, Default)]
pub struct RecentPacketCache {
    ttl_ms: u64,
    items: std::collections::HashMap<u64, u64>,
    operations: u32,
}

impl RecentPacketCache {
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            items: std::collections::HashMap::new(),
            operations: 0,
        }
    }

    pub fn add(&mut self, hash: u64, now_ms: u64) {
        self.items.insert(hash, now_ms + self.ttl_ms);
        self.operations = self.operations.wrapping_add(1);
        if (self.operations & 0x1f) != 0 {
            return;
        }
        let now = now_ms;
        self.items.retain(|_, expires| *expires > now);
    }

    pub fn contains(&self, hash: u64, now_ms: u64) -> bool {
        matches!(self.items.get(&hash), Some(expires) if *expires > now_ms)
    }
}

// ==================== 地址映射（C# `DiscoveryAddressMapEntry` / `DiscoveryRelayAddressRewrite`） ====================

/// C# `DiscoveryAddressMapEntry`：`real` 网段 → `mapped` 网段的 1:1 映射（按前缀掩码保留主机位）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscoveryAddressMapEntry {
    mapped_network: u32,
    real_network: u32,
    mask: u32,
    pub prefix_length: i32,
}

impl DiscoveryAddressMapEntry {
    /// C# `DiscoveryAddressMapEntry.Create`（前缀 `0..=32`，越界返回 `None`）。
    pub fn create(mapped: Ipv4Addr, real: Ipv4Addr, prefix_length: i32) -> Option<Self> {
        if !(0..=32).contains(&prefix_length) {
            return None;
        }
        let mask = if prefix_length == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix_length as u32)
        };
        Some(Self {
            mapped_network: u32::from(mapped) & mask,
            real_network: u32::from(real) & mask,
            mask,
            prefix_length,
        })
    }

    /// C# `DiscoveryAddressMapEntry.TryMapRealToMapped`。
    pub fn try_map_real_to_mapped(&self, real: &[u8; 4]) -> Option<[u8; 4]> {
        let r = u32::from_be_bytes(*real);
        if (r & self.mask) != self.real_network {
            return None;
        }
        let m = (self.mapped_network & self.mask) | (r & !self.mask);
        Some(m.to_be_bytes())
    }

    pub fn real_network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.real_network)
    }
    pub fn mapped_network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.mapped_network)
    }

    /// C# `DiscoveryAddressMapEntry.RealNetworkOverlaps`（第 155 步）。
    pub fn real_network_overlaps(&self, other: &Self) -> bool {
        networks_overlap(self.real_network, self.mask, other.real_network, other.mask)
    }

    /// C# `DiscoveryAddressMapEntry.MappedNetworkOverlaps`（第 155 步）。
    pub fn mapped_network_overlaps(&self, other: &Self) -> bool {
        networks_overlap(self.mapped_network, self.mask, other.mapped_network, other.mask)
    }
}

/// C# `DiscoveryAddressMapEntry.NetworksOverlap`：**任一方向**包含即算重叠（两边掩码可不同）。
fn networks_overlap(left_network: u32, left_mask: u32, right_network: u32, right_mask: u32) -> bool {
    (left_network & right_mask) == right_network || (right_network & left_mask) == left_network
}

/// C# `DiscoveryRelayTransfer.PrepareAddressMaps`（第 155 步）：按顺序收，
/// 与**已收项**的 `RealNetwork` 或 `MappedNetwork` 重叠的一律跳过（C# 同：不报警，只不收）。
pub fn prepare_address_maps(maps: &[DiscoveryAddressMapEntry]) -> Vec<DiscoveryAddressMapEntry> {
    let mut result: Vec<DiscoveryAddressMapEntry> = Vec::with_capacity(maps.len());
    for m in maps {
        let overlaps = result
            .iter()
            .any(|a| m.real_network_overlaps(a) || m.mapped_network_overlaps(a));
        if !overlaps {
            result.push(*m);
        }
    }
    result
}

/// C# `DiscoveryProtocolRewriteContext` 的纯逻辑部分：拿一张地址映射表做 `real → mapped`。
#[derive(Clone, Copy, Debug)]
pub struct DiscoveryRewriteContext<'a> {
    pub address_maps: &'a [DiscoveryAddressMapEntry],
}

impl<'a> DiscoveryRewriteContext<'a> {
    pub fn new(address_maps: &'a [DiscoveryAddressMapEntry]) -> Self {
        Self { address_maps }
    }
    pub fn has_address_maps(&self) -> bool {
        !self.address_maps.is_empty()
    }
    /// C# `DiscoveryProtocolRewriteContext.TryMapRealToMapped`：第一个命中的映射生效。
    pub fn try_map_real_to_mapped(&self, real: [u8; 4]) -> Option<[u8; 4]> {
        for m in self.address_maps {
            if let Some(out) = m.try_map_real_to_mapped(&real) {
                return Some(out);
            }
        }
        None
    }
}

// ==================== 载荷地址重写（C# `DiscoveryProtocolPayloadRewriteHelper`） ====================

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// C# `TryParseDottedDecimal`：严格的 `a.b.c.d`（每段 0..=255，无前导空白；末尾不可多段）。
pub fn try_parse_dotted_decimal(t: &[u8], start: usize, length: usize) -> Option<[u8; 4]> {
    let mut parts = [0u8; 4];
    let mut part = 0usize;
    let mut value = 0u32;
    let mut digits = 0usize;
    for i in 0..length {
        let c = *t.get(start + i)?;
        if c == b'.' {
            if digits == 0 || part >= 3 {
                return None;
            }
            parts[part] = value as u8;
            part += 1;
            value = 0;
            digits = 0;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (c - b'0') as u32;
        if value > 255 {
            return None;
        }
        digits += 1;
    }
    if digits == 0 || part != 3 {
        return None;
    }
    parts[part] = value as u8;
    Some(parts)
}

fn trim_range(t: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && t[start] <= 0x20 {
        start += 1;
    }
    while end > start && t[end - 1] <= 0x20 {
        end -= 1;
    }
    (start, end)
}

fn is_scheme_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.'
}

fn find_scheme_start(t: &[u8], scheme_separator: usize) -> isize {
    let mut start = scheme_separator as isize - 1;
    while start >= 0 && is_scheme_char(t[start as usize]) {
        start -= 1;
    }
    start += 1;
    if (start as usize) < scheme_separator && t[start as usize].is_ascii_alphabetic() {
        start
    } else {
        -1
    }
}

fn find_authority_end(t: &[u8], start: usize, end: usize) -> usize {
    let mut offset = start;
    while offset < end {
        let v = t[offset];
        if matches!(v, b'/' | b'?' | b'#' | b'<' | b'>' | b'"' | b'\'') || v <= 0x20 {
            break;
        }
        offset += 1;
    }
    offset
}

fn find_host_start(t: &[u8], authority_start: usize, authority_end: usize) -> usize {
    let mut at: Option<usize> = None;
    let mut i = authority_start;
    while i < authority_end {
        if t[i] == b'@' {
            at = Some(i);
        }
        i += 1;
    }
    match at {
        Some(p) => p + 1,
        None => authority_start,
    }
}

fn find_host_end(t: &[u8], host_start: usize, authority_end: usize) -> usize {
    let mut offset = host_start;
    while offset < authority_end {
        if t[offset] == b':' {
            break;
        }
        offset += 1;
    }
    offset
}

fn rewrite_url_hosts_in_range(
    ctx: &DiscoveryRewriteContext,
    t: &[u8],
    start: usize,
    end: usize,
    builder: &mut Option<Vec<u8>>,
    copy_from: &mut usize,
) {
    if end <= start {
        return;
    }
    let mut search = start;
    while search < end {
        let Some(rel) = find_sub(&t[search..end], b"://") else {
            break;
        };
        let scheme_separator = search + rel;
        let scheme_start = find_scheme_start(t, scheme_separator);
        if scheme_start < 0 || (scheme_start as usize) < start {
            search = scheme_separator + 3;
            continue;
        }
        let authority_start = scheme_separator + 3;
        let authority_end = find_authority_end(t, authority_start, end);
        if authority_end <= authority_start {
            search = authority_start;
            continue;
        }
        let host_start = find_host_start(t, authority_start, authority_end);
        if host_start >= authority_end || t[host_start] == b'[' {
            search = authority_end;
            continue;
        }
        let host_end = find_host_end(t, host_start, authority_end);
        if let Some(ip) = try_parse_dotted_decimal(t, host_start, host_end - host_start) {
            if let Some(mapped) = ctx.try_map_real_to_mapped(ip) {
                if mapped != ip {
                    let buf = builder.get_or_insert_with(|| Vec::with_capacity(t.len() + 16));
                    buf.extend_from_slice(&t[*copy_from..host_start]);
                    buf.extend_from_slice(
                        format!("{}.{}.{}.{}", mapped[0], mapped[1], mapped[2], mapped[3])
                            .as_bytes(),
                    );
                    *copy_from = host_end;
                }
            }
        }
        search = authority_end;
    }
}

fn finish_rewrite(text: &[u8], builder: Option<Vec<u8>>, copy_from: usize) -> Option<Vec<u8>> {
    let mut b = builder?;
    b.extend_from_slice(&text[copy_from..]);
    Some(b)
}

/// C# `DiscoveryProtocolPayloadRewriteHelper.RewriteHttpHeaderUrlHosts`（SSDP 的 `LOCATION` 等）。
pub fn rewrite_http_header_url_hosts(
    ctx: &DiscoveryRewriteContext,
    packet: &[u8],
    header_names: &[&str],
) -> Option<Vec<u8>> {
    if !ctx.has_address_maps() {
        return None;
    }
    let text = std::str::from_utf8(packet).ok()?;
    let t = text.as_bytes();
    let mut builder: Option<Vec<u8>> = None;
    let mut copy_from = 0usize;
    let mut offset = 0usize;
    while offset < t.len() {
        let (line_end, next_offset) = match t[offset..].iter().position(|b| *b == b'\n') {
            Some(lf_rel) => {
                let lf = offset + lf_rel;
                let line_end = if lf > offset && t[lf - 1] == b'\r' {
                    lf - 1
                } else {
                    lf
                };
                (line_end, lf + 1)
            }
            None => (t.len(), t.len()),
        };
        if let Some(colon_rel) = t[offset..line_end].iter().position(|b| *b == b':') {
            let colon = offset + colon_rel;
            if colon > offset {
                let (ns, ne) = trim_range(t, offset, colon);
                let name = &t[ns..ne];
                if header_names
                    .iter()
                    .any(|h| ascii_equals_ignore_case(name, h))
                {
                    rewrite_url_hosts_in_range(
                        ctx,
                        t,
                        colon + 1,
                        line_end,
                        &mut builder,
                        &mut copy_from,
                    );
                }
            }
        }
        offset = next_offset;
    }
    finish_rewrite(t, builder, copy_from)
}

/// 扫 XML 元素（跳过 `</`/`<!`/`<?`、去命名空间前缀、**大小写敏感**匹配 `local_names`），
/// 命中时对 `[value_start, close)` 调用 `f`。
fn xml_for_each_element(
    t: &[u8],
    local_names: &[&str],
    builder: &mut Option<Vec<u8>>,
    copy_from: &mut usize,
    mut f: impl FnMut(&[u8], usize, usize, &mut Option<Vec<u8>>, &mut usize),
) {
    let mut search_from = 0usize;
    while search_from < t.len() {
        let Some(open_rel) = t[search_from..].iter().position(|b| *b == b'<') else {
            break;
        };
        let open = search_from + open_rel;
        if open + 1 >= t.len() {
            break;
        }
        let marker = t[open + 1];
        if marker == b'/' || marker == b'!' || marker == b'?' {
            search_from = open + 1;
            continue;
        }
        let name_start = open + 1;
        let mut name_end = name_start;
        while name_end < t.len() {
            let c = t[name_end];
            if c == b'>' || c == b'/' || c <= 0x20 {
                break;
            }
            name_end += 1;
        }
        if name_end == name_start {
            search_from = open + 1;
            continue;
        }
        let mut element_name = &t[name_start..name_end];
        if let Some(colon) = element_name.iter().rposition(|b| *b == b':') {
            element_name = &element_name[colon + 1..];
        }
        if !local_names
            .iter()
            .any(|n| element_name == n.as_bytes())
        {
            search_from = name_end;
            continue;
        }
        let Some(tag_rel) = t[name_end..].iter().position(|b| *b == b'>') else {
            break;
        };
        let tag_end = name_end + tag_rel;
        let value_start = tag_end + 1;
        let Some(close_rel) = t[value_start..].iter().position(|b| *b == b'<') else {
            break;
        };
        let close = value_start + close_rel;
        f(element_name, value_start, close, builder, copy_from);
        search_from = close + 1;
    }
}

/// C# `RewriteXmlElementUrlHosts`（WS-Discovery 的 `XAddrs`）。
pub fn rewrite_xml_element_url_hosts(
    ctx: &DiscoveryRewriteContext,
    packet: &[u8],
    local_names: &[&str],
) -> Option<Vec<u8>> {
    if !ctx.has_address_maps() {
        return None;
    }
    let text = std::str::from_utf8(packet).ok()?;
    let t = text.as_bytes();
    let mut builder: Option<Vec<u8>> = None;
    let mut copy_from = 0usize;
    xml_for_each_element(t, local_names, &mut builder, &mut copy_from, |_n, vs, ce, b, cf| {
        rewrite_url_hosts_in_range(ctx, t, vs, ce, b, cf);
    });
    finish_rewrite(t, builder, copy_from)
}

/// C# `RewriteXmlIPv4ElementTexts`（SADP 的 `IPv4Address` / `IPv4Gateway`）。
pub fn rewrite_xml_ipv4_element_texts(
    ctx: &DiscoveryRewriteContext,
    packet: &[u8],
    local_names: &[&str],
) -> Option<Vec<u8>> {
    if !ctx.has_address_maps() || packet.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(packet).ok()?;
    let t = text.as_bytes();
    let mut builder: Option<Vec<u8>> = None;
    let mut copy_from = 0usize;
    xml_for_each_element(t, local_names, &mut builder, &mut copy_from, |_n, vs, ce, b, cf| {
        let (ts, te) = trim_range(t, vs, ce);
        if let Some(ip) = try_parse_dotted_decimal(t, ts, te - ts) {
            if let Some(mapped) = ctx.try_map_real_to_mapped(ip) {
                if mapped != ip {
                    let buf = b.get_or_insert_with(|| Vec::with_capacity(t.len() + 16));
                    buf.extend_from_slice(&t[*cf..ts]);
                    buf.extend_from_slice(
                        format!("{}.{}.{}.{}", mapped[0], mapped[1], mapped[2], mapped[3])
                            .as_bytes(),
                    );
                    *cf = te;
                }
            }
        }
    });
    finish_rewrite(t, builder, copy_from)
}

fn try_rewrite_dns_address(
    ctx: &DiscoveryRewriteContext,
    packet: &[u8],
    rewritten: &mut Option<Vec<u8>>,
    offset: usize,
) {
    let Some(slice) = packet.get(offset..offset + 4) else {
        return;
    };
    let real = [slice[0], slice[1], slice[2], slice[3]];
    let Some(mapped) = ctx.try_map_real_to_mapped(real) else {
        return;
    };
    if real == mapped {
        return;
    }
    let buf = rewritten.get_or_insert_with(|| packet.to_vec());
    buf[offset..offset + 4].copy_from_slice(&mapped);
}

/// C# `RewriteDnsLikeAddresses`：只重写 **响应**（`payload[2]&0x80`）里的 A 记录（type 1，4 字节）；
/// `rewrite_nb_records`（NBNS 用）= 再重写 type 32（NB）记录里每 6 字节一组的尾 4 字节地址。
pub fn rewrite_dns_like_addresses(
    ctx: &DiscoveryRewriteContext,
    packet: &[u8],
    rewrite_nb_records: bool,
) -> Option<Vec<u8>> {
    if !ctx.has_address_maps() || packet.len() < 12 {
        return None;
    }
    if (packet[2] & 0x80) == 0 {
        return None;
    }
    let question_count = dns_read_u16(packet, 4) as usize;
    let answer_count = dns_read_u16(packet, 6) as usize;
    let authority_count = dns_read_u16(packet, 8) as usize;
    let additional_count = dns_read_u16(packet, 10) as usize;
    let mut offset = 12usize;
    for _ in 0..question_count {
        dns_try_read_question(packet, &mut offset)?;
    }
    let mut rewritten: Option<Vec<u8>> = None;
    let record_count = answer_count + authority_count + additional_count;
    for _ in 0..record_count {
        let Some((_name, type_, _class, data_length)) = dns_try_read_rr_header(packet, &mut offset)
        else {
            break;
        };
        let dl = data_length as usize;
        if offset + dl > packet.len() {
            break;
        }
        if type_ == 1 && dl == 4 {
            try_rewrite_dns_address(ctx, packet, &mut rewritten, offset);
        } else if rewrite_nb_records && type_ == 32 && dl >= 6 {
            let mut data_offset = offset + 2;
            while data_offset + 4 <= offset + dl {
                try_rewrite_dns_address(ctx, packet, &mut rewritten, data_offset);
                data_offset += 6;
            }
        }
        offset += dl;
    }
    rewritten
}

// ==================== 查询跟踪（C# `DiscoveryRelayQueryTracker`） ====================

/// 一个对端端点（IP + 端口）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryEndpoint(pub Ipv4Addr, pub u16);

/// C# `DiscoveryRelayQueryTracker`：记住「哪个 key 被哪个端点问过」（key TTL / recent TTL）。
#[derive(Debug, Default)]
pub struct QueryTracker {
    key_ttl_ms: u64,
    recent_ttl_ms: u64,
    by_key: std::collections::HashMap<String, Vec<(DiscoveryEndpoint, u64)>>,
    recent: Vec<(DiscoveryEndpoint, u64)>,
    operations: u32,
}

impl QueryTracker {
    pub fn new(key_ttl_ms: u64, recent_ttl_ms: u64) -> Self {
        Self {
            key_ttl_ms,
            recent_ttl_ms,
            by_key: std::collections::HashMap::new(),
            recent: Vec::new(),
            operations: 0,
        }
    }

    fn add_or_update(list: &mut Vec<(DiscoveryEndpoint, u64)>, ep: DiscoveryEndpoint, expires: u64) {
        for item in list.iter_mut() {
            if item.0 == ep {
                *item = (ep, expires);
                return;
            }
        }
        list.push((ep, expires));
    }

    fn add_distinct(dest: &mut Vec<DiscoveryEndpoint>, ep: DiscoveryEndpoint) {
        if !dest.contains(&ep) {
            dest.push(ep);
        }
    }

    fn prune_list(list: &mut Vec<(DiscoveryEndpoint, u64)>, now_ms: u64) {
        list.retain(|(_, expires)| *expires > now_ms);
    }

    fn prune_if_needed(&mut self, now_ms: u64) {
        self.operations = self.operations.wrapping_add(1);
        if (self.operations & 0x1f) != 0 {
            return;
        }
        Self::prune_list(&mut self.recent, now_ms);
        let mut empty: Vec<String> = Vec::new();
        for (key, entries) in self.by_key.iter_mut() {
            Self::prune_list(entries, now_ms);
            if entries.is_empty() {
                empty.push(key.clone());
            }
        }
        for k in empty {
            self.by_key.remove(&k);
        }
    }

    /// C# `Remember(keys, endpoint)`。
    pub fn remember(&mut self, keys: &[String], endpoint: DiscoveryEndpoint, now_ms: u64) {
        let key_expires = now_ms + self.key_ttl_ms;
        let recent_expires = now_ms + self.recent_ttl_ms;
        self.prune_if_needed(now_ms);
        Self::add_or_update(&mut self.recent, endpoint, recent_expires);
        for k in keys {
            let entries = self.by_key.entry(k.clone()).or_default();
            Self::add_or_update(entries, endpoint, key_expires);
        }
    }

    /// C# `GetDestinations(keys, destinations)`：按 key 找请求方端点（去重）。
    pub fn get_destinations(&self, keys: &[String], now_ms: u64) -> Vec<DiscoveryEndpoint> {
        let mut out = Vec::new();
        for k in keys {
            if let Some(entries) = self.by_key.get(k) {
                for (ep, expires) in entries {
                    if *expires > now_ms {
                        Self::add_distinct(&mut out, *ep);
                    }
                }
            }
        }
        out
    }

    /// C# `GetRecentDestinations(destinations)`。
    pub fn get_recent_destinations(&self, now_ms: u64) -> Vec<DiscoveryEndpoint> {
        let mut out = Vec::new();
        for (ep, expires) in &self.recent {
            if *expires > now_ms {
                Self::add_distinct(&mut out, *ep);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_match_csharp_discovery_protocol_presets() {
        let list = presets();
        assert_eq!(list.len(), 6);
        let names: Vec<&str> = list.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "mDNS",
                "SSDP",
                "LLMNR",
                "NBNS",
                "WS-Discovery",
                "Hikvision-SADP"
            ]
        );
        let mdns = &list[0];
        assert_eq!(mdns.address, Ipv4Addr::new(224, 0, 0, 251));
        assert_eq!(mdns.port, 5353);
        assert_eq!(mdns.type_, DiscoveryProtocolType::Multicast);
        assert_eq!(mdns.ttl, 255);
        assert!(!mdns.disabled);
        assert!(mdns.lan_ips.is_empty());
        assert_eq!(mdns.remark, "Bonjour, DNS-SD, printers, and local services");

        let ssdp = &list[1];
        assert_eq!(ssdp.port, 1900);
        assert_eq!(ssdp.ttl, 4);

        let llmnr = &list[2];
        assert_eq!(llmnr.address, Ipv4Addr::new(224, 0, 0, 252));
        assert_eq!(llmnr.port, 5355);

        let nbns = &list[3];
        assert_eq!(nbns.address, Ipv4Addr::BROADCAST);
        assert_eq!(nbns.port, 137);
        assert_eq!(nbns.type_, DiscoveryProtocolType::Broadcast);
        assert_eq!(nbns.ttl, 255);

        let ws = &list[4];
        assert_eq!(ws.port, 3702);
        assert_eq!(ws.ttl, 4);

        let sadp = &list[5];
        assert_eq!(sadp.port, 37020);
    }

    #[test]
    fn helper_predicates_match_csharp() {
        assert!(is_any(Ipv4Addr::UNSPECIFIED));
        assert!(is_any(Ipv4Addr::BROADCAST));
        assert!(!is_any(Ipv4Addr::new(10, 0, 0, 1)));

        assert!(is_multicast(Ipv4Addr::new(224, 0, 0, 251)));
        assert!(is_multicast(Ipv4Addr::new(239, 255, 255, 250)));
        assert!(!is_multicast(Ipv4Addr::new(223, 255, 255, 255)));
        assert!(!is_multicast(Ipv4Addr::new(240, 0, 0, 1)));

        assert!(is_link_local(Ipv4Addr::new(169, 254, 1, 2)));
        assert!(!is_link_local(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn protocol_type_roundtrip() {
        assert_eq!(DiscoveryProtocolType::Multicast.as_i32(), 0);
        assert_eq!(DiscoveryProtocolType::Broadcast.as_i32(), 1);
        assert_eq!(
            DiscoveryProtocolType::from_i32(0),
            Some(DiscoveryProtocolType::Multicast)
        );
        assert_eq!(
            DiscoveryProtocolType::from_i32(1),
            Some(DiscoveryProtocolType::Broadcast)
        );
        assert_eq!(DiscoveryProtocolType::from_i32(2), None);
    }

    /// C# `DiscoveryProtocolHandlerSelector.Select`：按端口/名字选处理器（6 个预设各归其位）。
    #[test]
    fn handler_selector_matches_csharp() {
        let list = presets();
        assert_eq!(DiscoveryHandler::select(&list[0]), DiscoveryHandler::Mdns);
        assert_eq!(DiscoveryHandler::select(&list[1]), DiscoveryHandler::Ssdp);
        assert_eq!(DiscoveryHandler::select(&list[2]), DiscoveryHandler::Llmnr);
        assert_eq!(DiscoveryHandler::select(&list[3]), DiscoveryHandler::Nbns);
        assert_eq!(DiscoveryHandler::select(&list[4]), DiscoveryHandler::WsDiscovery);
        assert_eq!(DiscoveryHandler::select(&list[5]), DiscoveryHandler::Sadp);
        // 未知协议 → PayloadHash
        let mut other = list[0].clone();
        other.name = "custom".to_string();
        other.port = 9999;
        assert_eq!(
            DiscoveryHandler::select(&other),
            DiscoveryHandler::PayloadHash
        );
        // 名字包含（大小写不敏感）
        let mut by_name = other.clone();
        by_name.name = "My-Bonjour-mDNS".to_string();
        assert_eq!(DiscoveryHandler::select(&by_name), DiscoveryHandler::Mdns);
        // `ReceiveLanResponsesOnForwardSockets` / `AllowRecentResponseFallback`
        assert!(!DiscoveryHandler::Mdns.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::Llmnr.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::Nbns.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::Sadp.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::Ssdp.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::WsDiscovery.receive_lan_responses_on_forward_sockets());
        // `DiscoveryProtocolHandlerPayloadHash.cs` 不覆写 → C# 接口默认 false
        assert!(!DiscoveryHandler::PayloadHash.receive_lan_responses_on_forward_sockets());
        assert!(DiscoveryHandler::PayloadHash.allow_recent_response_fallback());
        assert!(!DiscoveryHandler::Mdns.allow_recent_response_fallback());
    }

    /// C# `DiscoveryProtocolHandlerDnsLike`：查询键 `mdns:<name>:*` + `mdns:<name>:<type>:<class(0x7fff)>`。
    #[test]
    fn dns_like_query_and_response_keys_match_csharp() {
        // 一条 mDNS 查询：header(12) + 1 个 question
        let mut p = vec![0u8; 12];
        p[4] = 0;
        p[5] = 1; // QDCOUNT = 1
        for label in ["_x", "_tcp", "local"] {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x0c]); // QTYPE = PTR(12)
        p.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN(1)

        let mut keys = Vec::new();
        let added = DiscoveryHandler::Mdns.query_keys(&p, &mut keys);
        assert_eq!(added, 2);
        assert_eq!(
            keys,
            vec![
                "mdns:_x._tcp.local:*".to_string(),
                "mdns:_x._tcp.local:12:1".to_string()
            ]
        );

        // QR 位为 0（不是响应）→ response_keys 返回 0
        let mut rk = Vec::new();
        assert_eq!(DiscoveryHandler::Mdns.response_keys(&p, &mut rk), 0);

        // 响应：QR=1，answer 1 条 A 记录（name 用压缩指针指回 12）
        let mut r = p.clone();
        r[2] = 0x84; // QR=1, AA
        r[6] = 0x00;
        r[7] = 0x01; // ANCOUNT = 1
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        r.extend_from_slice(&[0, 0, 0, 0x78]);
        r.extend_from_slice(&[0x00, 0x04, 1, 2, 3, 4]);
        let mut rk = Vec::new();
        let n = DiscoveryHandler::Mdns.response_keys(&r, &mut rk);
        assert!(n >= 2, "响应应有答案键，实际 {n}");
        assert!(rk.iter().any(|k| k == "mdns:_x._tcp.local:*"));
        assert!(rk.iter().any(|k| k == "mdns:_x._tcp.local:1:1"));
    }

    /// C# `DiscoveryProtocolDnsPacket.TryReadName`：压缩指针 + `\ddd` 转义 + 标签小写。
    #[test]
    fn dns_name_compression_and_escaping() {
        let mut p = vec![0u8; 12];
        p.push(5);
        p.extend_from_slice(b"Local");
        p.push(0);
        let name2_off = p.len();
        p.push(3);
        p.extend_from_slice(b"abc");
        p.extend_from_slice(&[0xc0, 12]);
        let (name, next) = dns_try_read_name(&p, name2_off).unwrap();
        assert_eq!(name, "abc.local");
        assert_eq!(next, name2_off + 3 + 1 + 2);

        let mut q = vec![0u8; 12];
        q.push(2);
        q.extend_from_slice(&[0x01, b'A']);
        q.push(0);
        let (name, _) = dns_try_read_name(&q, 12).unwrap();
        assert_eq!(name, "\\001a");
    }

    /// C# `DiscoveryProtocolHttpLikeHeaders` / `Ssdp` 键：ST 头 + `ssdp:all` 通配。
    #[test]
    fn ssdp_keys_match_csharp() {
        let query = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: upnp:rootdevice\r\n\r\n";
        let mut keys = Vec::new();
        let n = DiscoveryHandler::Ssdp.query_keys(query, &mut keys);
        assert_eq!(n, 1);
        assert_eq!(keys, vec!["ssdp:upnp:rootdevice".to_string()]);

        let query_all = b"M-SEARCH * HTTP/1.1\r\nST: ssdp:ALL\r\n\r\n";
        let mut keys = Vec::new();
        let n = DiscoveryHandler::Ssdp.query_keys(query_all, &mut keys);
        assert_eq!(n, 2);
        assert!(keys.contains(&"ssdp:ssdp:all".to_string()));
        assert!(keys.contains(&"ssdp:*".to_string()));

        let resp = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: upnp:rootdevice\r\nLOCATION: http://192.168.1.9:80/d.xml\r\n\r\n";
        let mut keys = Vec::new();
        let n = DiscoveryHandler::Ssdp.response_keys(resp, &mut keys);
        assert_eq!(n, 2);
        assert!(keys.contains(&"ssdp:upnp:rootdevice".to_string()));
        assert!(keys.contains(&"ssdp:*".to_string()));

        let mut keys = Vec::new();
        assert_eq!(DiscoveryHandler::Ssdp.response_keys(query, &mut keys), 0);

        assert_eq!(
            http_try_get_header(resp, "location").map(|v| v.to_vec()),
            Some(b"http://192.168.1.9:80/d.xml".to_vec())
        );
    }

    /// C# `DiscoveryProtocolXmlLite.TryGetElementText` + WS-Discovery 键。
    #[test]
    fn ws_discovery_keys_match_csharp() {
        let probe = br#"<?xml version="1.0"?><s:Envelope xmlns:s="x"><s:Header><a:MessageID xmlns:a="y">urn:uuid:ABC-123</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header></s:Envelope>"#;
        let mut keys = Vec::new();
        let n = DiscoveryHandler::WsDiscovery.query_keys(probe, &mut keys);
        assert_eq!(n, 1);
        assert_eq!(keys, vec!["wsd:urn:uuid:abc-123".to_string()]);

        let resp = br#"<s:Envelope><s:Header><a:RelatesTo>urn:uuid:ABC-123</a:RelatesTo></s:Header><s:Body><d:XAddrs>http://10.0.0.5:5357/x</d:XAddrs></s:Body></s:Envelope>"#;
        let mut keys = Vec::new();
        let n = DiscoveryHandler::WsDiscovery.response_keys(resp, &mut keys);
        assert_eq!(n, 1);
        assert_eq!(keys, vec!["wsd:urn:uuid:abc-123".to_string()]);
        assert_eq!(
            xml_try_get_element_text(resp, "XAddrs")
                .map(|v| String::from_utf8_lossy(&v).to_string()),
            Some("http://10.0.0.5:5357/x".to_string())
        );
    }

    /// C# `DiscoveryProtocolPacketHash.Compute`（FNV-1a 变体）+ 键格式 `payload:{hash:x16}`。
    #[test]
    fn packet_hash_and_payload_key() {
        fn expected(payload: &[u8]) -> u64 {
            let mut h: u64 = 14_695_981_039_346_656_037;
            for &v in payload {
                h ^= v as u64;
                h = h.wrapping_mul(1_099_511_628_211);
            }
            h ^= payload.len() as u32 as u64;
            h.wrapping_mul(1_099_511_628_211)
        }
        let p = b"sadp-probe-bytes";
        assert_eq!(packet_hash(p), expected(p));
        assert_eq!(packet_hash(b""), expected(b""));
        let k = payload_hash_key(packet_hash(p));
        assert!(k.starts_with("payload:") && k.len() == 8 + 16);

        let mut keys = Vec::new();
        assert_eq!(DiscoveryHandler::Sadp.query_keys(p, &mut keys), 1);
        assert_eq!(keys, vec![k.clone()]);
        let mut keys = Vec::new();
        assert_eq!(DiscoveryHandler::PayloadHash.response_keys(p, &mut keys), 1);
        assert_eq!(keys, vec![k]);
    }

    /// C# `DiscoveryProtocolKeyHelper` 的其它助手：trim / 大小写 / 去重。
    #[test]
    fn key_helper_utilities_match_csharp() {
        assert_eq!(trim_ascii(b"  abc \r\n"), b"abc");
        assert_eq!(trim_ascii(b""), b"");
        assert!(ascii_equals_ignore_case(b"ssdp:All", "SSDP:ALL"));
        assert!(!ascii_equals_ignore_case(b"ssdp:all", "ssdp:al"));

        let mut keys = Vec::new();
        add_lower_ascii_key(&mut keys, "ssdp:", b"UPnP:Root");
        add_lower_ascii_key(&mut keys, "ssdp:", b"UPnP:Root");
        assert_eq!(keys, vec!["ssdp:upnp:root".to_string()]);

        let mut keys = Vec::new();
        add_lower_utf8_key(&mut keys, "wsd:", b"  URn:UUid:XY  ");
        assert_eq!(keys, vec!["wsd:urn:uuid:xy".to_string()]);
        let mut keys = Vec::new();
        add_lower_utf8_key(&mut keys, "wsd:", b"   ");
        assert!(keys.is_empty());
    }

    /// C# `DiscoveryProtocolRecentPacketCache`：TTL 内命中、过期不命中。
    #[test]
    fn recent_packet_cache_matches_csharp() {
        let mut c = RecentPacketCache::new(2_000);
        c.add(0xabc, 1_000);
        assert!(c.contains(0xabc, 1_500));
        assert!(!c.contains(0xabc, 3_001));
        assert!(!c.contains(0xdef, 1_500));
        for i in 0..64u64 {
            c.add(i, 10_000 + i);
        }
        assert!(!c.contains(0xabc, 12_100));
        assert!(c.contains(63, 10_100));
    }

    fn map_192_168_to_10_18() -> DiscoveryAddressMapEntry {
        // 真实网段 192.168.0.0/16 → 映射网段 10.18.0.0/16（C# `DiscoveryAddressMap{MappedNetwork,RealNetwork,PrefixLength}`）
        DiscoveryAddressMapEntry::create(
            Ipv4Addr::new(10, 18, 0, 0),
            Ipv4Addr::new(192, 168, 0, 0),
            16,
        )
        .unwrap()
    }

    /// C# `DiscoveryAddressMapEntry.TryMapRealToMapped`：网段内 1:1 换前缀、网段外不命中。
    #[test]
    fn address_map_entry_maps_like_csharp() {
        let e = map_192_168_to_10_18();
        assert_eq!(e.real_network(), Ipv4Addr::new(192, 168, 0, 0));
        assert_eq!(e.mapped_network(), Ipv4Addr::new(10, 18, 0, 0));
        assert_eq!(
            e.try_map_real_to_mapped(&[192, 168, 1, 9]),
            Some([10, 18, 1, 9])
        );
        assert_eq!(e.try_map_real_to_mapped(&[192, 167, 1, 9]), None);
        // 前缀越界
        assert!(DiscoveryAddressMapEntry::create(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(192, 168, 0, 0),
            33
        )
        .is_none());
        // 上下文：第一个命中生效；没有映射表时 has=false
        let maps = [e];
        let ctx = DiscoveryRewriteContext::new(&maps);
        assert!(ctx.has_address_maps());
        assert_eq!(ctx.try_map_real_to_mapped([192, 168, 5, 6]), Some([10, 18, 5, 6]));
        assert_eq!(ctx.try_map_real_to_mapped([8, 8, 8, 8]), None);
        assert!(!DiscoveryRewriteContext::new(&[]).has_address_maps());
    }

    /// 第 155 步：C# `DiscoveryAddressMapEntry.RealNetworkOverlaps` / `NetworksOverlap` +
    /// `DiscoveryRelayTransfer.PrepareAddressMaps`（重叠的跳过）。
    #[test]
    fn prepare_address_maps_drops_overlaps_like_csharp() {
        let mk = |mapped: (u8, u8, u8, u8), real: (u8, u8, u8, u8), p: i32| {
            DiscoveryAddressMapEntry::create(
                Ipv4Addr::new(mapped.0, mapped.1, mapped.2, mapped.3),
                Ipv4Addr::new(real.0, real.1, real.2, real.3),
                p,
            )
            .unwrap()
        };
        let a = mk((10, 18, 0, 0), (192, 168, 0, 0), 16); // real 192.168/16 → mapped 10.18/16
        // real 落在 a 的 real 网段内 → RealNetworkOverlaps
        let b = mk((10, 19, 0, 0), (192, 168, 1, 0), 24);
        assert!(a.real_network_overlaps(&b));
        assert!(b.real_network_overlaps(&a), "重叠是对称的");
        // mapped 落在 a 的 mapped 网段内 → MappedNetworkOverlaps
        let c = mk((10, 18, 5, 0), (172, 16, 0, 0), 24);
        assert!(a.mapped_network_overlaps(&c));
        assert!(c.mapped_network_overlaps(&a));
        // 掩码不同的「包含」也算重叠（C# NetworksOverlap 双向包含）
        let wide = mk((10, 0, 0, 0), (172, 16, 0, 0), 8);
        let narrow = mk((10, 18, 0, 0), (172, 16, 1, 0), 24);
        assert!(wide.real_network_overlaps(&narrow));
        assert!(narrow.real_network_overlaps(&wide));
        // 完全不沾的两条都保留
        let d = mk((10, 30, 0, 0), (172, 20, 0, 0), 16);
        assert!(!a.real_network_overlaps(&d));
        assert!(!a.mapped_network_overlaps(&d));
        // PrepareAddressMaps：按顺序收，a 之后 b/c 都因重叠被跳过，d 保留
        let got = prepare_address_maps(&[a, b, c, d]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].real_network(), Ipv4Addr::new(192, 168, 0, 0));
        assert_eq!(got[1].real_network(), Ipv4Addr::new(172, 20, 0, 0));
        // 空入参
        assert!(prepare_address_maps(&[]).is_empty());
    }

    /// C# `RewriteDnsLikeAddresses`：响应里的 A 记录地址按映射改写；查询（QR=0）不改。
    #[test]
    fn dns_like_payload_rewrite_maps_a_records() {
        let e = map_192_168_to_10_18();
        let maps = [e];
        let ctx = DiscoveryRewriteContext::new(&maps);

        // 响应：QDCOUNT=1 + question(name "x.local") + ANCOUNT=1 A 记录 rdata=192.168.1.9
        let mut r = vec![0u8; 12];
        r[2] = 0x84;
        r[5] = 1; // QDCOUNT
        r[7] = 1; // ANCOUNT
        r.push(1);
        r.extend_from_slice(b"x");
        r.push(5);
        r.extend_from_slice(b"local");
        r.push(0);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // type A / class IN
        r.extend_from_slice(&[0xc0, 0x0c]); // name 指针
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        r.extend_from_slice(&[0, 0, 0, 0x78]);
        r.extend_from_slice(&[0x00, 0x04, 192, 168, 1, 9]);
        let out = rewrite_dns_like_addresses(&ctx, &r, false).expect("应被改写");
        assert_eq!(&out[out.len() - 4..], &[10, 18, 1, 9]);

        // QR=0（查询）→ 不改
        let mut q = r.clone();
        q[2] = 0x00;
        assert!(rewrite_dns_like_addresses(&ctx, &q, false).is_none());

        // 无地址映射 → 不改
        let empty = DiscoveryRewriteContext::new(&[]);
        assert!(rewrite_dns_like_addresses(&empty, &r, false).is_none());

        // NBNS（type 32）：rewrite_nb_records=true 时才改尾 4 字节
        // 结构：QDCOUNT=1 的问题（名字在偏移 12）+ ANCOUNT=1 的 NB 记录（名字用指针 0xC00C 指回 12）
        let mut nb = vec![0u8; 12];
        nb[2] = 0x84;
        nb[5] = 1; // QDCOUNT=1
        nb[7] = 1; // ANCOUNT=1
        nb.push(1);
        nb.extend_from_slice(b"x");
        nb.push(0);
        nb.extend_from_slice(&[0x00, 0x20, 0x00, 0x01]); // QTYPE=NB(32) / QCLASS=IN
        nb.extend_from_slice(&[0xc0, 0x0c]);
        nb.extend_from_slice(&[0x00, 0x20, 0x00, 0x01]); // type 32 / IN
        nb.extend_from_slice(&[0, 0, 0, 0x78]);
        nb.extend_from_slice(&[0x00, 0x08]); // rdlength=8
        nb.extend_from_slice(&[0, 0, 192, 168, 1, 7, 0, 0]);
        assert!(rewrite_dns_like_addresses(&ctx, &nb, false).is_none());
        let out = rewrite_dns_like_addresses(&ctx, &nb, true).expect("NB 记录应被改写");
        assert_eq!(&out[out.len() - 6..out.len() - 2], &[10, 18, 1, 7]);
    }

    /// C# `RewriteHttpHeaderUrlHosts`（SSDP LOCATION）。
    #[test]
    fn http_header_url_host_rewrite_matches_csharp() {
        let e = map_192_168_to_10_18();
        let maps = [e];
        let ctx = DiscoveryRewriteContext::new(&maps);
        let resp = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.9:80/desc.xml\r\nST: upnp:rootdevice\r\n\r\n";
        let out = rewrite_http_header_url_hosts(&ctx, resp, &["LOCATION"]).expect("LOCATION 应改写");
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("LOCATION: http://10.18.1.9:80/desc.xml"), "{s}");
        assert!(s.contains("ST: upnp:rootdevice"));

        // 头名大小写不敏感
        let out2 = rewrite_http_header_url_hosts(&ctx, resp, &["location"]).unwrap();
        assert_eq!(out2, s.as_bytes());

        // 地址不在映射网段 → 不改
        let other = b"HTTP/1.1 200 OK\r\nLOCATION: http://8.8.8.8:80/d.xml\r\n\r\n";
        assert!(rewrite_http_header_url_hosts(&ctx, other, &["LOCATION"]).is_none());
        // 非 UTF-8 → 不改
        assert!(rewrite_http_header_url_hosts(&ctx, &[0xff, 0xfe, 0x00], &["LOCATION"]).is_none());
    }

    /// C# `RewriteXmlElementUrlHosts`（WS-Discovery XAddrs）+ `RewriteXmlIPv4ElementTexts`（SADP）。
    #[test]
    fn xml_payload_rewrites_match_csharp() {
        let e = map_192_168_to_10_18();
        let maps = [e];
        let ctx = DiscoveryRewriteContext::new(&maps);

        let wsd = br#"<s:Envelope><s:Body><d:XAddrs>http://192.168.1.5:5357/wsd</d:XAddrs></s:Body></s:Envelope>"#;
        let out = rewrite_xml_element_url_hosts(&ctx, wsd, &["XAddrs"]).expect("XAddrs 应改写");
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("<d:XAddrs>http://10.18.1.5:5357/wsd</d:XAddrs>"), "{s}");

        let sadp = br#"<ProbeMatch><DeviceDescription><IPv4Address>192.168.1.20</IPv4Address><IPv4Gateway>192.168.1.1</IPv4Gateway></DeviceDescription></ProbeMatch>"#;
        let out = rewrite_xml_ipv4_element_texts(&ctx, sadp, &["IPv4Address", "IPv4Gateway"])
            .expect("SADP IP 应改写");
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("<IPv4Address>10.18.1.20</IPv4Address>"), "{s}");
        assert!(s.contains("<IPv4Gateway>10.18.1.1</IPv4Gateway>"), "{s}");

        // 元素名大小写敏感（C# Ordinal）：`xaddrs` 不匹配
        assert!(rewrite_xml_element_url_hosts(&ctx, b"<xaddrs>http://192.168.1.5/a</xaddrs>", &["XAddrs"]).is_none());
    }

    /// C# `DiscoveryRelayQueryTracker`：key → 请求方端点（key TTL 30s / recent TTL 5s）。
    #[test]
    fn query_tracker_matches_csharp() {
        let mut t = QueryTracker::new(30_000, 5_000);
        let a = DiscoveryEndpoint(Ipv4Addr::new(10, 18, 18, 2), 5353);
        let b = DiscoveryEndpoint(Ipv4Addr::new(10, 18, 18, 3), 5353);
        t.remember(&["mdns:printer.local:*".to_string()], a, 1_000);
        t.remember(&["mdns:printer.local:*".to_string()], b, 1_000);
        t.remember(&["ssdp:upnp:rootdevice".to_string()], a, 1_000);

        let keys = ["mdns:printer.local:*".to_string()];
        assert_eq!(t.get_destinations(&keys, 2_000), vec![a, b]);
        // 过期（> 1_000 + 30_000）
        assert!(t.get_destinations(&keys, 31_001).is_empty());
        // 没有该 key → 空
        assert!(t.get_destinations(&["nope".to_string()], 2_000).is_empty());
        // recent：5s 内都算「最近请求方」
        let recent = t.get_recent_destinations(2_000);
        assert_eq!(recent.len(), 2);
        assert!(recent.contains(&a) && recent.contains(&b));
        assert!(t.get_recent_destinations(6_001).is_empty());
    }
}
