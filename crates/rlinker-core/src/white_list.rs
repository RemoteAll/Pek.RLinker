//! 白名单（对齐 C# `linker.messenger.wlist` + `WhiteListSerializer.cs`）。
//!
//! 线格式都是 MemoryPack（成员顺序照 `WhiteListSerializer.cs` 的 `WriteValue` 顺序）：
//! - `WhiteListInfo`（12）：Id(i32), Type, UserId, MachineId, Name, Remark, AddTime(DateTime), UseTime,
//!   EndTime, TradeNo, Nodes(string[]), Bandwidth(f64)
//! - `WhiteListAddInfo`（2）：""（固定空串）, Data(`WhiteListInfo`)
//! - `WhiteListDelInfo`（2）：""（固定空串）, Id(i32)
//! - `WhiteListPageRequestInfo`（7）：Page, Size, Type, MachineId, Name, Remark, ""（固定空串）
//! - `WhiteListPageResultInfo`（4）：Page, Size, Count, List<WhiteListInfo>
//! - `WhiteListOrderStatusInfo`（3）：Enabled(bool), Type, Info(`WhiteListInfo`)
//!
//! `DateTime` 是 .NET `DateTime.ToBinary()` 的 i64（LE，8 字节）：
//! 低 62 位 ticks（100ns，0001-01-01 起），高 2 位 kind（`UtcMask = 1<<62`、`LocalMask = 1<<63`）。
//! 本文件里 `DotNetDateTime.ticks` 一律按 **UTC ticks** 存放 —— C# `DateTime.Now`（Local）的
//! `ToBinary()` 写的低 62 位本来就是 `utcTicks`，所以 Utc / Local 两种 kind 的 round-trip 都逐字节一致；
//! `Unspecified` 的 ticks 没有时区信息，也按 UTC 解释（偏差，白名单都是 `DateTime.Now` 由面板写入）。

use crate::memorypack::{MpReader, MpWriter};

/// C# `WhiteListMessengerIds`。
pub mod white_list_messenger_ids {
    pub const MIN: u16 = 3700;
    pub const ADD: u16 = 3701;
    pub const PAGE: u16 = 3702;
    pub const DEL: u16 = 3703;
    pub const STATUS: u16 = 3704;
    pub const ADD_ORDER: u16 = 3705;
    pub const LIST: u16 = 3706;
    /// C# 原样：`Max = 3599`（比 `Min` 小，写错了也照抄，免得对齐时对不上）
    pub const MAX: u16 = 3599;
}

/// .NET ticks（0001-01-01T00:00:00Z）到 Unix 纪元的偏移。
pub const DOTNET_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
pub const DATETIME_KIND_UNSPECIFIED: u8 = 0;
pub const DATETIME_KIND_UTC: u8 = 1;
pub const DATETIME_KIND_LOCAL: u8 = 2;
const TICKS_MASK: i64 = 0x3fff_ffff_ffff_ffff;
const UTC_MASK: i64 = 1 << 62;
const LOCAL_MASK: i64 = 1i64 << 63;

/// .NET `DateTime`（`ticks` 按 UTC 解释，见模块文档）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DotNetDateTime {
    pub ticks: i64,
    pub kind: u8,
}

impl DotNetDateTime {
    pub fn utc(ticks: i64) -> Self {
        Self {
            ticks,
            kind: DATETIME_KIND_UTC,
        }
    }
    pub fn local(ticks: i64) -> Self {
        Self {
            ticks,
            kind: DATETIME_KIND_LOCAL,
        }
    }
    /// C# `DateTime.ToBinary()`。
    pub fn to_binary(&self) -> i64 {
        let t = self.ticks & TICKS_MASK;
        match self.kind {
            DATETIME_KIND_UTC => t | UTC_MASK,
            DATETIME_KIND_LOCAL => t | LOCAL_MASK,
            _ => t,
        }
    }
    /// C# `new DateTime(long dateData)`（`FromBinary` 的反向：Local 只取低 62 位当 UTC ticks）。
    pub fn from_binary(b: i64) -> Self {
        let (ticks, kind) = if b < 0 {
            (b & TICKS_MASK, DATETIME_KIND_LOCAL)
        } else if b & UTC_MASK != 0 {
            (b & TICKS_MASK, DATETIME_KIND_UTC)
        } else {
            (b, DATETIME_KIND_UNSPECIFIED)
        };
        Self { ticks, kind }
    }
}

/// 当前时刻的 UTC ticks（= C# `DateTime.UtcNow.Ticks`）。
pub fn now_utc_ticks() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    DOTNET_EPOCH_TICKS + (d.as_nanos() / 100) as i64
}

const TICKS_PER_DAY: i64 = 86_400 * 10_000_000;
/// 0001-01-01 到 1970-01-01 的天数（Hinnant `days_from_civil` 的纪元差）。
const DAYS_0001_TO_1970: i64 = 719_162;

fn days_from_civil_0001(y: i32, m: i32, d: i32) -> i64 {
    // Howard Hinnant `days_from_civil`（1970-01-01 = 0）+ 纪元差
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468 + DAYS_0001_TO_1970
}

fn civil_from_days_0001(days: i64) -> (i32, i32, i32) {
    let z = days - DAYS_0001_TO_1970 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((y + if m <= 2 { 1 } else { 0 }) as i32, m as i32, d as i32)
}

fn days_in_month(y: i32, m: i32) -> i32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// 第 161 步：`.NET DateTime` ticks → C# `System.Text.Json` 的 ISO-8601 字符串
/// （`2026-12-27T10:00:00`；有小数秒才带 `.fffffff`，与 `System.Text.Json` 默认输出一致）。
pub fn ticks_to_iso(ticks: i64) -> String {
    let days = ticks.div_euclid(TICKS_PER_DAY);
    let tod = ticks.rem_euclid(TICKS_PER_DAY);
    let (y, m, d) = civil_from_days_0001(days);
    let secs = tod / 10_000_000;
    let frac = tod % 10_000_000;
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let base = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
    if frac == 0 {
        base
    } else {
        // `System.Text.Json` 去掉尾随 0
        let f = format!("{frac:07}");
        let f = f.trim_end_matches('0');
        format!("{base}.{f}")
    }
}

/// 第 161 步：ISO-8601（`2026-12-27T10:00:00`、可带 `.fffffff` 与 `Z`/`±hh:mm`）→ `.NET ticks`。
/// 带时区偏移的按偏移换算成 UTC ticks；不带时区的按「无时区」直接算（与 C# `DateTime` 的 `Unspecified` 一样）。
pub fn iso_to_ticks(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // 分隔符：`T` 或空格
    let (date, rest) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut dp = date.split('-');
    let y: i32 = dp.next()?.parse().ok()?;
    let m: i32 = dp.next()?.parse().ok()?;
    let d: i32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() {
        return None;
    }
    // 时区后缀
    let (time, offset_minutes) = if let Some(t) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
        (t, 0i64)
    } else if let Some(pos) = rest.rfind(|c| c == '+' || c == '-') {
        let (t, off) = rest.split_at(pos);
        let sign = if off.starts_with('-') { -1i64 } else { 1 };
        let mut op = off[1..].split(':');
        let oh: i64 = op.next().unwrap_or("0").parse().ok()?;
        let om: i64 = op.next().unwrap_or("0").parse().ok()?;
        (t, sign * (oh * 60 + om))
    } else {
        (rest, 0i64)
    };
    let (hms, frac) = match time.split_once('.') {
        Some((a, b)) => (a, b),
        None => (time, ""),
    };
    let mut tp = hms.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next().unwrap_or("0").parse().ok()?;
    let frac_ticks: i64 = if frac.is_empty() {
        0
    } else {
        let digits: String = frac.chars().take(7).collect();
        let padded = format!("{digits:0<7}");
        padded.parse().ok()?
    };
    let days = days_from_civil_0001(y, m, d);
    let ticks = days * TICKS_PER_DAY + (hh * 3600 + mm * 60 + ss) * 10_000_000 + frac_ticks;
    Some(ticks - offset_minutes * 60 * 10_000_000)
}

/// C# `DateTime.AddMonths(months)`：加月后日号超过目标月天数就截到该月最后一天，时间部分不变。
pub fn add_months_ticks(ticks: i64, months: i32) -> i64 {
    let days = ticks.div_euclid(TICKS_PER_DAY);
    let tod = ticks.rem_euclid(TICKS_PER_DAY);
    let (y, m, d) = civil_from_days_0001(days);
    let total = y * 12 + (m - 1) + months;
    let ny = total.div_euclid(12);
    let nm = total.rem_euclid(12) + 1;
    let nd = d.min(days_in_month(ny, nm));
    days_from_civil_0001(ny, nm, nd) * TICKS_PER_DAY + tod
}

/// C# `WhiteListInfo`（12 个成员）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListInfo {
    pub id: i32,
    pub r#type: String,
    pub user_id: String,
    pub machine_id: String,
    pub name: String,
    pub remark: String,
    pub add_time: DotNetDateTime,
    pub use_time: DotNetDateTime,
    pub end_time: DotNetDateTime,
    pub trade_no: String,
    pub nodes: Vec<String>,
    pub bandwidth: f64,
}

impl WhiteListInfo {
    /// C# `WhiteListServerStore.LoadList()` 的过滤条件：`UseTime <= DateTime.Now && EndTime > DateTime.Now`
    /// （`DateTime` 比较只看 ticks）。
    pub fn active_at(&self, now_ticks: i64) -> bool {
        self.use_time.ticks <= now_ticks && self.end_time.ticks > now_ticks
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(12));
        w.i32(self.id);
        w.string(Some(&self.r#type));
        w.string(Some(&self.user_id));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.name));
        w.string(Some(&self.remark));
        w.datetime(self.add_time.to_binary());
        w.datetime(self.use_time.to_binary());
        w.datetime(self.end_time.to_binary());
        w.string(Some(&self.trade_no));
        w.strings(&self.nodes);
        w.f64(self.bandwidth);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let id = r.i32()?;
        let r#type = r.string()?.unwrap_or_default();
        let user_id = r.string()?.unwrap_or_default();
        let machine_id = r.string()?.unwrap_or_default();
        let name = r.string()?.unwrap_or_default();
        let remark = r.string()?.unwrap_or_default();
        let add_time = DotNetDateTime::from_binary(r.datetime()?);
        let use_time = DotNetDateTime::from_binary(r.datetime()?);
        let end_time = DotNetDateTime::from_binary(r.datetime()?);
        let trade_no = r.string()?.unwrap_or_default();
        let nodes = r.strings()?.unwrap_or_default();
        let bandwidth = r.f64()?;
        Ok(Some(Self {
            id,
            r#type,
            user_id,
            machine_id,
            name,
            remark,
            add_time,
            use_time,
            end_time,
            trade_no,
            nodes,
            bandwidth,
        }))
    }
}

/// C# `WhiteListAddInfo`（2：固定空串 + Data）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListAddInfo {
    pub data: WhiteListInfo,
}

impl WhiteListAddInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(""));
        w.bytes(&self.data.serialize());
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let _ = r.string()?;
        let rest = r.remaining_bytes();
        let data = WhiteListInfo::deserialize(rest)?.unwrap_or_default();
        Ok(Some(Self { data }))
    }
}

/// C# `WhiteListDelInfo`（2：固定空串 + Id）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListDelInfo {
    pub id: i32,
}

impl WhiteListDelInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(""));
        w.i32(self.id);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let _ = r.string()?;
        let id = r.i32()?;
        Ok(Some(Self { id }))
    }
}

/// C# `WhiteListPageRequestInfo`（7：末位是固定空串）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListPageRequestInfo {
    pub page: i32,
    pub size: i32,
    pub r#type: String,
    pub machine_id: String,
    pub name: String,
    pub remark: String,
}

impl WhiteListPageRequestInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(7));
        w.i32(self.page);
        w.i32(self.size);
        w.string(Some(&self.r#type));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.name));
        w.string(Some(&self.remark));
        w.string(Some(""));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let page = r.i32()?;
        let size = r.i32()?;
        let r#type = r.string()?.unwrap_or_default();
        let machine_id = r.string()?.unwrap_or_default();
        let name = r.string()?.unwrap_or_default();
        let remark = r.string()?.unwrap_or_default();
        let _ = r.string()?;
        Ok(Some(Self {
            page,
            size,
            r#type,
            machine_id,
            name,
            remark,
        }))
    }
}

/// C# `WhiteListPageResultInfo`（4）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListPageResultInfo {
    pub page: i32,
    pub size: i32,
    pub count: i32,
    pub list: Vec<WhiteListInfo>,
}

impl WhiteListPageResultInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(4));
        w.i32(self.page);
        w.i32(self.size);
        w.i32(self.count);
        w.collection_header(Some(self.list.len()));
        for item in &self.list {
            w.bytes(&item.serialize());
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let page = r.i32()?;
        let size = r.i32()?;
        let count = r.i32()?;
        let n = r.collection_header()?.unwrap_or(0);
        let mut list = Vec::with_capacity(n);
        for _ in 0..n {
            let rest = r.remaining_bytes();
            let (item, used) = read_white_list_info_prefix(rest)?;
            r.skip(used)?;
            list.push(item);
        }
        Ok(Some(Self {
            page,
            size,
            count,
            list,
        }))
    }
}

/// C# `WhiteListOrderStatusInfo`（3）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WhiteListOrderStatusInfo {
    pub enabled: bool,
    pub r#type: String,
    /// C# `Info`（**可为 null**：没查到白名单条目 → 对象头 `0xff`）
    pub info: Option<WhiteListInfo>,
}

impl WhiteListOrderStatusInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.boolean(self.enabled);
        w.string(Some(&self.r#type));
        match &self.info {
            Some(i) => w.bytes(&i.serialize()),
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let enabled = r.boolean()?;
        let r#type = r.string()?.unwrap_or_default();
        let rest = r.remaining_bytes();
        let info = if rest.first() == Some(&0xff) {
            None
        } else {
            WhiteListInfo::deserialize(rest)?
        };
        Ok(Some(Self {
            enabled,
            r#type,
            info,
        }))
    }
}

/// 列表里的 `WhiteListInfo` 没有长度前缀：解出来后返回「消耗了多少字节」，供 `WhiteListPageResultInfo` 继续读下一项。
fn read_white_list_info_prefix(data: &[u8]) -> Result<(WhiteListInfo, usize), String> {
    // 复用 `WhiteListInfo::deserialize`（它从头读），再量已消耗字节：用一个探测 reader 重放一遍太啰嗦，
    // 直接手写一遍字段读取（与 `deserialize` 一致）。
    let mut r = MpReader::new(data);
    if r.object_header()?.is_none() {
        return Err("white list item is null".to_string());
    }
    let id = r.i32()?;
    let r#type = r.string()?.unwrap_or_default();
    let user_id = r.string()?.unwrap_or_default();
    let machine_id = r.string()?.unwrap_or_default();
    let name = r.string()?.unwrap_or_default();
    let remark = r.string()?.unwrap_or_default();
    let add_time = DotNetDateTime::from_binary(r.datetime()?);
    let use_time = DotNetDateTime::from_binary(r.datetime()?);
    let end_time = DotNetDateTime::from_binary(r.datetime()?);
    let trade_no = r.string()?.unwrap_or_default();
    let nodes = r.strings()?.unwrap_or_default();
    let bandwidth = r.f64()?;
    let used = data.len() - r.remaining();
    Ok((
        WhiteListInfo {
            id,
            r#type,
            user_id,
            machine_id,
            name,
            remark,
            add_time,
            use_time,
            end_time,
            trade_no,
            nodes,
            bandwidth,
        },
        used,
    ))
}

/// C# `NodeWhiteListInfo`（`linker.messenger.node`：`Nodes` + `Bandwidth`；不走线，只在服务端内部用）。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeWhiteListInfo {
    pub nodes: Vec<String>,
    pub bandwidth: f64,
}

/// C# `KeyValuePair<string, string>` 的 MemoryPack 载荷（**两串无对象头**）：
/// `3704 Status`（type + machineId）/ `3705 AddOrder`（type + tradeNo）用。
pub fn kv_string_string_payload(k: &str, v: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(k));
    w.string(Some(v));
    w.into_vec()
}

/// `KeyValuePair<string, string>` 解析失败（如 `3704 Status` 回退的单个 `string` 载荷）→ `None`。
pub fn parse_kv_string_string(data: &[u8]) -> Option<(String, String)> {
    let mut r = MpReader::new(data);
    let k = r.string().ok()??;
    let v = r.string().ok()??;
    Some((k, v))
}

/// C# `KeyValuePair<string, List<string>>` 的 MemoryPack 载荷（字符串 + `i32` 个数 + 逐项串，无对象头）：
/// `3706 List`（type + machineIds）用。
pub fn kv_string_strings_payload(k: &str, ids: &[String]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(k));
    w.strings(ids);
    w.into_vec()
}

pub fn parse_kv_string_strings(data: &[u8]) -> Option<(String, Vec<String>)> {
    let mut r = MpReader::new(data);
    let k = r.string().ok()??;
    let ids = r.strings().ok()?.unwrap_or_default();
    Some((k, ids))
}

/// C# `Dictionary<string, Dictionary<int,double>>`（`3706 List` 的回应）：
/// `i32` 组数 →（每组）键串 + `i32` 条数 →（每条）**`KeyValuePair<int,double>` 结构体原样**：
/// `i32` Id + **4 字节 padding** + `f64` Bandwidth（= MemoryPack `WriteUnmanaged`，16 字节/条）。
pub fn wl_list_payload(entries: &[(String, Vec<(i32, f64)>)]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(entries.len()));
    for (k, items) in entries {
        w.string(Some(k));
        w.collection_header(Some(items.len()));
        for (id, bw) in items {
            w.i32(*id);
            w.i32(0); // KeyValuePair<int,double> 的 4 字节对齐 padding
            w.f64(*bw);
        }
    }
    w.into_vec()
}

pub fn parse_wl_list_payload(data: &[u8]) -> Option<Vec<(String, Vec<(i32, f64)>)>> {
    let mut r = MpReader::new(data);
    let n = r.collection_header().ok()??;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let k = r.string().ok()??;
        let m = r.collection_header().ok()??;
        let mut items = Vec::with_capacity(m);
        for _ in 0..m {
            let id = r.i32().ok()?;
            r.i32().ok()?; // padding
            let bw = r.f64().ok()?;
            items.push((id, bw));
        }
        out.push((k, items));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C# `DateTime.ToBinary()` / `new DateTime(long)` 的 kind 位（Utc / Local / Unspecified）。
    #[test]
    fn dotnet_datetime_binary_matches_csharp() {
        // 2026-12-24 01:02:03 UTC = ticks 639336709230000000，C# ToBinary 写 807785855961df48（LE）
        let t = DotNetDateTime::utc(639_336_709_230_000_000);
        assert_eq!(t.to_binary(), 5_251_022_727_657_387_904);
        let b = t.to_binary().to_le_bytes();
        assert_eq!(
            b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
            "807785855961df48"
        );
        // UtcMask = 1<<62
        assert_eq!(t.to_binary() & (1i64 << 62), 1i64 << 62);
        // Local 写 LocalMask = 1<<63（负数）
        let l = DotNetDateTime::local(639_336_709_230_000_000);
        assert!(l.to_binary() < 0);
        assert_eq!(DotNetDateTime::from_binary(l.to_binary()), l);
        assert_eq!(DotNetDateTime::from_binary(t.to_binary()), t);
        // Unspecified：原样
        let u = DotNetDateTime::default();
        assert_eq!(u.to_binary(), 0);
        assert_eq!(DotNetDateTime::from_binary(0).kind, DATETIME_KIND_UNSPECIFIED);
    }

    /// `UseTime <= now && EndTime > now`（C# `LoadList`：`UseTime <= DateTime.Now && EndTime > DateTime.Now`）。
    #[test]
    fn active_window_matches_load_list_filter() {
        let now = 1_000_000i64;
        let mut i = WhiteListInfo::default();
        i.use_time = DotNetDateTime::utc(now - 1);
        i.end_time = DotNetDateTime::utc(now + 1);
        assert!(i.active_at(now), "边界：UseTime < now < EndTime");
        i.use_time = DotNetDateTime::utc(now);
        assert!(i.active_at(now), "UseTime == now 算有效（<=）");
        i.end_time = DotNetDateTime::utc(now);
        assert!(!i.active_at(now), "EndTime == now 不算（> 严格大于）");
        i.use_time = DotNetDateTime::utc(now + 1);
        i.end_time = DotNetDateTime::utc(now + 10);
        assert!(!i.active_at(now), "UseTime > now 不算");
    }

    /// C# `DateTime.AddMonths`：日号超目标月天数截到最后一天，时间部分不变；`DateTime.Now` 的 ticks 一律 UTC。
    #[test]
    fn add_months_matches_dotnet() {
        let noon = 12 * 3600 * 10_000_000i64;
        let md = |ticks: i64| {
            let d = civil_from_days_0001(ticks.div_euclid(TICKS_PER_DAY));
            (d, ticks.rem_euclid(TICKS_PER_DAY))
        };
        // 2026-01-31 +1 → 2026-02-28（平年）
        let t = days_from_civil_0001(2026, 1, 31) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, 1)), ((2026, 2, 28), noon));
        // 2024-01-31 +1 → 2024-02-29（闰年）
        let t = days_from_civil_0001(2024, 1, 31) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, 1)), ((2024, 2, 29), noon));
        // 2026-03-31 +1 → 2026-04-30
        let t = days_from_civil_0001(2026, 3, 31) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, 1)), ((2026, 4, 30), noon));
        // 2026-12-15 +1 → 2027-01-15（跨年）
        let t = days_from_civil_0001(2026, 12, 15) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, 1)), ((2027, 1, 15), noon));
        // 2026-03-31 -1 → 2026-02-28（负数）
        let t = days_from_civil_0001(2026, 3, 31) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, -1)), ((2026, 2, 28), noon));
        // 12 个月 = 加一年
        let t = days_from_civil_0001(2026, 2, 28) * TICKS_PER_DAY + noon;
        assert_eq!(md(add_months_ticks(t, 12)), ((2027, 2, 28), noon));
        // 已知值回验：1970-01-01 起点（`DAYS_0001_TO_1970` = 719162）
        assert_eq!(days_from_civil_0001(1970, 1, 1), 719_162);
        assert_eq!(days_from_civil_0001(2000, 1, 1), 730_119, "2000-01-01 距 0001-01-01 天数");
    }

    /// `WhiteListInfo` / `WhiteListAddInfo` / `WhiteListDelInfo` / `WhiteListPageRequestInfo` /
    /// `WhiteListPageResultInfo` 的线格式 round-trip。
    #[test]
    fn white_list_dto_roundtrip() {
        let v = WhiteListInfo {
            id: 7,
            r#type: "Reverse".to_string(),
            user_id: "u1".to_string(),
            machine_id: "m1".to_string(),
            name: "nm".to_string(),
            remark: "rm".to_string(),
            add_time: DotNetDateTime::utc(639_336_709_230_000_000),
            use_time: DotNetDateTime::utc(639_028_224_000_000_000),
            end_time: DotNetDateTime::utc(639_343_584_000_000_000),
            trade_no: "t1".to_string(),
            nodes: vec!["NODE-A".to_string(), "*".to_string()],
            bandwidth: 12.5,
        };
        let back = WhiteListInfo::deserialize(&v.serialize()).unwrap().unwrap();
        assert_eq!(back, v);
        assert!(WhiteListInfo::deserialize(&[0xff]).unwrap().is_none(), "null 对象 0xff");

        let add = WhiteListAddInfo { data: v.clone() };
        assert_eq!(
            WhiteListAddInfo::deserialize(&add.serialize()).unwrap().unwrap(),
            add
        );
        let del = WhiteListDelInfo { id: 9 };
        assert_eq!(
            WhiteListDelInfo::deserialize(&del.serialize()).unwrap().unwrap(),
            del
        );
        let preq = WhiteListPageRequestInfo {
            page: 2,
            size: 20,
            r#type: "Reverse".to_string(),
            machine_id: "m1".to_string(),
            name: "nm".to_string(),
            remark: "rm".to_string(),
        };
        assert_eq!(
            WhiteListPageRequestInfo::deserialize(&preq.serialize())
                .unwrap()
                .unwrap(),
            preq
        );
        let pres = WhiteListPageResultInfo {
            page: 2,
            size: 20,
            count: 3,
            list: vec![v.clone(), WhiteListInfo::default()],
        };
        assert_eq!(
            WhiteListPageResultInfo::deserialize(&pres.serialize())
                .unwrap()
                .unwrap(),
            pres
        );
        let ost = WhiteListOrderStatusInfo {
            enabled: true,
            r#type: "ifdian".to_string(),
            info: Some(v),
        };
        assert_eq!(
            WhiteListOrderStatusInfo::deserialize(&ost.serialize())
                .unwrap()
                .unwrap(),
            ost
        );
        // `Info = null` → 0xff（`3704 Status` 没查到白名单条目时）
        let ost_null = WhiteListOrderStatusInfo {
            enabled: false,
            r#type: "ifdian".to_string(),
            info: None,
        };
        assert_eq!(
            WhiteListOrderStatusInfo::deserialize(&ost_null.serialize())
                .unwrap()
                .unwrap(),
            ost_null
        );
        // `KeyValuePair<string,string>` / `KeyValuePair<string,List<string>>` / 字典
        let kv = kv_string_string_payload("Reverse", "M1");
        assert_eq!(parse_kv_string_string(&kv), Some(("Reverse".to_string(), "M1".to_string())));
        let kvl = kv_string_strings_payload("Reverse", &["M1".to_string(), "M2".to_string()]);
        assert_eq!(
            parse_kv_string_strings(&kvl),
            Some(("Reverse".to_string(), vec!["M1".to_string(), "M2".to_string()]))
        );
        let dict = vec![
            ("u_u1".to_string(), vec![(1i32, 12.5f64), (2, -1.0)]),
            ("m_m1".to_string(), vec![(3, 0.0)]),
        ];
        let bytes = wl_list_payload(&dict);
        assert_eq!(parse_wl_list_payload(&bytes).unwrap(), dict);
    }

    /// 第 161 步：`.NET DateTime` ↔ C# `System.Text.Json` 的 ISO-8601 字符串（白名单 HTTP JSON 用）。
    #[test]
    fn iso8601_roundtrip_matches_dotnet_datetime() {
        // 2026-12-27 10:20:30（无小数秒）
        let t = days_from_civil_0001(2026, 12, 27) * TICKS_PER_DAY
            + (10 * 3600 + 20 * 60 + 30) * 10_000_000;
        assert_eq!(ticks_to_iso(t), "2026-12-27T10:20:30");
        assert_eq!(iso_to_ticks("2026-12-27T10:20:30"), Some(t));
        // 小数秒（`System.Text.Json` 去尾随 0）
        let t2 = t + 1_234_000;
        assert_eq!(ticks_to_iso(t2), "2026-12-27T10:20:30.1234");
        assert_eq!(iso_to_ticks("2026-12-27T10:20:30.1234"), Some(t2));
        assert_eq!(iso_to_ticks("2026-12-27T10:20:30.1234000"), Some(t2));
        // 带 Z（UTC，无偏移）与带偏移（东八区 → UTC 减 8 小时）
        assert_eq!(iso_to_ticks("2026-12-27T10:20:30Z"), Some(t));
        assert_eq!(iso_to_ticks("2026-12-27T18:20:30+08:00"), Some(t));
        assert_eq!(iso_to_ticks("2026-12-27T05:20:30-05:00"), Some(t));
        // 空格分隔也收
        assert_eq!(iso_to_ticks("2026-12-27 10:20:30"), Some(t));
        // 坏输入 → None
        assert_eq!(iso_to_ticks(""), None);
        assert_eq!(iso_to_ticks("2026-12-27"), None);
        assert_eq!(iso_to_ticks("x"), None);
    }
}
