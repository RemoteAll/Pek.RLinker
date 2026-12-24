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
    pub info: WhiteListInfo,
}

impl WhiteListOrderStatusInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.boolean(self.enabled);
        w.string(Some(&self.r#type));
        w.bytes(&self.info.serialize());
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let enabled = r.boolean()?;
        let r#type = r.string()?.unwrap_or_default();
        let info = WhiteListInfo::deserialize(r.remaining_bytes())?.unwrap_or_default();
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
            info: v,
        };
        assert_eq!(
            WhiteListOrderStatusInfo::deserialize(&ost.serialize())
                .unwrap()
                .unwrap(),
            ost
        );
    }
}
