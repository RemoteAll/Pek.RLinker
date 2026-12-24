//! 对应 C# `linker.messenger.flow`（`FlowMessengerIds` 2701~2719）与
//! `linker.messenger.serializer.memorypack/FlowSerializer.cs` 的 DTO（线格式对齐）。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 2701 / 2710 | `List` / `ListForward` | 2701 无载荷 → 回 `FlowInfo`（`Items` + `Start` + `Now`）；2710 载荷 `string(machineId)` → `SendReply 2701` 空载荷 → OK 且非空回数据 |
//! | 2702 / 2713 | `Messenger` / `MessengerForward` | 2702 → 回 `Dictionary<ushort, FlowItemInfo>`；2713 载荷 `string(machineId)` → `SendReply 2702` |
//! | 2703 | `Relay` | 载荷 `RelayFlowRequestInfo` → 服务端按登录态写 `GroupId`（super=空 / 否则 = 组）→ 回 `RelayFlowResponseInfo` |
//! | 2704 / 2711 | `Reverse` / `ReverseFlowForward` | 2704 载荷 `ReverseFlowRequestInfo` → 回 `ReverseFlowResponseInfo`；2711 原样转发给目标机的 2704 |
//! | 2705 | `Citys` | 无载荷 → 回 `List<FlowReportNetInfo>`（`flowResolver.GetCitys()`） |
//! | 2706 / 2707 / 2708 | `StopwatchServer` / `Stopwatch` / `StopwatchForward` | 2706、2707 → 回 `Dictionary<ushort, FlowItemInfo>`（秒表）；2708 载荷 `string(machineId)` → `SendReply 2707` |
//! | 2709 / 2712 | `Forward` / `ForwardForward` | 2709 载荷 `ForwardFlowRequestInfo` → 回 `ForwardFlowResponseInfo`；2712 原样转发 |
//! | 2715 / 2714 | `Socks5` / `Socks5Forward` | 2715 载荷 `Socks5FlowRequestInfo` → 回 `Socks5FlowResponseInfo`；2714 原样转发 |
//! | 2719 / 2718 | `Tunnel` / `TunnelForward` | 2719 载荷 `TunnelFlowRequestInfo` → 回 `TunnelFlowResponseInfo`；2718 原样转发 |
//! | 2716 / 2717 | `TuntapForward` / `Tuntap` | **C# 只保留 id，没有任何 handler**（本实现同样不处理） |
//!
//! 枚举线宽（源码 `: byte`）：`RelayFlowOrder` / `ReverseFlowOrder` / `ForwardFlowOrder` /
//! `Socks5FlowOrder` / `TunnelFlowOrder` 与 `*FlowOrderType`、`TunnelDirection` / `TunnelType` /
//! `TunnelMode`（`linker.tunnel.connection/ITunnelConnection.cs`）**全部 1 字节**。

use crate::forward_signal::{read_end_point, write_end_point};
use crate::memorypack::{MpReader, MpWriter};

pub const FLOW_MIN: u16 = 2700;
pub const FLOW_LIST: u16 = 2701;
pub const FLOW_MESSENGER: u16 = 2702;
pub const FLOW_RELAY: u16 = 2703;
pub const FLOW_REVERSE: u16 = 2704;
pub const FLOW_CITYS: u16 = 2705;
pub const FLOW_STOPWATCH_SERVER: u16 = 2706;
pub const FLOW_STOPWATCH: u16 = 2707;
pub const FLOW_STOPWATCH_FORWARD: u16 = 2708;
pub const FLOW_FORWARD: u16 = 2709;
pub const FLOW_LIST_FORWARD: u16 = 2710;
pub const FLOW_REVERSE_FLOW_FORWARD: u16 = 2711;
pub const FLOW_FORWARD_FORWARD: u16 = 2712;
pub const FLOW_MESSENGER_FORWARD: u16 = 2713;
pub const FLOW_SOCKS5_FORWARD: u16 = 2714;
pub const FLOW_SOCKS5: u16 = 2715;
pub const FLOW_TUNTAP_FORWARD: u16 = 2716;
pub const FLOW_TUNTAP: u16 = 2717;
pub const FLOW_TUNNEL_FORWARD: u16 = 2718;
pub const FLOW_TUNNEL: u16 = 2719;
pub const FLOW_MAX: u16 = 2799;

/// `RelayFlowOrder : byte`
pub const FLOW_ORDER_SENDT: u8 = 1;
pub const FLOW_ORDER_DIFF_SENDT: u8 = 2;
pub const FLOW_ORDER_RECEIVE: u8 = 3;
pub const FLOW_ORDER_DIFF_RECEIVE: u8 = 4;
/// `*FlowOrderType : byte`
pub const FLOW_ORDER_TYPE_DESC: u8 = 0;
pub const FLOW_ORDER_TYPE_ASC: u8 = 1;
/// `TunnelDirection : byte`
pub const TUNNEL_DIRECTION_FORWARD: u8 = 0;
pub const TUNNEL_DIRECTION_REVERSE: u8 = 1;
/// `TunnelType : byte`
pub const TUNNEL_TYPE_P2P: u8 = 0;
pub const TUNNEL_TYPE_RELAY: u8 = 1;
pub const TUNNEL_TYPE_MESH: u8 = 2;
/// `TunnelMode : byte`
pub const TUNNEL_MODE_CLIENT: u8 = 0;
pub const TUNNEL_MODE_SERVER: u8 = 1;

// ---- 字段读写小助手（供 mp_dto 宏复用）----
fn w_i32(w: &mut MpWriter, v: &i32) {
    w.i32(*v);
}
fn r_i32(r: &mut MpReader) -> Result<i32, String> {
    r.i32()
}
fn w_i64(w: &mut MpWriter, v: &i64) {
    w.i64(*v);
}
fn r_i64(r: &mut MpReader) -> Result<i64, String> {
    r.i64()
}
fn w_u8(w: &mut MpWriter, v: &u8) {
    w.u8(*v);
}
fn r_u8(r: &mut MpReader) -> Result<u8, String> {
    r.u8()
}
fn w_f64(w: &mut MpWriter, v: &f64) {
    w.f64(*v);
}
fn r_f64(r: &mut MpReader) -> Result<f64, String> {
    r.f64()
}
fn w_dt(w: &mut MpWriter, v: &i64) {
    w.datetime(*v);
}
fn r_dt(r: &mut MpReader) -> Result<i64, String> {
    r.datetime()
}
fn w_str(w: &mut MpWriter, v: &String) {
    w.string(Some(v));
}
fn r_str(r: &mut MpReader) -> Result<String, String> {
    Ok(r.string()?.unwrap_or_default())
}
fn w_ep(w: &mut MpWriter, v: &Option<([u8; 4], u16)>) {
    write_end_point(w, *v);
}
fn r_ep(r: &mut MpReader) -> Result<Option<([u8; 4], u16)>, String> {
    read_end_point(r)
}
fn w_item(w: &mut MpWriter, v: &FlowItemInfo) {
    v.serialize_into(w);
}
fn r_item(r: &mut MpReader) -> Result<FlowItemInfo, String> {
    FlowItemInfo::deserialize_from(r)?.ok_or_else(|| "FlowItemInfo 为 null".to_string())
}
fn w_items_map(w: &mut MpWriter, v: &Vec<(String, FlowItemInfo)>) {
    w.collection_header(Some(v.len()));
    for (k, item) in v {
        w.string(Some(k));
        w_item(w, item);
    }
}
fn r_items_map(r: &mut MpReader) -> Result<Vec<(String, FlowItemInfo)>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            let k = r.string()?.unwrap_or_default();
            out.push((k, r_item(r)?));
        }
    }
    Ok(out)
}

/// 生成一个「成员顺序与 C# formatter 一致」的 DTO。
macro_rules! mp_dto {
    ($(#[$m:meta])* $name:ident, $hdr:expr, { $($field:ident : $ty:ty => ($wr:path, $rd:path)),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Debug, Default, PartialEq)]
        pub struct $name {
            $(pub $field: $ty,)+
        }
        impl $name {
            pub fn serialize_into(&self, w: &mut MpWriter) {
                w.object_header(Some($hdr));
                $( $wr(w, &self.$field); )+
            }
            pub fn serialize(&self) -> Vec<u8> {
                let mut w = MpWriter::new();
                self.serialize_into(&mut w);
                w.into_vec()
            }
            pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
                if r.object_header()?.is_none() {
                    return Ok(None);
                }
                Ok(Some(Self { $($field: $rd(r)?,)+ }))
            }
            pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
                let mut r = MpReader::new(data);
                Self::deserialize_from(&mut r)
            }
        }
    };
}

macro_rules! mp_dto_nd {
    ($(#[$m:meta])* $name:ident, $hdr:expr, { $($field:ident : $ty:ty => ($wr:path, $rd:path)),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name {
            $(pub $field: $ty,)+
        }
        impl $name {
            pub fn serialize_into(&self, w: &mut MpWriter) {
                w.object_header(Some($hdr));
                $( $wr(w, &self.$field); )+
            }
            pub fn serialize(&self) -> Vec<u8> {
                let mut w = MpWriter::new();
                self.serialize_into(&mut w);
                w.into_vec()
            }
            pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
                if r.object_header()?.is_none() {
                    return Ok(None);
                }
                Ok(Some(Self { $($field: $rd(r)?,)+ }))
            }
            pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
                let mut r = MpReader::new(data);
                Self::deserialize_from(&mut r)
            }
        }
    };
}

mp_dto!(
    /// 对应 C# `FlowItemInfo`（formatter 只写 2 成员；`FlowName` 不上线）。
    FlowItemInfo, 2, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
    }
);

mp_dto!(
    /// 对应 C# `FlowReportNetInfo`（4 成员）。
    FlowReportNetInfo, 4, {
        city: String => (w_str, r_str),
        lat: f64 => (w_f64, r_f64),
        lon: f64 => (w_f64, r_f64),
        count: i32 => (w_i32, r_i32),
    }
);

mp_dto!(
    /// 对应 C# `FlowInfo`（3 成员：`Items` / `Start` / `Now`）。
    FlowInfo, 3, {
        items: Vec<(String, FlowItemInfo)> => (w_items_map, r_items_map),
        start: i64 => (w_dt, r_dt),
        now: i64 => (w_dt, r_dt),
    }
);

mp_dto!(
    /// 对应 C# `RelayFlowItemInfo`（6 成员）。
    RelayFlowItemInfo, 6, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
        diff_receive_bytes: i64 => (w_i64, r_i64),
        diff_sendt_bytes: i64 => (w_i64, r_i64),
        from_name: String => (w_str, r_str),
        to_name: String => (w_str, r_str),
    }
);

mp_dto_nd!(
    /// 对应 C# `RelayFlowRequestInfo`（6 成员；`GroupId` 不上线）。
    RelayFlowRequestInfo, 6, {
        key: String => (w_str, r_str),
        secret_key: String => (w_str, r_str),
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        order: u8 => (w_u8, r_u8),
        order_type: u8 => (w_u8, r_u8),
    }
);

fn w_relay_items(w: &mut MpWriter, v: &Vec<RelayFlowItemInfo>) {
    w.collection_header(Some(v.len()));
    for x in v {
        x.serialize_into(w);
    }
}
fn r_relay_items(r: &mut MpReader) -> Result<Vec<RelayFlowItemInfo>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(RelayFlowItemInfo::deserialize_from(r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

mp_dto!(
    /// 对应 C# `RelayFlowResponseInfo`（4 成员）。
    RelayFlowResponseInfo, 4, {
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        count: i32 => (w_i32, r_i32),
        data: Vec<RelayFlowItemInfo> => (w_relay_items, r_relay_items),
    }
);

mp_dto!(
    /// 对应 C# `ReverseFlowItemInfo`（5 成员）。
    ReverseFlowItemInfo, 5, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
        diff_receive_bytes: i64 => (w_i64, r_i64),
        diff_sendt_bytes: i64 => (w_i64, r_i64),
        key: String => (w_str, r_str),
    }
);

mp_dto_nd!(
    /// 对应 C# `ReverseFlowRequestInfo`（6 成员；`GroupId` 不上线）。
    ReverseFlowRequestInfo, 6, {
        key: String => (w_str, r_str),
        machine_id: String => (w_str, r_str),
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        order: u8 => (w_u8, r_u8),
        order_type: u8 => (w_u8, r_u8),
    }
);

fn w_reverse_items(w: &mut MpWriter, v: &Vec<ReverseFlowItemInfo>) {
    w.collection_header(Some(v.len()));
    for x in v {
        x.serialize_into(w);
    }
}
fn r_reverse_items(r: &mut MpReader) -> Result<Vec<ReverseFlowItemInfo>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(ReverseFlowItemInfo::deserialize_from(r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

mp_dto!(
    /// 对应 C# `ReverseFlowResponseInfo`（4 成员）。
    ReverseFlowResponseInfo, 4, {
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        count: i32 => (w_i32, r_i32),
        data: Vec<ReverseFlowItemInfo> => (w_reverse_items, r_reverse_items),
    }
);

mp_dto!(
    /// 对应 C# `ForwardFlowItemInfo`（6 成员；`Target` 是 `IPEndPoint`）。
    ForwardFlowItemInfo, 6, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
        diff_receive_bytes: i64 => (w_i64, r_i64),
        diff_sendt_bytes: i64 => (w_i64, r_i64),
        key: String => (w_str, r_str),
        target: Option<([u8; 4], u16)> => (w_ep, r_ep),
    }
);

mp_dto_nd!(
    /// 对应 C# `ForwardFlowRequestInfo`（5 成员）。
    ForwardFlowRequestInfo, 5, {
        machine_id: String => (w_str, r_str),
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        order: u8 => (w_u8, r_u8),
        order_type: u8 => (w_u8, r_u8),
    }
);

fn w_forward_items(w: &mut MpWriter, v: &Vec<ForwardFlowItemInfo>) {
    w.collection_header(Some(v.len()));
    for x in v {
        x.serialize_into(w);
    }
}
fn r_forward_items(r: &mut MpReader) -> Result<Vec<ForwardFlowItemInfo>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(ForwardFlowItemInfo::deserialize_from(r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

mp_dto!(
    /// 对应 C# `ForwardFlowResponseInfo`（4 成员）。
    ForwardFlowResponseInfo, 4, {
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        count: i32 => (w_i32, r_i32),
        data: Vec<ForwardFlowItemInfo> => (w_forward_items, r_forward_items),
    }
);

mp_dto!(
    /// 对应 C# `Socks5FlowItemInfo`（6 成员；`Target` 是 `IPEndPoint`）。
    Socks5FlowItemInfo, 6, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
        diff_receive_bytes: i64 => (w_i64, r_i64),
        diff_sendt_bytes: i64 => (w_i64, r_i64),
        key: String => (w_str, r_str),
        target: Option<([u8; 4], u16)> => (w_ep, r_ep),
    }
);

mp_dto_nd!(
    /// 对应 C# `Socks5FlowRequestInfo`（5 成员）。
    Socks5FlowRequestInfo, 5, {
        machine_id: String => (w_str, r_str),
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        order: u8 => (w_u8, r_u8),
        order_type: u8 => (w_u8, r_u8),
    }
);

fn w_socks5_items(w: &mut MpWriter, v: &Vec<Socks5FlowItemInfo>) {
    w.collection_header(Some(v.len()));
    for x in v {
        x.serialize_into(w);
    }
}
fn r_socks5_items(r: &mut MpReader) -> Result<Vec<Socks5FlowItemInfo>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(Socks5FlowItemInfo::deserialize_from(r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

mp_dto!(
    /// 对应 C# `Socks5FlowResponseInfo`（4 成员）。
    Socks5FlowResponseInfo, 4, {
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        count: i32 => (w_i32, r_i32),
        data: Vec<Socks5FlowItemInfo> => (w_socks5_items, r_socks5_items),
    }
);

mp_dto!(
    /// 对应 C# `TunnelFlowItemInfo`（7 成员；`Direction`/`Type`/`Mode` 均 1 字节）。
    TunnelFlowItemInfo, 7, {
        receive_bytes: i64 => (w_i64, r_i64),
        sendt_bytes: i64 => (w_i64, r_i64),
        key: String => (w_str, r_str),
        transition_id: String => (w_str, r_str),
        direction: u8 => (w_u8, r_u8),
        type_: u8 => (w_u8, r_u8),
        mode: u8 => (w_u8, r_u8),
    }
);

mp_dto_nd!(
    /// 对应 C# `TunnelFlowRequestInfo`（5 成员）。
    TunnelFlowRequestInfo, 5, {
        machine_id: String => (w_str, r_str),
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        order: u8 => (w_u8, r_u8),
        order_type: u8 => (w_u8, r_u8),
    }
);

fn w_tunnel_items(w: &mut MpWriter, v: &Vec<TunnelFlowItemInfo>) {
    w.collection_header(Some(v.len()));
    for x in v {
        x.serialize_into(w);
    }
}
fn r_tunnel_items(r: &mut MpReader) -> Result<Vec<TunnelFlowItemInfo>, String> {
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(TunnelFlowItemInfo::deserialize_from(r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

mp_dto!(
    /// 对应 C# `TunnelFlowResponseInfo`（4 成员）。
    TunnelFlowResponseInfo, 4, {
        page: i32 => (w_i32, r_i32),
        page_size: i32 => (w_i32, r_i32),
        count: i32 => (w_i32, r_i32),
        data: Vec<TunnelFlowItemInfo> => (w_tunnel_items, r_tunnel_items),
    }
);

// ---- 统计器（`crate::flow_stats::FlowStats`）→ 各 `*FlowResponseInfo` 的分页应答 ----
// 注意：5 个分页的 `Count` 都是**整表条目数**（C# `flows.Count`），不是过滤后/分页后的数。

use crate::flow_stats::{FlowQuery, FlowStats};

fn query_of(
    key: &str,
    group_id: &str,
    page: i32,
    page_size: i32,
    order: u8,
    order_type: u8,
) -> FlowQuery {
    FlowQuery {
        key: key.to_string(),
        group_id: group_id.to_string(),
        page,
        page_size,
        order,
        order_type,
    }
}

/// `FlowStats::get_flows` → `RelayFlowResponseInfo`（服务端 `GroupId` 由调用方按连接身份填）。
pub fn relay_flow_response(
    stats: &FlowStats,
    req: &RelayFlowRequestInfo,
    group_id: &str,
) -> RelayFlowResponseInfo {
    let p = stats.get_flows(&query_of(
        &req.key,
        group_id,
        req.page,
        req.page_size,
        req.order,
        req.order_type,
    ));
    RelayFlowResponseInfo {
        page: p.page,
        page_size: p.page_size,
        count: p.count,
        data: p
            .items
            .into_iter()
            .map(|i| RelayFlowItemInfo {
                receive_bytes: i.receive_bytes,
                sendt_bytes: i.sendt_bytes,
                diff_receive_bytes: i.diff_receive_bytes,
                diff_sendt_bytes: i.diff_sendt_bytes,
                from_name: i.from_name,
                to_name: i.to_name,
            })
            .collect(),
    }
}

/// `FlowStats::get_flows` → `ReverseFlowResponseInfo`。
pub fn reverse_flow_response(
    stats: &FlowStats,
    req: &ReverseFlowRequestInfo,
    group_id: &str,
) -> ReverseFlowResponseInfo {
    let p = stats.get_flows(&query_of(
        &req.key,
        group_id,
        req.page,
        req.page_size,
        req.order,
        req.order_type,
    ));
    ReverseFlowResponseInfo {
        page: p.page,
        page_size: p.page_size,
        count: p.count,
        data: p
            .items
            .into_iter()
            .map(|i| ReverseFlowItemInfo {
                receive_bytes: i.receive_bytes,
                sendt_bytes: i.sendt_bytes,
                diff_receive_bytes: i.diff_receive_bytes,
                diff_sendt_bytes: i.diff_sendt_bytes,
                key: i.key,
            })
            .collect(),
    }
}

/// `FlowStats::get_flows` → `ForwardFlowResponseInfo`（无过滤，`Target` = 端点）。
pub fn forward_flow_response(
    stats: &FlowStats,
    req: &ForwardFlowRequestInfo,
    group_id: &str,
) -> ForwardFlowResponseInfo {
    let p = stats.get_flows(&query_of(
        "",
        group_id,
        req.page,
        req.page_size,
        req.order,
        req.order_type,
    ));
    ForwardFlowResponseInfo {
        page: p.page,
        page_size: p.page_size,
        count: p.count,
        data: p
            .items
            .into_iter()
            .map(|i| ForwardFlowItemInfo {
                receive_bytes: i.receive_bytes,
                sendt_bytes: i.sendt_bytes,
                diff_receive_bytes: i.diff_receive_bytes,
                diff_sendt_bytes: i.diff_sendt_bytes,
                key: i.key,
                target: i.target,
            })
            .collect(),
    }
}

/// `FlowStats::get_flows` → `Socks5FlowResponseInfo`（同 Forward）。
pub fn socks5_flow_response(
    stats: &FlowStats,
    req: &Socks5FlowRequestInfo,
    group_id: &str,
) -> Socks5FlowResponseInfo {
    let p = stats.get_flows(&query_of(
        "",
        group_id,
        req.page,
        req.page_size,
        req.order,
        req.order_type,
    ));
    Socks5FlowResponseInfo {
        page: p.page,
        page_size: p.page_size,
        count: p.count,
        data: p
            .items
            .into_iter()
            .map(|i| Socks5FlowItemInfo {
                receive_bytes: i.receive_bytes,
                sendt_bytes: i.sendt_bytes,
                diff_receive_bytes: i.diff_receive_bytes,
                diff_sendt_bytes: i.diff_sendt_bytes,
                key: i.key,
                target: i.target,
            })
            .collect(),
    }
}

/// `FlowStats::get_flows` → `TunnelFlowResponseInfo`（`ReceiveBytes` 是连接计数）。
pub fn tunnel_flow_response(
    stats: &FlowStats,
    req: &TunnelFlowRequestInfo,
    group_id: &str,
) -> TunnelFlowResponseInfo {
    let p = stats.get_flows(&query_of(
        "",
        group_id,
        req.page,
        req.page_size,
        req.order,
        req.order_type,
    ));
    TunnelFlowResponseInfo {
        page: p.page,
        page_size: p.page_size,
        count: p.count,
        data: p
            .items
            .into_iter()
            .map(|i| TunnelFlowItemInfo {
                receive_bytes: i.receive_bytes,
                sendt_bytes: i.sendt_bytes,
                key: i.key,
                transition_id: i.transition_id,
                direction: i.direction,
                type_: i.type_,
                mode: i.mode,
            })
            .collect(),
    }
}

/// 本地时区偏移（秒，东区为正）。core 不许碰平台 API → 由宿主启动时算好传进来
/// （`rlinker_rt::tz::local_tz_offset_seconds()`）。
static LOCAL_TZ_OFFSET: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

pub fn set_local_tz_offset(secs: i64) {
    LOCAL_TZ_OFFSET.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// 当前时刻的 .NET `DateTime.ToBinary()`：与 C# `DateTime.Now` 一致（**Local kind** + 本地墙钟 ticks）。
pub fn now_datetime_binary() -> i64 {
    let off = LOCAL_TZ_OFFSET.load(std::sync::atomic::Ordering::Relaxed);
    crate::white_list::DotNetDateTime::local(
        crate::white_list::now_utc_ticks() + off * 10_000_000,
    )
    .to_binary()
}

/// 进程启动时刻（C# `FlowMessenger.start` / `FlowClientMessenger.start` 的 `DateTime.Now`）。
pub fn process_start_binary() -> i64 {
    static START: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *START.get_or_init(now_datetime_binary)
}

// 5 个 RequestInfo 的 C# 默认值：`Page = 1`、`PageSize = 15`（其余字段默认）
impl Default for RelayFlowRequestInfo {
    fn default() -> Self {
        Self { key: String::new(), secret_key: String::new(), page: 1, page_size: 15, order: 0, order_type: 0 }
    }
}
impl Default for ReverseFlowRequestInfo {
    fn default() -> Self {
        Self { key: String::new(), machine_id: String::new(), page: 1, page_size: 15, order: 0, order_type: 0 }
    }
}
impl Default for ForwardFlowRequestInfo {
    fn default() -> Self {
        Self { machine_id: String::new(), page: 1, page_size: 15, order: 0, order_type: 0 }
    }
}
impl Default for Socks5FlowRequestInfo {
    fn default() -> Self {
        Self { machine_id: String::new(), page: 1, page_size: 15, order: 0, order_type: 0 }
    }
}
impl Default for TunnelFlowRequestInfo {
    fn default() -> Self {
        Self { machine_id: String::new(), page: 1, page_size: 15, order: 0, order_type: 0 }
    }
}

/// `Dictionary<ushort, FlowItemInfo>`（C# `Messenger` / `Stopwatch` / `StopwatchServer` 的应答）。
pub fn flow_usize_dict_payload(items: &[(u16, FlowItemInfo)]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for (k, v) in items {
        w.u16(*k);
        v.serialize_into(&mut w);
    }
    w.into_vec()
}

pub fn parse_flow_usize_dict(data: &[u8]) -> Result<Vec<(u16, FlowItemInfo)>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            let k = r.u16()?;
            out.push((k, r_item(&mut r)?));
        }
    }
    Ok(out)
}

/// `List<FlowReportNetInfo>`（C# `Citys` 的应答）。
pub fn flow_citys_payload(items: &[FlowReportNetInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for x in items {
        x.serialize_into(&mut w);
    }
    w.into_vec()
}

pub fn parse_flow_citys(data: &[u8]) -> Result<Vec<FlowReportNetInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        for _ in 0..n {
            out.push(FlowReportNetInfo::deserialize_from(&mut r)?.unwrap_or_default());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_dtos_roundtrip_and_layout() {
        // FlowItemInfo：object_header(2) + 2 个 i64
        let item = FlowItemInfo { receive_bytes: 1, sendt_bytes: 2 };
        let b = item.serialize();
        assert_eq!(&b[..1], &[2]);
        assert_eq!(b.len(), 1 + 8 + 8);
        assert_eq!(FlowItemInfo::deserialize(&b).unwrap().unwrap(), item);

        // FlowInfo：object_header(3) + dict(1) + string + item + 2 datetime(i64)
        let info = FlowInfo {
            items: vec![("A".to_string(), item.clone())],
            start: 123,
            now: 456,
        };
        let b = info.serialize();
        assert_eq!(b[0], 3);
        assert_eq!(FlowInfo::deserialize(&b).unwrap().unwrap(), info);

        // RelayFlowRequestInfo：6 成员（Key/SecretKey string、Page/PageSize i32、Order/OrderType u8）
        let req = RelayFlowRequestInfo {
            key: "k".into(),
            secret_key: "s".into(),
            page: 1,
            page_size: 15,
            order: FLOW_ORDER_SENDT,
            order_type: FLOW_ORDER_TYPE_DESC,
        };
        let b = req.serialize();
        assert_eq!(b[0], 6);
        // string("k") = i32(-2) + i32(1) + 'k'
        assert_eq!(&b[1..5], &(-2i32).to_le_bytes());
        assert_eq!(RelayFlowRequestInfo::deserialize(&b).unwrap().unwrap(), req);

        // ReverseFlowRequestInfo：Key/MachineId/Page/PageSize/Order/OrderType
        let rreq = ReverseFlowRequestInfo {
            key: "a".into(),
            machine_id: "m".into(),
            page: 2,
            page_size: 3,
            order: FLOW_ORDER_DIFF_RECEIVE,
            order_type: FLOW_ORDER_TYPE_ASC,
        };
        assert_eq!(ReverseFlowRequestInfo::deserialize(&rreq.serialize()).unwrap().unwrap(), rreq);

        // ForwardFlowItemInfo：Target 是 IPEndPoint
        let fitem = ForwardFlowItemInfo {
            receive_bytes: 10,
            sendt_bytes: 20,
            diff_receive_bytes: 1,
            diff_sendt_bytes: 2,
            key: "1.2.3.4:80".into(),
            target: Some(([1, 2, 3, 4], 80)),
        };
        let b = fitem.serialize();
        assert_eq!(b[0], 6);
        assert_eq!(ForwardFlowItemInfo::deserialize(&b).unwrap().unwrap(), fitem);

        // TunnelFlowItemInfo：Direction/Type/Mode 各 1 字节
        let titem = TunnelFlowItemInfo {
            receive_bytes: 5,
            sendt_bytes: 6,
            key: "k".into(),
            transition_id: "t".into(),
            direction: TUNNEL_DIRECTION_REVERSE,
            type_: TUNNEL_TYPE_RELAY,
            mode: TUNNEL_MODE_SERVER,
        };
        let b = titem.serialize();
        assert_eq!(b[0], 7);
        assert_eq!(&b[b.len() - 3..], &[1, 1, 1]);
        assert_eq!(TunnelFlowItemInfo::deserialize(&b).unwrap().unwrap(), titem);

        // ResponseInfo：Page/PageSize/Count/Data
        let resp = ForwardFlowResponseInfo { page: 1, page_size: 15, count: 1, data: vec![fitem] };
        assert_eq!(ForwardFlowResponseInfo::deserialize(&resp.serialize()).unwrap().unwrap(), resp);
        let resp0 = RelayFlowResponseInfo { page: 1, page_size: 15, count: 0, data: vec![] };
        let b = resp0.serialize();
        assert_eq!(b[0], 4);
        assert_eq!(RelayFlowResponseInfo::deserialize(&b).unwrap().unwrap(), resp0);
        let sresp = Socks5FlowResponseInfo::default();
        assert_eq!(Socks5FlowResponseInfo::deserialize(&sresp.serialize()).unwrap().unwrap(), sresp);
        let rresp = ReverseFlowResponseInfo::default();
        assert_eq!(ReverseFlowResponseInfo::deserialize(&rresp.serialize()).unwrap().unwrap(), rresp);
        let tresp = TunnelFlowResponseInfo::default();
        assert_eq!(TunnelFlowResponseInfo::deserialize(&tresp.serialize()).unwrap().unwrap(), tresp);

        // Dictionary<ushort, FlowItemInfo>
        let d = flow_usize_dict_payload(&[(2701, item.clone())]);
        assert_eq!(&d[..6], &[1, 0, 0, 0, 0x8d, 0x0a]);
        let back = parse_flow_usize_dict(&d).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].0, 2701);
        assert_eq!(back[0].1, item);

        // List<FlowReportNetInfo>：4 成员
        let city = FlowReportNetInfo { city: "X".into(), lat: 1.5, lon: -2.5, count: 7 };
        let cb = flow_citys_payload(&[city.clone()]);
        assert_eq!(&cb[..5], &[1, 0, 0, 0, 4]);
        assert_eq!(parse_flow_citys(&cb).unwrap(), vec![city]);

        // 其余请求类型往返
        let freq = ForwardFlowRequestInfo { machine_id: "m".into(), page: 1, page_size: 15, order: 1, order_type: 0 };
        assert_eq!(ForwardFlowRequestInfo::deserialize(&freq.serialize()).unwrap().unwrap(), freq);
        let sreq = Socks5FlowRequestInfo { machine_id: "m".into(), page: 1, page_size: 15, order: 1, order_type: 0 };
        assert_eq!(Socks5FlowRequestInfo::deserialize(&sreq.serialize()).unwrap().unwrap(), sreq);
        let treq = TunnelFlowRequestInfo { machine_id: "m".into(), page: 1, page_size: 15, order: 2, order_type: 1 };
        assert_eq!(TunnelFlowRequestInfo::deserialize(&treq.serialize()).unwrap().unwrap(), treq);
        // 统计器 → 分页响应：Count = 整表、过滤/排序/分页照 C#
        {
            use crate::flow_stats::{FlowKind, FlowStats};
            let st = FlowStats::new(FlowKind::Relay);
            st.add_relay("A", "B", "alice", "bob", "g1", 10, 20);
            st.add_relay("A", "C", "alice", "carol", "g1", 5, 50);
            let mut req = RelayFlowRequestInfo::default();
            req.page = 1;
            req.page_size = 15;
            req.order = FLOW_ORDER_SENDT;
            let r = relay_flow_response(&st, &req, "g1");
            assert_eq!((r.page, r.page_size, r.count, r.data.len()), (1, 15, 2, 2));
            assert_eq!(r.data[0].to_name, "carol");
            assert_eq!((r.data[0].receive_bytes, r.data[0].sendt_bytes), (5, 50));
            // GroupId 过滤：别的组查不到（但 Count 仍是整表 2）
            let r2 = relay_flow_response(&st, &req, "g2");
            assert_eq!((r2.count, r2.data.len()), (2, 0));

            let st2 = FlowStats::new(FlowKind::Tunnel);
            st2.add_tunnel("B", "tuntap", 0, 0, 0);
            let mut treq = TunnelFlowRequestInfo::default();
            treq.order = 2;
            let tr = tunnel_flow_response(&st2, &treq, "");
            assert_eq!(tr.count, 1);
            assert_eq!(tr.data[0].transition_id, "tuntap");

            let stf = FlowStats::new(FlowKind::Forward);
            stf.add_endpoint("B", [1, 2, 3, 4], 80, 7, 8);
            let fr = forward_flow_response(&stf, &ForwardFlowRequestInfo::default(), "");
            assert_eq!(fr.count, 1);
            assert_eq!(fr.data[0].target, Some(([1, 2, 3, 4], 80)));
        }

        let sitem = Socks5FlowItemInfo { key: "k".into(), target: None, ..Default::default() };
        assert_eq!(Socks5FlowItemInfo::deserialize(&sitem.serialize()).unwrap().unwrap(), sitem);
        let ritem = ReverseFlowItemInfo { key: "k".into(), ..Default::default() };
        assert_eq!(ReverseFlowItemInfo::deserialize(&ritem.serialize()).unwrap().unwrap(), ritem);
        let relitem = RelayFlowItemInfo { from_name: "f".into(), to_name: "t".into(), ..Default::default() };
        assert_eq!(RelayFlowItemInfo::deserialize(&relitem.serialize()).unwrap().unwrap(), relitem);
    }
}
