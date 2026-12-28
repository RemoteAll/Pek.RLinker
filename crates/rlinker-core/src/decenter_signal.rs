//! decenter 同步消息（对齐 C# `linker.messenger.decenter`）：
//! `DecenterMessengerIds`（Push/Pull/Notify/Check）+ `DecenterSyncInfo` 等消息体的 MemoryPack 线格式。
//!
//! 线格式来自真 C# `linker.messenger.serializer.memorypack\DecenterSerializer.cs` + MemoryPack 1.21.3
//! 的黄金向量（`tools/cs-decenter-vectors` ↔ `examples/decenter_vectors.rs` ↔ `tools/align-cs-decenter.ps1`）：
//! - `DecenterSyncInfo`：object_header(2) + `Name` 字符串 + `Data`（`i32 长度 + 字节`）；
//! - Pull 请求体：`KeyValuePair<string,bool>` = 字符串 + 1 字节 bool（无对象头）；
//! - Pull 响应体：`List<Memory<byte>>` = `i32 数量` + 每项（`i32 长度 + 字节`）；
//! - Check 请求体：字符串（Name）；响应 `[1]` / `[0]`（`Helper.TrueArray` / `FalseArray`）。

use crate::memorypack::{MpReader, MpWriter};

/// C# `DecenterMessengerIds`。
pub const DECENTER_MIN: u16 = 2800;
pub const DECENTER_PUSH: u16 = 2812;
pub const DECENTER_PULL: u16 = 2813;
pub const DECENTER_NOTIFY: u16 = 2814;
pub const DECENTER_CHECK: u16 = 2816;
pub const DECENTER_MAX: u16 = 2899;

/// C# `Helper.TrueArray` / `Helper.FalseArray`（Check 响应、Pull 无数据响应）。
pub const HELPER_TRUE: [u8; 1] = [1];
pub const HELPER_FALSE: [u8; 1] = [0];

/// `tuntap` decenters 的名字（C# `TuntapDecenter.Name`）。
pub const DECENTER_NAME_TUNTAP: &str = "tuntap";
/// C# `Socks5Decenter.Name`
pub const DECENTER_NAME_SOCKS5: &str = "socks5";
/// C# `AccessDecenter.Name`
pub const DECENTER_NAME_ACCESS: &str = "access";
/// 第 162 步：C# `CounterDecenter.Name`（`linker.messenger.decenter\CounterDecenter.cs:12`）
pub const DECENTER_NAME_COUNTER: &str = "counter";
/// 第 163 步：C# `TunnelDecenter.Name`（`linker.messenger.tunnel\client\TunnelDecenter.cs:10`）——
/// 载荷 = `TunnelRouteLevelInfo`（`core::tunnel_signal::TunnelRouteLevelInfo`），`MeshNodeTransfer.GetNodes` 读其中的 `Mesh`。
pub const DECENTER_NAME_TUNNEL: &str = "tunnel";

/// 第 162 步：C# `CounterDecenter.GetData()` 的数据体 = `List<ValueTuple<string,string,int>>`
/// （`(key, machineId, value)`）。MemoryPack 线格式（实测 C# 向量 `decenter.counter.hex`）：
/// `[i32 count]` + 每项 `string + string + i32`（ValueTuple 是值类型，**没有** per-item 头）。
pub fn counter_payload(items: &[(String, String, i32)]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for (key, machine_id, value) in items {
        w.string(Some(key));
        w.string(Some(machine_id));
        w.i32(*value);
    }
    w.into_vec()
}

/// 第 162 步：解析 `CounterDecenter` 的数据体（`AddData`）。
pub fn parse_counter_payload(data: &[u8]) -> Result<Vec<(String, String, i32)>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    let n = match r.collection_header()? {
        Some(n) => n,
        None => return Ok(out),
    };
    for _ in 0..n {
        let key = r.string()?.unwrap_or_default();
        let machine_id = r.string()?.unwrap_or_default();
        let value = r.i32()?;
        out.push((key, machine_id, value));
    }
    Ok(out)
}

/// C# `DecenterSyncInfo`（Push / Notify 的 payload）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecenterSyncInfo {
    pub name: String,
    pub data: Vec<u8>,
}

impl DecenterSyncInfo {
    pub fn new(name: &str, data: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            data,
        }
    }

    /// 对应 C# `DecenterSyncInfoFormatter.Serialize`（`WriteObjectHeader(2)`）。
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.name));
        w.span(&self.data);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    /// 对应 C# `DecenterSyncInfoFormatter.Deserialize`；null（`0xff` 对象头）返回 `None`。
    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let name = r.string()?.unwrap_or_default();
        let data = r.span()?.to_vec();
        Ok(Some(Self { name, data }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `DecenterPullPageInfo`（分页拉取；本项目暂未用到，仅按 C# 字段表提供线格式）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecenterPullPageInfo {
    pub name: String,
    pub page: i32,
    pub size: i32,
}

impl DecenterPullPageInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.string(Some(&self.name));
        w.i32(self.page);
        w.i32(self.size);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let name = r.string()?.unwrap_or_default();
        let page = r.i32()?;
        let size = r.i32()?;
        Ok(Some(Self { name, page, size }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// C# `DecenterPullPageResultInfo`（分页拉取结果）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecenterPullPageResultInfo {
    pub page: i32,
    pub size: i32,
    pub count: i32,
    pub list: Vec<Vec<u8>>,
}

impl DecenterPullPageResultInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(4));
        w.i32(self.page);
        w.i32(self.size);
        w.i32(self.count);
        w.collection_header(Some(self.list.len()));
        for it in &self.list {
            w.span(it);
        }
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let page = r.i32()?;
        let size = r.i32()?;
        let count = r.i32()?;
        let list = read_byte_lists(r)?;
        Ok(Some(Self {
            page,
            size,
            count,
            list,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 读 C# `List<Memory<byte>>` / `List<ReadOnlyMemory<byte>>`：`i32 数量` + 每项 `i32 长度 + 字节`。
fn read_byte_lists(r: &mut MpReader) -> Result<Vec<Vec<u8>>, String> {
    let n = match r.collection_header()? {
        Some(n) => n,
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(r.span()?.to_vec());
    }
    Ok(out)
}

/// 写 C# `List<Memory<byte>>`（Pull 响应的 payload）。
pub fn write_byte_lists(items: &[Vec<u8>]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for it in items {
        w.span(it);
    }
    w.into_vec()
}

/// 读 C# `List<ReadOnlyMemory<byte>>`（Pull 响应的 payload）。
pub fn read_byte_lists_payload(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut r = MpReader::new(data);
    read_byte_lists(&mut r)
}

/// C# `KeyValuePair<string, bool>`（Pull 请求体）= 字符串 + 1 字节 bool。
pub fn kv_string_bool_payload(name: &str, force: bool) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(name));
    w.boolean(force);
    w.into_vec()
}

/// C# Pull 请求体的解析（`DecenterServerMessenger.Pull`）：
/// 先按 `KeyValuePair<string,bool>` 读；读不出（旧格式/字段不足）就把整个 payload 当 `string`，`force = true`。
pub fn parse_pull_payload(data: &[u8]) -> (String, bool) {
    let mut r = MpReader::new(data);
    if let Ok(Some(name)) = r.string() {
        if let Ok(force) = r.boolean() {
            if r.remaining() == 0 {
                return (name, force);
            }
        }
    }
    let mut r = MpReader::new(data);
    match r.string() {
        Ok(Some(name)) => (name, true),
        _ => (String::new(), true),
    }
}

/// C# Check 请求体：`serializer.Serialize(item.Name)`（一个字符串）。
pub fn name_payload(name: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(name));
    w.into_vec()
}

/// 解析 Check 请求体（`DecenterMessenger.Check`）。
pub fn parse_name_payload(data: &[u8]) -> Result<String, String> {
    let mut r = MpReader::new(data);
    Ok(r.string()?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sync_info_roundtrip_and_hex() {
        let v = DecenterSyncInfo::new("tuntap", vec![0xde, 0xad, 0xbe, 0xef]);
        let bytes = v.serialize();
        assert_eq!(hex(&bytes), "02f9ffffff0600000074756e74617004000000deadbeef");
        assert_eq!(DecenterSyncInfo::deserialize(&bytes).unwrap(), Some(v));

        assert_eq!(
            hex(&DecenterSyncInfo::new("tuntap", vec![]).serialize()),
            "02f9ffffff0600000074756e74617000000000"
        );
        assert_eq!(
            hex(&DecenterSyncInfo::new("中", vec![1, 2, 3]).serialize()),
            "02fcffffff01000000e4b8ad03000000010203"
        );
        // null 对象头 → None
        assert_eq!(DecenterSyncInfo::deserialize(&[0xff]).unwrap(), None);
    }

    #[test]
    fn pull_and_check_payloads_match_csharp() {
        // KeyValuePair<string,bool>
        assert_eq!(
            hex(&kv_string_bool_payload("tuntap", true)),
            "f9ffffff0600000074756e74617001"
        );
        assert_eq!(
            hex(&kv_string_bool_payload("tuntap", false)),
            "f9ffffff0600000074756e74617000"
        );
        assert_eq!(parse_pull_payload(&kv_string_bool_payload("tuntap", true)), ("tuntap".to_string(), true));
        assert_eq!(parse_pull_payload(&kv_string_bool_payload("tuntap", false)), ("tuntap".to_string(), false));
        // 回退：整个 payload 当 string → force = true
        assert_eq!(parse_pull_payload(&name_payload("tuntap")), ("tuntap".to_string(), true));
        // Check 的 name 字符串
        assert_eq!(hex(&name_payload("tuntap")), "f9ffffff0600000074756e746170");
        assert_eq!(hex(&name_payload("网卡")), "f9ffffff02000000e7bd91e58da1");
        assert_eq!(parse_name_payload(&name_payload("tuntap")).unwrap(), "tuntap");
        assert_eq!(HELPER_TRUE, [1]);
        assert_eq!(HELPER_FALSE, [0]);
    }

    #[test]
    fn pull_response_byte_lists_and_paged_infos() {
        let items = vec![vec![0xaa, 0xbb], vec![0x01, 0x02, 0x03]];
        let bytes = write_byte_lists(&items);
        assert_eq!(hex(&bytes), "0200000002000000aabb03000000010203");
        assert_eq!(read_byte_lists_payload(&bytes).unwrap(), items);
        assert_eq!(hex(&write_byte_lists(&[])), "00000000");

        let page = DecenterPullPageInfo {
            name: "tuntap".to_string(),
            page: 2,
            size: 64,
        };
        assert_eq!(
            hex(&page.serialize()),
            "03f9ffffff0600000074756e7461700200000040000000"
        );
        assert_eq!(DecenterPullPageInfo::deserialize(&page.serialize()).unwrap(), Some(page));

        let res = DecenterPullPageResultInfo {
            page: 1,
            size: 32,
            count: 2,
            list: items.clone(),
        };
        let rb = res.serialize();
        assert_eq!(
            hex(&rb),
            "040100000020000000020000000200000002000000aabb03000000010203"
        );
        assert_eq!(DecenterPullPageResultInfo::deserialize(&rb).unwrap(), Some(res));
    }
}
