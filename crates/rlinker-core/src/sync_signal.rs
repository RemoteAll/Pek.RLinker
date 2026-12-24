//! 对应 C# `linker.messenger.sync`（`ConfigMessengerIds` + `SyncInfo`）：配置数据在**同组**节点间同步。
//!
//! - 2507 `Sync` / 2508 `SyncForward`：客户端 `SendOnly 2508`（载荷 `SyncInfo`）→ 服务端把**原样载荷**
//!   `SendOnly 2507` 给同组其它在线端（`Timeout = 1000`，不回包）。
//! - 2509 `Sync184` / 2510 `Sync184Forward`：同上，但 `Ids` 非空时只发给 `Id` 命中的那些端
//!   （服务端先把 `Ids` 清空再重新序列化）。

use crate::memorypack::{MpReader, MpWriter};

/// C# `ConfigMessengerIds`。
pub const CONFIG_MIN: u16 = 2500;
pub const CONFIG_SYNC: u16 = 2507;
pub const CONFIG_SYNC_FORWARD: u16 = 2508;
pub const CONFIG_SYNC_184: u16 = 2509;
pub const CONFIG_SYNC_184_FORWARD: u16 = 2510;
pub const CONFIG_MAX: u16 = 2599;

/// 对应 C# `linker.messenger.sync.SyncInfo`（`SyncInfoFormatter`，3 成员：Name / Data / Ids）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncInfo {
    pub name: String,
    /// C# `Memory<byte>`（MemoryPack：`i32 长度 + 字节`）
    pub data: Vec<u8>,
    pub ids: Vec<String>,
}

impl SyncInfo {
    /// 对应 `SyncInfoFormatter.Serialize`（成员数 3）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        w.string(Some(&self.name));
        w.span(&self.data);
        w.collection_header(Some(self.ids.len()));
        for id in &self.ids {
            w.string(Some(id));
        }
        w.into_vec()
    }

    /// 对应 `SyncInfoFormatter.Deserialize`（`count > 2` 才读 `Ids`）。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let name = r.string()?.unwrap_or_default();
        let data = r.span()?.to_vec();
        let mut ids = Vec::new();
        if count > 2 {
            if let Some(n) = r.collection_header()? {
                ids.reserve(n);
                for _ in 0..n {
                    ids.push(r.string()?.unwrap_or_default());
                }
            }
        }
        Ok(Some(Self { name, data, ids }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sync_info_roundtrip_and_layout() {
        let info = SyncInfo {
            name: "TunnelTransports".to_string(),
            data: vec![0xaa, 0xbb],
            ids: vec!["A".to_string(), "B".to_string()],
        };
        let b = info.serialize();
        let h = hex(&b);
        // 对象头 03 + Name（"TunnelTransports" 16 字节 → header -17）+ Data（span：长度 2 + 字节）+ Ids（数量 2 + 两个串）
        assert!(h.starts_with("03"), "{h}");
        assert!(h.contains("efffffff10000000"), "Name 串头应是 -17/utf16 16：{h}");
        assert!(h.ends_with("02000000feffffff0100000041feffffff0100000042"), "{h}");
        assert!(h.contains("02000000aabb"), "Data 应是 span(2)+aabb：{h}");
        assert_eq!(SyncInfo::deserialize(&b).unwrap().unwrap(), info);
        // 老版本只有 2 个成员（没有 Ids）
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some("x"));
        w.span(&[]);
        let old = SyncInfo::deserialize(&w.into_vec()).unwrap().unwrap();
        assert_eq!(old.name, "x");
        assert!(old.ids.is_empty());
        // null / 截断
        assert!(SyncInfo::deserialize(&[0xff]).unwrap().is_none());
        assert!(SyncInfo::deserialize(&b[..b.len() - 2]).is_err());
    }
}
