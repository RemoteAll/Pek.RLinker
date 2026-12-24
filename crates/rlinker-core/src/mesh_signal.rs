//! 对应 C# `linker.messenger.mesh`（`MeshMessengerIds` 3107 `Nodes` / 3108 `NodesForward`）。
//!
//! - `Nodes`(3107)：对端问「你的 mesh 节点历史」→ 应答 `serialize(meshStore.MeshHistory.History)` = `List<string>`；
//! - `NodesForward`(3108)：载荷 = `string(目标机 ID)` → 服务端 `SendReply 3107`（**空载荷**）→
//!   对端回数据后**原样**回给请求方（C# 只在 `Code == OK && Data.Length > 0` 时回）。

use crate::memorypack::{MpReader, MpWriter};

/// C# `MeshMessengerIds`。
pub const MESH_START: u16 = 3100;
pub const MESH_NODES: u16 = 3107;
pub const MESH_NODES_FORWARD: u16 = 3108;
pub const MESH_NONE: u16 = 3199;

/// `List<string>`（`3107 Nodes` 的应答）。
pub fn mesh_nodes_payload(ids: &[String]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(ids.len()));
    for id in ids {
        w.string(Some(id));
    }
    w.into_vec()
}

/// 解析 `List<string>`（`3107 Nodes` 的应答 / `3108` 转回来的数据）。
pub fn parse_mesh_nodes_payload(data: &[u8]) -> Result<Vec<String>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            out.push(r.string()?.unwrap_or_default());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_nodes_payload_roundtrip() {
        let ids = vec!["A".to_string(), "B".to_string()];
        let b = mesh_nodes_payload(&ids);
        // 数量 2 + 两个串（-2/1/"A"、-2/1/"B"）
        assert_eq!(
            b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
            "02000000feffffff0100000041feffffff0100000042"
        );
        assert_eq!(parse_mesh_nodes_payload(&b).unwrap(), ids);
        // 空列表
        assert_eq!(mesh_nodes_payload(&[]), vec![0, 0, 0, 0]);
        assert!(parse_mesh_nodes_payload(&mesh_nodes_payload(&[])).unwrap().is_empty());
        // 截断 → 报错
        assert!(parse_mesh_nodes_payload(&b[..b.len() - 1]).is_err());
    }
}
