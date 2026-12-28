//! 对应 C# `linker.messenger.mesh`（`MeshMessengerIds` 3107 `Nodes` / 3108 `NodesForward`）。
//!
//! - `Nodes`(3107)：对端问「你的 mesh 节点历史」→ 应答 `serialize(meshStore.MeshHistory.History)` = `List<string>`；
//! - `NodesForward`(3108)：载荷 = `string(目标机 ID)` → 服务端 `SendReply 3107`（**空载荷**）→
//!   对端回数据后**原样**回给请求方（C# 只在 `Code == OK && Data.Length > 0` 时回）。
//!
//! 第 163 步补 `/api/mesh/*` 的 DTO 与排序（`MeshApiController` + `MeshNodeTransfer`）：
//! `MeshNodeInfo` / `MeshConnectInfo` / `mesh_nodes_order` / `mesh_connect_configures`。

use crate::memorypack::{MpReader, MpWriter};
use serde_json::Value;

/// C# `linker.messenger.mesh.MeshNodeInfo`（`MeshNodeTransfer.cs:63`，`/api/mesh/nodes` 的列表项）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshNodeInfo {
    pub node_id: String,
    pub node_name: String,
    pub enabled: bool,
    pub bandwidth: i32,
}

/// C# `System.Text.Json` 下的 `MeshNodeInfo`（PascalCase）。
pub fn mesh_node_info_json(n: &MeshNodeInfo) -> Value {
    serde_json::json!({
        "NodeId": n.node_id,
        "NodeName": n.node_name,
        "Enabled": n.enabled,
        "Bandwidth": n.bandwidth,
    })
}

/// 抄 C# `MeshNodeTransfer.GetNodes` 的两句排序：
/// `.OrderByDescending(c => c.Enabled).OrderByDescending(c => c.Bandwidth == 0 ? int.MaxValue : c.Bandwidth)`
/// —— LINQ 链式 `OrderByDescending` 后者为**主序**（前者变次序），且两者都是稳定排序；
/// 再 `Where(NodeId == nodeId).Concat(Where(NodeId != nodeId))`。
pub fn mesh_nodes_order(list: Vec<MeshNodeInfo>, prefer_node_id: &str) -> Vec<MeshNodeInfo> {
    let mut v = list;
    v.sort_by(|a, b| {
        let ka = if a.bandwidth == 0 { i32::MAX } else { a.bandwidth };
        let kb = if b.bandwidth == 0 { i32::MAX } else { b.bandwidth };
        kb.cmp(&ka).then(b.enabled.cmp(&a.enabled))
    });
    if prefer_node_id.is_empty() {
        return v;
    }
    let (hit, rest): (Vec<MeshNodeInfo>, Vec<MeshNodeInfo>) = v
        .into_iter()
        .partition(|n| n.node_id == prefer_node_id);
    hit.into_iter().chain(rest).collect()
}

/// C# `linker.messenger.mesh\MeshInfo`（`transport\TransportMesh.cs:206`）——
/// `TunnelTransportInfo.Configure["mesh"]` 的 JSON（`NodeId` / `Key` / `TId`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshInfo {
    pub node_id: String,
    pub key: String,
    pub t_id: String,
}

impl MeshInfo {
    /// C# `new MeshInfo{…}.ToJson()`（`System.Text.Json` 默认：PascalCase、属性声明序 `NodeId/Key/TId`）。
    pub fn to_json(&self) -> String {
        format!(
            "{{\"NodeId\":\"{}\",\"Key\":\"{}\",\"TId\":\"{}\"}}",
            crate::net_info::escape_json(&self.node_id),
            crate::net_info::escape_json(&self.key),
            crate::net_info::escape_json(&self.t_id)
        )
    }

    /// C# `json.DeJson<MeshInfo>()`。
    pub fn from_json(s: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(s).ok()?;
        let gs = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        Some(Self {
            node_id: gs("NodeId"),
            key: gs("Key"),
            t_id: gs("TId"),
        })
    }
}

/// C# `linker.messenger.mesh.MeshConnectInfo`（`MeshApiController.cs:42`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshConnectInfo {
    pub to_machine_id: String,
    pub transaction_id: String,
    pub node_id: String,
}

impl MeshConnectInfo {
    /// C# `param.Content.DeJson<MeshConnectInfo>()`（PascalCase）。
    pub fn from_json(v: &Value) -> Self {
        let gs = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        Self {
            to_machine_id: gs("ToMachineId"),
            transaction_id: gs("TransactionId"),
            node_id: gs("NodeId"),
        }
    }

    /// 抄 C# `MeshApiController.Connect` 的两句 configure：
    /// `info.Configures["flag"] = "mesh"`；`info.Configures["mesh"] = new MeshInfo{ NodeId }.ToJson()`
    /// （`MeshInfo` 的 `Key` / `TId` 默认空串 → `{"NodeId":"x","Key":"","TId":""}`）。
    pub fn configures(&self) -> Vec<(String, String)> {
        vec![
            ("flag".to_string(), "mesh".to_string()),
            (
                "mesh".to_string(),
                MeshInfo {
                    node_id: self.node_id.clone(),
                    ..Default::default()
                }
                .to_json(),
            ),
        ]
    }

    /// C# `MeshInfo`（`TransportMesh.cs:206`）的 `Key` 字段值：
    /// `$"{Local.MachineId}@{Remote.MachineId}@{TransactionId}"`（`TransportMesh.ConnectAsync`）。
    pub fn mesh_key(&self, local_machine_id: &str) -> String {
        format!(
            "{}@{}@{}",
            local_machine_id, self.to_machine_id, self.transaction_id
        )
    }
}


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

    /// 第 163 步：`mesh_nodes_order` 抄 C# 两句 `OrderByDescending`（后者主序、带宽 0 → int.MaxValue）+ 优先项前置。
    #[test]
    fn mesh_nodes_order_matches_csharp_linq() {
        let mk = |id: &str, enabled: bool, bw: i32| MeshNodeInfo {
            node_id: id.to_string(),
            node_name: format!("n-{id}"),
            enabled,
            bandwidth: bw,
        };
        let list = vec![
            mk("a", false, 0),
            mk("b", false, 10),
            mk("c", true, 5),
            mk("d", true, 0),
        ];
        let out = mesh_nodes_order(list.clone(), "");
        let ids: Vec<&str> = out.iter().map(|n| n.node_id.as_str()).collect();
        // 主序 = 带宽键降序（0 → i32::MAX → 最前）；同键（a 与 d 都是 0）次序 = Enabled 降序
        assert_eq!(ids, vec!["d", "a", "b", "c"]);
        // 优先项前置
        let out2 = mesh_nodes_order(list, "c");
        let ids2: Vec<&str> = out2.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(ids2, vec!["c", "d", "a", "b"]);
        // 空白优先项 = 不变
        assert_eq!(
            mesh_nodes_order(vec![mk("x", true, 1)], "")
                .iter()
                .map(|n| n.node_id.as_str())
                .collect::<Vec<_>>(),
            vec!["x"]
        );
    }

    /// 第 163 步：`MeshConnectInfo` 的 JSON 字段名（PascalCase）与 configure 组装。
    #[test]
    fn mesh_connect_info_matches_csharp_controller() {
        let v: Value = serde_json::from_str(
            r#"{"ToMachineId":"m1","TransactionId":"t1","NodeId":"n1","Configures":{}}"#,
        )
        .unwrap();
        let info = MeshConnectInfo::from_json(&v);
        assert_eq!(info.to_machine_id, "m1");
        assert_eq!(info.transaction_id, "t1");
        assert_eq!(info.node_id, "n1");
        let c = info.configures();
        assert_eq!(c[0], ("flag".to_string(), "mesh".to_string()));
        assert_eq!(
            c[1],
            (
                "mesh".to_string(),
                r#"{"NodeId":"n1","Key":"","TId":""}"#.to_string()
            )
        );
        assert_eq!(info.mesh_key("me"), "me@m1@t1");
    }

    /// 第 164 步：`MeshInfo`（C# `TransportMesh.cs:206`）的 JSON 形态与往返。
    #[test]
    fn mesh_info_json_matches_csharp_serializer() {
        let m = MeshInfo {
            node_id: "n1".to_string(),
            key: "A@B@t1".to_string(),
            t_id: "t1".to_string(),
        };
        assert_eq!(
            m.to_json(),
            r#"{"NodeId":"n1","Key":"A@B@t1","TId":"t1"}"#
        );
        assert_eq!(MeshInfo::from_json(&m.to_json()).unwrap(), m);
        // 默认值给空串（C# `string NodeId = string.Empty`）
        let d = MeshInfo::default();
        assert_eq!(d.to_json(), r#"{"NodeId":"","Key":"","TId":""}"#);
        // 坏 JSON → None
        assert!(MeshInfo::from_json("not-json").is_none());
    }
}
