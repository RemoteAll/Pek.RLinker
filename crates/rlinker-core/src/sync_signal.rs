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

/// C# 已注册的 `ISync` 名字（`SyncTreansfer.GetNames()` 会把它们全部列出来）：
/// `ActionStatic`（`ActionSync`）/`Firewall`（`FirewallSync`）/`RelayDefault`（`RelaySyncDefault`）/
/// `SignInServer`/`SignInSuperKey`/`SignInUserId`/`GroupSecretKey`（`SignInSync*.cs`）/
/// `UpdaterSecretKey`（`UpdaterConfigSyncSecretKey`）/`TunnelTransports`（`TunnelSyncTransports`）。
pub const SYNC_NAMES: [&str; 9] = [
    "ActionStatic",
    "Firewall",
    "RelayDefault",
    "SignInServer",
    "SignInSuperKey",
    "SignInUserId",
    "GroupSecretKey",
    "UpdaterSecretKey",
    "TunnelTransports",
];

/// MemoryPack `string`（`ActionStatic` / `SignInUserId` / `GroupSecretKey` 的载荷）。
pub fn string_payload(s: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(s));
    w.into_vec()
}

pub fn parse_string_payload(data: &[u8]) -> Result<String, String> {
    let mut r = MpReader::new(data);
    Ok(r.string()?.unwrap_or_default())
}

/// MemoryPack `ValueTuple<string, string>`（`SignInServer` 的载荷：`Host` / `Host1`）。
/// MemoryPack 的 ValueTuple 没有对象头，直接写两个成员。
pub fn pair_string_payload(a: &str, b: &str) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.string(Some(a));
    w.string(Some(b));
    w.into_vec()
}

pub fn parse_pair_string_payload(data: &[u8]) -> Result<(String, String), String> {
    let mut r = MpReader::new(data);
    Ok((
        r.string()?.unwrap_or_default(),
        r.string()?.unwrap_or_default(),
    ))
}

/// C# `UpdaterSyncInfo`（1 成员：`Sync2Server`）——`UpdaterSecretKey` 的载荷。
pub fn updater_sync_info_payload(sync2_server: bool) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.object_header(Some(1));
    w.boolean(sync2_server);
    w.into_vec()
}

pub fn parse_updater_sync_info_payload(data: &[u8]) -> Result<bool, String> {
    let mut r = MpReader::new(data);
    if r.object_header()?.is_none() {
        return Ok(false);
    }
    r.boolean()
}

/// C# `List<FirewallRuleInfo>`（`FirewallSync` 的载荷：只含 `Checked == true` 的规则）。
pub fn firewall_rules_payload(
    rules: &[crate::firewall_signal::FirewallRuleInfo],
) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(rules.len()));
    for r in rules {
        r.serialize_into(&mut w);
    }
    w.into_vec()
}

pub fn parse_firewall_rules_payload(
    data: &[u8],
) -> Result<Vec<crate::firewall_signal::FirewallRuleInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            match crate::firewall_signal::FirewallRuleInfo::deserialize_from(&mut r)? {
                Some(v) => out.push(v),
                None => return Err("防火墙规则元素为 null".to_string()),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// 第 177 步：新增的 `ISync` 载荷（string / ValueTuple / UpdaterSyncInfo / List<FirewallRuleInfo>）。
    #[test]
    fn sync_payloads_roundtrip() {
        // string：空串是 i32(0)
        assert_eq!(hex(&string_payload("")), "00000000");
        let s = "snltty-action";
        assert_eq!(parse_string_payload(&string_payload(s)).unwrap(), s);
        // ValueTuple<string,string>
        let p = pair_string_payload("h1", "h2");
        assert_eq!(
            parse_pair_string_payload(&p).unwrap(),
            ("h1".to_string(), "h2".to_string())
        );
        assert_eq!(parse_pair_string_payload(&pair_string_payload("", "")).unwrap(), (String::new(), String::new()));
        // UpdaterSyncInfo{Sync2Server}
        let b = updater_sync_info_payload(true);
        assert_eq!(hex(&b), "0101");
        assert!(parse_updater_sync_info_payload(&b).unwrap());
        assert!(!parse_updater_sync_info_payload(&updater_sync_info_payload(false)).unwrap());
        // List<FirewallRuleInfo>
        let rule = crate::firewall_signal::FirewallRuleInfo {
            id: "id1".to_string(),
            src_id: "*".to_string(),
            dst_cidr: "10.0.0.0/24".to_string(),
            dst_port: "80".to_string(),
            protocol: 1,
            action: 2,
            order_by: 3,
            remark: "r".to_string(),
            ..Default::default()
        };
        let lp = firewall_rules_payload(&[rule.clone()]);
        let back = parse_firewall_rules_payload(&lp).unwrap();
        assert_eq!(back, vec![rule]);
        assert!(parse_firewall_rules_payload(&firewall_rules_payload(&[])).unwrap().is_empty());
        // 名字表：C# 共 9 个 ISync
        assert_eq!(SYNC_NAMES.len(), 9);
        assert!(SYNC_NAMES.contains(&"TunnelTransports") && SYNC_NAMES.contains(&"GroupSecretKey"));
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
