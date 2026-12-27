//! 对应 C# `linker.messenger.firewall`（`FirewallMessengerIds` 3301~3308）与
//! `linker.messenger.serializer.memorypack/FirewallSerializer.cs` 的 DTO（线格式对齐）。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 3301 / 3302 | `Get` / `GetForward` | 3301 收 `FirewallSearchInfo` → 回 `FirewallListInfo`；3302 收 `FirewallSearchForwardInfo` → `SendReply 3301`（载荷 = `serialize(Data)`）→ OK 回数据；**找不到目标 → 回 `new FirewallListInfo()`（State=Disabled、List 空）** |
//! | 3303 / 3304 | `Add` / `AddForward` | 3303 收 `FirewallRuleInfo`（不回包）；3304 收 `FirewallAddForwardInfo` → `SendOnly 3303`（载荷 = `Data`） |
//! | 3305 / 3306 | `Remove` / `RemoveForward` | 3305 收 `string(Id)`；3306 收 `FirewallRemoveForwardInfo` → `SendOnly 3305`（载荷 = `string(Id)`） |
//! | 3307 / 3308 | `State` / `StateForward` | 3307 收 `LinkerFirewallState`（i32）；3308 收 `FirewallStateForwardInfo` → `SendOnly 3307`（载荷 = `i32(State)`） |
//!
//! 枚举线宽（`artifacts/enumprobe` 跑真 MemoryPack 1.21.3 实测）：
//! `LinkerFirewallProtocolType : byte` = 1 字节；`LinkerFirewallAction` / `LinkerFirewallState`（int）= 4 字节。

use crate::memorypack::{MpReader, MpWriter};

pub const FIREWALL_GET: u16 = 3301;
pub const FIREWALL_GET_FORWARD: u16 = 3302;
pub const FIREWALL_ADD: u16 = 3303;
pub const FIREWALL_ADD_FORWARD: u16 = 3304;
pub const FIREWALL_REMOVE: u16 = 3305;
pub const FIREWALL_REMOVE_FORWARD: u16 = 3306;
pub const FIREWALL_STATE: u16 = 3307;
pub const FIREWALL_STATE_FORWARD: u16 = 3308;
pub const FIREWALL_MAX: u16 = 3399;

/// `LinkerFirewallProtocolType : byte`（`[Flags]`）
pub const FIREWALL_PROTOCOL_NONE: u8 = 0;
pub const FIREWALL_PROTOCOL_TCP: u8 = 1;
pub const FIREWALL_PROTOCOL_UDP: u8 = 2;
pub const FIREWALL_PROTOCOL_ALL: u8 = FIREWALL_PROTOCOL_TCP | FIREWALL_PROTOCOL_UDP;

/// `LinkerFirewallAction`（int）
pub const FIREWALL_ACTION_ALLOW: i32 = 1;
pub const FIREWALL_ACTION_DENY: i32 = 2;
pub const FIREWALL_ACTION_ALL: i32 = FIREWALL_ACTION_ALLOW | FIREWALL_ACTION_DENY;

/// `LinkerFirewallState`（int）
pub const FIREWALL_STATE_ENABLED: i32 = 0;
pub const FIREWALL_STATE_DISABLED: i32 = 1;

/// 对应 C# `FirewallRuleInfo`（11 个上线成员；C# 的 `Checked` 不在 formatter 里）。
/// 第 156 步：加 `serde` 派生（子系统配置落盘，`firewall_rules`）。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FirewallRuleInfo {
    pub id: String,
    pub src_id: String,
    pub src_name: String,
    pub group_id: String,
    pub dst_cidr: String,
    pub dst_port: String,
    /// `LinkerFirewallProtocolType`（byte）
    pub protocol: u8,
    /// `LinkerFirewallAction`（int）
    pub action: i32,
    pub disabled: bool,
    pub order_by: i32,
    pub remark: String,
}

impl Default for FirewallRuleInfo {
    fn default() -> Self {
        // C# `LinkerFirewallRuleInfo` 默认：`SrcId=""`、`DstCIDR="0.0.0.0/0"`、`DstPort="0"`
        Self {
            id: String::new(),
            src_id: String::new(),
            src_name: String::new(),
            group_id: String::new(),
            dst_cidr: "0.0.0.0/0".to_string(),
            dst_port: "0".to_string(),
            protocol: FIREWALL_PROTOCOL_NONE,
            action: 0,
            disabled: false,
            order_by: 0,
            remark: String::new(),
        }
    }
}

impl FirewallRuleInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(11));
        w.string(Some(&self.id));
        w.string(Some(&self.src_id));
        w.string(Some(&self.src_name));
        w.string(Some(&self.group_id));
        w.string(Some(&self.dst_cidr));
        w.string(Some(&self.dst_port));
        w.u8(self.protocol);
        w.i32(self.action);
        w.boolean(self.disabled);
        w.i32(self.order_by);
        w.string(Some(&self.remark));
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
        Ok(Some(Self {
            id: r.string()?.unwrap_or_default(),
            src_id: r.string()?.unwrap_or_default(),
            src_name: r.string()?.unwrap_or_default(),
            group_id: r.string()?.unwrap_or_default(),
            dst_cidr: r.string()?.unwrap_or_default(),
            dst_port: r.string()?.unwrap_or_default(),
            protocol: r.u8()?,
            action: r.i32()?,
            disabled: r.boolean()?,
            order_by: r.i32()?,
            remark: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `FirewallSearchInfo`（5 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallSearchInfo {
    pub group_id: String,
    pub str_: String,
    /// `int`（0/1）
    pub disabled: i32,
    pub protocol: u8,
    pub action: i32,
}

impl FirewallSearchInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(5));
        w.string(Some(&self.group_id));
        w.string(Some(&self.str_));
        w.i32(self.disabled);
        w.u8(self.protocol);
        w.i32(self.action);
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
        Ok(Some(Self {
            group_id: r.string()?.unwrap_or_default(),
            str_: r.string()?.unwrap_or_default(),
            disabled: r.i32()?,
            protocol: r.u8()?,
            action: r.i32()?,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `FirewallSearchForwardInfo`（2 成员：`MachineId` / `Data`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallSearchForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<FirewallSearchInfo>>,
}

impl FirewallSearchForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => d.serialize_into(&mut w),
            None => {
                w.object_header(None);
            }
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let machine_id = r.string()?.unwrap_or_default();
        let data = FirewallSearchInfo::deserialize_from(&mut r)?.map(Box::new);
        Ok(Some(Self { machine_id, data }))
    }
}

/// 对应 C# `FirewallListInfo`（2 成员：`State` / `List`）。默认 = 新对象（State=Disabled、空表）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallListInfo {
    pub state: i32,
    pub list: Vec<FirewallRuleInfo>,
}

impl Default for FirewallListInfo {
    fn default() -> Self {
        Self {
            state: FIREWALL_STATE_DISABLED,
            list: Vec::new(),
        }
    }
}

impl FirewallListInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.i32(self.state);
        w.collection_header(Some(self.list.len()));
        for r in &self.list {
            r.serialize_into(w);
        }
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
        let state = r.i32()?;
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                if let Some(i) = FirewallRuleInfo::deserialize_from(r)? {
                    list.push(i);
                }
            }
        }
        Ok(Some(Self { state, list }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `FirewallAddForwardInfo`（2 成员：`MachineId` / `Data`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallAddForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<FirewallRuleInfo>>,
}

impl FirewallAddForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => d.serialize_into(&mut w),
            None => {
                w.object_header(None);
            }
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let machine_id = r.string()?.unwrap_or_default();
        let data = FirewallRuleInfo::deserialize_from(&mut r)?.map(Box::new);
        Ok(Some(Self { machine_id, data }))
    }
}

/// 对应 C# `FirewallRemoveForwardInfo`（2 成员：`MachineId` / `Id`（**string**））。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallRemoveForwardInfo {
    pub machine_id: String,
    pub id: String,
}

impl FirewallRemoveForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.id));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            id: r.string()?.unwrap_or_default(),
        }))
    }
}

/// 对应 C# `FirewallStateForwardInfo`（2 成员：`MachineId` / `State`（i32））。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallStateForwardInfo {
    pub machine_id: String,
    pub state: i32,
}

impl FirewallStateForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.i32(self.state);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            state: r.i32()?,
        }))
    }
}

/// 对应 C# `FirewallCheckInfo`（2 成员：`Ids`（`List<string>`）/ `IsChecked`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallCheckInfo {
    pub ids: Vec<String>,
    pub is_checked: bool,
}

impl FirewallCheckInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.collection_header(Some(self.ids.len()));
        for i in &self.ids {
            w.string(Some(i));
        }
        w.boolean(self.is_checked);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        let mut ids = Vec::new();
        if let Some(n) = r.collection_header()? {
            ids.reserve(n);
            for _ in 0..n {
                ids.push(r.string()?.unwrap_or_default());
            }
        }
        Ok(Some(Self {
            ids,
            is_checked: r.boolean()?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_dtos_roundtrip_and_layout() {
        let rule = FirewallRuleInfo {
            id: "r1".into(),
            src_id: "m1".into(),
            src_name: "pc".into(),
            group_id: "g".into(),
            dst_cidr: "192.168.1.0/24".into(),
            dst_port: "80".into(),
            protocol: FIREWALL_PROTOCOL_TCP,
            action: FIREWALL_ACTION_DENY,
            disabled: false,
            order_by: 3,
            remark: "x".into(),
        };
        let raw = rule.serialize();
        assert_eq!(raw[0], 11);
        // id "r1"：header=-(2+1)=-3 → fdffffff、utf16 长度 2
        assert_eq!(&raw[1..5], &[0xfd, 0xff, 0xff, 0xff]);
        assert_eq!(FirewallRuleInfo::deserialize(&raw).unwrap().unwrap(), rule);

        let list = FirewallListInfo {
            state: FIREWALL_STATE_ENABLED,
            list: vec![rule.clone()],
        };
        let raw = list.serialize();
        assert_eq!(raw[0], 2);
        assert_eq!(&raw[1..5], &0i32.to_le_bytes());
        assert_eq!(&raw[5..9], &1i32.to_le_bytes()); // collection header = 1
        assert_eq!(FirewallListInfo::deserialize(&raw).unwrap().unwrap(), list);

        // 默认 new FirewallListInfo()：State=Disabled(1) + 空表
        let d = FirewallListInfo::default();
        assert_eq!(
            d.serialize(),
            vec![2, 1, 0, 0, 0, 0, 0, 0, 0]
        );

        let s = FirewallSearchInfo {
            group_id: "g".into(),
            str_: "80".into(),
            disabled: -1,
            protocol: FIREWALL_PROTOCOL_ALL,
            action: FIREWALL_ACTION_ALL,
        };
        assert_eq!(FirewallSearchInfo::deserialize(&s.serialize()).unwrap().unwrap(), s);

        let sf = FirewallSearchForwardInfo {
            machine_id: "m2".into(),
            data: Some(Box::new(s)),
        };
        assert_eq!(sf.serialize()[0], 2);
        assert_eq!(
            FirewallSearchForwardInfo::deserialize(&sf.serialize()).unwrap().unwrap(),
            sf
        );

        let af = FirewallAddForwardInfo {
            machine_id: "m2".into(),
            data: Some(Box::new(rule)),
        };
        assert_eq!(
            FirewallAddForwardInfo::deserialize(&af.serialize()).unwrap().unwrap(),
            af
        );

        let rf = FirewallRemoveForwardInfo {
            machine_id: "m2".into(),
            id: "r1".into(),
        };
        assert_eq!(
            FirewallRemoveForwardInfo::deserialize(&rf.serialize()).unwrap().unwrap(),
            rf
        );

        let st = FirewallStateForwardInfo {
            machine_id: "m2".into(),
            state: FIREWALL_STATE_ENABLED,
        };
        let raw = st.serialize();
        assert_eq!(&raw[raw.len() - 4..], &0i32.to_le_bytes());
        assert_eq!(
            FirewallStateForwardInfo::deserialize(&raw).unwrap().unwrap(),
            st
        );

        let ck = FirewallCheckInfo {
            ids: vec!["a".into(), "b".into()],
            is_checked: true,
        };
        assert_eq!(FirewallCheckInfo::deserialize(&ck.serialize()).unwrap().unwrap(), ck);
    }
}
