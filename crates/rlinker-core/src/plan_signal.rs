//! 对应 C# `linker.messenger.plan`（`PlanMessengerIds` 3201~3206）与 `PlanSerializer.cs` 的 4 个 DTO。
//!
//! | id | 名字 | 载荷 |
//! |---|---|---|
//! | 3205 / 3206 | `Get` / `GetForward` | `PlanGetInfo`(2：MachineId/Category) → 应答 `List<PlanInfo>` |
//! | 3201 / 3202 | `Add` / `AddForward` | `PlanAddInfo`(2：MachineId/Plan) → 应答 `[1]` |
//! | 3203 / 3204 | `Remove` / `RemoveForward` | `PlanRemoveInfo`(2：MachineId/PlanId) → 应答 `[1]` |
//!
//! 服务端三个 Forward 都是「按 `MachineId` 找同组目标 → `SendReply` 对端同 id-1 的直连消息（**原样载荷**）→
//! `Code == OK` 时把对端数据原样回给请求方」。

use crate::memorypack::{MpReader, MpWriter};

/// C# `PlanMessengerIds`。
pub const PLAN_MIN: u16 = 3200;
pub const PLAN_ADD: u16 = 3201;
pub const PLAN_ADD_FORWARD: u16 = 3202;
pub const PLAN_REMOVE: u16 = 3203;
pub const PLAN_REMOVE_FORWARD: u16 = 3204;
pub const PLAN_GET: u16 = 3205;
pub const PLAN_GET_FORWARD: u16 = 3206;
pub const PLAN_MAX: u16 = 3299;

/// C# `PlanMethod`（`[Flags] enum : byte`）。
pub const PLAN_METHOD_NONE: u8 = 0;
pub const PLAN_METHOD_SETUP: u8 = 1;
pub const PLAN_METHOD_AT: u8 = 2;
pub const PLAN_METHOD_TIMER: u8 = 4;
pub const PLAN_METHOD_CRON: u8 = 8;
pub const PLAN_METHOD_TRIGGER: u8 = 16;

/// 对应 C# `linker.messenger.plan.PlanInfo`（`PlanInfoFormatter`，9 成员）。
/// 第 156 步：加 `serde` 派生（子系统配置落盘，`plans`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PlanInfo {
    pub id: i32,
    pub category: String,
    pub key: String,
    pub handle: String,
    pub value: String,
    pub disabled: bool,
    pub trigger_handle: String,
    /// C# `PlanMethod`（byte 位标志）
    pub method: u8,
    pub rule: String,
}

impl PlanInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(9));
        w.i32(self.id);
        w.string(Some(&self.category));
        w.string(Some(&self.key));
        w.string(Some(&self.handle));
        w.string(Some(&self.value));
        w.boolean(self.disabled);
        w.string(Some(&self.trigger_handle));
        w.u8(self.method);
        w.string(Some(&self.rule));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.serialize_into(&mut w);
        w.into_vec()
    }

    pub fn deserialize_from(r: &mut MpReader) -> Result<Option<Self>, String> {
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: r.i32()?,
            category: r.string()?.unwrap_or_default(),
            key: r.string()?.unwrap_or_default(),
            handle: r.string()?.unwrap_or_default(),
            value: r.string()?.unwrap_or_default(),
            disabled: r.boolean()?,
            trigger_handle: r.string()?.unwrap_or_default(),
            method: r.u8()?,
            rule: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<PlanInfo>`（`3205 Get` 的应答）。
pub fn plan_list_payload(items: &[PlanInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<PlanInfo>`。
pub fn parse_plan_list(data: &[u8]) -> Result<Vec<PlanInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = PlanInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

/// 对应 C# `PlanGetInfo`（`PlanGetInfoFormatter`，2 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanGetInfo {
    pub machine_id: String,
    pub category: String,
}

impl PlanGetInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.category));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            category: r.string()?.unwrap_or_default(),
        }))
    }
}

/// 对应 C# `PlanAddInfo`（`PlanAddInfoFormatter`，2 成员：`MachineId` + 内联的 `Plan`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanAddInfo {
    pub machine_id: String,
    pub plan: Option<Box<PlanInfo>>,
}

impl PlanAddInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.plan {
            Some(p) => p.serialize_into(&mut w),
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let plan = PlanInfo::deserialize_from(&mut r)?.map(Box::new);
        Ok(Some(Self { machine_id, plan }))
    }
}

/// 对应 C# `PlanRemoveInfo`（`PlanRemoveInfoFormatter`，2 成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanRemoveInfo {
    pub machine_id: String,
    pub plan_id: i32,
}

impl PlanRemoveInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.i32(self.plan_id);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            plan_id: r.i32()?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn plan_dtos_roundtrip_and_layout() {
        let p = PlanInfo {
            id: 7,
            category: "c".to_string(),
            key: "k".to_string(),
            handle: "h".to_string(),
            value: "v".to_string(),
            disabled: true,
            trigger_handle: "t".to_string(),
            method: PLAN_METHOD_TIMER | PLAN_METHOD_CRON,
            rule: "r".to_string(),
        };
        let b = p.serialize();
        // 头 09 + Id(4 字节) + "c"（-2/1/63）…
        assert!(hex(&b).starts_with("0907000000feffffff0100000063"), "{}", hex(&b));
        assert!(hex(&b).ends_with("0cfeffffff0100000072"), "Method=12 + Rule 尾：{}", hex(&b));
        assert_eq!(PlanInfo::deserialize(&b).unwrap().unwrap(), p);

        let list = plan_list_payload(&[p.clone(), PlanInfo::default()]);
        assert!(list.starts_with(&[2, 0, 0, 0]), "数量 2");
        assert_eq!(parse_plan_list(&list).unwrap(), vec![p.clone(), PlanInfo::default()]);

        let g = PlanGetInfo {
            machine_id: "A".to_string(),
            category: "c".to_string(),
        };
        assert_eq!(hex(&g.serialize()), "02feffffff0100000041feffffff0100000063");
        assert_eq!(PlanGetInfo::deserialize(&g.serialize()).unwrap().unwrap(), g);

        let a = PlanAddInfo {
            machine_id: "A".to_string(),
            plan: Some(Box::new(p.clone())),
        };
        let b = a.serialize();
        assert!(hex(&b).starts_with("02feffffff01000000410907000000"));
        assert_eq!(PlanAddInfo::deserialize(&b).unwrap().unwrap(), a);
        // 没有 Plan（null 对象头 0xff）
        let a2 = PlanAddInfo {
            machine_id: "A".to_string(),
            plan: None,
        };
        assert_eq!(hex(&a2.serialize()), "02feffffff0100000041ff");
        assert_eq!(PlanAddInfo::deserialize(&a2.serialize()).unwrap().unwrap(), a2);

        let r = PlanRemoveInfo {
            machine_id: "A".to_string(),
            plan_id: 7,
        };
        assert_eq!(hex(&r.serialize()), "02feffffff010000004107000000");
        assert_eq!(PlanRemoveInfo::deserialize(&r.serialize()).unwrap().unwrap(), r);
    }
}
