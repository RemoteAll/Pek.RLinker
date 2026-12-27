//! 对应 C# `linker.messenger.wakeup`（`WakeupMessengerIds` 3401~3412）与 `WakeupSerializer.cs` 的 7 个 DTO。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 3401 / 3402 | `Get` / `GetForward` | 3401 收 `WakeupSearchInfo` → 回 `List<WakeupInfo>`；3402 收 `WakeupSearchForwardInfo`（服务端取出 `Data` 转给对端 3401） |
//! | 3403 / 3404 | `Add` / `AddForward` | 3403 收 `WakeupInfo`（不回包）；3404 收 `WakeupAddForwardInfo`（服务端取 `Data` `SendOnly` 3403） |
//! | 3405 / 3406 | `Remove` / `RemoveForward` | 3405 收 `string(id)`；3406 收 `WakeupRemoveForwardInfo`（服务端取 `Id` `SendOnly` 3405） |
//! | 3407 / 3408 | `Send` / `SendForward` | 3407 收 `WakeupSendInfo`；3408 收 `WakeupSendForwardInfo`（服务端取 `Data` `SendOnly` 3407） |
//! | 3409 / 3410 | `Coms` / `ComsForward` | 3409 回 `List<string>`（串口名）；3410 载荷 `string(目标)` → `SendReply 3409`（空载荷） |
//! | 3411 / 3412 | `Hids` / `HidsForward` | 同上（HID 设备 ID） |

use crate::memorypack::{MpReader, MpWriter};

/// C# `WakeupMessengerIds`。
pub const WAKEUP_START: u16 = 3400;
pub const WAKEUP_GET: u16 = 3401;
pub const WAKEUP_GET_FORWARD: u16 = 3402;
pub const WAKEUP_ADD: u16 = 3403;
pub const WAKEUP_ADD_FORWARD: u16 = 3404;
pub const WAKEUP_REMOVE: u16 = 3405;
pub const WAKEUP_REMOVE_FORWARD: u16 = 3406;
pub const WAKEUP_SEND: u16 = 3407;
pub const WAKEUP_SEND_FORWARD: u16 = 3408;
pub const WAKEUP_COMS: u16 = 3409;
pub const WAKEUP_COMS_FORWARD: u16 = 3410;
pub const WAKEUP_HIDS: u16 = 3411;
pub const WAKEUP_HIDS_FORWARD: u16 = 3412;
pub const WAKEUP_END: u16 = 3499;

/// C# `WakeupType`（byte）：Wol=1 / Com=2 / Hid=4。
pub const WAKEUP_TYPE_WOL: u8 = 1;
pub const WAKEUP_TYPE_COM: u8 = 2;
pub const WAKEUP_TYPE_HID: u8 = 4;

/// 对应 C# `WakeupInfo`（7 成员）。
/// 第 156 步：加 `serde` 派生（子系统配置落盘，`wakeups`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WakeupInfo {
    pub id: String,
    /// C# `WakeupType`（byte）
    pub kind: u8,
    pub name: String,
    pub value: String,
    pub content: String,
    pub remark: String,
    pub running: bool,
}

impl WakeupInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(7));
        w.string(Some(&self.id));
        w.u8(self.kind);
        w.string(Some(&self.name));
        w.string(Some(&self.value));
        w.string(Some(&self.content));
        w.string(Some(&self.remark));
        w.boolean(self.running);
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
            id: r.string()?.unwrap_or_default(),
            kind: r.u8()?,
            name: r.string()?.unwrap_or_default(),
            value: r.string()?.unwrap_or_default(),
            content: r.string()?.unwrap_or_default(),
            remark: r.string()?.unwrap_or_default(),
            running: r.boolean()?,
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<WakeupInfo>`（`3401 Get` 的应答；找不到目标时服务端回空列表）。
pub fn wakeup_list_payload(items: &[WakeupInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<WakeupInfo>`。
pub fn parse_wakeup_list(data: &[u8]) -> Result<Vec<WakeupInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = WakeupInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

/// 对应 C# `WakeupSearchInfo`（2 成员：Type / Str）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupSearchInfo {
    pub kind: u8,
    pub str_: String,
}

impl WakeupSearchInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.u8(self.kind);
        w.string(Some(&self.str_));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            kind: r.u8()?,
            str_: r.string()?.unwrap_or_default(),
        }))
    }
}

/// 对应 C# `WakeupSearchForwardInfo`（2 成员：MachineId + 内联 `WakeupSearchInfo`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupSearchForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<WakeupSearchInfo>>,
}

impl WakeupSearchForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => {
                w.object_header(Some(2));
                w.u8(d.kind);
                w.string(Some(&d.str_));
            }
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        // 内联的 WakeupSearchInfo：对象头 + 2 字段（`count > 1` 才有 Data）
        let mut inner = None;
        if count > 1 {
            if let Some(kind) = r.object_header()? {
                let _ = kind;
                inner = Some(Box::new(WakeupSearchInfo {
                    kind: r.u8()?,
                    str_: r.string()?.unwrap_or_default(),
                }));
            }
        }
        Ok(Some(Self {
            machine_id,
            data: inner,
        }))
    }
}

/// 对应 C# `WakeupAddForwardInfo`（2 成员：MachineId + 内联 `WakeupInfo`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupAddForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<WakeupInfo>>,
}

impl WakeupAddForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => d.serialize_into(&mut w),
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
        let data = WakeupInfo::deserialize_from(&mut r)?.map(Box::new);
        Ok(Some(Self { machine_id, data }))
    }
}

/// 对应 C# `WakeupRemoveForwardInfo`（2 成员：MachineId / Id）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupRemoveForwardInfo {
    pub machine_id: String,
    pub id: String,
}

impl WakeupRemoveForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.id));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            id: r.string()?.unwrap_or_default(),
        }))
    }
}

/// 对应 C# `WakeupSendInfo`（5 成员：Id/Type/Value/Content/Ms）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupSendInfo {
    pub id: String,
    pub kind: u8,
    pub value: String,
    pub content: String,
    pub ms: i32,
}

impl WakeupSendInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(5));
        w.string(Some(&self.id));
        w.u8(self.kind);
        w.string(Some(&self.value));
        w.string(Some(&self.content));
        w.i32(self.ms);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            id: r.string()?.unwrap_or_default(),
            kind: r.u8()?,
            value: r.string()?.unwrap_or_default(),
            content: r.string()?.unwrap_or_default(),
            ms: r.i32()?,
        }))
    }
}

/// 对应 C# `WakeupSendForwardInfo`（2 成员：MachineId + 内联 `WakeupSendInfo`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WakeupSendForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<WakeupSendInfo>>,
}

impl WakeupSendForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => {
                w.object_header(Some(5));
                w.string(Some(&d.id));
                w.u8(d.kind);
                w.string(Some(&d.value));
                w.string(Some(&d.content));
                w.i32(d.ms);
            }
            None => w.object_header(None),
        }
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let mut inner = None;
        if count > 1 {
            if let Some(_) = r.object_header()? {
                inner = Some(Box::new(WakeupSendInfo {
                    id: r.string()?.unwrap_or_default(),
                    kind: r.u8()?,
                    value: r.string()?.unwrap_or_default(),
                    content: r.string()?.unwrap_or_default(),
                    ms: r.i32()?,
                }));
            }
        }
        Ok(Some(Self {
            machine_id,
            data: inner,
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
    fn wakeup_dtos_roundtrip() {
        let w = WakeupInfo {
            id: "1".to_string(),
            kind: WAKEUP_TYPE_WOL,
            name: "n".to_string(),
            value: "AA-BB-CC-DD-EE-FF".to_string(),
            content: "c".to_string(),
            remark: "r".to_string(),
            running: true,
        };
        let b = w.serialize();
        // 头 07 + Id("1" = -2/1/31) + Type 01
        assert!(hex(&b).starts_with("07feffffff010000003101"), "{}", hex(&b));
        assert!(hex(&b).ends_with("01"), "Running 是最后 1 字节");
        assert_eq!(WakeupInfo::deserialize(&b).unwrap().unwrap(), w);

        let list = wakeup_list_payload(&[w.clone()]);
        assert!(list.starts_with(&[1, 0, 0, 0]));
        assert_eq!(parse_wakeup_list(&list).unwrap(), vec![w.clone()]);

        let s = WakeupSearchInfo {
            kind: WAKEUP_TYPE_COM,
            str_: "COM1".to_string(),
        };
        assert_eq!(hex(&s.serialize()), "0202fbffffff04000000434f4d31");
        assert_eq!(WakeupSearchInfo::deserialize(&s.serialize()).unwrap().unwrap(), s);

        let sf = WakeupSearchForwardInfo {
            machine_id: "A".to_string(),
            data: Some(Box::new(s.clone())),
        };
        let b = sf.serialize();
        assert_eq!(WakeupSearchForwardInfo::deserialize(&b).unwrap().unwrap(), sf);

        let af = WakeupAddForwardInfo {
            machine_id: "A".to_string(),
            data: Some(Box::new(w.clone())),
        };
        assert_eq!(
            WakeupAddForwardInfo::deserialize(&af.serialize()).unwrap().unwrap(),
            af
        );

        let rf = WakeupRemoveForwardInfo {
            machine_id: "A".to_string(),
            id: "1".to_string(),
        };
        assert_eq!(hex(&rf.serialize()), "02feffffff0100000041feffffff0100000031");
        assert_eq!(
            WakeupRemoveForwardInfo::deserialize(&rf.serialize()).unwrap().unwrap(),
            rf
        );

        let si = WakeupSendInfo {
            id: "1".to_string(),
            kind: WAKEUP_TYPE_HID,
            value: "v".to_string(),
            content: "c".to_string(),
            ms: 100,
        };
        assert_eq!(WakeupSendInfo::deserialize(&si.serialize()).unwrap().unwrap(), si);

        let sfw = WakeupSendForwardInfo {
            machine_id: "A".to_string(),
            data: Some(Box::new(si.clone())),
        };
        assert_eq!(
            WakeupSendForwardInfo::deserialize(&sfw.serialize()).unwrap().unwrap(),
            sfw
        );
        // 空 Data（对象头 ff）也能读
        let empty = WakeupSendForwardInfo {
            machine_id: "A".to_string(),
            data: None,
        };
        assert_eq!(
            WakeupSendForwardInfo::deserialize(&empty.serialize()).unwrap().unwrap(),
            empty
        );
    }
}
