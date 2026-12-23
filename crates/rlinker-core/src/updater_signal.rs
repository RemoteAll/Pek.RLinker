//! 更新（updater）：对齐 C# `linker.messenger.updater`（`UpdaterMessengerIds` / `UpdaterMessenger.cs` / `UpdaterSerializer.cs`）。
//!
//! 线格式都是 MemoryPack（formatter 手写，成员顺序照 `UpdaterSerializer.cs` 的 `WriteValue` 顺序）：
//! - `UpdaterInfo`（7）：Version, Msg(string[]), DateTime, MachineId, Status(byte), Length(i64), Current(i64)
//! - `UpdaterInfo170`（7）：MachineId, Version, Status(byte), Length, Current, ServerVersion, Sync2Server(bool)
//! - `UpdaterConfirmInfo`（5）：MachineId, Version, ""（固定空串）, GroupAll, All
//! - `UpdaterConfirmServerInfo`（2）：""（固定空串）, Version
//! - `UpdaterClientInfo`（2）：ToMachines(string[]), Info(UpdaterInfo)
//! - `UpdaterClientInfo170`（2）：ToMachines(string[]), Info(UpdaterInfo170)
//!
//! 可空字符串用 `Option<String>`（C# 未赋值的 string 写 `-1`）。

use crate::memorypack::{MpReader, MpWriter};

/// C# `UpdaterMessengerIds`。
pub mod updater_messenger_ids {
    pub const UPDATE_FORWARD: u16 = 2601;
    pub const UPDATE: u16 = 2602;
    pub const CONFIRM_FORWARD: u16 = 2603;
    pub const CONFIRM: u16 = 2604;
    pub const EXIT_FORWARD: u16 = 2605;
    pub const EXIT: u16 = 2606;
    pub const UPDATE_SERVER: u16 = 2607;
    pub const CONFIRM_SERVER: u16 = 2608;
    pub const EXIT_SERVER: u16 = 2609;
    pub const SUBSCRIBE: u16 = 2610;
    pub const SUBSCRIBE_FORWARD: u16 = 2611;
    pub const CHECK: u16 = 2612;
    pub const CHECK_FORWARD: u16 = 2613;
    pub const MSG: u16 = 2614;
    pub const UPDATE_FORWARD170: u16 = 2615;
    pub const UPDATE170: u16 = 2616;
    pub const UPDATE_SERVER170: u16 = 2617;
    pub const UPDATE_SERVER184: u16 = 2619;
    pub const UPDATE_SERVER186: u16 = 2620;
}

/// C# `UpdaterStatus : byte`。
pub const UPDATER_STATUS_NONE: u8 = 0;
pub const UPDATER_STATUS_CHECKING: u8 = 1;
pub const UPDATER_STATUS_CHECKED: u8 = 2;
pub const UPDATER_STATUS_DOWNLOADING: u8 = 3;
pub const UPDATER_STATUS_DOWNLOADED: u8 = 4;
pub const UPDATER_STATUS_EXTRACTING: u8 = 5;
pub const UPDATER_STATUS_EXTRACTED: u8 = 6;

/// C# `UpdaterInfo`（7 个成员）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterInfo {
    pub version: Option<String>,
    pub msg: Option<Vec<String>>,
    pub date_time: Option<String>,
    pub machine_id: Option<String>,
    pub status: u8,
    pub length: i64,
    pub current: i64,
}

impl UpdaterInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(7));
        w.string(self.version.as_deref());
        match &self.msg {
            None => w.collection_header(None),
            Some(list) => w.strings(list),
        }
        w.string(self.date_time.as_deref());
        w.string(self.machine_id.as_deref());
        w.u8(self.status);
        w.i64(self.length);
        w.i64(self.current);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let version = r.string()?;
        let msg = r.strings()?;
        let date_time = r.string()?;
        let machine_id = r.string()?;
        let status = r.u8()?;
        let length = r.i64()?;
        let current = r.i64()?;
        Ok(Some(Self {
            version,
            msg,
            date_time,
            machine_id,
            status,
            length,
            current,
        }))
    }
}

/// C# `UpdaterInfo170`（7 个成员；反序列化时 `count > 5` 才读 ServerVersion、`count > 6` 才读 Sync2Server）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterInfo170 {
    pub machine_id: Option<String>,
    pub version: Option<String>,
    pub status: u8,
    pub length: i64,
    pub current: i64,
    pub server_version: Option<String>,
    pub sync2_server: bool,
}

impl UpdaterInfo170 {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(7));
        w.string(self.machine_id.as_deref());
        w.string(self.version.as_deref());
        w.u8(self.status);
        w.i64(self.length);
        w.i64(self.current);
        w.string(self.server_version.as_deref());
        w.boolean(self.sync2_server);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?;
        let version = r.string()?;
        let status = r.u8()?;
        let length = r.i64()?;
        let current = r.i64()?;
        let mut server_version = None;
        let mut sync2_server = false;
        if count > 5 {
            server_version = r.string()?;
        }
        if count > 6 {
            sync2_server = r.boolean()?;
        }
        Ok(Some(Self {
            machine_id,
            version,
            status,
            length,
            current,
            server_version,
            sync2_server,
        }))
    }
}

/// C# `UpdaterConfirmInfo`（5 个成员：中间那个固定写 `string.Empty`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterConfirmInfo {
    pub machine_id: Option<String>,
    pub version: Option<String>,
    pub group_all: bool,
    pub all: bool,
}

impl UpdaterConfirmInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(5));
        w.string(self.machine_id.as_deref());
        w.string(self.version.as_deref());
        w.string(Some(""));
        w.boolean(self.group_all);
        w.boolean(self.all);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?;
        let version = r.string()?;
        let _fixed = r.string()?;
        let group_all = r.boolean()?;
        let all = r.boolean()?;
        Ok(Some(Self {
            machine_id,
            version,
            group_all,
            all,
        }))
    }
}

/// C# `UpdaterConfirmServerInfo`（2 个成员：固定空串 + Version）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterConfirmServerInfo {
    pub version: Option<String>,
}

impl UpdaterConfirmServerInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(""));
        w.string(self.version.as_deref());
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let _fixed = r.string()?;
        let version = r.string()?;
        Ok(Some(Self { version }))
    }
}

/// C# `UpdaterClientInfo`（`ToMachines` + `UpdaterInfo`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterClientInfo {
    pub to_machines: Vec<String>,
    pub info: UpdaterInfo,
}

impl UpdaterClientInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.strings(&self.to_machines);
        w.bytes(&self.info.serialize());
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let to_machines = r.strings()?.unwrap_or_default();
        // 剩余字节是内嵌的 `UpdaterInfo`（MemoryPack 无长度头，直接按剩余字节解）
        let rest = r.remaining_bytes();
        let info = UpdaterInfo::deserialize(rest)?.unwrap_or_default();
        Ok(Some(Self { to_machines, info }))
    }
}

/// C# `UpdaterClientInfo170`（`ToMachines` + `UpdaterInfo170`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdaterClientInfo170 {
    pub to_machines: Vec<String>,
    pub info: UpdaterInfo170,
}

impl UpdaterClientInfo170 {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.strings(&self.to_machines);
        w.bytes(&self.info.serialize());
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let to_machines = r.strings()?.unwrap_or_default();
        let rest = r.remaining_bytes();
        let info = UpdaterInfo170::deserialize(rest)?.unwrap_or_default();
        Ok(Some(Self { to_machines, info }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// `UpdateServer186` 的回应（C# `UpdaterServerMessenger.UpdateServer186`）：
    /// 无更新源时 `Version=null`、`Status=Checked(2)`、`ServerVersion=APP_VERSION`、`Sync2Server=false`。
    #[test]
    fn updater_info170_matches_csharp_layout() {
        let info = UpdaterInfo170 {
            machine_id: Some(String::new()),
            version: None,
            status: UPDATER_STATUS_CHECKED,
            length: 0,
            current: 0,
            server_version: Some("v2.0.22".to_string()),
            sync2_server: false,
        };
        let b = info.serialize();
        // C# 黄金向量（tools/cs-relay-vectors 的 `relay.upd.186.hex`）：
        // 头 7；MachineId "" = 00000000；Version null = ffffffff；Status 2 = 02；
        // Length 0 / Current 0 各 8 字节 0；"v2.0.22"；false = 00
        assert_eq!(
            hex(&b),
            "0700000000ffffffff0200000000000000000000000000000000f8ffffff0700000076322e302e323200"
        );
        assert_eq!(UpdaterInfo170::deserialize(&b).unwrap().unwrap(), info);
    }

    /// `Msg(2614)` 的 `UpdaterInfo`：Version/Msg/DateTime/MachineId 都未赋值 → null。
    #[test]
    fn updater_info_roundtrip() {
        let info = UpdaterInfo {
            version: None,
            msg: None,
            date_time: None,
            machine_id: None,
            status: UPDATER_STATUS_CHECKED,
            length: 0,
            current: 0,
        };
        let b = info.serialize();
        // C# 黄金向量（`relay.upd.info.hex`）：头 7 + 四个 null 串（ffffffff×4）+ status 02 + 两个 i64 0
        assert_eq!(
            hex(&b),
            "07ffffffffffffffffffffffffffffffff0200000000000000000000000000000000"
        );
        assert_eq!(UpdaterInfo::deserialize(&b).unwrap().unwrap(), info);

        let with = UpdaterInfo {
            version: Some("v2.0.22".to_string()),
            msg: Some(vec!["a".to_string()]),
            date_time: Some("2026-12-24".to_string()),
            machine_id: Some("A".to_string()),
            status: UPDATER_STATUS_DOWNLOADING,
            length: 100,
            current: 5,
        };
        let b = with.serialize();
        assert_eq!(UpdaterInfo::deserialize(&b).unwrap().unwrap(), with);
    }

    #[test]
    fn updater_confirm_and_client_info_roundtrip() {
        let c = UpdaterConfirmInfo {
            machine_id: Some("A".to_string()),
            version: Some("v2.0.22".to_string()),
            group_all: true,
            all: false,
        };
        let b = c.serialize();
        assert_eq!(b[0], 5);
        assert_eq!(UpdaterConfirmInfo::deserialize(&b).unwrap().unwrap(), c);

        let cs = UpdaterConfirmServerInfo {
            version: Some("v2.0.22".to_string()),
        };
        assert_eq!(
            UpdaterConfirmServerInfo::deserialize(&cs.serialize())
                .unwrap()
                .unwrap(),
            cs
        );

        let ci = UpdaterClientInfo170 {
            to_machines: vec!["A".to_string(), "B".to_string()],
            info: UpdaterInfo170 {
                machine_id: Some("X".to_string()),
                version: Some("v3".to_string()),
                status: UPDATER_STATUS_CHECKED,
                length: 10,
                current: 2,
                server_version: Some("v2.0.22".to_string()),
                sync2_server: true,
            },
        };
        let b = ci.serialize();
        assert_eq!(UpdaterClientInfo170::deserialize(&b).unwrap().unwrap(), ci);

        let ci0 = UpdaterClientInfo {
            to_machines: vec!["A".to_string()],
            info: UpdaterInfo {
                version: Some("v3".to_string()),
                status: UPDATER_STATUS_CHECKED,
                ..Default::default()
            },
        };
        let b = ci0.serialize();
        assert_eq!(UpdaterClientInfo::deserialize(&b).unwrap().unwrap(), ci0);
    }
}
