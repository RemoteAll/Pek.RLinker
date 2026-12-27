//! 对应 C# `linker.messenger.forward`（`ForwardMessengerIds` 2403~2412）与
//! `linker.messenger.serializer.memorypack/ForwardSerializer.cs` 的 5 个 DTO。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 2403 / 2404 | `GetForward` / `Get` | 2403 载荷 `string(目标)` → `SendReply 2404`（空载荷）→ OK 回 `List<ForwardInfo>` |
//! | 2405 / 2406 | `Add` / `AddForward` | 2406 载荷 `ForwardAddForwardInfo{MachineId,Data}` → `SendOnly 2405`（载荷 = `Data`）；**不回包** |
//! | 2407 / 2408 | `Remove` / `RemoveForward` | 2408 载荷 `ForwardRemoveForwardInfo{MachineId,Id}` → `SendOnly 2407`（载荷 = `int Id`） |
//! | 2409 / 2410 | `Test` / `TestForward` | 2410 载荷 `Dictionary<string, List<ForwardTestInfo>>` → 逐个 `SendReply 2409`（3000ms）→ 汇总回字典 |
//! | 2411 / 2412 | `SubTest` / `SubTestForward` | 2412 载荷 `string(目标)` → `SendOnly 2411`（空载荷）；不回包 |

use crate::memorypack::{MpReader, MpWriter};

/// C# `ForwardMessengerIds`。
pub const FORWARD_MIN: u16 = 2400;
pub const FORWARD_GET_FORWARD: u16 = 2403;
pub const FORWARD_GET: u16 = 2404;
pub const FORWARD_ADD: u16 = 2405;
pub const FORWARD_ADD_FORWARD: u16 = 2406;
pub const FORWARD_REMOVE: u16 = 2407;
pub const FORWARD_REMOVE_FORWARD: u16 = 2408;
pub const FORWARD_TEST: u16 = 2409;
pub const FORWARD_TEST_FORWARD: u16 = 2410;
pub const FORWARD_SUB_TEST: u16 = 2411;
pub const FORWARD_SUB_TEST_FORWARD: u16 = 2412;
pub const FORWARD_MAX: u16 = 2499;

/// `IPAddress`（MemoryPack 自定义格式：`collection_header(bytes+4)` + `span([4, a, b, c, d])`；null → `-1`）。
fn write_ipv4(w: &mut MpWriter, ip: Option<&[u8; 4]>) {
    match ip {
        Some(b) => {
            w.collection_header(Some(8));
            let span = [4u8, b[0], b[1], b[2], b[3]];
            w.span(&span);
        }
        None => w.i32(-1),
    }
}

fn read_ipv4(r: &mut MpReader) -> Result<Option<[u8; 4]>, String> {
    if r.collection_header()?.is_none() {
        return Ok(None);
    }
    let span = r.span()?;
    if span.len() >= 5 && span[0] == 4 {
        let mut out = [0u8; 4];
        out.copy_from_slice(&span[1..5]);
        Ok(Some(out))
    } else {
        Err(format!("IPAddress span 非 IPv4：{:?}", span))
    }
}

/// `IPEndPoint`（C# `IPEndPointFormatter`：`collection_header(len+4)` + `span([v4len, ip.., portLE])`）。
pub(crate) fn write_end_point(w: &mut MpWriter, ep: Option<([u8; 4], u16)>) {
    match ep {
        Some((ip, port)) => {
            let mut span = Vec::with_capacity(7);
            span.push(4u8);
            span.extend_from_slice(&ip);
            span.extend_from_slice(&port.to_le_bytes());
            w.collection_header(Some(span.len() + 4));
            w.span(&span);
        }
        None => w.i32(-1),
    }
}

pub(crate) fn read_end_point(r: &mut MpReader) -> Result<Option<([u8; 4], u16)>, String> {
    if r.collection_header()?.is_none() {
        return Ok(None);
    }
    let span = r.span()?;
    if span.len() >= 7 && span[0] == 4 {
        let mut ip = [0u8; 4];
        ip.copy_from_slice(&span[1..5]);
        let port = u16::from_le_bytes([span[5], span[6]]);
        Ok(Some((ip, port)))
    } else {
        Err(format!("IPEndPoint span 非 IPv4：{:?}", span))
    }
}

/// 对应 C# `ForwardInfo`（12 个成员；C# 的 `Proxy` 不在序列化器里）。
/// 第 156 步：加 `serde` 派生（子系统配置落盘到 `rlinker-agent.config.json`，`forward_items`）。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForwardItemInfo {
    pub id: i64,
    pub name: String,
    pub machine_id: String,
    pub group_id: String,
    pub machine_name: String,
    /// `BindIPAddress`（默认 `IPAddress.Any`）
    pub bind_ip_address: Option<[u8; 4]>,
    pub port: i32,
    /// `TargetEP`（`IPEndPoint`：IP + 端口）
    pub target_ep: Option<([u8; 4], u16)>,
    pub started: bool,
    /// C# `byte BufferSize`（默认 3）
    pub buffer_size: u8,
    pub msg: String,
    pub target_msg: String,
}

impl Default for ForwardItemInfo {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            machine_id: String::new(),
            group_id: String::new(),
            machine_name: String::new(),
            bind_ip_address: Some([0, 0, 0, 0]),
            port: 0,
            target_ep: None,
            started: false,
            buffer_size: 3,
            msg: String::new(),
            target_msg: String::new(),
        }
    }
}

impl ForwardItemInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(12));
        w.i64(self.id);
        w.string(Some(&self.name));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.group_id));
        w.string(Some(&self.machine_name));
        write_ipv4(w, self.bind_ip_address.as_ref());
        w.i32(self.port);
        write_end_point(w, self.target_ep);
        w.boolean(self.started);
        w.u8(self.buffer_size);
        w.string(Some(&self.msg));
        w.string(Some(&self.target_msg));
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
            id: r.i64()?,
            name: r.string()?.unwrap_or_default(),
            machine_id: r.string()?.unwrap_or_default(),
            group_id: r.string()?.unwrap_or_default(),
            machine_name: r.string()?.unwrap_or_default(),
            bind_ip_address: read_ipv4(r)?,
            port: r.i32()?,
            target_ep: read_end_point(r)?,
            started: r.boolean()?,
            buffer_size: r.u8()?,
            msg: r.string()?.unwrap_or_default(),
            target_msg: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<ForwardInfo>`（`2404 Get` 的应答）。
pub fn forward_list_payload(items: &[ForwardItemInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<ForwardInfo>`。
pub fn parse_forward_list(data: &[u8]) -> Result<Vec<ForwardItemInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = ForwardItemInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

/// 对应 C# `ForwardAddForwardInfo`（2 成员：`MachineId` / `Data`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardAddForwardInfo {
    pub machine_id: String,
    pub data: Option<Box<ForwardItemInfo>>,
}

impl ForwardAddForwardInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        match &self.data {
            Some(d) => d.serialize_into(w),
            None => {
                w.object_header(None);
            }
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
        let machine_id = r.string()?.unwrap_or_default();
        let data = ForwardItemInfo::deserialize_from(r)?.map(Box::new);
        Ok(Some(Self { machine_id, data }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// 对应 C# `ForwardRemoveForwardInfo`（2 成员：`MachineId` / `Id`（**int**））。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardRemoveForwardInfo {
    pub machine_id: String,
    pub id: i32,
}

impl ForwardRemoveForwardInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.i32(self.id);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            id: r.i32()?,
        }))
    }
}

/// 对应 C# `ForwardCountInfo`（2 成员：`MachineId` / `Count`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardCountInfo {
    pub machine_id: String,
    pub count: i32,
}

impl ForwardCountInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.i32(self.count);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        if r.object_header()?.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            machine_id: r.string()?.unwrap_or_default(),
            count: r.i32()?,
        }))
    }
}

/// 对应 C# `ForwardTestInfo`（2 成员：`Target`（**`IPEndPoint`**，不是字符串）/ `Msg`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardTestInfo {
    pub target: Option<([u8; 4], u16)>,
    pub msg: String,
}

impl ForwardTestInfo {
    pub fn serialize_into(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        write_end_point(w, self.target);
        w.string(Some(&self.msg));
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
            target: read_end_point(r)?,
            msg: r.string()?.unwrap_or_default(),
        }))
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        Self::deserialize_from(&mut r)
    }
}

/// `List<ForwardTestInfo>`（`2409 Test` 的请求/应答载荷）。
pub fn forward_test_list_payload(items: &[ForwardTestInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for i in items {
        i.serialize_into(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<ForwardTestInfo>`。
pub fn parse_forward_test_list(data: &[u8]) -> Result<Vec<ForwardTestInfo>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            if let Some(i) = ForwardTestInfo::deserialize_from(&mut r)? {
                out.push(i);
            }
        }
    }
    Ok(out)
}

/// `Dictionary<string, List<ForwardTestInfo>>`（`2410 TestForward` 的请求与应答载荷）。
pub fn forward_test_dict_payload(entries: &[(String, Vec<ForwardTestInfo>)]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(entries.len()));
    for (k, v) in entries {
        w.string(Some(k));
        w.collection_header(Some(v.len()));
        for i in v {
            i.serialize_into(&mut w);
        }
    }
    w.into_vec()
}

/// 解析 `Dictionary<string, List<ForwardTestInfo>>`。
pub fn parse_forward_test_dict(
    data: &[u8],
) -> Result<Vec<(String, Vec<ForwardTestInfo>)>, String> {
    let mut r = MpReader::new(data);
    let mut out = Vec::new();
    if let Some(n) = r.collection_header()? {
        out.reserve(n);
        for _ in 0..n {
            let k = r.string()?.unwrap_or_default();
            let mut list = Vec::new();
            if let Some(m) = r.collection_header()? {
                list.reserve(m);
                for _ in 0..m {
                    if let Some(i) = ForwardTestInfo::deserialize_from(&mut r)? {
                        list.push(i);
                    }
                }
            }
            out.push((k, list));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_dtos_roundtrip_and_layout() {
        // 空列表 = collection_header(0)
        assert_eq!(forward_list_payload(&[]), vec![0, 0, 0, 0]);

        let item = ForwardItemInfo {
            id: 7,
            name: "web".into(),
            machine_id: "m1".into(),
            group_id: "g1".into(),
            machine_name: "pc".into(),
            bind_ip_address: Some([0, 0, 0, 0]),
            port: 8080,
            target_ep: Some(([127, 0, 0, 1], 80)),
            started: true,
            buffer_size: 3,
            msg: String::new(),
            target_msg: String::new(),
        };
        let raw = item.serialize();
        // 对象头 12 + Id(7) 8 字节
        assert_eq!(raw[0], 12);
        assert_eq!(&raw[1..9], &7i64.to_le_bytes());
        // name "web"：header=-(3+1)=-4 → fdffffff、utf16 长度 3
        assert_eq!(&raw[9..13], &[0xfc, 0xff, 0xff, 0xff]);
        assert_eq!(&raw[13..17], &3i32.to_le_bytes());
        assert_eq!(&raw[17..20], b"web");
        // BindIPAddress：collection_header(8) + span(5 字节)
        assert!(raw.windows(5).any(|w| w == [4u8, 0, 0, 0, 0]));
        // IPEndPoint span：[4,127,0,0,1,80,0]
        assert!(raw
            .windows(7)
            .any(|w| w == [4u8, 127, 0, 0, 1, 80, 0]));
        assert_eq!(ForwardItemInfo::deserialize(&raw).unwrap().unwrap(), item);

        // AddForwardInfo
        let add = ForwardAddForwardInfo {
            machine_id: "m2".into(),
            data: Some(Box::new(item.clone())),
        };
        let raw = add.serialize();
        assert_eq!(raw[0], 2);
        let back = ForwardAddForwardInfo::deserialize(&raw).unwrap().unwrap();
        assert_eq!(back, add);

        // RemoveForwardInfo：Id 是 int
        let rm = ForwardRemoveForwardInfo {
            machine_id: "m2".into(),
            id: 9,
        };
        let raw = rm.serialize();
        assert_eq!(raw[0], 2);
        assert_eq!(&raw[raw.len() - 4..], &9i32.to_le_bytes());
        assert_eq!(
            ForwardRemoveForwardInfo::deserialize(&raw).unwrap().unwrap(),
            rm
        );

        // CountInfo / TestInfo
        let c = ForwardCountInfo {
            machine_id: "m3".into(),
            count: 2,
        };
        assert_eq!(
            ForwardCountInfo::deserialize(&c.serialize()).unwrap().unwrap(),
            c
        );
        let t = ForwardTestInfo {
            target: Some(([1, 2, 3, 4], 80)),
            msg: "ok".into(),
        };
        assert_eq!(
            ForwardTestInfo::deserialize(&t.serialize()).unwrap().unwrap(),
            t
        );
        assert_eq!(
            parse_forward_test_list(&forward_test_list_payload(&[t.clone()])).unwrap(),
            vec![t.clone()]
        );

        // Dictionary<string, List<ForwardTestInfo>>
        let d = vec![("m1".to_string(), vec![t])];
        let raw = forward_test_dict_payload(&d);
        assert_eq!(parse_forward_test_dict(&raw).unwrap(), d);
    }
}
