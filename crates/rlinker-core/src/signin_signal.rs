//! 登录信令（对齐 C# `linker.messenger.signin\SignInMessenger.cs` 的 `SignIn_V_1_3_1`）。
//!
//! 流程（C# `SignInClientTransfer.SignIn2Server`）：客户端发 `messenger_id = 13` 的请求，
//! payload = MemoryPack(`SignInfo`)；服务端 `SignInServerMessenger.SignIn_V_1_3_1` 回
//! `MessageResponseWrap{ Code = OK, Payload = MemoryPack(string 的 SignInResponseInfo JSON) }`。
//! 注意：响应里装的是**先 `.ToJson()` 再 MemoryPack 的字符串**（不是结构体直接 MemoryPack）。

use std::net::IpAddr;

use crate::memorypack::{MpReader, MpWriter};
use crate::messenger::{MessageRequestWrap, MessageResponseWrap};
use crate::tunnel_signal::{read_ip_endpoint, write_ip_endpoint, IpEndPoint};

/// 对应 C# `SignInMessengerIds.SignIn_V_1_3_1`。
pub const SIGNIN_V_1_3_1: u16 = 13;
/// 对外报的版本串（C# `VersionHelper.Version` 同义：`SignInfo.Version`、`7 Version` 回应、`2135 Report` 的 Version）。
/// 本项目复刺的 C# 参考版本是 `v2.0.22`；C# 服务端 `SignInArgsVersionServer` 会拒
/// `VersionHelper.Compare(signInfo.Version, "v1.9.8") < 0` 的客户端（回 `need v1.9.8+`），
/// 用 crate 自己的 `0.1.0` 登录 C# 主控会被拒 → 对外统一报 C# 参考版本。
pub const APP_VERSION: &str = "v2.0.22";
/// 对应 C# `SignInMessengerIds` 的其余几条（服务端 `SignInServerMessenger` 实现）：
/// `Version = 7`（回服务端版本串）、`PushArg = 15`（`SignInPushArgInfo`，`SendOnly`）、
/// `Offlines = 16`（`List<string>` → 同组离线 ∩ 请求）、`Exp = 17`（续期，回 `Hosts` 数组）、
/// `CheckSuper = 19`（`KeyValuePair<string,string>` → `[1]`/`[0]`）。
pub const SIGNIN_VERSION: u16 = 7;
pub const SIGNIN_PUSH_ARG: u16 = 15;
pub const SIGNIN_OFFLINES: u16 = 16;
pub const SIGNIN_EXP: u16 = 17;
pub const SIGNIN_CHECK_SUPER: u16 = 19;

/// 第 68 步补齐的 `SignInMessengerIds` 其余条目（照 C# 全表）：
/// `SignIn = 0`（服务端直接关连接）、`List = 1`、`Delete = 2`、`SetName = 3`（客户端）、
/// `SetNameForward = 4`、`Ids = 8`、`Exists = 9`、`SetOrder = 10`、`Online = 11`、`NewId = 12`、
/// `Names = 14`、`UserIds = 20`、`Hosts = 21`、`None = 99`。
pub const SIGNIN_SIGNIN: u16 = 0;
pub const SIGNIN_LIST: u16 = 1;
pub const SIGNIN_DELETE: u16 = 2;
pub const SIGNIN_SET_NAME: u16 = 3;
pub const SIGNIN_SET_NAME_FORWARD: u16 = 4;
pub const SIGNIN_IDS: u16 = 8;
pub const SIGNIN_EXISTS: u16 = 9;
pub const SIGNIN_SET_ORDER: u16 = 10;
pub const SIGNIN_ONLINE: u16 = 11;
pub const SIGNIN_NEW_ID: u16 = 12;
pub const SIGNIN_NAMES: u16 = 14;
pub const SIGNIN_USERIDS: u16 = 20;
pub const SIGNIN_HOSTS: u16 = 21;
pub const SIGNIN_NONE: u16 = 99;

/// 对应 C# `linker.messenger.signin.SignInPushArgInfo`（`SignInPushArgInfoFormatter`：对象头 2 + Key + Value）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInPushArgInfo {
    pub key: String,
    pub value: String,
}

impl SignInPushArgInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(2));
        w.string(Some(&self.key));
        w.string(Some(&self.value));
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let key = r.string()?.unwrap_or_default();
        let value = r.string()?.unwrap_or_default();
        Ok(Some(Self { key, value }))
    }
}


// ---------------------------------------------------------------------------
// 第 68 步：`SignInMessengerIds` 其余消息的 DTO（1:1 C# `SignInSerializer.cs` 的 formatter）。
// 每个类型给 `write(&self, w: &mut MpWriter)`（嵌套时直接内联写 —— MemoryPack 嵌套对象**没有**长度前缀）
// 与 `serialize(&self) -> Vec<u8>`。
// ---------------------------------------------------------------------------

/// C# `SignCacheInfo`（`SignCacheInfoFormatter`：对象头 8）。
/// 只用于 `List`(1) 的回复项（`MachineId, MachineName, Version, GroupId, LastSignIn, Args, IP, Connected`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignCacheInfoWire {
    pub machine_id: String,
    pub machine_name: String,
    pub version: String,
    pub group_id: String,
    /// `LastSignIn`（`DateTime.ToBinary()` 的 i64）。
    pub last_sign_in: i64,
    /// C# `Args` 是 `Dictionary<string,string>`（`List` 回复里只留 `userid`/`avatar` 两键）。
    pub args: Vec<(String, String)>,
    pub ip: Option<IpEndPoint>,
    pub connected: bool,
}

impl SignCacheInfoWire {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(8));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
        w.string(Some(&self.version));
        w.string(Some(&self.group_id));
        w.datetime(self.last_sign_in);
        w.collection_header(Some(self.args.len()));
        for (k, v) in &self.args {
            w.string(Some(k));
            w.string(Some(v));
        }
        write_ip_endpoint(w, self.ip.as_ref());
        w.boolean(self.connected);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        let version = r.string()?.unwrap_or_default();
        let group_id = r.string()?.unwrap_or_default();
        let last_sign_in = r.datetime()?;
        let mut args = Vec::new();
        if let Some(n) = r.collection_header()? {
            args.reserve(n);
            for _ in 0..n {
                let k = r.string()?.unwrap_or_default();
                let v = r.string()?.unwrap_or_default();
                args.push((k, v));
            }
        }
        let ip = read_ip_endpoint(&mut r)?;
        let connected = r.boolean()?;
        Ok(Some(Self {
            machine_id,
            machine_name,
            version,
            group_id,
            last_sign_in,
            args,
            ip,
            connected,
        }))
    }
}

/// C# `SignInListRequestInfo`（formatter 成员 6：Page, Size, Name, Ids, Asc, Prop）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInListRequestInfo {
    pub page: i32,
    pub size: i32,
    pub name: String,
    pub ids: Vec<String>,
    pub asc: bool,
    pub prop: String,
}

impl SignInListRequestInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(6));
        w.i32(self.page);
        w.i32(self.size);
        w.string(Some(&self.name));
        w.strings(&self.ids);
        w.boolean(self.asc);
        w.string(Some(&self.prop));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let page = r.i32()?;
        let size = r.i32()?;
        let name = r.string()?.unwrap_or_default();
        let ids = r.strings()?.unwrap_or_default();
        let asc = r.boolean()?;
        let prop = r.string()?.unwrap_or_default();
        Ok(Some(Self {
            page,
            size,
            name,
            ids,
            asc,
            prop,
        }))
    }
}

/// C# `SignInListResponseInfo`（formatter 成员 3：Request, Count, List）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInListResponseInfo {
    pub request: SignInListRequestInfo,
    pub count: i32,
    pub list: Vec<SignCacheInfoWire>,
}

impl SignInListResponseInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        self.request.write(&mut w);
        w.i32(self.count);
        w.collection_header(Some(self.list.len()));
        for item in &self.list {
            item.write(&mut w);
        }
        w.into_vec()
    }

    /// `1 List` 的回复体（嵌套对象内联：先反序列化出 Request 再用其序列化长度跳过）。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let request = SignInListRequestInfo::deserialize(r.remaining_bytes())?.unwrap_or_default();
        r.skip(request.serialize().len())?;
        let count = r.i32()?;
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                let item = match SignCacheInfoWire::deserialize(r.remaining_bytes())? {
                    Some(it) => it,
                    None => {
                        // null 元素：只吃掉 0xff 一个字节
                        r.skip(1)?;
                        continue;
                    }
                };
                r.skip(item.serialize().len())?;
                list.push(item);
            }
        }
        Ok(Some(Self {
            request,
            count,
            list,
        }))
    }
}

/// C# `SignInIdsRequestInfo`（formatter 成员 3：Page, Size, Name）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInIdsRequestInfo {
    pub page: i32,
    pub size: i32,
    pub name: String,
}

impl SignInIdsRequestInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.i32(self.page);
        w.i32(self.size);
        w.string(Some(&self.name));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let page = r.i32()?;
        let size = r.i32()?;
        let name = r.string()?.unwrap_or_default();
        Ok(Some(Self { page, size, name }))
    }
}

/// C# `SignInIdsResponseItemInfo`（formatter 成员 2：MachineId, MachineName）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInIdsResponseItemInfo {
    pub machine_id: String,
    pub machine_name: String,
}

impl SignInIdsResponseItemInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(2));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        Ok(Some(Self {
            machine_id,
            machine_name,
        }))
    }
}

/// C# `SignInIdsResponseInfo`（formatter 成员 3：Request, Count, List）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInIdsResponseInfo {
    pub request: SignInIdsRequestInfo,
    pub count: i32,
    pub list: Vec<SignInIdsResponseItemInfo>,
}

impl SignInIdsResponseInfo {
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(3));
        self.request.write(&mut w);
        w.i32(self.count);
        w.collection_header(Some(self.list.len()));
        for item in &self.list {
            item.write(&mut w);
        }
        w.into_vec()
    }

    /// `8 Ids` 的回复体。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let request = SignInIdsRequestInfo::deserialize(r.remaining_bytes())?.unwrap_or_default();
        r.skip(request.serialize().len())?;
        let count = r.i32()?;
        let mut list = Vec::new();
        if let Some(n) = r.collection_header()? {
            list.reserve(n);
            for _ in 0..n {
                let item = match SignInIdsResponseItemInfo::deserialize(r.remaining_bytes())? {
                    Some(it) => it,
                    None => {
                        r.skip(1)?;
                        continue;
                    }
                };
                r.skip(item.serialize().len())?;
                list.push(item);
            }
        }
        Ok(Some(Self {
            request,
            count,
            list,
        }))
    }
}

/// C# `SignInNamesResponseItemInfo`（formatter 成员 3：MachineId, MachineName, Online）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInNamesResponseItemInfo {
    pub machine_id: String,
    pub machine_name: String,
    pub online: bool,
}

impl SignInNamesResponseItemInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
        w.boolean(self.online);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }
}

/// `List<SignInNamesResponseItemInfo>`（`14 Names` 的回复体）。
pub fn signin_names_payload(items: &[SignInNamesResponseItemInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for it in items {
        it.write(&mut w);
    }
    w.into_vec()
}

/// C# `SignInUserIdsResponseItemInfo`（formatter 成员 4：MachineId, MachineName, UserId, Online）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInUserIdsResponseItemInfo {
    pub machine_id: String,
    pub machine_name: String,
    pub user_id: String,
    pub online: bool,
}

impl SignInUserIdsResponseItemInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(4));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
        w.string(Some(&self.user_id));
        w.boolean(self.online);
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }
}

/// 解析 `List<SignInNamesResponseItemInfo>`（`14 Names` 的回复体）。
pub fn parse_signin_names_payload(
    data: &[u8],
) -> Result<Vec<SignInNamesResponseItemInfo>, String> {
    let mut r = MpReader::new(data);
    let Some(n) = r.collection_header()? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let Some(_count) = r.object_header()? else {
            continue;
        };
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        let online = r.boolean()?;
        out.push(SignInNamesResponseItemInfo {
            machine_id,
            machine_name,
            online,
        });
    }
    Ok(out)
}

/// `List<SignInUserIdsResponseItemInfo>`（`20 UserIds` 的回复体）。
pub fn signin_user_ids_payload(items: &[SignInUserIdsResponseItemInfo]) -> Vec<u8> {
    let mut w = MpWriter::new();
    w.collection_header(Some(items.len()));
    for it in items {
        it.write(&mut w);
    }
    w.into_vec()
}

/// 解析 `List<SignInUserIdsResponseItemInfo>`（`20 UserIds` 的回复体）。
pub fn parse_signin_user_ids_payload(
    data: &[u8],
) -> Result<Vec<SignInUserIdsResponseItemInfo>, String> {
    let mut r = MpReader::new(data);
    let Some(n) = r.collection_header()? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let Some(_count) = r.object_header()? else {
            continue;
        };
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        let user_id = r.string()?.unwrap_or_default();
        let online = r.boolean()?;
        out.push(SignInUserIdsResponseItemInfo {
            machine_id,
            machine_name,
            user_id,
            online,
        });
    }
    Ok(out)
}

/// C# `SignInConfigSetNameInfo`（formatter 成员 3：Id, Name, Avatar）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInConfigSetNameInfo {
    pub id: String,
    pub name: String,
    pub avatar: String,
}

impl SignInConfigSetNameInfo {
    pub fn write(&self, w: &mut MpWriter) {
        w.object_header(Some(3));
        w.string(Some(&self.id));
        w.string(Some(&self.name));
        w.string(Some(&self.avatar));
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        self.write(&mut w);
        w.into_vec()
    }

    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let id = r.string()?.unwrap_or_default();
        let name = r.string()?.unwrap_or_default();
        let avatar = r.string()?.unwrap_or_default();
        Ok(Some(Self { id, name, avatar }))
    }
}

/// 对应 C# `linker.messenger.signin.SignInfo`（formatter 成员数 5；`Connection` 不上线）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInfo {
    pub machine_id: String,
    pub machine_name: String,
    pub group_id: String,
    pub version: String,
    /// `Dictionary<string,string>`：按插入顺序写出。
    pub args: Vec<(String, String)>,
}

impl SignInfo {
    /// 对应 `SignInfoFormatter.Serialize`（成员 5：MachineId, MachineName, GroupId, Version, Args）。
    pub fn serialize(&self) -> Vec<u8> {
        let mut w = MpWriter::new();
        w.object_header(Some(5));
        w.string(Some(&self.machine_id));
        w.string(Some(&self.machine_name));
        w.string(Some(&self.group_id));
        w.string(Some(&self.version));
        w.collection_header(Some(self.args.len()));
        for (k, v) in &self.args {
            w.string(Some(k));
            w.string(Some(v));
        }
        w.into_vec()
    }

    /// 对应 `SignInfoFormatter.Deserialize`。
    pub fn deserialize(data: &[u8]) -> Result<Option<Self>, String> {
        let mut r = MpReader::new(data);
        let Some(_count) = r.object_header()? else {
            return Ok(None);
        };
        let machine_id = r.string()?.unwrap_or_default();
        let machine_name = r.string()?.unwrap_or_default();
        let group_id = r.string()?.unwrap_or_default();
        let version = r.string()?.unwrap_or_default();
        let mut args = Vec::new();
        if let Some(n) = r.collection_header()? {
            args.reserve(n);
            for _ in 0..n {
                let k = r.string()?.unwrap_or_default();
                let v = r.string()?.unwrap_or_default();
                args.push((k, v));
            }
        }
        Ok(Some(Self {
            machine_id,
            machine_name,
            group_id,
            version,
            args,
        }))
    }
}

/// 对应 C# `linker.messenger.signin.SignInResponseInfo`（JSON：Status, MachineId, IP, Msg）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInResponseInfo {
    pub status: bool,
    pub machine_id: String,
    pub ip: Option<IpEndPoint>,
    pub msg: String,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0a}' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\u{0d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 对应 C# `System.Net.IPEndPoint.ToString()`（IPv4 `a.b.c.d:port`，IPv6 `[addr]:port`）。
pub fn ip_endpoint_to_string(ep: &IpEndPoint) -> String {
    match ep.addr {
        IpAddr::V4(_) => format!("{}:{}", ep.addr, ep.port),
        IpAddr::V6(_) => format!("[{}]:{}", ep.addr, ep.port),
    }
}

impl SignInResponseInfo {
    /// 对应 C# `resp.ToJson()`（`System.Text.Json` 默认选项 + `IPEndpointJsonConverter`）：
    /// `{"Status":true,"MachineId":"A","IP":"192.168.1.10:1024","Msg":""}`（属性顺序 Status, MachineId, IP, Msg）。
    pub fn to_csharp_json(&self) -> String {
        let ip = match &self.ip {
            Some(ep) => format!("\"{}\"", json_escape(&ip_endpoint_to_string(ep))),
            None => "null".to_string(),
        };
        format!(
            "{{\"Status\":{},\"MachineId\":\"{}\",\"IP\":{},\"Msg\":\"{}\"}}",
            if self.status { "true" } else { "false" },
            json_escape(&self.machine_id),
            ip,
            json_escape(&self.msg)
        )
    }

    /// 对应客户端 `serializer.Deserialize<string>(resp.Data).DeJson<SignInResponseInfo>()`。
    pub fn from_csharp_json(json: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("SignInResponseInfo JSON 解析失败：{e}"))?;
        let get = |name: &str| -> Option<serde_json::Value> {
            value
                .as_object()?
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let status = get("Status").and_then(|v| v.as_bool()).unwrap_or(false);
        let machine_id = get("MachineId")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let msg = get("Msg")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let ip = match get("IP") {
            Some(serde_json::Value::String(s)) => Some(parse_ip_endpoint(&s)?),
            _ => None,
        };
        Ok(Self {
            status,
            machine_id,
            ip,
            msg,
        })
    }

    /// 对应 `serializer.Serialize(resp.ToJson())`：MemoryPack 字符串。
    pub fn serialize_payload(&self) -> Vec<u8> {
        let json = self.to_csharp_json();
        let mut w = MpWriter::new();
        w.string(Some(&json));
        w.into_vec()
    }

    /// 对应客户端 `serializer.Deserialize<string>(resp.Data.Span).DeJson<SignInResponseInfo>()`。
    pub fn deserialize_payload(payload: &[u8]) -> Result<Self, String> {
        let mut r = MpReader::new(payload);
        let json = r
            .string()?
            .ok_or_else(|| "SignInResponseInfo payload 是 null 字符串".to_string())?;
        Self::from_csharp_json(&json)
    }
}

fn parse_ip_endpoint(s: &str) -> Result<IpEndPoint, String> {
    // "[v6]:port" 或 "v4:port"
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, port) = rest
            .split_once("]:")
            .ok_or_else(|| format!("IPEndPoint 字符串非法：{s:?}"))?;
        let addr: IpAddr = addr.parse().map_err(|e| format!("IPEndPoint 地址非法 {addr:?}：{e}"))?;
        let port: u16 = port.parse().map_err(|e| format!("IPEndPoint 端口非法 {port:?}：{e}"))?;
        return Ok(IpEndPoint { addr, port });
    }
    let (addr, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("IPEndPoint 字符串非法：{s:?}"))?;
    let addr: IpAddr = addr.parse().map_err(|e| format!("IPEndPoint 地址非法 {addr:?}：{e}"))?;
    let port: u16 = port.parse().map_err(|e| format!("IPEndPoint 端口非法 {port:?}：{e}"))?;
    Ok(IpEndPoint { addr, port })
}

/// 登录请求（`SignIn_V_1_3_1`=13，C# `SendReply` → `Reply=true`），整帧。
pub fn signin_request(request_id: u32, info: &SignInfo) -> Vec<u8> {
    MessageRequestWrap {
        timeout: 0,
        messenger_id: SIGNIN_V_1_3_1,
        request_id,
        reply: true,
        payload: info.serialize(),
    }
    .to_array()
}

/// 登录响应（`Code=OK`，payload = MemoryPack 的 JSON 字符串），整帧。
pub fn signin_response(request_id: u32, code: u8, resp: &SignInResponseInfo) -> Vec<u8> {
    MessageResponseWrap {
        code,
        request_id,
        payload: resp.serialize_payload(),
    }
    .to_array()
}

/// 对应 C# `linker.libs.VersionHelper.Compare(string, string, bool)`：
/// 去掉前导 `v` → 按 `.` 取 major/minor/build（缺省 0）→ major 补到 4 位、minor 补到 4 位、build 补到 3 位
/// （`while (x < 上限 && x > 0) x *= 10`，0 保持 0）→ 三段相加后相减；`abs` 取绝对值。
/// 实测（真 C# 2026-12-23）：`v2.0.22` vs `v1.9.8` = 420；`v1.9.7` vs `v1.9.8` = -100；
/// `v1.10.0` vs `v1.9.8` = -8800（C# 的补位算法把 10 补成 1000、9 补成 9000，所以 1.10.0 < 1.9.8）。
/// 无法解析的段按 0 处理（C# 会抛 `Version.Parse` 异常，这里回落成 0.0.0，登录时即「need v1.9.8+」）。
pub fn signin_version_compare(v1: &str, v2: &str, abs: bool) -> i32 {
    fn part(v: &str, idx: usize) -> i32 {
        let s = v.strip_prefix('v').unwrap_or(v);
        s.split('.').nth(idx).and_then(|x| x.parse::<i32>().ok()).unwrap_or(0)
    }
    let mut v1_major = part(v1, 0);
    let mut v1_minor = part(v1, 1);
    let mut v1_build = part(v1, 2);
    let mut v2_major = part(v2, 0);
    let mut v2_minor = part(v2, 1);
    let mut v2_build = part(v2, 2);
    while v1_major < 10000 && v1_major > 0 {
        v1_major *= 10;
    }
    while v2_major < 10000 && v2_major > 0 {
        v2_major *= 10;
    }
    while v1_minor < 1000 && v1_minor > 0 {
        v1_minor *= 10;
    }
    while v2_minor < 1000 && v2_minor > 0 {
        v2_minor *= 10;
    }
    while v1_build < 100 && v1_build > 0 {
        v1_build *= 10;
    }
    while v2_build < 100 && v2_build > 0 {
        v2_build *= 10;
    }
    let value = (v1_major + v1_minor + v1_build) - (v2_major + v2_minor + v2_build);
    if abs {
        value.abs()
    } else {
        value
    }
}

/// C# `SignInArgsMachineKeyClient.Invoke` 取不到唯一编号时的返回串（`SignInArgsTransfer.Invoke` 遇非空白即失败）。
pub const SIGNIN_ARG_MACHINE_KEY_FAIL: &str = "get machine key fail";

/// 对应 C# `SignInArgsTransfer.Invoke(host, args)`：客户端登录参数，按 `SignInArgsLevel` 降序
/// （`OrderByDescending` 是稳定排序，同 Level 保持注册顺序），`args.TryAdd` 语义 = 同键只留第一个：
/// 1. Top `SignInArgsGroupPasswordClient` → `signin-gpwd`；
/// 2. Default `SignInArgsSuperClient` → `signin-key` + `signin-password`；
/// 3. Default `SignInArgsMachineKeyClient` → `machineKey` + `machineStr`（`machineKey` 空白 → `Err("get machine key fail")`）；
/// 4. Default `SignInArgsVersionClient` → `version`；
/// 5. Default `SignInArgsUserIdClient` → `userid` + `avatar`。
/// 第 96 步补上 `SignInArgsNet`（`tunnelNet`，见 `crate::net_info::args_net_json`）；
/// 未移植：`SignInArgsAction`（Bottom，JSON 规则）。
/// 第 169 步：C# `ActionClientStore.ACTION_ARG_KEY`（`linker.messenger.store.file\action\ActionClientStore.cs:7`）= `"SNLTTY_ACTION_ARGS"`
/// —— `SignInArgsAction.Invoke` 往登录 args 里塞的键。
pub const ACTION_ARG_KEY: &str = "SNLTTY_ACTION_ARGS";

/// 第 169 步：C# `ActionClientStore.TryAddActionArg` 的 `args.TryAdd(ACTION_ARG_KEY, value)`：
/// 值非空白且该键还没在 args 里时才 push（C# `TryAdd` 语义）；返回是否写入。
pub fn push_action_arg(args: &mut Vec<(String, String)>, value: &str) -> bool {
    if value.trim().is_empty() {
        return false;
    }
    if args.iter().any(|(k, _)| k == ACTION_ARG_KEY) {
        return false;
    }
    args.push((ACTION_ARG_KEY.to_string(), value.to_string()));
    true
}

pub fn signin_client_args(
    group_password: &str,
    super_key: &str,
    super_password: &str,
    machine_key: &str,
    machine_str: &str,
    userid: &str,
    avatar: &str,
    tunnel_net_json: &str,
) -> Result<Vec<(String, String)>, String> {
    if machine_key.trim().is_empty() {
        return Err(SIGNIN_ARG_MACHINE_KEY_FAIL.to_string());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in [
        ("signin-gpwd", group_password),
        ("signin-key", super_key),
        ("signin-password", super_password),
        ("machineKey", machine_key),
        ("machineStr", machine_str),
        ("version", APP_VERSION),
        ("userid", userid),
        ("avatar", avatar),
        // C# `SignInArgsNet`（`Level = Default`，注册在 signin 那批之后 → 排在同级最后）：
        // `args.TryAdd("tunnelNet", new SignInArgsNetInfo{Lat,Lon,City}.ToJson())`
        ("tunnelNet", tunnel_net_json),
    ] {
        if !out.iter().any(|(k2, _)| k2 == k) {
            out.push((k.to_string(), v.to_string()));
        }
    }
    Ok(out)
}

/// 新机 ID（对齐 C# `SignInServerStore.NewId()` → MongoDB `ObjectId.NewObjectId().ToString()`）：
/// 24 位小写十六进制 = 4 字节秒级时间戳 + 5 字节进程随机 + 3 字节计数器（均大端）。
pub fn new_object_id(now_secs: u32, random5: [u8; 5], counter: u32) -> String {
    let c = counter & 0x00ff_ffff;
    format!(
        "{:08x}{:02x}{:02x}{:02x}{:02x}{:02x}{:06x}",
        now_secs, random5[0], random5[1], random5[2], random5[3], random5[4], c
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 客户端登录参数：键序 = C# `SignInArgsTransfer.Invoke` 的 Level 降序（Top 先），空 machineKey → 固定文案。
    #[test]
    fn signin_client_args_match_csharp_order() {
        let a = signin_client_args(
            "p1", "k", "p", "mk", "windows-11-any", "u1", "av",
            r#"{"Lat":0,"Lon":0,"City":""}"#,
        )
        .unwrap();
        let keys: Vec<&str> = a.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "signin-gpwd", "signin-key", "signin-password", "machineKey", "machineStr",
                "version", "userid", "avatar", "tunnelNet"
            ]
        );
        assert_eq!(a.iter().find(|(k, _)| k == "version").unwrap().1, APP_VERSION);
        assert_eq!(a.iter().find(|(k, _)| k == "signin-gpwd").unwrap().1, "p1");
        assert_eq!(a.iter().find(|(k, _)| k == "machineStr").unwrap().1, "windows-11-any");
        // 空白 machineKey → C# `SignInArgsMachineKeyClient` 的失败文案（`IsNullOrWhiteSpace`）
        assert_eq!(
            signin_client_args("", "k", "p", "", "", "u1", "av", "{}"),
            Err("get machine key fail".to_string())
        );
        assert_eq!(
            signin_client_args("", "k", "p", "  ", "", "u1", "av", "{}"),
            Err("get machine key fail".to_string())
        );
        // 空 gpwd 照发（服务端空白不改写分组）
        let b = signin_client_args("", "k", "p", "mk", "s", "", "", "{}").unwrap();
        assert_eq!(b.iter().find(|(k, _)| k == "signin-gpwd").unwrap().1, "");
    }

    /// C# `VersionHelper.Compare` 实测值（artifacts/vcheck 用真 `VersionHelper.cs` 跑出来的）。
    #[test]
    fn signin_version_compare_matches_csharp() {
        assert_eq!(signin_version_compare("v2.0.22", "v1.9.8", false), 420);
        assert_eq!(signin_version_compare("v1.9.7", "v1.9.8", false), -100);
        assert_eq!(signin_version_compare("v1.9.8", "v1.9.8", false), 0);
        assert_eq!(signin_version_compare("v1.10.0", "v1.9.8", false), -8800);
        assert_eq!(signin_version_compare("v0.1.0", "v1.9.8", false), -18800);
        assert_eq!(signin_version_compare("1.0.0", "v1.9.8", false), -9800);
        assert_eq!(signin_version_compare("v3.4.5", "v2.9.99", false), 4510);
        assert_eq!(signin_version_compare("v1.9.8", "v2.0.22", true), 420);
        assert_eq!(signin_version_compare("v2.0.22", "v2.0.22", true), 0);
        // 无法解析 → 0.0.0
        assert_eq!(signin_version_compare("", "v1.9.8", false), -19800);
    }

    #[test]
    fn sign_info_and_request_match_csharp_bytes() {
        let info = SignInfo {
            machine_id: "A".to_string(),
            machine_name: "A-pc".to_string(),
            group_id: "default".to_string(),
            version: "1.0.0".to_string(),
            args: vec![("k".to_string(), "v".to_string())],
        };
        let payload = info.serialize();
        // 对象头 5；"A"=feffffff 01000000 41；"A-pc"=fbffffff 04000000 ...；"default"=f8ffffff 07000000 ...
        assert!(hex(&payload).starts_with("05feffffff0100000041fbffffff04000000412d7063"));
        assert!(hex(&payload).ends_with("feffffff010000006bfeffffff0100000076"));
        assert_eq!(SignInfo::deserialize(&payload).unwrap().unwrap(), info);

        let frame = signin_request(0x1122_3350, &info);
        assert!(hex(&frame).starts_with("4f00000010503322110d0005feffffff0100000041"));
        let wrap = MessageRequestWrap::from_array(&frame[4..]).unwrap();
        assert_eq!(wrap.messenger_id, SIGNIN_V_1_3_1);
        assert_eq!(wrap.request_id, 0x1122_3350);
        assert!(wrap.reply);
        assert_eq!(SignInfo::deserialize(&wrap.payload).unwrap().unwrap(), info);
    }

    #[test]
    fn signin_response_json_and_frame_match_csharp() {
        let resp = SignInResponseInfo {
            status: true,
            machine_id: "A".to_string(),
            ip: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                port: 1024,
            }),
            msg: String::new(),
        };
        // C# 实测：{"Status":true,"MachineId":"A","IP":"192.168.1.10:1024","Msg":""}
        assert_eq!(
            resp.to_csharp_json(),
            "{\"Status\":true,\"MachineId\":\"A\",\"IP\":\"192.168.1.10:1024\",\"Msg\":\"\"}"
        );
        let payload = resp.serialize_payload();
        // MemoryPack 字符串：-66 = -(65+1)，随后 utf16 长 65
        assert!(hex(&payload).starts_with("beffffff41000000"));
        assert_eq!(
            SignInResponseInfo::deserialize_payload(&payload).unwrap(),
            resp
        );
        let frame = signin_response(0x1122_3350, 0, &resp);
        assert!(hex(&frame).starts_with("4f000000010050332211beffffff41000000"));
        let wrap = MessageResponseWrap::from_array(&frame[4..]).unwrap();
        assert_eq!(wrap.code, 0);
        assert_eq!(wrap.request_id, 0x1122_3350);
        assert_eq!(
            SignInResponseInfo::deserialize_payload(&wrap.payload).unwrap(),
            resp
        );
        // 失败状态 + 无 IP + 中文消息
        let failed = SignInResponseInfo {
            status: false,
            machine_id: "A".to_string(),
            ip: None,
            msg: "分组密码错误".to_string(),
        };
        let json = failed.to_csharp_json();
        assert_eq!(
            json,
            "{\"Status\":false,\"MachineId\":\"A\",\"IP\":null,\"Msg\":\"分组密码错误\"}"
        );
        assert_eq!(
            SignInResponseInfo::from_csharp_json(&json).unwrap(),
            failed
        );
    }

    #[test]
    fn new_object_id_is_24_hex() {
        let id = new_object_id(0x65ab_cdef, [1, 2, 3, 4, 5], 0x0012_3456);
        assert_eq!(id, "65abcdef0102030405123456");
        assert_eq!(id.len(), 24);
        // 计数器只取低 24 位
        let id2 = new_object_id(1, [0xaa; 5], 0xff12_3456);
        assert_eq!(id2, "00000001aaaaaaaaaa123456");
    }

    /// 对外版本号必须能过 C# 服务端的 `SignInArgsVersionServer`（`Compare(v, "v1.9.8") >= 0`）。
    /// 这里照 C# `VersionHelper.Compare` 的补齐规则算一遍（major ×10 到 5 位、minor ×10 到 4 位、build ×10 到 3 位）。
    #[test]
    fn app_version_passes_csharp_min_version_check() {
        fn csharp_compare(v1: &str, v2: &str) -> i32 {
            let parse = |s: &str| -> (i32, i32, i32) {
                let s = s.trim_start_matches('v');
                let mut it = s.split('.').map(|x| x.parse::<i32>().unwrap_or(0));
                (
                    it.next().unwrap_or(0),
                    it.next().unwrap_or(0),
                    it.next().unwrap_or(0),
                )
            };
            let scale = |mut n: i32, limit: i32| {
                while n < limit && n > 0 {
                    n *= 10;
                }
                n
            };
            let (a1, b1, c1) = parse(v1);
            let (a2, b2, c2) = parse(v2);
            (scale(a1, 10000) + scale(b1, 1000) + scale(c1, 100))
                - (scale(a2, 10000) + scale(b2, 1000) + scale(c2, 100))
        }
        assert!(csharp_compare(APP_VERSION, "v1.9.8") >= 0);
        // 反例：crate 自带的 0.1.0 过不了（这正是当初会被拒的原因）
        assert!(csharp_compare("v0.1.0", "v1.9.8") < 0);
    }

    /// 登录附加消息（7/15/16/17/19）的 MemoryPack 布局：黄金向量来自 `tools/cs-relay-vectors`。
    #[test]
    fn signin_extras_match_csharp_vectors() {
        // CheckSuper：`KeyValuePair<string,string>`（两串无对象头）
        let mut w = MpWriter::new();
        w.string(Some("snltty"));
        w.string(Some("snltty"));
        assert_eq!(
            hex(&w.into_vec()),
            "f9ffffff06000000736e6c747479f9ffffff06000000736e6c747479"
        );
        // Offlines：`List<string>`（集合头 2 + 两串）
        let mut w = MpWriter::new();
        w.strings(&["A".to_string(), "B".to_string()]);
        let list_bytes = w.into_vec();
        assert_eq!(
            hex(&list_bytes),
            "02000000feffffff0100000041feffffff0100000042"
        );
        let mut r = MpReader::new(&list_bytes);
        assert_eq!(
            r.strings().unwrap().unwrap(),
            vec!["A".to_string(), "B".to_string()]
        );
        // Exp：空 `string[]`
        let mut w = MpWriter::new();
        w.strings(&[]);
        assert_eq!(hex(&w.into_vec()), "00000000");
        // Version：单串
        let mut w = MpWriter::new();
        w.string(Some("v2.0.22"));
        assert_eq!(hex(&w.into_vec()), "f8ffffff0700000076322e302e3232");
        // PushArg：`SignInPushArgInfo`（对象头 2 + Key + Value）
        let info = SignInPushArgInfo {
            key: "tunnelNet".to_string(),
            value: "{}".to_string(),
        };
        let b = info.serialize();
        assert_eq!(b[0], 2);
        assert_eq!(SignInPushArgInfo::deserialize(&b).unwrap().unwrap(), info);
        // null 对象头 0xFF → None
        assert!(SignInPushArgInfo::deserialize(&[0xFF]).unwrap().is_none());
    }

    #[test]
    fn push_action_arg_matches_csharp_try_add_action_arg() {
        // 空值不写（C# `ActionClientStore.TryAddActionArg` 三段都没命中就不 TryAdd）
        let mut a: Vec<(String, String)> = vec![];
        assert!(!push_action_arg(&mut a, ""));
        assert!(!push_action_arg(&mut a, "   "));
        assert!(a.is_empty());
        // 非空写一次
        assert!(push_action_arg(&mut a, "dyn-arg"));
        assert_eq!(
            a,
            vec![("SNLTTY_ACTION_ARGS".to_string(), "dyn-arg".to_string())]
        );
        // 键已存在 → `TryAdd` 不改写
        assert!(!push_action_arg(&mut a, "other"));
        assert_eq!(a[0].1, "dyn-arg");
        // 与 `signin_client_args` 拼出的 args 一起用
        let mut args = signin_client_args("", "", "", "mk", "ws-1", "", "", "").unwrap();
        let n = args.len();
        assert!(push_action_arg(&mut args, "static-arg"));
        assert_eq!(args.len(), n + 1);
        assert_eq!(args.last().unwrap().0, ACTION_ARG_KEY);
    }
}
