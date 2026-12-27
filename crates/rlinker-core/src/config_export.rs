//! C# `ConfigApiController`（`linker.messenger.store.file\ConfigApiController.cs`）里**纯逻辑**的部分（第 157 步）：
//!
//! - `ConfigExportInfo` 解析（`ConfigApiController.cs:424-444`）；
//! - `AccessStore.AssignAccess`（`api\AccessStore.cs:45-56`）；
//! - 导出 JSON 拼装 = `GetConfig`（`:258-301`）＋ `Copy` 的外层（`:121-140`），含 `OnlyNode` / `Single` 行为；
//! - `ShareGroup` / `JoinGroup` 的对称加密（`:303-341`，口令 `Helper.GlobalString = "snltty"`，
//!   与中继握手同一个 `AesCrypto`：AES-128-CBC + ANSIX923，见 [`crate::relay_signal`]）。
//!
//! ★ `.NET BitArray` 的 `System.Text.Json` 形态实测是 **bool 数组**（第 85~86 步 `artifacts\bitsjson`），
//! 所以请求里的 `Access` 按 bool 数组解析；这里也兼容我们自己的落盘形态 `{len, words}`。

use crate::access_signal::{BitArrayWire, ACCESS_VALUE_COUNT};
use crate::relay_signal::{b64_decode, b64_encode, relay_decode, relay_encode};
use serde_json::{json, Value};

/// C# `Helper.GlobalString`（`linker.libs\Helper.cs:18`）—— `CryptoFactory.CreateSymmetric` 的口令。
pub const EXPORT_PASSWORD: &str = "snltty";

/// C# `ApiClientInfo.WebRoot` 默认值（`linker.messenger.api\IApiStore.cs:18`）。
pub const DEFAULT_WEB_ROOT: &str = "./web/";

/// 大小写不敏感的字段读取（C# `System.Text.Json` 默认 PascalCase，我们不挑大小写）。
fn get_ci<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, val)| val)
}

fn str_ci(v: &Value, key: &str) -> String {
    get_ci(v, key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn bool_ci(v: &Value, key: &str) -> bool {
    get_ci(v, key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn i32_ci(v: &Value, key: &str) -> i32 {
    get_ci(v, key).and_then(|x| x.as_i64()).unwrap_or(0) as i32
}

/// C# `ConfigExportInfo`（`ConfigApiController.cs:424-444`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigExportRequest {
    pub name: String,
    pub api_password: String,
    pub web_port: i32,
    pub single: bool,
    /// C# `BitArray Access`（JSON bool 数组；缺省为 `None` = 空 BitArray，长度 0）
    pub access: Option<BitArrayWire>,
    pub full_access: bool,
    pub relay: bool,
    pub updater: bool,
    pub server: bool,
    /// C# `Super`（是否带 `SuperKey`/`SuperPassword`）
    pub super_: bool,
    pub group: bool,
    pub tunnel: bool,
}

impl ConfigExportRequest {
    pub fn from_json(v: &Value) -> Self {
        Self {
            name: str_ci(v, "Name"),
            api_password: str_ci(v, "ApiPassword"),
            web_port: i32_ci(v, "WebPort"),
            single: bool_ci(v, "Single"),
            access: get_ci(v, "Access").and_then(bit_array_from_json),
            full_access: bool_ci(v, "FullAccess"),
            relay: bool_ci(v, "Relay"),
            updater: bool_ci(v, "Updater"),
            server: bool_ci(v, "Server"),
            super_: bool_ci(v, "Super"),
            group: bool_ci(v, "Group"),
            tunnel: bool_ci(v, "Tunnel"),
        }
    }
}

/// `.NET BitArray` 的 JSON 形态：**bool 数组**（也接受 `{len, words}`）。
pub fn bit_array_from_json(v: &Value) -> Option<BitArrayWire> {
    if let Some(arr) = v.as_array() {
        let on: Vec<usize> = arr
            .iter()
            .enumerate()
            .filter(|(_, x)| x.as_bool().unwrap_or(false))
            .map(|(i, _)| i)
            .collect();
        return Some(BitArrayWire::from_bits(arr.len() as i32, &on));
    }
    if v.is_object() {
        return serde_json::from_value::<BitArrayWire>(v.clone()).ok();
    }
    None
}

/// `.NET BitArray` → JSON（**bool 数组**，与 C# `System.Text.Json` 一致）。
pub fn bit_array_to_json(b: &BitArrayWire) -> Value {
    let n = if b.len < 0 { 0 } else { b.len as usize };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(Value::Bool(b.get(i)));
    }
    Value::Array(out)
}

fn set_bit(b: &mut BitArrayWire, i: usize) {
    let w = i / 32;
    if b.words.len() <= w {
        b.words.resize(w + 1, 0);
    }
    b.words[w] |= 1u32 << (i % 32);
}

/// `.NET BitArray.PadRight(length, value)`：**不够才补，不截断**（`Count >= length` 时原样返回）。
pub fn pad_right(b: &BitArrayWire, len: i32, fill: bool) -> BitArrayWire {
    if b.len.max(0) >= len.max(0) {
        return b.clone();
    }
    let target = len.max(0);
    let mut out = BitArrayWire {
        len: target,
        words: Vec::new(),
    };
    let keep = b.len.max(0).min(target);
    for i in 0..keep as usize {
        if b.get(i) {
            set_bit(&mut out, i);
        }
    }
    if fill {
        for i in keep as usize..target as usize {
            set_bit(&mut out, i);
        }
    }
    out
}

/// `.NET BitArray.And(other)`（取 `len` 较小的那个长度）。
pub fn and_bits(a: &BitArrayWire, b: &BitArrayWire) -> BitArrayWire {
    let len = a.len.max(0).min(b.len.max(0));
    let mut out = BitArrayWire {
        len,
        words: Vec::new(),
    };
    for i in 0..len as usize {
        if a.get(i) && b.get(i) {
            set_bit(&mut out, i);
        }
    }
    out
}

/// C# `AccessStore.AssignAccess(BitArray access)`（`api\AccessStore.cs:45-56`）：
///
/// ```csharp
/// if (AccessBits.Count != access.Length) {      // AccessBits.Count 已被 getter 补到 Accesss.Count = 66
///     int maxLength = Math.Max(AccessBits.Count, access.Length);
///     AccessBits = AccessBits.PadRight(maxLength, FullAccess);
///     access = access.PadRight(maxLength, false);
/// }
/// return access.And(AccessBits);
/// ```
pub fn assign_access(
    self_full: bool,
    self_bits: &BitArrayWire,
    export_bits: &BitArrayWire,
) -> BitArrayWire {
    let mut mine = pad_right(self_bits, ACCESS_VALUE_COUNT as i32, self_full);
    let mut theirs = export_bits.clone();
    if mine.len != theirs.len {
        let max = mine.len.max(theirs.len);
        mine = pad_right(&mine, max, self_full);
        theirs = pad_right(&theirs, max, false);
    }
    and_bits(&theirs, &mine)
}

/// 导出时的「本机客户端配置」快照（C# `config.Data.Client` 里 `GetConfig` 用得到的字段）。
#[derive(Clone, Debug, Default)]
pub struct ExportSource {
    pub id: String,
    pub name: String,
    pub api_password: String,
    pub web_port: i32,
    pub web_root: String,
    pub full_access: bool,
    pub access_bits: BitArrayWire,
    pub group_id: String,
    pub group_password: String,
    pub server_host: String,
    pub server_host1: String,
    pub server_hosts: Vec<String>,
    pub userid: String,
    pub super_key: String,
    pub super_password: String,
    /// C# `ConfigClientInfo.OnlyNode`
    pub only_node: bool,
    /// C# `UpdaterConfigClientInfo.Sync2Server`
    pub updater_sync2_server: bool,
}

/// C# `ConfigApiController.GetConfig`（`:258-301`）＋ `Copy`（`:121-140`）的 `{Client, Common}`：
///
/// - `Single || OnlyNode` → `Id = new_id`（服务端 `12 NewId`）、`Name = 导出参数 Name`；否则两者空串；
/// - `!OnlyNode` → `CApi.ApiPassword = 导出参数 ApiPassword`（`OnlyNode` 时保留本机值）；
/// - `CApi.WebPort = 导出参数 WebPort`；
/// - `AccessBits = AssignAccess(导出参数 Access)`、`FullAccess = 导出参数 FullAccess && 本机 FullAccess`；
/// - `Server` → `Servers = [本机那一条]`（`Super` 才带 `SuperKey/SuperPassword`），否则 `Servers = []`；
/// - `Group` → `Groups = [本机组]`，否则 `Groups = []`；
/// - `Updater` → `{Sync2Server}`，否则 `{}`；
/// - `Common = { Install: true, Modes: ["client"] }`。
pub fn export_json(src: &ExportSource, req: &ConfigExportRequest, new_id: &str) -> Value {
    let (id, name) = if req.single || src.only_node {
        (new_id.to_string(), req.name.clone())
    } else {
        (String::new(), String::new())
    };
    let api_password = if src.only_node {
        src.api_password.clone()
    } else {
        req.api_password.clone()
    };
    let web_root = if src.web_root.is_empty() {
        DEFAULT_WEB_ROOT.to_string()
    } else {
        src.web_root.clone()
    };
    let empty = BitArrayWire::default();
    let access_bits = assign_access(
        src.full_access,
        &src.access_bits,
        req.access.as_ref().unwrap_or(&empty),
    );

    let servers: Vec<Value> = if req.server {
        let mut s = serde_json::Map::new();
        s.insert("Name".into(), json!(""));
        s.insert("Host".into(), json!(src.server_host));
        s.insert("Host1".into(), json!(src.server_host1));
        s.insert("Hosts".into(), json!(src.server_hosts));
        s.insert("UserId".into(), json!(src.userid));
        if req.super_ {
            s.insert("SuperKey".into(), json!(src.super_key));
            s.insert("SuperPassword".into(), json!(src.super_password));
        } else {
            s.insert("SuperKey".into(), json!(""));
            s.insert("SuperPassword".into(), json!(""));
        }
        vec![Value::Object(s)]
    } else {
        Vec::new()
    };

    let groups: Vec<Value> = if req.group {
        vec![json!({
            "Id": src.group_id,
            "Name": src.group_id,
            "Password": src.group_password,
        })]
    } else {
        Vec::new()
    };

    let updater = if req.updater {
        json!({ "Sync2Server": src.updater_sync2_server })
    } else {
        json!({})
    };

    json!({
        "Client": {
            "Id": id,
            "Name": name,
            "CApi": {
                "ApiPassword": api_password,
                "WebPort": req.web_port,
                "WebRoot": web_root,
            },
            "AccessBits": bit_array_to_json(&access_bits),
            "FullAccess": req.full_access && src.full_access,
            "Groups": groups,
            "Servers": servers,
            "Updater": updater,
        },
        "Common": {
            "Install": true,
            "Modes": ["client"],
        }
    })
}

/// C# `ConfigApiController.Copy`：`Convert.ToBase64String(UTF8(ToJson({Client, Common})))`。
pub fn export_base64(src: &ExportSource, req: &ConfigExportRequest, new_id: &str) -> String {
    let v = export_json(src, req, new_id);
    b64_encode(v.to_string().as_bytes())
}

/// C# `ShareGroupInfo`（`ConfigApiController.cs:371-376`）的 JSON：`{Server, Id, Pwd}`（`Server` 为 `null`）。
pub fn share_group_json(id: &str, pwd: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"{{"Server":null,"Id":{},"Pwd":{}}}"#,
        q(id),
        q(pwd)
    )
}

/// C# `ConfigApiController.ShareGroup`：`Convert.ToBase64String(AesCrypto("snltty").Encode(UTF8(ShareGroupInfo JSON)))`。
pub fn share_group_encode(id: &str, pwd: &str) -> String {
    b64_encode(&relay_encode(
        EXPORT_PASSWORD,
        share_group_json(id, pwd).as_bytes(),
    ))
}

/// C# `ConfigApiController.JoinGroup` 的解码半：base64 → `AesCrypto` 解密 → `ShareGroupInfo` → `(Id, Pwd)`。
pub fn share_group_decode(b64: &str) -> Option<(String, String)> {
    let raw = b64_decode(b64.trim())?;
    let plain = relay_decode(EXPORT_PASSWORD, &raw)?;
    let v: Value = serde_json::from_slice(&plain).ok()?;
    let id = get_ci(&v, "Id")?.as_str()?.to_string();
    let pwd = get_ci(&v, "Pwd")?.as_str()?.to_string();
    Some((id, pwd))
}

// ==================== `ExportResolver`（`ResolverType = 222`，第 158 步） ====================

/// C# `linker.libs\ResolverType.Export` = 222（控制端口按首字节分流）。
pub const EXPORT_RESOLVER_TYPE: u8 = 222;
/// C# `ExportSaveType.Save` = 0
pub const EXPORT_SAVE: u8 = 0;
/// C# `ExportSaveType.Get` = 1
pub const EXPORT_GET: u8 = 1;

/// C# `ExportSaveInfo` 的 JSON：`{"Type":0,"Value":"..."}`（`ExportSaveType : byte` → System.Text.Json 写数字）。
pub fn export_save_info_json(kind: u8, value: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    format!(r#"{{"Type":{},"Value":{}}}"#, kind, q(value))
}

/// 解析 `ExportSaveInfo` JSON（C# `DeJson<ExportSaveInfo>()`，字段大小写不敏感；`Type` 缺省 0）。
pub fn parse_export_save_info(json: &str) -> Option<(u8, String)> {
    let v: Value = serde_json::from_str(json).ok()?;
    let kind = get_ci(&v, "Type").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
    let value = get_ci(&v, "Value")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Some((kind, value))
}

/// C# `ISerializer.Serialize<string>`（MemoryPack 字符串）——把 `ExportSaveInfo` JSON 打成载荷。
pub fn export_save_payload(kind: u8, value: &str) -> Vec<u8> {
    let mut w = crate::memorypack::MpWriter::new();
    w.string(Some(&export_save_info_json(kind, value)));
    w.into_vec()
}

/// 请求帧：`[u32 LE 长度][载荷]`（= C# `Save` 客户端发的形状）。
///
/// ★ C# 的 `Get` 客户端**漏了 4 字节长度前缀**，而它自己的 `Resolve` 又是先读 `[u32 len]` 的 →
/// 对不上（实测 3s 超时返回空串）。这里**不复制这个缺陷**，`Save` / `Get` 两端统一用本帧。
pub fn export_request_frame(kind: u8, value: &str) -> Vec<u8> {
    let payload = export_save_payload(kind, value);
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// 解析请求帧（从 `[u32 len]` 起）→ `(kind, value)`。
pub fn parse_export_request(frame: &[u8]) -> Option<(u8, String)> {
    if frame.len() < 4 {
        return None;
    }
    let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    let payload = frame.get(4..4 + len)?;
    let mut r = crate::memorypack::MpReader::new(payload);
    let json = r.string().ok()??;
    parse_export_save_info(&json)
}

/// C# 应答：`serializer.Serialize(string)` = MemoryPack 字符串（**无长度前缀**）。
pub fn export_reply(text: &str) -> Vec<u8> {
    let mut w = crate::memorypack::MpWriter::new();
    w.string(Some(text));
    w.into_vec()
}

/// 解析 C# 应答（MemoryPack 字符串）；空/坏数据 → `None`。
pub fn parse_export_reply(bytes: &[u8]) -> Option<String> {
    let mut r = crate::memorypack::MpReader::new(bytes);
    r.string().ok().flatten()
}

/// C# `Guid.NewGuid().ToString()` 形状的缓存键：`8-4-4-4-12` 小写 hex。
/// （键只在本机缓存里用、不跨 .NET 解释，所以不照 .NET `Guid` 的字段字节序。）
pub fn new_guid_string(random16: &[u8; 16]) -> String {
    let h = |s: &[u8]| -> String { s.iter().map(|x| format!("{x:02x}")).collect() };
    format!(
        "{}-{}-{}-{}-{}",
        h(&random16[0..4]),
        h(&random16[4..6]),
        h(&random16[6..8]),
        h(&random16[8..10]),
        h(&random16[10..16])
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C# `AccessStore.AssignAccess`：长度不同两边补齐后 `And`；`FullAccess` 时自己那侧全 1。
    #[test]
    fn assign_access_matches_csharp() {
        // 自己 FullAccess=true、bits 空（长度 0）→ 补到 66 全 1
        let mine = BitArrayWire::default();
        let theirs = BitArrayWire::from_bits(4, &[0, 2]);
        let got = assign_access(true, &mine, &theirs);
        assert_eq!(got.len, 66);
        assert!(got.get(0) && got.get(2));
        assert!(!got.get(1) && !got.get(3));
        assert!(!got.get(64), "对方没开的位不会变 true");

        // 自己 FullAccess=false、bits 只开 0/1 → 交集
        let mine = BitArrayWire::from_bits(66, &[0, 1]);
        let theirs = BitArrayWire::from_bits(66, &[1, 2]);
        let got = assign_access(false, &mine, &theirs);
        assert_eq!(got.len, 66);
        assert!(!got.get(0) && got.get(1) && !got.get(2));

        // 对方更长（> 66）：两边都补到对方长度（自己用 FullAccess 补）
        // ★ `mine` 用空（len=0 = C# 的 `accessBits == null`）→ 按 `Accesss.Count`(66) 用 FullAccess 补满
        let mine = BitArrayWire::default();
        let theirs = BitArrayWire::from_bits(70, &[0, 69]);
        let got = assign_access(true, &mine, &theirs);
        assert_eq!(got.len, 70, "max(66, 70)");
        assert!(got.get(0));
        assert!(got.get(69), "对方第 69 位、自己 FullAccess 补齐 → true");

        // 自己更长：对方用 false 补
        let mine = BitArrayWire::from_bits(70, &[0, 69]);
        let theirs = BitArrayWire::from_bits(66, &[0]);
        let got = assign_access(false, &mine, &theirs);
        assert_eq!(got.len, 70);
        assert!(got.get(0));
        assert!(!got.get(69), "对方只有 66 位 → 补 false");
    }

    /// bool 数组 ↔ `BitArrayWire`（`.NET BitArray` 的 JSON 形态）。
    #[test]
    fn bit_array_json_is_bool_array() {
        let b = BitArrayWire::from_bits(5, &[0, 3]);
        let j = bit_array_to_json(&b);
        assert_eq!(j, json!([true, false, false, true, false]));
        let back = bit_array_from_json(&j).unwrap();
        assert_eq!(back, b);
        // 空的
        assert_eq!(bit_array_to_json(&BitArrayWire::default()), json!([]));
        assert_eq!(bit_array_from_json(&json!([])).unwrap().len, 0);
        // 兼容 `{len, words}`
        assert_eq!(bit_array_from_json(&json!({"len":5,"words":[9]})).unwrap(), b);
        // 其它类型 → None
        assert!(bit_array_from_json(&json!("x")).is_none());
    }

    /// C# `GetConfig` + `Copy`：`OnlyNode` / `Single` / `Server` / `Super` / `Group` / `Updater` 各分支。
    #[test]
    fn export_json_matches_csharp_getconfig() {
        let src = ExportSource {
            id: "OLD".into(),
            name: "oldname".into(),
            api_password: "selfpw".into(),
            web_port: 1804,
            web_root: String::new(),
            full_access: true,
            access_bits: BitArrayWire::default(),
            group_id: "g1".into(),
            group_password: "gp".into(),
            server_host: "1.2.3.4".into(),
            server_host1: "5.6.7.8".into(),
            server_hosts: vec!["h9".into()],
            userid: "u1".into(),
            super_key: "sk".into(),
            super_password: "sp".into(),
            only_node: false,
            updater_sync2_server: true,
        };
        // 1) 普通导出：Id/Name 清空、ApiPassword 用参数、Servers/Groups 按 Server/Group 开关
        let req = ConfigExportRequest::from_json(&json!({
            "Name": "n-new", "ApiPassword": "pw2", "WebPort": 1806,
            "FullAccess": true, "Access": [true, false, true],
            "Server": true, "Super": false, "Group": true, "Updater": true
        }));
        let v = export_json(&src, &req, "NEWID");
        assert_eq!(v["Client"]["Id"], json!(""), "非 Single/OnlyNode → Id 清空");
        assert_eq!(v["Client"]["Name"], json!(""));
        assert_eq!(v["Client"]["CApi"]["ApiPassword"], json!("pw2"));
        assert_eq!(v["Client"]["CApi"]["WebPort"], json!(1806));
        assert_eq!(v["Client"]["CApi"]["WebRoot"], json!("./web/"), "空 → 默认");
        assert_eq!(v["Client"]["FullAccess"], json!(true));
        // `AssignAccess` 会把自己那侧补到 `Accesss.Count`(66) 再 `And` → 结果长度 66（C# 同）
        let ab = v["Client"]["AccessBits"].as_array().unwrap();
        assert_eq!(ab.len(), 66, "结果长度 = Accesss.Count = 66");
        assert!(ab[0].as_bool().unwrap() && ab[2].as_bool().unwrap());
        assert!(!ab[1].as_bool().unwrap());
        assert_eq!(v["Client"]["Servers"][0]["Host"], json!("1.2.3.4"));
        assert_eq!(v["Client"]["Servers"][0]["Host1"], json!("5.6.7.8"));
        assert_eq!(v["Client"]["Servers"][0]["Hosts"], json!(["h9"]));
        assert_eq!(v["Client"]["Servers"][0]["UserId"], json!("u1"));
        assert_eq!(v["Client"]["Servers"][0]["SuperKey"], json!(""), "Super=false 不带");
        assert_eq!(v["Client"]["Groups"][0]["Id"], json!("g1"));
        assert_eq!(v["Client"]["Groups"][0]["Password"], json!("gp"));
        assert_eq!(v["Client"]["Updater"], json!({"Sync2Server": true}));
        assert_eq!(v["Common"], json!({"Install": true, "Modes": ["client"]}));

        // 2) Single → Id=新 Id、Name=参数；Server=false → Servers=[]；Group=false → Groups=[]；Updater=false → {}
        let req = ConfigExportRequest::from_json(&json!({
            "Name": "node-x", "ApiPassword": "pw3", "WebPort": 1804,
            "Single": true, "FullAccess": false, "Access": [true, true, true],
            "Server": false, "Group": false, "Updater": false
        }));
        let v = export_json(&src, &req, "NEWID");
        assert_eq!(v["Client"]["Id"], json!("NEWID"));
        assert_eq!(v["Client"]["Name"], json!("node-x"));
        assert_eq!(v["Client"]["Servers"], json!([]));
        assert_eq!(v["Client"]["Groups"], json!([]));
        assert_eq!(v["Client"]["Updater"], json!({}));
        assert_eq!(v["Client"]["FullAccess"], json!(false));

        // 3) OnlyNode：Id=新 Id、Name=参数；**ApiPassword 保留本机值**
        let mut only = src.clone();
        only.only_node = true;
        let req = ConfigExportRequest::from_json(&json!({
            "Name": "onlynode", "ApiPassword": "IGNORED", "WebPort": 1804, "Super": true, "Server": true
        }));
        let v = export_json(&only, &req, "NODEID");
        assert_eq!(v["Client"]["Id"], json!("NODEID"));
        assert_eq!(v["Client"]["Name"], json!("onlynode"));
        assert_eq!(v["Client"]["CApi"]["ApiPassword"], json!("selfpw"), "OnlyNode 保留本机口令");
        assert_eq!(v["Client"]["Servers"][0]["SuperKey"], json!("sk"), "Super=true 带");
        assert_eq!(v["Client"]["Servers"][0]["SuperPassword"], json!("sp"));
    }

    /// `ShareGroup` / `JoinGroup`：AES-128-CBC(ANSIX923, 口令 "snltty") + base64 往返。
    #[test]
    fn share_group_roundtrip_matches_csharp() {
        let b64 = share_group_encode("group-1", "pwd-2");
        // 解密后是 `{"Server":null,"Id":"group-1","Pwd":"pwd-2"}`
        let plain = relay_decode(EXPORT_PASSWORD, &b64_decode(&b64).unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            r#"{"Server":null,"Id":"group-1","Pwd":"pwd-2"}"#
        );
        assert_eq!(
            share_group_decode(&b64),
            Some(("group-1".to_string(), "pwd-2".to_string()))
        );
        // 键名大小写不敏感 / 坏输入
        assert_eq!(share_group_decode("not-base64!!"), None);
        assert_eq!(share_group_decode(""), None);
    }

    /// 第 158 步：`ExportResolver` 帧 / 应答 / `ExportSaveInfo` JSON / Guid 形状键。
    #[test]
    fn export_resolver_wire_format_roundtrip() {
        assert_eq!(EXPORT_RESOLVER_TYPE, 222);
        assert_eq!(
            export_save_info_json(EXPORT_GET, "abc"),
            r#"{"Type":1,"Value":"abc"}"#
        );
        assert_eq!(
            parse_export_save_info(r#"{"type":0,"value":"v"}"#),
            Some((0, "v".to_string()))
        );
        assert_eq!(parse_export_save_info("not json"), None);

        // 请求帧：[u32 LE len][MemoryPack 字符串(JSON)]
        let frame = export_request_frame(EXPORT_SAVE, "hello-世界");
        let len = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(len, frame.len() - 4, "长度前缀 = 载荷长度");
        assert_eq!(
            parse_export_request(&frame),
            Some((EXPORT_SAVE, "hello-世界".to_string()))
        );
        assert_eq!(
            parse_export_request(&export_request_frame(EXPORT_GET, "k-1")),
            Some((EXPORT_GET, "k-1".to_string()))
        );
        // 截断的帧 → None
        assert_eq!(parse_export_request(&frame[..frame.len() - 1]), None);
        assert_eq!(parse_export_request(&[]), None);

        // 应答（MemoryPack 字符串，无长度前缀）
        let r = export_reply("value-1");
        assert_eq!(parse_export_reply(&r), Some("value-1".to_string()));
        assert_eq!(parse_export_reply(&[]), None);

        // Guid 形状：8-4-4-4-12 小写 hex
        let g = new_guid_string(&[0xab; 16]);
        assert_eq!(g, "abababab-abab-abab-abab-abababababab");
        assert_eq!(g.len(), 36);
    }
}
