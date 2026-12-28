//! 对应 C# `linker.messenger.action`（`ActionMessengerIds` 3601~3604）——「自定义验证参数」。
//!
//! | id | 名字 | 载荷 → 应答 |
//! |---|---|---|
//! | 3601 / 3602 | `Get` / `GetForward` | 3601 回 `string`（静态验证参数）；3602 载荷 `string(目标)` → `SendReply 3601`（**空载荷**）→ OK 且非空才回 |
//! | 3603 / 3604 | `Set` / `SetForward` | 3603 收 `string`（**不回包**：C# `ActionClientMessenger.Set` 不 `connection.Write`，服务端 `Reply` 就不发）；3604 载荷 `KeyValuePair<string,string>`（Key=目标，Value=参数）→ `SendReply 3603` |

pub const ACTION_GET: u16 = 3601;
pub const ACTION_GET_FORWARD: u16 = 3602;
pub const ACTION_SET: u16 = 3603;
pub const ACTION_SET_FORWARD: u16 = 3604;
pub const ACTION_NONE: u16 = 3699;

// ---------------------------------------------------------------------------
// 第 170 步：C# `SignInArgsAction` 服务端校验（`linker.messenger.action\SignInArgsAction.cs`）
// 只做纯逻辑：取参数 / 拼 `JsonArgInfo` / `JsonArgReplace.Replace`；HTTP POST 在 signal。
// ---------------------------------------------------------------------------

/// C# `ActionServerStore.TryGetActionArg`（`ActionServerStore.cs:45`）：
/// 登录 args 里取 `SNLTTY_ACTION_ARGS` 的**非空白**值（同时取出 `machineKey`，缺省空串）。
/// `None` = 没配置动作参数（C# 同样回 false）。
pub fn try_get_action_arg(args: &[(String, String)]) -> Option<(String, String)> {
    let get = |k: &str| args.iter().find(|(k2, _)| k2 == k).map(|(_, v)| v.clone());
    let machine_key = get("machineKey").unwrap_or_default();
    match get(crate::signin_signal::ACTION_ARG_KEY) {
        Some(v) if !v.trim().is_empty() => Some((v, machine_key)),
        _ => None,
    }
}

/// C# `JsonArgSignInInfo`（`SignInArgsAction.cs:35`）：`JsonArg.Signin` 段（每次动作验证都带）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonArgSignInInfo {
    pub machine_id: String,
    pub machine_name: String,
    pub machine_key: String,
    /// C# `IPAddress`：`IPAddressJsonConverter` 写成字符串（`"127.0.0.1"` / `"::1"`）
    pub ip_address: String,
    pub group_id: String,
    pub user_id: String,
    /// C# `Super`（`SignInArgsSuperServer.Validate` 回填）
    pub super_: bool,
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// C# `JsonArgRelayInfo`（`SignInArgsAction.cs:65`）：`JsonArg.Relay` 段（中继验证时才有）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonArgRelayInfo {
    pub from_machine_id: String,
    pub from_machine_name: String,
    pub remote_machine_id: String,
    pub remote_machine_name: String,
    pub transaction_id: String,
}

/// C# `JsonArgReverseInfo`（`SignInArgsAction.cs:101`）：`JsonArg.Reverse` 段（穿透验证时才有）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonArgReverseInfo {
    pub domain: String,
    /// C# `int RemotePort`
    pub remote_port: i32,
    pub node_id: String,
    pub machine_id: String,
    pub group_id: String,
}

/// `Signin` 段（键序：`MachineId/MachineName/MachineKey/IPAddress/GroupId/UserId/Super`）。
fn json_arg_signin_seg(i: &JsonArgSignInInfo) -> String {
    format!(
        "{{\"MachineId\":{},\"MachineName\":{},\"MachineKey\":{},\"IPAddress\":{},\"GroupId\":{},\"UserId\":{},\"Super\":{}}}",
        json_str(&i.machine_id),
        json_str(&i.machine_name),
        json_str(&i.machine_key),
        json_str(&i.ip_address),
        json_str(&i.group_id),
        json_str(&i.user_id),
        i.super_
    )
}

/// `Relay` 段（键序：`FromMachineId/FromMachineName/RemoteMachineId/RemoteMachineName/TransactionId`）。
fn json_arg_relay_seg(r: &JsonArgRelayInfo) -> String {
    format!(
        "{{\"FromMachineId\":{},\"FromMachineName\":{},\"RemoteMachineId\":{},\"RemoteMachineName\":{},\"TransactionId\":{}}}",
        json_str(&r.from_machine_id),
        json_str(&r.from_machine_name),
        json_str(&r.remote_machine_id),
        json_str(&r.remote_machine_name),
        json_str(&r.transaction_id)
    )
}

/// `Reverse` 段（键序：`Domain/RemotePort/NodeId/MachineId/GroupId`）。
fn json_arg_reverse_seg(r: &JsonArgReverseInfo) -> String {
    format!(
        "{{\"Domain\":{},\"RemotePort\":{},\"NodeId\":{},\"MachineId\":{},\"GroupId\":{}}}",
        json_str(&r.domain),
        r.remote_port,
        json_str(&r.node_id),
        json_str(&r.machine_id),
        json_str(&r.group_id)
    )
}

/// C# `JsonArgInfo.ToJson()`（`ToJson()` 扩展 = `JsonSerializer` 默认选项：PascalCase、不忽略 null）。
/// 4 段键序照类声明：`Signin` / `Relay` / `RelayNode` / `Reverse`；未赋值的段写 `null`。
/// `RelayNode` 段恒 `null`（C# `RelayNodeUrl` 在 C# 仓内**无调用方**，见 `docs/决策记录` 第 171 步）。
pub fn json_arg_info_json(
    signin: Option<&JsonArgSignInInfo>,
    relay: Option<&JsonArgRelayInfo>,
    reverse: Option<&JsonArgReverseInfo>,
) -> String {
    let s = signin
        .map(json_arg_signin_seg)
        .unwrap_or_else(|| "null".to_string());
    let r = relay
        .map(json_arg_relay_seg)
        .unwrap_or_else(|| "null".to_string());
    let v = reverse
        .map(json_arg_reverse_seg)
        .unwrap_or_else(|| "null".to_string());
    format!("{{\"Signin\":{s},\"Relay\":{r},\"RelayNode\":null,\"Reverse\":{v}}}")
}

/// C# `JsonArgInfo.ToJson()`：只填 `Signin` 段（第 170 步登录验证用；`Relay/RelayNode/Reverse` 写 `null`）。
pub fn json_arg_signin_json(i: &JsonArgSignInInfo) -> String {
    json_arg_info_json(Some(i), None, None)
}

/// C# `SignInArgsAction.Validate` 的缺失文案（`SignInArgsAction.cs:147`；注意 C# 原文拼写就是 `singin`）。
pub fn signin_action_arg_missing(machine_name: &str) -> String {
    format!("singin action URL exists, but [{machine_name}] action value is not configured")
}

/// C# `RelayValidatorAction.Validate` 的缺失文案（`SignInArgsAction.cs:189/193`）。
pub fn relay_action_arg_missing(machine_name: &str) -> String {
    format!("relay action URL exists, but [{machine_name}] action value is not configured")
}

/// C# `ReverseValidatorAction.Validate` 的缺失文案（`SignInArgsAction.cs:281`）。
pub fn reverse_action_arg_missing(machine_name: &str) -> String {
    format!("reverse action URL exists, but [{machine_name}] action value is not configured")
}

/// C# `JsonArgReplace.Replace(info, jsonstr)`：把 `JsonArg` 塞进 `jsonstr` 解析出的 JSON **对象**
/// （已有同名键则覆盖）。
///
/// 键序照 C#（`JsonObject` 插入序）：新键追加在末尾，原键序不变 —— 不用 `serde_json::Value`
/// 重建（那个的 `Map` 后端受 feature 影响，可能变字母序），而是**在原文上拼接**。
///
/// ★ 偏差（已记录）：① 已有 `JsonArg` 键时走重建分支（键序不保证，值照换）；
/// ② 除了新插入那一段，原文其余空白不动（C# 会整体紧凑重排）。
pub fn json_arg_replace(arg_json: &str, json_arg: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(arg_json)
        .map_err(|e| format!("action arg 不是合法 JSON：{e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "action arg 不是 JSON 对象".to_string())?;
    let jv: serde_json::Value = serde_json::from_str(json_arg)
        .map_err(|e| format!("JsonArg 组装失败：{e}"))?;
    if !obj.contains_key("JsonArg") {
        // 原文必然以 `}` 结尾（已通过 JSON 解析校验）→ 把它挤掉，追加 `,"JsonArg":<info>}`
        let t = arg_json.trim();
        let inner = t[..t.len() - 1].trim_end();
        let sep = if obj.is_empty() { "" } else { "," };
        return Ok(format!("{inner}{sep}\"JsonArg\":{json_arg}}}"));
    }
    // 已有同名键 → 覆盖（重建）
    let mut v = v;
    if let Some(o) = v.as_object_mut() {
        o.insert("JsonArg".to_string(), jv);
    }
    serde_json::to_string(&v).map_err(|e| format!("JsonArg 序列化失败：{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// 第 170 步：`ActionServerStore.TryGetActionArg`（非空白才算有；`machineKey` 缺省空串）。
    #[test]
    fn try_get_action_arg_matches_csharp() {
        // 没有键 / 空白值 → None
        assert!(try_get_action_arg(&args(&[("machineKey", "mk")])).is_none());
        assert!(try_get_action_arg(&args(&[("SNLTTY_ACTION_ARGS", "  ")])).is_none());
        // 有值 → 同时带回 machineKey
        assert_eq!(
            try_get_action_arg(&args(&[("SNLTTY_ACTION_ARGS", "{}"), ("machineKey", "mk")])),
            Some(("{}".to_string(), "mk".to_string()))
        );
        // 没有 machineKey → 空串
        assert_eq!(
            try_get_action_arg(&args(&[("SNLTTY_ACTION_ARGS", "{}")])),
            Some(("{}".to_string(), String::new()))
        );
    }

    /// 第 170 步：`JsonArgInfo.ToJson()` 的键序 / null 段对齐 C# `JsonSerializer` 默认选项。
    #[test]
    fn json_arg_signin_json_matches_csharp() {
        let info = JsonArgSignInInfo {
            machine_id: "MID".to_string(),
            machine_name: "NODE-A".to_string(),
            machine_key: "mk".to_string(),
            ip_address: "127.0.0.1".to_string(),
            group_id: "default".to_string(),
            user_id: "u1".to_string(),
            super_: false,
        };
        assert_eq!(
            json_arg_signin_json(&info),
            "{\"Signin\":{\"MachineId\":\"MID\",\"MachineName\":\"NODE-A\",\"MachineKey\":\"mk\",\"IPAddress\":\"127.0.0.1\",\"GroupId\":\"default\",\"UserId\":\"u1\",\"Super\":false},\"Relay\":null,\"RelayNode\":null,\"Reverse\":null}"
        );
        let sup = JsonArgSignInInfo {
            super_: true,
            ..info.clone()
        };
        assert!(json_arg_signin_json(&sup).contains("\"Super\":true},\"Relay\":null"));
        // 字符串里的引号/反斜线要转义（C# 同样）
        let esc = JsonArgSignInInfo {
            machine_name: "a\"b\\c".to_string(),
            ..info
        };
        assert!(json_arg_signin_json(&esc).contains("\"MachineName\":\"a\\\"b\\\\c\""));
    }

    /// 第 171 步：`JsonArgInfo` 的 `Relay` / `Reverse` 段（键序 / null 段）对齐 C# `JsonArgRelayInfo` / `JsonArgReverseInfo`。
    #[test]
    fn json_arg_relay_and_reverse_match_csharp() {
        let signin = JsonArgSignInInfo {
            machine_id: "A".to_string(),
            machine_name: "NODE-A".to_string(),
            group_id: "default".to_string(),
            ..Default::default()
        };
        let relay = JsonArgRelayInfo {
            from_machine_id: "A".to_string(),
            from_machine_name: "NODE-A".to_string(),
            remote_machine_id: "B".to_string(),
            remote_machine_name: "NODE-B".to_string(),
            transaction_id: "t1".to_string(),
        };
        assert_eq!(
            json_arg_info_json(Some(&signin), Some(&relay), None),
            "{\"Signin\":{\"MachineId\":\"A\",\"MachineName\":\"NODE-A\",\"MachineKey\":\"\",\"IPAddress\":\"\",\"GroupId\":\"default\",\"UserId\":\"\",\"Super\":false},\"Relay\":{\"FromMachineId\":\"A\",\"FromMachineName\":\"NODE-A\",\"RemoteMachineId\":\"B\",\"RemoteMachineName\":\"NODE-B\",\"TransactionId\":\"t1\"},\"RelayNode\":null,\"Reverse\":null}"
        );
        let reverse = JsonArgReverseInfo {
            domain: "".to_string(),
            remote_port: 5001,
            node_id: "node-1".to_string(),
            machine_id: "".to_string(),
            group_id: "".to_string(),
        };
        assert_eq!(
            json_arg_info_json(Some(&signin), None, Some(&reverse)),
            "{\"Signin\":{\"MachineId\":\"A\",\"MachineName\":\"NODE-A\",\"MachineKey\":\"\",\"IPAddress\":\"\",\"GroupId\":\"default\",\"UserId\":\"\",\"Super\":false},\"Relay\":null,\"RelayNode\":null,\"Reverse\":{\"Domain\":\"\",\"RemotePort\":5001,\"NodeId\":\"node-1\",\"MachineId\":\"\",\"GroupId\":\"\"}}"
        );
    }

    /// 第 171 步：三段缺失文案逐字照 C#（含 `singin` 原文拼写）。
    #[test]
    fn action_arg_missing_messages_match_csharp() {
        assert_eq!(
            signin_action_arg_missing("NODE-A"),
            "singin action URL exists, but [NODE-A] action value is not configured"
        );
        assert_eq!(
            relay_action_arg_missing("NODE-B"),
            "relay action URL exists, but [NODE-B] action value is not configured"
        );
        assert_eq!(
            reverse_action_arg_missing("NODE-A"),
            "reverse action URL exists, but [NODE-A] action value is not configured"
        );
    }

    /// 第 170 步：`JsonArgReplace.Replace`（插入 / 覆盖 / 非对象与坏 JSON 报错）。
    #[test]
    fn json_arg_replace_matches_csharp() {
        let info = JsonArgSignInInfo {
            machine_id: "MID".to_string(),
            ..Default::default()
        };
        let jarg = json_arg_signin_json(&info);
        // 插入：原字段保留，多出 `JsonArg`（**追加在末尾，原键序不变** = C# `json["JsonArg"] = …`）
        let out = json_arg_replace("{\"Url\":\"http://x\",\"Token\":\"t\"}", &jarg).unwrap();
        assert!(
            out.starts_with("{\"Url\":\"http://x\",\"Token\":\"t\",\"JsonArg\":"),
            "out={out}"
        );
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["Url"], "http://x");
        assert_eq!(v["Token"], "t");
        assert_eq!(v["JsonArg"]["Signin"]["MachineId"], "MID");
        assert!(v["JsonArg"]["Relay"].is_null());
        // 空对象也能插
        let out0 = json_arg_replace("{}", &jarg).unwrap();
        assert!(out0.starts_with("{\"JsonArg\":"), "out0={out0}");
        // 覆盖：已有 `JsonArg` 键 → 新值替掉（走重建分支，键序变字母序，已记录偏差）
        let out2 = json_arg_replace(&out, &jarg).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&out2).unwrap();
        assert_eq!(v2, v, "覆盖后 JSON 值一致");
        // 非对象 / 坏 JSON → Err
        assert!(json_arg_replace("[1,2]", &jarg).is_err());
        assert!(json_arg_replace("123", &jarg).is_err());
        assert!(json_arg_replace("not json", &jarg).is_err());
    }
}
