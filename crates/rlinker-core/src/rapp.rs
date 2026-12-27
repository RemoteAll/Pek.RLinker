//! 远程应用清单（对齐 C# `linker.messenger.rapp`：`RemoteAppInfo` + `RemoteAppTransfer`）。
//!
//! C# 原文（`E:\GitHub\linker\src\linker.messenger.rapp`，2 个文件 44 行）：
//!
//! ```csharp
//! public sealed class RemoteAppInfo {
//!     public string Name { get; set; }
//!     public string Path { get; set; }
//!     public string IconPath { get; set; }
//!     public byte IconIndex { get; set; }
//!     public string VPath { get; set; }
//!     public byte ShowInTSWA { get; set; } = 1;
//!     public byte CommandLineSetting { get; set; } = 1;
//! }
//! public List<RemoteAppInfo> Get() {
//!     using RegistryKey registryKey = Registry.LocalMachine.OpenSubKey(
//!         "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\\Applications");
//!     if (registryKey == null) return result;
//!     foreach (string appName in registryKey.GetSubKeyNames()) {
//!         using RegistryKey app = registryKey.OpenSubKey(appName);
//!         result.Add(new RemoteAppInfo {
//!             Name = app.GetValue("Name")?.ToString() ?? appName,
//!             Path = app.GetValue("Path")?.ToString() ?? string.Empty,
//!             IconPath = app.GetValue("IconPath")?.ToString() ?? string.Empty,
//!             IconIndex = (byte)(app.GetValue("IconIndex") ?? 0),
//!             CommandLineSetting = (byte)(app.GetValue("CommandLineSetting") ?? 1),
//!             ShowInTSWA = (byte)(app.GetValue("ShowInTSWA") ?? 1),
//!             VPath = app.GetValue("VPath")?.ToString() ?? string.Empty,
//!         });
//!     }
//!     return result;
//! }
//! ```
//!
//! ★ 说明：C# 侧 `RemoteAppTransfer` **没有任何调用方**（全仓 grep 只命中模块自身，也没有对应的信令/HTTP 接口），
//! 这里按模块 1:1 对齐数据结构与默认值（`ShowInTSWA = 1`、`CommandLineSetting = 1`、`IconIndex = 0`、字符串空），
//! 注册表读取放在平台层（`rlinker-agent::rapp`），对外提供 `GET /api/rapp`。

use serde::{Deserialize, Serialize};

/// 注册表路径（C# 里写死在 `RemoteAppTransfer.Get`）。
pub const RAPP_REG_PATH: &str =
    "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\\Applications";

/// C# `RemoteAppInfo`（7 个字段，字段名用 C# 的 PascalCase 便于直接对拍 JSON）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppInfo {
    /// C# `Name`（注册表 `Name` 缺省时回落子键名）
    pub name: String,
    /// C# `Path`
    pub path: String,
    /// C# `IconPath`
    pub icon_path: String,
    /// C# `IconIndex`（byte，缺省 0）
    pub icon_index: u8,
    /// C# `VPath`
    pub v_path: String,
    /// C# `ShowInTSWA`（byte，缺省 **1**）
    pub show_in_tswa: u8,
    /// C# `CommandLineSetting`（byte，缺省 **1**）
    pub command_line_setting: u8,
}

impl Default for RemoteAppInfo {
    /// C# 的默认值语义：`ShowInTSWA = 1`、`CommandLineSetting = 1`，其余空/0。
    fn default() -> Self {
        Self {
            name: String::new(),
            path: String::new(),
            icon_path: String::new(),
            icon_index: 0,
            v_path: String::new(),
            show_in_tswa: 1,
            command_line_setting: 1,
        }
    }
}

impl RemoteAppInfo {
    /// 由注册表读到的原始值构造（`None` = 值不存在 → 用 C# 的 `??` 回落值）。
    ///
    /// - `name`: `None` → 子键名（C# `?? appName`）
    /// - `path` / `icon_path` / `v_path`: `None` → 空串
    /// - `icon_index` / `show_in_tswa` / `command_line_setting`: `None` → `0` / `1` / `1`
    pub fn from_registry(
        key_name: &str,
        name: Option<String>,
        path: Option<String>,
        icon_path: Option<String>,
        icon_index: Option<u32>,
        command_line_setting: Option<u32>,
        show_in_tswa: Option<u32>,
        v_path: Option<String>,
    ) -> Self {
        Self {
            name: name.unwrap_or_else(|| key_name.to_string()),
            path: path.unwrap_or_default(),
            icon_path: icon_path.unwrap_or_default(),
            icon_index: icon_index.unwrap_or(0) as u8,
            v_path: v_path.unwrap_or_default(),
            show_in_tswa: show_in_tswa.unwrap_or(1) as u8,
            command_line_setting: command_line_setting.unwrap_or(1) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_csharp_property_initializers() {
        let d = RemoteAppInfo::default();
        assert_eq!(d.show_in_tswa, 1);
        assert_eq!(d.command_line_setting, 1);
        assert_eq!(d.icon_index, 0);
        assert_eq!(d.name, "");
        assert_eq!(d.v_path, "");

        // 注册表全空 → 只有子键名有值，其它走 C# 的 `??` 回落
        let a = RemoteAppInfo::from_registry(
            "app1",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(a.name, "app1");
        assert_eq!(a.path, "");
        assert_eq!(a.icon_path, "");
        assert_eq!(a.v_path, "");
        assert_eq!(a.icon_index, 0);
        assert_eq!(a.show_in_tswa, 1);
        assert_eq!(a.command_line_setting, 1);

        // (byte) 强制转换：大于 255 的 DWORD 截断
        let b = RemoteAppInfo::from_registry(
            "app2",
            Some("记事本".to_string()),
            Some("C:\\a.exe".to_string()),
            Some("C:\\a.ico".to_string()),
            Some(257),
            Some(0),
            Some(256),
            Some("vpath".to_string()),
        );
        assert_eq!(b.name, "记事本");
        assert_eq!(b.icon_index, 1); // 257 as u8
        assert_eq!(b.show_in_tswa, 0); // 256 as u8
        assert_eq!(b.command_line_setting, 0);
        assert_eq!(b.v_path, "vpath");
    }

    #[test]
    fn reg_path_matches_csharp_literal() {
        assert_eq!(
            RAPP_REG_PATH,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\\Applications"
        );
    }
}
