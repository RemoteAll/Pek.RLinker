//! 远程应用清单（对齐 C# `linker.messenger.rapp.RemoteAppTransfer`）。
//!
//! C# 只有「读注册表」一件事：
//! `Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\\Applications")`
//! → 遍历子键，每个子键读 `Name/Path/IconPath/IconIndex/CommandLineSetting/ShowInTSWA/VPath` → `RemoteAppInfo`。
//!
//! 这里用 `advapi32` 直连注册表（不引新依赖；与 `wakeup.rs` 的 SetupAPI / 串口 FFI 同一套写法），
//! 数据结构与默认值在 `rlinker_core::rapp`（有单测）；非 Windows 返回空列表。
//!
//! ★ C# 侧该模块**没有任何调用方**（无信令 id、无 HTTP 接口），这里按模块 1:1 对齐并提供 `GET /api/rapp`。

use rlinker_core::rapp::{RemoteAppInfo, RAPP_REG_PATH};

/// 读取本机远程应用清单（C# `new RemoteAppTransfer().Get()`）。
///
/// 键不存在 / 打不开 → 空列表（C# `registryKey == null → return result`）。
#[cfg(windows)]
pub fn get() -> Vec<RemoteAppInfo> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            lpsubkey: *const u16,
            uloptions: u32,
            samdesired: u32,
            phkresult: *mut isize,
        ) -> i32;
        fn RegEnumKeyExW(
            hkey: isize,
            dwindex: u32,
            lpname: *mut u16,
            lpcchname: *mut u32,
            lpreserved: *mut u32,
            lpclass: *mut u16,
            lpcchclass: *mut u32,
            lpftlastwritetime: *mut u8,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            lpvaluename: *const u16,
            lpreserved: *mut u32,
            lptype: *mut u32,
            lpdata: *mut u8,
            lpcbdata: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    /// `HKEY_LOCAL_MACHINE`（`((HKEY)(LONG)0x80000002)`）
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    /// `KEY_READ`（`KEY_QUERY_VALUE|KEY_ENUMERATE_SUB_KEYS|KEY_NOTIFY`）
    const KEY_READ: u32 = 0x2001_9;
    /// `KEY_WOW64_64KEY`：64 位进程的 `Registry.LocalMachine` 默认就是 64 位视图
    const KEY_WOW64_64KEY: u32 = 0x0100;
    const ERROR_SUCCESS: i32 = 0;
    /// `KEY_READ` 会打开 32/64 视图，这里显式指定 64 位（与 C# 默认一致）
    const SAM: u32 = KEY_READ | KEY_WOW64_64KEY;
    const REG_DWORD: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key(parent: isize, sub: &str) -> Option<isize> {
        let w = wide(sub);
        let mut out: isize = 0;
        let rc = unsafe { RegOpenKeyExW(parent, w.as_ptr(), 0, SAM, &mut out) };
        if rc == ERROR_SUCCESS && out != 0 {
            Some(out)
        } else {
            None
        }
    }

    fn close_key(h: isize) {
        unsafe {
            RegCloseKey(h);
        }
    }

    /// 枚举第 `index` 个子键名（`None` = 枚举结束）
    fn enum_key(h: isize, index: u32) -> Option<String> {
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h,
                index,
                buf.as_mut_ptr(),
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_SUCCESS {
            Some(OsString::from_wide(&buf[..len as usize]).to_string_lossy().to_string())
        } else {
            None
        }
    }

    /// 读一个值的原始字节（类型 + 数据）；值不存在 → `None`
    fn query_raw(h: isize, value: &str) -> Option<(u32, Vec<u8>)> {
        let w = wide(value);
        let mut ty: u32 = 0;
        let mut len: u32 = 0;
        // 第一次只取大小
        let rc = unsafe {
            RegQueryValueExW(
                h,
                w.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let mut buf = vec![0u8; len.max(1) as usize];
        let mut len2 = buf.len() as u32;
        let rc = unsafe {
            RegQueryValueExW(
                h,
                w.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len2,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(len2 as usize);
        Some((ty, buf))
    }

    /// C# `app.GetValue("xxx")?.ToString()`：字符串值取文本，DWORD 值取十进制文本
    fn query_string(h: isize, value: &str) -> Option<String> {
        let (ty, buf) = query_raw(h, value)?;
        if ty == REG_DWORD && buf.len() >= 4 {
            return Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).to_string());
        }
        // REG_SZ / REG_EXPAND_SZ：UTF-16（结尾 NUL 去掉）
        let mut units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(OsString::from_wide(&units).to_string_lossy().to_string())
    }

    /// C# `(byte)(app.GetValue("xxx") ?? n)`：DWORD 值（字符串值按 C# 的 Convert 语义不成立 → 视作缺失）
    fn query_dword(h: isize, value: &str) -> Option<u32> {
        let (ty, buf) = query_raw(h, value)?;
        if ty == REG_DWORD && buf.len() >= 4 {
            Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]))
        } else {
            None
        }
    }

    let mut out = Vec::new();
    let root = match open_key(HKEY_LOCAL_MACHINE, RAPP_REG_PATH) {
        Some(h) => h,
        None => return out, // C#：registryKey == null → 空列表
    };
    let mut index = 0u32;
    while let Some(name) = enum_key(root, index) {
        index += 1;
        let Some(app) = open_key(root, &name) else {
            continue;
        };
        out.push(RemoteAppInfo::from_registry(
            &name,
            query_string(app, "Name"),
            query_string(app, "Path"),
            query_string(app, "IconPath"),
            query_dword(app, "IconIndex"),
            query_dword(app, "CommandLineSetting"),
            query_dword(app, "ShowInTSWA"),
            query_string(app, "VPath"),
        ));
        close_key(app);
    }
    close_key(root);
    out
}

/// 非 Windows：注册表不存在 → 空列表。
#[cfg(not(windows))]
pub fn get() -> Vec<RemoteAppInfo> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只验证「不 panic 且能返回」（本机没有 RDS 角色时注册表键不存在 → 空）
    #[test]
    fn get_returns_without_panic() {
        let list = get();
        for a in &list {
            // C#：`Name = app.GetValue("Name")?.ToString() ?? appName` → 永远不会空
            assert!(!a.name.is_empty(), "Name 缺省时应回落子键名: {a:?}");
        }
    }
}
