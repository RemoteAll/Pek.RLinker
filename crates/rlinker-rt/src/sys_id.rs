//! 对应 C# `linker.libs.SystemIdHelper`（`GetSystemId()` / `GetSystemStr()`）——登录参数 `machineKey` / `machineStr`。
//!
//! 服务端只把 `machineKey` 当**同一台机的稳定标识**做比对（`SignInArgsMachineKeyServer`：已在线且旧值非空白且不同 → 拒绝），
//! 不与 C# 客户端的值做跨实现比较，所以文件路径 / 用户名 / 系统描述这三段的**拼法**照 C# 抄、
//! 具体描述文本按 Rust 侧可得信息生成（与 .NET `RuntimeInformation.OSDescription` 措辞略有差异，见各函数注释）。

use std::fs;
use std::path::Path;
use std::process::Command;

/// C# `Helper.GlobalString`
const GLOBAL_STRING: &str = "snltty";

/// `Guid.NewGuid().ToString()`（小写 36 位）
fn new_guid() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// C# `CommandHelper.Execute("whoami", ...).TrimNewLineAndWhiteSapce()`
/// （第 201 步：用 `hidden_std_command` 不弹控制台窗口，= C# `CreateNoWindow = true`）
fn whoami() -> String {
    crate::tun::hidden_std_command("whoami")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Windows 系统版本（`major`, `minor`, `build`）。来源 = `cmd /C ver` 的 `[Version 10.0.22631.4317]`。
#[cfg(target_os = "windows")]
fn windows_version() -> (u32, u32, u32) {
    let out = crate::tun::hidden_std_command("cmd")
        .args(["/C", "ver"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let inner = match (out.find('['), out.find(']')) {
        (Some(a), Some(b)) if b > a => out[a + 1..b].to_string(),
        _ => out,
    };
    let nums: Vec<u32> = inner
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .filter(|s| !s.is_empty())
        .flat_map(|s| s.split('.').filter_map(|x| x.parse::<u32>().ok()))
        .collect();
    (
        nums.first().copied().unwrap_or(0),
        nums.get(1).copied().unwrap_or(0),
        nums.get(2).copied().unwrap_or(0),
    )
}

/// C# `RuntimeInformation.OSDescription`。Windows：`Microsoft Windows {major}.{minor}.{build}`（Win11 也报 10.0.x）；
/// 其它：`uname -srv`（`Linux 6.8.0-45-generic #45-Ubuntu SMP ...`）。
fn os_description() -> String {
    #[cfg(target_os = "windows")]
    {
        let (major, minor, build) = windows_version();
        format!("Microsoft Windows {major}.{minor}.{build}")
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("uname")
            .arg("-srv")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
}

/// C# `Dns.GetHostName().SubStr(0, 32)`：本机计算机名（`SignInClientStore.Name` 默认值）。
pub fn hostname() -> String {
    let h = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    h.chars().take(32).collect()
}

/// C# `SystemIdHelper.GetSystemId()`：`{machine-id.txt 内容}↓{whoami}↓{OSDescription}`。
///
/// - Windows：`%LOCALAPPDATA%\snltty\machine-id.txt`（无则写入一个新 guid）；
/// - Linux：`/etc/machine-id`（空 / 含 `No such file or directory` → 新 guid 并写回）；
/// - macOS：`system_profiler SPHardwareDataType | grep "Hardware UUID"`；
/// - 其它：空串（C# 同）。
pub fn system_id() -> String {
    #[cfg(target_os = "windows")]
    {
        let dir = std::env::var("LOCALAPPDATA")
            .map(|p| format!("{}\\{}", p, GLOBAL_STRING))
            .unwrap_or_else(|_| std::env::temp_dir().join(GLOBAL_STRING).display().to_string());
        let path = format!("{dir}\\machine-id.txt");
        if !Path::new(&dir).exists() {
            let _ = fs::create_dir_all(&dir);
        }
        if !Path::new(&path).exists() {
            let _ = fs::write(&path, new_guid());
        }
        let id = fs::read_to_string(&path).unwrap_or_default();
        format!("{id}↓{}↓{}", whoami(), os_description())
    }
    // 注意：OpenHarmony 的 Rust target（`*-unknown-linux-ohos`）`target_os` 是 `linux`、`target_env` 是 `ohos`，
    // 所以这里要排除 `target_env = "ohos"`（它走下面手机端的文件型 machine-id）。
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        let mut cpu = fs::read_to_string("/etc/machine-id").unwrap_or_default().trim().to_string();
        if cpu.is_empty() || cpu.contains("No such file or directory") {
            cpu = new_guid();
            let _ = fs::write("/etc/machine-id", format!("{cpu}\n"));
        }
        format!("{cpu}↓{}↓{}", whoami(), os_description())
    }
    #[cfg(target_os = "macos")]
    {
        let cpu = Command::new("sh")
            .args(["-c", "system_profiler SPHardwareDataType | grep \"Hardware UUID\""])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        format!("{cpu}↓{}↓{}", whoami(), os_description())
    }
    // 手机端（Android / 鸿蒙，第 202 步）：没有 `/etc/machine-id` 可写，改为 App 私有目录下的
    // `machine-id.txt`（`rlinker-mobile` 把 env `RLINKER_MACHINE_ID_FILE` 指到部署根；没有则回落 temp）。
    // 必须非空：`machineKey` 为空会让服务端登录参数校验直接报 `get machine key fail`。
    #[cfg(any(target_os = "android", target_env = "ohos"))]
    {
        let path = std::env::var("RLINKER_MACHINE_ID_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("rlinker-machine-id.txt"));
        let mut id = fs::read_to_string(&path)
            .unwrap_or_default()
            .trim()
            .to_string();
        if id.is_empty() {
            id = new_guid();
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&path, &id);
        }
        format!("{id}↓{}↓{}", whoami(), os_description())
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        target_env = "ohos"
    )))]
    {
        String::new()
    }
}

/// C# `SystemIdHelper.GetDesc()`：先看三个环境变量，再看 fnos 的探针文件，最后是 `OSDescription` 小写。
fn get_desc() -> String {
    for (key, value) in [
        ("SNLTTY_LINKER_IS_BT", "bt"),
        ("SNLTTY_LINKER_IS_FNOS", "fnos"),
        ("SNLTTY_LINKER_IS_DOCKER", "docker"),
    ] {
        if let Ok(v) = std::env::var(key) {
            if !v.trim().is_empty() {
                return value.to_string();
            }
        }
    }
    if Path::new("/usr/trim/www/static/pong.html").exists() {
        return "fnos".to_string();
    }
    os_description().to_lowercase()
}

/// C# `SystemIdHelper.SystemName()`：`Regex.Match(GetDesc(), "pve|ikuai|…|linux")?.Value ?? "unknow"`。
/// ★ C# `Regex.Match` 返回的 `Match` 对象**不为 null**（没匹配时 `Value` 是空串），所以这里的 `?? "unknow"`
/// 永远不生效 —— 没匹配时结果是**空串**（照抄这个行为）。
fn system_name() -> String {
    const PATTERNS: [&str; 24] = [
        "pve", "ikuai", "fnos", "iphone", "samsung", "vivo", "oppo", "google", "huawei", "xiaomi",
        "ios", "android", "windows", "docker", "ubuntu", "openwrt", "armbian", "archlinux", "fedora",
        "centos", "rocky", "alpine", "debian", "linux",
    ];
    let desc: Vec<char> = get_desc().chars().collect();
    // 最左匹配；同一起点按备选顺序（与正则引擎一致）
    for i in 0..desc.len() {
        for p in PATTERNS {
            let pc: Vec<char> = p.chars().collect();
            if i + pc.len() <= desc.len() && desc[i..i + pc.len()] == pc[..] {
                return p.to_string();
            }
        }
    }
    String::new()
}

/// C# `SystemIdHelper.VersionNumber()`：Windows 按 `Environment.OSVersion.Version` 映射，其它平台恒 `"any"`。
fn version_number() -> String {
    #[cfg(target_os = "windows")]
    {
        let (major, minor, build) = windows_version();
        match (major, minor) {
            (10, _) if build >= 22000 => "11",
            (10, _) if build >= 10240 => "10",
            (6, 3) => "8.1",
            (6, 2) => "8",
            (6, 1) => "7",
            (6, 0) => "Vista",
            (5, 2) => "2003",
            (5, 1) => "XP",
            (5, 0) => "2000",
            _ => "unknow",
        }
        .to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        "any".to_string()
    }
}

/// C# `SystemIdHelper.GetSystemStr()` = `{SystemName}-{VersionNumber}-any`（如 `windows-11-any`）。
pub fn system_str() -> String {
    format!("{}-{}-any", system_name(), version_number())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_id_and_str_are_non_empty() {
        let id = system_id();
        assert!(id.contains('↓'), "system_id 应是三段 ↓ 连接：{id}");
        assert_eq!(id.split('↓').count(), 3, "三段：id↓user↓desc：{id}");
        let s = system_str();
        assert!(s.ends_with("-any"), "system_str 结尾固定 -any：{s}");
        assert_eq!(s.split('-').count() >= 3, true, "{s}");
    }

    #[test]
    fn guid_is_36_chars_with_dashes() {
        let g = new_guid();
        assert_eq!(g.len(), 36);
        assert_eq!(g.chars().filter(|c| *c == '-').count(), 4);
        assert!(g.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
    }
}
