//! 自升级（`Upgrade/` 目录热检测）——**不依赖星尘**的独立升级通道。
//!
//! 复用生态公共库 `dhrust::upgrade`（Pek.RAgent / Pek.RPanlServer / HLZX.EIP 同一套管线）：
//! **静置 → 可执行魔数 → `-selftest` 影子自检 → 原子替换 → 交接重启**。
//!
//! 用法：把新版本程序（`rlinker-agent.exe` / `rlinker-signal.exe` / Linux 同名 elf，文件名随意）
//! 丢进 `{部署根}/Upgrade/`（生态惯用的 `Update/` 同样识别）——
//! 运行中的进程 5 秒内发现 → 自检通过 → 原子替换 → 自己交接重启，**不用先停服**：
//! - 替换：Windows 先把旧 exe 改名让位（运行中允许改名）再落新文件；Linux `rename` 覆盖；
//! - 交接：Unix `execv` 原地接管（PID 不变、无空窗）；Windows 起重启助手
//!   （`--restart-helper <旧PID>`，等旧进程退出后拉起新版本）。
//!
//! 星尘（Pek.RAgent）Shadow 托管时（exe 在 `shadow/<名>-<hash>/` 下）**自动跳过**本任务，
//! 交给星尘 `ReloadOnChange`（覆盖部署根里的 exe 即自动重建影子并重启）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// 自检参数：`main` 最早期处理（打印版本后 `exit(0)`），由 `dhrust::upgrade::apply` 从**暂存位置**拉起。
pub const SELFTEST_FLAG: &str = "-selftest";
/// 升级文件投放目录（首位 = 主目录；第二位是生态惯用名，兼容识别）。
const WATCH_DIRS: [&str; 2] = ["Upgrade", "Update"];
/// 检查周期。
const WATCH_INTERVAL: Duration = Duration::from_secs(5);
/// 静置时长（判「上传/复制已完成」）。
const QUIET: Duration = Duration::from_secs(3);

/// 上一次记过的失败（路径, 大小）→ 去重，避免同一坏文件每 5 秒刷一条日志。
static LAST_ERR: Mutex<Option<(String, u64)>> = Mutex::new(None);

/// 创建升级目录（已存在则跳过），返回其路径。
pub fn ensure_dir(base: &Path) -> PathBuf {
    let dir = base.join(WATCH_DIRS[0]);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        log::warn!(
            "自升级：创建升级目录失败（{}）：{e}；本机仍可用「星尘托管」或手工覆盖升级",
            dir.display()
        );
    }
    dir
}

/// 候选文件：`Upgrade/` 与 `Update/` 下的普通文件（排除 `.failed/.skipped/.tmp/.old`），
/// 按修改时间新→旧排序。
fn candidates(base: &Path) -> Vec<PathBuf> {
    let mut items: Vec<(SystemTime, PathBuf)> = Vec::new();
    for d in WATCH_DIRS {
        let dir = base.join(d);
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if [".failed", ".skipped", ".tmp", ".old", ".download-tmp"]
                .iter()
                .any(|s| name.ends_with(s))
            {
                continue;
            }
            let mtime = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            items.push((mtime, p));
        }
    }
    items.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    items.into_iter().map(|(_, p)| p).collect()
}

/// 检查并应用一次。返回 `true` = 已替换并交接（`handoff` 不返回）；
/// 无候选 / 未静置 / 失败 → `false`（下轮再试）。
pub fn check_once(base: &Path, bin_name: &str, env_base: &str, args: &[String]) -> bool {
    let target = base.join(bin_name);
    if !target.is_file() {
        return false;
    }
    let list = candidates(base);
    let Some(staged) = list.first().cloned() else {
        return false;
    };
    let plan = dhrust::upgrade::ApplyPlan {
        staged: staged.clone(),
        target: target.clone(),
        quiet: QUIET,
        selftest: Some(
            dhrust::upgrade::SelftestSpec::new(SELFTEST_FLAG)
                .with_env(env_base, base.display().to_string()),
        ),
    };
    match dhrust::upgrade::apply(&plan) {
        Ok(dhrust::upgrade::ApplyOutcome::NotStable) => false,
        Ok(dhrust::upgrade::ApplyOutcome::NotExecutable) => {
            log::warn!(
                "自升级：{} 不是可执行程序（缺 MZ/ELF 魔数，可能没传完或放错文件），已改名 .failed；仍运行当前版本 {}",
                staged.display(),
                env!("CARGO_PKG_VERSION")
            );
            let _ = dhrust::upgrade::mark_failed(&staged);
            false
        }
        Ok(dhrust::upgrade::ApplyOutcome::Applied) => {
            // 同一批里的其它候选标 .skipped：无论丢几个文件都只升级重启一轮
            if list.len() > 1 {
                dhrust::upgrade::skip_candidates(&list[1..]);
            }
            log::info!(
                "自升级：{} 自检通过 → 已替换 {}（旧版 {} → 新版正在交接重启）",
                staged.display(),
                target.display(),
                env!("CARGO_PKG_VERSION")
            );
            dhrust::upgrade::handoff(&target, args);
        }
        Err(e) => {
            let size = std::fs::metadata(&staged).map(|m| m.len()).unwrap_or(0);
            let key = (staged.display().to_string(), size);
            let mut last = LAST_ERR.lock().unwrap();
            if last.as_ref() != Some(&key) {
                *last = Some(key);
                log::warn!(
                    "自升级：应用 {} 失败（仍运行当前版本 {}，下轮重试；同一文件只报一次）：{e}",
                    staged.display(),
                    env!("CARGO_PKG_VERSION")
                );
            }
            false
        }
    }
}

/// 从**上传/下载的包字节**里取出程序本体（第 134 步：面板拖拽升级包 / 客户端自动升级共用）。
///
/// - zip（`PK\x03\x04`）：内存里遍历条目，取 basename（忽略大小写）命中 `names`（按顺序优先）的那项；
/// - 其它：必须是可执行文件（MZ/ELF 魔数），原样返回。
pub fn program_from_package(data: &[u8], names: &[&str]) -> Result<Vec<u8>, String> {
    use std::io::Read;
    if data.is_empty() {
        return Err("上传内容为空（0 字节）".to_string());
    }
    if data.starts_with(b"PK\x03\x04") {
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(data))
            .map_err(|e| format!("解析 zip 失败：{e}"))?;
        for want in names {
            for i in 0..ar.len() {
                let mut f = ar
                    .by_index(i)
                    .map_err(|e| format!("读 zip 第 {i} 个条目失败：{e}"))?;
                if f.is_dir() {
                    continue;
                }
                let base = f
                    .name()
                    .map_err(|e| format!("读 zip 第 {i} 个条目的文件名失败：{e}"))?
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if base.eq_ignore_ascii_case(want) {
                    let mut buf = Vec::with_capacity(f.size() as usize);
                    f.read_to_end(&mut buf)
                        .map_err(|e| format!("读 zip 里的 {want} 失败：{e}"))?;
                    return Ok(buf);
                }
            }
        }
        return Err(format!(
            "zip 包里没有找到程序文件（找过：{}）——请使用发布 zip（如 rlinker-0.1.5-win-x64-client.zip）",
            names.join(" / ")
        ));
    }
    if dhrust::upgrade::is_executable(data) {
        return Ok(data.to_vec());
    }
    Err(
        "既不是 zip 也不是可执行文件（缺 PK/MZ/ELF 魔数）——请上传发布 zip 或程序本体"
            .to_string(),
    )
}

/// 极简异步 HTTP(S) GET（客户端自动升级拉「目录」与「升级包」用；自签证书也接受）。
pub async fn http_get_bytes(url: &str, timeout: Duration, max: usize) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(timeout)
        .build()
        .map_err(|e| format!("建 HTTP 客户端失败：{e}"))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("GET {url} 失败：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!(
            "GET {url} 返回 HTTP {}（响应片段：{}）",
            status.as_u16(),
            resp.text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect::<String>()
        ));
    }
    if let Some(len) = resp.content_length() {
        if len as usize > max {
            return Err(format!(
                "GET {url} 响应体 {len} 字节超过上限 {max} 字节，已拒绝"
            ));
        }
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读 {url} 响应体失败：{e}"))?;
    if bytes.len() > max {
        return Err(format!(
            "GET {url} 响应体 {} 字节超过上限 {max} 字节，已拒绝",
            bytes.len()
        ));
    }
    Ok(bytes.to_vec())
}

/// 起后台周期任务：`base` = 部署根，`bin_name` = 本程序文件名（如 `rlinker-agent.exe`），
/// `env_base` = 本程序的基础目录环境变量名（自检子进程带它，避免把暂存位置当程序目录）。
pub fn spawn_watch(
    base: PathBuf,
    bin_name: String,
    env_base: &'static str,
    args: Vec<String>,
) {
    // 星尘 Shadow 托管：exe 在 `<根>/../shadow/<名>-<hash>/` → 交给星尘 ReloadOnChange
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .parent()
            .map(dhrust::io::is_shadow_dir)
            .unwrap_or(false)
        {
            log::info!(
                "自升级：运行在星尘影子目录（{}），跳过 Upgrade/ 检测（覆盖部署根 exe 时星尘会自动重启）",
                exe.display()
            );
            return;
        }
    }
    let dir = ensure_dir(&base);
    // 清掉上次升级留下的旧程序副本（`.old-<时间戳>`：Windows 替换时改名让位产生，
    // 旧进程退出前删不掉；`.bak-<时间戳>` 同理，一律收敛）。
    let removed = dhrust::upgrade::prune_stale_copies(&base.join(&bin_name), 0);
    if !removed.is_empty() {
        log::info!("自升级：清理上次升级留下的旧程序副本 {} 个", removed.len());
    }
    log::info!(
        "自升级：检测目录 {}（把新版 {} 丢进去即自动自检 → 替换 → 重启，无需停服）",
        dir.display(),
        bin_name
    );
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(WATCH_INTERVAL).await;
            let (b, a, n) = (base.clone(), args.clone(), bin_name.clone());
            let _ = tokio::task::spawn_blocking(move || check_once(&b, &n, env_base, &a)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_skip_internal_suffixes_and_sort_newest_first() {
        let dir = std::env::temp_dir().join(format!("rlinker-up-{}", std::process::id()));
        let base = dir.join("base");
        let up = base.join("Upgrade");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&up).unwrap();
        std::fs::write(up.join("a.exe.failed"), b"x").unwrap();
        std::fs::write(up.join("b.exe.skipped"), b"x").unwrap();
        std::fs::write(up.join("c.exe"), b"x").unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        std::fs::write(up.join("d.exe"), b"y").unwrap();
        let list = candidates(&base);
        assert_eq!(list.len(), 2, "内部后缀应被跳过: {list:?}");
        assert_eq!(list[0].file_name().unwrap(), "d.exe", "最新的排最前");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_once_marks_non_executable_failed() {
        let dir = std::env::temp_dir().join(format!("rlinker-up2-{}", std::process::id()));
        let base = dir.join("base");
        let up = base.join("Upgrade");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&up).unwrap();
        let target = base.join("rlinker-agent.exe");
        std::fs::write(&target, b"MZ-old").unwrap();
        let staged = up.join("new.exe");
        std::fs::write(&staged, b"not-an-executable").unwrap();
        // 静置：把 mtime 拨回 10 秒前，避免 NotStable
        let old = SystemTime::now() - Duration::from_secs(30);
        let _ = filetime_set(&staged, old);
        let r = check_once(&base, "rlinker-agent.exe", "RLINKER_AGENT_BASE", &[]);
        assert!(!r, "非可执行文件不应应用");
        assert!(!staged.exists(), "应改名 .failed");
        assert!(up.join("new.exe.failed").exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"MZ-old", "目标程序不动");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 把文件 mtime 设为指定时间（仅测试用；Windows/Linux 通用实现，失败容忍）。
    fn filetime_set(path: &Path, t: SystemTime) -> Result<(), String> {
        // 用 std 没有 set_mtime：借 `std::fs::File::set_modified`（Rust 1.75+）
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.set_modified(t).map_err(|e| e.to_string())
    }
}
