//! C# `linker.messenger.updater\UpdaterHelper.cs` + `IUpdaterInstaller.cs`（`UpdaterInstaller`）：
//! 「检查版本 → 下载 `updater.zip` → 解压覆盖 → 退出进程」全流程（**signal（服务端）与 agent（客户端）共用**）。
//!
//! 对应关系：
//! - `UpdaterHelper.GetUpdateInfo` → [`UpdaterHelper::get_update_info`]（状态机 `Checking → Checked`）；
//! - `UpdaterHelper.Download/Install/Confirm` → [`UpdaterHelper::download`] / [`UpdaterHelper::install`] / [`UpdaterHelper::confirm`]；
//! - `UpdaterInstaller.Check` → [`UpdaterHelper::check`]（`GET {UpdateUrl}/version.txt`，**不校链**，15s 超时）；
//! - `UpdaterInstaller.DownloadUrlAndSavePath` → [`UpdaterHelper::download_url_and_save_path`]；
//! - `UpdaterInstaller.Install` → [`UpdaterHelper::install_inner`]（解 zip、旧文件改名 `.temp`、删 zip、`AppExit(1)`）；
//! - `UpdaterInstaller.Clear` → [`UpdaterHelper::clear`]（删 `./**/*.temp`）。
//!
//! 说明：C# 用相对路径 + `Helper.CurrentDirectory`（启动时 = exe 目录）；这里把「当前目录」做成字段 `dir`
//! （默认 `std::env::current_dir()`），测试里指向临时目录以免动到仓库。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rlinker_core::updater_signal::{
    UpdaterInfo, UpdaterInfo170, UPDATER_STATUS_CHECKED, UPDATER_STATUS_CHECKING,
    UPDATER_STATUS_DOWNLOADED, UPDATER_STATUS_DOWNLOADING, UPDATER_STATUS_EXTRACTED,
    UPDATER_STATUS_EXTRACTING,
};

/// 更新源默认值：**空 = 不检查更新**。
///
/// 偏差（有意）：C# 默认写作者的服务器 `https://static.snltty.com/downloads/linker`；
/// 本项目不自带第三方外连，需要更新时由部署方在配置/面板里填自己的更新源（与 C# 的 `UpdateUrl` 语义一致）。
pub const DEFAULT_UPDATE_URL: &str = "";
/// C# `ConfigCommonInfo.UpdateIntervalSeconds` 默认值。
pub const DEFAULT_UPDATE_INTERVAL_SECONDS: u64 = 60;

/// C# `UpdaterInfo`（`UpdaterServerTransfer.updateInfo` / `UpdaterClientTransfer.updateInfo`）的本地状态。
#[derive(Clone, Debug, Default)]
pub struct UpdaterState {
    pub version: Option<String>,
    pub msg: Option<Vec<String>>,
    pub date_time: Option<String>,
    pub machine_id: Option<String>,
    pub status: u8,
    pub length: i64,
    pub current: i64,
    /// C# `UpdaterInfo.counter`：`Status`/`Length`/`Current` 的 setter 与 `Update()` 各 +1，
    /// `Updated`（`Interlocked.And(ref counter, 0) > 0`）原子取走并判「是否有变化」。
    counter: u64,
}

impl UpdaterState {
    /// C# `UpdaterInfo.Status` setter：写值并 `counter++`。
    pub fn set_status(&mut self, v: u8) {
        self.status = v;
        self.counter = self.counter.wrapping_add(1);
    }

    /// C# `UpdaterInfo.Length` setter。
    pub fn set_length(&mut self, v: i64) {
        self.length = v;
        self.counter = self.counter.wrapping_add(1);
    }

    /// C# `UpdaterInfo.Current` setter。
    pub fn set_current(&mut self, v: i64) {
        self.current = v;
        self.counter = self.counter.wrapping_add(1);
    }

    /// C# `updateInfo.Current += n`（走 setter → `counter++`）。
    pub fn add_current(&mut self, n: i64) {
        self.current += n;
        self.counter = self.counter.wrapping_add(1);
    }

    /// C# `UpdaterInfo.Update()`：`counter++`。
    pub fn touch(&mut self) {
        self.counter = self.counter.wrapping_add(1);
    }

    /// C# `UpdaterInfo.Updated`：`Interlocked.And(ref counter, 0) > 0`（取走并返回「有过变化」）。
    pub fn take_updated(&mut self) -> bool {
        let v = self.counter;
        self.counter = 0;
        v > 0
    }

    /// 转线上 DTO `UpdaterInfo`（7 成员；`MachineId` 取本地 `machine_id`）。
    pub fn to_info(&self) -> UpdaterInfo {
        UpdaterInfo {
            version: self.version.clone(),
            msg: self.msg.clone(),
            date_time: self.date_time.clone(),
            machine_id: self.machine_id.clone(),
            status: self.status,
            length: self.length,
            current: self.current,
        }
    }

    /// 转 `UpdaterInfo170`（`ServerVersion` / `Sync2Server` 由调用方补）。
    pub fn to_info170(&self) -> UpdaterInfo170 {
        UpdaterInfo170 {
            machine_id: self.machine_id.clone(),
            version: self.version.clone(),
            status: self.status,
            length: self.length,
            current: self.current,
            server_version: None,
            sync2_server: false,
        }
    }
}

/// C# `IUpdaterCommonStore`（`ConfigCommonInfo` 的三个字段）。
#[derive(Clone, Debug)]
pub struct UpdaterConfig {
    pub update_url: String,
    pub interval_seconds: u64,
    pub check_update: bool,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            update_url: DEFAULT_UPDATE_URL.to_string(),
            interval_seconds: DEFAULT_UPDATE_INTERVAL_SECONDS,
            // 默认不自动检查（更新源为空）；部署方填好 update_url 后在面板/参数里打开
            check_update: false,
        }
    }
}

/// C# `UpdaterHelper`：持有 `updateInfo`（这里是与 `SignalState` 共享的 `Arc<Mutex<UpdaterState>>`）+ 配置。
#[derive(Clone)]
pub struct UpdaterHelper {
    state: Arc<Mutex<UpdaterState>>,
    cfg: Arc<Mutex<UpdaterConfig>>,
    /// C# `UpdaterHelper.updateInfo != null`（第一次 `Confirm` 之后才置 true）
    confirming: Arc<Mutex<bool>>,
    /// C# `Helper.CurrentDirectory`（默认进程 cwd）
    dir: PathBuf,
}

impl UpdaterHelper {
    /// C# `UpdaterHelper` 构造函数 + 配置。
    ///
    /// 偏差：C# 构造里就 `updaterInstaller.Clear()`（递归删 `*.temp`，程序目录，很小）。这里不在 `new`
    /// 里同步做 —— dev 下程序目录是 `target\debug`（2.7 万个文件，实测扫一遍 ~5s），会挡住 Web 面板起来。
    /// agent 在起完 Web 之后再 `spawn_blocking` 调 [`UpdaterHelper::clear`]（语义不变，只是晚一点）。
    pub fn new(
        state: Arc<Mutex<UpdaterState>>,
        cfg: Arc<Mutex<UpdaterConfig>>,
        dir: PathBuf,
    ) -> Self {
        Self {
            state,
            cfg,
            confirming: Arc::new(Mutex::new(false)),
            dir,
        }
    }

    pub fn set_config(&self, cfg: UpdaterConfig) {
        *self.cfg.lock().unwrap() = cfg;
    }

    /// C# `IUpdaterCommonStore.SetInterval`（`UpdaterApiController.SetInterval`）：
    /// 改更新检查间隔（秒）。C# 写配置文件 `UpdateIntervalSeconds`；Rust 端是内存配置（无运行期配置文件）。
    pub fn set_interval(&self, sec: u64) {
        self.cfg.lock().unwrap().interval_seconds = sec;
    }

    /// C# `IUpdaterCommonStore.UpdateIntervalSeconds`。
    pub fn interval_seconds(&self) -> u64 {
        self.cfg.lock().unwrap().interval_seconds
    }

    /// C# `UpdaterInstaller.Clear()`：递归删 `./**/*.temp`（上次更新留下的备份）。
    pub fn clear(&self) {
        clear_files_with_ext(&self.dir, ".temp");
    }

    /// C# `UpdaterHelper.GetUpdateInfo(updateInfo)`：`Checking` 或 `> Checked` 时不动；
    /// 否则置 `Checking` → `Check()` → 空时间 = 没查到（还原状态）→ 写 `DateTime`/`Msg`/`Version` + `Checked`。
    pub async fn get_update_info(&self) {
        {
            let s = self.state.lock().unwrap();
            // C# `if (updateInfo.Status == Checking || updateInfo.Status > Checked) return;`
            if s.status == UPDATER_STATUS_CHECKING || s.status > UPDATER_STATUS_CHECKED {
                return;
            }
        }
        let status = self.state.lock().unwrap().status;
        self.state.lock().unwrap().set_status(UPDATER_STATUS_CHECKING);
        let (datetime, msg, version) = self.check().await;
        if datetime.trim().is_empty() {
            self.state.lock().unwrap().set_status(status);
            return;
        }
        let mut s = self.state.lock().unwrap();
        s.date_time = Some(datetime);
        s.msg = Some(msg);
        s.version = Some(version);
        s.set_status(UPDATER_STATUS_CHECKED);
    }

    /// C# `UpdaterInstaller.Check()`：`GET {UpdateUrl}/version.txt`（15s 超时、忽略证书校验）→
    /// `(datetime, msg, version)`；任何失败 → `("", [], "")`。
    pub async fn check(&self) -> (String, Vec<String>, String) {
        let base = self.cfg.lock().unwrap().update_url.trim().to_string();
        if base.is_empty() {
            // 空更新源 = 不检查（默认关闭，不向第三方外连）
            log::debug!("未配置 update_url，跳过检查更新");
            return (String::new(), Vec::new(), String::new());
        }
        let url = format!("{}/version.txt", base);
        match self.check_inner(&url).await {
            Ok(v) => v,
            Err(e) => {
                // C# `catch (Exception ex) { LoggerHelper.Instance.Error(ex); }` → 返回空三元组
                log::error!("updater 检查更新失败（{url}）: {e}");
                (String::new(), Vec::new(), String::new())
            }
        }
    }

    async fn check_inner(&self, url: &str) -> Result<(String, Vec<String>, String), String> {
        // C# `HttpClientHandler.ServerCertificateCustomValidationCallback = (..) => true`
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_millis(15000))
            .build()
            .map_err(|e| format!("建 HttpClient 失败: {e}"))?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("GET 失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        let text = resp.text().await.map_err(|e| format!("读正文失败: {e}"))?;
        parse_version_txt(&text)
    }

    /// C# `UpdaterInstaller.DownloadUrlAndSavePath(version)`：`linker.dll` 在 → `linker-any.zip`；
    /// 桌面系统 → `linker-{win|linux|osx}-[musl-]{arch}.zip`；其它 → `("", "")`。保存名恒 `updater.zip`。
    pub fn download_url_and_save_path(&self, version: &str) -> (String, String) {
        let base = self.cfg.lock().unwrap().update_url.clone();
        if self.dir.join("linker.dll").exists() || Path::new("linker.dll").exists() {
            return (
                format!("{base}/{version}/linker-any.zip"),
                "updater.zip".to_string(),
            );
        }
        let os = if cfg!(target_os = "windows") {
            Some("win")
        } else if cfg!(target_os = "linux") {
            Some("linux")
        } else if cfg!(target_os = "macos") {
            Some("osx")
        } else {
            None
        };
        let Some(os) = os else {
            return (String::new(), String::new());
        };
        let mut name = format!("linker-{os}-");
        if cfg!(target_os = "linux") {
            // C# `OperatingSystem.IsLinux() && Directory.GetFiles("/lib", "*musl*").Length > 0`
            let musl = std::fs::read_dir("/lib")
                .map(|it| {
                    it.flatten()
                        .any(|e| e.file_name().to_string_lossy().contains("musl"))
                })
                .unwrap_or(false);
            if musl {
                name.push_str("musl-");
            }
        }
        name.push_str(cpu_arch());
        (format!("{base}/{version}/{name}.zip"), "updater.zip".to_string())
    }

    /// C# `UpdaterHelper.Confirm(updateInfo, version)`：版本空 → 不管；已在下载/解压 → 不管；
    /// 否则后台「`Download` → `Install`」。
    pub fn confirm(&self, version: &str) {
        if version.trim().is_empty() {
            return;
        }
        {
            let mut c = self.confirming.lock().unwrap();
            let status = self.state.lock().unwrap().status;
            // C# `if (this.updateInfo != null && this.updateInfo.Status >= UpdaterStatus.Downloading) return;`
            if *c && status >= UPDATER_STATUS_DOWNLOADING {
                log::warn!("updater Confirm 忽略：已在下载/解压中（status={status}）");
                return;
            }
            *c = true;
        }
        let me = self.clone();
        let v = version.to_string();
        tokio::spawn(async move {
            me.download(&v).await;
            me.install().await;
        });
    }

    /// C# `UpdaterHelper.Download(version)`：`Downloading` → 下载到 `updater.zip`（进度写 `Length`/`Current`）
    /// → `Downloaded`；失败删文件并还原状态。
    async fn download(&self, version: &str) {
        let status = self.state.lock().unwrap().status;
        let (url, save_path) = self.download_url_and_save_path(version);
        {
            let mut s = self.state.lock().unwrap();
            s.set_status(UPDATER_STATUS_DOWNLOADING);
            s.set_current(0);
            s.set_length(0);
        }
        if url.trim().is_empty() {
            self.state.lock().unwrap().set_status(status);
            return;
        }
        let path = self.dir.join(&save_path);
        let _ = std::fs::remove_file(&path);
        log::warn!("updater {url}");
        if let Err(e) = self.download_inner(&url, &path, status).await {
            log::error!("updater 下载失败（{url} → {}）: {e}", path.display());
            let _ = std::fs::remove_file(&path);
            self.state.lock().unwrap().set_status(status);
        }
    }

    async fn download_inner(&self, url: &str, path: &Path, status: u8) -> Result<(), String> {
        // C# 这里的 `new HttpClient()` 用默认证书校验（与 `Check` 的「不校链」不同）
        let mut resp = reqwest::Client::new()
            .get(url)
            .send()
            .await
            .map_err(|e| format!("GET 失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        // C# `updateInfo.Length = response.Content.Headers.ContentLength ?? 0`
        let length = resp.content_length().unwrap_or(0) as i64;
        self.state.lock().unwrap().set_length(length);
        // C# 磁盘剩余空间检查（Android 跳过）：`DriveInfo(Path.GetPathRoot(savePath)).AvailableFreeSpace < Length`
        if length > 0 {
            if let Some(free) = free_space_of(path) {
                if free < length as u64 {
                    log::error!("updater 文件 {length} 字节，磁盘剩余 {free} 字节，放弃下载");
                    self.state.lock().unwrap().set_status(status);
                    return Ok(());
                }
            }
        }
        let mut out = std::fs::File::create(path)
            .map_err(|e| format!("创建 {} 失败: {e}", path.display()))?;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("读下载流失败: {e}"))?
        {
            use std::io::Write;
            out.write_all(&chunk)
                .map_err(|e| format!("写 {} 失败: {e}", path.display()))?;
            self.state.lock().unwrap().add_current(chunk.len() as i64);
        }
        {
            use std::io::Write;
            out.flush()
                .map_err(|e| format!("刷 {} 失败: {e}", path.display()))?;
        }
        self.state.lock().unwrap().set_status(UPDATER_STATUS_DOWNLOADED);
        Ok(())
    }

    /// C# `UpdaterHelper.Install()`：只有 `Downloaded` 才干活；`Extracting` → 解压 → `Extracted`；
    /// 失败还原状态。`Helper.AppExit(1)` 由这里做（`install_inner` 返回 `true` 表示要退出）。
    async fn install(&self) {
        if self.state.lock().unwrap().status != UPDATER_STATUS_DOWNLOADED {
            return;
        }
        let status = self.state.lock().unwrap().status;
        {
            let mut s = self.state.lock().unwrap();
            s.set_status(UPDATER_STATUS_EXTRACTING);
            s.set_current(0);
            s.set_length(0);
        }
        match self.install_inner().await {
            Ok(exit) => {
                self.state.lock().unwrap().set_status(UPDATER_STATUS_EXTRACTED);
                if exit {
                    log::info!("updater 解压完成 → 退出进程（C# Helper.AppExit(1)）");
                    std::process::exit(1);
                }
            }
            Err(e) => {
                log::error!("updater 解压安装失败: {e}");
                self.state.lock().unwrap().set_status(status);
            }
        }
    }

    /// C# `UpdaterInstaller.Install(processs)`。返回 `Ok(true)` = C# 末尾会 `Helper.AppExit(1)`。
    ///
    /// 1. 清 `./web/` 下的 `.css` / `.js`（旧前端产物）；
    /// 2. `ZipFile.OpenRead("updater.zip")`，`total = Σ entry.Length`；
    /// 3. 每个 entry：目标路径 = `FullName.Substring(IndexOf('/'))` 拼到当前目录（**去掉第一段** zip 顶层目录）；
    ///    目录 entry 跳过；目标已存在 → 先改名 `{path}.temp`（失败就跳过该 entry）；
    /// 4. 解压完删 `updater.zip`，Linux/macOS 给 `./linker` 加可执行位，删 `linker.service.exe` / `linker.ics.exe`。
    pub async fn install_inner(&self) -> Result<bool, String> {
        if !(cfg!(windows) || cfg!(target_os = "linux") || cfg!(target_os = "macos")) {
            // C#：非 Windows/Linux/macOS 只 `processs(100, 100)` 就返回（不动文件、不退出）
            let mut s = self.state.lock().unwrap();
            s.set_length(100);
            s.add_current(100);
            return Ok(false);
        }
        let dir = self.dir.clone();
        clear_files_with_ext(&dir.join("web"), ".css");
        clear_files_with_ext(&dir.join("web"), ".js");
        let zip_path = dir.join("updater.zip");
        let file = std::fs::File::open(&zip_path)
            .map_err(|e| format!("打开 {} 失败: {e}", zip_path.display()))?;
        let mut archive =
            zip::ZipArchive::new(file).map_err(|e| format!("读 zip 失败: {e}"))?;
        // C# `long total = archive.Entries.Sum(c => c.Length); processs(total, 0);`
        let mut total = 0u64;
        for i in 0..archive.len() {
            let e = archive
                .by_index_raw(i)
                .map_err(|e| format!("读第 {i} 个 entry 失败: {e}"))?;
            total += e.size();
        }
        self.state.lock().unwrap().set_length(total as i64);

        for i in 0..archive.len() {
            let mut e = archive
                .by_index(i)
                .map_err(|e| format!("读第 {i} 个 entry 失败: {e}"))?;
            let name = e
                .name()
                .map_err(|e| format!("第 {i} 个 entry 名解码失败: {e}"))?
                .into_owned();
            // C# `entry.FullName.Substring(entry.FullName.IndexOf('/'))`：没有 '/' → 抛异常（外层还原状态）
            let Some(idx) = name.find('/') else {
                return Err(format!("entry {name:?} 里没有 '/'（C# Substring(-1) 抛异常）"));
            };
            if name.ends_with('/') || name.ends_with('\\') {
                continue; // 目录 entry
            }
            let rel = name[idx..].trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let entry_path = dir.join(rel);
            if let Some(parent) = entry_path.parent() {
                if !parent.exists() {
                    std::fs::create_dir_all(parent)
                        .map_err(|err| format!("建目录 {} 失败: {err}", parent.display()))?;
                }
            }
            if entry_path.exists() {
                // C# `File.Move(entryPath, $"{entryPath}.temp", true)`；失败 → `continue`（保留旧文件）
                let bak = PathBuf::from(format!("{}.temp", entry_path.display()));
                let _ = std::fs::remove_file(&bak);
                if let Err(err) = std::fs::rename(&entry_path, &bak) {
                    log::warn!(
                        "updater 备份 {} 失败，跳过该文件: {err}",
                        entry_path.display()
                    );
                    continue;
                }
            }
            let mut out = std::fs::File::create(&entry_path)
                .map_err(|err| format!("创建 {} 失败: {err}", entry_path.display()))?;
            let mut buf = [0u8; 4096];
            loop {
                let n = std::io::Read::read(&mut e, &mut buf)
                    .map_err(|err| format!("读 entry {name} 失败: {err}"))?;
                if n == 0 {
                    break;
                }
                use std::io::Write;
                out.write_all(&buf[..n])
                    .map_err(|err| format!("写 {} 失败: {err}", entry_path.display()))?;
                self.state.lock().unwrap().add_current(n as i64);
            }
            {
                use std::io::Write;
                out.flush()
                    .map_err(|err| format!("刷 {} 失败: {err}", entry_path.display()))?;
            }
        }
        drop(archive);
        let _ = std::fs::remove_file(&zip_path);
        #[cfg(unix)]
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            // C# `File.SetUnixFileMode("./linker", GroupExecute|OtherExecute|UserExecute)`
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("linker");
            if let Ok(meta) = std::fs::metadata(&p) {
                let mut perm = meta.permissions();
                perm.set_mode(perm.mode() | 0o111);
                let _ = std::fs::set_permissions(&p, perm);
            }
        }
        let _ = std::fs::remove_file(dir.join("linker.service.exe"));
        let _ = std::fs::remove_file(dir.join("linker.ics.exe"));
        Ok(true)
    }

    /// C# `UpdaterServerTransfer.CheckTask()`（`TimerHelper.SetIntervalLong(action, () => ms)`：
    /// **先跑一次**再按 `UpdateIntervalSeconds * 1000` 定时）：`CheckUpdate` 才 `GetUpdateInfo`。
    pub fn spawn_check_task(&self) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let (interval, enabled) = {
                    let c = me.cfg.lock().unwrap();
                    (
                        c.interval_seconds.max(1),
                        c.check_update && !c.update_url.trim().is_empty(),
                    )
                };
                if enabled {
                    me.get_update_info().await;
                }
                tokio::time::sleep(Duration::from_secs(interval)).await;
            }
        });
    }
}

/// C# `UpdaterInstaller.ClearTempFiles(path, ext)`：递归删名字以 `ext` 结尾的文件（失败忽略）。
fn clear_files_with_ext(path: &Path, ext: &str) {
    let Ok(rd) = std::fs::read_dir(path) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            clear_files_with_ext(&p, ext);
        } else if p
            .file_name()
            .map(|n| n.to_string_lossy().ends_with(ext))
            .unwrap_or(false)
        {
            if let Err(err) = std::fs::remove_file(&p) {
                log::debug!("updater 清理 {} 失败: {err}", p.display());
            }
        }
    }
}

/// C# `Check()` 的解析：`str.Split(Environment.NewLine)` → 每段 `Trim('\r').Trim('\n')`；
/// 只有 1 段时再按 `'\n'` 切 → `arr[0]` 版本、`arr[1]` 时间（`DateTime.Parse` 后格式化成
/// `yyyy-MM-dd HH:mm:ss`）、`arr.Skip(2)` 说明。
fn parse_version_txt(text: &str) -> Result<(String, Vec<String>, String), String> {
    let sep: &str = if cfg!(windows) { "\r\n" } else { "\n" };
    let trim = |s: &str| s.trim_matches(|c| c == '\r' || c == '\n').to_string();
    let mut arr: Vec<String> = text.split(sep).map(trim).collect();
    if arr.len() == 1 {
        arr = text.split('\n').map(trim).collect();
    }
    if arr.len() < 2 {
        return Err(format!("version.txt 不足 2 行（{} 行）", arr.len()));
    }
    let version = arr[0].clone();
    let datetime = parse_datetime(&arr[1])
        .ok_or_else(|| format!("时间列无法解析：{:?}", arr[1]))?;
    let msg = arr[2..].to_vec();
    Ok((datetime, msg, version))
}

/// C# `DateTime.Parse(s).ToString("yyyy-MM-dd HH:mm:ss")` 的常用格式子集
/// （`yyyy-MM-dd` / `yyyy/MM/dd`，可带 `T` 或空格 + `HH:mm[:ss[.fff]]` + 时区后缀）。
fn parse_datetime(s: &str) -> Option<String> {
    let s = s.trim();
    let (date, rest) = match s.find(|c| c == ' ' || c == 'T' || c == 't') {
        Some(i) => (&s[..i], s[i + 1..].trim()),
        None => (s, ""),
    };
    let mut dp = date.split(|c| c == '-' || c == '/');
    let y: i32 = dp.next()?.parse().ok()?;
    let mo: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) {
        return None;
    }
    let (mut h, mut mi, mut sec) = (0u32, 0u32, 0u32);
    if !rest.is_empty() {
        // 去掉时区后缀（`Z` / `+08:00` / `-08:00`）与小数秒
        let t = rest
            .split(|c| c == '+' || c == '-' || c == 'Z' || c == 'z' || c == ' ')
            .next()
            .unwrap_or("");
        let mut tp = t.split(':');
        h = tp.next()?.parse().ok()?;
        mi = tp.next().unwrap_or("0").parse().ok()?;
        sec = tp
            .next()
            .unwrap_or("0")
            .split('.')
            .next()
            .unwrap_or("0")
            .parse()
            .ok()?;
        if h > 23 || mi > 59 || sec > 59 {
            return None;
        }
    }
    Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{sec:02}"))
}

fn days_in_month(y: i32, mo: u32) -> u32 {
    match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// C# `RuntimeInformation.ProcessArchitecture.ToString().ToLower()`。
fn cpu_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else if cfg!(target_arch = "s390x") {
        "s390x"
    } else if cfg!(target_arch = "loongarch64") {
        "loongarch64"
    } else if cfg!(target_arch = "powerpc64") {
        "ppc64le"
    } else {
        "unknown"
    }
}

/// C# `DriveInfo(Path.GetPathRoot(path)).AvailableFreeSpace`（拿不到 → `None`，调用方跳过检查）。
#[cfg(windows)]
fn free_space_of(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let root: String = path.to_string_lossy().chars().take(3).collect(); // 形如 `C:\`
    let wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpDirectoryName: *const u16,
            lpFreeBytesAvailableToCaller: *mut u64,
            lpTotalNumberOfBytes: *mut u64,
            lpTotalNumberOfFreeBytes: *mut u64,
        ) -> i32;
    }
    let mut avail = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        Some(avail)
    } else {
        None
    }
}

#[cfg(unix)]
fn free_space_of(path: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    if r == 0 {
        Some(st.f_bavail as u64 * st.f_frsize as u64)
    } else {
        None
    }
}

#[cfg(not(any(windows, unix)))]
fn free_space_of(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C# `Check()` 的解析：`arr[0]` 版本、`arr[1]` 时间（规范化成 `yyyy-MM-dd HH:mm:ss`）、
    /// 其余为说明；不足 2 行 / 时间不可解析 → 失败（调用方按「没查到」还原状态）。
    #[test]
    fn parse_version_txt_matches_csharp() {
        // 本机换行（Windows `\r\n`；其它 `\n`）
        let text = if cfg!(windows) {
            "1.2.3\r\n2026-12-24 10:00:00\r\nline1\r\nline2\r\n"
        } else {
            "1.2.3\n2026-12-24 10:00:00\nline1\nline2\n"
        };
        let (dt, msg, ver) = parse_version_txt(text).expect("应能解析");
        assert_eq!(ver, "1.2.3");
        assert_eq!(dt, "2026-12-24 10:00:00");
        // C# `Split` 保留末尾空串 → msg 末尾会多一个空串（照抄）
        assert_eq!(msg, vec!["line1".to_string(), "line2".to_string(), String::new()]);

        // 只有一行（没有换行）→ 按 `\n` 再切还是 1 段 → 失败
        assert!(parse_version_txt("1.2.3").is_err(), "不足 2 行");
        // 时间不可解析 → 失败（C# `DateTime.Parse` 抛异常被外层 catch）
        let bad = if cfg!(windows) {
            "1.2.3\r\nnot-a-date\r\n"
        } else {
            "1.2.3\nnot-a-date\n"
        };
        assert!(parse_version_txt(bad).is_err());
        // `arr.Length == 1` 才会退到按 `\n` 切：Windows 上用 `\n` 写的文件
        if cfg!(windows) {
            let lf = "2.0.0\n2026-01-02T03:04:05\nm1\n";
            let (dt, msg, ver) = parse_version_txt(lf).expect("退到 \\n 切");
            assert_eq!(ver, "2.0.0");
            assert_eq!(dt, "2026-01-02 03:04:05");
            assert_eq!(msg, vec!["m1".to_string(), String::new()]);
        }
    }

    /// C# `DateTime.Parse(s).ToString("yyyy-MM-dd HH:mm:ss")` 的常用格式。
    #[test]
    fn parse_datetime_matches_dotnet_formats() {
        assert_eq!(parse_datetime("2026-12-24 10:00:00").as_deref(), Some("2026-12-24 10:00:00"));
        assert_eq!(parse_datetime("2026-12-24T10:00:00").as_deref(), Some("2026-12-24 10:00:00"));
        assert_eq!(parse_datetime("2026/12/24 10:00").as_deref(), Some("2026-12-24 10:00:00"));
        assert_eq!(parse_datetime("2026-12-24").as_deref(), Some("2026-12-24 00:00:00"));
        assert_eq!(
            parse_datetime("2026-12-24T10:00:00.123Z").as_deref(),
            Some("2026-12-24 10:00:00"),
            "小数秒与时区后缀忽略"
        );
        assert_eq!(
            parse_datetime("2026-12-24 10:00:00+08:00").as_deref(),
            Some("2026-12-24 10:00:00")
        );
        assert_eq!(parse_datetime("2026-02-29"), None, "2026 不是闰年");
        assert_eq!(parse_datetime("2024-02-29").as_deref(), Some("2024-02-29 00:00:00"));
        assert_eq!(parse_datetime("not-a-date"), None);
    }

    /// `DownloadUrlAndSavePath` 的平台产物名（`linker-{os}-[musl-]{arch}.zip` + `updater.zip`）。
    #[test]
    fn download_url_and_save_path_matches_csharp() {
        let tmp = std::env::temp_dir().join(format!("rlinker-upd-url-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let state = Arc::new(Mutex::new(UpdaterState::default()));
        let cfg = Arc::new(Mutex::new(UpdaterConfig {
            update_url: "http://127.0.0.1:9/u".to_string(),
            ..Default::default()
        }));
        let h = UpdaterHelper::new(state, cfg, tmp.clone());
        let (url, save) = h.download_url_and_save_path("1.2.3");
        let os = if cfg!(windows) {
            "win"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            "osx"
        };
        assert!(url.starts_with(&format!("http://127.0.0.1:9/u/1.2.3/linker-{os}-")));
        assert!(url.ends_with(&format!("-{}.zip", cpu_arch())) || !cfg!(target_os = "linux"));
        assert_eq!(save, "updater.zip");
        // 有 `linker.dll` → `linker-any.zip`
        std::fs::write(tmp.join("linker.dll"), b"x").unwrap();
        let (url, save) = h.download_url_and_save_path("1.2.3");
        assert_eq!(url, "http://127.0.0.1:9/u/1.2.3/linker-any.zip");
        assert_eq!(save, "updater.zip");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// 极简 HTTP 服务端：`/version.txt` + `/1.2.3/{zip}`（把给定字节用 `Content-Length` 发出去）。
    async fn spawn_http(version_txt: &'static str, zip: Vec<u8>) -> (u16, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body: Vec<u8> = if req.starts_with("GET /version.txt") {
                    version_txt.as_bytes().to_vec()
                } else {
                    zip.clone()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.flush().await;
            }
        });
        (port, h)
    }

    /// 造一个 `updater.zip`：顶层目录 `linker-win-x64/`，含 `linker.exe` + `web/index.js` + 一个目录 entry。
    fn make_zip() -> Vec<u8> {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opt: zip::write::SimpleFileOptions =
                zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            w.add_directory("linker-win-x64/", opt).unwrap();
            w.start_file("linker-win-x64/linker.exe", opt).unwrap();
            w.write_all(b"NEW-EXE").unwrap();
            w.add_directory("linker-win-x64/web/", opt).unwrap();
            w.start_file("linker-win-x64/web/index.js", opt).unwrap();
            w.write_all(b"NEW-JS").unwrap();
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    /// `UpdaterHelper` 全流程（对本地 HTTP）：`GetUpdateInfo`（`Checking → Checked`、写 `DateTime/Msg/Version`）→
    /// `Download`（`Length`/`Current`、`Downloaded`）→ `install_inner`（解压、旧文件改名 `.temp`、删 zip、
    /// 清 `web/*.js`、返回「要退出」）。再验一次「查不到」：状态还原成原值。
    #[tokio::test]
    async fn updater_check_download_install_against_local_http() {
        let tmp = std::env::temp_dir().join(format!("rlinker-upd-flow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("web")).unwrap();
        // 旧文件：会被改名成 `.temp`；`web/index.js` 先被「清 .js」删掉
        std::fs::write(tmp.join("linker.exe"), b"OLD-EXE").unwrap();
        std::fs::write(tmp.join("web").join("index.js"), b"OLD-JS").unwrap();
        std::fs::write(tmp.join("web").join("old.css"), b"OLD-CSS").unwrap();
        std::fs::write(tmp.join("linker.service.exe"), b"SVC").unwrap();

        let vtxt: &'static str = if cfg!(windows) {
            "1.2.3\r\n2026-12-24 10:00:00\r\nfix1\r\nfix2\r\n"
        } else {
            "1.2.3\n2026-12-24 10:00:00\nfix1\nfix2\n"
        };
        let (port, _h) = spawn_http(vtxt, make_zip()).await;

        let state = Arc::new(Mutex::new(UpdaterState {
            status: UPDATER_STATUS_CHECKED,
            ..Default::default()
        }));
        let cfg = Arc::new(Mutex::new(UpdaterConfig {
            update_url: format!("http://127.0.0.1:{port}"),
            interval_seconds: 3600,
            check_update: false,
        }));
        let h = UpdaterHelper::new(state.clone(), cfg, tmp.clone());

        // 1) 检查更新
        h.get_update_info().await;
        {
            let s = state.lock().unwrap();
            assert_eq!(s.status, UPDATER_STATUS_CHECKED);
            assert_eq!(s.version.as_deref(), Some("1.2.3"));
            assert_eq!(s.date_time.as_deref(), Some("2026-12-24 10:00:00"));
            assert_eq!(
                s.msg.as_ref().unwrap()[..2].to_vec(),
                vec!["fix1".to_string(), "fix2".to_string()]
            );
        }
        // 2) 下载
        h.download("1.2.3").await;
        {
            let s = state.lock().unwrap();
            assert_eq!(s.status, UPDATER_STATUS_DOWNLOADED, "下载完 → Downloaded");
            assert_eq!(s.current, s.length, "Current 应等于 Content-Length");
            assert!(s.length > 0);
        }
        assert!(tmp.join("updater.zip").exists(), "应落盘 updater.zip");
        // 3) 解压安装
        let exit = h.install_inner().await.expect("解压应成功");
        assert!(exit, "桌面系统解压后 C# 会 Helper.AppExit(1)");
        assert_eq!(std::fs::read(tmp.join("linker.exe")).unwrap(), b"NEW-EXE");
        assert_eq!(std::fs::read(tmp.join("linker.exe.temp")).unwrap(), b"OLD-EXE", "旧文件改名 .temp");
        assert_eq!(std::fs::read(tmp.join("web").join("index.js")).unwrap(), b"NEW-JS");
        assert!(!tmp.join("web").join("old.css").exists(), "解压前清 ./web/*.css");
        assert!(!tmp.join("updater.zip").exists(), "装完删 updater.zip");
        assert!(!tmp.join("linker.service.exe").exists(), "装完删 linker.service.exe");
        // 再跑一次 `clear()`：删掉 `.temp` 备份
        h.clear();
        assert!(!tmp.join("linker.exe.temp").exists(), "Clear 删 **/*.temp");

        // 4) 查不到：URL 指到不存在的端口 → 状态还原成原值、不改 DateTime/Version
        let cfg2 = Arc::new(Mutex::new(UpdaterConfig {
            update_url: "http://127.0.0.1:1/none".to_string(),
            interval_seconds: 3600,
            check_update: false,
        }));
        let state2 = Arc::new(Mutex::new(UpdaterState {
            status: UPDATER_STATUS_CHECKED,
            ..Default::default()
        }));
        let h2 = UpdaterHelper::new(state2.clone(), cfg2, tmp.clone());
        h2.get_update_info().await;
        let s2 = state2.lock().unwrap();
        assert_eq!(s2.status, UPDATER_STATUS_CHECKED, "查不到 → 还原状态（C# 同）");
        assert!(s2.version.is_none());
        assert!(s2.date_time.is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// C# `UpdaterInfo` 的 `counter` / `Updated` / `Update()`：
    /// `Status`/`Length`/`Current` 的 setter 与 `Update()` 各 +1；`Updated` 是
    /// `Interlocked.And(ref counter, 0) > 0`（取走后再看 = false）；`to_info`/`to_info170` 字段对齐。
    #[test]
    fn updater_state_counter_and_dto_match_csharp() {
        let mut st = UpdaterState::default();
        assert!(!st.take_updated(), "初始没变化");
        st.set_status(UPDATER_STATUS_CHECKING);
        assert!(st.take_updated(), "set_status 应计一次变化");
        assert!(!st.take_updated(), "取走后清零");
        st.set_length(100);
        st.set_current(0);
        assert!(st.take_updated());
        st.add_current(30);
        assert_eq!(st.current, 30);
        assert!(st.take_updated(), "add_current 也计一次");
        st.touch();
        assert!(st.take_updated(), "Update() = touch()");
        // 直接写字段不计（C# 只有 setter 才 `Interlocked.Increment`）
        st.version = Some("1.2.3".to_string());
        st.date_time = Some("2026-12-24 10:00:00".to_string());
        st.machine_id = Some("M1".to_string());
        assert!(!st.take_updated(), "普通字段赋值不计数（C# 同）");
        let i = st.to_info();
        assert_eq!(i.version.as_deref(), Some("1.2.3"));
        assert_eq!(i.machine_id.as_deref(), Some("M1"));
        assert_eq!(i.status, UPDATER_STATUS_CHECKING);
        assert_eq!(i.length, 100);
        assert_eq!(i.current, 30);
        let i170 = st.to_info170();
        assert_eq!(i170.machine_id.as_deref(), Some("M1"));
        assert_eq!(i170.status, UPDATER_STATUS_CHECKING);
        assert_eq!(i170.server_version, None);
        assert!(!i170.sync2_server);
    }
}
