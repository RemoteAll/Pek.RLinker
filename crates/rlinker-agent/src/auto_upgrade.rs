//! 客户端**自动升级**（第 134 步）——定时问服务端「客户端升级包」有没有新版本，有就升级。
//!
//! 流程（全程复用已有件，不另起一套）：
//! 1. 定时（`upgrade_interval` 秒，默认 1800；`upgrade_auto=false` 关）GET
//!    `{upgrade_url}/upgrade/agent/catalog`（服务端面板分发端点，免鉴权）→ 拿到各平台包清单；
//! 2. 挑 `platform == 本机平台`（`win-x64` / `linux-x64`…）里版本最大的那个；
//! 3. `dhrust::version::is_newer(远端, 本机 CARGO_PKG_VERSION)` 为真才下载
//!    `GET {upgrade_url}/upgrade/agent/download?file=<file>` → 校验 SHA-256；
//! 4. 写进 `{部署根}/Upgrade/rlinker-agent-<ver>[.exe]`（`.tmp` 写完再改名，避免半截文件被扫到）；
//! 5. `rlinker_rt::self_upgrade` 5 秒内发现 → `-selftest` 自检 → 原子替换 → 交接重启（无需停服）。
//!
//! `upgrade_url` 为空时自动推导升级源（第 134 步起、第 191 步修正）：
//! 1. 先试 **控制端口** `http://{server_host}:{control_port}`（登录/信令都走它，客户端一定连得通；
//!    服务端 0.1.17+ 在该端口用首字节 `G` 提供同一份 `/upgrade/agent/*`）；
//! 2. 再试服务端面板`http://{server_host}:61805`（旧服务端只在那里提供；部署文档建议 61805 仅运维网段开放，
//!    所以它不能做唯一源——现场就是 `检查失败（源 http://120.79.187.148:61805）`）；
//! 3. 两个都不行 → 一条 warn（带两个 URL 与各自错误）。面板「配置」页可直接写 `upgrade_url` 指定。

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 服务端面板默认端口（升级分发端点挂在服务端面板上）。
pub const DEFAULT_PANEL_PORT: u16 = 61805;
/// 首次检查的启动延时（等登录/面板起来，别抢启动时的 IO）。
const FIRST_DELAY: Duration = Duration::from_secs(20);
/// 目录拉取超时与上限（小 JSON）。
const CATALOG_TIMEOUT: Duration = Duration::from_secs(10);
const CATALOG_MAX: usize = 1024 * 1024;
/// 升级包下载超时与上限（exe 通常 10~30MB）。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const DOWNLOAD_MAX: usize = 128 * 1024 * 1024;

/// 自动升级配置（与 `AgentConfig.upgrade_*` 同步；面板保存会刷新）。
#[derive(Clone, Debug)]
pub struct AutoUpgradeCfg {
    pub url: String,
    pub interval: u64,
    pub auto: bool,
}

impl Default for AutoUpgradeCfg {
    fn default() -> Self {
        Self {
            url: String::new(),
            interval: 1800,
            auto: true,
        }
    }
}

/// 最近一次检查的结果（面板/`/api/status` 展示）。
#[derive(Clone, Debug, Default)]
pub struct AutoUpgradeStatus {
    pub last_check: String,
    pub latest: String,
    pub message: String,
}

/// 自动升级状态机（进程内单例，挂在 `AppState.auto_upgrade`）。
pub struct AutoUpgrade {
    pub cfg: Mutex<AutoUpgradeCfg>,
    pub status: Mutex<AutoUpgradeStatus>,
    /// 部署根（`Upgrade/` 与包落盘都在它下面）
    pub base: PathBuf,
}

/// 本机平台标签（与服务端 `web::platform_tag()`、打包 zip 名一致）。
pub fn platform_tag() -> &'static str {
    if cfg!(target_os = "windows") {
        if cfg!(target_arch = "x86_64") {
            "win-x64"
        } else {
            "win-arm64"
        }
    } else if cfg!(target_os = "linux") {
        if cfg!(target_arch = "x86_64") {
            "linux-x64"
        } else {
            "linux-arm64"
        }
    } else if cfg!(target_os = "macos") {
        "osx-x64"
    } else {
        "any"
    }
}

impl AutoUpgrade {
    pub fn new(base: PathBuf) -> Self {
        Self {
            cfg: Mutex::new(AutoUpgradeCfg::default()),
            status: Mutex::new(AutoUpgradeStatus::default()),
            base,
        }
    }

    /// 用配置刷新（启动时与面板保存配置时调）。
    pub fn set_cfg(&self, url: &str, interval: u64, auto: bool) {
        let mut c = self.cfg.lock().unwrap();
        c.url = url.trim().to_string();
        c.interval = interval.max(10);
        c.auto = auto;
    }

    /// 候选升级源（按优先级）：`upgrade_url` 非空就只用它；
    /// 否则 `http://{host}:{control_port}` → `http://{host}:61805`（旧服务端的面板）。
    /// `server_host` 自带端口（`1.2.3.4:61802` / `域名:端口`）时视为完整地址，只出一条。
    pub fn urls_of(&self, server_host: &str, control_port: u16) -> Vec<String> {
        let u = self.cfg.lock().unwrap().url.trim().to_string();
        if !u.is_empty() {
            return vec![u.trim_end_matches('/').to_string()];
        }
        let h = server_host.trim();
        if h.is_empty() {
            return Vec::new();
        }
        if h.contains(':') && !h.starts_with('[') {
            // 形如 `1.2.3.4:61805` 或 `domain:port`（已带端口）
            return vec![format!("http://{h}")];
        }
        let ctl = if control_port == 0 { 61802 } else { control_port };
        let mut out = vec![format!("http://{h}:{ctl}")];
        let panel = format!("http://{h}:{DEFAULT_PANEL_PORT}");
        if panel != out[0] {
            out.push(panel);
        }
        out
    }

    /// 主升级源（状态展示 / 日志用）：候选表的第一项。
    pub fn url_of(&self, server_host: &str, control_port: u16) -> String {
        self.urls_of(server_host, control_port)
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    /// 检查一次并（如有新版本）下载落盘到 `Upgrade/`。返回 `Ok(Some(版本))` 表示已投放待替换。
    pub async fn check_once(
        &self,
        server_host: &str,
        control_port: u16,
    ) -> Result<Option<String>, String> {
        let bases = self.urls_of(server_host, control_port);
        if bases.is_empty() {
            return Err("升级源为空（upgrade_url 未配置且 server_host 为空）".to_string());
        }
        let mut errs: Vec<String> = Vec::new();
        let mut fetched: Option<(String, Vec<u8>)> = None;
        for base in &bases {
            let cat_url = format!("{base}/upgrade/agent/catalog");
            match rlinker_rt::self_upgrade::http_get_bytes(&cat_url, CATALOG_TIMEOUT, CATALOG_MAX)
                .await
            {
                Ok(raw) => {
                    fetched = Some((base.clone(), raw));
                    break;
                }
                Err(e) => {
                    log::debug!("自动升级：升级源 {base} 不可用（{e}），试下一个候选");
                    errs.push(format!("{cat_url} → {e}"));
                }
            }
        }
        let Some((base, raw)) = fetched else {
            return Err(format!("所有升级源都不可用（{}）", errs.join("；")));
        };
        let v: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("解析 {base}/upgrade/agent/catalog 返回的 JSON 失败：{e}"))?;
        let list = v
            .get("packages")
            .and_then(|p| p.as_array())
            .cloned()
            .unwrap_or_default();
        let me = platform_tag();
        let cur = env!("CARGO_PKG_VERSION");
        let mut best: Option<(String, String, String, u64)> = None; // (ver, file, sha256, size)
        for p in list {
            let plat = p.get("platform").and_then(|x| x.as_str()).unwrap_or("");
            if plat != me {
                continue;
            }
            let ver = p.get("version").and_then(|x| x.as_str()).unwrap_or("");
            let file = p.get("file").and_then(|x| x.as_str()).unwrap_or("");
            if ver.is_empty() || file.is_empty() {
                continue;
            }
            let sha = p
                .get("sha256")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let size = p.get("size").and_then(|x| x.as_u64()).unwrap_or(0);
            let newer = dhrust::version::is_newer(ver, cur);
            if !newer {
                continue;
            }
            if best.as_ref().map(|(bv, ..)| dhrust::version::is_newer(ver, bv)).unwrap_or(true) {
                best = Some((ver.to_string(), file.to_string(), sha, size));
            }
        }
        let Some((ver, file, sha, size)) = best else {
            let msg = format!("已是最新（本机 v{cur}，服务端没有 {me} 平台的更新包）");
            log::debug!("自动升级：{msg}");
            self.set_status(&msg, "");
            return Ok(None);
        };
        log::info!(
            "自动升级：服务端有 {me} 平台新版本 v{ver}（本机 v{cur}，{size} 字节），开始下载 {file}"
        );
        let dl_url = format!(
            "{base}/upgrade/agent/download?file={}",
            url_encode(&file)
        );
        let data =
            rlinker_rt::self_upgrade::http_get_bytes(&dl_url, DOWNLOAD_TIMEOUT, DOWNLOAD_MAX).await?;
        if data.is_empty() {
            return Err(format!("下载 {dl_url} 得到 0 字节"));
        }
        if !sha.is_empty() {
            let got = dhrust::sign::sha256_hex(&data);
            if !got.eq_ignore_ascii_case(&sha) {
                return Err(format!(
                    "下载的 {file} SHA-256 不符（清单 {sha}，实得 {got}），已丢弃不落盘"
                ));
            }
        }
        if !rlinker_rt::self_upgrade::program_from_package(&data, &["rlinker-agent.exe", "rlinker-agent"])
            .is_ok()
        {
            return Err(format!(
                "下载的 {file} 既不是 zip 也不是可执行文件（缺 PK/MZ/ELF 魔数），已丢弃不落盘"
            ));
        }
        let dir = self.base.join("Upgrade");
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("创建升级目录失败（{}）：{e}", dir.display()))?;
        let ext = if cfg!(windows) { ".exe" } else { "" };
        let name = format!("rlinker-agent-{ver}{ext}");
        let tmp = dir.join(format!("{name}.tmp"));
        let dst = dir.join(&name);
        std::fs::write(&tmp, &data).map_err(|e| format!("写升级包失败（{}）：{e}", tmp.display()))?;
        std::fs::rename(&tmp, &dst)
            .map_err(|e| format!("改名 {name} 失败（{}）：{e}", dst.display()))?;
        log::info!(
            "自动升级：v{ver} 已投放 {}（{} 字节，SHA-256 {}）→ 5 秒内自检 → 替换 → 自动重启",
            dst.display(),
            data.len(),
            if sha.is_empty() { "未校验" } else { sha.as_str() }
        );
        self.set_status(
            &format!("发现新版本 v{ver}，已投放 {} 等待自检替换重启", dst.display()),
            &ver,
        );
        Ok(Some(ver))
    }

    fn set_status(&self, msg: &str, latest: &str) {
        let mut s = self.status.lock().unwrap();
        s.last_check = dhrust::times::now_local_text();
        s.message = msg.to_string();
        if !latest.is_empty() {
            s.latest = latest.to_string();
        }
    }

    /// 后台定时任务：`state` 用来读当前配置（`server_host` / `upgrade_*`）。
    pub fn spawn(self: &Arc<Self>, state: Arc<crate::web::AppState>) {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(FIRST_DELAY).await;
            loop {
                let (auto, interval, host, control_port, connected) = {
                    let cfg = me.cfg.lock().unwrap().clone();
                    let (host, control_port) = {
                        let st = state.config.lock().unwrap();
                        (st.server_host.clone(), st.control_port)
                    };
                    let connected = state.connected.load(Ordering::SeqCst);
                    (cfg.auto, cfg.interval, host, control_port, connected)
                };
                // 未连上信令（还没登录成功）先不检查——下次再来
                if auto && connected {
                    match me.check_once(&host, control_port).await {
                        Ok(Some(v)) => {
                            // 已投放，等 self_upgrade 替换重启（5 秒内）；期间继续按周期等下轮
                            log::info!("自动升级：等待 v{v} 自检替换（本进程将被重启）");
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log::warn!(
                                "自动升级：检查失败（候选升级源 {}，服务端主机 {host}，控制端口 {control_port}）：{e}；\
                                 下轮（{interval}s 后）重试 —— 若一直失败：① 服务端需 0.1.17+（控制端口才提供升级目录）；\
                                 ② 或确认服务端 61805 面板端口对客户端开放；③ 或在面板配置 `upgrade_url`，或 `upgrade_auto=false` 关闭。",
                                me.urls_of(&host, control_port).join(" , ")
                            );
                            me.set_status(&format!("检查失败：{e}"), "");
                        }
                    }
                }
                let secs = interval.clamp(10, 7 * 24 * 3600);
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        });
    }
}

/// 极简 URL 编码（文件名字符集本来就安全：只转 `% & = ? # 空格`）。
fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => out.push(c),
            _ => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第 191 步：默认升级源 = 先控制端口（客户端一定连得通）、再 61805 面板；
    /// `upgrade_url` 显式配置时只用它；`server_host` 自带端口时只出一条。
    #[test]
    fn urls_of_prefers_control_port_then_panel() {
        let a = AutoUpgrade::new(std::path::PathBuf::from("."));
        assert_eq!(
            a.urls_of("120.79.187.148", 61802),
            vec![
                "http://120.79.187.148:61802".to_string(),
                "http://120.79.187.148:61805".to_string()
            ],
            "控制端口优先，61805 面板做后备"
        );
        // 自定义控制端口（如 62102）→ 仍是「自定义端口 → 61805」
        assert_eq!(
            a.urls_of("srv.example", 62102),
            vec![
                "http://srv.example:62102".to_string(),
                "http://srv.example:61805".to_string()
            ]
        );
        // control_port=0（没填）→ 用默认 61802
        assert_eq!(a.url_of("1.2.3.4", 0), "http://1.2.3.4:61802");
        // server_host 自带端口 → 视为完整地址，只出一条
        assert_eq!(a.urls_of("1.2.3.4:7000", 61802), vec!["http://1.2.3.4:7000".to_string()]);
        // server_host 为空 → 无候选
        assert!(a.urls_of("", 61802).is_empty());
        // 显式 upgrade_url → 只用它（去尾斜杠）
        a.set_cfg("http://up.example:9000/", 600, true);
        assert_eq!(
            a.urls_of("120.79.187.148", 61802),
            vec!["http://up.example:9000".to_string()]
        );
    }
}
