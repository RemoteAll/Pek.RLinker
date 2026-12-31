//! 服务端内嵌管理面板（HTTP/HTTPS 同端口 + JSON API）。
//!
//! 对齐 agent 面板同一范式（生态公共库）：
//! - 登录会话：`dhrust::net::panel::PanelSession`（账号 + 口令 → Bearer 会话令牌，24h 滑动续期，按 IP 限流，
//!   会话落 `{exe}/Config/server-panel-sessions.json`）；`--token` 程序令牌/随机令牌 仍可用（脚本调用）。
//! - 证书：`dhrust::net::panel_cert`（`{exe}/Config/keys/panel.{pem,key}`；与 agent 同目录可共用同一张自签证书）。
//! - 静态资源：`index.html` / `app.css` / `app.js`（`include_str!` 内嵌，随二进制走）。
//! - 接口：`/api/panel/{login,logout,me}`、`/api/status`、`/api/config`（GET/POST）、`/api/tls*`。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::config::{self, SignalConfig};
use crate::control::SignalState;

/// 面板进程内状态。
pub struct WebState {
    /// 当前生效配置（面板保存会改写并落盘）
    pub cfg: Mutex<SignalConfig>,
    pub state: SignalState,
    /// 面板账号会话（`PanelSession`）
    pub panel: Arc<dhrust::net::panel::PanelSession>,
    /// 程序令牌（`--token` / 随机；脚本/自动化用）
    pub token: String,
    /// 实际是否启用了 HTTPS（证书准备失败会降级纯 HTTP）
    pub web_tls_active: AtomicBool,
}

/// 部署根目录（**影子目录安全**）：`panel_cert` 把证书落 `{base}/Config/keys/panel.{pem,key}`。
/// 解析顺序见 `dhrust::io::app_base_dir`：`RLINKER_SIGNAL_BASE` → 星尘 `BasePath` → `<root>/bin/exe` → cwd → 影子上溯。
pub fn base_dir() -> PathBuf {
    dhrust::io::app_base_dir(&["RLINKER_SIGNAL_BASE", "BasePath"])
}

/// 启动服务端管理面板（同端口 HTTP + HTTPS：peek 首字节 `0x16` 走 TLS，其余走明文）。
pub async fn serve(web: Arc<WebState>) {
    let (port, tls_enabled, extra_sans) = {
        let c = web.cfg.lock().unwrap();
        (c.web_port, c.web_tls, c.web_tls_sans.clone())
    };
    let addr = format!("0.0.0.0:{port}");
    let acceptor = if tls_enabled {
        match dhrust::net::panel_cert::ensure_pem_with(&base_dir(), &extra_sans) {
            Ok(cert) => {
                if cert.generated {
                    log::info!(
                        "已生成面板自签证书：{}（浏览器首次访问 https://… 前请在面板下载证书并导入信任）",
                        cert.cert_path.display()
                    );
                }
                match rlinker_rt::tls::acceptor_from_pem(&cert.cert_pem, &cert.key_pem) {
                    Ok(a) => {
                        web.web_tls_active.store(true, Ordering::SeqCst);
                        Some(a)
                    }
                    Err(e) => {
                        log::warn!("面板 TLS 装载失败，降级为纯 HTTP（http://{addr}）：{e}");
                        None
                    }
                }
            }
            Err(e) => {
                log::warn!("面板自签证书准备失败，降级为纯 HTTP（http://{addr}）：{e}");
                None
            }
        }
    } else {
        None
    };
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("server panel listen {addr} failed: {e}");
            return;
        }
    };
    match &acceptor {
        Some(_) => log::info!(
            "server panel listening on https://{addr}（同端口同时接受 http://，按首字节 0x16 区分）"
        ),
        None => log::info!("server panel listening on http://{addr}"),
    }
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let st = web.clone();
                let acc = acceptor.clone();
                let peer = Some(peer.to_string());
                tokio::spawn(async move {
                    let Some(acceptor) = acc else {
                        let _ = handle_conn(stream, st, peer).await;
                        return;
                    };
                    let mut first = [0u8; 1];
                    match stream.peek(&mut first).await {
                        Ok(1) if first[0] == 0x16 => match acceptor.accept(stream).await {
                            Ok(tls) => {
                                let _ = handle_conn(tls, st, peer).await;
                            }
                            Err(e) => log::debug!("服务端面板 TLS 握手失败：{e}"),
                        },
                        _ => {
                            let _ = handle_conn(stream, st, peer).await;
                        }
                    }
                });
            }
            Err(_) => continue,
        }
    }
}

/// 为本项目 HTTP 解析结果构造 `dhrust` 的请求上下文（给 `PanelSession` 用）。
fn panel_ctx(
    method: &str,
    path: &str,
    query: &str,
    head: &str,
    body: &str,
    peer: Option<String>,
) -> dhrust::net::router::Ctx {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    dhrust::net::router::Ctx::build(dhrust::net::http::HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: bytes::Bytes::from(body.as_bytes().to_vec()),
        remote_addr: peer,
    })
}

async fn respond_action<S>(
    stream: &mut S,
    r: dhrust::net::controller::ActionResult,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    match r {
        dhrust::net::controller::ActionResult::Response(resp) => {
            let body = String::from_utf8_lossy(&resp.body).to_string();
            respond_json(stream, resp.status, &body).await
        }
        _ => respond_json(stream, 200, r#"{"code":500,"message":"unsupported action result"}"#).await,
    }
}

async fn handle_conn<S>(mut stream: S, web: Arc<WebState>, peer: Option<String>) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 读请求头
    let mut raw: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 16384];
    let mut header_end: Option<usize> = None;
    for _ in 0..64 {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }
    let Some(he) = header_end else {
        return Ok(());
    };
    let head = String::from_utf8_lossy(&raw[..he]).to_string();
    // 读 body（Content-Length）
    let mut content_length = 0usize;
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while raw.len() < he + 4 + content_length {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    if content_length > 200 * 1024 * 1024 {
        return respond_json(
            &mut stream,
            400,
            r#"{"ok":false,"error":"请求体过大（上限 200MB）"}"#,
        )
        .await;
    }
    let body_bytes: Vec<u8> = raw[he + 4..raw.len().min(he + 4 + content_length)].to_vec();
    let body = String::from_utf8_lossy(&body_bytes).to_string();

    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    // 面板账号会话：`PanelSession` 校验 Bearer 会话令牌；有效时把等效 `x-token` 补进 headers，
    // 下面的 `authorized()` 一行不用改（`--token` 程序令牌继续有效）。
    let ctx = panel_ctx(method, path, query, &head, &body, peer);
    let session_ok = web.panel.principal(&ctx).is_some();
    let mut headers = head.to_lowercase();
    if session_ok && !headers.contains("\r\nx-token:") {
        headers.push_str(&format!("\r\nx-token: {}", web.token.to_lowercase()));
    }

    // ---------------- 面板账号登录（`PanelSession`：login / logout / me） ----------------
    if method == "POST" && path == "/api/panel/login" {
        return respond_action(&mut stream, web.panel.login(&ctx)).await;
    }
    if method == "POST" && path == "/api/panel/logout" {
        return respond_action(&mut stream, web.panel.logout(&ctx)).await;
    }
    if method == "GET" && path == "/api/panel/me" {
        return respond_action(&mut stream, web.panel.me(&ctx)).await;
    }

    // ---------------- 客户端升级包分发（第 134 步，**免鉴权**）----------------
    // 客户端（rlinker-agent）定时 GET 目录 → 有比本机新的版本 → 下载 → 写进自己的
    // `{部署根}/Upgrade/` → `rlinker_rt::self_upgrade` 5 秒内自检 → 替换 → 交接重启。
    // ★ 第 191 步：路由收敛到 `upgrade_agent_http()`，**控制端口（61802）上的 HTTP 分发共用同一份实现**
    //   （`control.rs` 首字节 `G`）—— 部署文档建议 61805 面板只对运维网段开放，客户端自动升级不能依赖它。
    if let Some((code, ctype, body)) = upgrade_agent_http(method, path, query) {
        if code == 200 && path == "/upgrade/agent/download" {
            let file = query_param(query, "file").unwrap_or_default();
            return respond_download(&mut stream, &file, ctype, &body).await;
        }
        let text = String::from_utf8_lossy(&body).to_string();
        return respond_json(&mut stream, code, &text).await;
    }

    // ---------------- 静态资源 ----------------
    if method == "GET" && (path == "/" || path == "/index.html") {
        return respond_html(&mut stream, INDEX_HTML).await;
    }
    if method == "GET" && path == "/assets/app.css" {
        return respond_asset(&mut stream, "text/css; charset=utf-8", APP_CSS).await;
    }
    if method == "GET" && path == "/assets/app.js" {
        return respond_asset(&mut stream, "application/javascript; charset=utf-8", APP_JS).await;
    }

    // ---------------- 运行状态 + 登录节点 ----------------
    if method == "GET" && path == "/api/status" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = web.cfg.lock().unwrap().clone();
        let relay_id = web.state.relay_identity();
    let relay_node = web.state.relay_node_config();
        let records = web.state.sign_records();
        let online = records.iter().filter(|r| r.connected).count();
        let nodes = records
            .iter()
            .map(|r| {
                // 运维信息（第 133 步）：客户端连接上来的 IP + 源端口（`SignCacheInfo.IP` =
                // 登录连接的 remote addr，内存态，服务端重启后重登才会有）+ 系统标识（登录 args `machineStr`）。
                let (ip, port) = match &r.ip {
                    Some(ep) => (ep.addr.to_string(), ep.port),
                    None => (String::new(), 0u16),
                };
                let os = r
                    .args
                    .iter()
                    .find(|(k, _)| k == "machineStr")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                serde_json::json!({
                    "machine_id": r.machine_id,
                    "machine_name": r.machine_name,
                    "group_id": r.group_id,
                    "version": r.version,
                    "connected": r.connected,
                    "super": r.super_,
                    "user_id": r.user_id,
                    "ip": ip,
                    "port": port,
                    "addr": if ip.is_empty() { String::new() } else { format!("{ip}:{port}") },
                    "os": os,
                    "last_sign_in": r.last_sign_in.ticks,
                })
            })
            .collect::<Vec<_>>();
        let body = serde_json::json!({
            "ok": true,
            // 程序包版本（Cargo `0.1.0`） vs 协议版本（= `APP_VERSION` = C# `VersionHelper.Version` `v2.0.22`）
            "app_version": env!("CARGO_PKG_VERSION"),
            "protocol_version": rlinker_core::signin_signal::APP_VERSION,
            "host": cfg.host,
            "control_port": cfg.control_port,
            "beacon_port": cfg.beacon_port,
            "relay_port": cfg.relay_port,
            "hosts": cfg.hosts,
            "relay_node_id": relay_id.0,
            "relay_name": relay_id.1,
            "relay_master_key": relay_id.2,
            "relay_share_key": relay_id.3,
            "relay_share_key_manager": relay_id.4,
            // 第 154 步：C# `RelayServerNodeInfo` 其余属性（面板可改）
            "relay_protocol": relay_node.protocol,
            "relay_public": relay_node.public,
            "relay_connections": relay_node.connections,
            "relay_bandwidth": relay_node.bandwidth,
            "relay_data_each_month": relay_node.data_each_month,
            "relay_data_remain": relay_node.data_remain,
            // 第 172 步：上次结算月份
            "relay_data_month": relay_node.data_month,
            "relay_url": relay_node.url,
            "relay_logo": relay_node.logo,
            "reverse_web_port": cfg.reverse_web_port,
            "db": cfg.db,
            "web_port": cfg.web_port,
            "web_tls": cfg.web_tls,
            "web_tls_active": web.web_tls_active.load(Ordering::SeqCst),
            "config_path": config::config_path().display().to_string(),
            "online": online,
            "total": records.len(),
            "nodes": nodes,
            "sign_in_enabled": cfg.sign_in_enabled,
            "sign_in_anonymous": cfg.sign_in_anonymous,
            // 第 170 步：登录动作验证地址（C# `ConfigActionInfo.SignInActionUrl`）
            "action_signin_url": cfg.action_signin_url,
            // 第 171 步：中继 / 穿透动作验证地址
            "action_relay_url": cfg.action_relay_url,
            "action_reverse_url": cfg.action_reverse_url,
            "super_is_default": cfg.super_key == "snltty" && cfg.super_password == "snltty",
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }

    // ---- 日志查看（第 134 步；参考生态 Pek.RAgent `webpanel` 的 `/api/logs`：读 `{部署根}/Log/*.log` 尾部）----
    if method == "GET" && path == "/api/logs" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let log_dir = base_dir().join("Log");
        // 文件列表（dhrust::logs 按天 `YYYY_MM_DD.log`；文件名倒序 = 最新在前）
        let mut files: Vec<(String, u64, u64)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&log_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                if !name.to_ascii_lowercase().ends_with(".log") {
                    continue;
                }
                let meta = e.metadata().ok();
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let mtime = meta
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                files.push((name, size, mtime));
            }
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));
        let want = query_param(query, "file").unwrap_or_default();
        let want = want.trim().to_string();
        let chosen: Option<String> = if want.is_empty() {
            files.first().map(|(n, _, _)| n.clone())
        } else {
            // 安全：只取文件名部分（防目录穿越），且必须在上面的列表里
            let leaf = std::path::Path::new(&want)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if files.iter().any(|(n, _, _)| *n == leaf) {
                Some(leaf)
            } else {
                None
            }
        };
        let count = query_param(query, "count")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(200)
            .clamp(1, 2000);
        let level = query_param(query, "level")
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        let mut lines: Vec<String> = match &chosen {
            Some(f) => dhrust::io::read_tail(log_dir.join(f), count),
            None => Vec::new(),
        };
        if !level.is_empty() {
            lines.retain(|l| l.to_ascii_uppercase().contains(&level));
        }
        let files_json: Vec<serde_json::Value> = files
            .iter()
            .map(|(n, s, t)| serde_json::json!({"name": n, "size": s, "mtime": t}))
            .collect();
        let body = serde_json::json!({
            "ok": true,
            "dir": log_dir.display().to_string(),
            "file": chosen.unwrap_or_default(),
            "count": lines.len(),
            "lines": lines,
            "files": files_json,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }

    // ---- 升级包管理（第 134 步：面板拖拽上传客户端包 / 服务端自身包）----
    if method == "GET" && path == "/api/upgrade/info" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let store = agent_pkg_store();
        let pkgs: Vec<serde_json::Value> =
            store.list().into_iter().map(|p| p.to_json()).collect();
        let up_dir = server_upgrade_dir();
        let mut server_files: Vec<serde_json::Value> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&up_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() {
                    continue;
                }
                let name = e.file_name().to_string_lossy().to_string();
                let meta = e.metadata().ok();
                server_files.push(serde_json::json!({
                    "name": name,
                    "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    "mtime": meta.and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs()).unwrap_or(0),
                }));
            }
        }
        server_files.reverse();
        let cfg = web.cfg.lock().unwrap().clone();
        let body = serde_json::json!({
            "ok": true,
            "app_version": env!("CARGO_PKG_VERSION"),
            "platform": platform_tag(),
            "agent_dir": store.dir().display().to_string(),
            "server_dir": up_dir.display().to_string(),
            "agent_packages": pkgs,
            "server_files": server_files,
            "catalog_port": cfg.web_port,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    if method == "POST" && path == "/api/upgrade/upload" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let kind = query_param(query, "kind").unwrap_or_default();
        let kind = kind.trim().to_ascii_lowercase();
        let name = query_param(query, "name").unwrap_or_default();
        let explicit_ver = query_param(query, "version").unwrap_or_default();
        let notes = query_param(query, "notes").unwrap_or_default();
        let platform_q = query_param(query, "platform").unwrap_or_default();
        let kind_for_log = kind.clone();
        let name_for_log = name.clone();
        let data = body_bytes.clone();
        // 解包 / 版本 / 平台 是 CPU/磁盘活 → 丢进 blocking 线程（避免卡住面板其它请求）
        let res: Result<serde_json::Value, String> = tokio::task::spawn_blocking(move || {
            if kind != "agent" && kind != "server" {
                return Err(format!("kind 参数非法（只能是 agent / server，收到 {kind:?}）"));
            }
            let names: &[&str] = if kind == "agent" {
                &["rlinker-agent.exe", "rlinker-agent"]
            } else {
                &["rlinker-signal.exe", "rlinker-signal"]
            };
            let prog = rlinker_rt::self_upgrade::program_from_package(&data, names)?;
            let version = resolve_upload_version(&explicit_ver, &name, &prog)?;
            if kind == "agent" {
                let platform = {
                    let q = platform_q.trim().to_string();
                    if !q.is_empty() {
                        q
                    } else {
                        detect_platform(&name, "win-x64")
                    }
                };
                let store = agent_pkg_store();
                let pkg = store.save(&version, &platform, &prog, &notes)?;
                log::info!(
                    "升级包：客户端包已保存 {}（版本 {} / 平台 {} / {} 字节）",
                    pkg.file,
                    pkg.version,
                    pkg.platform,
                    pkg.size
                );
                Ok(serde_json::json!({
                    "ok": true,
                    "kind": "agent",
                    "package": pkg.to_json(),
                    "message": format!("客户端升级包 {}（版本 {} / {}）已保存，客户端下次定时检查将自动升级", pkg.file, pkg.version, pkg.platform),
                }))
            } else {
                // 服务端自身：放进 `{部署根}/Upgrade/` → 现有 self_upgrade 轮询 5s 自检 → 替换 → 重启
                if !dhrust::upgrade::is_executable(&prog) {
                    return Err(
                        "服务端升级包不是可执行程序（缺 MZ/ELF 魔数）——请上传对应平台的发布 zip 或程序本体"
                            .to_string(),
                    );
                }
                let dir = server_upgrade_dir();
                std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("创建升级目录失败（{}）：{e}", dir.display()))?;
                let ext = if cfg!(windows) { ".exe" } else { "" };
                let file = format!("rlinker-signal-{version}{ext}");
                let path = dir.join(&file);
                std::fs::write(&path, &prog)
                    .map_err(|e| format!("写入升级包失败（{}）：{e}", path.display()))?;
                log::info!(
                    "升级包：服务端包已落盘 {}（版本 {} / {} 字节）→ 5 秒内自检并自动重启",
                    path.display(),
                    version,
                    prog.len()
                );
                Ok(serde_json::json!({
                    "ok": true,
                    "kind": "server",
                    "file": file,
                    "version": version,
                    "size": prog.len(),
                    "message": format!("服务端升级包 {file} 已写入 Upgrade/，5 秒内自检通过后自动重启（当前 v{}）", env!("CARGO_PKG_VERSION")),
                }))
            }
        })
        .await
        .unwrap_or_else(|e| Err(format!("内部任务失败：{e}")));
        return match res {
            Ok(v) => respond_json(&mut stream, 200, &v.to_string()).await,
            Err(e) => {
                log::warn!(
                    "升级包上传被拒（kind={kind_for_log}, name={name_for_log}）：{e}"
                );
                let body = serde_json::json!({"ok": false, "error": e});
                respond_json(&mut stream, 400, &body.to_string()).await
            }
        };
    }
    if method == "POST" && path == "/api/upgrade/delete" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let kind = query_param(query, "kind").unwrap_or_default();
        let file = query_param(query, "file").unwrap_or_default();
        if kind == "agent" {
            let store = agent_pkg_store();
            return match store.delete(&file) {
                Ok(()) => respond_json(&mut stream, 200, r#"{"ok":true}"#).await,
                Err(e) => {
                    let body = serde_json::json!({"ok": false, "error": e});
                    respond_json(&mut stream, 400, &body.to_string()).await
                }
            };
        }
        if kind == "server" {
            let dir = server_upgrade_dir();
            let leaf = std::path::Path::new(file.trim())
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let path = dir.join(&leaf);
            if leaf.is_empty() || !path.is_file() {
                return respond_json(
                    &mut stream,
                    404,
                    r#"{"ok":false,"error":"升级文件不存在"}"#,
                )
                .await;
            }
            return match std::fs::remove_file(&path) {
                Ok(()) => respond_json(&mut stream, 200, r#"{"ok":true}"#).await,
                Err(e) => {
                    let body = serde_json::json!({"ok": false, "error": format!("删除失败：{e}")});
                    respond_json(&mut stream, 400, &body.to_string()).await
                }
            };
        }
        return respond_json(
            &mut stream,
            400,
            r#"{"ok":false,"error":"kind 只能是 agent / server"}"#,
        )
        .await;
    }

    // ---------------- 配置读写 ----------------
    if method == "GET" && path == "/api/config" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = web.cfg.lock().unwrap().clone();
        let json = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
        return respond_json(&mut stream, 200, &json).await;
    }
    if method == "POST" && path == "/api/config" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v = match serde_json::from_str::<serde_json::Value>(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = serde_json::json!({"ok": false, "error": format!("bad json: {e}")});
                return respond_json(&mut stream, 400, &msg.to_string()).await;
            }
        };
        let saved_cfg = {
            let mut cfg = web.cfg.lock().unwrap();
            apply_config_patch(&mut cfg, &v);
            cfg.clone()
        };
        // 落盘
        let cfg_path = config::config_path();
        if let Err(e) = config::save(&saved_cfg) {
            log::warn!("服务端面板保存配置失败：{e}");
            let msg = serde_json::json!({"ok": false, "error": e});
            return respond_json(&mut stream, 200, &msg.to_string()).await;
        }
        log::info!("服务端配置已保存：{}", cfg_path.display());
        // 热更新：super 口令 / 登录开关 / 面板账号 / 中继节点身份
        web.state.set_super(&saved_cfg.super_key, &saved_cfg.super_password);
        web.state.set_sign_in_flags(saved_cfg.sign_in_enabled, saved_cfg.sign_in_anonymous);
        web.state.set_relay_identity(
            &saved_cfg.relay_node_id,
            &saved_cfg.relay_name,
            &saved_cfg.relay_master_key,
        );
        // 第 154 步：节点其余属性（Protocol/Connections/Bandwidth/DataEachMonth/DataRemain/Url/Logo）热生效
        web.state
            .set_relay_node_config(crate::config::relay_node_cfg_of(&saved_cfg));
        web.state.set_hosts(saved_cfg.hosts.clone());
        // 国家过滤（第 148 步；C# `IListenStore.GeoRegistry` 热生效）
        web.state.set_geo_registry(saved_cfg.geo_registry.clone());
        // 第 170 步：登录动作验证地址（C# `ActionServerStore.SignInActionUrl` 热生效）
        web.state.set_action_signin_url(saved_cfg.action_signin_url.clone());
        // 第 171 步：中继 / 穿透动作验证地址热生效
        web.state.set_action_relay_url(saved_cfg.action_relay_url.clone());
        web.state.set_action_reverse_url(saved_cfg.action_reverse_url.clone());
        if !saved_cfg.web_password.trim().is_empty() {
            let user = if saved_cfg.web_user.trim().is_empty() {
                "admin".to_string()
            } else {
                saved_cfg.web_user.trim().to_string()
            };
            web.panel.set_account(
                user.clone(),
                saved_cfg.web_password.trim().to_string(),
                dhrust::net::panel_auth::AuthLevel::Full,
            );
            log::info!("服务端面板账号已热更新：user={user}");
        }
        let note = format!(
            "已保存到 {}（super 口令 / 登录开关 / 面板账号已热更新；监听地址、端口、数据库、更新源、relay/reverse 项需重启后生效）",
            cfg_path.display()
        );
        let msg = serde_json::json!({"ok": true, "note": note, "path": cfg_path.display().to_string()});
        return respond_json(&mut stream, 200, &msg.to_string()).await;
    }

    // ---------------- 面板 HTTPS（自签证书；同端口 HTTP+HTTPS） ----------------
    if method == "GET" && path == "/api/tls" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let (enabled, port) = {
            let c = web.cfg.lock().unwrap();
            (c.web_tls, c.web_port)
        };
        let active = web.web_tls_active.load(Ordering::SeqCst);
        let st = dhrust::net::panel_cert::status(
            &base_dir(),
            enabled,
            active,
            &format!("0.0.0.0:{port}"),
        );
        return respond_json(&mut stream, 200, &st.to_string()).await;
    }
    if method == "POST" && path == "/api/tls/renew" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let extra = web.cfg.lock().unwrap().web_tls_sans.clone();
        match dhrust::net::panel_cert::renew_with(&base_dir(), &extra) {
            Ok(c) => {
                log::info!("服务端面板自签证书已重签：{}（重启后生效）", c.cert_path.display());
                let msg = serde_json::json!({
                    "ok": true,
                    "note": "证书已重签，重启服务后生效",
                    "path": c.cert_path.display().to_string(),
                });
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
            Err(e) => {
                log::warn!("服务端面板自签证书重签失败：{e}");
                let msg = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/tls/cert" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let extra = web.cfg.lock().unwrap().web_tls_sans.clone();
        match dhrust::net::panel_cert::ensure_pem_with(&base_dir(), &extra) {
            Ok(c) => {
                return respond_download(&mut stream, "panel.pem", "application/x-pem-file", &c.cert_pem)
                    .await
            }
            Err(e) => {
                let msg = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }
    if method == "GET" && path == "/api/tls/install" {
        if !authorized(&headers, query, &web.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let os = query_param(query, "os").unwrap_or_else(|| "win".to_string());
        match dhrust::net::panel_cert::install_script(&base_dir(), &os) {
            Ok((name, script)) => {
                let (name, ctype) = if name.ends_with(".cmd") {
                    (name, "application/octet-stream")
                } else {
                    (name, "application/x-sh")
                };
                return respond_download(&mut stream, &name, ctype, script.as_bytes()).await;
            }
            Err(e) => {
                let msg = serde_json::json!({"ok": false, "error": e});
                return respond_json(&mut stream, 200, &msg.to_string()).await;
            }
        }
    }

    respond_json(&mut stream, 404, r#"{"ok":false,"error":"not found"}"#).await
}

/// 把 POST /api/config 的 JSON 增量应用到配置上（只认已知字段；类型不符的忽略）。
fn apply_config_patch(cfg: &mut SignalConfig, v: &serde_json::Value) {
    if let Some(s) = v.get("host").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.host = s.to_string();
        }
    }
    if let Some(p) = v.get("control_port").and_then(|x| x.as_u64()) {
        if (1..=65535).contains(&p) {
            cfg.control_port = p as u16;
        }
    }
    if let Some(p) = v.get("beacon_port").and_then(|x| x.as_u64()) {
        if (1..=65535).contains(&p) {
            cfg.beacon_port = p as u16;
        }
    }
    if let Some(arr) = v.get("hosts").and_then(|x| x.as_array()) {
        // C# `ConfigServerInfo.Hosts`（备用信令地址，`17 Exp` 下发）
        cfg.hosts = arr
            .iter()
            .filter_map(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(p) = v.get("relay_port").and_then(|x| x.as_u64()) {
        if p <= 65535 {
            cfg.relay_port = p as u16;
        }
    }
    if let Some(s) = v.get("relay_node_id").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.relay_node_id = s.to_string();
        }
    }
    if let Some(s) = v.get("relay_name").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.relay_name = s.to_string();
        }
    }
    if let Some(s) = v.get("relay_master_key").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.relay_master_key = s.to_string();
        }
    }
    // 第 154 步：C# `RelayServerNodeInfo` 其余属性（`Protocol/Connections/Bandwidth/DataEachMonth/DataRemain/Url/Logo`）
    if let Some(p) = v.get("relay_protocol").and_then(|x| x.as_u64()) {
        if p <= 255 {
            cfg.relay_protocol = p as u8;
        }
    }
    if let Some(n) = v.get("relay_connections").and_then(|x| x.as_i64()) {
        cfg.relay_connections = n.clamp(0, i32::MAX as i64) as i32;
    }
    if let Some(n) = v.get("relay_bandwidth").and_then(|x| x.as_i64()) {
        cfg.relay_bandwidth = n.clamp(0, i32::MAX as i64) as i32;
    }
    if let Some(n) = v.get("relay_data_each_month").and_then(|x| x.as_i64()) {
        cfg.relay_data_each_month = n.clamp(0, i32::MAX as i64) as i32;
    }
    if let Some(n) = v.get("relay_data_remain").and_then(|x| x.as_i64()) {
        cfg.relay_data_remain = n.max(0);
    }
    if let Some(b) = v.get("relay_public").and_then(|x| x.as_bool()) {
        cfg.relay_public = b;
    }
    // 第 172 步：C# `RelayServerConfigInfo.DataMonth`（上次结算月份）
    if let Some(n) = v.get("relay_data_month").and_then(|x| x.as_i64()) {
        cfg.relay_data_month = n.clamp(0, 12) as i32;
    }
    if let Some(s) = v.get("relay_url").and_then(|x| x.as_str()) {
        cfg.relay_url = s.trim().to_string();
    }
    if let Some(s) = v.get("relay_logo").and_then(|x| x.as_str()) {
        cfg.relay_logo = s.trim().to_string();
    }
    if let Some(p) = v.get("reverse_web_port").and_then(|x| x.as_u64()) {
        if p <= 65535 {
            cfg.reverse_web_port = p as u16;
        }
    }
    if let Some(p) = v.get("web_port").and_then(|x| x.as_u64()) {
        if (1..=65535).contains(&p) {
            cfg.web_port = p as u16;
        }
    }
    if let Some(s) = v.get("db").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.db = s.to_string();
        }
    }
    if let Some(d) = v.get("sign_clean_days").and_then(|x| x.as_i64()) {
        if (0..=36500).contains(&d) {
            cfg.sign_clean_days = d as i32;
        }
    }
    if let Some(s) = v.get("super_key").and_then(|x| x.as_str()) {
        cfg.super_key = s.to_string();
    }
    if let Some(s) = v.get("super_password").and_then(|x| x.as_str()) {
        cfg.super_password = s.to_string();
    }
    if let Some(s) = v.get("wlist_type").and_then(|x| x.as_str()) {
        cfg.wlist_type = s.trim().to_string();
    }
    if let Some(s) = v.get("wlist_value").and_then(|x| x.as_str()) {
        cfg.wlist_value = s.trim().to_string();
    }
    // 国家过滤（第 148 步；C# `GeoRegistry{Url, WhiteCountry, BlackCountry, BlackMessengers}`）
    if let Some(g) = v.get("geo_registry") {
        let cur = &mut cfg.geo_registry;
        if let Some(s) = g.get("url").and_then(|x| x.as_str()) {
            cur.url = s.trim().to_string();
        }
        if let Some(arr) = g.get("white_country").and_then(|x| x.as_array()) {
            cur.white_country = arr
                .iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(arr) = g.get("black_country").and_then(|x| x.as_array()) {
            cur.black_country = arr
                .iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_uppercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(arr) = g.get("black_messengers").and_then(|x| x.as_array()) {
            cur.black_messengers = arr
                .iter()
                .filter_map(|x| x.as_u64())
                .map(|n| n.min(u16::MAX as u64) as u16)
                .collect();
        }
    }
    if let Some(s) = v.get("update_url").and_then(|x| x.as_str()) {
        cfg.update_url = s.trim().to_string();
    }
    if let Some(n) = v.get("update_interval").and_then(|x| x.as_u64()) {
        if n > 0 {
            cfg.update_interval = n;
        }
    }
    if let Some(b) = v.get("update_check").and_then(|x| x.as_bool()) {
        cfg.update_check = b;
    }
    if let Some(b) = v.get("sign_in_enabled").and_then(|x| x.as_bool()) {
        cfg.sign_in_enabled = b;
    }
    if let Some(b) = v.get("sign_in_anonymous").and_then(|x| x.as_bool()) {
        cfg.sign_in_anonymous = b;
    }
    if let Some(s) = v.get("flow_report").and_then(|x| x.as_str()) {
        cfg.flow_report = s.trim().to_string();
    }
    // 第 170 步：C# `ActionServerStore.SetSignInActionUrl`（空串 = 不验证）
    if let Some(s) = v.get("action_signin_url").and_then(|x| x.as_str()) {
        cfg.action_signin_url = s.trim().to_string();
    }
    // 第 171 步：`SetRelayActionUrl` / `SetReverseActionUrl`（空串 = 不验证）
    if let Some(s) = v.get("action_relay_url").and_then(|x| x.as_str()) {
        cfg.action_relay_url = s.trim().to_string();
    }
    if let Some(s) = v.get("action_reverse_url").and_then(|x| x.as_str()) {
        cfg.action_reverse_url = s.trim().to_string();
    }
    if let Some(b) = v.get("web_tls").and_then(|x| x.as_bool()) {
        cfg.web_tls = b;
    }
    if let Some(arr) = v.get("web_tls_sans").and_then(|x| x.as_array()) {
        cfg.web_tls_sans = arr
            .iter()
            .filter_map(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(s) = v.get("web_user").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.web_user = s.to_string();
        }
    }
    if let Some(s) = v.get("web_password").and_then(|x| x.as_str()) {
        let s = s.trim();
        if !s.is_empty() {
            cfg.web_password = s.to_string();
        }
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn authorized(headers: &str, query: &str, token: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    if headers.contains(&format!("authorization: bearer {}", token.to_lowercase()))
        || headers.contains(&format!("x-token: {}", token.to_lowercase()))
    {
        return true;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" && v == token {
                return true;
            }
        }
    }
    false
}

async fn respond_json<S>(stream: &mut S, code: u16, body: &str) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "OK",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

async fn respond_asset<S>(stream: &mut S, content_type: &str, body: &str) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

async fn respond_download<S>(
    stream: &mut S,
    filename: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

async fn respond_html<S>(stream: &mut S, html: &str) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

// ───────────────────────── 升级包助手（第 134 步）─────────────────────────

/// 客户端升级包分发（第 134 步）：`GET /upgrade/agent/catalog` / `GET /upgrade/agent/download?file=…`，
/// **免鉴权**。返回 `(HTTP 状态码, Content-Type, body)`；路径/方法不匹配 → `None`。
///
/// ★ 第 191 步：面板（61805）与**控制端口**（61802，`ResolverType` 分流首字节 `G`）共用这一份实现。
/// 起因：部署文档 §3 建议 61805 只对运维网段开放，而客户端 `AutoUpgrade` 默认升级源原先只指向 61805 →
/// 现场日志 `自动升级：检查失败（源 http://<server>:61805）GET /upgrade/agent/catalog 失败`，
/// 客户端永远拿不到升级目录。现在默认走**客户端一定连得上的控制端口**。
pub fn upgrade_agent_http(
    method: &str,
    path: &str,
    query: &str,
) -> Option<(u16, &'static str, Vec<u8>)> {
    if method != "GET" {
        return None;
    }
    if path == "/upgrade/agent/catalog" {
        let store = agent_pkg_store();
        let pkgs: Vec<serde_json::Value> =
            store.list().into_iter().map(|p| p.to_json()).collect();
        let body = serde_json::json!({
            "ok": true,
            "app": "rlinker-agent",
            "app_version": env!("CARGO_PKG_VERSION"),
            "packages": pkgs,
        });
        return Some((
            200,
            "application/json; charset=utf-8",
            body.to_string().into_bytes(),
        ));
    }
    if path == "/upgrade/agent/download" {
        let file = query_param(query, "file").unwrap_or_default();
        let store = agent_pkg_store();
        return Some(match store.read(&file) {
            Ok(data) => (200, "application/octet-stream", data),
            Err(e) => (
                404,
                "application/json; charset=utf-8",
                serde_json::json!({"ok": false, "error": format!("读升级包失败（{file}）：{e}")})
                    .to_string()
                    .into_bytes(),
            ),
        });
    }
    None
}

/// 当前运行平台标签（与 `tools\pack.ps1` 的 zip 名一致：`win-x64` / `linux-x64`）。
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

/// 客户端升级包仓库：`{部署根}/ClientUpgrade/`（`dhrust::upgrade::PackageStore`：包体 + 同名 `.json`）。
pub fn agent_pkg_store() -> dhrust::upgrade::PackageStore {
    dhrust::upgrade::PackageStore::new(base_dir().join("ClientUpgrade"), "rlinker-agent")
}

/// 服务端自身升级落包目录：`{部署根}/Upgrade/`（由 `rlinker_rt::self_upgrade` 轮询 5 秒自检 → 替换 → 重启）。
pub fn server_upgrade_dir() -> PathBuf {
    base_dir().join("Upgrade")
}

/// 从上传文件名猜平台标签（`rlinker-0.1.5-win-x64-client.zip` → `win-x64`）；猜不到用 `fallback`。
fn detect_platform(name: &str, fallback: &str) -> String {
    let n = name.to_ascii_lowercase();
    for tag in [
        "win-x64", "win-arm64", "linux-x64", "linux-arm64", "linux-musl", "osx-x64",
    ] {
        if n.contains(tag) {
            return tag.to_string();
        }
    }
    if n.contains("linux") {
        return "linux-x64".to_string();
    }
    if n.contains("win") || n.ends_with(".exe") {
        return "win-x64".to_string();
    }
    fallback.to_string()
}

/// 从文件名里扫 `X.Y.Z`（至少三段数字；`v` 前缀可有可无）。
fn scan_version_in_name(name: &str) -> Option<String> {
    let b: Vec<char> = name.chars().collect();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            let mut dots = 0;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == '.') {
                if b[j] == '.' {
                    dots += 1;
                }
                j += 1;
            }
            let mut s: String = b[start..j].iter().collect();
            while s.ends_with('.') {
                s.pop();
            }
            if dots >= 2 && !s.is_empty() && dhrust::upgrade::valid_version(&s) {
                return Some(s);
            }
            i = j.max(start + 1);
        } else {
            i += 1;
        }
    }
    None
}

/// 上传包的版本号：面板填的 > 文件名里的 > `-selftest` 探测；全都没有 → 明确报错（带下一步怎么办）。
fn resolve_upload_version(explicit: &str, name: &str, prog: &[u8]) -> Result<String, String> {
    let e = explicit.trim().trim_start_matches('v');
    if !e.is_empty() {
        if dhrust::upgrade::valid_version(e) {
            return Ok(e.to_string());
        }
        return Err(format!("面板填的版本号非法（{explicit:?}）：只允许字母数字与 . _ + -"));
    }
    if let Some(v) = scan_version_in_name(name) {
        return Ok(v);
    }
    if let Some(v) = probe_selftest_version(prog) {
        return Ok(v);
    }
    Err(format!(
        "识别不到版本号（文件名 {name:?} 里没有 X.Y.Z，-selftest 也没回版本）——请把包名改成含版本号（如 rlinker-0.1.5-win-x64-client.zip），或在面板填写版本号"
    ))
}

/// 把程序落到临时文件跑 `-selftest`（`<程序名> <版本> selftest ok`），读出里面的版本号（≤3 秒，超时杀）。
fn probe_selftest_version(prog: &[u8]) -> Option<String> {
    let dir = base_dir().join("Upgrade");
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut path = dir.join(format!(".probe-{stamp}"));
    if cfg!(windows) {
        let mut p = path.into_os_string();
        p.push(".exe");
        path = PathBuf::from(p);
    }
    std::fs::write(&path, prog).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
    }
    // 带 3 秒上限（避免错包/挂起把上传请求拖死）：spawn → try_wait 轮询 → 超时 kill
    // 第 201 步：不弹控制台窗口（`-selftest` 探包时服务端不会闪黑框）
    let mut child = rlinker_rt::tun::hidden_std_command(&path.to_string_lossy())
        .arg("-selftest")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut waited = 0u32;
    let mut done = false;
    while waited < 3000 {
        match child.try_wait() {
            Ok(Some(_)) => {
                done = true;
                break;
            }
            Ok(None) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                waited += 50;
            }
            Err(_) => break,
        }
    }
    if !done {
        let _ = child.kill();
        let _ = child.wait();
    }
    let text = if done {
        use std::io::Read;
        let mut s = String::new();
        if let Some(mut o) = child.stdout.take() {
            let _ = o.read_to_string(&mut s);
        }
        s
    } else {
        String::new()
    };
    let _ = std::fs::remove_file(&path);
    // 输出形如 `rlinker-agent 0.1.5 selftest ok` → 带 `.` 且是合法版本号的那个词
    let ver = text
        .split_whitespace()
        .find(|w| w.contains('.') && dhrust::upgrade::valid_version(w))
        .map(|s| s.trim_start_matches('v').to_string());
    match ver {
        Some(v) if dhrust::upgrade::valid_version(&v) => Some(v),
        _ => None,
    }
}

/// 服务端面板静态资源（同生态面板范式）。
const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_CSS: &str = include_str!("../web/app.css");
const APP_JS: &str = include_str!("../web/app.js");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_patch_applies_known_fields_and_ignores_bad_values() {
        let mut cfg = SignalConfig::default();
        let v = serde_json::json!({
            "control_port": 62002,
            "beacon_port": 0,          // 非法（1..=65535）→ 忽略
            "relay_port": 62010,
            "reverse_web_port": 62011,
            "super_key": "k",
            "super_password": "p",
            "sign_in_enabled": false,
            "sign_in_anonymous": false,
            "web_port": 62005,
            "web_tls": false,
            "web_tls_sans": ["1.2.3.4", " ", "example.com"],
            "web_user": "root",
            "web_password": "",        // 空 → 不覆盖
            "unknown_field": 123
        });
        apply_config_patch(&mut cfg, &v);
        assert_eq!(cfg.control_port, 62002);
        assert_eq!(cfg.beacon_port, 61803);
        assert_eq!(cfg.relay_port, 62010);
        assert_eq!(cfg.reverse_web_port, 62011);
        assert_eq!(cfg.super_key, "k");
        assert_eq!(cfg.super_password, "p");
        assert!(!cfg.sign_in_enabled);
        assert!(!cfg.sign_in_anonymous);
        assert_eq!(cfg.web_port, 62005);
        assert!(!cfg.web_tls);
        assert_eq!(cfg.web_tls_sans, vec!["1.2.3.4".to_string(), "example.com".to_string()]);
        assert_eq!(cfg.web_user, "root");
        assert!(cfg.web_password.is_empty());
    }

    #[test]
    fn authorized_accepts_bearer_xtoken_and_query_token() {
        let tok = "abc123";
        assert!(!authorized("", "", tok));
        assert!(authorized("authorization: bearer abc123\r\n", "", tok));
        assert!(authorized("x-token: abc123\r\n", "", tok));
        assert!(authorized("", "token=abc123&x=1", tok));
        assert!(!authorized("x-token: wrong\r\n", "", tok));
    }

    /// 第 191 步：升级分发路由（面板 61805 与**控制端口** 61802 的 HTTP 分发共用）——
    /// 目录返回 200 JSON（带 `packages`）、下载不存在 → 404 JSON、别的路径/方法 → `None`。
    #[test]
    fn upgrade_agent_http_routes_catalog_and_download() {
        let (code, ctype, body) =
            upgrade_agent_http("GET", "/upgrade/agent/catalog", "").expect("catalog 路由要在");
        assert_eq!(code, 200);
        assert!(ctype.starts_with("application/json"));
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["app"], "rlinker-agent");
        assert!(v["packages"].is_array(), "目录必须带 packages 数组");

        // 下载一个不存在的包：404 JSON（路径命中）
        let (code, _, body) =
            upgrade_agent_http("GET", "/upgrade/agent/download", "file=no-such-file.zip").unwrap();
        assert_eq!(code, 404);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().contains("no-such-file.zip"));

        // 其它路径 / 非 GET → None（交给后续路由）
        assert!(upgrade_agent_http("GET", "/", "").is_none());
        assert!(upgrade_agent_http("POST", "/upgrade/agent/catalog", "").is_none());
        assert!(upgrade_agent_http("GET", "/api/status", "").is_none());
    }
}
