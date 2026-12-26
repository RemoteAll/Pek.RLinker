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
    let mut tmp = [0u8; 4096];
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
    let body = String::from_utf8_lossy(&raw[he + 4..raw.len().min(he + 4 + content_length)]).to_string();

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
            "super_is_default": cfg.super_key == "snltty" && cfg.super_password == "snltty",
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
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
        web.state.set_hosts(saved_cfg.hosts.clone());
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
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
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
}
