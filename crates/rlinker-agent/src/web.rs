//! 内嵌 Web 配置面板 + JSON API（多端共用同一配置入口：Tauri/手机/浏览器/嵌入式）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use rlinker_rt::transfer::Transfer;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub machine_id: String,
    pub server_host: String,
    pub control_port: u16,
    pub beacon_port: u16,
    pub web_port: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnInfo {
    pub peer: String,
    pub protocol: String,
    pub remote_addr: String,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ForwardInfo {
    pub peer: String,
    pub local_port: u16,
    pub target: String,
}

#[derive(Default)]
pub struct VnetState {
    pub my_vip: Option<std::net::IpAddr>,
    pub peer_vips: HashMap<std::net::IpAddr, String>,
    pub rx: Vec<serde_json::Value>,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub struct AppState {
    pub config: Mutex<AgentConfig>,
    pub connected: AtomicBool,
    pub transfer: Mutex<Option<Transfer>>,
    pub connections: Mutex<Vec<ConnInfo>>,
    /// 每条已建立隧道的多路复用器（键 = 对端机 ID）
    pub sessions: Mutex<HashMap<String, Arc<rlinker_rt::forward::TunnelMux>>>,
    /// 已注册的端口转发规则
    pub forwards: Mutex<Vec<ForwardInfo>>,
    /// 虚拟网卡（L3 路由）状态
    pub vnet: Mutex<VnetState>,
    pub token: String,
}

impl AppState {
    pub fn get_transfer(&self) -> Option<Transfer> {
        self.transfer.lock().unwrap().clone()
    }
    pub fn set_transfer(&self, t: Transfer) {
        *self.transfer.lock().unwrap() = Some(t);
    }
    /// 注册一条新建立的隧道：创建多路复用器并记录连接信息；接通虚拟网卡 IP 包接收。
    pub fn register_tunnel(
        self: &Arc<Self>,
        peer: String,
        conn: rlinker_rt::connection::TunnelConn,
        rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> ConnInfo {
        let info = ConnInfo {
            peer: peer.clone(),
            protocol: format!("{:?}", conn.protocol),
            remote_addr: conn.remote_addr.to_string(),
            transport: conn.transport_name.clone(),
        };
        let local_id = self.config.lock().unwrap().machine_id.clone();
        let mux = rlinker_rt::forward::TunnelMux::start(conn, rx, peer.clone(), local_id);
        let (ip_tx, mut ip_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        mux.set_ip_sink(ip_tx);
        self.sessions.lock().unwrap().insert(peer.clone(), mux);
        self.connections.lock().unwrap().push(info.clone());
        // 虚拟网卡：收到的对端 IP 包记录（真实部署此处写入 TUN 设备）
        let st = self.clone();
        let from_peer = peer;
        tokio::spawn(async move {
            while let Some(pkt) = ip_rx.recv().await {
                let src = rlinker_core::vnet::ipv4_src(&pkt).map(|i| i.to_string());
                let dst = rlinker_core::vnet::ipv4_dest(&pkt).map(|i| i.to_string());
                let payload_hex = rlinker_core::vnet::ipv4_payload(&pkt)
                    .map(to_hex)
                    .unwrap_or_default();
                st.vnet.lock().unwrap().rx.push(serde_json::json!({
                    "from": from_peer.clone(),
                    "src": src,
                    "dst": dst,
                    "payload_hex": payload_hex,
                }));
            }
        });
        info
    }
}

#[derive(Deserialize)]
struct ConnectBody {
    to: String,
}

#[derive(Deserialize)]
struct ForwardBody {
    peer: String,
    #[serde(default)]
    local_port: u16,
    target: String,
}

#[derive(Deserialize)]
struct Socks5Body {
    peer: String,
    #[serde(default)]
    local_port: u16,
}

#[derive(Deserialize)]
struct CloseBody {
    local_port: u16,
}

/// 启动 Web 配置服务。
pub async fn serve(state: Arc<AppState>) {
    let port = state.config.lock().unwrap().web_port;
    let addr = format!("0.0.0.0:{port}");
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("web config listen {addr} failed: {e}");
            return;
        }
    };
    log::info!("web config listening on http://{addr}  (token required for /api/*)");
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = handle_conn(stream, st).await;
                });
            }
            Err(_) => continue,
        }
    }
}

async fn handle_conn(mut stream: TcpStream, state: Arc<AppState>) -> std::io::Result<()> {
    // 读取到请求头结束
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
    // 读取 Content-Length 指定的 body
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
    let body = String::from_utf8_lossy(&raw[he + 4..raw.len().min(he + 4 + content_length)])
        .to_string();

    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let full_path = parts.next().unwrap_or("/");
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));
    let headers = head.to_lowercase();

    // 路由
    if method == "GET" && (path == "/" || path == "/index.html") {
        return respond_html(&mut stream, INDEX_HTML).await;
    }
    if method == "GET" && path == "/api/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = state.config.lock().unwrap().clone();
        let json = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
        return respond_json(&mut stream, 200, &json).await;
    }
    if method == "POST" && path == "/api/config" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        match serde_json::from_str::<serde_json::Value>(body.as_str()) {
            Ok(v) => {
                let saved = {
                    let mut cfg = state.config.lock().unwrap();
                    if let Some(s) = v.get("server_host").and_then(|x| x.as_str()) {
                        cfg.server_host = s.to_string();
                    }
                    if let Some(p) = v.get("control_port").and_then(|x| x.as_u64()) {
                        cfg.control_port = p as u16;
                    }
                    if let Some(p) = v.get("beacon_port").and_then(|x| x.as_u64()) {
                        cfg.beacon_port = p as u16;
                    }
                    serde_json::to_string_pretty(&*cfg).unwrap_or_default()
                };
                let _ = std::fs::write("rlinker-agent.config.json", saved);
                return respond_json(&mut stream, 200, r#"{"ok":true,"note":"已保存到 rlinker-agent.config.json，部分项需重启生效"}"#).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        }
    }
    if method == "GET" && path == "/api/status" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let cfg = state.config.lock().unwrap().clone();
        let conns = state.connections.lock().unwrap().clone();
        let sessions_info = {
            let sessions = state.sessions.lock().unwrap();
            sessions
                .iter()
                .map(|(peer, mux)| {
                    serde_json::json!({
                        "peer": peer,
                        "active_streams": mux.active_streams(),
                        "listeners": mux.listener_ports(),
                    })
                })
                .collect::<Vec<_>>()
        };
        let body = serde_json::json!({
            "machine_id": cfg.machine_id,
            "connected": state.connected.load(Ordering::Relaxed),
            "server": format!("{}:{}", cfg.server_host, cfg.control_port),
            "beacon_port": cfg.beacon_port,
            "connections": conns,
            "sessions": sessions_info,
        });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    if method == "GET" && path == "/api/info" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let Some(transfer) = state.get_transfer() else {
            return respond_json(&mut stream, 503, r#"{"ok":false,"error":"not connected to server"}"#).await;
        };
        match transfer
            .build_wan_port_info(rlinker_core::model::WanPortProtocolType::UDP)
            .await
        {
            Some(info) => {
                let json = serde_json::to_string(&info).unwrap_or_else(|_| "{}".into());
                return respond_json(&mut stream, 200, &json).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"beacon failed"}"#).await;
            }
        }
    }
    if method == "POST" && path == "/api/connect" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ConnectBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let Some(transfer) = state.get_transfer() else {
            return respond_json(&mut stream, 503, r#"{"ok":false,"error":"not connected to server"}"#).await;
        };
        match transfer.connect(&parsed.to).await {
            Some((conn, rx)) => {
                let info = state.register_tunnel(parsed.to.clone(), conn, rx);
                let body = serde_json::json!({ "ok": true, "connection": info });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            None => {
                return respond_json(&mut stream, 200, r#"{"ok":false,"error":"打洞失败"}"#).await;
            }
        }
    }
    if method == "POST" && path == "/api/forward" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ForwardBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let mux = {
            let sessions = state.sessions.lock().unwrap();
            sessions.get(&parsed.peer).cloned()
        };
        let Some(mux) = mux else {
            return respond_json(
                &mut stream,
                200,
                r#"{"ok":false,"error":"未找到到该对端的隧道，请先打洞连接"}"#,
            )
            .await;
        };
        match mux.add_listener(parsed.local_port, parsed.target.clone()) {
            Ok(actual_port) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual_port,
                    target: parsed.target.clone(),
                };
                state.forwards.lock().unwrap().push(fi.clone());
                let body = serde_json::json!({ "ok": true, "forward": fi });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }
    if method == "POST" && path == "/api/forward/udp" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: ForwardBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let mux = {
            let sessions = state.sessions.lock().unwrap();
            sessions.get(&parsed.peer).cloned()
        };
        let Some(mux) = mux else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"未找到到该对端的隧道，请先打洞连接"}"#).await;
        };
        match mux.add_udp_listener(parsed.local_port, parsed.target.clone()) {
            Ok(actual_port) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual_port,
                    target: format!("udp://{}", parsed.target),
                };
                state.forwards.lock().unwrap().push(fi.clone());
                let body = serde_json::json!({ "ok": true, "forward": fi });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"udp listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }
    if method == "GET" && path == "/api/forwards" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let list = state.forwards.lock().unwrap().clone();
        let body = serde_json::json!({ "ok": true, "forwards": list });
        return respond_json(&mut stream, 200, &body.to_string()).await;
    }
    if method == "POST" && path == "/api/forward/close" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: CloseBody = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let owner = {
            let fw = state.forwards.lock().unwrap();
            fw.iter()
                .find(|f| f.local_port == parsed.local_port)
                .map(|f| f.peer.clone())
        };
        let mut closed = false;
        if let Some(peer) = owner {
            let mux = {
                let sessions = state.sessions.lock().unwrap();
                sessions.get(&peer).cloned()
            };
            if let Some(mux) = mux {
                closed = mux.close_listener(parsed.local_port);
            }
            state
                .forwards
                .lock()
                .unwrap()
                .retain(|f| f.local_port != parsed.local_port);
        }
        let resp = serde_json::json!({ "ok": closed });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/socks5" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let parsed: Socks5Body = match serde_json::from_str(body.as_str()) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let mux = {
            let sessions = state.sessions.lock().unwrap();
            sessions.get(&parsed.peer).cloned()
        };
        let Some(mux) = mux else {
            return respond_json(
                &mut stream,
                200,
                r#"{"ok":false,"error":"未找到到该对端的隧道，请先打洞连接"}"#,
            )
            .await;
        };
        match mux.add_socks5_listener(parsed.local_port) {
            Ok(actual) => {
                let fi = ForwardInfo {
                    peer: parsed.peer.clone(),
                    local_port: actual,
                    target: "socks5".to_string(),
                };
                state.forwards.lock().unwrap().push(fi);
                let body = serde_json::json!({ "ok": true, "local_port": actual });
                return respond_json(&mut stream, 200, &body.to_string()).await;
            }
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"socks5 listen failed: {e}"}}"#);
                return respond_json(&mut stream, 200, &msg).await;
            }
        }
    }

    if method == "POST" && path == "/api/vnet" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let resp = {
            let mut vn = state.vnet.lock().unwrap();
            if let Some(vip) = v.get("vip").and_then(|x| x.as_str()) {
                if let Ok(ip) = vip.parse::<std::net::IpAddr>() {
                    vn.my_vip = Some(ip);
                }
            }
            if let Some(peers) = v.get("peers").and_then(|x| x.as_object()) {
                vn.peer_vips.clear();
                for (k, val) in peers {
                    if let (Ok(ip), Some(peer)) = (k.parse::<std::net::IpAddr>(), val.as_str()) {
                        vn.peer_vips.insert(ip, peer.to_string());
                    }
                }
            }
            serde_json::json!({
                "ok": true,
                "vip": vn.my_vip.map(|i| i.to_string()),
                "peers": vn.peer_vips.iter().map(|(k, v)| (k.to_string(), v.clone())).collect::<HashMap<String, String>>(),
            })
        };
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "POST" && path == "/api/vnet/inject" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let v: serde_json::Value = match serde_json::from_str(body.as_str()) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(r#"{{"ok":false,"error":"bad json: {e}"}}"#);
                return respond_json(&mut stream, 400, &msg).await;
            }
        };
        let dst_str = v.get("dst").and_then(|x| x.as_str()).unwrap_or("");
        let payload = v.get("payload").and_then(|x| x.as_str()).unwrap_or("");
        let Ok(dst_ip) = dst_str.parse::<std::net::IpAddr>() else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"invalid dst"}"#).await;
        };
        let (my_vip, peer) = {
            let vn = state.vnet.lock().unwrap();
            (vn.my_vip, vn.peer_vips.get(&dst_ip).cloned())
        };
        let Some(std::net::IpAddr::V4(src_v4)) = my_vip else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"my vip not set (IPv4 required)"}"#).await;
        };
        let std::net::IpAddr::V4(dst_v4) = dst_ip else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"dst must be IPv4"}"#).await;
        };
        let Some(peer) = peer else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no peer route for dst"}"#).await;
        };
        let mux = {
            let sessions = state.sessions.lock().unwrap();
            sessions.get(&peer).cloned()
        };
        let Some(mux) = mux else {
            return respond_json(&mut stream, 200, r#"{"ok":false,"error":"no tunnel to peer"}"#).await;
        };
        let pkt = rlinker_core::vnet::build_ipv4(src_v4, dst_v4, payload.as_bytes());
        let sent = mux.send_ip(pkt).await;
        let resp = serde_json::json!({ "ok": sent, "dst": dst_str, "peer": peer });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }
    if method == "GET" && path == "/api/vnet/rx" {
        if !authorized(&headers, query, &state.token) {
            return respond_json(&mut stream, 401, r#"{"ok":false,"error":"unauthorized"}"#).await;
        }
        let rx = {
            let mut vn = state.vnet.lock().unwrap();
            if query.contains("clear=1") {
                std::mem::take(&mut vn.rx)
            } else {
                vn.rx.clone()
            }
        };
        let resp = serde_json::json!({ "ok": true, "rx": rx });
        return respond_json(&mut stream, 200, &resp.to_string()).await;
    }

    respond_json(&mut stream, 404, r#"{"ok":false,"error":"not found"}"#).await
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

async fn respond_json(stream: &mut TcpStream, code: u16, body: &str) -> std::io::Result<()> {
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

async fn respond_html(stream: &mut TcpStream, html: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

const INDEX_HTML: &str = r##"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pek.RLinker 配置</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
.card{max-width:760px;margin:0 auto;background:#1e293b;border-radius:12px;padding:20px}
h1{font-size:18px;margin:0 0 16px}
label{display:block;font-size:13px;color:#94a3b8;margin:10px 0 4px}
input{width:100%;box-sizing:border-box;background:#0f172a;border:1px solid #334155;border-radius:8px;color:#e2e8f0;padding:8px}
button{background:#3b82f6;border:0;color:#fff;border-radius:8px;padding:8px 14px;cursor:pointer;margin-top:12px}
button.secondary{background:#475569}
.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
pre{background:#0f172a;border-radius:8px;padding:12px;overflow:auto;font-size:12px}
.status{font-size:13px;color:#94a3b8;margin-top:8px}
</style></head><body>
<div class="card">
<h1>Pek.RLinker 配置（Web）</h1>
<label>访问令牌（若服务未设 token 可留空）</label>
<input id="token" placeholder="token" />
<label>信令服务器地址</label>
<input id="server_host" placeholder="1.2.3.4" />
<div class="row">
<div><label>控制端口</label><input id="control_port" type="number" /></div>
<div><label>信标端口</label><input id="beacon_port" type="number" /></div>
</div>
<button onclick="saveConfig()">保存配置</button>
<button class="secondary" onclick="loadAll()">刷新</button>
<label>连接到对端机 ID</label>
<input id="peer" placeholder="peer-machine-id" />
<button onclick="connectPeer()">发起打洞连接</button>
<label>SOCKS5 代理本地端口（经当前对端出口）</label>
<input id="socks_port" type="number" value="1080" />
<button class="secondary" onclick="enableSocks5()">启用 SOCKS5</button>
<div class="status" id="status"></div>
<pre id="out">{"..."}</pre>
</div>
<script>
const $=id=>document.getElementById(id);
function token(){return $('token').value.trim();}
async function api(path,opt){
  opt=opt||{};opt.headers=Object.assign({'Content-Type':'application/json','X-Token':token()},opt.headers||{});
  const r=await fetch(path,opt);return await r.json();
}
async function loadAll(){
  try{
    const cfg=await api('/api/config');
    $('server_host').value=cfg.server_host||'';$('control_port').value=cfg.control_port||'';
    $('beacon_port').value=cfg.beacon_port||'';
    const st=await api('/api/status');
    $('out').textContent=JSON.stringify(st,null,2);
    $('status').textContent=st.connected?('已连接信令服务 '+st.server+'，隧道数 '+st.connections.length):'未连接信令服务';
  }catch(e){$('status').textContent='加载失败: '+e;}
}
async function saveConfig(){
  const body={server_host:$('server_host').value.trim(),control_port:+$('control_port').value,beacon_port:+$('beacon_port').value};
  const r=await api('/api/config',{method:'POST',body:JSON.stringify(body)});
  $('out').textContent=JSON.stringify(r,null,2);$('status').textContent=r.ok?'已保存':'保存失败: '+(r.error||'');
}
async function connectPeer(){
  const to=$('peer').value.trim();if(!to){$('status').textContent='请输入对端机 ID';return;}
  $('status').textContent='正在打洞...';
  const r=await api('/api/connect',{method:'POST',body:JSON.stringify({to})});
  $('out').textContent=JSON.stringify(r,null,2);
  $('status').textContent=r.ok?('打洞成功: '+r.connection.transport+' '+r.connection.remote_addr):('打洞失败: '+(r.error||''));
}
async function enableSocks5(){
  const to=$('peer').value.trim();if(!to){$('status').textContent='请先填对端机 ID';return;}
  const r=await api('/api/socks5',{method:'POST',body:JSON.stringify({peer:to,local_port:+$('socks_port').value})});
  $('out').textContent=JSON.stringify(r,null,2);
  $('status').textContent=r.ok?('SOCKS5 已启用 127.0.0.1:'+r.local_port+' -> '+to):('启用失败: '+(r.error||''));
}
loadAll();
</script></body></html>"##;
