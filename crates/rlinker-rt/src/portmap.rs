//! 端口映射 I/O 层（UPnP IGD SSDP 发现 + SOAP 增删查 + NAT-PMP RFC 6886）。
//!
//! 对齐 linker `linker.upnp`（`PortMappingUpnpService` / `PortMappingPmpService`）。
//! 纯逻辑（报文/XML/二进制编解码）在 `rlinker_core::portmap`。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use rlinker_core::portmap::{
    self, parse_external_ip_response, parse_igd_service, parse_pmp_announce,
    parse_pmp_map_response, parse_port_mapping_response, parse_ssdp_location, pmp_announce_request,
    pmp_map_request, resolve_url, soap_add_port_mapping, soap_delete_port_mapping,
    soap_get_external_ip, soap_get_generic_port_mapping, PortMapping, PortProto, PMP_PORT,
    SSDP_ADDR, SSDP_PORT, SSDP_SEARCH,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const SSDP_WAIT: Duration = Duration::from_secs(3);
const PMP_WAIT: Duration = Duration::from_secs(2);

/// 已发现并校验过的 UPnP IGD 设备。
#[derive(Debug, Clone)]
pub struct UpnpDevice {
    /// 设备描述 URL（SSDP 响应的 LOCATION）。
    pub location: String,
    /// WANIPConnection / WANPPPConnection 服务类型。
    pub service_type: String,
    /// 控制 URL（绝对地址）。
    pub control_url: String,
    /// 网关（SSDP 响应来源）IP。
    pub gateway: Ipv4Addr,
    /// 本机在映射里声明的内网 IP。
    pub local_ip: Ipv4Addr,
    /// 外网 IP（GetExternalIPAddress，可能取不到）。
    pub wan_ip: Option<Ipv4Addr>,
}

/// 已发现且响应 [0,0] 的 NAT-PMP 网关。
#[derive(Debug, Clone)]
pub struct PmpDevice {
    /// 网关地址（含端口）。
    pub gateway: SocketAddr,
    /// 网关报告的公网 IP。
    pub wan_ip: Option<Ipv4Addr>,
}

/// 一次成功映射的结果。
#[derive(Debug, Clone)]
pub struct PortMapResult {
    /// `"Upnp"` 或 `"Pmp"`。
    pub kind: String,
    pub gateway: String,
    pub wan_ip: Option<String>,
    pub internal_port: u16,
    pub external_port: u16,
    pub protocol: String,
}

// --------------------------- 极简 HTTP/1.1 ---------------------------

struct HttpUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Option<HttpUrl> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (hostport.to_string(), 80u16),
    };
    if host.is_empty() {
        return None;
    }
    Some(HttpUrl {
        host,
        port,
        path: path.to_string(),
    })
}

/// 发一个 HTTP/1.1 请求（`Connection: close`，读到底），返回 `(状态码, body)`。
async fn http_call(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Option<(u16, String)> {
    let u = parse_http_url(url)?;
    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect((u.host.as_str(), u.port)))
        .await
        .ok()?
        .ok()?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: UPnP/1.0 PekRLinker\r\n",
        u.path, u.host, u.port
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    let mut buf = req.into_bytes();
    buf.extend_from_slice(body_bytes);
    tokio::time::timeout(HTTP_TIMEOUT, stream.write_all(&buf))
        .await
        .ok()?
        .ok()?;

    let mut raw: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(HTTP_TIMEOUT, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&tmp[..n]);
                if raw.len() > 256 * 1024 {
                    break;
                }
                // 有 Content-Length 时读够就停
                if let Some(he) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..he]).to_lowercase();
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim() == "content-length" {
                                if let Ok(len) = v.trim().parse::<usize>() {
                                    if raw.len() >= he + 4 + len {
                                        let body =
                                            String::from_utf8_lossy(&raw[he + 4..he + 4 + len])
                                                .to_string();
                                        let code = parse_status(&raw[..he]);
                                        return Some((code, body));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }
    let he = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let code = parse_status(&raw[..he]);
    let text = String::from_utf8_lossy(&raw[he + 4..]).to_string();
    Some((code, text))
}

fn parse_status(head: &[u8]) -> u16 {
    let head = String::from_utf8_lossy(head);
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

// --------------------------- UPnP ---------------------------

async fn upnp_get_external_ip(service_type: &str, control_url: &str) -> Option<Ipv4Addr> {
    let body = soap_get_external_ip(service_type);
    let (_, resp) = http_call(
        "POST",
        control_url,
        &[
            ("SOAPACTION", &format!("\"{service_type}#GetExternalIPAddress\"")),
            ("Content-Type", "text/xml; charset=utf-8"),
        ],
        Some(&body),
    )
    .await?;
    parse_external_ip_response(&resp)?.parse().ok()
}

/// 由设备描述 URL 探测 IGD 服务（GET 描述 XML → 解析 WANIPConnection/PPP → 取外网 IP）。
pub async fn upnp_probe_location(
    location: &str,
    gateway: Ipv4Addr,
    local_ip: Ipv4Addr,
) -> Option<UpnpDevice> {
    let (code, xml) = http_call("GET", location, &[], None).await?;
    if code != 200 {
        log::debug!("UPnP 设备描述 {location} 返回 HTTP {code}");
        return None;
    }
    let Some(svc) = parse_igd_service(&xml) else {
        log::debug!("UPnP 设备描述 {location} 中未找到 WANIPConnection/WANPPPConnection 服务");
        return None;
    };
    let control_url = resolve_url(location, &svc.control_url);
    let wan_ip = upnp_get_external_ip(&svc.service_type, &control_url).await;
    Some(UpnpDevice {
        location: location.to_string(),
        service_type: svc.service_type,
        control_url,
        gateway,
        local_ip,
        wan_ip,
    })
}

/// SSDP 组播发现（在某块网卡的本地 IP 上发 M-SEARCH，收集 3 秒内的 LOCATION 并逐个探测）。
pub async fn ssdp_discover(local_ip: Ipv4Addr) -> Vec<UpnpDevice> {
    let mut out: Vec<UpnpDevice> = Vec::new();
    let Ok(sock) = build_ssdp_socket(local_ip) else {
        log::debug!("SSDP socket 绑定失败（本地 IP {local_ip}）");
        return out;
    };
    let mcast: SocketAddr = format!("{SSDP_ADDR}:{SSDP_PORT}").parse().unwrap();
    for _ in 0..3 {
        if let Err(e) = sock.send_to(SSDP_SEARCH.as_bytes(), mcast).await {
            log::debug!("SSDP M-SEARCH 发送失败（{local_ip} -> {mcast}）: {e}");
            break;
        }
    }
    let deadline = tokio::time::Instant::now() + SSDP_WAIT;
    let mut buf = [0u8; 4096];
    let mut seen: Vec<String> = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let Some(location) = parse_ssdp_location(&text) else {
                    continue;
                };
                if seen.iter().any(|l| l == &location) {
                    continue;
                }
                seen.push(location.clone());
                let gateway = match from.ip() {
                    IpAddr::V4(v4) => v4,
                    _ => local_ip,
                };
                if let Some(dev) = upnp_probe_location(&location, gateway, local_ip).await {
                    log::info!(
                        "发现 UPnP IGD：网关 {} 服务 {} 控制地址 {}",
                        dev.gateway,
                        dev.service_type,
                        dev.control_url
                    );
                    out.push(dev);
                }
            }
            _ => break,
        }
    }
    out
}

fn build_ssdp_socket(local_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::new(IpAddr::V4(local_ip), 0).into())?;
    sock.join_multicast_v4(&SSDP_ADDR.parse().unwrap(), &local_ip)?;
    sock.set_multicast_ttl_v4(4)?;
    sock.set_multicast_loop_v4(true)?;
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    crate::net::ignore_udp_connreset(&std_sock);
    UdpSocket::from_std(std_sock)
}

/// UPnP 添加端口映射。
pub async fn upnp_add_mapping(dev: &UpnpDevice, m: &PortMapping) -> bool {
    let body = soap_add_port_mapping(&dev.service_type, m);
    match http_call(
        "POST",
        &dev.control_url,
        &[
            ("SOAPACTION", &format!("\"{}#AddPortMapping\"", dev.service_type)),
            ("Content-Type", "text/xml; charset=utf-8"),
        ],
        Some(&body),
    )
    .await
    {
        Some((_, resp)) => {
            let ok = portmap::has_action_response(&resp, "AddPortMapping");
            if !ok {
                log::warn!(
                    "UPnP AddPortMapping 失败（网关 {}，{}:{} -> {}:{}）：{}",
                    dev.gateway,
                    m.protocol.as_str(),
                    m.public_port,
                    m.client_ip,
                    m.private_port,
                    resp.chars().take(200).collect::<String>()
                );
            }
            ok
        }
        None => {
            log::warn!(
                "UPnP AddPortMapping 请求无响应（控制地址 {}，{}:{}）",
                dev.control_url,
                m.protocol.as_str(),
                m.public_port
            );
            false
        }
    }
}

/// UPnP 删除端口映射。
pub async fn upnp_delete_mapping(dev: &UpnpDevice, public_port: u16, protocol: PortProto) -> bool {
    let body = soap_delete_port_mapping(&dev.service_type, public_port, protocol);
    match http_call(
        "POST",
        &dev.control_url,
        &[
            ("SOAPACTION", &format!("\"{}#DeletePortMapping\"", dev.service_type)),
            ("Content-Type", "text/xml; charset=utf-8"),
        ],
        Some(&body),
    )
    .await
    {
        Some((_, resp)) => portmap::has_action_response(&resp, "DeletePortMapping"),
        None => false,
    }
}

/// UPnP 枚举网关上的全部端口映射（最多 64 条）。
pub async fn upnp_get_mappings(dev: &UpnpDevice) -> Vec<PortMapping> {
    let mut out = Vec::new();
    for index in 0..64u32 {
        let body = soap_get_generic_port_mapping(&dev.service_type, index);
        let Some((_, resp)) = http_call(
            "POST",
            &dev.control_url,
            &[
                (
                    "SOAPACTION",
                    &format!("\"{}#GetGenericPortMappingEntry\"", dev.service_type),
                ),
                ("Content-Type", "text/xml; charset=utf-8"),
            ],
            Some(&body),
        )
        .await
        else {
            break;
        };
        match parse_port_mapping_response(&resp, None) {
            Some(m) => out.push(m),
            None => break,
        }
    }
    out
}

// --------------------------- NAT-PMP ---------------------------

async fn bind_pmp_socket() -> std::io::Result<UdpSocket> {
    // linker 固定绑 5350（RFC 6886 建议映射源端口即内网端口）；被占用就退回临时端口
    match crate::net::bind_udp_family(5350, false) {
        Ok(s) => Ok(s),
        Err(_) => crate::net::bind_udp_family(0, false),
    }
}

/// 向给定网关发 NAT-PMP `[0,0]` 询问公网 IP。
pub async fn pmp_discover(gateways: &[SocketAddr]) -> Vec<PmpDevice> {
    let mut out = Vec::new();
    if gateways.is_empty() {
        return out;
    }
    let Ok(sock) = bind_pmp_socket().await else {
        log::debug!("NAT-PMP socket 绑定失败");
        return out;
    };
    let req = pmp_announce_request();
    for gw in gateways {
        for _ in 0..3 {
            let _ = sock.send_to(&req, *gw).await;
        }
        let mut buf = [0u8; 64];
        let deadline = tokio::time::Instant::now() + PMP_WAIT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) if from == *gw => {
                    if let Some(a) = parse_pmp_announce(&buf[..n]) {
                        if a.code == 0 {
                            log::info!("发现 NAT-PMP 网关 {gw}，公网 IP {}", a.wan_ip);
                            out.push(PmpDevice {
                                gateway: *gw,
                                wan_ip: Some(a.wan_ip),
                            });
                        }
                        break;
                    }
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
    }
    out
}

/// NAT-PMP 添加映射，返回网关分配的外部端口（`code == 0` 才算成功）。
pub async fn pmp_add_mapping(
    gw: &PmpDevice,
    protocol: PortProto,
    internal_port: u16,
    external_port: u16,
    lifetime: u32,
) -> Option<u16> {
    let Ok(sock) = bind_pmp_socket().await else {
        return None;
    };
    let req = pmp_map_request(protocol, internal_port, external_port, lifetime);
    for _ in 0..3 {
        let _ = sock.send_to(&req, gw.gateway).await;
    }
    let mut buf = [0u8; 64];
    let deadline = tokio::time::Instant::now() + PMP_WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) if from == gw.gateway => {
                let Some(r) = parse_pmp_map_response(&buf[..n]) else {
                    continue;
                };
                if r.code == 0 {
                    return Some(r.external_port);
                }
                log::warn!(
                    "NAT-PMP 映射被拒（网关 {}，{}:{}）：result code={}",
                    gw.gateway,
                    protocol.as_str(),
                    internal_port,
                    r.code
                );
                return None;
            }
            Ok(Ok(_)) => continue,
            _ => return None,
        }
    }
}

/// NAT-PMP 删除映射（`lifetime = 0`）。
pub async fn pmp_delete_mapping(gw: &PmpDevice, protocol: PortProto, internal_port: u16) -> bool {
    match pmp_add_mapping(gw, protocol, internal_port, 0, 0).await {
        Some(_) => true,
        None => false,
    }
}

// --------------------------- 网关发现 ---------------------------

/// 本机默认网关（IPv4）。Linux 读 `/proc/net/route`；Windows 调 `GetIpForwardTable`。
pub fn default_gateways() -> Vec<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 3 {
                    continue;
                }
                if cols[1] != "00000000" {
                    continue;
                }
                if let Ok(v) = u32::from_str_radix(cols[2], 16) {
                    let ip = Ipv4Addr::from(v.to_ne_bytes());
                    if !ip.is_unspecified() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
        return out;
    }
    #[cfg(windows)]
    {
        return windows_gateways();
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
fn windows_gateways() -> Vec<Ipv4Addr> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Row {
        dest: u32,
        mask: u32,
        policy: u32,
        next_hop: u32,
        if_index: u32,
        ftype: u32,
        proto: u32,
        age: u32,
        next_hop_as: u32,
        m1: u32,
        m2: u32,
        m3: u32,
        m4: u32,
        m5: u32,
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIpForwardTable(table: *mut u8, size: *mut u32, order: i32) -> u32;
    }
    let mut out = Vec::new();
    let mut size: u32 = 0;
    unsafe {
        // 第一次调用只为拿大小（返回 ERROR_INSUFFICIENT_BUFFER）
        GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size == 0 || size > 4 * 1024 * 1024 {
        return out;
    }
    let mut buf: Vec<u8> = vec![0u8; size as usize];
    let rc = unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != 0 {
        log::debug!("GetIpForwardTable 失败：错误码 {rc}");
        return out;
    }
    if buf.len() < 4 {
        return out;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<Row>();
    for i in 0..count {
        let off = 4 + i * row_size;
        if off + row_size > buf.len() {
            break;
        }
        let row: Row = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const Row) };
        if row.dest != 0 || row.mask != 0 {
            continue;
        }
        if row.next_hop == 0 {
            continue;
        }
        let ip = Ipv4Addr::from(row.next_hop.to_ne_bytes());
        if ip.is_loopback() || ip.is_unspecified() {
            continue;
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

// --------------------------- 组合动作 ---------------------------

/// 发现全部可用端口映射设备（本机出口 IP 上 SSDP + 默认网关 NAT-PMP）。
pub async fn discover_all() -> (Vec<UpnpDevice>, Vec<PmpDevice>) {
    let mut upnp: Vec<UpnpDevice> = Vec::new();
    // 主网卡出口 IP（用信令/外网探测同款：连接一个外部地址拿本地 IP）
    if let Some(IpAddr::V4(local_ip)) = crate::net::egress_local_ip("8.8.8.8:53".parse().unwrap()).await {
        for dev in ssdp_discover(local_ip).await {
            if !upnp.iter().any(|d| d.control_url == dev.control_url) {
                upnp.push(dev);
            }
        }
    }
    let gw_addrs: Vec<SocketAddr> = default_gateways()
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), PMP_PORT))
        .collect();
    let pmp = pmp_discover(&gw_addrs).await;
    (upnp, pmp)
}

/// 通过 UPnP 添加映射（`client_ip` 空则用设备探测时的本机 IP）。
pub async fn add_upnp(dev: &UpnpDevice, m: &PortMapping) -> bool {
    let mut m = m.clone();
    if m.client_ip.is_empty() {
        m.client_ip = dev.local_ip.to_string();
    }
    upnp_add_mapping(dev, &m).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 起一个最小 IGD HTTP 服务：GET /desc.xml 给设备描述；POST /ctl/IPConn 回对应动作响应。
    /// 返回 (端口, 收到的 SOAP 动作列表)。
    async fn start_mock_igd() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    for _ in 0..16 {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(p);
                            break;
                        }
                    }
                    let Some(he) = header_end else { return };
                    let head = String::from_utf8_lossy(&raw[..he]).to_string();
                    let mut content_length = 0usize;
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    while raw.len() < he + 4 + content_length {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                    }
                    let body = String::from_utf8_lossy(&raw[he + 4..]).to_string();
                    let req_line = head.lines().next().unwrap_or("");
                    let method = req_line.split_whitespace().next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let (status, resp) = if method == "GET" && path == "/desc.xml" {
                        let xml = format!(
                            r#"<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"#
                        );
                        ("200 OK", xml)
                    } else if method == "POST" && path == "/ctl/IPConn" {
                        let action = body
                            .split("<u:")
                            .nth(1)
                            .and_then(|s| s.split_whitespace().next())
                            .unwrap_or("Unknown")
                            .to_string();
                        seen.lock().unwrap().push(action.clone());
                        let inner = match action.as_str() {
                            "GetExternalIPAddress" => {
                                "<NewExternalIPAddress>198.51.100.7</NewExternalIPAddress>".to_string()
                            }
                            "GetGenericPortMappingEntry" => {
                                let body_txt = &body;
                                if body_txt.contains("<NewPortMappingIndex>0<") {
                                    "<NewInternalClient>192.168.1.20</NewInternalClient><NewPortMappingDescription>mock</NewPortMappingDescription><NewEnabled>1</NewEnabled><NewLeaseDuration>3600</NewLeaseDuration><NewInternalPort>19000</NewInternalPort><NewExternalPort>19000</NewExternalPort><NewProtocol>TCP</NewProtocol>".to_string()
                                } else {
                                    return_send(&mut stream, "500 Internal Server Error", "<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>713</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>").await;
                                    return;
                                }
                            }
                            other => format!("<{other}Response/>"),
                        };
                        let xml = format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{inner}</s:Body></s:Envelope>");
                        ("200 OK", xml)
                    } else {
                        ("404 Not Found", String::new())
                    };
                    return_send(&mut stream, status, &resp).await;
                });
            }
        });
        (port, seen)
    }

    async fn return_send(stream: &mut TcpStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    #[tokio::test]
    async fn upnp_probe_add_list_delete_with_mock_igd() {
        let (port, seen) = start_mock_igd().await;
        let location = format!("http://127.0.0.1:{port}/desc.xml");
        let dev = upnp_probe_location(&location, "127.0.0.1".parse().unwrap(), "127.0.0.1".parse().unwrap())
            .await
            .expect("应在 mock IGD 上探测到 WANIPConnection 服务");
        assert_eq!(dev.service_type, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(dev.control_url, format!("http://127.0.0.1:{port}/ctl/IPConn"));
        assert_eq!(dev.wan_ip, Some("198.51.100.7".parse::<Ipv4Addr>().unwrap()));

        let m = PortMapping {
            client_ip: String::new(),
            public_port: 19001,
            private_port: 19001,
            protocol: PortProto::Udp,
            enabled: true,
            description: "rlinker test".into(),
            lease_duration: 3600,
        };
        assert!(add_upnp(&dev, &m).await, "AddPortMapping 应成功");

        let list = upnp_get_mappings(&dev).await;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].public_port, 19000);
        assert_eq!(list[0].protocol, PortProto::Tcp);

        assert!(upnp_delete_mapping(&dev, 19001, PortProto::Udp).await, "DeletePortMapping 应成功");
        let actions = seen.lock().unwrap().clone();
        assert!(actions.iter().any(|a| a == "GetExternalIPAddress"));
        assert!(actions.iter().any(|a| a == "AddPortMapping"));
        assert!(actions.iter().any(|a| a == "GetGenericPortMappingEntry"));
        assert!(actions.iter().any(|a| a == "DeletePortMapping"));
    }

    #[tokio::test]
    async fn pmp_announce_and_map_with_mock_gateway() {
        // mock 网关：UDP 上应答 [0,0] 与映射请求
        let sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let gw_port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n >= 2 && buf[0] == 0 && buf[1] == 0 {
                    // announce 响应：12 字节
                    let mut r = [0u8; 12];
                    r[8..12].copy_from_slice(&[203, 0, 113, 5]);
                    let _ = sock.send_to(&r, from).await;
                } else if n >= 12 && buf[0] == 0 && (buf[1] == 1 || buf[1] == 2) {
                    let proto_op = buf[1];
                    let internal = u16::from_be_bytes([buf[4], buf[5]]);
                    let suggested = u16::from_be_bytes([buf[6], buf[7]]);
                    let lifetime = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                    let mut r = [0u8; 16];
                    r[1] = proto_op;
                    r[8..10].copy_from_slice(&internal.to_be_bytes());
                    // 网关把外部端口改成 30000 以证明用的是响应里的值
                    let ext: u16 = if suggested == 0 { 0 } else { 30000 };
                    r[10..12].copy_from_slice(&ext.to_be_bytes());
                    r[12..16].copy_from_slice(&lifetime.to_be_bytes());
                    let _ = sock.send_to(&r, from).await;
                }
            }
        });

        let gw = SocketAddr::new("127.0.0.1".parse::<IpAddr>().unwrap(), gw_port);
        let found = pmp_discover(&[gw]).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].wan_ip, Some("203.0.113.5".parse::<Ipv4Addr>().unwrap()));

        let ext = pmp_add_mapping(&found[0], PortProto::Tcp, 18082, 18082, 3600).await;
        assert_eq!(ext, Some(30000), "应返回网关分配的外部端口");

        // 删除（lifetime=0 → mock 返回 ext=0 且 code=0）
        assert!(pmp_delete_mapping(&found[0], PortProto::Tcp, 18082).await);
    }

    #[tokio::test]
    async fn http_url_and_gateway_helpers() {
        let u = parse_http_url("http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(u.host, "192.168.1.1");
        assert_eq!(u.port, 5000);
        assert_eq!(u.path, "/rootDesc.xml");
        let u2 = parse_http_url("http://example.com").unwrap();
        assert_eq!(u2.port, 80);
        assert_eq!(u2.path, "/");
        assert!(parse_http_url("https://example.com/").is_none());
        // 网关发现：结果只可能是合法 IPv4（不 panic 即可）
        let _ = default_gateways();
    }
}
