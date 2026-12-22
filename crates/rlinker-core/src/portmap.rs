//! 端口映射协议（UPnP IGD SOAP + NAT-PMP RFC 6886）纯逻辑，对齐 linker `linker.upnp`。
//!
//! 只做编解码与解析，不做任何 I/O（socket / HTTP 在 `rlinker-rt::portmap`）。
//! Rust 与 Zig 两端都以本模块的单元测试向量为对齐基线。
//!
//! - UPnP：SSDP M-SEARCH（`239.255.255.250:1900`）→ 设备描述 XML 里的
//!   `WANIPConnection` / `WANPPPConnection` 服务 → SOAP 调用 `AddPortMapping` / `DeletePortMapping` /
//!   `GetExternalIPAddress` / `GetGenericPortMappingEntry`。
//! - NAT-PMP：网关 UDP `5351`，`[0,0]` 询问公网 IP；12 字节映射请求 / 16 字节响应，全部大端。

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// SSDP 组播地址。
pub const SSDP_ADDR: &str = "239.255.255.250";
/// SSDP 端口。
pub const SSDP_PORT: u16 = 1900;
/// NAT-PMP 网关端口。
pub const PMP_PORT: u16 = 5351;

/// linker 使用的 SSDP 搜索报文（逐字节对齐）。
pub const SSDP_SEARCH: &str = concat!(
    "M-SEARCH * HTTP/1.1\r\n",
    "HOST: 239.255.255.250:1900\r\n",
    "MAN: \"ssdp:discover\"\r\n",
    "MX: 3\r\n",
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
    "USER-AGENT: UPnP/1.0\r\n",
    "\r\n"
);

/// 端口映射协议类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortProto {
    Tcp,
    Udp,
}

impl PortProto {
    /// 解析 `"tcp"` / `"udp"`（大小写不敏感）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
    /// UPnP SOAP 里的取值（`TCP` / `UDP`）。
    pub fn as_xml(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
    /// NAT-PMP opcode（RFC 6886：Map UDP=1，Map TCP=2）。
    pub fn pmp_op(self) -> u8 {
        match self {
            Self::Udp => 1,
            Self::Tcp => 2,
        }
    }
    /// 小写名字。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// 一条端口映射。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    /// 内网 IP（客户端地址）。
    pub client_ip: String,
    /// 外网端口。
    pub public_port: u16,
    /// 内网端口。
    pub private_port: u16,
    /// 协议。
    pub protocol: PortProto,
    /// 是否启用。
    pub enabled: bool,
    /// 描述。
    pub description: String,
    /// 租期（秒，0 = 永久/不限）。
    pub lease_duration: u32,
}

impl Default for PortMapping {
    fn default() -> Self {
        Self {
            client_ip: String::new(),
            public_port: 0,
            private_port: 0,
            protocol: PortProto::Udp,
            enabled: true,
            description: String::new(),
            lease_duration: 3600,
        }
    }
}

/// 从 IGD 设备描述里解析出来的服务信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgdService {
    pub service_type: String,
    pub control_url: String,
}

/// 从 SSDP 响应里取 `LOCATION:`（大小写不敏感）。
pub fn parse_ssdp_location(resp: &str) -> Option<String> {
    for line in resp.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("location") {
            let v = value.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 从 XML 里取第一个 `<tag>…</tag>`（允许带命名空间前缀 `<ns:tag>`），已去首尾空白。
pub fn xml_tag(body: &str, tag: &str) -> Option<String> {
    let mut from = 0usize;
    while let Some(pos) = body[from..].find(tag) {
        let abs = from + pos;
        from = abs + tag.len();
        match body[..abs].chars().last() {
            Some('<') | Some(':') => {}
            _ => continue,
        }
        let rest = &body[abs + tag.len()..];
        let ok_after = rest
            .chars()
            .next()
            .map(|c| c == '>' || c.is_whitespace())
            .unwrap_or(false);
        if !ok_after {
            continue;
        }
        let gt = rest.find('>')?;
        let after = &rest[gt + 1..];
        let mut idx = 0usize;
        while let Some(cpos) = after[idx..].find("</") {
            let cabs = idx + cpos;
            let tail = &after[cabs + 2..];
            let Some(gt2) = tail.find('>') else {
                break;
            };
            let name = &tail[..gt2];
            if name == tag || name.ends_with(&format!(":{tag}")) {
                return Some(after[..cabs].trim().to_string());
            }
            idx = cabs + 2;
        }
        return None;
    }
    None
}

/// 从 IGD 设备描述 XML 里找出 `WANIPConnection` / `WANPPPConnection` 服务。
pub fn parse_igd_service(xml: &str) -> Option<IgdService> {
    let mut from = 0usize;
    while let Some(pos) = xml[from..].find("<service>") {
        let start = from + pos + "<service>".len();
        let end = xml[start..].find("</service>").map(|e| start + e)?;
        let block = &xml[start..end];
        from = end + "</service>".len();
        let Some(service_type) = xml_tag(block, "serviceType") else {
            continue;
        };
        if !service_type.contains("WANIPConnection") && !service_type.contains("WANPPPConnection") {
            continue;
        }
        let Some(control_url) = xml_tag(block, "controlURL") else {
            continue;
        };
        if control_url.is_empty() {
            continue;
        }
        return Some(IgdService {
            service_type,
            control_url,
        });
    }
    None
}

/// 把 `controlURL` 解析成绝对地址（相对路径以设备描述的 `location` 为基准）。
pub fn resolve_url(location: &str, control_url: &str) -> String {
    if control_url.starts_with("http://") || control_url.starts_with("https://") {
        return control_url.to_string();
    }
    let Some(scheme_end) = location.find("://") else {
        return control_url.to_string();
    };
    let host_start = scheme_end + 3;
    let host_end = location[host_start..]
        .find('/')
        .map(|i| host_start + i)
        .unwrap_or(location.len());
    let origin = &location[..host_end];
    if control_url.starts_with('/') {
        return format!("{origin}{control_url}");
    }
    // 相对基址所在目录
    let base_dir = match location[host_end..].rfind('/') {
        Some(i) => &location[..host_end + i + 1],
        None => &location[..host_end],
    };
    format!("{base_dir}{control_url}")
}

/// XML 文本转义（`& < >`）。
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// SOAP 请求外壳（与 linker 相同结构）。
fn soap_envelope(service_type: &str, action: &str, args: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\r\n\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n\
  <s:Body>\r\n\
    <u:{action} xmlns:u=\"{service_type}\">\r\n\
{args}    </u:{action}>\r\n\
  </s:Body>\r\n\
</s:Envelope>"
    )
}

/// `AddPortMapping` 请求体。
pub fn soap_add_port_mapping(service_type: &str, m: &PortMapping) -> String {
    let args = format!(
        "      <NewRemoteHost></NewRemoteHost>\r\n\
      <NewExternalPort>{}</NewExternalPort>\r\n\
      <NewProtocol>{}</NewProtocol>\r\n\
      <NewInternalPort>{}</NewInternalPort>\r\n\
      <NewInternalClient>{}</NewInternalClient>\r\n\
      <NewEnabled>{}</NewEnabled>\r\n\
      <NewPortMappingDescription>{}</NewPortMappingDescription>\r\n\
      <NewLeaseDuration>{}</NewLeaseDuration>\r\n",
        m.public_port,
        m.protocol.as_xml(),
        m.private_port,
        xml_escape(&m.client_ip),
        if m.enabled { 1 } else { 0 },
        xml_escape(&m.description),
        m.lease_duration
    );
    soap_envelope(service_type, "AddPortMapping", &args)
}

/// `DeletePortMapping` 请求体。
pub fn soap_delete_port_mapping(
    service_type: &str,
    public_port: u16,
    protocol: PortProto,
) -> String {
    let args = format!(
        "      <NewRemoteHost></NewRemoteHost>\r\n\
      <NewExternalPort>{public_port}</NewExternalPort>\r\n\
      <NewProtocol>{}</NewProtocol>\r\n",
        protocol.as_xml()
    );
    soap_envelope(service_type, "DeletePortMapping", &args)
}

/// `GetExternalIPAddress` 请求体。
pub fn soap_get_external_ip(service_type: &str) -> String {
    soap_envelope(service_type, "GetExternalIPAddress", "")
}

/// `GetGenericPortMappingEntry` 请求体。
pub fn soap_get_generic_port_mapping(service_type: &str, index: u32) -> String {
    let args = format!("      <NewPortMappingIndex>{index}</NewPortMappingIndex>\r\n");
    soap_envelope(service_type, "GetGenericPortMappingEntry", &args)
}

/// 响应里是否包含该动作的成功标记（`AddPortMappingResponse` 等）。
pub fn has_action_response(body: &str, action: &str) -> bool {
    body.contains(&format!("{action}Response"))
}

/// 响应是否为 SOAP / UPnP 错误。
pub fn is_soap_error(body: &str) -> bool {
    body.contains("UPnPError") || body.contains("Fault")
}

/// 解析 `GetExternalIPAddress` 响应。
pub fn parse_external_ip_response(body: &str) -> Option<String> {
    let ip = xml_tag(body, "NewExternalIPAddress")?;
    let v: Ipv4Addr = ip.parse().ok()?;
    Some(v.to_string())
}

/// 解析 `GetGenericPortMappingEntry` / `GetSpecificPortMappingEntry` 响应。
pub fn parse_port_mapping_response(
    body: &str,
    protocol_hint: Option<PortProto>,
) -> Option<PortMapping> {
    if is_soap_error(body) {
        return None;
    }
    let private_port: u16 = xml_tag(body, "NewInternalPort")?.parse().ok()?;
    let public_port: u16 = xml_tag(body, "NewExternalPort")?.parse().ok()?;
    let protocol = match xml_tag(body, "NewProtocol") {
        Some(p) if p.eq_ignore_ascii_case("TCP") => PortProto::Tcp,
        Some(p) if p.eq_ignore_ascii_case("UDP") => PortProto::Udp,
        Some(other) => PortProto::parse(&other)?,
        None => protocol_hint?,
    };
    Some(PortMapping {
        client_ip: xml_tag(body, "NewInternalClient").unwrap_or_default(),
        public_port,
        private_port,
        protocol,
        enabled: xml_tag(body, "NewEnabled")
            .map(|v| v != "0")
            .unwrap_or(true),
        description: xml_tag(body, "NewPortMappingDescription").unwrap_or_default(),
        lease_duration: xml_tag(body, "NewLeaseDuration")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    })
}

/// NAT-PMP 公网 IP 询问请求（2 字节）。
pub fn pmp_announce_request() -> [u8; 2] {
    [0, 0]
}

/// NAT-PMP 公网 IP 响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PmpAnnounce {
    pub version: u8,
    pub code: u16,
    pub epoch: u32,
    pub wan_ip: Ipv4Addr,
}

/// 解析 NAT-PMP `[0,0]` 响应（12 字节：`[ver][op][code:2][epoch:4][wan_ip:4]`，大端）。
pub fn parse_pmp_announce(buf: &[u8]) -> Option<PmpAnnounce> {
    if buf.len() < 12 || buf[0] != 0 || buf[1] != 0 {
        return None;
    }
    let code = u16::from_be_bytes([buf[2], buf[3]]);
    let epoch = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let wan_ip = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    Some(PmpAnnounce {
        version: buf[0],
        code,
        epoch,
        wan_ip,
    })
}

/// NAT-PMP 映射请求（12 字节：`[0][op][0,0][internal:2][external:2][lifetime:4]`，大端）。
pub fn pmp_map_request(
    protocol: PortProto,
    internal_port: u16,
    external_port: u16,
    lifetime: u32,
) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = 0;
    b[1] = protocol.pmp_op();
    b[2] = 0;
    b[3] = 0;
    b[4..6].copy_from_slice(&internal_port.to_be_bytes());
    b[6..8].copy_from_slice(&external_port.to_be_bytes());
    b[8..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

/// NAT-PMP 映射响应（16 字节）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PmpMapResponse {
    pub version: u8,
    pub op: u8,
    pub code: u16,
    pub epoch: u32,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime: u32,
}

/// 解析 NAT-PMP 映射响应（`[ver][op][code:2][epoch:4][internal:2][external:2][lifetime:4]`）。
pub fn parse_pmp_map_response(buf: &[u8]) -> Option<PmpMapResponse> {
    if buf.len() < 16 || buf[0] != 0 || (buf[1] != 1 && buf[1] != 2) {
        return None;
    }
    Some(PmpMapResponse {
        version: buf[0],
        op: buf[1],
        code: u16::from_be_bytes([buf[2], buf[3]]),
        epoch: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        internal_port: u16::from_be_bytes([buf[8], buf[9]]),
        external_port: u16::from_be_bytes([buf[10], buf[11]]),
        lifetime: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssdp_location_parse() {
        let resp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(resp).as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        // 大小写不敏感 + 行尾 CRLF
        let resp2 = "HTTP/1.1 200 OK\r\nlocation: http://10.0.0.1:1900/x.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(resp2).as_deref(),
            Some("http://10.0.0.1:1900/x.xml")
        );
        assert!(parse_ssdp_location("HTTP/1.1 200 OK\r\n\r\n").is_none());
    }

    #[test]
    fn igd_service_parse() {
        let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <device>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
    <controlURL>/ctl/Common</controlURL>
   </service>
   <service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <controlURL>/ctl/IPConn</controlURL>
   </service>
  </serviceList>
 </device>
</root>"#;
        let svc = parse_igd_service(xml).expect("service");
        assert_eq!(svc.service_type, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(svc.control_url, "/ctl/IPConn");
        // WANPPPConnection 也认
        let ppp = r#"<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>ctl/ppp</controlURL></service>"#;
        let svc2 = parse_igd_service(ppp).expect("ppp");
        assert!(svc2.service_type.contains("WANPPPConnection"));
        assert_eq!(svc2.control_url, "ctl/ppp");
        // 没有 WAN 服务返回 None
        assert!(parse_igd_service("<service><serviceType>Other:1</serviceType><controlURL>/x</controlURL></service>").is_none());
    }

    #[test]
    fn resolve_url_variants() {
        let base = "http://192.168.1.1:5000/rootDesc.xml";
        assert_eq!(resolve_url(base, "/ctl/IPConn"), "http://192.168.1.1:5000/ctl/IPConn");
        assert_eq!(resolve_url(base, "ctl/IPConn"), "http://192.168.1.1:5000/ctl/IPConn");
        assert_eq!(resolve_url(base, "http://10.0.0.1/x"), "http://10.0.0.1/x");
        assert_eq!(
            resolve_url("http://192.168.1.1/desc.xml", "/ctl"),
            "http://192.168.1.1/ctl"
        );
    }

    #[test]
    fn soap_add_port_mapping_body() {
        let m = PortMapping {
            client_ip: "192.168.1.10".into(),
            public_port: 18082,
            private_port: 18082,
            protocol: PortProto::Udp,
            enabled: true,
            description: "rlinker tunnel udp".into(),
            lease_duration: 604800,
        };
        let body = soap_add_port_mapping("urn:schemas-upnp-org:service:WANIPConnection:1", &m);
        assert!(body.contains("<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"));
        assert!(body.contains("<NewExternalPort>18082</NewExternalPort>"));
        assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
        assert!(body.contains("<NewInternalPort>18082</NewInternalPort>"));
        assert!(body.contains("<NewInternalClient>192.168.1.10</NewInternalClient>"));
        assert!(body.contains("<NewEnabled>1</NewEnabled>"));
        assert!(body.contains("<NewPortMappingDescription>rlinker tunnel udp</NewPortMappingDescription>"));
        assert!(body.contains("<NewLeaseDuration>604800</NewLeaseDuration>"));
        assert!(has_action_response("<u:AddPortMappingResponse/>", "AddPortMapping"));
        assert!(!has_action_response("<u:AddPortMappingResponse/>", "DeletePortMapping"));
    }

    #[test]
    fn soap_delete_and_generic_bodies() {
        let del = soap_delete_port_mapping(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            18082,
            PortProto::Tcp,
        );
        assert!(del.contains("<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"));
        assert!(del.contains("<NewExternalPort>18082</NewExternalPort>"));
        assert!(del.contains("<NewProtocol>TCP</NewProtocol>"));
        let gen = soap_get_generic_port_mapping("svc", 3);
        assert!(gen.contains("<NewPortMappingIndex>3</NewPortMappingIndex>"));
        let ext = soap_get_external_ip("svc");
        assert!(ext.contains("<u:GetExternalIPAddress xmlns:u=\"svc\">"));
    }

    #[test]
    fn external_ip_and_mapping_responses() {
        let ok = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>203.0.113.7</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#;
        assert_eq!(parse_external_ip_response(ok).as_deref(), Some("203.0.113.7"));
        let fault = r#"<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        assert!(is_soap_error(fault));
        assert!(parse_external_ip_response(fault).is_none());

        let gen = r#"<s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewInternalClient>192.168.1.10</NewInternalClient><NewPortMappingDescription>rlinker tunnel udp</NewPortMappingDescription><NewEnabled>1</NewEnabled><NewLeaseDuration>604800</NewLeaseDuration><NewInternalPort>18082</NewInternalPort><NewExternalPort>18082</NewExternalPort><NewProtocol>UDP</NewProtocol></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;
        let m = parse_port_mapping_response(gen, None).expect("mapping");
        assert_eq!(m.client_ip, "192.168.1.10");
        assert_eq!(m.public_port, 18082);
        assert_eq!(m.private_port, 18082);
        assert_eq!(m.protocol, PortProto::Udp);
        assert!(m.enabled);
        assert_eq!(m.lease_duration, 604800);
        assert_eq!(m.description, "rlinker tunnel udp");
        // 缺协议字段时用提示值
        let no_proto = "<NewInternalPort>1</NewInternalPort><NewExternalPort>2</NewExternalPort>";
        assert_eq!(
            parse_port_mapping_response(no_proto, Some(PortProto::Tcp))
                .unwrap()
                .protocol,
            PortProto::Tcp
        );
        assert!(parse_port_mapping_response(fault, None).is_none());
    }

    #[test]
    fn pmp_announce_roundtrip() {
        assert_eq!(pmp_announce_request(), [0u8, 0u8]);
        let mut resp = [0u8; 12];
        resp[0] = 0;
        resp[1] = 0;
        resp[4] = 0;
        resp[6] = 0x12;
        resp[7] = 0x34;
        resp[8..12].copy_from_slice(&[203, 0, 113, 9]);
        let a = parse_pmp_announce(&resp).expect("announce");
        assert_eq!(a.epoch, 0x1234);
        assert_eq!(a.wan_ip, Ipv4Addr::new(203, 0, 113, 9));
        assert!(parse_pmp_announce(&resp[..11]).is_none());
        resp[1] = 1;
        assert!(parse_pmp_announce(&resp).is_none());
    }

    #[test]
    fn pmp_map_request_and_response() {
        let req = pmp_map_request(PortProto::Tcp, 18082, 18083, 3600);
        assert_eq!(&req[..4], &[0, 2, 0, 0]);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 18082);
        assert_eq!(u16::from_be_bytes([req[6], req[7]]), 18083);
        assert_eq!(
            u32::from_be_bytes([req[8], req[9], req[10], req[11]]),
            3600
        );
        let udp = pmp_map_request(PortProto::Udp, 1, 1, 0);
        assert_eq!(udp[1], 1);

        let mut resp = [0u8; 16];
        resp[1] = 2;
        resp[2] = 0;
        resp[3] = 0;
        resp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        resp[8..10].copy_from_slice(&18082u16.to_be_bytes());
        resp[10..12].copy_from_slice(&18090u16.to_be_bytes());
        resp[12..16].copy_from_slice(&3600u32.to_be_bytes());
        let r = parse_pmp_map_response(&resp).expect("map resp");
        assert_eq!(r.op, 2);
        assert_eq!(r.code, 0);
        assert_eq!(r.internal_port, 18082);
        assert_eq!(r.external_port, 18090);
        assert_eq!(r.lifetime, 3600);
        // 非 0 结果码（不支持等）照样解析，由调用方判断 code
        resp[3] = 2;
        assert_eq!(parse_pmp_map_response(&resp).unwrap().code, 2);
        assert!(parse_pmp_map_response(&resp[..15]).is_none());
        resp[1] = 9;
        assert!(parse_pmp_map_response(&resp).is_none());
    }
}
