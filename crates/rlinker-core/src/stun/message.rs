//! STUN 编解码（RFC 5389 / 5780，对齐 linker `StunMessageCodec`）。
//! 纯字节运算，无 I/O。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
pub const BINDING_ERROR_RESPONSE: u16 = 0x0111;

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const HEADER_SIZE: usize = 20;
pub const TRANSACTION_ID_LENGTH: usize = 12;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000A;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_RESPONSE_PORT: u16 = 0x0027;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_ALTERNATE_SERVER: u16 = 0x8023;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;

const ADDRESS_FAMILY_IPV4: u8 = 0x01;
const ADDRESS_FAMILY_IPV6: u8 = 0x02;

const SOFTWARE: &str = "linker.stun";

/// CHANGE-REQUEST 位（RFC 5780，值写在 4 字节属性里）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeRequest {
    None,
    ChangeIp,
    ChangePort,
    ChangeIpAndPort,
}

impl ChangeRequest {
    pub fn value(self) -> u32 {
        match self {
            ChangeRequest::None => 0,
            ChangeRequest::ChangeIp => 0x04,
            ChangeRequest::ChangePort => 0x02,
            ChangeRequest::ChangeIpAndPort => 0x06,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunError {
    pub code: u16,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct StunMessage {
    pub message_type: u16,
    pub transaction_id: [u8; TRANSACTION_ID_LENGTH],
    pub xor_mapped: Option<SocketAddr>,
    pub mapped: Option<SocketAddr>,
    pub other_address: Option<SocketAddr>,
    pub response_origin: Option<SocketAddr>,
    pub alternate_server: Option<SocketAddr>,
    pub error: Option<StunError>,
}

fn pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn write_header(dst: &mut Vec<u8>, msg_type: u16, tid: &[u8; TRANSACTION_ID_LENGTH]) {
    dst.extend_from_slice(&msg_type.to_be_bytes());
    dst.extend_from_slice(&0u16.to_be_bytes()); // 长度占位
    dst.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    dst.extend_from_slice(tid);
}

fn write_message_length(dst: &mut Vec<u8>) {
    let len = (dst.len() - HEADER_SIZE) as u16;
    dst[2..4].copy_from_slice(&len.to_be_bytes());
}

fn write_attribute(dst: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    dst.extend_from_slice(&attr_type.to_be_bytes());
    dst.extend_from_slice(&(value.len() as u16).to_be_bytes());
    dst.extend_from_slice(value);
    let pad = pad4(value.len());
    dst.extend(std::iter::repeat(0u8).take(pad));
}

fn write_address_attribute(
    dst: &mut Vec<u8>,
    attr_type: u16,
    addr: SocketAddr,
    tid: &[u8; TRANSACTION_ID_LENGTH],
    xor: bool,
) {
    let mut value = Vec::with_capacity(20);
    value.push(0); // 保留
    let port = if xor {
        addr.port() ^ ((MAGIC_COOKIE >> 16) as u16)
    } else {
        addr.port()
    };
    match addr.ip() {
        IpAddr::V4(v4) => {
            value.push(ADDRESS_FAMILY_IPV4);
            value.extend_from_slice(&port.to_be_bytes());
            let mut raw = u32::from(v4);
            if xor {
                raw ^= MAGIC_COOKIE;
            }
            value.extend_from_slice(&raw.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            value.push(ADDRESS_FAMILY_IPV6);
            value.extend_from_slice(&port.to_be_bytes());
            let mut octets = v6.octets();
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(tid);
                for i in 0..16 {
                    octets[i] ^= mask[i];
                }
            }
            value.extend_from_slice(&octets);
        }
    }
    write_attribute(dst, attr_type, &value);
}

/// 构造 Binding 请求。
pub fn write_binding_request(
    tid: &[u8; TRANSACTION_ID_LENGTH],
    change: ChangeRequest,
    software: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    write_header(&mut out, BINDING_REQUEST, tid);
    if change != ChangeRequest::None {
        write_attribute(&mut out, ATTR_CHANGE_REQUEST, &change.value().to_be_bytes());
    }
    let sw = software.unwrap_or(SOFTWARE);
    if !sw.is_empty() {
        write_attribute(&mut out, ATTR_SOFTWARE, sw.as_bytes());
    }
    write_message_length(&mut out);
    out
}

/// 构造 Binding 成功响应。
#[allow(clippy::too_many_arguments)]
pub fn write_binding_success_response(
    tid: &[u8; TRANSACTION_ID_LENGTH],
    xor_mapped: SocketAddr,
    mapped: Option<SocketAddr>,
    response_origin: Option<SocketAddr>,
    other_address: Option<SocketAddr>,
    software: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    write_header(&mut out, BINDING_SUCCESS_RESPONSE, tid);
    write_address_attribute(&mut out, ATTR_XOR_MAPPED_ADDRESS, xor_mapped, tid, true);
    if let Some(a) = mapped {
        write_address_attribute(&mut out, ATTR_MAPPED_ADDRESS, a, tid, false);
    }
    if let Some(a) = response_origin {
        write_address_attribute(&mut out, ATTR_RESPONSE_ORIGIN, a, tid, false);
    }
    if let Some(a) = other_address {
        write_address_attribute(&mut out, ATTR_OTHER_ADDRESS, a, tid, false);
    }
    let sw = software.unwrap_or(SOFTWARE);
    if !sw.is_empty() {
        write_attribute(&mut out, ATTR_SOFTWARE, sw.as_bytes());
    }
    write_message_length(&mut out);
    out
}

/// 构造 Binding 错误响应。
pub fn write_binding_error_response(
    tid: &[u8; TRANSACTION_ID_LENGTH],
    error_code: u16,
    reason: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    write_header(&mut out, BINDING_ERROR_RESPONSE, tid);
    let mut value = Vec::with_capacity(4 + reason.len());
    value.extend_from_slice(&[0, 0]);
    value.push((error_code / 100) as u8);
    value.push((error_code % 100) as u8);
    value.extend_from_slice(reason.as_bytes());
    write_attribute(&mut out, ATTR_ERROR_CODE, &value);
    write_message_length(&mut out);
    out
}

fn parse_address(value: &[u8], tid: &[u8; TRANSACTION_ID_LENGTH], xor: bool) -> Option<SocketAddr> {
    if value.len() < 4 || value[0] != 0 {
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    match family {
        ADDRESS_FAMILY_IPV4 => {
            if value.len() < 8 {
                return None;
            }
            let mut raw = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            if xor {
                raw ^= MAGIC_COOKIE;
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw)), port))
        }
        ADDRESS_FAMILY_IPV6 => {
            if value.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(tid);
                for i in 0..16 {
                    octets[i] ^= mask[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn parse_error(value: &[u8]) -> Option<StunError> {
    if value.len() < 4 {
        return None;
    }
    let class = (value[2] & 0x07) as u16;
    let number = value[3] as u16;
    let code = class * 100 + number;
    let reason = String::from_utf8_lossy(&value[4..]).trim_end_matches('\0').to_string();
    Some(StunError { code, reason })
}

/// 解析 STUN 报文。
pub fn parse(packet: &[u8]) -> Result<StunMessage, &'static str> {
    if packet.len() < HEADER_SIZE {
        return Err("packet shorter than header");
    }
    if packet[0] & 0xC0 != 0 {
        return Err("two most significant bits must be zero");
    }
    let message_type = u16::from_be_bytes([packet[0], packet[1]]);
    let message_length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if message_length % 4 != 0 {
        return Err("message length must be a multiple of four");
    }
    let total_length = HEADER_SIZE + message_length;
    if packet.len() < total_length {
        return Err("packet shorter than length field");
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE {
        return Err("unsupported magic cookie");
    }
    let mut transaction_id = [0u8; TRANSACTION_ID_LENGTH];
    transaction_id.copy_from_slice(&packet[8..20]);

    let mut msg = StunMessage {
        message_type,
        transaction_id,
        xor_mapped: None,
        mapped: None,
        other_address: None,
        response_origin: None,
        alternate_server: None,
        error: None,
    };

    let mut offset = HEADER_SIZE;
    while offset < total_length {
        if total_length - offset < 4 {
            return Err("attribute header truncated");
        }
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > total_length {
            return Err("attribute value truncated");
        }
        let value = &packet[offset..offset + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(ep) = parse_address(value, &transaction_id, true) {
                    msg.xor_mapped = Some(ep);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Some(ep) = parse_address(value, &transaction_id, false) {
                    msg.mapped = Some(ep);
                }
            }
            ATTR_OTHER_ADDRESS => {
                if let Some(ep) = parse_address(value, &transaction_id, false) {
                    msg.other_address = Some(ep);
                }
            }
            ATTR_RESPONSE_ORIGIN => {
                if let Some(ep) = parse_address(value, &transaction_id, false) {
                    msg.response_origin = Some(ep);
                }
            }
            ATTR_ALTERNATE_SERVER => {
                if let Some(ep) = parse_address(value, &transaction_id, false) {
                    msg.alternate_server = Some(ep);
                }
            }
            ATTR_ERROR_CODE => {
                msg.error = parse_error(value);
            }
            _ => {}
        }
        offset += attr_len + pad4(attr_len);
    }
    Ok(msg)
}

/// 轻量解析：只取映射端点（优先 XOR-MAPPED-ADDRESS，其次 MAPPED-ADDRESS），
/// 并校验 transaction id 与消息类型为 Binding 成功响应。
pub fn try_read_mapped_endpoint(
    packet: &[u8],
    tid: &[u8; TRANSACTION_ID_LENGTH],
) -> Option<SocketAddr> {
    if packet.len() < HEADER_SIZE {
        return None;
    }
    let message_type = u16::from_be_bytes([packet[0], packet[1]]);
    if message_type != BINDING_SUCCESS_RESPONSE {
        return None;
    }
    let message_length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if packet.len() < HEADER_SIZE + message_length {
        return None;
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != MAGIC_COOKIE || &packet[8..20] != tid {
        return None;
    }
    let end = HEADER_SIZE + message_length;
    let mut offset = HEADER_SIZE;
    let mut mapped = None;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            return None;
        }
        let value = &packet[offset..offset + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS {
            if let Some(ep) = parse_address(value, tid, true) {
                return Some(ep);
            }
        }
        if attr_type == ATTR_MAPPED_ADDRESS {
            if let Some(ep) = parse_address(value, tid, false) {
                mapped = Some(ep);
            }
        }
        offset += attr_len + pad4(attr_len);
    }
    mapped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_parse_roundtrip() {
        let tid = [9u8; TRANSACTION_ID_LENGTH];
        let req = write_binding_request(&tid, ChangeRequest::ChangePort, None);
        assert_eq!(req.len() >= HEADER_SIZE, true);
        let msg = parse(&req).unwrap();
        assert_eq!(msg.message_type, BINDING_REQUEST);
        assert_eq!(msg.transaction_id, tid);
    }

    #[test]
    fn success_response_xor_address_v4() {
        let tid = [1u8; TRANSACTION_ID_LENGTH];
        let mapped: SocketAddr = "203.0.113.5:40000".parse().unwrap();
        let resp = write_binding_success_response(&tid, mapped, None, None, None, None);
        let msg = parse(&resp).unwrap();
        assert_eq!(msg.message_type, BINDING_SUCCESS_RESPONSE);
        assert_eq!(msg.xor_mapped, Some(mapped));
        assert_eq!(try_read_mapped_endpoint(&resp, &tid), Some(mapped));
        // 错误 tid 不匹配
        assert_eq!(try_read_mapped_endpoint(&resp, &[2u8; 12]), None);
    }

    #[test]
    fn success_response_xor_address_v6() {
        let tid = [3u8; TRANSACTION_ID_LENGTH];
        let mapped: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        let resp = write_binding_success_response(&tid, mapped, None, None, None, None);
        let msg = parse(&resp).unwrap();
        assert_eq!(msg.xor_mapped, Some(mapped));
    }

    #[test]
    fn other_address_roundtrip() {
        let tid = [5u8; TRANSACTION_ID_LENGTH];
        let mapped: SocketAddr = "1.2.3.4:5000".parse().unwrap();
        let other: SocketAddr = "5.6.7.8:3478".parse().unwrap();
        let resp = write_binding_success_response(&tid, mapped, None, None, Some(other), None);
        let msg = parse(&resp).unwrap();
        assert_eq!(msg.other_address, Some(other));
    }
}
