//! 信标协议（WAN 端口探测，对齐 linker `TunnelWanPortProtocolLinker` + 服务端 `TunnelServerWanResolver`）。
//!
//! 客户端向信标服务发探测包，服务端把它**观测到的源地址**编码回传。
//! 编解码字节精确对齐 linker（含 family 值使用 `AddressFamily` 数值：IPv4=2、IPv6=23）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// System.Net.Sockets.AddressFamily.InterNetwork
const FAMILY_INTERNET: u8 = 2;
/// System.Net.Sockets.AddressFamily.InterNetworkV6
const FAMILY_INTERNET_V6: u8 = 23;

/// 客户端请求：`[0x00][attempt:u8][填充...]`（服务端忽略载荷内容）。
pub fn build_request(attempt: u8, filler_len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + filler_len);
    v.push(0);
    v.push(attempt);
    v.extend(std::iter::repeat(0x5Au8).take(filler_len));
    v
}

/// 服务端响应：把观测到的源端点编码为 `[family][ip][port LE]`，对这段字节逐字节 `^0xFF`，
/// 再追加随机尾部（客户端忽略）。
pub fn encode_response(remote: SocketAddr) -> Vec<u8> {
    let mut buf: Vec<u8> = Vec::with_capacity(24);
    match remote.ip() {
        IpAddr::V4(v4) => {
            buf.push(FAMILY_INTERNET);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                buf.push(FAMILY_INTERNET);
                buf.extend_from_slice(&v4.octets());
            } else {
                buf.push(FAMILY_INTERNET_V6);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
    buf.extend_from_slice(&remote.port().to_le_bytes());
    // 只对 family+ip+port 异或；尾部是随机填充，不参与异或
    for b in buf.iter_mut() {
        *b ^= 0xFF;
    }
    // 随机尾部（防网关改写；客户端忽略）
    buf.extend(std::iter::repeat(0x3Cu8).take(16));
    buf
}

/// 客户端解析服务端响应：对整包逐字节 `^0xFF`，读 `[family][ip][port LE]`。
pub fn decode_response(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 3 {
        return None;
    }
    let data: Vec<u8> = buf.iter().map(|b| b ^ 0xFF).collect();
    let family = data[0];
    let iplen = match family {
        FAMILY_INTERNET => 4,
        FAMILY_INTERNET_V6 => 16,
        _ => return None,
    };
    if data.len() < 1 + iplen + 2 {
        return None;
    }
    let ip = if iplen == 4 {
        IpAddr::V4(Ipv4Addr::new(data[1], data[2], data[3], data[4]))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&data[1..17]);
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    let port = u16::from_le_bytes([data[1 + iplen], data[2 + iplen]]);
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_roundtrip() {
        let ep: SocketAddr = "203.0.113.7:45123".parse().unwrap();
        let resp = encode_response(ep);
        assert_eq!(decode_response(&resp), Some(ep));
    }

    #[test]
    fn v6_roundtrip() {
        let ep: SocketAddr = "[2001:db8::42]:3478".parse().unwrap();
        let resp = encode_response(ep);
        assert_eq!(decode_response(&resp), Some(ep));
    }

    #[test]
    fn request_shape() {
        let req = build_request(3, 8);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 3);
        assert_eq!(req.len(), 10);
    }
}
