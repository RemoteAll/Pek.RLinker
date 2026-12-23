//! SOCKS5 协议解析 / 组装（对齐 C# `linker.libs\socks5\Socks5Parser.cs` + `Socks5Enum.cs`）。
//!
//! C# 侧两个使用点：
//! - `linker.messenger.socks5\Socks5Proxy.Tunneling`（TCP 握手 / UDP 中继头解析 + 剥头）；
//! - `linker.forward\ForwardProxy.HndlePshAckUdp`（UDP 回包套 SOCKS5 UDP 头 `MakeUdpResponse`）。
//!
//! 与 C# 的已知差异（C# 缺陷，不照抄，见 `docs/协议规范.md`）：
//! - `MakeConnectResponse`：C# 把端口写到**整块 buffer 的末尾**（`Span[^2]`），返回的切片里端口恒为 0；
//!   Rust 按 RFC 1928 正确写出（端口紧跟在 BND.ADDR 后）；
//! - `MakeUdpResponse`：C# 只写头、**不拷数据**（`length` 含数据长度但 `data` 从未被复制）；Rust 拷全；
//! - `GetRemoteEndPoint` 遇到未知 ATYP 时 C# 的 `index` 留在 0（随后读端口越界成垃圾值）；Rust 返回 `None`；
//! - `ValidateCommandData` 遇到未知 ATYP 时 C# 抛 `NotImplementedException`；Rust 返回 `VALIDATE_BAD`。

/// C# `EnumProxyValidateDataResult`（`[Flags]`）。
pub const VALIDATE_EQUAL: u8 = 1;
pub const VALIDATE_TOO_SHORT: u8 = 2;
pub const VALIDATE_TOO_LONG: u8 = 4;
pub const VALIDATE_BAD: u8 = 8;

/// C# `Socks5EnumStep`。
pub const STEP_NONE: u8 = 0;
pub const STEP_REQUEST: u8 = 1;
pub const STEP_AUTH: u8 = 2;
pub const STEP_COMMAND: u8 = 3;
pub const STEP_FORWARD: u8 = 4;
pub const STEP_FORWARD_UDP: u8 = 5;

/// C# `Socks5EnumAddressType`。
pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 3;
pub const ATYP_IPV6: u8 = 4;

/// C# `Socks5EnumAuthType`。
pub const AUTH_NO_AUTH: u8 = 0x00;
pub const AUTH_GSSAPI: u8 = 0x01;
pub const AUTH_PASSWORD: u8 = 0x02;
pub const AUTH_IANA: u8 = 0x03;
pub const AUTH_UNKNOWN: u8 = 0x80;
pub const AUTH_NOT_SUPPORTED: u8 = 0xff;

/// C# `Socks5EnumAuthState`。
pub const AUTH_STATE_SUCCESS: u8 = 0x00;
pub const AUTH_STATE_UNKNOWN: u8 = 0xff;

/// C# `Socks5EnumRequestCommand`。
pub const CMD_CONNECT: u8 = 1;
pub const CMD_BIND: u8 = 2;
pub const CMD_UDP_ASSOCIATE: u8 = 3;

/// C# `Socks5EnumResponseCommand`（`REP` 字段）。
pub const REP_SUCCESS: u8 = 0;
pub const REP_SERVER_ERROR: u8 = 1;
pub const REP_NOT_ALLOWED: u8 = 2;
pub const REP_NETWORK_ERROR: u8 = 3;
pub const REP_HOST_UNREACHABLE: u8 = 4;
pub const REP_CONNECTION_REFUSED: u8 = 5;
pub const REP_TTL_EXPIRED: u8 = 6;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 7;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 8;

use std::net::{IpAddr, SocketAddr};

/// C# `Socks5Parser.GetAuthMethods`：`[VER][NMETHODS][METHODS...]` → 客户端支持的认证方式。
pub fn get_auth_methods(data: &[u8]) -> Option<Vec<u8>> {
    let n = *data.get(1)? as usize;
    Some(data.get(2..2 + n)?.to_vec())
}

/// C# `Socks5Parser.GetPasswordAuthInfo`：`[VER][ULEN][UNAME][PLEN][PASSWD]` → `(username, password)`。
pub fn get_password_auth_info(data: &[u8]) -> Option<(String, String)> {
    let ulen = *data.get(1)? as usize;
    let user = data.get(2..2 + ulen)?;
    let plen = *data.get(2 + ulen)? as usize;
    let pass = data.get(3 + ulen..3 + ulen + plen)?;
    Some((
        String::from_utf8_lossy(user).to_string(),
        String::from_utf8_lossy(pass).to_string(),
    ))
}

/// `get_remote_endpoint` 的解析结果（C# 用 `out` 参数返回 `addressType / port / index` 并返回地址切片）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Endpoint {
    /// `ATYP`：1=IPv4 / 3=域名 / 4=IPv6
    pub atyp: u8,
    /// 地址原始字节（IPv4 4 字节 / 域名 ASCII 字节 / IPv6 16 字节）
    pub addr: Vec<u8>,
    pub port: u16,
    /// C# 的 `index`：地址部分长度 + 2（端口）+ 3（`VER CMD RSV`）——即请求整体已解析的长度
    pub end: usize,
}

impl Socks5Endpoint {
    /// 域名（`atyp == ATYP_DOMAIN` 时）。
    pub fn domain(&self) -> Option<String> {
        if self.atyp == ATYP_DOMAIN {
            Some(String::from_utf8_lossy(&self.addr).to_string())
        } else {
            None
        }
    }
}

/// C# `Socks5Parser.GetRemoteEndPoint`。
///
/// 同一个函数在 C# 里被两处复用：SOCKS5 命令 `[VER CMD RSV ATYP ADDR PORT]`，以及
/// UDP 中继头 `[RSV RSV FRAG ATYP ADDR PORT DATA]`——两者都是「跳过前 3 字节后读 ATYP/ADDR/PORT」。
pub fn get_remote_endpoint(data: &[u8]) -> Option<Socks5Endpoint> {
    let memory = data.get(3..)?;
    let atyp = *memory.first()?;
    let (addr, idx) = match atyp {
        ATYP_IPV4 => (memory.get(1..5)?.to_vec(), 1 + 4),
        ATYP_DOMAIN => {
            let l = *memory.get(1)? as usize;
            (memory.get(2..2 + l)?.to_vec(), 2 + l)
        }
        ATYP_IPV6 => (memory.get(1..17)?.to_vec(), 1 + 16),
        // C# 未知 ATYP：index 留 0（随后读端口会读到垃圾）——Rust 直接拒绝
        _ => return None,
    };
    let port = u16::from_be_bytes([*memory.get(idx)?, *memory.get(idx + 1)?]);
    Some(Socks5Endpoint {
        atyp,
        addr,
        port,
        end: idx + 2 + 3,
    })
}

/// C# `Socks5Parser.GetUdpData`：`[RSV 2][FRAG 1][ATYP][ADDR][PORT][DATA...]` → `DATA`。
/// 未知 `ATYP` 时 C# 返回空数组（Rust 同样返回空切片）。
pub fn get_udp_data(data: &[u8]) -> Option<&[u8]> {
    let span = data.get(3..)?;
    let atyp = *span.first()?;
    let start = match atyp {
        ATYP_IPV4 => 1 + 4 + 2,
        ATYP_IPV6 => 1 + 16 + 2,
        ATYP_DOMAIN => 2 + (*span.get(1)? as usize) + 2,
        _ => return Some(&[]),
    };
    Some(span.get(start..).unwrap_or(&[]))
}

/// C# `Socks5Parser.ValidateRequestData`（`[VER][NMETHODS][METHODS...]`）。
pub fn validate_request_data(data: &[u8]) -> u8 {
    if data.len() < 2 || data.len() < 2 + data[1] as usize {
        return VALIDATE_TOO_SHORT;
    }
    VALIDATE_EQUAL
}

/// C# `Socks5Parser.ValidateCommandData`（`[VER][CMD][RSV][ATYP][ADDR][PORT]`，域名按长度字节算）。
pub fn validate_command_data(data: &[u8]) -> u8 {
    if data.len() < 8 {
        return VALIDATE_TOO_SHORT;
    }
    let addr_length = match data[3] {
        ATYP_IPV4 => 4 + 2,
        ATYP_DOMAIN => data[4] as usize + 1 + 2,
        ATYP_IPV6 => 16 + 2,
        // C# 此处 throw NotImplementedException
        _ => return VALIDATE_BAD,
    };
    if data.len() < 4 + addr_length {
        return VALIDATE_TOO_SHORT;
    }
    VALIDATE_EQUAL
}

/// C# `Socks5Parser.ValidateAuthPasswordData`（`[VER][ULEN][UNAME][PLEN][PASSWD]`）。
pub fn validate_auth_password_data(data: &[u8]) -> u8 {
    let Some(span) = data.get(1..) else {
        return VALIDATE_TOO_SHORT;
    };
    if span.len() <= 2 {
        return VALIDATE_TOO_SHORT;
    }
    let name_length = span[0] as usize;
    if span.len() < name_length + 1 + 1 {
        return VALIDATE_TOO_SHORT;
    }
    let password_length = span[1 + name_length] as usize;
    if span.len() < 1 + 1 + name_length + password_length {
        return VALIDATE_TOO_SHORT;
    }
    VALIDATE_EQUAL
}

/// C# `Socks5Parser.ValidateAuthData`。
pub fn validate_auth_data(data: &[u8], auth_type: u8) -> u8 {
    match auth_type {
        AUTH_NO_AUTH | AUTH_GSSAPI | AUTH_IANA => VALIDATE_EQUAL,
        AUTH_PASSWORD => validate_auth_password_data(data),
        _ => VALIDATE_BAD,
    }
}

/// C# `Socks5Parser.ValidateData`（按协议步骤选校验器；`Forward` / `ForwardUdp` 恒 `Equal`）。
pub fn validate_data(step: u8, data: &[u8]) -> u8 {
    match step {
        STEP_REQUEST => validate_request_data(data),
        STEP_COMMAND => validate_command_data(data),
        STEP_AUTH => validate_auth_data(data, AUTH_PASSWORD),
        _ => VALIDATE_EQUAL,
    }
}

/// 命令回复 `[VER=5][REP][RSV=0][ATYP][BND.ADDR][BND.PORT:u16 BE]`（IPv4 → 10 字节，IPv6 → 22 字节）。
///
/// 对应 C# `Socks5Parser.MakeConnectResponse`；C# 把端口写到整块 buffer 末尾（`Span[^2]`），
/// 返回切片里端口恒为 0——Rust 这里按 RFC 1928 正确写（端口紧跟在地址后）。
pub fn make_connect_response(rep: u8, bind: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.push(5);
    out.push(rep);
    out.push(0);
    match bind.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&bind.port().to_be_bytes());
    out
}

/// UDP 中继回包 `[0,0,0][ATYP][DST.ADDR][DST.PORT:u16 BE][DATA...]`。
///
/// 对应 C# `Socks5Parser.MakeUdpResponse`；C# 只写头、**不拷数据**（缺陷）——Rust 拷全。
pub fn make_udp_response(dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 2 + data.len());
    out.push(0);
    out.push(0);
    out.push(0); // FRAG
    match dst.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_values_match_csharp() {
        assert_eq!(VALIDATE_EQUAL, 1);
        assert_eq!(VALIDATE_TOO_SHORT, 2);
        assert_eq!(VALIDATE_TOO_LONG, 4);
        assert_eq!(VALIDATE_BAD, 8);
        assert_eq!(ATYP_IPV4, 1);
        assert_eq!(ATYP_DOMAIN, 3);
        assert_eq!(ATYP_IPV6, 4);
        assert_eq!(CMD_CONNECT, 1);
        assert_eq!(CMD_BIND, 2);
        assert_eq!(CMD_UDP_ASSOCIATE, 3);
        assert_eq!(REP_SUCCESS, 0);
        assert_eq!(REP_NETWORK_ERROR, 3);
        assert_eq!(REP_COMMAND_NOT_SUPPORTED, 7);
        assert_eq!(REP_ADDRESS_TYPE_NOT_SUPPORTED, 8);
        assert_eq!(AUTH_NO_AUTH, 0);
        assert_eq!(AUTH_PASSWORD, 2);
        assert_eq!(STEP_REQUEST, 1);
        assert_eq!(STEP_COMMAND, 3);
        assert_eq!(STEP_FORWARD_UDP, 5);
    }

    #[test]
    fn validate_request_and_command() {
        // 问候：[5][1][0] 合法；[5][2][0] 太短
        assert_eq!(validate_request_data(&[5, 1, 0]), VALIDATE_EQUAL);
        assert_eq!(validate_request_data(&[5, 2, 0]), VALIDATE_TOO_SHORT);
        assert_eq!(validate_request_data(&[5]), VALIDATE_TOO_SHORT);
        // CONNECT 127.0.0.1:19000（0x4a38）
        let req = [5u8, 1, 0, 1, 127, 0, 0, 1, 0x4a, 0x38];
        assert_eq!(validate_command_data(&req), VALIDATE_EQUAL);
        assert_eq!(validate_command_data(&req[..9]), VALIDATE_TOO_SHORT);
        // 域名：baidu.com（9 字节）→ 至少 4 + 1 + 9 + 2
        let mut dom = vec![5u8, 1, 0, 3, 9];
        dom.extend_from_slice(b"baidu.com");
        dom.extend_from_slice(&[0x00, 0x50]);
        assert_eq!(validate_command_data(&dom), VALIDATE_EQUAL);
        assert_eq!(validate_command_data(&dom[..dom.len() - 1]), VALIDATE_TOO_SHORT);
        // 未知 ATYP → BAD（C# 抛异常）
        assert_eq!(validate_command_data(&[5, 1, 0, 9, 0, 0, 0, 0]), VALIDATE_BAD);
    }

    #[test]
    fn parse_endpoint_and_udp_data() {
        let req = [5u8, 1, 0, 1, 127, 0, 0, 1, 0x4a, 0x38];
        let ep = get_remote_endpoint(&req).unwrap();
        assert_eq!(ep.atyp, ATYP_IPV4);
        assert_eq!(ep.addr, vec![127, 0, 0, 1]);
        assert_eq!(ep.port, 19000);
        assert_eq!(ep.end, 10);
        // 域名
        let mut dom = vec![5u8, 1, 0, 3, 9];
        dom.extend_from_slice(b"baidu.com");
        dom.extend_from_slice(&[0x00, 0x50]);
        let ep = get_remote_endpoint(&dom).unwrap();
        assert_eq!(ep.domain().unwrap(), "baidu.com");
        assert_eq!(ep.port, 80);
        assert_eq!(ep.end, dom.len());
        // UDP 中继头：零三字节 + ATYP/ADDR/PORT + DATA
        let mut udp = vec![0u8, 0, 0, 1, 192, 168, 1, 10, 0x1f, 0x90];
        udp.extend_from_slice(b"hello");
        let ep = get_remote_endpoint(&udp).unwrap();
        assert_eq!(ep.addr, vec![192, 168, 1, 10]);
        assert_eq!(ep.port, 8080);
        assert_eq!(get_udp_data(&udp).unwrap(), b"hello");
        // 未知 ATYP → None（C# index 留 0）；get_udp_data → 空
        assert!(get_remote_endpoint(&[5, 1, 0, 9, 0, 0, 0, 0]).is_none());
        assert_eq!(get_udp_data(&[0, 0, 0, 9, 1, 2]).unwrap(), b"");
    }

    #[test]
    fn auth_helpers_and_responses() {
        assert_eq!(get_auth_methods(&[5, 2, 0, 2]).unwrap(), vec![0, 2]);
        let auth = [1u8, 4, b'u', b's', b'e', b'r', 3, b'p', b'w', b'd'];
        assert_eq!(
            get_password_auth_info(&auth).unwrap(),
            ("user".to_string(), "pwd".to_string())
        );
        assert_eq!(validate_auth_password_data(&auth), VALIDATE_EQUAL);
        assert_eq!(validate_auth_password_data(&auth[..5]), VALIDATE_TOO_SHORT);
        // connect 回复：0.0.0.0:0 → 10 字节（与 C# 返回值一致：端口本来就 0）
        let r = make_connect_response(REP_SUCCESS, "0.0.0.0:0".parse().unwrap());
        assert_eq!(r, vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        // 带端口的绑定回复：端口按 RFC 1928 大端写在地址后（C# 此处会丢端口）
        let r = make_connect_response(REP_SUCCESS, "0.0.0.0:11080".parse().unwrap());
        assert_eq!(r, vec![5, 0, 0, 1, 0, 0, 0, 0, 0x2b, 0x48]);
        assert_eq!(r.len(), 10);
        let r6 = make_connect_response(REP_ADDRESS_TYPE_NOT_SUPPORTED, "[::]:0".parse().unwrap());
        assert_eq!(r6.len(), 22);
        assert_eq!(r6[1], REP_ADDRESS_TYPE_NOT_SUPPORTED);
        // UDP 回包：头 + 数据（C# 只写头不拷数据）
        let u = make_udp_response("127.0.0.1:19000".parse().unwrap(), b"udp");
        assert_eq!(u, vec![0, 0, 0, 1, 127, 0, 0, 1, 0x4a, 0x38, b'u', b'd', b'p']);
    }
}
