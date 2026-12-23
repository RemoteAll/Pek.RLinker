//! SOCKS5 协议解析 / 组装的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-socks5-vectors`（直接编译 `linker.libs\socks5\Socks5Parser.cs`
//! / `Socks5Enum.cs` + `linker.libs\extends\StringExtends.cs` / `NumberExtends.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-socks5.ps1` 对比）。

use rlinker_core::socks5::*;

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// C# `EnumProxyValidateDataResult` 的 `ToString()`。
fn validate_name(v: u8) -> &'static str {
    match v {
        VALIDATE_EQUAL => "Equal",
        VALIDATE_TOO_SHORT => "TooShort",
        VALIDATE_TOO_LONG => "TooLong",
        VALIDATE_BAD => "Bad",
        _ => "Unknown",
    }
}

fn main() {
    let greet: Vec<u8> = vec![5, 1, 0];
    emit("socks5.validate.request.valid", validate_name(validate_request_data(&greet)));
    emit(
        "socks5.validate.request.too_short1",
        validate_name(validate_request_data(&[5, 2, 0])),
    );
    emit(
        "socks5.validate.request.too_short2",
        validate_name(validate_request_data(&[5])),
    );

    let cmd_ipv4: Vec<u8> = vec![5, 1, 0, 1, 127, 0, 0, 1, 0x4a, 0x38];
    emit(
        "socks5.validate.command.valid",
        validate_name(validate_command_data(&cmd_ipv4)),
    );
    emit(
        "socks5.validate.command.too_short",
        validate_name(validate_command_data(&cmd_ipv4[..9])),
    );

    let dom = b"baidu.com";
    let mut cmd_domain: Vec<u8> = vec![5, 1, 0, 3, dom.len() as u8];
    cmd_domain.extend_from_slice(dom);
    cmd_domain.extend_from_slice(&[0x00, 0x50]);
    emit(
        "socks5.validate.command.domain_valid",
        validate_name(validate_command_data(&cmd_domain)),
    );
    emit(
        "socks5.validate.command.domain_too_short",
        validate_name(validate_command_data(&cmd_domain[..cmd_domain.len() - 1])),
    );

    let auth: Vec<u8> = vec![1, 4, b'u', b's', b'e', b'r', 3, b'p', b'w', b'd'];
    emit(
        "socks5.validate.auth.password_valid",
        validate_name(validate_auth_data(&auth, AUTH_PASSWORD)),
    );
    emit(
        "socks5.validate.auth.password_too_short",
        validate_name(validate_auth_data(&auth[..5], AUTH_PASSWORD)),
    );
    emit(
        "socks5.validate.auth.no_auth",
        validate_name(validate_auth_data(&[5, 1, 0], AUTH_NO_AUTH)),
    );

    emit(
        "socks5.validate.data.step_request",
        validate_name(validate_data(STEP_REQUEST, &greet)),
    );
    emit(
        "socks5.validate.data.step_command",
        validate_name(validate_data(STEP_COMMAND, &cmd_ipv4)),
    );
    emit(
        "socks5.validate.data.step_auth",
        validate_name(validate_data(STEP_AUTH, &auth)),
    );
    emit(
        "socks5.validate.data.step_forward",
        validate_name(validate_data(STEP_FORWARD, &[1])),
    );
    emit(
        "socks5.validate.data.step_forward_udp",
        validate_name(validate_data(STEP_FORWARD_UDP, &[1])),
    );

    // ---- 认证辅助 ----
    emit(
        "socks5.auth_methods",
        &hex(&get_auth_methods(&[5, 2, 0, 2]).unwrap()),
    );
    let (user, pass) = get_password_auth_info(&auth).unwrap();
    emit("socks5.password_auth", &format!("{user}|{pass}"));

    // ---- 远端地址解析（命令 / UDP 中继头复用同一函数） ----
    {
        let ep = get_remote_endpoint(&cmd_ipv4).unwrap();
        emit("socks5.endpoint.ipv4.atyp", &ep.atyp.to_string());
        emit("socks5.endpoint.ipv4.addr", &hex(&ep.addr));
        emit("socks5.endpoint.ipv4.port", &ep.port.to_string());
        emit("socks5.endpoint.ipv4.index", &ep.end.to_string());
    }
    {
        let ep = get_remote_endpoint(&cmd_domain).unwrap();
        emit("socks5.endpoint.domain.atyp", &ep.atyp.to_string());
        emit("socks5.endpoint.domain.addr", &hex(&ep.addr));
        emit("socks5.endpoint.domain.port", &ep.port.to_string());
        emit("socks5.endpoint.domain.index", &ep.end.to_string());
    }
    let mut udp_datagram: Vec<u8> = vec![0, 0, 0, 1, 192, 168, 1, 10, 0x1f, 0x90];
    udp_datagram.extend_from_slice(b"hello");
    {
        let ep = get_remote_endpoint(&udp_datagram).unwrap();
        emit("socks5.endpoint.udp.atyp", &ep.atyp.to_string());
        emit("socks5.endpoint.udp.addr", &hex(&ep.addr));
        emit("socks5.endpoint.udp.port", &ep.port.to_string());
        emit("socks5.endpoint.udp.index", &ep.end.to_string());
        emit("socks5.udp_data", &hex(get_udp_data(&udp_datagram).unwrap()));
    }

    // ---- CONNECT 回复（只取 0.0.0.0:0 这种两边一致的输入；C# 端口写错位置，见模块注释） ----
    {
        let resp = make_connect_response(REP_SUCCESS, "0.0.0.0:0".parse().unwrap());
        emit("socks5.make_connect_response.ipv4_any0", &hex(&resp));
        emit(
            "socks5.make_connect_response.ipv4_any0.len",
            &resp.len().to_string(),
        );
    }
}
