//! 端口转发报头的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-forward-vectors`（直接编译 `linker.forward\ForwardReadPacket.cs`
//! / `ForwardWritePacket.cs` / `ForwardFlags.cs` + `linker.libs\extends\NumberExtends.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-forward.ps1` 对比）。

use rlinker_core::forward::{
    payload_data, ForwardHeader, FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_PSH_ACK, FLAG_RST, FLAG_RST_ACK,
    FLAG_SYN, FLAG_SYN_ACK, FLAG_URG, HEADER_LEN, PROTOCOL_TCP, PROTOCOL_UDP,
};

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
fn emit_case(
    name: &str,
    flag: u8,
    proto: u8,
    buf: u8,
    port: u16,
    src_addr: u32,
    src_port: u16,
    dst_addr: u32,
    dst_port: u16,
    data: &[u8],
) {
    let h = ForwardHeader {
        flag,
        protocol: proto,
        buffer_size: buf,
        port,
        src_addr,
        src_port,
        dst_addr,
        dst_port,
    };
    // 报文 = [17 字节头][data]（= C# `ForwardReadPacket.Memory` 去掉 4 字节前缀）
    let body = h.encode(data);
    // C# `ForwardReadPacket.Length` 写的 4 字节前缀：`u16(总长-2)` + `0` + `0`
    let total = 4 + body.len();
    let len = (total - 2) as u16;
    let prefix = [len as u8, (len >> 8) as u8, 0u8, 0u8];
    emit(&format!("forward.hdr.{name}.prefix"), &hex(&prefix));
    emit(&format!("forward.hdr.{name}"), &hex(&body));

    let parsed = ForwardHeader::parse(&body).unwrap();
    emit(&format!("forward.write.{name}.flag"), &parsed.flag.to_string());
    emit(&format!("forward.write.{name}.protocol"), &parsed.protocol.to_string());
    emit(&format!("forward.write.{name}.buffer_size"), &parsed.buffer_size.to_string());
    emit(&format!("forward.write.{name}.port"), &parsed.port.to_string());
    emit(&format!("forward.write.{name}.src_addr"), &parsed.src_addr.to_string());
    emit(&format!("forward.write.{name}.src_port"), &parsed.src_port.to_string());
    emit(&format!("forward.write.{name}.dst_addr"), &parsed.dst_addr.to_string());
    emit(&format!("forward.write.{name}.dst_port"), &parsed.dst_port.to_string());
    emit(
        &format!("forward.write.{name}.data"),
        &hex(payload_data(&body).unwrap()),
    );
}

fn main() {
    // C# `ForwardReadPacket.HeaderLength` = 17 + 4（含 TunnelPacket 的 2 字节长度前缀 + flag + rsv）
    emit("forward.header_length.read", &(HEADER_LEN + 4).to_string());

    emit("forward.flag.fin", &FLAG_FIN.to_string());
    emit("forward.flag.syn", &FLAG_SYN.to_string());
    emit("forward.flag.rst", &FLAG_RST.to_string());
    emit("forward.flag.psh", &FLAG_PSH.to_string());
    emit("forward.flag.ack", &FLAG_ACK.to_string());
    emit("forward.flag.urg", &FLAG_URG.to_string());
    emit("forward.flag.syn_ack", &FLAG_SYN_ACK.to_string());
    emit("forward.flag.psh_ack", &FLAG_PSH_ACK.to_string());
    emit("forward.flag.rst_ack", &FLAG_RST_ACK.to_string());
    emit("forward.protocol.tcp", &PROTOCOL_TCP.to_string());
    emit("forward.protocol.udp", &PROTOCOL_UDP.to_string());

    let lo: u32 = 0x7F00_0001; // 127.0.0.1（NetworkHelper.ToValue：大端读四字节）
    let lan: u32 = 0xC0A8_010A; // 192.168.1.10

    emit_case(
        "tcp_syn",
        FLAG_SYN,
        PROTOCOL_TCP,
        3,
        19001,
        0,
        0,
        lo,
        19000,
        b"ping-syn",
    );
    emit_case(
        "tcp_syn_empty",
        FLAG_SYN,
        PROTOCOL_TCP,
        3,
        19001,
        0,
        0,
        lo,
        19000,
        b"",
    );
    emit_case(
        "tcp_syn_ack",
        FLAG_SYN_ACK,
        PROTOCOL_TCP,
        3,
        19001,
        lo,
        50000,
        lo,
        19000,
        b"",
    );
    emit_case(
        "tcp_psh",
        FLAG_PSH,
        PROTOCOL_TCP,
        3,
        19001,
        lo,
        50000,
        lo,
        19000,
        b"hello-psh",
    );
    emit_case(
        "tcp_psh_ack",
        FLAG_PSH_ACK,
        PROTOCOL_TCP,
        3,
        19001,
        lo,
        50000,
        lan,
        8080,
        b"reply",
    );
    emit_case(
        "tcp_window0",
        FLAG_PSH_ACK,
        PROTOCOL_TCP,
        0,
        19001,
        lo,
        50000,
        lo,
        19000,
        b"",
    );
    emit_case("tcp_rst", FLAG_RST, PROTOCOL_TCP, 3, 19001, 0, 0, lo, 19000, b"");
    emit_case(
        "tcp_rst_ack",
        FLAG_RST_ACK,
        PROTOCOL_TCP,
        3,
        19001,
        lo,
        50000,
        lo,
        19000,
        b"",
    );
    emit_case(
        "udp_psh",
        FLAG_PSH,
        PROTOCOL_UDP,
        3,
        0,
        lo,
        40000,
        lo,
        19000,
        b"udp-payload",
    );
}
