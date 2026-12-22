//! 对齐向量输出：固定输入 → 固定输出（`key=hex` 行）。
//!
//! Zig 侧对应 `zig/src/vectors.zig`（`zig build vectors`），两边输出必须逐行逐字节一致
//! （由 `tools/align-core.ps1` 对比）。

use rlinker_core::signaling::{encode_control, encode_relay_data, ClientToServer, ServerToClient};
use rlinker_core::{beacon, crypto, mux, packet};

fn emit(key: &str, bytes: &[u8]) {
    let mut line = String::new();
    line.push_str(key);
    line.push('=');
    for b in bytes {
        line.push_str(&format!("{b:02x}"));
    }
    println!("{line}");
}

fn main() {
    // crypto
    let key = crypto::derive_key("machine-abc");
    emit("crypto.key(machine-abc)", &key);

    let gcm = crypto::SymmetricGcm::from_key(&key);
    let nonce = [7u8; crypto::NONCE_SIZE];
    let enc = gcm.encode_with_nonce(&nonce, b"hello tunnel payload");
    emit(
        "crypto.encode(machine-abc,nonce=07x12,pt=hello tunnel payload)",
        &enc,
    );

    // packet
    emit(
        "packet.frame(flag=0,rsv=0,data=hello)",
        &packet::encode_frame(packet::FLAG_DATA, 0, b"hello"),
    );
    emit(
        "packet.datagram(flag=1,rsv=0,data=abc)",
        &packet::encode_datagram(packet::FLAG_PING, 0, b"abc"),
    );

    // mux
    emit(
        "mux.open(7,127.0.0.1:19000)",
        &mux::encode_mux(7, mux::MUX_OPEN, b"127.0.0.1:19000"),
    );
    emit("mux.data(1,hello)", &mux::encode_mux(1, mux::MUX_DATA, b"hello"));
    emit("mux.close(1)", &mux::encode_mux(1, mux::MUX_CLOSE, b""));
    emit(
        "mux.ip(0,deadbeef)",
        &mux::encode_mux(0, mux::MUX_IP_PACKET, &[0xde, 0xad, 0xbe, 0xef]),
    );

    // beacon
    emit(
        "beacon.request(attempt=3,filler=16)",
        &beacon::build_request(3, 16),
    );
    emit(
        "beacon.response(203.0.113.7:45123)",
        &beacon::encode_response("203.0.113.7:45123".parse().unwrap()),
    );
    emit(
        "beacon.response([2001:db8::42]:3478)",
        &beacon::encode_response("[2001:db8::42]:3478".parse().unwrap()),
    );

    // signaling（控制 JSON 帧 + 中继数据帧）
    emit(
        "signaling.hello_ok",
        &encode_control(&ServerToClient::HelloOk),
    );
    emit(
        "signaling.hello(A)",
        &encode_control(&ClientToServer::Hello {
            machine_id: "A".to_string(),
        }),
    );
    emit(
        "signaling.relay_ready(7,B,tx1)",
        &encode_control(&ServerToClient::RelayReady {
            relay_id: 7,
            peer: "B".to_string(),
            transaction_id: "tx1".to_string(),
        }),
    );
    emit(
        "signaling.relay_data(7,deadbeef)",
        &encode_relay_data(7, &[0xde, 0xad, 0xbe, 0xef]),
    );
}
