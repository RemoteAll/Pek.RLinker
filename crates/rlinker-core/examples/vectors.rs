//! 对齐向量输出：固定输入 → 固定输出（`key=hex` 行）。
//!
//! Zig 侧对应 `zig/src/vectors.zig`（`zig build vectors`），两边输出必须逐行逐字节一致
//! （由 `tools/align-core.ps1` 对比）。

use rlinker_core::signaling::{encode_control, encode_relay_data, ClientToServer, ServerToClient};
use rlinker_core::stun::{self, ChangeRequest, FilteringBehavior, MappingBehavior};
use rlinker_core::{beacon, crypto, mux, packet, vnet};

fn emit(key: &str, bytes: &[u8]) {
    let mut line = String::new();
    line.push_str(key);
    line.push('=');
    for b in bytes {
        line.push_str(&format!("{b:02x}"));
    }
    println!("{line}");
}

fn emit_text(key: &str, value: &str) {
    println!("{key}={value}");
}

fn fmt_opt(a: Option<std::net::SocketAddr>) -> String {
    match a {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    }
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

    // stun
    let tid9 = [9u8; 12];
    emit(
        "stun.request(tid=09x12,change=port)",
        &stun::write_binding_request(&tid9, ChangeRequest::ChangePort, None),
    );
    let tid1 = [1u8; 12];
    let xor: std::net::SocketAddr = "203.0.113.5:40000".parse().unwrap();
    emit(
        "stun.success_v4(tid=01x12,xor=203.0.113.5:40000)",
        &stun::write_binding_success_response(&tid1, xor, None, None, None, None),
    );
    let tid2 = [2u8; 12];
    emit(
        "stun.error(tid=02x12,code=400,reason=Bad Request)",
        &stun::write_binding_error_response(&tid2, 400, "Bad Request"),
    );
    let mapped: std::net::SocketAddr = "198.51.100.9:3478".parse().unwrap();
    let origin: std::net::SocketAddr = "10.0.0.1:3478".parse().unwrap();
    let other: std::net::SocketAddr = "10.0.0.2:5000".parse().unwrap();
    let full = stun::write_binding_success_response(
        &tid1,
        xor,
        Some(mapped),
        Some(origin),
        Some(other),
        None,
    );
    emit(
        "stun.success_full(tid=01x12,xor=203.0.113.5:40000,mapped=198.51.100.9:3478,origin=10.0.0.1:3478,other=10.0.0.2:5000)",
        &full,
    );
    let parsed = stun::parse(&full).expect("stun parse");
    emit_text(
        "stun.parse.success_full",
        &format!(
            "type={} xor={} mapped={} origin={} other={}",
            parsed.message_type,
            fmt_opt(parsed.xor_mapped),
            fmt_opt(parsed.mapped),
            fmt_opt(parsed.response_origin),
            fmt_opt(parsed.other_address)
        ),
    );
    let err_resp = stun::write_binding_error_response(&tid2, 400, "Bad Request");
    let perr = stun::parse(&err_resp).expect("stun parse err");
    emit_text(
        "stun.parse.error",
        &format!(
            "type={} code={} reason={}",
            perr.message_type,
            perr.error.as_ref().map(|e| e.code).unwrap_or(0),
            perr.error.as_ref().map(|e| e.reason.as_str()).unwrap_or("")
        ),
    );
    emit_text(
        "stun.try_read_mapped",
        &fmt_opt(stun::try_read_mapped_endpoint(&full, &tid1)),
    );

    // nat
    emit_text(
        "nat.estimate(ei,ei)",
        &format!(
            "{}",
            stun::estimate_p2p(false, MappingBehavior::EndpointIndependent, FilteringBehavior::EndpointIndependent)
                .map(|e| e.score)
                .unwrap_or(0)
        ),
    );
    emit_text(
        "nat.estimate(ad,aapd)",
        &format!(
            "{}",
            stun::estimate_p2p(false, MappingBehavior::AddressDependent, FilteringBehavior::AddressAndPortDependent)
                .map(|e| e.score)
                .unwrap_or(0)
        ),
    );

    // vnet
    let src = std::net::Ipv4Addr::new(10, 0, 0, 1);
    let dst = std::net::Ipv4Addr::new(10, 0, 0, 2);
    emit(
        "vnet.build_ipv4(10.0.0.1->10.0.0.2,hello-vnet)",
        &vnet::build_ipv4(src, dst, b"hello-vnet"),
    );
    let pkt = vnet::build_ipv4_proto(src, dst, 1, &[0xde, 0xad, 0xbe, 0xef]);
    emit(
        "vnet.build_ipv4_proto(10.0.0.1->10.0.0.2,proto=1,deadbeef)",
        &pkt,
    );
    let mut dec = pkt.clone();
    let ok = vnet::decrement_ttl(&mut dec);
    emit(
        "vnet.decrement_ttl(64)",
        if ok { &dec[..] } else { &[] },
    );
    emit_text(
        "vnet.parse(build_ipv4_proto)",
        &format!(
            "src={} dst={} proto={} ttl={} payload={}",
            vnet::ipv4_src(&pkt).map(|i| i.to_string()).unwrap_or_default(),
            vnet::ipv4_dest(&pkt).map(|i| i.to_string()).unwrap_or_default(),
            vnet::ipv4_protocol(&pkt).unwrap_or(0),
            vnet::ipv4_ttl(&pkt).unwrap_or(0),
            vnet::ipv4_payload(&pkt)
                .map(|p| p.iter().map(|b| format!("{b:02x}")).collect::<String>())
                .unwrap_or_default()
        ),
    );
    emit(
        "vnet.prefix_to_mask(24)",
        &vnet::prefix_to_mask(24).octets(),
    );
    emit(
        "vnet.network(10.1.2.3/16)",
        &vnet::ipv4_network(std::net::Ipv4Addr::new(10, 1, 2, 3), 16).octets(),
    );
    let routes = [
        (std::net::Ipv4Addr::new(10, 0, 0, 0), 8u8, 0u8),
        (std::net::Ipv4Addr::new(10, 1, 0, 0), 16u8, 1u8),
        (std::net::Ipv4Addr::new(192, 168, 0, 0), 16u8, 2u8),
    ];
    emit_text(
        "vnet.match_route(10.1.2.3)",
        &format!(
            "index={}",
            match vnet::match_route(std::net::Ipv4Addr::new(10, 1, 2, 3), &routes) {
                Some(i) => i as i64,
                None => -1,
            }
        ),
    );
}
