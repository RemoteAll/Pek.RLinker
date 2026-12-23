//! 虚拟网卡（tuntap）纯逻辑的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-tuntap-vectors`（编译真 `IPEndPointExtends.cs` / `NetworkHelper.cs` /
//! `ILinkerTunDevice.cs`）。两边输出必须逐行逐字节一致（`tools/align-cs-tuntap.ps1`）。

use rlinker_core::tuntap::*;

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn hex4(b: &[u8; 4]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse4(s: &str) -> [u8; 4] {
    let v: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
    [v[0], v[1], v[2], v[3]]
}

fn build_ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[9] = protocol;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p
}

fn unpack_case(key: &str, pkt: &[u8], pad: usize) {
    // 与 C# 侧完全相同的构造顺序：先写 4 个标记字节，再把包拷到 offset=pad，长度 = pad + pkt
    let mut buf = vec![0u8; pkt.len() + pad + 8];
    buf[0..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    buf[pad..pad + pkt.len()].copy_from_slice(pkt);
    let p = TunPacket::unpack(&buf[..pkt.len() + pad], pad).unwrap();
    emit(&format!("tuntap.unpack.{key}.version"), &p.version.to_string());
    emit(
        &format!("tuntap.unpack.{key}.protocol"),
        &p.protocol_type.to_string(),
    );
    emit(&format!("tuntap.unpack.{key}.src"), &hex4(&p.src_ip));
    emit(&format!("tuntap.unpack.{key}.dst"), &hex4(&p.dst_ip));
    emit(
        &format!("tuntap.unpack.{key}.broadcast"),
        &p.ipv4_broadcast().to_string(),
    );
    emit(
        &format!("tuntap.unpack.{key}.v6multicast"),
        &p.ipv6_multicast().to_string(),
    );
    emit(&format!("tuntap.unpack.{key}.length"), &p.length.to_string());
    emit(&format!("tuntap.unpack.{key}.rawlen"), &p.raw_len.to_string());
}

fn main() {
    // ---- IsCast / IsBroadcast / IsMulticast ----
    let addrs: [[u8; 4]; 6] = [
        [255, 255, 255, 255],
        [192, 168, 1, 255],
        [224, 0, 0, 1],
        [239, 255, 255, 255],
        [240, 0, 0, 1],
        [10, 0, 0, 1],
    ];
    for (i, a) in addrs.iter().enumerate() {
        emit(&format!("tuntap.addr.{i}.cast"), &is_cast(a).to_string());
        emit(
            &format!("tuntap.addr.{i}.broadcast"),
            &is_broadcast(a).to_string(),
        );
        emit(
            &format!("tuntap.addr.{i}.multicast"),
            &is_multicast(a).to_string(),
        );
    }

    // ---- 前缀 / 网络号换算 ----
    for p in [0u8, 8, 16, 24, 30, 32] {
        let pv = to_prefix_value(p);
        emit(&format!("tuntap.prefix.{p}.value"), &pv.to_string());
        emit(
            &format!("tuntap.prefix.{p}.length"),
            &to_prefix_length(pv).to_string(),
        );
    }
    for ip in ["0.0.0.0", "10.0.0.1", "192.168.1.130", "255.255.255.255", "172.16.5.9"] {
        let a = parse4(ip);
        let v = to_value(&a);
        emit(&format!("tuntap.value.{ip}"), &v.to_string());
        emit(&format!("tuntap.toip.{v}"), &to_ip(v).to_string());
        emit(
            &format!("tuntap.network.{ip}.24"),
            &to_network_value(v, 24).to_string(),
        );
        emit(
            &format!("tuntap.network.{ip}.16"),
            &to_network_value(v, 16).to_string(),
        );
    }

    // ---- FindSubNetworkCidr ----
    let cidr_cases = [
        ("24", "192.168.1.1", "192.168.1.10"),
        ("24", "192.168.1.0", "192.168.1.255"),
        ("16", "10.0.5.1", "10.0.5.200"),
        ("24", "172.16.3.64", "172.16.3.191"),
    ];
    for (i, (main, s, e)) in cidr_cases.iter().enumerate() {
        let (net, plen) = find_sub_network_cidr(main.parse().unwrap(), &parse4(s), &parse4(e));
        let n = rlinker_core::tuntap::to_ip(to_value(&net));
        emit(&format!("tuntap.subcidr.{i}"), &format!("{n}/{plen}"));
    }
    // C# 侧：`FindNearestMultiple(ToValue("192.168.1.130") & 0x00ffffff, 25)`
    let masked = to_value(&parse4("192.168.1.130")) & 0x00ff_ffff;
    emit(
        "tuntap.nearest_multiple.192.168.1.130.25",
        &find_nearest_multiple(masked, 25).to_string(),
    );

    // ---- LinkerTunDevicPacket.Unpacket ----
    unpack_case(
        "normal",
        &build_ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6),
        4,
    );
    unpack_case(
        "broadcast",
        &build_ipv4([10, 0, 0, 1], [10, 0, 0, 255], 17),
        4,
    );
    unpack_case(
        "multicast",
        &build_ipv4([10, 0, 0, 1], [224, 0, 0, 251], 17),
        4,
    );
    unpack_case(
        "pad0",
        &build_ipv4([192, 168, 1, 130], [172, 16, 5, 9], 1),
        0,
    );

    // ---- IPAddessCidrManager：网段→值 的表 ----
    {
        use rlinker_core::cidr::{CidrAddInfo, IpCidrManager};
        let mut cidr: IpCidrManager<String> = IpCidrManager::new();
        let mk = |s: &str, prefix: u8, value: &str| CidrAddInfo {
            ip_address: to_value(&parse4(s)),
            prefix_length: prefix,
            dst_ip: to_value(&parse4("10.0.0.2")),
            dst_prefix_value: to_prefix_value(24),
            value: value.to_string(),
        };
        cidr.add(mk("192.168.1.0", 24, "B"));
        cidr.add(mk("10.0.5.0", 24, "C"));
        cidr.add(mk("10.0.0.2", 32, "D"));
        emit("tuntap.cidr.count", &cidr.routes().len().to_string());
        let keys: Vec<&str> = cidr.routes().keys().map(|s| s.as_str()).collect();
        emit("tuntap.cidr.routes", &keys.join(","));
        for probe in ["10.0.0.2", "192.168.1.99", "10.0.5.7", "10.0.6.7"] {
            let hit = cidr.find_value(to_value(&parse4(probe)));
            emit(
                &format!("tuntap.cidr.find.{probe}"),
                hit.map(|h| h.value.as_str()).unwrap_or("-"),
            );
        }
        cidr.delete(&"B".to_string(), |a, b| a == b);
        emit(
            "tuntap.cidr.after_delete.count",
            &cidr.routes().len().to_string(),
        );
        let keys: Vec<&str> = cidr.routes().keys().map(|s| s.as_str()).collect();
        emit("tuntap.cidr.after_delete.routes", &keys.join(","));
        let hit = cidr.find_value(to_value(&parse4("192.168.1.99")));
        emit(
            "tuntap.cidr.after_delete.find.192.168.1.99",
            hit.map(|h| h.value.as_str()).unwrap_or("-"),
        );
        cidr.clear();
        emit(
            "tuntap.cidr.after_clear.count",
            &cidr.routes().len().to_string(),
        );
    }
}
