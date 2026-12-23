//! 虚拟网卡（tuntap）消息体的 MemoryPack 线格式黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-tuntapmsg-vectors`（真 `TuntapSerializer.cs` + 真 MemoryPack 1.21.3）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-tuntapmsg.ps1`）。

use rlinker_core::tuntap_signal::*;

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parse4(s: &str) -> [u8; 4] {
    let v: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
    [v[0], v[1], v[2], v[3]]
}

fn fmt4(ip: Option<[u8; 4]>) -> String {
    match ip {
        Some(b) => format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
        None => "null".to_string(),
    }
}

fn main() {
    // ---- LanIpAddress ----
    {
        let v = LanIpAddress {
            ip_address: 0xc0a8_010a,
            prefix_length: 24,
            mask_value: 0xffff_ff00,
            network: 0xc0a8_0100,
            broadcast: 0xc0a8_01ff,
        };
        let bytes = v.serialize();
        emit("tuntapmsg.lanip.hex", &hex(&bytes));
        let back = LanIpAddress::deserialize(&bytes).unwrap().unwrap();
        emit(
            "tuntapmsg.lanip.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}",
                back.ip_address, back.prefix_length, back.mask_value, back.network, back.broadcast
            ),
        );
    }
    emit("tuntapmsg.lanip.null_hex", "ff");

    // ---- LanIpAddressList ----
    {
        let v = LanIpAddressList {
            machine_id: "B".to_string(),
            dst_ip: 0x0a00_0002,
            dst_prefix_value: 0xffff_ff00,
            ips: vec![
                LanIpAddress {
                    ip_address: 1,
                    prefix_length: 24,
                    mask_value: 2,
                    network: 3,
                    broadcast: 4,
                },
                LanIpAddress {
                    ip_address: 5,
                    prefix_length: 16,
                    mask_value: 6,
                    network: 7,
                    broadcast: 8,
                },
            ],
        };
        let bytes = v.serialize();
        emit("tuntapmsg.lanlist.hex", &hex(&bytes));
        let back = LanIpAddressList::deserialize(&bytes).unwrap().unwrap();
        emit(
            "tuntapmsg.lanlist.roundtrip",
            &format!(
                "{}/{}/{}/{}",
                back.machine_id,
                back.ips.len(),
                back.dst_ip,
                back.dst_prefix_value
            ),
        );
    }
    emit(
        "tuntapmsg.lanlist.empty_hex",
        &hex(
            &LanIpAddressList {
                machine_id: "C".to_string(),
                ..Default::default()
            }
            .serialize(),
        ),
    );
    emit("tuntapmsg.lanlist.null_hex", "ff");

    // ---- LeaseSubInfo ----
    {
        let v = LeaseSubInfo {
            ip: Some(parse4("192.168.1.0")),
            prefix_length: 32,
            name: "lan".to_string(),
        };
        emit("tuntapmsg.leasesub.hex", &hex(&v.serialize()));
    }

    // ---- LeaseInfo ----
    {
        let v = LeaseInfo {
            ip: Some(parse4("10.0.0.7")),
            prefix_length: 24,
            name: "linker".to_string(),
            sub_name: "sub".to_string(),
            subs: vec![LeaseSubInfo {
                ip: Some(parse4("192.168.1.0")),
                prefix_length: 32,
                name: "lan".to_string(),
            }],
            mtu: 1420,
            mss_fix: 1380,
            vlsm_status: VLSM_TWO_WAY,
        };
        let bytes = v.serialize();
        emit("tuntapmsg.lease.hex", &hex(&bytes));
        let back = LeaseInfo::deserialize(&bytes).unwrap().unwrap();
        emit(
            "tuntapmsg.lease.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}/{}",
                fmt4(back.ip),
                back.prefix_length,
                back.name,
                back.sub_name,
                back.subs.len(),
                back.mtu,
                back.mss_fix,
                back.vlsm_status
            ),
        );
    }
    {
        let d = LeaseInfo::default();
        emit("tuntapmsg.lease.default_hex", &hex(&d.serialize()));
        emit(
            "tuntapmsg.lease.default_fields",
            &format!(
                "{}/{}/{}/{}/{}",
                d.prefix_length, d.name, d.mtu, d.mss_fix, d.vlsm_status
            ),
        );
    }

    // ---- ForwardInfo / ForwardTestInfo / ForwardTestWrapInfo ----
    let fwd = ForwardInfo {
        listen_addr: Some([0, 0, 0, 0]),
        listen_port: 8080,
        connect_addr: Some(parse4("192.168.1.10")),
        connect_port: 80,
        remark: "web".to_string(),
        disabled: false,
    };
    emit("tuntapmsg.forward.hex", &hex(&fwd.serialize()));
    let fti = ForwardTestInfo {
        listen_port: 8080,
        connect_addr: Some(parse4("192.168.1.10")),
        connect_port: 80,
        error: "ok".to_string(),
    };
    emit("tuntapmsg.forwardtest.hex", &hex(&fti.serialize()));
    let ftw = ForwardTestWrapInfo {
        machine_id: "B".to_string(),
        list: vec![fti.clone()],
    };
    emit("tuntapmsg.forwardtestwrap.hex", &hex(&ftw.serialize()));

    // ---- LanInfo / FecProfileInfo / DiscoveryInfo ----
    let lan = LanInfo {
        ip: Some(parse4("192.168.1.0")),
        prefix_length: 24,
        disabled: false,
        exists: true,
        error: String::new(),
        map_ip: Some([0, 0, 0, 0]),
        map_prefix_length: 24,
        remark: "lan".to_string(),
    };
    emit("tuntapmsg.laninfo.hex", &hex(&lan.serialize()));
    let fec = FecProfileInfo {
        source_symbols: 10,
        repair_symbols: 2,
    };
    emit("tuntapmsg.fecprofile.hex", &hex(&fec.serialize()));
    let disc = DiscoveryInfo {
        name: "mdns".to_string(),
        disabled: false,
        lan_ips: vec![Some(parse4("224.0.0.251"))],
    };
    emit("tuntapmsg.discovery.hex", &hex(&disc.serialize()));

    // ---- TuntapInfo（18 成员，含全部尾部可选字段） ----
    {
        let info = TuntapInfo {
            machine_id: "B".to_string(),
            status: STATUS_RUNNING,
            ip: Some(parse4("10.0.0.2")),
            prefix_length: 24,
            name: "linker".to_string(),
            lans: vec![lan.clone()],
            wan: Some(parse4("192.168.1.10")),
            setup_error: String::new(),
            nat_error: String::new(),
            system_info: "win".to_string(),
            forwards: vec![fwd.clone()],
            switch: (SWITCH_GATEWAY | SWITCH_AUTO_CONNECT) as i32,
            network_name: "net".to_string(),
            mtu: 1420,
            mss_fix: 1380,
            vlsm_status: VLSM_TWO_WAY,
            fec_profile: vec![fec.clone()],
            discoverys: vec![disc.clone()],
            available: true,
            exists: false,
        };
        let bytes = info.serialize();
        emit("tuntapmsg.tuntapinfo.hex", &hex(&bytes));
        let back = TuntapInfo::deserialize(&bytes).unwrap().unwrap();
        emit(
            "tuntapmsg.tuntapinfo.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                back.machine_id,
                back.status,
                fmt4(back.ip),
                back.prefix_length,
                back.name,
                back.lans.len(),
                fmt4(back.wan),
                back.system_info,
                back.forwards.len(),
                back.switch,
                back.network_name,
                back.mtu,
                back.mss_fix,
                back.vlsm_status,
                back.fec_profile.len(),
                back.discoverys.len()
            ),
        );
    }
    {
        let d = TuntapInfo::default();
        emit(
            "tuntapmsg.tuntapinfo.default_fields",
            &format!(
                "{}/{}/{}/{}/{}",
                fmt4(d.ip),
                d.prefix_length,
                fmt4(d.wan),
                d.status,
                d.switch
            ),
        );
    }

    // ---- TuntapMessenger 载荷：Dictionary<string,string>（Routes 响应）/ Guid / KeyValuePair<string,Guid> ----
    {
        let items = vec![
            ("10.0.0.1/32".to_string(), "A".to_string()),
            ("192.168.50.0/24".to_string(), "B".to_string()),
        ];
        let bytes = routes_payload(&items);
        emit("tuntapmsg.dict.hex", &hex(&bytes));
        let back = parse_routes_payload(&bytes).unwrap();
        emit(
            "tuntapmsg.dict.roundtrip",
            &format!("{}/{}/{}", back.len(), back[0].1, back[1].1),
        );
        emit("tuntapmsg.dict.empty_hex", &hex(&routes_payload(&[])));

        let g = guid_from_str("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").unwrap();
        emit("tuntapmsg.guid.hex", &hex(&guid_payload(&g)));
        emit("tuntapmsg.guid.roundtrip", &guid_to_string(&parse_guid_payload(&guid_payload(&g)).unwrap()));
        emit("tuntapmsg.guid.empty_hex", &hex(&guid_payload(&[0u8; 16])));

        let kv = kv_string_guid_payload("B", &g);
        emit("tuntapmsg.kvguid.hex", &hex(&kv));
        let (name, g2) = parse_kv_string_guid_payload(&kv).unwrap();
        emit(
            "tuntapmsg.kvguid.roundtrip",
            &format!("{}/{}", name, guid_to_string(&g2)),
        );
    }
}
