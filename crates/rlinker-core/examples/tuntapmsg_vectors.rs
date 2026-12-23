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
}
