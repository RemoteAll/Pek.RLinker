//! 虚拟网卡 CIDR 分发（`TuntapCidrDecenterManager`）黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-tuntapcidr-vectors`（真 `TuntapCidrDecenterManager.cs` +
//! `TuntapCidrConnectionManager.cs` + `IPAddessCidrManager.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-tuntapcidr.ps1`）。

use rlinker_core::tuntap::{to_prefix_value, to_value};
use rlinker_core::tuntap_cidr::{parse_ips, TuntapCidrDecenter};
use rlinker_core::tuntap_signal::{LanInfo, TuntapInfo};

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn parse4(s: &str) -> [u8; 4] {
    let v: Vec<u8> = s.split('.').map(|x| x.parse().unwrap()).collect();
    [v[0], v[1], v[2], v[3]]
}

fn v(s: &str) -> u32 {
    to_value(&parse4(s))
}

fn peer(id: &str, ip: &str, status: u8, wan: &str, lans: Vec<LanInfo>) -> TuntapInfo {
    TuntapInfo {
        machine_id: id.to_string(),
        status,
        ip: Some(parse4(ip)),
        prefix_length: 24,
        wan: Some(parse4(wan)),
        lans,
        available: true,
        ..Default::default()
    }
}

fn lan(ip: &str, prefix: u8, disabled: bool, map_ip: &str) -> LanInfo {
    LanInfo {
        ip: Some(parse4(ip)),
        prefix_length: prefix,
        disabled,
        exists: false,
        error: String::new(),
        map_ip: Some(parse4(map_ip)),
        map_prefix_length: 24,
        remark: String::new(),
    }
}

fn main() {
    let mut infos = vec![
        peer(
            "A",
            "10.0.0.1",
            2,
            "203.0.113.5",
            vec![lan("192.168.10.0", 24, false, "0.0.0.0")],
        ),
        peer(
            "B",
            "10.0.0.2",
            2,
            "198.51.100.7",
            vec![
                lan("192.168.20.0", 24, false, "0.0.0.0"),
                lan("10.0.0.0", 24, false, "0.0.0.0"),
                lan("192.168.30.0", 24, true, "0.0.0.0"),
                lan("192.168.40.0", 24, false, "10.9.9.1"),
            ],
        ),
        peer(
            "C",
            "10.0.0.3",
            2,
            "203.0.113.5",
            vec![lan("172.16.5.0", 24, false, "0.0.0.0")],
        ),
        peer(
            "D",
            "10.0.0.4",
            1,
            "203.0.113.9",
            vec![lan("192.168.20.0", 24, false, "0.0.0.0")],
        ),
    ];
    let wan = v("203.0.113.5");
    let exclude = vec![v("192.168.77.0")];

    let lists = parse_ips(&mut infos, "A", wan, &exclude);
    emit("tuntapcidr.parse.lists", &lists.len().to_string());
    for l in &lists {
        emit(
            &format!("tuntapcidr.parse.{}.dst", l.machine_id),
            &format!("{}/{}", l.dst_ip, l.dst_prefix_value),
        );
        // C# 侧每条 IP 的 MachineId 就等于它所在 list 的 MachineId
        let ips = l
            .ips
            .iter()
            .map(|x| {
                format!(
                    "{}/{}/{}/{}/{}/{}",
                    x.ip_address,
                    x.prefix_length,
                    x.mask_value,
                    x.network,
                    x.broadcast,
                    l.machine_id
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        emit(&format!("tuntapcidr.parse.{}.ips", l.machine_id), &ips);
    }
    for info in infos.iter() {
        if ["B", "C", "D"].contains(&info.machine_id.as_str()) {
            let flags = info
                .lans
                .iter()
                .map(|d| if d.exists { "1" } else { "0" })
                .collect::<Vec<_>>()
                .join(",");
            emit(&format!("tuntapcidr.exists.{}", info.machine_id), &flags);
        }
    }

    // ---- SetIPs + FindValue + SetIP + RemoveIP ----
    let mut mgr = TuntapCidrDecenter::new();
    mgr.set_ips(&lists);
    for probe in ["10.0.0.2", "192.168.20.9", "172.16.5.3", "10.0.0.99"] {
        let hit = mgr.find_value(v(probe));
        emit(
            &format!("tuntapcidr.find.{probe}"),
            &hit.map(|(val, dst, prefix)| format!("{val}/{dst}/{prefix}"))
                .unwrap_or_else(|| "-".to_string()),
        );
    }
    mgr.set_ip("E", v("10.0.0.5"), to_prefix_value(24));
    {
        let hit = mgr.find_value(v("10.0.0.5"));
        emit(
            "tuntapcidr.find.10.0.0.5",
            &hit.map(|(val, dst, prefix)| format!("{val}/{dst}/{prefix}"))
                .unwrap_or_else(|| "-".to_string()),
        );
        let keys: Vec<String> = mgr.cidr_routes().into_iter().map(|(k, _)| k).collect();
        emit("tuntapcidr.routes", &keys.join(","));
    }
    mgr.remove_ip("E");
    {
        let hit = mgr.find_value(v("10.0.0.5"));
        emit(
            "tuntapcidr.find.10.0.0.5.after_remove",
            &hit.map(|(val, dst, prefix)| format!("{val}/{dst}/{prefix}"))
                .unwrap_or_else(|| "-".to_string()),
        );
    }
}
