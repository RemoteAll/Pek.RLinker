//! C# MemoryPack 打洞信令 payload 的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-payload-vectors`（真 MemoryPack 1.21.3 + 真 `TunnelSerializer.cs` / `IPEndPointFormatter.cs` /
//! `IPAddressFormatter.cs`）。两边输出逐行逐字节一致（`tools/align-cs-payload.ps1` 对比）。

use std::net::{IpAddr, Ipv4Addr};

use rlinker_core::memorypack::MpWriter;
use rlinker_core::messenger::RESPONSE_CODE_OK;
use rlinker_core::signin_signal::{
    signin_names_payload, signin_request, signin_response, signin_user_ids_payload,
    SignCacheInfoWire, SignInConfigSetNameInfo, SignInIdsRequestInfo, SignInIdsResponseInfo,
    SignInIdsResponseItemInfo, SignInListRequestInfo, SignInListResponseInfo,
    SignInNamesResponseItemInfo, SignInPushArgInfo, SignInResponseInfo, SignInUserIdsResponseItemInfo,
    SignInfo,
};
use rlinker_core::tunnel_signal::{
    begin_forward_request, begin_request, fail_forward_request, fail_request,
    info_forward_request, info_request, ip_strings_payload, kvp_port_del_payload,
    kvp_port_mapping_payload, response_frame, success_forward_request, success_request, IpEndPoint,
    PortMappingInfo, TunnelInterfaceInfo, TunnelLocalNetworkInfo, TunnelMeshInfo,
    TunnelRouteLevelInfo, TunnelSetRouteLevelInfo, TunnelTransportInfo, TunnelTransportItemInfo,
    TunnelTransportItemSetInfo, TunnelTransportWanPortInfo, TunnelWanPortProtocolInfo,
    ADDRS_DEFAULT, ADDRS_IPV4, DEVICE_TYPE_UPNP, HELPER_TRUE, PROTOCOL_TYPE_TCP,
    PROTOCOL_TYPE_UDP, TUNNEL_TYPE_P2P, TUNNEL_TYPE_RELAY,
};

fn emit(key: &str, bytes: &[u8]) {
    let mut line = String::from(key);
    line.push('=');
    for b in bytes {
        line.push_str(&format!("{b:02x}"));
    }
    println!("{line}");
}

fn emit_text(key: &str, value: &str) {
    println!("{key}={value}");
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ep(addr: &str, port: u16) -> Option<IpEndPoint> {
    Some(IpEndPoint {
        addr: ip(addr),
        port,
    })
}

fn cs_bool(v: bool) -> &'static str {
    if v {
        "True"
    } else {
        "False"
    }
}

fn main() {
    // ---- 原始类型（MemoryPack 基础编码）----
    let mut w = MpWriter::new();
    w.u8(0x7f);
    emit("payload.u8", &w.into_vec());
    let mut w = MpWriter::new();
    w.u16(0x1234);
    emit("payload.u16", &w.into_vec());
    let mut w = MpWriter::new();
    w.u32(0x0a0b_0c0d);
    emit("payload.u32", &w.into_vec());
    let mut w = MpWriter::new();
    w.i32(-2);
    emit("payload.i32", &w.into_vec());
    let mut w = MpWriter::new();
    w.boolean(true);
    emit("payload.bool", &w.into_vec());
    for (key, s) in [
        ("payload.string.empty", Some("")),
        ("payload.string.ascii", Some("B")),
        ("payload.string.ascii2", Some("BC")),
        ("payload.string.cn", Some("中")),
        ("payload.string.mixed", Some("中a")),
        ("payload.string.emoji", Some("😀")),
        ("payload.string.null", None),
    ] {
        let mut w = MpWriter::new();
        w.string(s);
        emit(key, &w.into_vec());
    }
    let mut w = MpWriter::new();
    w.collection_header(Some(0));
    emit("payload.i32arr.empty", &w.into_vec());
    let mut w = MpWriter::new();
    w.collection_header(None);
    emit("payload.i32arr.null", &w.into_vec());

    // ---- TunnelWanPortProtocolInfo ----
    {
        let info = TunnelWanPortProtocolInfo {
            machine_id: "B".to_string(),
            protocol_type: 2,
        };
        let bytes = info.serialize();
        emit("payload.wanport_protocol_info", &bytes);
        let back = TunnelWanPortProtocolInfo::deserialize(&bytes).unwrap().unwrap();
        emit_text(
            "payload.wanport_protocol_info.back",
            &format!("{},{}", back.machine_id, back.protocol_type),
        );
    }

    // ---- TunnelTransportWanPortInfo ----
    {
        let v = TunnelTransportWanPortInfo {
            local: ep("192.168.1.10", 1024),
            remote: ep("203.0.113.5", 5000),
            local_ips: vec![ip("192.168.1.10"), ip("fe80::1")],
            route_level: 2,
            machine_id: "B".to_string(),
            machine_name: "B-pc".to_string(),
            port_map_wan: 0,
            port_map_lan: 0,
            predict_ports: vec![5000, 5001, 5002],
        };
        let bytes = v.serialize();
        emit("payload.wanport_info", &bytes);
        let back = TunnelTransportWanPortInfo::deserialize(&bytes).unwrap().unwrap();
        let show_ep = |ep: &Option<IpEndPoint>| match ep {
            Some(e) if e.addr.is_ipv4() => format!("{}:{}", e.addr, e.port),
            Some(e) => format!("[{}]:{}", e.addr, e.port),
            None => String::new(),
        };
        emit_text(
            "payload.wanport_info.back",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}",
                show_ep(&back.local),
                show_ep(&back.remote),
                back.local_ips.len(),
                back.route_level,
                back.machine_id,
                back.machine_name,
                back.predict_ports.len()
            ),
        );
        let _ = &back.local_ips;
    }

    // ---- TunnelTransportInfo ----
    {
        let local = TunnelTransportWanPortInfo {
            local: ep("192.168.1.10", 1024),
            remote: ep("203.0.113.5", 5000),
            local_ips: vec![ip("192.168.1.10")],
            route_level: 1,
            machine_id: "B".to_string(),
            machine_name: "B-pc".to_string(),
            port_map_wan: 0,
            port_map_lan: 0,
            predict_ports: vec![5001],
        };
        let info = TunnelTransportInfo {
            local: Some(Box::new(local)),
            remote: None,
            transaction_id: "B@3735928559".to_string(),
            transport_type: 2,
            transport_name: "UdpP2PNAT".to_string(),
            direction: 0,
            ssl: true,
            buffer_size: 3,
            flow_id: 0xdead_beef,
            configure: vec![
                (
                    "fec".to_string(),
                    "[{\"SourceSymbols\":10,\"RepairSymbols\":4}]".to_string(),
                ),
                ("kcp".to_string(), "1".to_string()),
            ],
        };
        let bytes = info.serialize();
        emit("payload.transport_info", &bytes);
        let back = TunnelTransportInfo::deserialize(&bytes).unwrap().unwrap();
        emit_text(
            "payload.transport_info.back",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                back.local
                    .as_ref()
                    .map(|l| l.machine_id.clone())
                    .unwrap_or_default(),
                cs_bool(back.remote.is_none()),
                back.transport_type,
                back.transport_name,
                back.direction,
                cs_bool(back.ssl),
                back.buffer_size,
                back.flow_id,
                back.configure.len(),
                back.transaction_id
            ),
        );
    }

    // ---- null 对象（WriteNullObjectHeader）----
    {
        let mut w = MpWriter::new();
        w.object_header(None);
        emit("payload.transport_info.null", &w.into_vec());
    }

    // ---- 消息级：MessageRequestWrap + MemoryPack payload 的整帧 ----
    {
        let wan_protocol = TunnelWanPortProtocolInfo {
            machine_id: "B".to_string(),
            protocol_type: 2,
        };
        let local = TunnelTransportWanPortInfo {
            local: ep("192.168.1.10", 1024),
            remote: ep("203.0.113.5", 5000),
            local_ips: vec![ip("192.168.1.10")],
            route_level: 1,
            machine_id: "B".to_string(),
            machine_name: "B-pc".to_string(),
            port_map_wan: 0,
            port_map_lan: 0,
            predict_ports: vec![5001],
        };
        let info = TunnelTransportInfo {
            local: Some(Box::new(local.clone())),
            remote: None,
            transaction_id: "B@3735928559".to_string(),
            transport_type: 2,
            transport_name: "UdpP2PNAT".to_string(),
            direction: 0,
            ssl: true,
            buffer_size: 3,
            flow_id: 0xdead_beef,
            configure: vec![("kcp".to_string(), "1".to_string())],
        };
        emit(
            "payload.frame.info_forward",
            &info_forward_request(0x1122_3344, &wan_protocol),
        );
        emit(
            "payload.frame.begin_forward",
            &begin_forward_request(0x1122_3345, &info),
        );
        emit(
            "payload.frame.fail_forward",
            &fail_forward_request(0x1122_3347, &info),
        );
        emit(
            "payload.frame.success_forward",
            &success_forward_request(0x1122_3348, &info),
        );
        emit(
            "payload.frame.info",
            &info_request(0x1122_3346, &wan_protocol),
        );
        emit("payload.frame.begin", &begin_request(0x1122_3347, &info));
        emit("payload.frame.fail", &fail_request(0x1122_3348, &info));
        emit(
            "payload.frame.success",
            &success_request(0x1122_3349, &info),
        );
        emit(
            "payload.frame.resp.begin_true",
            &response_frame(0x1122_3345, RESPONSE_CODE_OK, &HELPER_TRUE),
        );
        emit(
            "payload.frame.resp.info",
            &response_frame(0x1122_3344, RESPONSE_CODE_OK, &local.serialize()),
        );
        emit("payload.frame.helper.true", &HELPER_TRUE);
    }

    // ---- 登录（SignIn_V_1_3_1 = 13）：SignInfo + 响应（MemoryPack 的 JSON 字符串）----
    {
        let sign_info = SignInfo {
            machine_id: "A".to_string(),
            machine_name: "A-pc".to_string(),
            group_id: "default".to_string(),
            version: "1.0.0".to_string(),
            args: vec![("k".to_string(), "v".to_string())],
        };
        emit("payload.signin.sign_info", &sign_info.serialize());
        emit("payload.signin.request", &signin_request(0x1122_3350, &sign_info));

        let resp = SignInResponseInfo {
            status: true,
            machine_id: "A".to_string(),
            ip: ep("192.168.1.10", 1024),
            msg: String::new(),
        };
        emit_text("payload.signin.resp.json", &resp.to_csharp_json());
        emit("payload.signin.resp.payload", &resp.serialize_payload());
        emit(
            "payload.signin.resp.frame",
            &signin_response(0x1122_3350, 0, &resp),
        );

        // ---- 第 68 步：SignInMessengerIds 其余消息的 DTO ----
        let cache_wire = SignCacheInfoWire {
            machine_id: "A".to_string(),
            machine_name: "A-pc".to_string(),
            version: "v2.0.22".to_string(),
            group_id: "default".to_string(),
            last_sign_in: 0,
            args: vec![
                ("userid".to_string(), "u1".to_string()),
                ("avatar".to_string(), "av".to_string()),
            ],
            ip: Some(IpEndPoint {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                port: 1024,
            }),
            connected: true,
        };
        emit("payload.signin.cacheinfo", &cache_wire.serialize());
        let list_req = SignInListRequestInfo {
            page: 1,
            size: 20,
            name: "A".to_string(),
            ids: vec!["A".to_string(), "B".to_string()],
            asc: true,
            prop: "Version".to_string(),
        };
        emit("payload.signin.list_req", &list_req.serialize());
        let list_resp = SignInListResponseInfo {
            request: list_req.clone(),
            count: 3,
            list: vec![cache_wire.clone()],
        };
        emit("payload.signin.list_resp", &list_resp.serialize());
        let ids_req = SignInIdsRequestInfo {
            page: 2,
            size: 10,
            name: "pc".to_string(),
        };
        emit("payload.signin.ids_req", &ids_req.serialize());
        let ids_resp = SignInIdsResponseInfo {
            request: ids_req.clone(),
            count: 1,
            list: vec![SignInIdsResponseItemInfo {
                machine_id: "A".to_string(),
                machine_name: "A-pc".to_string(),
            }],
        };
        emit("payload.signin.ids_resp", &ids_resp.serialize());
        emit(
            "payload.signin.names",
            &signin_names_payload(&[
                SignInNamesResponseItemInfo {
                    machine_id: "A".to_string(),
                    machine_name: "A-pc".to_string(),
                    online: true,
                },
                SignInNamesResponseItemInfo {
                    machine_id: "B".to_string(),
                    machine_name: "B-pc".to_string(),
                    online: false,
                },
            ]),
        );
        emit(
            "payload.signin.userids",
            &signin_user_ids_payload(&[SignInUserIdsResponseItemInfo {
                machine_id: "A".to_string(),
                machine_name: "A-pc".to_string(),
                user_id: "u1".to_string(),
                online: true,
            }]),
        );
        let set_name = SignInConfigSetNameInfo {
            id: "A".to_string(),
            name: "A2".to_string(),
            avatar: "av".to_string(),
        };
        emit("payload.signin.setname", &set_name.serialize());
        let push_arg = SignInPushArgInfo {
            key: "k".to_string(),
            value: "v".to_string(),
        };
        emit("payload.signin.pusharg", &push_arg.serialize());

        // ---- 直连消息 payload（2011/2013/2015/2017/2019/2021/2023/2025/2027）----
        let mesh = TunnelMeshInfo {
            enabled: true,
            bandwidth: 10,
            machine_name: "M1".to_string(),
        };
        emit("payload.tunnel.mesh_info", &mesh.serialize());
        let set_route = TunnelSetRouteLevelInfo {
            machine_id: "A".to_string(),
            route_level_plus: 2,
            port_map_wan: 1,
            port_map_lan: 3,
            in_ip: ip("192.168.1.10"),
            mesh: Some(Box::new(mesh.clone())),
        };
        emit("payload.tunnel.set_route_level", &set_route.serialize());
        // 第 163 步：decenter "tunnel" 的载荷（`TunnelRouteLevelInfo`，9 成员；C# `TunnelDecenter.GetData`）
        let route_level_info = TunnelRouteLevelInfo {
            machine_id: "A".to_string(),
            route_level: 2,
            route_level_plus: 1,
            need_reboot: false,
            port_map_wan: 3,
            port_map_lan: 1,
            net: rlinker_core::net_info::TunnelNetInfo {
                country_code: "CN".to_string(),
                city: "SH".to_string(),
                lat: 31.2,
                lon: 121.4,
                isp: "CT".to_string(),
                nat: "Cone/PP/IPV4-1".to_string(),
            },
            in_ip: ip("192.168.1.10"),
            mesh: mesh.clone(),
        };
        emit(
            "payload.tunnel.route_level_info",
            &route_level_info.serialize(),
        );
        let iface = TunnelInterfaceInfo {
            name: "eth0".to_string(),
            desc: "Intel".to_string(),
            mac: "AA-BB-CC-DD-EE-FF".to_string(),
            ips: vec![ip("192.168.1.10"), ip("fe80::1")],
        };
        emit("payload.tunnel.interface_info", &iface.serialize());
        let net = TunnelLocalNetworkInfo {
            machine_id: "A".to_string(),
            host_name: "A-pc".to_string(),
            lans: vec![iface],
            routes: vec![ip("10.0.0.1")],
        };
        emit("payload.tunnel.network_info", &net.serialize());
        let item = TunnelTransportItemInfo {
            name: "udp".to_string(),
            label: "UDP".to_string(),
            protocol_type: "udp".to_string(),
            disabled: false,
            reverse: true,
            ssl: true,
            buffer_size: 4,
            order: 1,
            addr: ADDRS_DEFAULT,
            tunnel_type: TUNNEL_TYPE_P2P,
            enable_addr: true,
        };
        emit("payload.tunnel.transport_item", &item.serialize());
        let item_set = TunnelTransportItemSetInfo {
            machine_id: "A".to_string(),
            data: vec![
                item,
                TunnelTransportItemInfo {
                    name: "tcp".to_string(),
                    label: "TCP".to_string(),
                    protocol_type: "tcp".to_string(),
                    disabled: true,
                    reverse: false,
                    ssl: false,
                    buffer_size: 2,
                    order: 9,
                    addr: ADDRS_IPV4,
                    tunnel_type: TUNNEL_TYPE_RELAY,
                    enable_addr: false,
                },
            ],
        };
        emit("payload.tunnel.transport_item_set", &item_set.serialize());
        let pm = PortMappingInfo {
            client_ip: ip("192.168.1.20"),
            public_port: 8080,
            private_port: 80,
            protocol_type: PROTOCOL_TYPE_TCP,
            enabled: true,
            description: "desc".to_string(),
            lease_duration: 3600,
            device_type: DEVICE_TYPE_UPNP,
            deletable: true,
        };
        emit("payload.tunnel.port_mapping", &pm.serialize());
        let mut pm_list = MpWriter::new();
        pm_list.collection_header(Some(1));
        pm.serialize_into(&mut pm_list);
        emit("payload.tunnel.port_mapping_list", &pm_list.into_vec());
        emit("payload.tunnel.kvp_upnp_add", &kvp_port_mapping_payload("A", &pm));
        emit(
            "payload.tunnel.kvp_upnp_del",
            &kvp_port_del_payload("A", 8080, PROTOCOL_TYPE_UDP),
        );
        emit(
            "payload.tunnel.bind_ips",
            &ip_strings_payload(&["192.168.1.10".to_string(), "10.0.0.1".to_string()]),
        );
    }
}
