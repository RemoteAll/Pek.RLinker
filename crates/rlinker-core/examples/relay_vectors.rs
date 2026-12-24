//! relay（中继）线格式黄金向量（Rust 侧，与 `tools/cs-relay-vectors` 逐行对称）。
//! 运行：`cargo run -q -p rlinker-core --example relay_vectors`

use rlinker_core::memorypack::MpWriter;
use rlinker_core::updater_signal::{UpdaterInfo, UpdaterInfo170, UPDATER_STATUS_CHECKED};
use rlinker_core::reverse_signal::{
    ReverseAddForwardInfo, ReverseAddInfo, ReverseAddResultInfo, ReverseInfo, ReverseProxyInfo,
    ReverseRemoveForwardInfo, ReverseServerNodeReportInfo, ReverseServerNodeReportInfoOld,
    ReverseServerNodeStoreInfo, PROTOCOL_TYPE_TCP,
};
use rlinker_core::tunnel_signal::IpEndPoint;
use rlinker_core::relay_signal::{
    parse_relay_handshake_frame, relay_decode, relay_encode, relay_handshake_frame,
    RelayAskResultInfo, RelayMessageInfo, RelayServerNodeStoreInfo, RELAY_PASSWORD, RELAY_TYPE_ASK,
    RELAY_TYPE_ANSWER, TUNNEL_PROTOCOL_TCP, TUNNEL_PROTOCOL_UDP,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn main() {
    // ---- RelayMessageInfo ----
    let v = RelayMessageInfo {
        mtype: RELAY_TYPE_ASK,
        flow_id: 0x0102_0304_0506_0708,
        from_id: "A".to_string(),
        to_id: "B".to_string(),
        master_id: "M".to_string(),
    };
    let bytes = v.serialize();
    emit("relay.msg.hex", &hex(&bytes));
    let back = RelayMessageInfo::deserialize(&bytes).unwrap().unwrap();
    emit(
        "relay.msg.roundtrip",
        &format!(
            "{}/{}/{}/{}/{}",
            if back.mtype == RELAY_TYPE_ASK { "Ask" } else { "Answer" },
            back.flow_id,
            back.from_id,
            back.to_id,
            back.master_id
        ),
    );
    emit("relay.msg.null_hex", &hex(&[0xff]));
    let d = RelayMessageInfo {
        mtype: RELAY_TYPE_ANSWER,
        flow_id: 0,
        from_id: String::new(),
        to_id: "中".to_string(),
        master_id: String::new(),
    };
    emit("relay.msg.answer_hex", &hex(&d.serialize()));

    // ---- RelayServerNodeStoreInfo ----
    let node = RelayServerNodeStoreInfo {
        node_id: "N1".to_string(),
        name: "n1".to_string(),
        host: "1.2.3.4:1802".to_string(),
        protocol: TUNNEL_PROTOCOL_TCP,
        connections: 3,
        bandwidth: 100,
        data_each_month: 1024,
        data_remain: 1099511627776,
        url: "https://u".to_string(),
        logo: "https://l".to_string(),
        master_key: "k".to_string(),
        version: "1.0".to_string(),
        connections_ratio: 1,
        bandwidth_ratio: 0.5,
        master_count: 2,
        id: 7,
        bandwidth_each: 50,
        public: true,
        last_ticks: 123456,
        manageable: false,
        delay: 0,
        share_key: String::new(),
    };
    let nbytes = node.serialize();
    emit("relay.node.hex", &hex(&nbytes));
    let nb = RelayServerNodeStoreInfo::deserialize(&nbytes).unwrap().unwrap();
    emit(
        "relay.node.roundtrip",
        &format!(
            "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
            nb.node_id,
            nb.name,
            nb.host,
            if nb.protocol == TUNNEL_PROTOCOL_TCP { "Tcp" } else { "Udp" },
            nb.connections,
            nb.bandwidth,
            nb.data_each_month,
            nb.data_remain,
            nb.url,
            nb.logo,
            nb.master_key,
            nb.version,
            nb.connections_ratio,
            nb.bandwidth_ratio,
            nb.master_count,
            nb.id,
            nb.bandwidth_each,
            if nb.public { "True" } else { "False" },
            nb.last_ticks,
            if nb.manageable { "True" } else { "False" }
        ),
    );
    emit("relay.node.null_hex", &hex(&[0xff]));
    // C# `new RelayServerNodeStoreInfo{ NodeId="N2", Protocol=Udp }` 的默认值：
    // Name="default"、Url/Logo 默认串、BandwidthEach=50
    let p = RelayServerNodeStoreInfo {
        node_id: "N2".to_string(),
        name: "default".to_string(),
        host: String::new(),
        protocol: TUNNEL_PROTOCOL_UDP,
        connections: 0,
        bandwidth: 0,
        data_each_month: 0,
        data_remain: 0,
        url: "https://linker.snltty.com".to_string(),
        logo: "https://linker.snltty.com/img/logo.png".to_string(),
        master_key: String::new(),
        version: String::new(),
        connections_ratio: 0,
        bandwidth_ratio: 0.0,
        master_count: 0,
        id: 0,
        bandwidth_each: 50,
        public: false,
        last_ticks: 0,
        manageable: false,
        delay: 0,
        share_key: String::new(),
    };
    emit("relay.node.udp_hex", &hex(&p.serialize()));

    // ---- RelayAskResultInfo ----
    let node1 = RelayServerNodeStoreInfo {
        node_id: "N1".to_string(),
        name: "n1".to_string(),
        host: "1.2.3.4:1802".to_string(),
        protocol: TUNNEL_PROTOCOL_TCP,
        id: 1,
        bandwidth_each: 50,
        url: "https://linker.snltty.com".to_string(),
        logo: "https://linker.snltty.com/img/logo.png".to_string(),
        ..Default::default()
    };
    let ask = RelayAskResultInfo {
        master_id: "M".to_string(),
        nodes: vec![node1],
    };
    let abytes = ask.serialize();
    emit("relay.ask.hex", &hex(&abytes));
    let ab = RelayAskResultInfo::deserialize(&abytes).unwrap().unwrap();
    emit(
        "relay.ask.roundtrip",
        &format!("{}/{}/{}/True", ab.master_id, ab.nodes.len(), ab.nodes[0].node_id),
    );
    let empty = RelayAskResultInfo {
        master_id: "M".to_string(),
        nodes: Vec::new(),
    };
    emit("relay.ask.empty_hex", &hex(&empty.serialize()));
    emit("relay.ask.null_hex", &hex(&[0xff]));

    // ---- 握手加密（AesCrypto("snltty", ANSIX923)） ----
    let plain: Vec<u8> = (0u8..16).collect();
    let enc = relay_encode(RELAY_PASSWORD, &plain);
    emit("relay.crypto.enc16.hex", &hex(&enc));
    emit("relay.crypto.enc16.len", &enc.len().to_string());
    emit(
        "relay.crypto.dec16.hex",
        &hex(&relay_decode(RELAY_PASSWORD, &enc).unwrap()),
    );
    let small = b"rlinker-relay";
    let enc2 = relay_encode(RELAY_PASSWORD, small);
    emit("relay.crypto.enc_str.hex", &hex(&enc2));
    emit(
        "relay.crypto.dec_str",
        &String::from_utf8(relay_decode(RELAY_PASSWORD, &enc2).unwrap()).unwrap(),
    );
    let enc3 = relay_encode(RELAY_PASSWORD, b"");
    emit("relay.crypto.enc_empty.hex", &hex(&enc3));

    // ---- 握手首包 ----
    let frame = relay_handshake_frame(&v);
    emit("relay.handshake.hex", &hex(&frame));
    let (got, n) = parse_relay_handshake_frame(&frame).unwrap().unwrap();
    assert_eq!(got, v);
    assert_eq!(n, frame.len());

    // ---- 2103 Ask 请求体：`(string toMachineId, string transactionId, uint flowId)` 的 ValueTuple ----
    // C#: MemoryPackSerializer.Serialize((string, string, uint)) → 无对象头，直接 2 串 + u32
    emit(
        "relay.ask.tuple_hex",
        &hex(&rlinker_core::relay_signal::relay_ask_request(
            "B",
            "tuntap@1",
            0x0506_0708,
        )),
    );

    // ---- 2112 GetCache 请求体：`(string key, string nodeId)` 的 ValueTuple ----
    emit(
        "relay.getcache.tuple_hex",
        &hex(&rlinker_core::relay_signal::relay_get_cache_request(
            "A->B->7", "node-1",
        )),
    );

    // ---- 2135 Report 载荷：RelayServerNodeReportInfo（15 成员） ----
    {
        use rlinker_core::relay_signal::RelayServerNodeReportInfo;
        let info = RelayServerNodeReportInfo {
            node_id: "node-1".into(),
            name: "n1".into(),
            host: "1.2.3.4:1802".into(),
            protocol: 1,
            connections: 10,
            bandwidth: 100,
            data_each_month: 200,
            data_remain: 123456789,
            url: "https://u".into(),
            logo: "https://l".into(),
            master_key: "mk".into(),
            version: "1.2.3".into(),
            connections_ratio: 2,
            bandwidth_ratio: 0.5,
            master_count: 3,
        };
        emit("relay.nodereport.hex", &hex(&info.serialize()));
        let back = RelayServerNodeReportInfo::deserialize(&info.serialize()).unwrap().unwrap();
        assert_eq!(back, info);
    }

    // ---- 2134 SignIn 请求体：`(string serverId, string masterKey, string shareKey)` ----
    emit(
        "relay.signin.tuple_hex",
        &hex(&rlinker_core::relay_signal::relay_signin_request(
            "node-1", "mk", "sk",
        )),
    );

    // ---- NodeShareInfo（4 成员）与 shareKey ----
    {
        use rlinker_core::relay_signal::{node_share_key, NodeShareInfo};
        let si = NodeShareInfo {
            node_id: "node-1".into(),
            name: "n1".into(),
            host: "1.2.3.4:1802".into(),
            master_key: String::new(),
        };
        emit("relay.shareinfo.hex", &hex(&si.serialize()));
        emit("relay.sharekey", &node_share_key(&si));
    }

    // ---- Masters（2147/2146）：MastersRequestInfo / MasterConnInfo(IPEndPoint) / MastersResponseInfo ----
    {
        use rlinker_core::relay_signal::{MasterConnInfo, MastersRequestInfo, MastersResponseInfo};
        use rlinker_core::tunnel_signal::IpEndPoint;
        let req = MastersRequestInfo {
            node_id: "node-1".into(),
            page: 1,
            size: 10,
        };
        emit("relay.mastersreq.hex", &hex(&req.serialize()));
        let mc = MasterConnInfo {
            node_id: "M1".into(),
            addr: Some(IpEndPoint {
                addr: "127.0.0.1".parse().unwrap(),
                port: 1802,
            }),
        };
        emit("relay.masterconn.hex", &hex(&mc.serialize()));
        let mc6 = MasterConnInfo {
            node_id: "M1".into(),
            addr: Some(IpEndPoint {
                addr: "::1".parse().unwrap(),
                port: 1802,
            }),
        };
        emit("relay.masterconn6.hex", &hex(&mc6.serialize()));
        let mc_null = MasterConnInfo {
            node_id: "M1".into(),
            addr: None,
        };
        emit("relay.masterconn_null.hex", &hex(&mc_null.serialize()));
        let resp = MastersResponseInfo {
            page: 1,
            size: 10,
            count: 1,
            list: vec![mc],
        };
        emit("relay.mastersresp.hex", &hex(&resp.serialize()));
    }

    // ---- Denys（2148~2153）：MasterDenyStore* / MasterDenyAddInfo / MasterDenyDelInfo ----
    {
        use rlinker_core::relay_signal::{
            MasterDenyAddInfo, MasterDenyDelInfo, MasterDenyStoreInfo, MasterDenyStoreRequestInfo,
            MasterDenyStoreResponseInfo,
        };
        let req = MasterDenyStoreRequestInfo {
            node_id: "node-1".into(),
            page: 1,
            size: 10,
            str_: "1.2".into(),
        };
        emit("relay.denyreq.hex", &hex(&req.serialize()));
        let info = MasterDenyStoreInfo {
            id: 3,
            ip: 0x01020300,
            plus: 255,
            str_: "1.2.3.0/24".into(),
            remark: "rm".into(),
        };
        emit("relay.denyinfo.hex", &hex(&info.serialize()));
        let resp = MasterDenyStoreResponseInfo {
            page: 1,
            size: 10,
            count: 1,
            list: vec![info],
        };
        emit("relay.denyresp.hex", &hex(&resp.serialize()));
        let add = MasterDenyAddInfo {
            node_id: "node-1".into(),
            id: 0,
            str_: "1.2.3.0/24".into(),
            remark: "rm".into(),
        };
        emit("relay.denyadd.hex", &hex(&add.serialize()));
        let del = MasterDenyDelInfo {
            node_id: "node-1".into(),
            id: 3,
        };
        emit("relay.denydel.hex", &hex(&del.serialize()));
    }

    // ---- 登录附加消息（Version 7 / PushArg 15 / Offlines 16 / Exp 17 / CheckSuper 19）----
    // CheckSuper 载荷 `KeyValuePair<string,string>` = 两串无对象头；Offlines/Exp = `List<string>`/`string[]`
    {
        let mut w = MpWriter::new();
        w.string(Some("snltty"));
        w.string(Some("snltty"));
        emit("relay.signin.kv.hex", &hex(&w.into_vec()));
        let mut w = MpWriter::new();
        w.string(Some("k"));
        w.string(Some("v"));
        emit("relay.signin.kv.hex2", &hex(&w.into_vec()));
        let mut w = MpWriter::new();
        w.strings(&["A".to_string(), "B".to_string()]);
        emit("relay.signin.list.hex", &hex(&w.into_vec()));
        let mut w = MpWriter::new();
        w.strings(&[]);
        emit("relay.signin.list_empty.hex", &hex(&w.into_vec()));
        let mut w = MpWriter::new();
        w.string(Some("v2.0.22"));
        emit("relay.signin.version.hex", &hex(&w.into_vec()));
        let mut w = MpWriter::new();
        w.strings(&["A".to_string(), "B".to_string()]);
        emit("relay.signin.arr.hex", &hex(&w.into_vec()));
    }
    // ---- updater（2601~2620）：UpdateServer186 的 UpdaterInfo170 / Msg 的 UpdaterInfo ----
    {
        let u170 = UpdaterInfo170 {
            machine_id: Some(String::new()),
            version: None,
            status: UPDATER_STATUS_CHECKED,
            length: 0,
            current: 0,
            server_version: Some("v2.0.22".to_string()),
            sync2_server: false,
        };
        emit("relay.upd.186.hex", &hex(&u170.serialize()));
        let u = UpdaterInfo {
            status: UPDATER_STATUS_CHECKED,
            ..Default::default()
        };
        emit("relay.upd.info.hex", &hex(&u.serialize()));
    }
    // ---- reverse（2300~2399）：2328 Nodes 的 ReverseServerNodeStoreInfo（22）/ ReverseServerNodeReportInfo（17）----
    {
        let n = ReverseServerNodeStoreInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            host: "1.2.3.4:1802".to_string(),
            domain: "d".to_string(),
            web_port: 8080,
            tunnel_ports: "1024-65535".to_string(),
            connections: 3,
            bandwidth: 100,
            data_each_month: 1024,
            data_remain: 1099511627776,
            url: "https://u".to_string(),
            logo: "https://l".to_string(),
            master_key: "k".to_string(),
            version: "v2.0.22".to_string(),
            connections_ratio: 1,
            bandwidth_ratio: 0.5,
            master_count: 2,
            id: 7,
            bandwidth_each: 50,
            public: true,
            last_ticks: 123456,
            manageable: false,
            share_key: "SHOULD-NOT-APPEAR".to_string(),
            delay: 99,
        };
        emit("relay.rev.node.hex", &hex(&n.serialize()));
        let r = ReverseServerNodeReportInfo {
            node_id: "N1".to_string(),
            name: "n1".to_string(),
            host: "h".to_string(),
            domain: "d".to_string(),
            web_port: 80,
            tunnel_ports: "1024-65535".to_string(),
            connections: 1,
            bandwidth: 2,
            data_each_month: 3,
            data_remain: 4,
            url: "u".to_string(),
            logo: "l".to_string(),
            master_key: "k".to_string(),
            version: "v".to_string(),
            connections_ratio: 5,
            bandwidth_ratio: 0.25,
            master_count: 6,
        };
        emit("relay.rev.report.hex", &hex(&r.serialize()));
        let o = ReverseServerNodeReportInfoOld {
            id: "N2".to_string(),
            max_bandwidth: 1.5,
            max_bandwidth_total: 2.5,
            max_gb_total: 3.5,
            max_gb_total_last_bytes: 4,
            bandwidth_ratio: 0.75,
            name: "n2".to_string(),
            public: true,
            delay: 7,
            domain: "dd".to_string(),
            address: Some("1.2.3.4".parse().unwrap()),
            last_ticks: 99,
            url: "https://u2".to_string(),
            sync2_server: true,
            version: "v2.0.22".to_string(),
            web_port: 8081,
            port_range: vec![1025, 65535],
        };
        emit("relay.rev.old.hex", &hex(&o.serialize()));
        // ---- reverse 控制面：Add / Result / Info / AddForward / RemoveForward / Proxy ----
        let add = ReverseAddInfo {
            domain: "d.example".to_string(),
            remote_port: 8080,
            node_id: "N1".to_string(),
            machine_id: "M1".to_string(),
            group_id: "default".to_string(),
            super_: true,
            bandwidth: 12.5,
        };
        emit("relay.rev.add.hex", &hex(&add.serialize()));
        let res = ReverseAddResultInfo {
            success: true,
            message: "ok".to_string(),
            buffer_size: 3,
        };
        emit("relay.rev.result.hex", &hex(&res.serialize()));
        let info = ReverseInfo {
            id: 9,
            name: "r1".to_string(),
            domain: "d2".to_string(),
            remote_port: 8081,
            buffer_size: 3,
            local_ep: Some(IpEndPoint {
                addr: "127.0.0.1".parse().unwrap(),
                port: 22,
            }),
            started: true,
            msg: "m".to_string(),
            local_msg: "lm".to_string(),
            remote_port_min: 1025,
            remote_port_max: 65535,
            node_id: "N1".to_string(),
            node_id1: String::new(),
        };
        emit("relay.rev.info.hex", &hex(&info.serialize()));
        let addf = ReverseAddForwardInfo {
            machine_id: "M1".to_string(),
            data: Some(info.clone()),
        };
        emit("relay.rev.addfwd.hex", &hex(&addf.serialize()));
        let rmf = ReverseRemoveForwardInfo {
            machine_id: "M1".to_string(),
            id: 9,
        };
        emit("relay.rev.removefwd.hex", &hex(&rmf.serialize()));
        let px = ReverseProxyInfo {
            id: 7,
            domain: "dd".to_string(),
            remote_port: 8080,
            buffer_size: 3,
            machine_id: "M1".to_string(),
            node_id: "N1".to_string(),
            protocol_type: PROTOCOL_TYPE_TCP,
            addr: Some("1.2.3.4".parse().unwrap()),
        };
        emit("relay.rev.proxy.hex", &hex(&px.serialize()));
    }

    // ---- WhiteList（白名单，真 WhiteListSerializer.cs + 真 IWhiteListServerStore.cs / Config.cs） ----
    {
        use rlinker_core::white_list::{
            DotNetDateTime, WhiteListAddInfo, WhiteListDelInfo, WhiteListInfo,
            WhiteListOrderStatusInfo, WhiteListPageRequestInfo, WhiteListPageResultInfo,
        };
        let v = WhiteListInfo {
            id: 7,
            r#type: "Reverse".to_string(),
            user_id: "u1".to_string(),
            machine_id: "m1".to_string(),
            name: "nm".to_string(),
            remark: "rm".to_string(),
            add_time: DotNetDateTime::utc(639_336_709_230_000_000),
            use_time: DotNetDateTime::utc(639_028_224_000_000_000),
            end_time: DotNetDateTime::utc(639_343_584_000_000_000),
            trade_no: "t1".to_string(),
            nodes: vec!["NODE-A".to_string(), "*".to_string()],
            bandwidth: 12.5,
        };
        let bytes = v.serialize();
        emit("relay.wl.info.hex", &hex(&bytes));
        let back = WhiteListInfo::deserialize(&bytes).unwrap().unwrap();
        emit(
            "relay.wl.info.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                back.id,
                back.r#type,
                back.user_id,
                back.machine_id,
                back.name,
                back.remark,
                back.add_time.ticks,
                back.use_time.ticks,
                back.end_time.ticks,
                back.trade_no,
                back.nodes.join(","),
                back.bandwidth
            ),
        );
        emit("relay.wl.info.null_hex", &hex(&[0xff]));
        emit("relay.wl.info.empty_hex", &hex(&WhiteListInfo::default().serialize()));

        let add = WhiteListAddInfo { data: v.clone() };
        emit("relay.wl.add.hex", &hex(&add.serialize()));
        let del = WhiteListDelInfo { id: 9 };
        emit("relay.wl.del.hex", &hex(&del.serialize()));
        let preq = WhiteListPageRequestInfo {
            page: 2,
            size: 20,
            r#type: "Reverse".to_string(),
            machine_id: "m1".to_string(),
            name: "nm".to_string(),
            remark: "rm".to_string(),
        };
        emit("relay.wl.page_req.hex", &hex(&preq.serialize()));
        let pres = WhiteListPageResultInfo {
            page: 2,
            size: 20,
            count: 3,
            list: vec![v.clone()],
        };
        emit("relay.wl.page_res.hex", &hex(&pres.serialize()));
        let ost = WhiteListOrderStatusInfo {
            enabled: true,
            r#type: "ifdian".to_string(),
            info: Some(v),
        };
        emit("relay.wl.order_status.hex", &hex(&ost.serialize()));
        let ost_null = WhiteListOrderStatusInfo {
            enabled: false,
            r#type: "ifdian".to_string(),
            info: None,
        };
        emit("relay.wl.status_null_hex", &hex(&ost_null.serialize()));
        emit(
            "relay.wl.kv.hex",
            &hex(&rlinker_core::white_list::kv_string_string_payload(
                "Reverse", "M1",
            )),
        );
        emit(
            "relay.wl.kv_list.hex",
            &hex(&rlinker_core::white_list::kv_string_strings_payload(
                "Reverse",
                &["M1".to_string(), "M2".to_string()],
            )),
        );
        emit(
            "relay.wl.list.hex",
            &hex(&rlinker_core::white_list::wl_list_payload(&[
                ("u_u1".to_string(), vec![(1i32, 12.5f64), (2, -1.0)]),
                ("m_m1".to_string(), vec![(3, 0.0)]),
            ])),
        );
    }

    // ---- 2128 旧版节点上报：RelayServerNodeReportInfoOld（17 成员） ----
    {
        let old = rlinker_core::relay_signal::RelayServerNodeReportInfoOld {
            id: "NODE-OLD".to_string(),
            name: "old-node".to_string(),
            max_connection: 100,
            max_bandwidth: 12.5,
            max_bandwidth_total: 50.0,
            max_gb_total: 1000.0,
            max_gb_total_last_bytes: 1234567,
            connection_ratio: 0.25,
            bandwidth_ratio: 1.5,
            public: true,
            delay: 30,
            end_point: Some(IpEndPoint {
                addr: "203.0.113.7".parse().unwrap(),
                port: 1802,
            }),
            last_ticks: 123456789,
            url: "https://linker-doc.snltty.com".to_string(),
            allow_protocol: 1,
            sync2_server: true,
            version: "v2.0.22".to_string(),
        };
        let b = old.serialize();
        emit("relay.reportold.hex", &hex(&b));
        let back = rlinker_core::relay_signal::RelayServerNodeReportInfoOld::deserialize(&b)
            .unwrap()
            .unwrap();
        emit(
            "relay.reportold.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                back.id,
                back.name,
                back.max_connection,
                back.max_bandwidth,
                back.max_bandwidth_total,
                back.max_gb_total,
                back.max_gb_total_last_bytes,
                back.connection_ratio,
                back.bandwidth_ratio,
                if back.public { 1 } else { 0 },
                back.delay,
                back.end_point
                    .as_ref()
                    .map(|e| format!("{}:{}", e.addr, e.port))
                    .unwrap_or_default(),
                back.last_ticks,
                back.url,
                back.allow_protocol,
                if back.sync2_server { 1 } else { 0 },
                back.version
            ),
        );
    }

    // ---- RelayDefault 同步：KeyValuePair<string, TunnelProtocolType> ----
    let kv = rlinker_core::relay_signal::kv_protocol_payload("NODE-1", TUNNEL_PROTOCOL_UDP);
    emit("relay.defaultkv.hex", &hex(&kv));
    let (k, pr) = rlinker_core::relay_signal::parse_kv_protocol_payload(&kv).unwrap();
    emit("relay.defaultkv.roundtrip", &format!("{k}/{pr}"));
}
