//! decenter（Push/Pull/Notify/Check）消息体的 MemoryPack 线格式黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-decenter-vectors`（真 `DecenterSerializer.cs` + 真 MemoryPack 1.21.3）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-decenter.ps1`）。

use rlinker_core::decenter_signal::*;

fn emit(key: &str, value: &str) {
    println!("{key}={value}");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    // ---- DecenterSyncInfo{Name, Data} ----
    {
        let v = DecenterSyncInfo::new("tuntap", vec![0xde, 0xad, 0xbe, 0xef]);
        let bytes = v.serialize();
        emit("decenter.sync.hex", &hex(&bytes));
        let back = DecenterSyncInfo::deserialize(&bytes).unwrap().unwrap();
        emit(
            "decenter.sync.roundtrip",
            &format!("{}/{}/{}", back.name, back.data.len(), hex(&back.data)),
        );
    }
    emit("decenter.sync.null_hex", "ff");
    emit(
        "decenter.sync.empty_hex",
        &hex(&DecenterSyncInfo::new("tuntap", vec![]).serialize()),
    );
    emit(
        "decenter.sync.utf8_hex",
        &hex(&DecenterSyncInfo::new("中", vec![1, 2, 3]).serialize()),
    );

    // ---- DecenterPullPageInfo{Name, Page, Size} ----
    {
        let v = DecenterPullPageInfo {
            name: "tuntap".to_string(),
            page: 2,
            size: 64,
        };
        emit("decenter.pullpage.hex", &hex(&v.serialize()));
    }

    // ---- DecenterPullPageResultInfo{Page, Size, Count, List} ----
    {
        let v = DecenterPullPageResultInfo {
            page: 1,
            size: 32,
            count: 2,
            list: vec![vec![0xaa, 0xbb], vec![0x01, 0x02, 0x03]],
        };
        emit("decenter.pullpageresult.hex", &hex(&v.serialize()));
    }

    // ---- Pull 请求体：KeyValuePair<string, bool> ----
    {
        emit("decenter.kv.true_hex", &hex(&kv_string_bool_payload("tuntap", true)));
        emit("decenter.kv.false_hex", &hex(&kv_string_bool_payload("tuntap", false)));
        let (name, force) = parse_pull_payload(&kv_string_bool_payload("tuntap", true));
        // C# bool.ToString() → "True"/"False"
        emit(
            "decenter.kv.roundtrip",
            &format!("{}/{}", name, if force { "True" } else { "False" }),
        );
    }

    // ---- Check 请求体：string（Name） ----
    emit("decenter.name.hex", &hex(&name_payload("tuntap")));
    emit("decenter.name.cjk_hex", &hex(&name_payload("网卡")));

    // ---- Pull 响应体：List<Memory<byte>> ----
    {
        let items = vec![vec![0xaa, 0xbb], vec![0x01, 0x02, 0x03]];
        let bytes = write_byte_lists(&items);
        emit("decenter.list_mem.hex", &hex(&bytes));
        emit("decenter.list_ienum.hex", &hex(&bytes));
        let back = read_byte_lists_payload(&bytes).unwrap();
        emit(
            "decenter.list_roundtrip",
            &format!("{}/{}/{}", back.len(), hex(&back[0]), hex(&back[1])),
        );
    }
    emit("decenter.list_empty_hex", &hex(&write_byte_lists(&[])));

    // ---- Helper.TrueArray / FalseArray ----
    emit("decenter.helper.true_hex", &hex(&HELPER_TRUE));
    emit("decenter.helper.false_hex", &hex(&HELPER_FALSE));

    // ---- 第 162 步：CounterDecenter.GetData() = List<ValueTuple<string,string,int>> ----
    {
        let items = vec![
            ("firewall".to_string(), "NODE-A".to_string(), 3),
            ("forward".to_string(), "NODE-B".to_string(), 2),
        ];
        let bytes = counter_payload(&items);
        emit("decenter.counter.hex", &hex(&bytes));
        let back = parse_counter_payload(&bytes).unwrap();
        emit(
            "decenter.counter.roundtrip",
            &format!(
                "{}/{}/{}/{}/{}/{}/{}",
                back.len(),
                back[0].0,
                back[0].1,
                back[0].2,
                back[1].0,
                back[1].1,
                back[1].2
            ),
        );
    }
    emit("decenter.counter.empty_hex", &hex(&counter_payload(&[])));
}
