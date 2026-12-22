//! `linker.fec` 移植的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-fec-vectors`（直接编译 `G:\GitHub\linker\src\linker.fec\**\*.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-fec.ps1` 对比）。

use rlinker_core::fec_linker::{
    LinkerFecEncodedSymbol, LinkerFecOptions, LinkerFecRepairProfilePoint,
};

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

fn main() {
    let o = LinkerFecOptions::default();
    emit_text("fec_linker.options.symbol_size", &o.symbol_size.to_string());
    emit_text(
        "fec_linker.options.source_symbols_per_block",
        &o.source_symbols_per_block.to_string(),
    );
    emit_text(
        "fec_linker.options.repair_symbols_per_block",
        &o.repair_symbols_per_block.to_string(),
    );
    emit_text(
        "fec_linker.options.max_decoder_blocks",
        &o.max_decoder_blocks.to_string(),
    );
    emit_text(
        "fec_linker.options.max_skip_blocks",
        &o.max_skip_blocks.to_string(),
    );
    emit_text(
        "fec_linker.options.max_source_encoded",
        &o.max_source_symbols_per_encoded_block().to_string(),
    );
    emit_text(
        "fec_linker.options.max_repair_encoded",
        &o.max_repair_symbols_per_encoded_block().to_string(),
    );
    emit_text(
        "fec_linker.options.max_encode_buffer_size",
        &o.max_encode_buffer_size().to_string(),
    );
    emit_text(
        "fec_linker.options.max_decode_buffer_size",
        &o.max_decode_buffer_size().to_string(),
    );
    emit_text(
        "fec_linker.constants.min_symbol_size",
        &rlinker_core::fec_linker::MIN_SYMBOL_SIZE.to_string(),
    );
    emit_text(
        "fec_linker.constants.max_symbol_size",
        &rlinker_core::fec_linker::MAX_SYMBOL_SIZE.to_string(),
    );
    emit_text(
        "fec_linker.constants.header_size",
        &rlinker_core::fec_linker::HEADER_SIZE.to_string(),
    );
    emit_text(
        "fec_linker.repair_count(3)",
        &o.get_repair_symbols_for_source_count(3).unwrap().to_string(),
    );

    // repair profile 插值（1..10）
    let profile = LinkerFecOptions {
        repair_profile: Some(vec![
            LinkerFecRepairProfilePoint {
                source_symbols: 2,
                repair_symbols: 1,
            },
            LinkerFecRepairProfilePoint {
                source_symbols: 6,
                repair_symbols: 3,
            },
            LinkerFecRepairProfilePoint {
                source_symbols: 10,
                repair_symbols: 5,
            },
        ]),
        ..Default::default()
    };
    let parts: Vec<String> = (1..=10)
        .map(|k| profile.get_repair_symbols_for_source_count(k).unwrap().to_string())
        .collect();
    emit_text("fec_linker.profile.repair(1..10)", &parts.join(","));

    // 源符号帧
    let src = LinkerFecEncodedSymbol::new(
        0x01020304,
        0,
        1428,
        10,
        2,
        3,
        true,
        &[0xaa, 0xbb, 0xcc],
    )
    .unwrap();
    emit("fec_linker.frame.src", &src.to_array());

    // 修复符号帧（symbolId = 10 + 1 = 11）
    let rep =
        LinkerFecEncodedSymbol::new(7, 0, 1428, 10, 2, 11, false, &[1, 2, 3, 4]).unwrap();
    emit("fec_linker.frame.repair", &rep.to_array());

    // 解析回来
    let parsed_src = LinkerFecEncodedSymbol::parse(&src.to_array(), &o).unwrap();
    emit_text("fec_linker.parse.src.block_id", &parsed_src.block_id.to_string());
    emit_text("fec_linker.parse.src.symbol_id", &parsed_src.symbol_id.to_string());
    emit_text(
        "fec_linker.parse.src.source_symbol_count",
        &parsed_src.source_symbol_count.to_string(),
    );
    emit_text(
        "fec_linker.parse.src.repair_symbol_count",
        &parsed_src.repair_symbol_count.to_string(),
    );
    emit_text(
        "fec_linker.parse.src.is_final_block",
        if parsed_src.is_final_block { "true" } else { "false" },
    );
    emit_text(
        "fec_linker.parse.src.is_repair",
        if parsed_src.is_repair { "true" } else { "false" },
    );
    emit("fec_linker.parse.src.payload", &parsed_src.payload);
    emit_text(
        "fec_linker.parse.src.block_length",
        &parsed_src.block_length.to_string(),
    );

    let parsed_rep = LinkerFecEncodedSymbol::parse(&rep.to_array(), &o).unwrap();
    emit_text(
        "fec_linker.parse.repair.symbol_id",
        &parsed_rep.symbol_id.to_string(),
    );
    emit_text(
        "fec_linker.parse.repair.is_repair",
        if parsed_rep.is_repair { "true" } else { "false" },
    );
    emit_text(
        "fec_linker.parse.repair.block_id",
        &parsed_rep.block_id.to_string(),
    );
    emit("fec_linker.parse.repair.payload", &parsed_rep.payload);
    emit_text(
        "fec_linker.parse.repair.block_length",
        &parsed_rep.block_length.to_string(),
    );
}
