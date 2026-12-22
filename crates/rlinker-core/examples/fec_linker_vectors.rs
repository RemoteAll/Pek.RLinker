//! `linker.fec` 移植的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-fec-vectors`（直接编译 `G:\GitHub\linker\src\linker.fec\**\*.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-fec.ps1` 对比）。

use rlinker_core::fec_linker::{
    galois, generators, matrix, params::FecParameters, solver, LinkerFecEncodedSymbol,
    LinkerFecOptions, LinkerFecRepairProfilePoint,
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

    // ---- Internal 数学层（第 2 步）----
    let params_text = |p: &FecParameters| {
        format!(
            "{},{},{},{},{},{},{},{},{},{}",
            p.k_prime,
            p.j,
            p.s,
            p.h,
            p.w,
            p.l(),
            p.p(),
            p.p1(),
            p.u(),
            p.b()
        )
    };
    let p10 = FecParameters::for_source_symbol_count(10).unwrap();
    emit_text("fec_linker.params(k=10)", &params_text(&p10));
    let p3 = FecParameters::for_source_symbol_count(3).unwrap();
    emit_text("fec_linker.params(k=3)", &params_text(&p3));

    let t0 = generators::tuple(&p10, 0).unwrap();
    emit_text(
        "fec_linker.tuple(k=10,id=0)",
        &format!("{},{},{},{},{},{}", t0.d, t0.a, t0.b, t0.d1, t0.a1, t0.b1),
    );
    let t3 = generators::tuple(&p10, 3).unwrap();
    emit_text(
        "fec_linker.tuple(k=10,id=3)",
        &format!("{},{},{},{},{},{}", t3.d, t3.a, t3.b, t3.d1, t3.a1, t3.b1),
    );

    emit_text(
        "fec_linker.rand(12345,0..2,1000)",
        &format!(
            "{},{},{}",
            generators::rand(12345, 0, 1000).unwrap(),
            generators::rand(12345, 1, 1000).unwrap(),
            generators::rand(12345, 2, 1000).unwrap()
        ),
    );
    emit_text(
        "fec_linker.deg(123456,17)",
        &generators::deg(123456, 17).unwrap().to_string(),
    );

    emit_text(
        "fec_linker.gf.mul(0x57,0x83)",
        &galois::multiply(0x57, 0x83).to_string(),
    );
    emit_text(
        "fec_linker.gf.inv(0x57)",
        &galois::inverse(0x57).unwrap().to_string(),
    );
    emit_text(
        "fec_linker.gf.div(0x57,0x83)",
        &galois::divide(0x57, 0x83).unwrap().to_string(),
    );
    emit_text(
        "fec_linker.gf.alpha_power(100)",
        &galois::alpha_power(100).to_string(),
    );

    let rows = p10.s + p10.h;
    let cols = p10.l();
    let mut precode = vec![0u8; rows * cols];
    matrix::build_precode_rows(&p10, &mut precode, rows, cols).unwrap();
    emit("fec_linker.precode_rows(k=10)", &precode);
    let mut enc0 = vec![0u8; cols];
    matrix::build_encoding_row(&p10, 0, &mut enc0).unwrap();
    emit("fec_linker.encoding_row(k=10,id=0)", &enc0);
    let mut enc3 = vec![0u8; cols];
    matrix::build_encoding_row(&p10, 3, &mut enc3).unwrap();
    emit("fec_linker.encoding_row(k=10,id=3)", &enc3);

    let m4 = vec![2u8, 1, 0, 0, 0, 3, 1, 0, 0, 0, 4, 1, 1, 0, 0, 5];
    match galois::invert(&m4, 4) {
        Ok(inv) => emit("fec_linker.galois.invert(4x4)", &inv),
        Err(_) => emit_text("fec_linker.galois.invert(4x4)", "singular"),
    }

    let mut sm = vec![1u8, 1, 1, 2];
    let mut sv = vec![3u8, 5];
    match solver::try_solve(&mut sm, 2, 2, &mut sv, 1).unwrap() {
        Some(syms) => emit_text(
            "fec_linker.solver.2x2",
            &format!("{},{}", syms[0][0], syms[1][0]),
        ),
        None => emit_text("fec_linker.solver.2x2", "fail"),
    }
}
