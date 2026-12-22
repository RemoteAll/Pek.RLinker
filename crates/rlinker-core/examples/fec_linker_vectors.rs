//! `linker.fec` 移植的黄金向量（Rust 侧）。
//!
//! 对端：C# `tools/cs-fec-vectors`（直接编译 `G:\GitHub\linker\src\linker.fec\**\*.cs`）。
//! 两边输出必须逐行逐字节一致（`tools/align-cs-fec.ps1` 对比）。

use rlinker_core::fec_linker::{
    codec::LinkerFecCodec, fec_algorithm::FecAlgorithm, galois, generators, matrix,
    params::FecParameters, solver, LinkerFecEncodedSymbol, LinkerFecOptions,
    LinkerFecRepairProfilePoint,
};

/// 与 C# 向量程序同构：`[u16 LE len][payload]` 拼接多条记录。
fn build_records(lengths: &[usize]) -> Vec<u8> {
    let total: usize = lengths.iter().map(|l| 2 + l).sum();
    let mut buf = vec![0u8; total];
    let mut off = 0usize;
    for (seed, len) in lengths.iter().enumerate() {
        buf[off] = (*len & 0xff) as u8;
        buf[off + 1] = (*len >> 8) as u8;
        off += 2;
        for i in 0..*len {
            buf[off + i] = (((seed + 1) * 7 + i * 3) & 0xff) as u8;
        }
        off += len;
    }
    buf
}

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

    // ---- 编解码（第 3 步）----
    // 单源快路径（K=1 且 repairs=1）
    let single_options = LinkerFecOptions {
        source_symbols_per_block: 4,
        repair_symbols_per_block: 1,
        ..Default::default()
    };
    {
        let mut codec = LinkerFecCodec::new(single_options.clone()).unwrap();
        let raw = build_records(&[20]);
        let mut enc = vec![0u8; codec.options().max_encode_buffer_size()];
        let e = codec.encode_packet(&raw, &mut enc, true).unwrap();
        let encoded = enc[..e.bytes_written].to_vec();
        emit("fec_linker.codec.single.encode", &encoded);
        emit_text("fec_linker.codec.single.packets", &e.packet_count.to_string());

        let f1len = (encoded[0] as usize) | ((encoded[1] as usize) << 8);
        let f2off = 2 + f1len;
        let f2len = (encoded[f2off] as usize) | ((encoded[f2off + 1] as usize) << 8);
        let frame2 = encoded[f2off + 2..f2off + 2 + f2len].to_vec();
        let mut decoder = LinkerFecCodec::new(single_options.clone()).unwrap();
        let mut out_buf = vec![0u8; decoder.options().max_decode_buffer_size()];
        let decoded = decoder.try_decode_frame(&frame2, &mut out_buf).unwrap();
        emit_text(
            "fec_linker.codec.single.decode_repair",
            if decoded.is_some() { "ok" } else { "no" },
        );
        let (bw, opc) = decoded
            .map(|d| (d.bytes_written, d.packet_count))
            .unwrap_or((0, 0));
        emit_text("fec_linker.codec.single.decode_repair.bytes", &bw.to_string());
        emit_text("fec_linker.codec.single.decode_repair.packets", &opc.to_string());
        emit_text(
            "fec_linker.codec.single.decode_repair.recovered",
            &decoder.fec_recovered_packet_count().to_string(),
        );
        emit("fec_linker.codec.single.decode_repair.data", &out_buf[..bw]);
    }

    // 多源（3 条记录 30/90/20）+ 丢 2 个源符号后由修复恢复
    {
        let mut codec = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let raw = build_records(&[30, 90, 20]);
        let mut enc = vec![0u8; codec.options().max_encode_buffer_size()];
        let e = codec.encode_packet(&raw, &mut enc, true).unwrap();
        let encoded = enc[..e.bytes_written].to_vec();
        emit("fec_linker.codec.multi.encode", &encoded);
        emit_text("fec_linker.codec.multi.packets", &e.packet_count.to_string());

        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut off = 0usize;
        while off < encoded.len() {
            let flen = (encoded[off] as usize) | ((encoded[off + 1] as usize) << 8);
            frames.push(encoded[off + 2..off + 2 + flen].to_vec());
            off += 2 + flen;
        }

        let mut decoder = LinkerFecCodec::new(LinkerFecOptions::default()).unwrap();
        let mut out_buf = vec![0u8; decoder.options().max_decode_buffer_size()];
        let mut combined: Vec<u8> = Vec::new();
        let mut report = String::new();
        for idx in [2usize, 3, 4] {
            let decoded = decoder.try_decode_frame(&frames[idx], &mut out_buf).unwrap();
            match decoded {
                Some(d) => {
                    report.push_str(&format!("1:{}:{}", d.bytes_written, d.packet_count));
                    combined.extend_from_slice(&out_buf[..d.bytes_written]);
                }
                None => report.push('0'),
            }
            report.push(';');
        }
        emit_text("fec_linker.codec.multi.decode_report", &report);
        emit("fec_linker.codec.multi.decode_data", &combined);
        emit_text(
            "fec_linker.codec.multi.decode_recovered",
            &decoder.fec_recovered_packet_count().to_string(),
        );
    }

    // FecAlgorithm：中间符号 / 编码符号 / 修复符号 / 源系数 / TryDecode（symbol_size = 128，K = 3）
    {
        let symbol_size = 128usize;
        let k = 3usize;
        let mut sources: Vec<Vec<u8>> = Vec::new();
        for s in 0..k {
            let mut arr = vec![0u8; symbol_size];
            for i in 0..symbol_size {
                arr[i] = ((s * 37 + i * 5 + 1) & 0xff) as u8;
            }
            sources.push(arr);
        }
        let intermediate = FecAlgorithm::generate_intermediate_symbols(&sources, symbol_size).unwrap();
        let mut flat_intermediate = vec![0u8; intermediate.len() * symbol_size];
        for (i, sym) in intermediate.iter().enumerate() {
            flat_intermediate[i * symbol_size..(i + 1) * symbol_size].copy_from_slice(sym);
        }
        emit("fec_linker.alg.intermediate", &flat_intermediate);

        let esi = k;
        let enc_sym = FecAlgorithm::generate_encoding_symbol(k, &intermediate, esi).unwrap();
        emit("fec_linker.alg.encoding_symbol", &enc_sym);

        let mut enc_sym_flat = vec![0u8; symbol_size / 2];
        FecAlgorithm::generate_encoding_symbol_into(
            k,
            &flat_intermediate,
            symbol_size,
            esi,
            &mut enc_sym_flat,
        )
        .unwrap();
        emit("fec_linker.alg.encoding_symbol_flat", &enc_sym_flat);

        let mut repair_sym = vec![0u8; symbol_size];
        FecAlgorithm::generate_repair_symbol(k, &sources, esi, &mut repair_sym).unwrap();
        emit("fec_linker.alg.repair_symbol", &repair_sym);
        emit_text(
            "fec_linker.alg.repair_symbol_equals_encoding",
            if repair_sym == enc_sym { "true" } else { "false" },
        );

        let coefficients =
            FecAlgorithm::get_source_coefficients_for_encoding_symbol(k, esi).unwrap();
        emit("fec_linker.alg.coefficients", &coefficients);

        // TryDecode：[源 1, 修复 esi=3, 修复 esi=4] 恢复全部 3 个源符号
        let mut rep3 = vec![0u8; symbol_size];
        let mut rep4 = vec![0u8; symbol_size];
        FecAlgorithm::generate_repair_symbol(k, &sources, 3, &mut rep3).unwrap();
        FecAlgorithm::generate_repair_symbol(k, &sources, 4, &mut rep4).unwrap();
        let block_length = k * (symbol_size + 2);
        let received = vec![
            LinkerFecEncodedSymbol::new(1, block_length, symbol_size, k, 4, 1, true, &sources[1])
                .unwrap(),
            LinkerFecEncodedSymbol::new(1, block_length, symbol_size, k, 4, 3, true, &rep3)
                .unwrap(),
            LinkerFecEncodedSymbol::new(1, block_length, symbol_size, k, 4, 4, true, &rep4)
                .unwrap(),
        ];
        match FecAlgorithm::try_decode(k, symbol_size, &received).unwrap() {
            Some(recovered) => {
                emit_text("fec_linker.alg.try_decode", "ok");
                let mut flat_recovered = vec![0u8; k * symbol_size];
                for (i, sym) in recovered.iter().enumerate() {
                    flat_recovered[i * symbol_size..(i + 1) * symbol_size]
                        .copy_from_slice(&sym[..symbol_size]);
                }
                emit("fec_linker.alg.try_decode.data", &flat_recovered);
            }
            None => emit_text("fec_linker.alg.try_decode", "fail"),
        }
    }
}
