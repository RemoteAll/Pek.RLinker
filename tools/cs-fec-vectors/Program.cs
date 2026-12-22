using System;
using System.Collections.Generic;
using System.Text;
using linker.fec;
using linker.fec.Internal;

namespace CsFecVectors;

/// <summary>
/// 打印 linker.fec 的黄金向量（key=value 行），与 Rust `crates/rlinker-core/examples/fec_linker_vectors.rs` 逐行对比。
/// 只覆盖第 1 步已移植的部分：LinkerFecOptions + LinkerFecEncodedSymbol（帧格式）。
/// </summary>
internal static class Program
{
    private static void Emit(string key, byte[] bytes)
    {
        var sb = new StringBuilder(key);
        sb.Append('=');
        foreach (var b in bytes) sb.Append(b.ToString("x2"));
        Console.WriteLine(sb.ToString());
    }

    private static void EmitText(string key, string value)
    {
        Console.WriteLine($"{key}={value}");
    }

    private static string ToHex(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }

    private static void Main()
    {
        var o = new LinkerFecOptions();

        EmitText("fec_linker.options.symbol_size", o.SymbolSize.ToString());
        EmitText("fec_linker.options.source_symbols_per_block", o.SourceSymbolsPerBlock.ToString());
        EmitText("fec_linker.options.repair_symbols_per_block", o.RepairSymbolsPerBlock.ToString());
        EmitText("fec_linker.options.max_decoder_blocks", o.MaxDecoderBlocks.ToString());
        EmitText("fec_linker.options.max_skip_blocks", o.MaxSkipBlocks.ToString());
        EmitText("fec_linker.options.max_source_encoded", o.MaxSourceSymbolsPerEncodedBlock.ToString());
        EmitText("fec_linker.options.max_repair_encoded", o.MaxRepairSymbolsPerEncodedBlock.ToString());
        EmitText("fec_linker.options.max_encode_buffer_size", o.MaxEncodeBufferSize.ToString());
        EmitText("fec_linker.options.max_decode_buffer_size", o.MaxDecodeBufferSize.ToString());
        EmitText("fec_linker.constants.min_symbol_size", LinkerFecOptions.MinSymbolSize.ToString());
        EmitText("fec_linker.constants.max_symbol_size", LinkerFecOptions.MaxSymbolSize.ToString());
        EmitText("fec_linker.constants.header_size", LinkerFecEncodedSymbol.HeaderSize.ToString());
        EmitText("fec_linker.repair_count(3)", o.GetRepairSymbolsForSourceCount(3).ToString());

        // repair profile 插值（1..10）
        var profile = new LinkerFecOptions
        {
            RepairProfile = new List<LinkerFecRepairProfilePoint>
            {
                new LinkerFecRepairProfilePoint(2, 1),
                new LinkerFecRepairProfilePoint(6, 3),
                new LinkerFecRepairProfilePoint(10, 5),
            },
        };
        var parts = new List<string>();
        for (var k = 1; k <= 10; k++) parts.Add(profile.GetRepairSymbolsForSourceCount(k).ToString());
        EmitText("fec_linker.profile.repair(1..10)", string.Join(",", parts));

        // 源符号帧
        var src = new LinkerFecEncodedSymbol(
            0x01020304UL, 0, 1428, 10, 2, 3, true, new byte[] { 0xaa, 0xbb, 0xcc });
        Emit("fec_linker.frame.src", src.ToArray());

        // 修复符号帧（symbolId = 10 + 1 = 11）
        var rep = new LinkerFecEncodedSymbol(
            7UL, 0, 1428, 10, 2, 11, false, new byte[] { 1, 2, 3, 4 });
        Emit("fec_linker.frame.repair", rep.ToArray());

        // 解析回来
        var parsedSrc = LinkerFecEncodedSymbol.Parse(src.ToArray(), o);
        EmitText("fec_linker.parse.src.block_id", parsedSrc.BlockId.ToString());
        EmitText("fec_linker.parse.src.symbol_id", parsedSrc.SymbolId.ToString());
        EmitText("fec_linker.parse.src.source_symbol_count", parsedSrc.SourceSymbolCount.ToString());
        EmitText("fec_linker.parse.src.repair_symbol_count", parsedSrc.RepairSymbolCount.ToString());
        EmitText("fec_linker.parse.src.is_final_block", parsedSrc.IsFinalBlock ? "true" : "false");
        EmitText("fec_linker.parse.src.is_repair", parsedSrc.IsRepair ? "true" : "false");
        Emit("fec_linker.parse.src.payload", parsedSrc.Payload.ToArray());
        EmitText("fec_linker.parse.src.block_length", parsedSrc.BlockLength.ToString());

        var parsedRep = LinkerFecEncodedSymbol.Parse(rep.ToArray(), o);
        EmitText("fec_linker.parse.repair.symbol_id", parsedRep.SymbolId.ToString());
        EmitText("fec_linker.parse.repair.is_repair", parsedRep.IsRepair ? "true" : "false");
        EmitText("fec_linker.parse.repair.block_id", parsedRep.BlockId.ToString());
        Emit("fec_linker.parse.repair.payload", parsedRep.Payload.ToArray());
        EmitText("fec_linker.parse.repair.block_length", parsedRep.BlockLength.ToString());

        // ---- Internal 数学层（第 2 步）----
        var p10 = FecParameters.ForSourceSymbolCount(10);
        EmitText("fec_linker.params(k=10)",
            $"{p10.KPrime},{p10.J},{p10.S},{p10.H},{p10.W},{p10.L},{p10.P},{p10.P1},{p10.U},{p10.B}");
        var p3 = FecParameters.ForSourceSymbolCount(3);
        EmitText("fec_linker.params(k=3)",
            $"{p3.KPrime},{p3.J},{p3.S},{p3.H},{p3.W},{p3.L},{p3.P},{p3.P1},{p3.U},{p3.B}");

        var t0 = FecGenerators.Tuple(p10, 0);
        EmitText("fec_linker.tuple(k=10,id=0)", $"{t0.D},{t0.A},{t0.B},{t0.D1},{t0.A1},{t0.B1}");
        var t3 = FecGenerators.Tuple(p10, 3);
        EmitText("fec_linker.tuple(k=10,id=3)", $"{t3.D},{t3.A},{t3.B},{t3.D1},{t3.A1},{t3.B1}");

        EmitText("fec_linker.rand(12345,0..2,1000)",
            $"{FecGenerators.Rand(12345,0,1000)},{FecGenerators.Rand(12345,1,1000)},{FecGenerators.Rand(12345,2,1000)}");
        EmitText("fec_linker.deg(123456,17)", FecGenerators.Deg(123456, 17).ToString());

        EmitText("fec_linker.gf.mul(0x57,0x83)", GaloisField256.Multiply(0x57, 0x83).ToString());
        EmitText("fec_linker.gf.inv(0x57)", GaloisField256.Inverse(0x57).ToString());
        EmitText("fec_linker.gf.div(0x57,0x83)", GaloisField256.Divide(0x57, 0x83).ToString());
        EmitText("fec_linker.gf.alpha_power(100)", GaloisField256.AlphaPower(100).ToString());

        int rows = p10.S + p10.H, cols = p10.L;
        var mat = new byte[rows * cols];
        FecMatrix.BuildPrecodeRows(p10, mat, rows, cols);
        Emit("fec_linker.precode_rows(k=10)", mat);
        var encRow0 = new byte[cols];
        FecMatrix.BuildEncodingRow(p10, 0, encRow0);
        Emit("fec_linker.encoding_row(k=10,id=0)", encRow0);
        var encRow3 = new byte[cols];
        FecMatrix.BuildEncodingRow(p10, 3, encRow3);
        Emit("fec_linker.encoding_row(k=10,id=3)", encRow3);

        var m4 = new byte[] { 2, 1, 0, 0, 0, 3, 1, 0, 0, 0, 4, 1, 1, 0, 0, 5 };
        try
        {
            var inv4 = GaloisMatrix.Invert(m4, 4);
            Emit("fec_linker.galois.invert(4x4)", inv4);
        }
        catch (Exception)
        {
            EmitText("fec_linker.galois.invert(4x4)", "singular");
        }

        var sm = new byte[] { 1, 1, 1, 2 };
        var sv = new byte[] { 3, 5 };
        if (LinearSystemSolver.TrySolve(sm, 2, 2, sv, 1, out var syms))
            EmitText("fec_linker.solver.2x2", $"{syms[0][0]},{syms[1][0]}");
        else
            EmitText("fec_linker.solver.2x2", "fail");

        // ---- 编解码（第 3 步）----
        static byte[] BuildRecords(params int[] lengths)
        {
            var total = 0;
            foreach (var len in lengths) total += 2 + len;
            var buf = new byte[total];
            var off = 0;
            var seed = 1;
            foreach (var len in lengths)
            {
                buf[off] = (byte)(len & 0xFF);
                buf[off + 1] = (byte)(len >> 8);
                off += 2;
                for (var i = 0; i < len; i++)
                {
                    buf[off + i] = (byte)((seed * 7 + i * 3) & 0xFF);
                }
                off += len;
                seed++;
            }
            return buf;
        }

        static byte[] Repeat(byte value, int count)
        {
            var arr = new byte[count];
            for (var i = 0; i < count; i++) arr[i] = value;
            return arr;
        }

        // 单源快路径（1 条记录，K=1 默认 repair=2? 见下：K=1 时 GetRepairSymbolsForSourceCount(1)=2，不走快路径）
        // → 用维修数=1 的 options 触发单源路径（repair_profile 只有 (1,1) 且 source_symbols_per_block 至少 2）
        var singleOpts = new LinkerFecOptions
        {
            SourceSymbolsPerBlock = 4,
            RepairSymbolsPerBlock = 1,
        };
        using (var codec = new LinkerFecCodec(singleOpts))
        {
            var raw = BuildRecords(20);
            var enc = new byte[codec.Options.MaxEncodeBufferSize];
            var written = codec.EncodePacket(raw, enc, out var pc, isFinalPacket: true);
            var encoded = new byte[written];
            Array.Copy(enc, encoded, written);
            Emit("fec_linker.codec.single.encode", encoded);
            EmitText("fec_linker.codec.single.packets", pc.ToString());

            // 只喂第 2 帧（修复符号）→ 单源快路径恢复
            var f1len = encoded[0] | (encoded[1] << 8);
            var f2off = 2 + f1len;
            var f2len = encoded[f2off] | (encoded[f2off + 1] << 8);
            var frame2 = new byte[f2len];
            Array.Copy(encoded, f2off + 2, frame2, 0, f2len);
            using var decoder = new LinkerFecCodec(singleOpts);
            var outBuf = new byte[decoder.Options.MaxDecodeBufferSize];
            var ok = decoder.TryDecodeFrame(frame2, outBuf, out var bw, out var outPc);
            EmitText("fec_linker.codec.single.decode_repair", ok ? "ok" : "no");
            EmitText("fec_linker.codec.single.decode_repair.bytes", bw.ToString());
            EmitText("fec_linker.codec.single.decode_repair.packets", outPc.ToString());
            EmitText("fec_linker.codec.single.decode_repair.recovered", decoder.FecRecoveredPacketCount.ToString());
            var ob = new byte[bw];
            Array.Copy(outBuf, ob, bw);
            Emit("fec_linker.codec.single.decode_repair.data", ob);
        }

        // 多源（3 条记录：30 / 90 / 20 字节）+ 丢 2 个源符号后由修复恢复
        using (var codec = new LinkerFecCodec())
        {
            var raw = BuildRecords(30, 90, 20);
            var enc = new byte[codec.Options.MaxEncodeBufferSize];
            var written = codec.EncodePacket(raw, enc, out var pc, isFinalPacket: true);
            var encoded = new byte[written];
            Array.Copy(enc, encoded, written);
            Emit("fec_linker.codec.multi.encode", encoded);
            EmitText("fec_linker.codec.multi.packets", pc.ToString());

            // 拆帧
            var frames = new List<byte[]>();
            var off = 0;
            while (off < encoded.Length)
            {
                var flen = encoded[off] | (encoded[off + 1] << 8);
                var f = new byte[flen];
                Array.Copy(encoded, off + 2, f, 0, flen);
                frames.Add(f);
                off += 2 + flen;
            }

            using var decoder = new LinkerFecCodec();
            var outBuf = new byte[decoder.Options.MaxDecodeBufferSize];
            var combined = new List<byte>();
            var report = new StringBuilder();
            foreach (var idx in new[] { 2, 3, 4 })
            {
                var ok = decoder.TryDecodeFrame(frames[idx], outBuf, out var bw, out var opc);
                report.Append(ok ? $"1:{bw}:{opc}" : "0");
                if (ok)
                {
                    for (var i = 0; i < bw; i++) combined.Add(outBuf[i]);
                }
                report.Append(';');
            }
            EmitText("fec_linker.codec.multi.decode_report", report.ToString());
            Emit("fec_linker.codec.multi.decode_data", combined.ToArray());
            EmitText("fec_linker.codec.multi.decode_recovered", decoder.FecRecoveredPacketCount.ToString());
        }

        // FecAlgorithm：中间符号 / 编码符号 / 修复符号 / 源系数 / TryDecode（symbol_size = 128，K = 3）
        {
            const int symbolSize = 128;
            const int k = 3;
            var sources = new byte[k][];
            for (var s = 0; s < k; s++)
            {
                var arr = new byte[symbolSize];
                for (var i = 0; i < symbolSize; i++) arr[i] = (byte)((s * 37 + i * 5 + 1) & 0xFF);
                sources[s] = arr;
            }

            var intermediate = FecAlgorithm.GenerateIntermediateSymbols(sources, symbolSize);
            var flatIntermediate = new byte[intermediate.Length * symbolSize];
            for (var i = 0; i < intermediate.Length; i++)
                Array.Copy(intermediate[i], 0, flatIntermediate, i * symbolSize, symbolSize);
            Emit("fec_linker.alg.intermediate", flatIntermediate);

            var esi = k; // 第一个修复符号
            var encSym = new byte[symbolSize];
            FecAlgorithm.GenerateEncodingSymbol(k, intermediate, esi, encSym);
            Emit("fec_linker.alg.encoding_symbol", encSym);

            var encSymFlat = new byte[symbolSize / 2];
            FecAlgorithm.GenerateEncodingSymbol(k, flatIntermediate, symbolSize, esi, encSymFlat);
            Emit("fec_linker.alg.encoding_symbol_flat", encSymFlat);

            var repairSym = new byte[symbolSize];
            FecAlgorithm.GenerateRepairSymbol(k, sources, esi, repairSym);
            Emit("fec_linker.alg.repair_symbol", repairSym);
            EmitText("fec_linker.alg.repair_symbol_equals_encoding",
                ToHex(repairSym) == ToHex(encSym) ? "true" : "false");

            var coefficients = FecAlgorithm.GetSourceCoefficientsForEncodingSymbol(k, esi);
            Emit("fec_linker.alg.coefficients", coefficients);

            // TryDecode：给 [源 1, 修复 esi=3, 修复 esi=4]，应恢复全部 3 个源符号
            var rep3 = new byte[symbolSize];
            var rep4 = new byte[symbolSize];
            FecAlgorithm.GenerateRepairSymbol(k, sources, 3, rep3);
            FecAlgorithm.GenerateRepairSymbol(k, sources, 4, rep4);
            var blockLength = k * (symbolSize + 2);
            var received = new List<LinkerFecEncodedSymbol>
            {
                new LinkerFecEncodedSymbol(1, blockLength, symbolSize, k, 4, 1, true, sources[1]),
                new LinkerFecEncodedSymbol(1, blockLength, symbolSize, k, 4, 3, true, rep3),
                new LinkerFecEncodedSymbol(1, blockLength, symbolSize, k, 4, 4, true, rep4),
            };
            if (FecAlgorithm.TryDecode(k, symbolSize, received, out var recovered))
            {
                EmitText("fec_linker.alg.try_decode", "ok");
                var flatRecovered = new byte[k * symbolSize];
                for (var i = 0; i < k; i++)
                    Array.Copy(recovered[i], 0, flatRecovered, i * symbolSize, symbolSize);
                Emit("fec_linker.alg.try_decode.data", flatRecovered);
            }
            else
            {
                EmitText("fec_linker.alg.try_decode", "fail");
            }
            _ = Repeat(0, 1);
        }
    }
}
