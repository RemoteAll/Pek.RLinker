using System;
using System.Collections.Generic;
using System.Text;
using linker.fec;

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
    }
}
