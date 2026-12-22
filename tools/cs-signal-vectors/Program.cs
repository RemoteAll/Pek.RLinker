using System;
using System.Text;
using linker.messenger;

namespace CsSignalVectors;

/// <summary>
/// 打印 linker.messenger 信令帧（MessageRequestWrap / MessageResponseWrap）的黄金向量，
/// 与 Rust `crates/rlinker-core/examples/signal_vectors.rs` 逐行对比（tools/align-cs-signal.ps1）。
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

    private static void Main()
    {
        EmitText("signal.req.type_request", ((byte)MessageTypes.REQUEST).ToString());
        EmitText("signal.resp.type_response", ((byte)MessageTypes.RESPONSE).ToString());
        EmitText("signal.code.ok", ((byte)MessageResponeCodes.OK).ToString());
        EmitText("signal.code.not_connect", ((byte)MessageResponeCodes.NOT_CONNECT).ToString());
        EmitText("signal.code.not_found", ((byte)MessageResponeCodes.NOT_FOUND).ToString());
        EmitText("signal.code.timeout", ((byte)MessageResponeCodes.TIMEOUT).ToString());
        EmitText("signal.code.error", ((byte)MessageResponeCodes.ERROR).ToString());

        // 请求帧：MessengerId=2003(Begin) RequestId=0x01020304 Reply=true payload=aa bb cc
        {
            var wrap = new MessageRequestWrap
            {
                MessengerId = 2003,
                RequestId = 0x01020304,
                Reply = true,
                Payload = new byte[] { 0xaa, 0xbb, 0xcc },
            };
            var arr = wrap.ToArray(out var length);
            var bytes = new byte[length];
            Array.Copy(arr, bytes, length);
            Emit("signal.req.encode.1", bytes);

            var parsed = new MessageRequestWrap();
            parsed.FromArray(bytes.AsMemory(4, length - 4));
            EmitText("signal.req.decode.1.reply", parsed.Reply ? "true" : "false");
            EmitText("signal.req.decode.1.request_id", parsed.RequestId.ToString());
            EmitText("signal.req.decode.1.messenger_id", parsed.MessengerId.ToString());
            Emit("signal.req.decode.1.payload", parsed.Payload.ToArray());
        }

        // 请求帧：无回复、空荷载、MessengerId=2099(None)
        {
            var wrap = new MessageRequestWrap
            {
                MessengerId = 2099,
                RequestId = 0,
                Reply = false,
                Payload = Array.Empty<byte>(),
            };
            var arr = wrap.ToArray(out var length);
            var bytes = new byte[length];
            Array.Copy(arr, bytes, length);
            Emit("signal.req.encode.2", bytes);
        }

        // 响应帧：OK + payload 01 02 03 04 05
        {
            var wrap = new MessageResponseWrap
            {
                Code = MessageResponeCodes.OK,
                RequestId = 0x0a0b0c0d,
                Payload = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 },
            };
            var arr = wrap.ToArray(out var length);
            var bytes = new byte[length];
            Array.Copy(arr, bytes, length);
            Emit("signal.resp.encode.1", bytes);

            var parsed = new MessageResponseWrap();
            parsed.FromArray(bytes.AsMemory(4, length - 4));
            EmitText("signal.resp.decode.1.code", ((byte)parsed.Code).ToString());
            EmitText("signal.resp.decode.1.request_id", parsed.RequestId.ToString());
            Emit("signal.resp.decode.1.payload", parsed.Payload.ToArray());
        }

        // 响应帧：ERROR + 空荷载
        {
            var wrap = new MessageResponseWrap
            {
                Code = MessageResponeCodes.ERROR,
                RequestId = 1,
                Payload = Array.Empty<byte>(),
            };
            var arr = wrap.ToArray(out var length);
            var bytes = new byte[length];
            Array.Copy(arr, bytes, length);
            Emit("signal.resp.encode.2", bytes);
        }
    }
}
