using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using linker.messenger.serializer.memorypack;
using linker.messenger.tunnel;
using linker.tunnel.connection;
using linker.tunnel.transport;
using linker.tunnel.wanport;
using linker.upnp;
using MemoryPack;

namespace CsPayloadVectors;

/// <summary>
/// 打印 C# MemoryPack 序列化的打洞信令 payload 黄金向量（真 formatter 代码 + 真 MemoryPack 库），
/// 与 Rust `crates/rlinker-core/examples/payload_vectors.rs` 逐行对比（tools/align-cs-payload.ps1）。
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
        MemoryPackFormatterProvider.Register(new IPEndPointFormatter());
        MemoryPackFormatterProvider.Register(new IPAddressFormatter());
        MemoryPackFormatterProvider.Register(new TunnelWanPortProtocolInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelTransportWanPortInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelTransportInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelTransportItemInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelRouteLevelInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelRelayInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelNetworkInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelInterfaceInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelNetInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelSetRouteLevelInfoFormatter());
        MemoryPackFormatterProvider.Register(new TunnelTransportItemSetInfoFormatter());
        MemoryPackFormatterProvider.Register(new PortMappingInfoFormatter());

        // ---- 原始类型（先看 MemoryPack 基础编码）----
        Emit("payload.u8", MemoryPackSerializer.Serialize<byte>(0x7f));
        Emit("payload.u16", MemoryPackSerializer.Serialize<ushort>(0x1234));
        Emit("payload.u32", MemoryPackSerializer.Serialize<uint>(0x0a0b0c0d));
        Emit("payload.i32", MemoryPackSerializer.Serialize<int>(-2));
        Emit("payload.bool", MemoryPackSerializer.Serialize<bool>(true));
        Emit("payload.string.empty", MemoryPackSerializer.Serialize<string>(""));
        Emit("payload.string.ascii", MemoryPackSerializer.Serialize<string>("B"));
        Emit("payload.string.ascii2", MemoryPackSerializer.Serialize<string>("BC"));
        Emit("payload.string.cn", MemoryPackSerializer.Serialize<string>("中"));
        Emit("payload.string.mixed", MemoryPackSerializer.Serialize<string>("中a"));
        Emit("payload.string.emoji", MemoryPackSerializer.Serialize<string>("😀"));
        Emit("payload.string.null", MemoryPackSerializer.Serialize<string>(null));
        Emit("payload.i32arr.empty", MemoryPackSerializer.Serialize<int[]>(Array.Empty<int>()));
        Emit("payload.i32arr.null", MemoryPackSerializer.Serialize<int[]>(null));

        // ---- TunnelWanPortProtocolInfo（messenger 2001 Info）----
        {
            var info = new TunnelWanPortProtocolInfo
            {
                MachineId = "B",
                ProtocolType = TunnelWanPortProtocolType.Udp,
            };
            var bytes = MemoryPackSerializer.Serialize<TunnelWanPortProtocolInfo>(info);
            Emit("payload.wanport_protocol_info", bytes);
            var back = MemoryPackSerializer.Deserialize<TunnelWanPortProtocolInfo>(bytes);
            EmitText("payload.wanport_protocol_info.back",
                $"{back.MachineId},{((byte)back.ProtocolType)}");
        }

        // ---- TunnelTransportWanPortInfo（打洞端点信息）----
        {
            var v = new TunnelTransportWanPortInfo
            {
                Local = new IPEndPoint(IPAddress.Parse("192.168.1.10"), 1024),
                Remote = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 5000),
                LocalIps = new[] { IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fe80::1") },
                RouteLevel = 2,
                MachineId = "B",
                MachineName = "B-pc",
                PortMapWan = 0,
                PortMapLan = 0,
                PredictPorts = new[] { 5000, 5001, 5002 },
            };
            var bytes = MemoryPackSerializer.Serialize<TunnelTransportWanPortInfo>(v);
            Emit("payload.wanport_info", bytes);
            var back = MemoryPackSerializer.Deserialize<TunnelTransportWanPortInfo>(bytes);
            EmitText("payload.wanport_info.back",
                $"{back.Local}/{back.Remote}/{back.LocalIps.Length}/{back.RouteLevel}/{back.MachineId}/{back.MachineName}/{back.PredictPorts.Length}");
        }

        // ---- TunnelTransportInfo（messenger 2003 Begin / 2005 Fail / 2007 Success）----
        {
            var local = new TunnelTransportWanPortInfo
            {
                Local = new IPEndPoint(IPAddress.Parse("192.168.1.10"), 1024),
                Remote = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 5000),
                LocalIps = new[] { IPAddress.Parse("192.168.1.10") },
                RouteLevel = 1,
                MachineId = "B",
                MachineName = "B-pc",
                PortMapWan = 0,
                PortMapLan = 0,
                PredictPorts = new[] { 5001 },
            };
            var info = new TunnelTransportInfo
            {
                Local = local,
                Remote = null,
                TransactionId = "B@3735928559",
                TransportType = TunnelProtocolType.Udp,
                TransportName = "UdpP2PNAT",
                Direction = TunnelDirection.Forward,
                SSL = true,
                BufferSize = 3,
                FlowId = 0xdeadbeef,
                Configure = new Dictionary<string, string>
                {
                    ["fec"] = "[{\"SourceSymbols\":10,\"RepairSymbols\":4}]",
                    ["kcp"] = "1",
                },
            };
            var bytes = MemoryPackSerializer.Serialize<TunnelTransportInfo>(info);
            Emit("payload.transport_info", bytes);
            var back = MemoryPackSerializer.Deserialize<TunnelTransportInfo>(bytes);
            EmitText("payload.transport_info.back",
                $"{back.Local?.MachineId}/{back.Remote == null}/{(byte)back.TransportType}/{back.TransportName}/{(byte)back.Direction}/{back.SSL}/{back.BufferSize}/{back.FlowId}/{back.Configure.Count}/{back.TransactionId}");
        }

        // ---- null 对象（WriteNullObjectHeader）----
        {
            var bytes = MemoryPackSerializer.Serialize<TunnelTransportInfo>(null);
            Emit("payload.transport_info.null", bytes);
        }
    }
}
