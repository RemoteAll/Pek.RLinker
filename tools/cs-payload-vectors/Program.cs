using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using linker.messenger;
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
        MemoryPackFormatterProvider.Register(new SignInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInResponseInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignCacheInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInListRequestInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInListResponseInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInIdsRequestInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInIdsResponseInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInIdsResponseItemInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInNamesResponseItemInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInUserIdsResponseItemInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInConfigSetNameInfoFormatter());
        MemoryPackFormatterProvider.Register(new SignInPushArgInfoFormatter());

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

        // ---- 消息级：MessageRequestWrap + MemoryPack payload 的整帧（对齐 TunnelClientMessengerAdapter / TunnelServerMessenger）----
        {
            var wanPortProtocol = new TunnelWanPortProtocolInfo
            {
                MachineId = "B",
                ProtocolType = TunnelWanPortProtocolType.Udp,
            };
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
                Configure = new Dictionary<string, string> { ["kcp"] = "1" },
            };
            byte[] wanPortProtocolPayload = MemoryPackSerializer.Serialize<TunnelWanPortProtocolInfo>(wanPortProtocol);
            byte[] infoPayload = MemoryPackSerializer.Serialize<TunnelTransportInfo>(info);

            static byte[] Frame(ushort messengerId, uint requestId, bool reply, byte[] payload)
            {
                var wrap = new MessageRequestWrap
                {
                    MessengerId = messengerId,
                    RequestId = requestId,
                    Reply = reply,
                    Payload = payload,
                };
                var arr = wrap.ToArray(out var length);
                var bytes = new byte[length];
                Array.Copy(arr, bytes, length);
                return bytes;
            }
            static byte[] RespFrame(MessageResponeCodes code, uint requestId, byte[] payload)
            {
                var wrap = new MessageResponseWrap
                {
                    Code = code,
                    RequestId = requestId,
                    Payload = payload,
                };
                var arr = wrap.ToArray(out var length);
                var bytes = new byte[length];
                Array.Copy(arr, bytes, length);
                return bytes;
            }

            // 客户端 → 服务端（TunnelClientMessengerAdapter：InfoForward/BeginForward = SendReply → Reply=true；Fail/Success = SendOnly → Reply=false）
            Emit("payload.frame.info_forward", Frame(2002, 0x11223344, true, wanPortProtocolPayload));
            Emit("payload.frame.begin_forward", Frame(2004, 0x11223345, true, infoPayload));
            Emit("payload.frame.fail_forward", Frame(2006, 0x11223347, false, infoPayload));
            Emit("payload.frame.success_forward", Frame(2008, 0x11223348, false, infoPayload));
            // 服务端 → 对端（TunnelServerMessenger：Info=SendReply → Reply=true；Begin/Fail/Success=SendOnly → Reply=false）
            Emit("payload.frame.info", Frame(2001, 0x11223346, true, wanPortProtocolPayload));
            Emit("payload.frame.begin", Frame(2003, 0x11223347, false, infoPayload));
            Emit("payload.frame.fail", Frame(2005, 0x11223348, false, infoPayload));
            Emit("payload.frame.success", Frame(2007, 0x11223349, false, infoPayload));
            // 响应帧：BeginForward 的回执 = Helper.TrueArray([1])；InfoForward 的回执 = TunnelTransportWanPortInfo
            Emit("payload.frame.resp.begin_true", RespFrame(MessageResponeCodes.OK, 0x11223345, new byte[] { 1 }));
            Emit("payload.frame.resp.info", RespFrame(MessageResponeCodes.OK, 0x11223344,
                MemoryPackSerializer.Serialize<TunnelTransportWanPortInfo>(local)));
            EmitText("payload.frame.helper.true", "01");
        }

        // ---- 登录（SignIn_V_1_3_1 = 13）：SignInfo + 响应（MemoryPack 的 JSON 字符串）----
        {
            var signInfo = new linker.messenger.signin.SignInfo
            {
                MachineId = "A",
                MachineName = "A-pc",
                GroupId = "default",
                Version = "1.0.0",
                Args = new Dictionary<string, string> { ["k"] = "v" },
            };
            byte[] signInfoPayload = MemoryPackSerializer.Serialize<linker.messenger.signin.SignInfo>(signInfo);
            Emit("payload.signin.sign_info", signInfoPayload);
            var reqWrap = new MessageRequestWrap
            {
                MessengerId = 13,
                RequestId = 0x11223350,
                Reply = true,
                Payload = signInfoPayload,
            };
            var reqArr = reqWrap.ToArray(out var reqLen);
            var reqBytes = new byte[reqLen];
            Array.Copy(reqArr, reqBytes, reqLen);
            Emit("payload.signin.request", reqBytes);

            var resp = new linker.messenger.signin.SignInResponseInfo
            {
                Status = true,
                MachineId = "A",
                IP = new IPEndPoint(IPAddress.Parse("192.168.1.10"), 1024),
                Msg = string.Empty,
            };
            // C# `resp.ToJson()`：System.Text.Json 默认（PascalCase 属性名、无空格、IPEndpoint 转 "ip:port"）
            var jsonOptions = new System.Text.Json.JsonSerializerOptions
            {
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
                Converters = { new linker.libs.json.IPEndpointJsonConverter() },
            };
            string respJson = System.Text.Json.JsonSerializer.Serialize(resp, jsonOptions);
            EmitText("payload.signin.resp.json", respJson);
            byte[] respPayload = MemoryPackSerializer.Serialize<string>(respJson);
            Emit("payload.signin.resp.payload", respPayload);
            var respWrap = new MessageResponseWrap
            {
                Code = MessageResponeCodes.OK,
                RequestId = 0x11223350,
                Payload = respPayload,
            };
            var respArr = respWrap.ToArray(out var respLen);
            var respBytes = new byte[respLen];
            Array.Copy(respArr, respBytes, respLen);
            Emit("payload.signin.resp.frame", respBytes);

            // ---- 第 68 步：SignInMessengerIds 其余消息（1 List / 4 SetNameForward / 14 Names / 15 PushArg / 20 UserIds）----
            var cacheWire = new linker.messenger.signin.SignCacheInfo
            {
                MachineId = "A",
                MachineName = "A-pc",
                Version = "v2.0.22",
                GroupId = "default",
                LastSignIn = default(DateTime),
                Args = new Dictionary<string, string> { ["userid"] = "u1", ["avatar"] = "av" },
                IP = new IPEndPoint(IPAddress.Parse("192.168.1.10"), 1024),
                Connected = true,
            };
            Emit("payload.signin.cacheinfo", MemoryPackSerializer.Serialize<linker.messenger.signin.SignCacheInfo>(cacheWire));
            var listReq = new linker.messenger.signin.SignInListRequestInfo { Page = 1, Size = 20, Name = "A", Ids = new[] { "A", "B" }, Asc = true, Prop = "Version" };
            Emit("payload.signin.list_req", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInListRequestInfo>(listReq));
            var listResp = new linker.messenger.signin.SignInListResponseInfo { Request = listReq, Count = 3, List = new List<linker.messenger.signin.SignCacheInfo> { cacheWire } };
            Emit("payload.signin.list_resp", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInListResponseInfo>(listResp));
            var idsReq = new linker.messenger.signin.SignInIdsRequestInfo { Page = 2, Size = 10, Name = "pc" };
            Emit("payload.signin.ids_req", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInIdsRequestInfo>(idsReq));
            var idsResp = new linker.messenger.signin.SignInIdsResponseInfo { Request = idsReq, Count = 1, List = new List<linker.messenger.signin.SignInIdsResponseItemInfo> { new linker.messenger.signin.SignInIdsResponseItemInfo { MachineId = "A", MachineName = "A-pc" } } };
            Emit("payload.signin.ids_resp", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInIdsResponseInfo>(idsResp));
            Emit("payload.signin.names", MemoryPackSerializer.Serialize(new List<linker.messenger.signin.SignInNamesResponseItemInfo> { new linker.messenger.signin.SignInNamesResponseItemInfo { MachineId = "A", MachineName = "A-pc", Online = true }, new linker.messenger.signin.SignInNamesResponseItemInfo { MachineId = "B", MachineName = "B-pc", Online = false } }));
            Emit("payload.signin.userids", MemoryPackSerializer.Serialize(new List<linker.messenger.signin.SignInUserIdsResponseItemInfo> { new linker.messenger.signin.SignInUserIdsResponseItemInfo { MachineId = "A", MachineName = "A-pc", UserId = "u1", Online = true } }));
            var setName = new linker.messenger.signin.SignInConfigSetNameInfo { Id = "A", Name = "A2", Avatar = "av" };
            Emit("payload.signin.setname", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInConfigSetNameInfo>(setName));
            var pushArg = new linker.messenger.signin.SignInPushArgInfo { Key = "k", Value = "v" };
            Emit("payload.signin.pusharg", MemoryPackSerializer.Serialize<linker.messenger.signin.SignInPushArgInfo>(pushArg));

        // ---- 直连消息 payload（2011/2013/2015/2017/2019/2021/2023/2025/2027）----
        var mesh = new linker.messenger.tunnel.TunnelMeshInfo { Enabled = true, Bandwidth = 10, MachineName = "M1" };
        Emit("payload.tunnel.mesh_info", MemoryPackSerializer.Serialize(mesh));
        var setRoute = new linker.messenger.tunnel.TunnelSetRouteLevelInfo { MachineId = "A", RouteLevelPlus = 2, PortMapWan = 1, PortMapLan = 3, InIp = IPAddress.Parse("192.168.1.10"), Mesh = mesh };
        Emit("payload.tunnel.set_route_level", MemoryPackSerializer.Serialize(setRoute));
        // 第 163 步：decenter "tunnel" 的载荷（`TunnelDecenter.GetData` = `TunnelRouteLevelInfo`，9 成员）
        var routeLevelInfo = new linker.messenger.tunnel.TunnelRouteLevelInfo
        {
            MachineId = "A",
            RouteLevel = 2,
            RouteLevelPlus = 1,
            NeedReboot = false,
            PortMapWan = 3,
            PortMapLan = 1,
            Net = new linker.messenger.tunnel.TunnelNetInfo { CountryCode = "CN", City = "SH", Lat = 31.2, Lon = 121.4, Isp = "CT", Nat = "Cone/PP/IPV4-1" },
            InIp = IPAddress.Parse("192.168.1.10"),
            Mesh = mesh
        };
        Emit("payload.tunnel.route_level_info", MemoryPackSerializer.Serialize(routeLevelInfo));
        var iface = new linker.messenger.tunnel.TunnelInterfaceInfo { Name = "eth0", Desc = "Intel", Mac = "AA-BB-CC-DD-EE-FF", Ips = new[] { IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fe80::1") } };
        Emit("payload.tunnel.interface_info", MemoryPackSerializer.Serialize(iface));
        var net = new linker.messenger.tunnel.TunnelLocalNetworkInfo { MachineId = "A", HostName = "A-pc", Lans = new[] { iface }, Routes = new[] { IPAddress.Parse("10.0.0.1") } };
        Emit("payload.tunnel.network_info", MemoryPackSerializer.Serialize(net));
        var item = new linker.tunnel.transport.TunnelTransportItemInfo { Name = "udp", Label = "UDP", ProtocolType = "udp", Disabled = false, Reverse = true, SSL = true, BufferSize = 4, Order = 1, Addr = Addrs.Ipv6 | Addrs.Ipv4 | Addrs.Lan, TunnelType = TunnelType.P2P, EnableAddr = true };
        Emit("payload.tunnel.transport_item", MemoryPackSerializer.Serialize(item));
        var itemSet = new linker.messenger.tunnel.TunnelTransportItemSetInfo
        {
            MachineId = "A",
            Data = new List<linker.tunnel.transport.TunnelTransportItemInfo>
            {
                item,
                new linker.tunnel.transport.TunnelTransportItemInfo { Name = "tcp", Label = "TCP", ProtocolType = "tcp", Disabled = true, Reverse = false, SSL = false, BufferSize = 2, Order = 9, Addr = Addrs.Ipv4, TunnelType = TunnelType.Relay, EnableAddr = false }
            }
        };
        Emit("payload.tunnel.transport_item_set", MemoryPackSerializer.Serialize(itemSet));
        var pm = new linker.upnp.PortMappingInfo { ClientIp = IPAddress.Parse("192.168.1.20"), PublicPort = 8080, PrivatePort = 80, ProtocolType = System.Net.Sockets.ProtocolType.Tcp, Enabled = true, Description = "desc", LeaseDuration = 3600, DeviceType = linker.upnp.DeviceType.Upnp, Deletable = true };
        Emit("payload.tunnel.port_mapping", MemoryPackSerializer.Serialize(pm));
        Emit("payload.tunnel.port_mapping_list", MemoryPackSerializer.Serialize(new List<linker.upnp.PortMappingInfo> { pm }));
        Emit("payload.tunnel.kvp_upnp_add", MemoryPackSerializer.Serialize(new KeyValuePair<string, linker.upnp.PortMappingInfo>("A", pm)));
        Emit("payload.tunnel.kvp_upnp_del", MemoryPackSerializer.Serialize(new KeyValuePair<string, KeyValuePair<int, System.Net.Sockets.ProtocolType>>("A", new KeyValuePair<int, System.Net.Sockets.ProtocolType>(8080, System.Net.Sockets.ProtocolType.Udp))));
        Emit("payload.tunnel.bind_ips", MemoryPackSerializer.Serialize(new List<string> { "192.168.1.10", "10.0.0.1" }));
        }
    }
}
