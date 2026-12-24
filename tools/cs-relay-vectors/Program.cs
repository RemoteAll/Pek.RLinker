// relay（中继）线格式黄金向量（C# 侧）：
// 真 `RelaySerializer.cs` + 真 `Crypto.cs`（AesCrypto = AES-128-CBC + ANSIX923）+ 真 MemoryPack 1.21.3。
// 输出 `relay.*` 行；Rust 侧 examples/relay_vectors.rs 对称输出，align 脚本逐行对比。
using System.Text;
using linker.libs;
using linker.messenger.relay.messenger;
using linker.messenger.node;
using linker.messenger.relay.server;
using linker.messenger.serializer.memorypack;
using linker.messenger.wlist;
using linker.tunnel.connection;
using linker.tunnel.transport;
using MemoryPack;

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");
static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

MemoryPackFormatterProvider.Register(new RelayMessageInfoFormatter());
MemoryPackFormatterProvider.Register(new RelayAskResultInfoFormatter());
MemoryPackFormatterProvider.Register(new RelayServerNodeStoreInfoFormatter());
MemoryPackFormatterProvider.Register(new RelayServerNodeReportInfoFormatter());
MemoryPackFormatterProvider.Register(new RelayServerNodeReportInfoFormatterOld());
MemoryPackFormatterProvider.Register(new NodeShareInfoFormatter());
MemoryPackFormatterProvider.Register(new IPEndPointFormatter());
MemoryPackFormatterProvider.Register(new MastersRequestInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterConnInfoFormatter());
MemoryPackFormatterProvider.Register(new MastersResponseInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterDenyStoreRequestInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterDenyStoreResponseInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterDenyStoreInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterDenyAddInfoFormatter());
MemoryPackFormatterProvider.Register(new MasterDenyDelInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.UpdaterInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.UpdaterInfo170Formatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseServerNodeReportInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseServerNodeStoreInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseServerNodeReportInfoOldFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.IPAddressFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseAddInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseAddResultInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseAddForwardInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseRemoveForwardInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseProxyInfoFormatter());
MemoryPackFormatterProvider.Register(new linker.messenger.serializer.memorypack.ReverseInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListAddInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListDelInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListPageRequestInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListPageResultInfoFormatter());
MemoryPackFormatterProvider.Register(new WhiteListOrderStatusInfoFormatter());

// ---- RelayMessageInfo{Type, FlowId, FromId, ToId, MasterId} ----
{
    var v = new RelayMessageInfo
    {
        Type = RelayMessengerType.Ask,
        FlowId = 0x0102030405060708UL,
        FromId = "A",
        ToId = "B",
        MasterId = "M",
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("relay.msg.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<RelayMessageInfo>(bytes);
    Emit("relay.msg.roundtrip", $"{back.Type}/{back.FlowId}/{back.FromId}/{back.ToId}/{back.MasterId}");
    Emit("relay.msg.null_hex", Hex(MemoryPackSerializer.Serialize<RelayMessageInfo>(null)));
    var d = new RelayMessageInfo { Type = RelayMessengerType.Answer, FromId = "", ToId = "中", MasterId = "" };
    Emit("relay.msg.answer_hex", Hex(MemoryPackSerializer.Serialize(d)));
}

// ---- RelayServerNodeStoreInfo（20 个成员） ----
{
    var v = new RelayServerNodeStoreInfo
    {
        NodeId = "N1",
        Name = "n1",
        Host = "1.2.3.4:1802",
        Protocol = TunnelProtocolType.Tcp,
        Connections = 3,
        Bandwidth = 100,
        DataEachMonth = 1024,
        DataRemain = 1099511627776L,
        Url = "https://u",
        Logo = "https://l",
        MasterKey = "k",
        Version = "1.0",
        ConnectionsRatio = 1,
        BandwidthRatio = 0.5,
        MasterCount = 2,
        Id = 7,
        BandwidthEach = 50,
        Public = true,
        LastTicks = 123456,
        Manageable = false,
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("relay.node.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<RelayServerNodeStoreInfo>(bytes);
    Emit("relay.node.roundtrip", $"{back.NodeId}/{back.Name}/{back.Host}/{back.Protocol}/{back.Connections}/{back.Bandwidth}/{back.DataEachMonth}/{back.DataRemain}/{back.Url}/{back.Logo}/{back.MasterKey}/{back.Version}/{back.ConnectionsRatio}/{back.BandwidthRatio}/{back.MasterCount}/{back.Id}/{back.BandwidthEach}/{back.Public}/{back.LastTicks}/{back.Manageable}");
    Emit("relay.node.null_hex", Hex(MemoryPackSerializer.Serialize<RelayServerNodeStoreInfo>(null)));
    var p = new RelayServerNodeStoreInfo { NodeId = "N2", Protocol = TunnelProtocolType.Udp };
    Emit("relay.node.udp_hex", Hex(MemoryPackSerializer.Serialize(p)));
}

// ---- RelayAskResultInfo{MasterId, Nodes}（Info 不上线） ----
{
    var node = new RelayServerNodeStoreInfo { NodeId = "N1", Name = "n1", Host = "1.2.3.4:1802", Protocol = TunnelProtocolType.Tcp, Id = 1 };
    var v = new RelayAskResultInfo
    {
        MasterId = "M",
        Nodes = new List<RelayServerNodeStoreInfo> { node },
        Info = new RelayInfo { NodeId = "N1", MasterId = "M", Host = "h" },
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("relay.ask.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<RelayAskResultInfo>(bytes);
    Emit("relay.ask.roundtrip", $"{back.MasterId}/{back.Nodes.Count}/{back.Nodes[0].NodeId}/{back.Info == null}");
    var empty = new RelayAskResultInfo { MasterId = "M" };
    Emit("relay.ask.empty_hex", Hex(MemoryPackSerializer.Serialize(empty)));
    Emit("relay.ask.null_hex", Hex(MemoryPackSerializer.Serialize<RelayAskResultInfo>(null)));
}

// ---- 握手加密：CryptoFactory.CreateSymmetric(Helper.GlobalString) = AesCrypto("snltty", ANSIX923) ----
{
    var crypto = CryptoFactory.CreateSymmetric(Helper.GlobalString);
    var plain = new byte[16];
    for (int i = 0; i < 16; i++) plain[i] = (byte)i;
    var enc = crypto.Encode(plain);
    Emit("relay.crypto.enc16.hex", Hex(enc));
    Emit("relay.crypto.enc16.len", enc.Length.ToString());
    Emit("relay.crypto.dec16.hex", Hex(crypto.Decode(enc).ToArray()));

    var small = Encoding.UTF8.GetBytes("rlinker-relay");
    var enc2 = crypto.Encode(small);
    Emit("relay.crypto.enc_str.hex", Hex(enc2));
    Emit("relay.crypto.dec_str", Encoding.UTF8.GetString(crypto.Decode(enc2).Span));

    var enc3 = crypto.Encode(Array.Empty<byte>());
    Emit("relay.crypto.enc_empty.hex", Hex(enc3));
}

// ---- 握手首包：`[2][len u32 LE][密文]`（TransportRelay.SendMessage） ----
{
    var crypto = Core_Crypto();
    var msg = new RelayMessageInfo
    {
        Type = RelayMessengerType.Ask,
        FlowId = 0x0102030405060708UL,
        FromId = "A",
        ToId = "B",
        MasterId = "M",
    };
    var sendBytes = crypto.Encode(MemoryPackSerializer.Serialize(msg));
    var frame = new byte[5 + sendBytes.Length];
    frame[0] = 2; // ResolverType.Relay
    BitConverter.GetBytes(sendBytes.Length).CopyTo(frame, 1);
    sendBytes.CopyTo(frame, 5);
    Emit("relay.handshake.hex", Hex(frame));
}

// ---- 2103 Ask 请求体：`serializer.Serialize((RemoteMachineId, TransactionId, FlowId))` ----
{
    try
    {
        var t = ("B", "tuntap@1", 0x05060708u);
        var bytes = MemoryPackSerializer.Serialize(t);
        Emit("relay.ask.tuple_hex", Hex(bytes));
    }
    catch (Exception ex)
    {
        Emit("relay.ask.tuple_err", ex.GetType().Name);
    }
}

// ---- 2112 GetCache 请求体：`serializer.Serialize((key, NodeId))` ----
{
    var t2 = ("A->B->7", "node-1");
    var bytes = MemoryPackSerializer.Serialize(t2);
    Emit("relay.getcache.tuple_hex", Hex(bytes));
}

// ---- 2135 Report 载荷：RelayServerNodeReportInfo（15 个成员） ----
{
    var info = new RelayServerNodeReportInfo
    {
        NodeId = "node-1",
        Name = "n1",
        Host = "1.2.3.4:1802",
        Protocol = TunnelProtocolType.Tcp,
        Connections = 10,
        Bandwidth = 100,
        DataEachMonth = 200,
        DataRemain = 123456789,
        Url = "https://u",
        Logo = "https://l",
        MasterKey = "mk",
        Version = "1.2.3",
        ConnectionsRatio = 2,
        BandwidthRatio = 0.5,
        MasterCount = 3,
    };
    Emit("relay.nodereport.hex", Hex(MemoryPackSerializer.Serialize(info)));
}

// ---- 2134 SignIn 请求体：`(serverId, masterKey, shareKey)` ----
{
    var t3 = ("node-1", "mk", "sk");
    Emit("relay.signin.tuple_hex", Hex(MemoryPackSerializer.Serialize(t3)));
}

// ---- NodeShareInfo（4 成员：NodeId, Name, Host, MasterKey）与 shareKey（base64(AesCrypto(ser))) ----
{
    var si = new NodeShareInfo { NodeId = "node-1", Name = "n1", Host = "1.2.3.4:1802", MasterKey = "" };
    var b = MemoryPackSerializer.Serialize(si);
    Emit("relay.shareinfo.hex", Hex(b));
    Emit("relay.sharekey", Convert.ToBase64String(Core_Crypto().Encode(b)));
}

// ---- 2147 Masters 请求体：MastersRequestInfo（3 成员：NodeId, Page, Size） ----
{
    var req = new MastersRequestInfo { NodeId = "node-1", Page = 1, Size = 10 };
    Emit("relay.mastersreq.hex", Hex(MemoryPackSerializer.Serialize(req)));
}

// ---- MasterConnInfo（2 成员：NodeId, Addr=IPEndPoint） + MastersResponseInfo（4 成员） ----
{
    var mc = new MasterConnInfo { NodeId = "M1", Addr = new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 1802) };
    Emit("relay.masterconn.hex", Hex(MemoryPackSerializer.Serialize(mc)));
    var mc6 = new MasterConnInfo { NodeId = "M1", Addr = new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Loopback, 1802) };
    Emit("relay.masterconn6.hex", Hex(MemoryPackSerializer.Serialize(mc6)));
    var mcNull = new MasterConnInfo { NodeId = "M1", Addr = null };
    Emit("relay.masterconn_null.hex", Hex(MemoryPackSerializer.Serialize(mcNull)));
    var resp = new MastersResponseInfo { Page = 1, Size = 10, Count = 1, List = new List<MasterConnInfo> { mc } };
    Emit("relay.mastersresp.hex", Hex(MemoryPackSerializer.Serialize(resp)));
}

// ---- Denys（2148~2153）：MasterDenyStore* / MasterDenyAddInfo / MasterDenyDelInfo ----
{
    var req = new MasterDenyStoreRequestInfo { NodeId = "node-1", Page = 1, Size = 10, Str = "1.2" };
    Emit("relay.denyreq.hex", Hex(MemoryPackSerializer.Serialize(req)));
    var info = new MasterDenyStoreInfo { Id = 3, Ip = 0x01020300u, Plus = 255, Str = "1.2.3.0/24", Remark = "rm" };
    Emit("relay.denyinfo.hex", Hex(MemoryPackSerializer.Serialize(info)));
    var resp = new MasterDenyStoreResponseInfo { Page = 1, Size = 10, Count = 1, List = new List<MasterDenyStoreInfo> { info } };
    Emit("relay.denyresp.hex", Hex(MemoryPackSerializer.Serialize(resp)));
    var add = new MasterDenyAddInfo { NodeId = "node-1", Id = 0, Str = "1.2.3.0/24", Remark = "rm" };
    Emit("relay.denyadd.hex", Hex(MemoryPackSerializer.Serialize(add)));
    var del = new MasterDenyDelInfo { NodeId = "node-1", Id = 3 };
    Emit("relay.denydel.hex", Hex(MemoryPackSerializer.Serialize(del)));
}

// ---- 登录附加消息（Version 7 / PushArg 15 / Offlines 16 / Exp 17 / CheckSuper 19）----
// CheckSuper 的载荷是 `KeyValuePair<string,string>`；PushArg 的 `SignInPushArgInfo` 形同两串但带对象头 2；
// Offlines / Exp 载荷是 `List<string>`；Version 回单个 string。
{
    var kv = new KeyValuePair<string, string>("snltty", "snltty");
    Emit("relay.signin.kv.hex", Hex(MemoryPackSerializer.Serialize(kv)));
    Emit("relay.signin.kv.hex2", Hex(MemoryPackSerializer.Serialize(new KeyValuePair<string, string>("k", "v"))));
    var list = new List<string> { "A", "B" };
    Emit("relay.signin.list.hex", Hex(MemoryPackSerializer.Serialize(list)));
    Emit("relay.signin.list_empty.hex", Hex(MemoryPackSerializer.Serialize(new List<string>())));
    Emit("relay.signin.version.hex", Hex(MemoryPackSerializer.Serialize("v2.0.22")));
    var arr = new string[] { "A", "B" };
    Emit("relay.signin.arr.hex", Hex(MemoryPackSerializer.Serialize(arr)));
}

// ---- updater（2601~2620）：UpdateServer186 的 UpdaterInfo170 / Msg 的 UpdaterInfo ----
{
    var u170 = new linker.messenger.updater.UpdaterInfo170
    {
        MachineId = string.Empty,
        Version = null,
        Status = linker.messenger.updater.UpdaterStatus.Checked,
        Length = 0,
        Current = 0,
        ServerVersion = "v2.0.22",
        Sync2Server = false,
    };
    Emit("relay.upd.186.hex", Hex(MemoryPackSerializer.Serialize(u170)));
    var u = new linker.messenger.updater.UpdaterInfo { Status = linker.messenger.updater.UpdaterStatus.Checked };
    Emit("relay.upd.info.hex", Hex(MemoryPackSerializer.Serialize(u)));
}

static linker.libs.ISymmetricCrypto Core_Crypto() => CryptoFactory.CreateSymmetric(Helper.GlobalString);
// ---- reverse（2300~2399）：2328 Nodes 的 ReverseServerNodeStoreInfo（22）+ ReverseServerNodeReportInfo（17）----
{
    var n = new linker.messenger.reverse.server.ReverseServerNodeStoreInfo
    {
        NodeId = "N1",
        Name = "n1",
        Host = "1.2.3.4:1802",
        Domain = "d",
        WebPort = 8080,
        TunnelPorts = "1024-65535",
        Connections = 3,
        Bandwidth = 100,
        DataEachMonth = 1024,
        DataRemain = 1099511627776L,
        Url = "https://u",
        Logo = "https://l",
        MasterKey = "k",
        Version = "v2.0.22",
        ConnectionsRatio = 1,
        BandwidthRatio = 0.5,
        MasterCount = 2,
        Id = 7,
        BandwidthEach = 50,
        Public = true,
        LastTicks = 123456,
        Manageable = false,
        ShareKey = "SHOULD-NOT-APPEAR",
        Delay = 99,
    };
    Emit("relay.rev.node.hex", Hex(MemoryPackSerializer.Serialize(n)));
    var r = new linker.messenger.reverse.server.ReverseServerNodeReportInfo
    {
        NodeId = "N1",
        Name = "n1",
        Host = "h",
        Domain = "d",
        WebPort = 80,
        TunnelPorts = "1024-65535",
        Connections = 1,
        Bandwidth = 2,
        DataEachMonth = 3,
        DataRemain = 4,
        Url = "u",
        Logo = "l",
        MasterKey = "k",
        Version = "v",
        ConnectionsRatio = 5,
        BandwidthRatio = 0.25,
        MasterCount = 6,
    };
    Emit("relay.rev.report.hex", Hex(MemoryPackSerializer.Serialize(r)));
}

// ---- reverse 旧上报体（2321 NodeReport）：ReverseServerNodeReportInfoOld（17）----
{
    var o = new linker.messenger.reverse.server.ReverseServerNodeReportInfoOld
    {
        Id = "N2",
        MaxBandwidth = 1.5,
        MaxBandwidthTotal = 2.5,
        MaxGbTotal = 3.5,
        MaxGbTotalLastBytes = 4,
        BandwidthRatio = 0.75,
        Name = "n2",
        Public = true,
        Delay = 7,
        Domain = "dd",
        Address = System.Net.IPAddress.Parse("1.2.3.4"),
        LastTicks = 99,
        Url = "https://u2",
        Sync2Server = true,
        Version = "v2.0.22",
        WebPort = 8081,
        PortRange = new[] { 1025, 65535 },
    };
    Emit("relay.rev.old.hex", Hex(MemoryPackSerializer.Serialize(o)));
}

// ---- reverse 控制面（2305~2316 / 2348~2353）：Add / Result / AddForward / RemoveForward / Proxy / Info ----
{
    var add = new linker.messenger.reverse.ReverseAddInfo
    {
        Domain = "d.example",
        RemotePort = 8080,
        NodeId = "N1",
        MachineId = "M1",
        GroupId = "default",
        Super = true,
        Bandwidth = 12.5,
    };
    Emit("relay.rev.add.hex", Hex(MemoryPackSerializer.Serialize(add)));
    var res = new linker.messenger.reverse.ReverseAddResultInfo { Success = true, Message = "ok", BufferSize = 3 };
    Emit("relay.rev.result.hex", Hex(MemoryPackSerializer.Serialize(res)));
    var info = new linker.messenger.reverse.ReverseInfo
    {
        Id = 9,
        Name = "r1",
        Domain = "d2",
        RemotePort = 8081,
        BufferSize = 3,
        LocalEP = new System.Net.IPEndPoint(System.Net.IPAddress.Parse("127.0.0.1"), 22),
        Started = true,
        Msg = "m",
        LocalMsg = "lm",
        RemotePortMin = 1025,
        RemotePortMax = 65535,
        NodeId = "N1",
    };
    Emit("relay.rev.info.hex", Hex(MemoryPackSerializer.Serialize(info)));
    var addf = new linker.messenger.reverse.ReverseAddForwardInfo { MachineId = "M1", Data = info };
    Emit("relay.rev.addfwd.hex", Hex(MemoryPackSerializer.Serialize(addf)));
    var rmf = new linker.messenger.reverse.ReverseRemoveForwardInfo { MachineId = "M1", Id = 9 };
    Emit("relay.rev.removefwd.hex", Hex(MemoryPackSerializer.Serialize(rmf)));
    var px = new linker.messenger.reverse.ReverseProxyInfo
    {
        Id = 7UL,
        Domain = "dd",
        RemotePort = 8080,
        BufferSize = 3,
        MachineId = "M1",
        NodeId = "N1",
        ProtocolType = System.Net.Sockets.ProtocolType.Tcp,
        Addr = System.Net.IPAddress.Parse("1.2.3.4"),
    };
    Emit("relay.rev.proxy.hex", Hex(MemoryPackSerializer.Serialize(px)));
}

// ---- WhiteList（白名单，真 WhiteListSerializer.cs + 真 IWhiteListServerStore.cs / Config.cs） ----
{
    var v = new WhiteListInfo
    {
        Id = 7,
        Type = "Reverse",
        UserId = "u1",
        MachineId = "m1",
        Name = "nm",
        Remark = "rm",
        AddTime = new DateTime(2026, 12, 24, 1, 2, 3, DateTimeKind.Utc),
        UseTime = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        EndTime = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc),
        TradeNo = "t1",
        Nodes = new[] { "NODE-A", "*" },
        Bandwidth = 12.5,
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("relay.wl.info.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<WhiteListInfo>(bytes);
    Emit("relay.wl.info.roundtrip",
        $"{back.Id}/{back.Type}/{back.UserId}/{back.MachineId}/{back.Name}/{back.Remark}/{back.AddTime.Ticks}/{back.UseTime.Ticks}/{back.EndTime.Ticks}/{back.TradeNo}/{string.Join(',', back.Nodes)}/{back.Bandwidth}");
    Emit("relay.wl.info.null_hex", Hex(MemoryPackSerializer.Serialize<WhiteListInfo>(null)));

    // 固定零值（不能直接用 `new WhiteListInfo()`：它的 AddTime/UseTime/EndTime 默认 DateTime.Now，会随运行时间变）
    var empty = new WhiteListInfo
    {
        AddTime = default(DateTime),
        UseTime = default(DateTime),
        EndTime = default(DateTime),
    };
    Emit("relay.wl.info.empty_hex", Hex(MemoryPackSerializer.Serialize(empty)));

    var add = new WhiteListAddInfo { Data = v };
    Emit("relay.wl.add.hex", Hex(MemoryPackSerializer.Serialize(add)));
    var del = new WhiteListDelInfo { Id = 9 };
    Emit("relay.wl.del.hex", Hex(MemoryPackSerializer.Serialize(del)));
    var preq = new WhiteListPageRequestInfo
    {
        Page = 2,
        Size = 20,
        Type = "Reverse",
        MachineId = "m1",
        Name = "nm",
        Remark = "rm",
    };
    Emit("relay.wl.page_req.hex", Hex(MemoryPackSerializer.Serialize(preq)));
    var pres = new WhiteListPageResultInfo
    {
        Page = 2,
        Size = 20,
        Count = 3,
        List = new List<WhiteListInfo> { v },
    };
    Emit("relay.wl.page_res.hex", Hex(MemoryPackSerializer.Serialize(pres)));
    var ost = new WhiteListOrderStatusInfo { Enabled = true, Type = "ifdian", Info = v };
    Emit("relay.wl.order_status.hex", Hex(MemoryPackSerializer.Serialize(ost)));
    // `3704 Status` 无白名单条目时 `Info = null` → 0xff
    var ost_null = new WhiteListOrderStatusInfo { Enabled = false, Type = "ifdian", Info = null };
    Emit("relay.wl.status_null_hex", Hex(MemoryPackSerializer.Serialize(ost_null)));
    // `3704`/`3705` 的载荷 `KeyValuePair<string,string>`（两串无对象头）
    var kv = new KeyValuePair<string, string>("Reverse", "M1");
    Emit("relay.wl.kv.hex", Hex(MemoryPackSerializer.Serialize(kv)));
    // `3706 List` 的载荷 `KeyValuePair<string,List<string>>`
    var kvl = new KeyValuePair<string, List<string>>("Reverse", new List<string> { "M1", "M2" });
    Emit("relay.wl.kv_list.hex", Hex(MemoryPackSerializer.Serialize(kvl)));
    // `3706 List` 的回应 `Dictionary<string, Dictionary<int,double>>`
    var dict = new Dictionary<string, Dictionary<int, double>>
    {
        { "u_u1", new Dictionary<int, double> { { 1, 12.5 }, { 2, -1 } } },
        { "m_m1", new Dictionary<int, double> { { 3, 0 } } },
    };
    Emit("relay.wl.list.hex", Hex(MemoryPackSerializer.Serialize(dict)));
    // ★ `Dictionary<int,double>` 的每一项是 `KeyValuePair<int,double>` 结构体原样（MemoryPack `WriteUnmanaged`）：
    // key(i32) + **4 字节 padding** + value(f64) = 16 字节（探针：`Dictionary<int,double>{{1,12.5}}` →
    // `01000000 01000000 00000000 0000000000002940`）。

// ---- 2128 旧版节点上报：RelayServerNodeReportInfoOld（17 成员） ----
{
    var old = new RelayServerNodeReportInfoOld
    {
        Id = "NODE-OLD",
        Name = "old-node",
        MaxConnection = 100,
        MaxBandwidth = 12.5,
        MaxBandwidthTotal = 50,
        MaxGbTotal = 1000,
        MaxGbTotalLastBytes = 1234567,
        ConnectionRatio = 0.25,
        BandwidthRatio = 1.5,
        Public = true,
        Delay = 30,
        EndPoint = new System.Net.IPEndPoint(System.Net.IPAddress.Parse("203.0.113.7"), 1802),
        LastTicks = 123456789,
        Url = "https://linker-doc.snltty.com",
        AllowProtocol = TunnelProtocolType.Tcp,
        Sync2Server = true,
        Version = "v2.0.22",
    };
    var oldBytes = MemoryPackSerializer.Serialize(old);
    Emit("relay.reportold.hex", Hex(oldBytes));
    var oldBack = MemoryPackSerializer.Deserialize<RelayServerNodeReportInfoOld>(oldBytes);
    Emit("relay.reportold.roundtrip",
        $"{oldBack.Id}/{oldBack.Name}/{oldBack.MaxConnection}/{oldBack.MaxBandwidth}/{oldBack.MaxBandwidthTotal}/{oldBack.MaxGbTotal}/{oldBack.MaxGbTotalLastBytes}/{oldBack.ConnectionRatio}/{oldBack.BandwidthRatio}/{(oldBack.Public ? 1 : 0)}/{oldBack.Delay}/{oldBack.EndPoint}/{oldBack.LastTicks}/{oldBack.Url}/{(byte)oldBack.AllowProtocol}/{(oldBack.Sync2Server ? 1 : 0)}/{oldBack.Version}");
}

// ---- RelayDefault 同步：KeyValuePair<string, TunnelProtocolType>（RelaySyncDefault.GetData） ----
{
    var defKv = new KeyValuePair<string, TunnelProtocolType>("NODE-1", TunnelProtocolType.Udp);
    byte[] kvBytes = MemoryPackSerializer.Serialize(defKv);
    Emit("relay.defaultkv.hex", Hex(kvBytes));
    var kvBack = MemoryPackSerializer.Deserialize<KeyValuePair<string, TunnelProtocolType>>(kvBytes);
    Emit("relay.defaultkv.roundtrip", $"{kvBack.Key}/{(byte)kvBack.Value}");
}
}
