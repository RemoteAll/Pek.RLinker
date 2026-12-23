// 虚拟网卡（tuntap）消息体的 MemoryPack 线格式黄金向量（C# 侧）。
// 编译真 C# `linker.messenger.serializer.memorypack\TuntapSerializer.cs` + 真 MemoryPack 1.21.3，
// 输出 `tuntapmsg.*` 行；Rust 侧 examples/tuntap_signal_vectors.rs 对称输出，align 脚本逐行对比。
using linker.messenger.serializer.memorypack;
using linker.messenger.tuntap;
using linker.messenger.tuntap.lease;
using MemoryPack;
using System.Net;

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");
static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

MemoryPackFormatterProvider.Register(new IPAddressFormatter());
MemoryPackFormatterProvider.Register(new TuntapVeaLanIPAddressFormatter());
MemoryPackFormatterProvider.Register(new TuntapVeaLanIPAddressListFormatter());
MemoryPackFormatterProvider.Register(new LeaseSubInfoFormatter());
MemoryPackFormatterProvider.Register(new LeaseInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapForwardInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapForwardTestInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapForwardTestWrapInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapLanInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapFecProfileInfoFormatter());
MemoryPackFormatterProvider.Register(new DiscoveryProtocolSaveInfoFormatter());
MemoryPackFormatterProvider.Register(new TuntapInfoFormatter());

// ---- LanIpAddress（TuntapVeaLanIPAddress） ----
{
    var v = new TuntapVeaLanIPAddress
    {
        IPAddress = 0xc0a8010a,
        PrefixLength = 24,
        MaskValue = 0xffffff00,
        NetWork = 0xc0a80100,
        Broadcast = 0xc0a801ff,
    };
    Emit("tuntapmsg.lanip.hex", Hex(MemoryPackSerializer.Serialize(v)));
    var back = MemoryPackSerializer.Deserialize<TuntapVeaLanIPAddress>(MemoryPackSerializer.Serialize(v));
    Emit("tuntapmsg.lanip.roundtrip", $"{back.IPAddress}/{back.PrefixLength}/{back.MaskValue}/{back.NetWork}/{back.Broadcast}");
}
Emit("tuntapmsg.lanip.null_hex", Hex(MemoryPackSerializer.Serialize<TuntapVeaLanIPAddress>(null)));

// ---- LanIpAddressList ----
{
    var v = new TuntapVeaLanIPAddressList
    {
        MachineId = "B",
        DstIp = 0x0a000002,
        DstPrefixValue = 0xffffff00,
        IPS =
        [
            new TuntapVeaLanIPAddress { IPAddress = 1, PrefixLength = 24, MaskValue = 2, NetWork = 3, Broadcast = 4 },
            new TuntapVeaLanIPAddress { IPAddress = 5, PrefixLength = 16, MaskValue = 6, NetWork = 7, Broadcast = 8 },
        ],
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("tuntapmsg.lanlist.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<TuntapVeaLanIPAddressList>(bytes);
    Emit("tuntapmsg.lanlist.roundtrip", $"{back.MachineId}/{back.IPS.Count}/{back.DstIp}/{back.DstPrefixValue}");
}
Emit("tuntapmsg.lanlist.empty_hex", Hex(MemoryPackSerializer.Serialize(new TuntapVeaLanIPAddressList { MachineId = "C" })));
Emit("tuntapmsg.lanlist.null_hex", Hex(MemoryPackSerializer.Serialize<TuntapVeaLanIPAddressList>(null)));

// ---- LeaseSubInfo ----
{
    var v = new LeaseSubInfo { IP = IPAddress.Parse("192.168.1.0"), PrefixLength = 32, Name = "lan" };
    Emit("tuntapmsg.leasesub.hex", Hex(MemoryPackSerializer.Serialize(v)));
}

// ---- LeaseInfo ----
{
    var v = new LeaseInfo
    {
        IP = IPAddress.Parse("10.0.0.7"),
        PrefixLength = 24,
        Name = "linker",
        SubName = "sub",
        Subs = [new LeaseSubInfo { IP = IPAddress.Parse("192.168.1.0"), PrefixLength = 32, Name = "lan" }],
        Mtu = 1420,
        MssFix = 1380,
        VlsmStatus = TuntapVlsmStatus.TwoWay,
    };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("tuntapmsg.lease.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<LeaseInfo>(bytes);
    Emit("tuntapmsg.lease.roundtrip", $"{back.IP}/{back.PrefixLength}/{back.Name}/{back.SubName}/{back.Subs.Count}/{back.Mtu}/{back.MssFix}/{(byte)back.VlsmStatus}");
}
{
    var d = new LeaseInfo();
    var bytes = MemoryPackSerializer.Serialize(d);
    Emit("tuntapmsg.lease.default_hex", Hex(bytes));
    Emit("tuntapmsg.lease.default_fields", $"{d.PrefixLength}/{d.Name}/{d.Mtu}/{d.MssFix}/{(byte)d.VlsmStatus}");
}

// ---- TuntapForwardInfo / TuntapForwardTestInfo / TuntapForwardTestWrapInfo ----
var fwd = new TuntapForwardInfo
{
    ListenAddr = IPAddress.Any,
    ListenPort = 8080,
    ConnectAddr = IPAddress.Parse("192.168.1.10"),
    ConnectPort = 80,
    Remark = "web",
    Disabled = false,
};
Emit("tuntapmsg.forward.hex", Hex(MemoryPackSerializer.Serialize(fwd)));
var fti = new TuntapForwardTestInfo
{
    ListenPort = 8080,
    ConnectAddr = IPAddress.Parse("192.168.1.10"),
    ConnectPort = 80,
    Error = "ok",
};
Emit("tuntapmsg.forwardtest.hex", Hex(MemoryPackSerializer.Serialize(fti)));
var ftw = new TuntapForwardTestWrapInfo { MachineId = "B", List = [fti] };
Emit("tuntapmsg.forwardtestwrap.hex", Hex(MemoryPackSerializer.Serialize(ftw)));

// ---- TuntapLanInfo / TuntapFecProfileInfo / DiscoveryProtocolSaveInfo ----
var lan = new TuntapLanInfo
{
    IP = IPAddress.Parse("192.168.1.0"),
    PrefixLength = 24,
    Disabled = false,
    Exists = true,
    Error = string.Empty,
    MapIP = IPAddress.Any,
    MapPrefixLength = 24,
    Remark = "lan",
};
Emit("tuntapmsg.laninfo.hex", Hex(MemoryPackSerializer.Serialize(lan)));
var fec = new TuntapFecProfileInfo { SourceSymbols = 10, RepairSymbols = 2, Disabled = false };
Emit("tuntapmsg.fecprofile.hex", Hex(MemoryPackSerializer.Serialize(fec)));
var disc = new DiscoveryProtocolSaveInfo
{
    Name = "mdns",
    Disabled = false,
    LanIps = [IPAddress.Parse("224.0.0.251")],
};
Emit("tuntapmsg.discovery.hex", Hex(MemoryPackSerializer.Serialize(disc)));

// ---- TuntapInfo（18 成员，含全部尾部可选字段） ----
{
    var info = new TuntapInfo
    {
        MachineId = "B",
        Status = TuntapStatus.Running,
        IP = IPAddress.Parse("10.0.0.2"),
        PrefixLength = 24,
        Name = "linker",
        Lans = [lan],
        Wan = IPAddress.Parse("192.168.1.10"),
        SetupError = string.Empty,
        NatError = string.Empty,
        SystemInfo = "win",
        Forwards = [fwd],
        Switch = TuntapSwitch.Gateway | TuntapSwitch.AutoConnect,
        NetworkName = "net",
        Mtu = 1420,
        MssFix = 1380,
        VlsmStatus = TuntapVlsmStatus.TwoWay,
        FecProfile = [fec],
        Discoverys = [disc],
    };
    var bytes = MemoryPackSerializer.Serialize(info);
    Emit("tuntapmsg.tuntapinfo.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<TuntapInfo>(bytes);
    Emit(
        "tuntapmsg.tuntapinfo.roundtrip",
        $"{back.MachineId}/{(byte)back.Status}/{back.IP}/{back.PrefixLength}/{back.Name}/{back.Lans.Count}/{back.Wan}/{back.SystemInfo}/{back.Forwards.Count}/{(int)back.Switch}/{back.NetworkName}/{back.Mtu}/{back.MssFix}/{(byte)back.VlsmStatus}/{back.FecProfile.Count}/{back.Discoverys.Count}");
}
{
    var d = new TuntapInfo();
    Emit("tuntapmsg.tuntapinfo.default_fields", $"{d.IP}/{d.PrefixLength}/{d.Wan}/{(byte)d.Status}/{(int)d.Switch}");
}

// ---- TuntapMessenger 2200~2221 的载荷：Dictionary<string,string>（Routes 响应）/ Guid（ID）/ KeyValuePair<string,Guid>（SetIDForward） ----
{
    var d = new Dictionary<string, string>
    {
        ["10.0.0.1/32"] = "A",
        ["192.168.50.0/24"] = "B",
    };
    Emit("tuntapmsg.dict.hex", Hex(MemoryPackSerializer.Serialize(d)));
    var back = MemoryPackSerializer.Deserialize<Dictionary<string, string>>(MemoryPackSerializer.Serialize(d));
    Emit("tuntapmsg.dict.roundtrip", $"{back.Count}/{back["10.0.0.1/32"]}/{back["192.168.50.0/24"]}");
}
Emit("tuntapmsg.dict.empty_hex", Hex(MemoryPackSerializer.Serialize(new Dictionary<string, string>())));
{
    var g = Guid.Parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
    Emit("tuntapmsg.guid.hex", Hex(MemoryPackSerializer.Serialize(g)));
    var back = MemoryPackSerializer.Deserialize<Guid>(MemoryPackSerializer.Serialize(g));
    Emit("tuntapmsg.guid.roundtrip", back.ToString());
    Emit("tuntapmsg.guid.empty_hex", Hex(MemoryPackSerializer.Serialize(Guid.Empty)));
}
{
    var kv = new KeyValuePair<string, Guid>("B", Guid.Parse("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"));
    Emit("tuntapmsg.kvguid.hex", Hex(MemoryPackSerializer.Serialize(kv)));
    var back = MemoryPackSerializer.Deserialize<KeyValuePair<string, Guid>>(MemoryPackSerializer.Serialize(kv));
    Emit("tuntapmsg.kvguid.roundtrip", $"{back.Key}/{back.Value}");
}
