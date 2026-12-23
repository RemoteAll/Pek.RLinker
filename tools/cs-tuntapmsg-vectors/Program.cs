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
