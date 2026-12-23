// 虚拟网卡（tuntap）纯逻辑的黄金向量（C# 侧）。
// 编译真 C# 源码：IPEndPointExtends.cs（IsCast 系）、NetworkHelper.cs（前缀/子网换算）、
// ILinkerTunDevice.cs（LinkerTunDevicPacket.Unpacket）。
using linker.libs;
using linker.libs.extends;
using linker.tun.device;
using System.Net;

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");

// ---- IsCast / IsBroadcast / IsMulticast（IPEndPointExtends.cs） ----
byte[][] addrs =
[
    [255, 255, 255, 255],
    [192, 168, 1, 255],
    [224, 0, 0, 1],
    [239, 255, 255, 255],
    [240, 0, 0, 1],
    [10, 0, 0, 1],
];
for (int i = 0; i < addrs.Length; i++)
{
    ReadOnlySpan<byte> a = addrs[i];
    Emit($"tuntap.addr.{i}.cast", a.IsCast().ToString().ToLowerInvariant());
    Emit($"tuntap.addr.{i}.broadcast", a.IsBroadcast().ToString().ToLowerInvariant());
    Emit($"tuntap.addr.{i}.multicast", a.IsMulticast().ToString().ToLowerInvariant());
}

// ---- 前缀 / 网络号换算（NetworkHelper.cs） ----
foreach (byte p in new byte[] { 0, 8, 16, 24, 30, 32 })
{
    Emit($"tuntap.prefix.{p}.value", NetworkHelper.ToPrefixValue(p).ToString());
    Emit($"tuntap.prefix.{p}.length", NetworkHelper.ToPrefixLength(NetworkHelper.ToPrefixValue(p)).ToString());
}
foreach (string ip in new[] { "0.0.0.0", "10.0.0.1", "192.168.1.130", "255.255.255.255", "172.16.5.9" })
{
    uint v = NetworkHelper.ToValue(IPAddress.Parse(ip));
    Emit($"tuntap.value.{ip}", v.ToString());
    Emit($"tuntap.toip.{v}", NetworkHelper.ToIP(v).ToString());
    Emit($"tuntap.network.{ip}.24", NetworkHelper.ToNetworkValue(IPAddress.Parse(ip), 24).ToString());
    Emit($"tuntap.network.{ip}.16", NetworkHelper.ToNetworkValue(IPAddress.Parse(ip), 16).ToString());
}

// ---- FindSubNetworkCidr：主网段内、按 [start,end] 找最接近的子网 ----
(string main, string s, string e)[] cidrCases =
[
    ("24", "192.168.1.1", "192.168.1.10"),
    ("24", "192.168.1.0", "192.168.1.255"),
    ("16", "10.0.5.1", "10.0.5.200"),
    ("24", "172.16.3.64", "172.16.3.191"),
];
for (int i = 0; i < cidrCases.Length; i++)
{
    var (main, s, e) = cidrCases[i];
    var (network, plen) = NetworkHelper.FindSubNetworkCidr(byte.Parse(main), IPAddress.Parse(s), IPAddress.Parse(e));
    Emit($"tuntap.subcidr.{i}", $"{network}/{plen}");
}
Emit("tuntap.nearest_multiple.192.168.1.130.25", NetworkHelper.FindNearestMultiple(NetworkHelper.ToValue(IPAddress.Parse("192.168.1.130")) & 0x00ffffff, 25).ToString());

// ---- LinkerTunDevicPacket.Unpacket：pad=4 的真实 IPv4 包（无 4 字节头时 pad=0） ----
static byte[] BuildIpv4(string src, string dst, byte protocol)
{
    byte[] p = new byte[20];
    p[0] = 0x45;          // version 4, IHL 5
    p[9] = protocol;
    IPAddress.Parse(src).TryWriteBytes(p.AsSpan(12, 4), out _);
    IPAddress.Parse(dst).TryWriteBytes(p.AsSpan(16, 4), out _);
    return p;
}

void Unpack(string key, byte[] pkt, int pad)
{
    // wintun 需要 4 字节预留头（pad=4）：真实数据从 offset+pad 开始
    byte[] buf = new byte[pkt.Length + pad + 8];
    buf[0] = 0x11; buf[1] = 0x22; buf[2] = 0x33; buf[3] = 0x44;
    Array.Copy(pkt, 0, buf, pad, pkt.Length);
    LinkerTunDevicPacket p = new LinkerTunDevicPacket();
    p.Unpacket(buf, 0, pkt.Length + pad, pad);
    Emit($"tuntap.unpack.{key}.version", p.Version.ToString());
    Emit($"tuntap.unpack.{key}.protocol", ((byte)p.ProtocolType).ToString());
    Emit($"tuntap.unpack.{key}.src", Convert.ToHexString(p.SrcIp.Span).ToLowerInvariant());
    Emit($"tuntap.unpack.{key}.dst", Convert.ToHexString(p.DstIp.Span).ToLowerInvariant());
    Emit($"tuntap.unpack.{key}.broadcast", p.IPV4Broadcast.ToString().ToLowerInvariant());
    Emit($"tuntap.unpack.{key}.v6multicast", p.IPV6Multicast.ToString().ToLowerInvariant());
    Emit($"tuntap.unpack.{key}.length", p.Length.ToString());
    Emit($"tuntap.unpack.{key}.rawlen", p.RawPacket.Length.ToString());
}

Unpack("normal", BuildIpv4("10.0.0.1", "10.0.0.2", 6), 4);
Unpack("broadcast", BuildIpv4("10.0.0.1", "10.0.0.255", 17), 4);
Unpack("multicast", BuildIpv4("10.0.0.1", "224.0.0.251", 17), 4);
Unpack("pad0", BuildIpv4("192.168.1.130", "172.16.5.9", 1), 0);

// ---- IPAddessCidrManager：网段→值 的表 ----
{
    var cidr = new IPAddessCidrManager<string>();
    uint Ip(string s) => NetworkHelper.ToValue(IPAddress.Parse(s));
    CidrAddInfo<string> Mk(string s, byte prefix, string value) => new CidrAddInfo<string>
    {
        IPAddress = Ip(s),
        PrefixLength = prefix,
        DstIp = Ip("10.0.0.2"),
        DstPrefixValue = NetworkHelper.ToPrefixValue(24),
        Value = value,
    };
    cidr.Add(Mk("192.168.1.0", 24, "B"));
    cidr.Add(Mk("10.0.5.0", 24, "C"));
    cidr.Add(Mk("10.0.0.2", 32, "D"));
    Emit("tuntap.cidr.count", cidr.Routes.Count.ToString());
    Emit("tuntap.cidr.routes", string.Join(",", cidr.Routes.Keys.OrderBy(k => k, StringComparer.Ordinal)));
    foreach (string probe in new[] { "10.0.0.2", "192.168.1.99", "10.0.5.7", "10.0.6.7" })
    {
        var tree = cidr.Routes;
        bool found = cidr.FindValue(IPAddress.Parse(probe), out CidrAddInfo<string> hit);
        Emit($"tuntap.cidr.find.{probe}", found ? hit.Value : "-");
    }
    cidr.Delete("B", (a, b) => a == b);
    Emit("tuntap.cidr.after_delete.count", cidr.Routes.Count.ToString());
    Emit("tuntap.cidr.after_delete.routes", string.Join(",", cidr.Routes.Keys.OrderBy(k => k, StringComparer.Ordinal)));
    Emit("tuntap.cidr.after_delete.find.192.168.1.99", cidr.FindValue(IPAddress.Parse("192.168.1.99"), out CidrAddInfo<string> hit2) ? hit2.Value : "-");
    cidr.Clear();
    Emit("tuntap.cidr.after_clear.count", cidr.Routes.Count.ToString());
}
