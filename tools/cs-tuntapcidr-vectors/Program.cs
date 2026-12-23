// 虚拟网卡 CIDR 分发（`TuntapCidrDecenterManager`）的黄金向量（C# 侧）。
// 编译真 C# `TuntapCidrDecenterManager.cs` + `TuntapCidrConnectionManager.cs` + `IPAddessCidrManager.cs`
// + `NetworkHelper.cs`；输出 `tuntapcidr.*` 行；Rust 侧 examples/tuntap_cidr_vectors.rs 对称输出。
using linker.libs;
using linker.messenger.rpolicy;
using linker.messenger.signin;
using linker.messenger.tuntap;
using linker.messenger.tuntap.cidr;
using linker.messenger.tuntap.client;
using linker.tun.device;
using System.Net;
using System.Reflection;

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");
static uint V(string ip) => NetworkHelper.ToValue(IPAddress.Parse(ip));

var conns = new TuntapCidrConnectionManager();
var store = new StubSignInClientStore { Id = "A" };
var state = new SignInClientState { WanAddress = new IPEndPoint(IPAddress.Parse("203.0.113.5"), 18080) };
var transfer = new TuntapTransfer();
var exclude = new RouteExclusionPolicyTransfer();
var decenter = new TuntapDecenter();
var mgr = new TuntapCidrDecenterManager(conns, store, state, transfer, exclude, decenter);

TuntapInfo Peer(string id, string ip, byte prefix, TuntapStatus status, string wan, params TuntapLanInfo[] lans) => new TuntapInfo
{
    MachineId = id,
    IP = IPAddress.Parse(ip),
    PrefixLength = prefix,
    Status = status,
    Wan = IPAddress.Parse(wan),
    Lans = lans.ToList(),
    Available = true,
};

TuntapLanInfo Lan(string ip, byte prefix, bool disabled = false, string mapIp = null) => new TuntapLanInfo
{
    IP = IPAddress.Parse(ip),
    PrefixLength = prefix,
    Disabled = disabled,
    MapIP = mapIp == null ? IPAddress.Any : IPAddress.Parse(mapIp),
};

// ---- ParseIPs：路由/冲突/排除判定 ----
decenter.Infos["A"] = Peer("A", "10.0.0.1", 24, TuntapStatus.Running, "203.0.113.5",
    Lan("192.168.10.0", 24));
decenter.Infos["B"] = Peer("B", "10.0.0.2", 24, TuntapStatus.Running, "198.51.100.7",
    Lan("192.168.20.0", 24),
    Lan("10.0.0.0", 24),                    // 与虚拟网段冲突 → Exists
    Lan("192.168.30.0", 24, disabled: true), // 禁用 → 跳过
    Lan("192.168.40.0", 24, mapIp: "10.9.9.1")); // 设置了 MapIP → 不同外网时不算冲突
decenter.Infos["C"] = Peer("C", "10.0.0.3", 24, TuntapStatus.Running, "203.0.113.5",
    Lan("172.16.5.0", 24));                 // 与 A 同外网（wan）→ sameWan 冲突 → Exists
decenter.Infos["D"] = Peer("D", "10.0.0.4", 24, TuntapStatus.Operating, "203.0.113.9",
    Lan("192.168.20.0", 24));               // 与 B 的 LAN 重复（hashSet 先占）→ Exists

exclude.Items.Add(IPAddress.Parse("192.168.77.0"));

var parseIps = typeof(TuntapCidrDecenterManager).GetMethod(
    "ParseIPs",
    BindingFlags.NonPublic | BindingFlags.Instance,
    null,
    new[] { typeof(List<TuntapInfo>) },
    null);
var list = (List<TuntapVeaLanIPAddressList>)parseIps.Invoke(mgr, new object[] { decenter.Infos.Values.ToList() });
Emit("tuntapcidr.parse.lists", list.Count.ToString());
foreach (var l in list)
{
    Emit($"tuntapcidr.parse.{l.MachineId}.dst", $"{l.DstIp}/{l.DstPrefixValue}");
    Emit($"tuntapcidr.parse.{l.MachineId}.ips", string.Join(",", l.IPS.Select(x => $"{x.IPAddress}/{x.PrefixLength}/{x.MaskValue}/{x.NetWork}/{x.Broadcast}/{x.MachineId}")));
}
// 冲突标记（Exists）也记下来：C# 是在 Where 里改 d.Exists
foreach (string id in new[] { "B", "C", "D" })
{
    Emit($"tuntapcidr.exists.{id}", string.Join(",", decenter.Infos[id].Lans.Select(d => d.Exists ? "1" : "0")));
}

// ---- SetIPs + FindValue + SetIP + RemoveIP ----
mgr.SetIPs(list);
foreach (string probe in new[] { "10.0.0.2", "192.168.20.9", "172.16.5.3", "10.0.0.99" })
{
    bool ok = mgr.FindValue(V(probe), out string value, out uint dst, out uint prefix);
    Emit($"tuntapcidr.find.{probe}", ok ? $"{value}/{dst}/{prefix}" : "-");
}
mgr.SetIP("E", V("10.0.0.5"), NetworkHelper.ToPrefixValue(24));
{
    bool ok = mgr.FindValue(V("10.0.0.5"), out string value, out uint dst, out uint prefix);
    Emit("tuntapcidr.find.10.0.0.5", ok ? $"{value}/{dst}/{prefix}" : "-");
    Emit("tuntapcidr.routes", string.Join(",", mgr.CidrRoutes.Keys.OrderBy(k => k, StringComparer.Ordinal)));
}
mgr.RemoveIP("E");
{
    bool ok = mgr.FindValue(V("10.0.0.5"), out string value, out uint dst, out uint prefix);
    Emit("tuntapcidr.find.10.0.0.5.after_remove", ok ? $"{value}/{dst}/{prefix}" : "-");
}
