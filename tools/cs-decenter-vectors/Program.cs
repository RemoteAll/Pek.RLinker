// decenter（decenter 同步：Push/Pull/Notify/Check）消息体的 MemoryPack 线格式黄金向量（C# 侧）。
// 编译真 C# `linker.messenger.serializer.memorypack\DecenterSerializer.cs` + 真 MemoryPack 1.21.3，
// 输出 `decenter.*` 行；Rust 侧 examples/decenter_vectors.rs 对称输出，align 脚本逐行对比。
using linker.messenger.decenter;
using linker.messenger.serializer.memorypack;
using MemoryPack;

static void Emit(string key, string value) => Console.WriteLine($"{key}={value}");
static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

MemoryPackFormatterProvider.Register(new DecenterSyncInfoFormatter());
MemoryPackFormatterProvider.Register(new DecenterPullPageInfoFormatter());
MemoryPackFormatterProvider.Register(new DecenterPullPageResultInfoFormatter());

// ---- DecenterSyncInfo{Name, Data} ----
{
    var v = new DecenterSyncInfo { Name = "tuntap", Data = new byte[] { 0xde, 0xad, 0xbe, 0xef } };
    var bytes = MemoryPackSerializer.Serialize(v);
    Emit("decenter.sync.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<DecenterSyncInfo>(bytes);
    Emit("decenter.sync.roundtrip", $"{back.Name}/{back.Data.Length}/{Hex(back.Data.ToArray())}");
}
Emit("decenter.sync.null_hex", Hex(MemoryPackSerializer.Serialize<DecenterSyncInfo>(null)));
{
    var v = new DecenterSyncInfo { Name = "tuntap", Data = Memory<byte>.Empty };
    Emit("decenter.sync.empty_hex", Hex(MemoryPackSerializer.Serialize(v)));
}
{
    var v = new DecenterSyncInfo { Name = "中", Data = new byte[] { 1, 2, 3 } };
    Emit("decenter.sync.utf8_hex", Hex(MemoryPackSerializer.Serialize(v)));
}

// ---- DecenterPullPageInfo{Name, Page, Size} ----
{
    var v = new DecenterPullPageInfo { Name = "tuntap", Page = 2, Size = 64 };
    Emit("decenter.pullpage.hex", Hex(MemoryPackSerializer.Serialize(v)));
}

// ---- DecenterPullPageResultInfo{Page, Size, Count, List} ----
{
    var v = new DecenterPullPageResultInfo
    {
        Page = 1,
        Size = 32,
        Count = 2,
        List = new List<Memory<byte>> { new byte[] { 0xaa, 0xbb }, new byte[] { 0x01, 0x02, 0x03 } },
    };
    Emit("decenter.pullpageresult.hex", Hex(MemoryPackSerializer.Serialize(v)));
}

// ---- Pull 请求体：KeyValuePair<string, bool>（失败时回退成 string） ----
{
    var v = new KeyValuePair<string, bool>("tuntap", true);
    Emit("decenter.kv.true_hex", Hex(MemoryPackSerializer.Serialize(v)));
    var v2 = new KeyValuePair<string, bool>("tuntap", false);
    Emit("decenter.kv.false_hex", Hex(MemoryPackSerializer.Serialize(v2)));
    var back = MemoryPackSerializer.Deserialize<KeyValuePair<string, bool>>(MemoryPackSerializer.Serialize(v));
    Emit("decenter.kv.roundtrip", $"{back.Key}/{back.Value}");
}

// ---- Check 请求体：string（Name） ----
Emit("decenter.name.hex", Hex(MemoryPackSerializer.Serialize("tuntap")));
Emit("decenter.name.cjk_hex", Hex(MemoryPackSerializer.Serialize("网卡")));

// ---- Pull 响应体：List<Memory<byte>>（`IEnumerable<Memory<byte>>` 的运行时序列化） ----
{
    var list = new List<Memory<byte>> { new byte[] { 0xaa, 0xbb }, new byte[] { 0x01, 0x02, 0x03 } };
    Emit("decenter.list_mem.hex", Hex(MemoryPackSerializer.Serialize(list)));
    IEnumerable<Memory<byte>> en = list.Select(c => c);
    Emit("decenter.list_ienum.hex", Hex(MemoryPackSerializer.Serialize<List<Memory<byte>>>(en.ToList())));
    var back = MemoryPackSerializer.Deserialize<List<ReadOnlyMemory<byte>>>(MemoryPackSerializer.Serialize(list));
    Emit("decenter.list_roundtrip", $"{back.Count}/{Hex(back[0].ToArray())}/{Hex(back[1].ToArray())}");
}
Emit("decenter.list_empty_hex", Hex(MemoryPackSerializer.Serialize(new List<Memory<byte>>())));

// ---- Helper.TrueArray / FalseArray（Check 响应、Pull 无数据响应） ----
Emit("decenter.helper.true_hex", Hex(linker.libs.Helper.TrueArray));
Emit("decenter.helper.false_hex", Hex(linker.libs.Helper.FalseArray));

// ---- 第 162 步：CounterDecenter.GetData() = List<ValueTuple<string,string,int>>（key, machineId, value） ----
{
    var list = new List<(string, string, int)> { ("firewall", "NODE-A", 3), ("forward", "NODE-B", 2) };
    var bytes = MemoryPackSerializer.Serialize(list);
    Emit("decenter.counter.hex", Hex(bytes));
    var back = MemoryPackSerializer.Deserialize<List<(string, string, int)>>(bytes);
    Emit("decenter.counter.roundtrip",
        $"{back.Count}/{back[0].Item1}/{back[0].Item2}/{back[0].Item3}/{back[1].Item1}/{back[1].Item2}/{back[1].Item3}");
}
Emit("decenter.counter.empty_hex", Hex(MemoryPackSerializer.Serialize(new List<(string, string, int)>())));
