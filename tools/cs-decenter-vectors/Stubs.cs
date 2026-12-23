// 镜像 C# decenter 数据类型（与 G:\GitHub\linker\src\linker.messenger.decenter\IDecenter.cs 逐一对应），
// 供真 DecenterSerializer.cs 编译使用。
namespace linker.messenger.decenter
{
    public sealed partial class DecenterSyncInfo
    {
        public DecenterSyncInfo() { }
        public string Name { get; set; }
        public Memory<byte> Data { get; set; }
    }

    public sealed partial class DecenterPullPageInfo
    {
        public DecenterPullPageInfo() { }
        public string Name { get; set; }
        public int Page { get; set; }
        public int Size { get; set; }
    }

    public sealed partial class DecenterPullPageResultInfo
    {
        public DecenterPullPageResultInfo() { }
        public int Page { get; set; }
        public int Size { get; set; }
        public int Count { get; set; }
        public List<Memory<byte>> List { get; set; }
    }
}

namespace linker.libs
{
    /// <summary>镜像 C# `linker.libs\Helper.cs` 的三个常量数组。</summary>
    public static class Helper
    {
        static readonly byte[] emptyArray = [];
        public static byte[] EmptyArray => emptyArray;

        static readonly byte[] trueArray = [1];
        public static byte[] TrueArray => trueArray;

        static readonly byte[] falseArray = [0];
        public static byte[] FalseArray => falseArray;
    }
}
