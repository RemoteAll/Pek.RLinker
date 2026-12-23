// Socks5Parser.cs 只用到 linker.libs.Helper.EmptyArray；真实的 Helper.cs 依赖太多，这里给最小桩。
namespace linker.libs
{
    public static class Helper
    {
        static readonly byte[] emptyArray = [];
        public static byte[] EmptyArray => emptyArray;
    }
}
