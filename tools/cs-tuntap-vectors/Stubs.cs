// 最小桩：只补 linker.tun / linker.libs 里与本次向量无关、但会被编译到的依赖。
namespace linker.libs
{
    public enum LoggerTypes { DEBUG = 0, INFO = 1, WARN = 2, ERROR = 3 }
    public class LoggerHelper
    {
        public static LoggerHelper Instance { get; } = new LoggerHelper();
        public LoggerTypes LoggerLevel { get; set; } = LoggerTypes.INFO;
        public void Error(string msg) { }
        public void Warning(string msg) { }
        public void Debug(string msg) { }
        public void Info(string msg) { }
    }
    public static class Helper
    {
        static readonly byte[] emptyArray = [];
        public static byte[] EmptyArray => emptyArray;
        public static string GlobalString => "linker";
    }
    public static class CommandHelper
    {
        public static string Linux(string fileName, string[] args) => string.Empty;
    }
}

namespace linker.libs.extends
{
    public static class SocketExtendsStub
    {
        public static void SafeClose(this System.Net.Sockets.Socket socket) { }
    }
}

namespace linker.nat
{
    // ILinkerTunDevice.cs 只用到这两个类型名，给空壳即可。
    public interface ILinkerTunPacketHook { }
    public sealed class LinkerSrcProxyReadPacket { }
}
