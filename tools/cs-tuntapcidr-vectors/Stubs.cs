// 最小桩：补 TuntapCidrDecenterManager / TuntapCidrConnectionManager / ILinkerTunDevice.cs 的依赖。
using System.Net;
using System.Net.Sockets;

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
    /// <summary>`TuntapCidrConnectionManager.Version` 用的版本号管理器。</summary>
    public sealed class VersionManager
    {
        private long version;
        public long Version => version;
        public void Increment() { version++; }
    }
}

namespace linker.libs.extends
{
    public static class SocketExtendsStub
    {
        public static void SafeClose(this Socket socket) { }
    }
}

namespace linker.nat
{
    public interface ILinkerTunPacketHook { }
    public sealed class LinkerSrcProxyReadPacket { }
}

namespace linker.tunnel.connection
{
    /// <summary>`TuntapCidrConnectionManager` 只用到 `RemoteMachineId`。</summary>
    public interface ITunnelConnection
    {
        public string RemoteMachineId { get; }
    }
    public sealed class StubTunnelConnection : ITunnelConnection
    {
        public string RemoteMachineId { get; set; } = string.Empty;
    }
}

namespace linker.messenger.signin
{
    public interface ISignInClientStore
    {
        public string Id { get; }
    }
    public sealed class StubSignInClientStore : ISignInClientStore
    {
        public string Id { get; set; } = string.Empty;
    }
    public sealed class SignInClientState
    {
        public IPEndPoint WanAddress { get; set; } = new IPEndPoint(IPAddress.Any, 0);
    }
}

namespace linker.messenger.rpolicy
{
    /// <summary>路由排除策略：`Query()` 返回要排除的 IP 列表。</summary>
    public sealed class RouteExclusionPolicyTransfer
    {
        public List<IPAddress> Items { get; set; } = new List<IPAddress>();
        public IEnumerable<IPAddress> Query() => Items;
    }
}

namespace linker.messenger.tuntap
{
    public enum TuntapStatus : byte { Normal = 0, Operating = 1, Running = 2 }
    public enum TuntapVlsmStatus : byte { None = 0, Drop = 1, OneWay = 2, TwoWay = 4 }

    public sealed class TuntapVeaLanIPAddress
    {
        public uint IPAddress { get; set; }
        public byte PrefixLength { get; set; }
        public uint MaskValue { get; set; }
        public uint NetWork { get; set; }
        public uint Broadcast { get; set; }
        public string MachineId { get; set; }
        public IPAddress OriginIPAddress { get; set; }
    }

    public sealed class TuntapVeaLanIPAddressList
    {
        public string MachineId { get; set; }
        public uint DstIp { get; set; }
        public uint DstPrefixValue { get; set; }
        public List<TuntapVeaLanIPAddress> IPS { get; set; } = new List<TuntapVeaLanIPAddress>();
    }

    public sealed class TuntapLanInfo
    {
        public IPAddress IP { get; set; } = IPAddress.Any;
        public byte PrefixLength { get; set; } = 24;
        public bool Disabled { get; set; }
        public bool Exists { get; set; }
        public string Error { get; set; } = string.Empty;
        public IPAddress MapIP { get; set; } = IPAddress.Any;
        public byte MapPrefixLength { get; set; } = 24;
        public string Remark { get; set; } = string.Empty;
    }

    public sealed class TuntapInfo
    {
        public string MachineId { get; set; }
        public TuntapStatus Status { get; set; }
        public IPAddress IP { get; set; } = IPAddress.Any;
        public byte PrefixLength { get; set; } = 24;
        public int Mtu { get; set; }
        public int MssFix { get; set; }
        public string Name { get; set; }
        public List<TuntapLanInfo> Lans { get; set; } = new List<TuntapLanInfo>();
        public IPAddress Wan { get; set; } = IPAddress.Any;
        public bool Available { get; set; } = true;
        public bool Exists { get; set; }
        public int Delay { get; set; } = -1;
        public TuntapVlsmStatus VlsmStatus { get; set; }
    }
}

namespace linker.messenger.tuntap.client
{
    using linker.messenger.tuntap;
    using linker.tun.device;

    /// <summary>`TuntapCidrDecenterManager` 只用到 `AddRoute`/`RemoveRoute` 与 `Infos`。</summary>
    public sealed class TuntapTransfer
    {
        public List<LinkerTunDeviceRouteItem> AddedRoutes { get; } = new List<LinkerTunDeviceRouteItem>();
        public List<LinkerTunDeviceRouteItem> RemovedRoutes { get; } = new List<LinkerTunDeviceRouteItem>();
        public void AddRoute(LinkerTunDeviceRouteItem[] ips) => AddedRoutes.AddRange(ips);
        public void RemoveRoute(LinkerTunDeviceRouteItem[] ips) => RemovedRoutes.AddRange(ips);
    }

    public sealed class TuntapDecenter
    {
        public Dictionary<string, TuntapInfo> Infos { get; set; } = new Dictionary<string, TuntapInfo>();
        public Action OnChanged { get; set; }
        public Action OnClear { get; set; }
        public void FireChanged() => OnChanged?.Invoke();
    }
}
