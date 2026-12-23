// 让真 C# 的 TunnelSerializer.cs / IPEndPointFormatter.cs / IPAddressFormatter.cs 能单独编译：
// 字段名/类型/枚举值逐条抄自 C# 原定义
//   linker.tunnel\transport\ITunnelTransport.cs（TunnelTransportWanPortInfo/TunnelTransportItemInfo/TunnelTransportInfo/Addrs）
//   linker.tunnel\connection\ITunnelConnection.cs（TunnelProtocolType/TunnelDirection/TunnelType）
//   linker.tunnel\wanport\ITunnelWanPortProtocol.cs（TunnelWanPortProtocolType）
//   linker.messenger.tunnel\Config.cs（TunnelRouteLevelInfo/TunnelMeshInfo/TunnelLocalNetworkInfo/TunnelInterfaceInfo/
//     TunnelNetInfo/TunnelSetRouteLevelInfo/TunnelTransportItemSetInfo）
//   linker.upnp\IPortMappingDevice.cs（PortMappingInfo/DeviceType；ProtocolType = System.Net.Sockets.ProtocolType）
using System.Net;

// 让真 C# 的 MessengerWrap.cs 能编译：它只把 IConnection 当属性类型引用
namespace linker.messenger
{
    public interface IConnection
    {
    }
}

namespace linker.tunnel.connection
{
    [Flags]
    public enum TunnelProtocolType : byte { None = 0, Tcp = 1, Udp = 2, All = 255 }
    public enum TunnelDirection : byte { Forward = 0, Reverse = 1 }
    public enum TunnelType : byte { P2P = 0, Relay = 1, Mesh = 2 }
}

namespace linker.tunnel.wanport
{
    [Flags]
    public enum TunnelWanPortProtocolType : byte { Tcp = 1, Udp = 2, Other = 4 }
}

namespace linker.tunnel.transport
{
    using linker.tunnel.connection;

    public enum Addrs : byte { Ipv6 = 1, Ipv4 = 2, Lan = 4 }

    public sealed class TunnelTransportWanPortInfo
    {
        public IPEndPoint Local { get; set; }
        public IPEndPoint Remote { get; set; }
        public IPAddress[] LocalIps { get; set; }
        public int RouteLevel { get; set; }
        public string MachineId { get; set; }
        public string MachineName { get; set; }
        public int PortMapWan { get; set; }
        public int PortMapLan { get; set; }
        public int[] PredictPorts { get; set; } = [];
    }

    public sealed class TunnelTransportItemInfo
    {
        public string Name { get; set; }
        public string Label { get; set; }
        public string ProtocolType { get; set; }
        public bool Disabled { get; set; }
        public bool Reverse { get; set; } = true;
        public bool SSL { get; set; } = true;
        public byte BufferSize { get; set; } = 4;
        public byte Order { get; set; }
        public Addrs Addr { get; set; } = Addrs.Ipv6 | Addrs.Ipv4 | Addrs.Lan;
        public TunnelType TunnelType { get; set; }
        public bool EnableAddr { get; set; }
    }

    public sealed class TunnelTransportInfo
    {
        public TunnelTransportWanPortInfo Local { get; set; }
        public TunnelTransportWanPortInfo Remote { get; set; }
        public string TransactionId { get; set; }
        public TunnelProtocolType TransportType { get; set; }
        public string TransportName { get; set; }
        public TunnelDirection Direction { get; set; }
        public bool SSL { get; set; }
        public byte BufferSize { get; set; } = 3;
        public uint FlowId { get; set; }
        public Dictionary<string, string> Configure { get; set; } = [];
        public List<IPEndPoint> RemoteEndPoints { get; set; }
    }
}

namespace linker.messenger.tunnel
{
    using linker.tunnel.transport;

    public sealed class TunnelWanPortProtocolInfo
    {
        public linker.tunnel.wanport.TunnelWanPortProtocolType ProtocolType { get; set; } = linker.tunnel.wanport.TunnelWanPortProtocolType.Udp;
        public string MachineId { get; set; }
    }

    public sealed class TunnelRouteLevelInfo
    {
        public string MachineId { get; set; }
        public int RouteLevel { get; set; }
        public int RouteLevelPlus { get; set; }
        public bool NeedReboot { get; set; }
        public int PortMapWan { get; set; }
        public int PortMapLan { get; set; }
        public TunnelNetInfo Net { get; set; } = new TunnelNetInfo();
        public IPAddress InIp { get; set; } = IPAddress.Any;
        public TunnelMeshInfo Mesh { get; set; } = new TunnelMeshInfo();
    }

    public sealed class TunnelMeshInfo
    {
        public bool Enabled { get; set; }
        public int Bandwidth { get; set; }
        public string MachineName { get; set; }
    }

    public sealed class TunnelLocalNetworkInfo
    {
        public string MachineId { get; set; }
        public string HostName { get; set; }
        public TunnelInterfaceInfo[] Lans { get; set; } = Array.Empty<TunnelInterfaceInfo>();
        public IPAddress[] Routes { get; set; } = Array.Empty<IPAddress>();
    }

    public sealed class TunnelInterfaceInfo
    {
        public string Name { get; set; }
        public string Desc { get; set; }
        public string Mac { get; set; }
        public IPAddress[] Ips { get; set; } = Array.Empty<IPAddress>();
    }

    public sealed class TunnelNetInfo
    {
        public string City { get; set; } = string.Empty;
        public string CountryCode { get; set; } = string.Empty;
        public double Lat { get; set; }
        public double Lon { get; set; }
        public string Isp { get; set; } = string.Empty;
        public string Nat { get; set; } = "Unknown/Unknown/IPV4-0";
    }

    public sealed class TunnelSetRouteLevelInfo
    {
        public string MachineId { get; set; }
        public int RouteLevelPlus { get; set; }
        public int PortMapWan { get; set; }
        public int PortMapLan { get; set; }
        public IPAddress InIp { get; set; } = IPAddress.Any;
        public TunnelMeshInfo Mesh { get; set; } = new TunnelMeshInfo();
    }

    public sealed class TunnelTransportItemSetInfo
    {
        public string MachineId { get; set; }
        public List<TunnelTransportItemInfo> Data { get; set; }
    }
}

namespace linker.upnp
{
    public enum DeviceType : byte { None = 0, Upnp = 1, Pmp = 2, Pcp = 4, All = 255 }

    public sealed class PortMappingInfo
    {
        public IPAddress ClientIp { get; set; }
        public int PublicPort { get; set; }
        public int PrivatePort { get; set; }
        public System.Net.Sockets.ProtocolType ProtocolType { get; set; }
        public bool Enabled { get; set; }
        public string Description { get; set; }
        public int LeaseDuration { get; set; }
        public DeviceType DeviceType { get; set; }
        public bool Deletable { get; set; }
    }
}

// 让真 C# 的 SignInSerializer.cs 能单独编译：字段逐条抄自 linker.messenger.signin\{SignInMessenger.cs,SignInServerCaching.cs,ISignInClientStore.cs}
namespace linker.messenger.signin
{
    using System.Net;

    public class SignInfo
    {
        public string MachineId { get; set; } = string.Empty;
        public string MachineName { get; set; } = string.Empty;
        public string GroupId { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public Dictionary<string, string> Args { get; set; } = new Dictionary<string, string>();
    }

    public class SignCacheInfo
    {
        public string Id { get; set; }
        public string MachineId { get; set; }
        public string MachineName { get; set; }
        public string Version { get; set; }
        public string GroupId { get; set; }
        public DateTime LastSignIn { get; set; }
        public Dictionary<string, string> Args { get; set; } = new Dictionary<string, string>();
        public IPEndPoint IP { get; set; }
        public bool Connected { get; set; }
        public uint Order { get; set; }
    }

    public class SignInListRequestInfo
    {
        public int Page { get; set; } = 1;
        public int Size { get; set; } = 10;
        public string Name { get; set; } = string.Empty;
        public string[] Ids { get; set; } = Array.Empty<string>();
        public bool Asc { get; set; }
        public string Prop { get; set; } = string.Empty;
    }

    public class SignInListResponseInfo
    {
        public SignInListRequestInfo Request { get; set; } = new SignInListRequestInfo();
        public int Count { get; set; }
        public List<SignCacheInfo> List { get; set; } = new List<SignCacheInfo>();
    }

    public class SignInIdsRequestInfo
    {
        public int Page { get; set; } = 1;
        public int Size { get; set; } = 10;
        public string Name { get; set; } = string.Empty;
    }

    public class SignInIdsResponseInfo
    {
        public SignInIdsRequestInfo Request { get; set; } = new SignInIdsRequestInfo();
        public int Count { get; set; }
        public List<SignInIdsResponseItemInfo> List { get; set; } = new List<SignInIdsResponseItemInfo>();
    }

    public class SignInIdsResponseItemInfo
    {
        public string MachineId { get; set; }
        public string MachineName { get; set; }
    }

    public class SignInNamesResponseItemInfo
    {
        public string MachineId { get; set; }
        public string MachineName { get; set; }
        public bool Online { get; set; }
    }

    public class SignInUserIdsResponseItemInfo
    {
        public string MachineId { get; set; }
        public string MachineName { get; set; }
        public string UserId { get; set; }
        public bool Online { get; set; }
    }

    public class SignInConfigSetNameInfo
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Avatar { get; set; } = string.Empty;
    }

    public class SignInPushArgInfo
    {
        public string Key { get; set; }
        public string Value { get; set; }
    }

    public class SignInResponseInfo
    {
        public bool Status { get; set; }
        public string MachineId { get; set; }
        public IPEndPoint IP { get; set; }
        public string Msg { get; set; }
    }
}
