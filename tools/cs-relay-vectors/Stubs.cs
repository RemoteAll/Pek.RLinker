global using linker.messenger.relay.messenger;
global using linker.messenger.relay.server;
global using linker.tunnel.connection;
global using linker.tunnel.transport;

// 镜像 C# relay 数据类型（与 G:\GitHub\linker\src\linker.messenger.relay 下同名类型逐一对应），
// 供真 RelaySerializer.cs + 真 Crypto.cs 编译使用。
using System.Net;

namespace linker.tunnel.connection
{
    [Flags]
    public enum TunnelProtocolType : byte
    {
        None = 0,
        Tcp = 1,
        Udp = 2,
        All = 255
    }
}

namespace linker.messenger.relay.messenger
{
    public enum RelayMessengerType : byte
    {
        Ask = 0,
        Answer = 1,
    }
}

namespace linker.tunnel.transport
{
    using linker.messenger.relay.messenger;

    public sealed partial class RelayMessageInfo
    {
        public RelayMessengerType Type { get; set; }
        public ulong FlowId { get; set; }
        public string FromId { get; set; }
        public string ToId { get; set; }
        public string MasterId { get; set; }
    }

    public partial class RelayInfo
    {
        public string NodeId { get; set; }
        public string MasterId { get; set; }
        public IPEndPoint Node { get; set; }
        public string Host { get; set; }
    }

    public partial class RelayAskResultInfo
    {
        public RelayInfo Info { get; set; }
        public string MasterId { get; set; }
        public List<linker.messenger.relay.server.RelayServerNodeStoreInfo> Nodes { get; set; } = new List<linker.messenger.relay.server.RelayServerNodeStoreInfo>();
    }
}

namespace linker.messenger.relay.server
{
    using linker.tunnel.connection;

    public class RelayServerNodeInfo
    {
        public string NodeId { get; set; }
        public string Name { get; set; } = "default";
        public string Host { get; set; } = string.Empty;
        public TunnelProtocolType Protocol { get; set; } = TunnelProtocolType.Tcp;
        public int Connections { get; set; }
        public int Bandwidth { get; set; }
        public int DataEachMonth { get; set; }
        public long DataRemain { get; set; }
        public string Url { get; set; } = "https://linker.snltty.com";
        public string Logo { get; set; } = "https://linker.snltty.com/img/logo.png";
    }

    public class RelayServerNodeReportInfo : RelayServerNodeInfo
    {
        public string MasterKey { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public int ConnectionsRatio { get; set; }
        public double BandwidthRatio { get; set; }
        public int MasterCount { get; set; }
    }

    public sealed class RelayServerNodeStoreInfo : RelayServerNodeReportInfo
    {
        public int Id { get; set; }
        public int BandwidthEach { get; set; } = 50;
        public bool Public { get; set; }
        public long LastTicks { get; set; }
        public int Delay { get; set; }
        public bool Manageable { get; set; }
        public string ShareKey { get; set; } = string.Empty;
    }

    public class CacheInfo
    {
        public ulong FlowId { get; set; }
        public bool Super { get; set; }
        public double Bandwidth { get; set; }
    }

    public sealed partial class RelayCacheInfo : CacheInfo
    {
        public string FromId { get; set; }
        public string FromName { get; set; }
        public string ToId { get; set; }
        public string ToName { get; set; }
        public string GroupId { get; set; }
        public string UserId { get; set; } = string.Empty;
    }

    public partial class RelayServerNodeReportInfoOld
    {
        public string Id { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public int MaxConnection { get; set; }
        public double MaxBandwidth { get; set; }
        public double MaxBandwidthTotal { get; set; }
        public double MaxGbTotal { get; set; }
        public long MaxGbTotalLastBytes { get; set; }
        public double ConnectionRatio { get; set; }
        public double BandwidthRatio { get; set; }
        public bool Public { get; set; }
        public int Delay { get; set; }
        public IPEndPoint EndPoint { get; set; }
        public long LastTicks { get; set; }
        public string Url { get; set; } = "https://linker-doc.snltty.com";
        public TunnelProtocolType AllowProtocol { get; set; } = TunnelProtocolType.Tcp;
        public string Version { get; set; } = string.Empty;
        public bool Sync2Server { get; set; }
    }
}

namespace linker.messenger.node
{
    /// <summary>镜像 C# `linker.messenger.node/INodeConfigStore.cs` 的 `NodeShareInfo`（formatter 写 4 成员）。</summary>
    public sealed class NodeShareInfo
    {
        public string NodeId { get; set; } = string.Empty;
        public string Host { get; set; } = string.Empty;
        public string Name { get; set; } = string.Empty;
        public string MasterKey { get; set; } = string.Empty;
    }

    // 下列类型只为让真 `NodeSerializer.cs` 能编译（本项目暂未用到它们的线格式）
    public sealed class MastersRequestInfo
    {
        public string NodeId { get; set; }
        public int Page { get; set; }
        public int Size { get; set; }
    }
    public sealed class MasterConnInfo
    {
        public string NodeId { get; set; }
        public System.Net.IPEndPoint Addr { get; set; }
    }
    public sealed class MastersResponseInfo
    {
        public int Page { get; set; }
        public int Size { get; set; }
        public int Count { get; set; }
        public List<MasterConnInfo> List { get; set; } = new List<MasterConnInfo>();
    }
    public sealed class MasterDenyStoreRequestInfo
    {
        public string NodeId { get; set; }
        public int Page { get; set; }
        public int Size { get; set; }
        public string Str { get; set; }
    }
    public sealed class MasterDenyStoreResponseInfo
    {
        public int Page { get; set; }
        public int Size { get; set; }
        public int Count { get; set; }
        public List<MasterDenyStoreInfo> List { get; set; } = new List<MasterDenyStoreInfo>();
    }
    public sealed class MasterDenyStoreInfo
    {
        public int Id { get; set; }
        public uint Ip { get; set; }
        public uint Plus { get; set; }
        public string Str { get; set; }
        public string Remark { get; set; }
    }
    public sealed class MasterDenyAddInfo
    {
        public string NodeId { get; set; }
        public int Id { get; set; }
        public string Str { get; set; }
        public string Remark { get; set; }
    }
    public sealed class MasterDenyDelInfo
    {
        public string NodeId { get; set; }
        public int Id { get; set; }
    }
}

namespace linker.libs
{
    /// <summary>镜像 C# `linker.libs\Helper.cs` 的常量（`GlobalString` 等）。</summary>
    public static class Helper
    {
        public const string GlobalString = "snltty";

        static readonly byte[] emptyArray = [];
        public static byte[] EmptyArray => emptyArray;

        static readonly byte[] trueArray = [1];
        public static byte[] TrueArray => trueArray;

        static readonly byte[] falseArray = [0];
        public static byte[] FalseArray => falseArray;
    }
}

namespace linker.messenger.updater
{
    /// <summary>向量程序用最小定义（真类型在 UpdaterConfigSync.cs，依赖太多不编进来）。</summary>
    public sealed class UpdaterSyncInfo
    {
        public bool Sync2Server { get; set; }
    }
}

namespace linker.messenger.reverse
{
    public sealed class ReverseAddResultInfo
    {
        public bool Success { get; set; }
        public string Message { get; set; }
        public byte BufferSize { get; set; }
    }
    public sealed class ReverseAddForwardInfo
    {
        public string MachineId { get; set; }
        public ReverseInfo Data { get; set; }
    }
    public sealed class ReverseRemoveForwardInfo
    {
        public string MachineId { get; set; }
        public int Id { get; set; }
    }
    public sealed class ReverseProxyInfo
    {
        public ulong Id { get; set; }
        public string Domain { get; set; }
        public int RemotePort { get; set; }
        public byte BufferSize { get; set; }
        public string MachineId { get; set; }
        public string NodeId { get; set; }
        public System.Net.Sockets.ProtocolType ProtocolType { get; set; }
        public System.Net.IPAddress Addr { get; set; }
    }
    public sealed class ReverseAddInfo
    {
        public string Domain { get; set; }
        public int RemotePort { get; set; }
        public string NodeId { get; set; }
        public string MachineId { get; set; }
        public string GroupId { get; set; }
        public bool Super { get; set; }
        public double Bandwidth { get; set; }
    }
    public sealed class ReverseInfo
    {
        public long Id { get; set; }
        public string Name { get; set; }
        public string Domain { get; set; }
        public int RemotePort { get; set; }
        public byte BufferSize { get; set; }
        public System.Net.IPEndPoint LocalEP { get; set; }
        public bool Started { get; set; }
        public string Msg { get; set; }
        public string LocalMsg { get; set; }
        public int RemotePortMin { get; set; }
        public int RemotePortMax { get; set; }
        public string NodeId { get; set; }
    }
}

namespace linker.messenger.reverse.server
{
    public class ReverseServerNodeReportInfo
    {
        public string NodeId { get; set; }
        public string Name { get; set; }
        public string Host { get; set; }
        public string Domain { get; set; }
        public int WebPort { get; set; }
        public string TunnelPorts { get; set; }
        public int Connections { get; set; }
        public int Bandwidth { get; set; }
        public int DataEachMonth { get; set; }
        public long DataRemain { get; set; }
        public string Url { get; set; }
        public string Logo { get; set; }
        public string MasterKey { get; set; }
        public string Version { get; set; }
        public int ConnectionsRatio { get; set; }
        public double BandwidthRatio { get; set; }
        public int MasterCount { get; set; }
    }
    public sealed class ReverseServerNodeStoreInfo : ReverseServerNodeReportInfo
    {
        public int Id { get; set; }
        public int BandwidthEach { get; set; }
        public bool Public { get; set; }
        public long LastTicks { get; set; }
        public int Delay { get; set; }
        public bool Manageable { get; set; }
        public string ShareKey { get; set; }
    }
    public partial class ReverseServerNodeReportInfoOld
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public double MaxBandwidth { get; set; }
        public double MaxBandwidthTotal { get; set; }
        public double MaxGbTotal { get; set; }
        public long MaxGbTotalLastBytes { get; set; }
        public double BandwidthRatio { get; set; }
        public bool Public { get; set; }
        public int Delay { get; set; }
        public string Domain { get; set; }
        public System.Net.IPAddress Address { get; set; }
        public long LastTicks { get; set; }
        public string Url { get; set; }
        public bool Sync2Server { get; set; }
        public string Version { get; set; }
        public int WebPort { get; set; }
        public int[] PortRange { get; set; }
    }
}
