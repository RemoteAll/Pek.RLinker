// 镜像 C# tuntap 数据类型（与 G:\GitHub\linker\src\linker.messenger.tuntap\Config.cs /
// lease\LeaseServerTreansfer.cs 字段逐一对应），供真 TuntapSerializer.cs 编译使用。
using System.Net;

namespace linker.messenger.tuntap
{
    public enum TuntapStatus : byte { Normal = 0, Operating = 1, Running = 2 }

    public enum TuntapSwitch
    {
        Gateway = 1,
        ShowDelay = 2,
        Upgrade = 4,
        AutoConnect = 8,
        Multicast = 16,
        DisableNat = 32,
        TcpMerge = 64,
        InterfaceOrder = 128,
        AppNat = 256,
        FakeAck = 512,
        SrcProxy = 1024
    }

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

    public sealed class TuntapForwardInfo
    {
        public IPAddress ListenAddr { get; set; } = IPAddress.Any;
        public int ListenPort { get; set; }
        public IPAddress ConnectAddr { get; set; } = IPAddress.Any;
        public int ConnectPort { get; set; }
        public string Remark { get; set; } = string.Empty;
        public string Error { get; set; } = string.Empty;
        public bool Disabled { get; set; }
    }

    public sealed class TuntapForwardTestWrapInfo
    {
        public string MachineId { get; set; }
        public List<TuntapForwardTestInfo> List { get; set; }
    }

    public sealed class TuntapForwardTestInfo
    {
        public int ListenPort { get; set; }
        public IPAddress ConnectAddr { get; set; } = IPAddress.Any;
        public int ConnectPort { get; set; }
        public string Error { get; set; } = string.Empty;
    }

    public sealed class TuntapFecProfileInfo
    {
        public int SourceSymbols { get; set; }
        public int RepairSymbols { get; set; }
        public bool Disabled { get; set; }
    }

    public sealed class DiscoveryProtocolSaveInfo
    {
        public string Name { get; set; } = string.Empty;
        public bool Disabled { get; set; } = true;
        public List<IPAddress> LanIps { get; set; } = new List<IPAddress>();
    }

    public partial class TuntapInfo
    {
        public string MachineId { get; set; }
        public TuntapStatus Status { get; set; }
        public IPAddress IP { get; set; } = IPAddress.Any;
        public byte PrefixLength { get; set; } = 24;
        public int Mtu { get; set; }
        public int MssFix { get; set; }
        public string Name { get; set; }
        public string SetupError { get; set; }
        public string NatError { get; set; }
        public string SystemInfo { get; set; }
        public List<TuntapLanInfo> Lans { get; set; } = new List<TuntapLanInfo>();
        public IPAddress Wan { get; set; } = IPAddress.Any;
        public List<TuntapForwardInfo> Forwards { get; set; } = new List<TuntapForwardInfo>();
        public TuntapSwitch Switch { get; set; }
        public string NetworkName { get; set; } = string.Empty;
        public TuntapVlsmStatus VlsmStatus { get; set; }
        public List<TuntapFecProfileInfo> FecProfile { get; set; } = new List<TuntapFecProfileInfo>();
        public List<DiscoveryProtocolSaveInfo> Discoverys { get; set; } = new List<DiscoveryProtocolSaveInfo>();
    }
}

namespace linker.messenger.tuntap.lease
{
    using linker.messenger.tuntap;

    public sealed class LeaseSubInfo
    {
        public IPAddress IP { get; set; } = IPAddress.Any;
        public byte PrefixLength { get; set; } = 32;
        public string Name { get; set; } = string.Empty;
    }

    public sealed class LeaseInfo
    {
        public IPAddress IP { get; set; } = IPAddress.Any;
        public byte PrefixLength { get; set; } = 24;
        public string Name { get; set; } = "linker";
        public string SubName { get; set; } = string.Empty;
        public List<LeaseSubInfo> Subs { get; set; } = new List<LeaseSubInfo>();
        public int Mtu { get; set; } = 1420;
        public int MssFix { get; set; }
        public TuntapVlsmStatus VlsmStatus { get; set; } = TuntapVlsmStatus.OneWay;
    }
}
