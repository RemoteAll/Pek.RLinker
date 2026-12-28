//! rlinker-rt：运行时 / I/O 层（tokio + socket2）。
//! STUN 客户端、信标 WAN 端口探测、UDP/TCP 同时打开传输、连接数据面、信令与编排。

pub mod connection;
// 局域网发现中继（C# `linker.discovery` 的 `DiscoveryRelayTransfer`/`Session`，第 140 步）
pub mod discovery_relay;
// 目标代理 socket 层（C# `linker.nat\LinkerDstProxy.cs` 的监听/拨号/UDP 回程，第 147 步）
pub mod dst_proxy;
// 配置导出跨节点存取客户端（C# `ExportResolver`，`ResolverType = 222`，第 158 步）
pub mod export_resolver;
pub mod forward_proxy;
// 源代理 socket 层（C# `linker.nat\LinkerSrcProxy.cs` 的 accept/拨号/管道，第 145 步）
pub mod src_proxy;
pub mod icmp;
// 节点中继（`TunnelType.Mesh`）的对扣数据面：C# `MeshSwapTransfer` + `SpeedLimit`（第 164 步）
pub mod mesh_swap;
pub mod messenger_conn;
pub mod net;
pub mod port_map;
pub mod portmap;
pub mod relay_node;
pub mod relay_transport;
pub mod reverse_client;
// 自升级（`Upgrade/` 目录热检测；封装 `dhrust::upgrade`，两个 bin 共用）
pub mod self_upgrade;
pub mod signaling;
pub mod speed_limit;
pub mod stun_client;
pub mod sys_id;
pub mod tls;
pub mod net_info;
pub mod route_level;
pub mod tz;
pub mod transfer;
pub mod transport;
pub mod tun;
pub mod tuntap_proxy;
pub mod updater;
pub mod wanport;
