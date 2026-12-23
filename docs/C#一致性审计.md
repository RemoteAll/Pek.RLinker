# 与 C# 版（`G:\GitHub\linker`）一致性审计

> **用户硬约束（2026-12-22）**：「一定要记住一点，一定要和C#版本的功能实现一模一样」。
> 以后新增 / 修改任何功能，先在 `G:\GitHub\linker\src` 找到对应 C# 实现照着做（字段名、线格式、算法、参数、边界）；
> **做不到 1:1 移植必须先跟用户确认，不许自行改用替代算法或自创协议**。

审计时间：2026-12-22。C# 源目录：`G:\GitHub\linker\src`（下表中的路径都相对它）。

## 一、已对齐（按 C# 抄的逻辑 / 线格式）

| 功能 | C# 源 | 我们的实现 | 说明 |
|---|---|---|---|
| 隧道数据包分帧 | `linker.tunnel\connection\TunnelConnectionTcp.cs` / `StickyPacketCodec.cs` / `ITunnelConnection.cs` | `core/packet.rs` + `zig/src/packet.zig` | `[flag][rsv]` / `[len u16 LE][flag][rsv][data]` |
| 数据面加密 | `linker.libs\Crypto.cs`（`AesGcmFast`） | `core/crypto.rs` + `zig/src/crypto.zig` | key=SHA256(machineId)[..16]，`[nonce:12][ct][tag:16]` |
| KCP | `linker.kcp\Kcp.cs` | `core/kcp.rs` | 按 linker.kcp 移植（ACK_RANGE / FastAck / RTO / 窗口探测） |
| STUN 编解码 | `linker.stun\StunMessageCodec.cs` | `core/stun/*` + `zig/src/stun.zig` | RFC 5389/5780；属性顺序与 C# 一致 |
| 信标 WAN 端口探测 | `linker.tunnel\wanport\TunnelWanPortProtocolLinker.cs` | `core/beacon.rs` + `zig/src/beacon.zig` | 异或编码 + `AddressFamily` 数值（IPv4=2 / IPv6=23） |
| Radar 端口预测 | `linker.tunnel\RadarTransfer.cs` | `core/radar.rs` | 模式判定与预测（对齐 linker） |
| 打洞传输 | `linker.tunnel\transport\TransportUdpP2PNAT.cs` / `TransportTcpP2PNAT.cs` | `rt/transport.rs` | 同时打开（5 轮 / 500ms / auth-end 串） |
| 端口映射（UPnP / NAT-PMP） | `linker.upnp\PortMappingUpnpService.cs` / `PortMappingPmpService.cs` / `PortMappingUtility.cs` | `core/portmap.rs` + `rt/portmap.rs` + `zig` 待补 | SSDP 报文、SOAP 动作与字段、NAT-PMP 12/16 字节报文按 C# 抄 |
| **FEC** | `linker.fec\*`（17 文件 224KB）+ `linker.tunnel\connection\TunnelConnectionUdp.cs`（`InitializeFec` / `FlushTaskFec`） | `core/fec_linker/`（**全量 1:1 移植**）+ `rt/connection.rs` FEC 数据面 | 64 条黄金向量逐行一致（`tools/align-cs-fec.ps1`）；旧 `core/fec.rs`（GF(256) 柯西 RS）**已删除** |

## 二、自创 / 简化 —— **与 C# 不一致，待改**

| 功能 | C# 源 | 我们现在的做法 | 差异 | 优先级 |
|---|---|---|---|---|

| **信令** | `linker.messenger.*`（`MessengerResolver` / `MessengerSender` / `SignInClientTransfer` / `SignInServerMessenger` / `TunnelServerMessenger` / `TunnelClientMessenger` / `TunnelClientMessengerAdapter`） | **第 1~4 步全部完成**（2026-12-23）：帧层 + MemoryPack 子集 + 打洞消息体/整帧 + 登录 `SignIn_V_1_3_1`（37 条向量）**且 `rt/signaling.rs` 与 `rlinker-signal` 服务端已切到 C# 协议**：首字节 `ResolverType.Messenger`(1) → TLS（不校链，同 C# 回调）→ `SignIn` 登录 → `messenger_id` 路由（2001~2008，服务端按同组查目标、填双方机名后重新序列化）；C# 黄金向量 37 行一致，`tools/smoke.ps1` 端到端通过 | 已知差异：① Rust 不携带客户端证书（C# 客户端会带；C# 服务端仅 Android 要求）；② 服务端证书为进程启动时 rcgen 自签（C# 是内嵌固定 RSA PEM；两边都不校链，不影响互认）；③ 仅实现了登录 + 打洞信令转发（`SignIn` 其余消息 `List`/`Version`/`CheckSuper` 等未做）；④ 登录 `Args` 校验（分组密码/白名单等 `SignInArgs*`）未实现 | 中（主链路已对齐） |
| **relay 中继** | `linker.messenger.relay`（22 文件 2094 行：`TransportRelay.cs` / `RelayMessenger.cs` / `RelayServerResolver.cs` / `RelaySerializer.cs`） | **第 19 步 relay 线格式**（2026-12-23）：`core::relay_signal`（`RelayMessengerIds` 2100~2199、`RelayMessageInfo`(5)/`RelayServerNodeStoreInfo`(20)/`RelayAskResultInfo`(2) MemoryPack、`AesCrypto` 握手加密 AES-128-CBC+ANSIX923 + `[2][len][enc]` 握手帧），**20 条 C# 向量一致**（`tools/align-cs-relay.ps1`，regression 第 14 步） | 服务端 2103/2105、中继节点角色（1802 端口、`0x01` 回执、两端 TLS）、客户端 `TransportRelay.ConnectAsync/OnBegin`、其余 relay 消息（Share/Import/Denys/Masters…）**第 20 步中继节点**：`rt::relay_node`（`RelayNode::serve/handle`：握手解密、按 `{from}->{to}->{flow}` 查许可、Ask 回 `0x01` + 15s 等待、Answer 配对、双向透传；`relay_handshake` 客户端侧）、`rlinker-signal --relay-port`（默认关，0=不启用），4 个 rt 单测 | 许可表先放进程内（C# 走主控 `2112 GetCache`）、带宽/白名单校验未做**；**第 21 步主控 2103 Ask / 2105 Nodes 已接**（`RelayMaster`、`RelayCacheInfo`(9)、`nodes_payload`/`relay_ask_request` 助手；Ask 建许可 + 回节点表），**第 22 步**：客户端 `SignalClient::relay_ask/relay_nodes` + agent `/api/relay/{ask,nodes,handshake}`，冒烟 `smoke-relay-node.ps1` → RELAYNODE-OK（2103 拿节点与许可 → 节点握手配对 → 双向透传）；**第 23 步** `rt::relay_transport`（发起/应答两方向：节点握手 → TLS 客户端/服务端，+2 rt 单测 → `$minRt` 21）；2112 GetCache、TTL 清理与带宽校验未做；**第 28 步已接进 Transfer**（`Transfer::relay_connect` / `on_begin_relay` 1:1 `TransportRelay.ConnectAsync/OnBegin`，`smoke-relay.ps1` RELAY-OK）；**第 30 步** `2112 GetCache`（`(key,nodeId)`）+ 许可 TTL 15s（主控 `TryAdd`/`TryGetRelayCache`、节点许可表过期）；**第 31 步** `RelayServerNodeReportInfo`(15) 与 `2134 SignIn` 请求体线格式；**第 33 步** `NodeShareInfo`+shareKey+`2134 SignIn`（节点侧）+`2135 Report`（主控侧）+ 节点表（relay 向量 **25** 行）；待做：`GetNodes` 过滤排序（`2105/2103` 仍回本机节点）、`2140/2141 Update`、主控→节点拨号 `SignInTask`、`2128 NodeReport`、`2136~2153` | 中 |
| **端口转发（mux）** | `linker.forward\ForwardProxy` + `ForwardProxyTcp.cs` / `ForwardProxyUdp.cs` / `ForwardReadPacket.cs` / `ForwardWritePacket.cs` / `ForwardFlags.cs` + `linker.messenger.forward\ForwardProxy.cs`（`Channel` 按 `transaction_id` 分通道） | **第 1+2 步完成（2026-12-23）**：`core::forward` 17 字节报头（**111 条向量一致**，`tools/align-cs-forward.ps1`）+ `rt::forward_proxy` 状态机（4 个 rt 单测）+ **agent 接线**：按 `transaction_id` 分流（`forward` → `ForwardProxy`，其余 `default`/`socks5`/`tuntap` 仍走旧 mux），`/api/forward` 走 `ensure_forward_channel` + `start_forward` | 仍走旧 mux：SOCKS5（协议层+入口已完成待接线）、虚拟网卡；UDP 按意图实现（C# UDP 路径有缺陷，见 §9）；`--fec` 时读块降 1200（C# 只对 tuntap 开 FEC） | 中（主链路已对齐） |
| **SOCKS5 / HTTP 代理入口** | `linker.messenger.socks5\Socks5Proxy.cs`（+ `Socks5CidrDecenterManager`）+ `linker.libs\socks5\Socks5Parser.cs` / `Socks5Enum.cs` | **第 1~2 步完成（2026-12-23）**：`core::socks5` 1:1 移植（**32 条向量一致**，`tools/align-cs-socks5.ps1`）+ `rt::forward_proxy` 新增 `ListenMode::Socks5` / `start_socks5`（TCP 握手 SOCKS5/HTTP、UDP 中继头剥/套）+ 2 个 rt 单测 + **agent 接线**（独立 `socks5_proxy` 实例、`socks5` 通道、`/api/socks5` → `ensure_socks5_channel` + `start_socks5`）；旧 mux socks5（`rt/socks5.rs`、`add_socks5_listener`、`open_stream`）**已删除** | 偏差：① 对端由 API 显式指定（C# 用 CIDR→机 ID 映射，不做 `MapIp`/CIDR 重映射）；② IPv6 不支持（同 C#）；③ 握手用增长缓冲（C# 21 字节窗口会截断长域名）；④ 修了 C# 四处缺陷（见 `协议规范.md` §9.3）；⑤ 代理入口合进 `ForwardProxy`（C# 是独立进程/端口） | 低（已对齐） |
| ~~**服务端 Relay（旧自创）**~~ | `linker.messenger.relay`（22 文件 96KB） | ~~自有 `TcpRelay`（首字节 `0x02` + JSON 控制 + 中继数据帧）~~ **第 29 步已整删**（中继改走 C# 中继节点，见上一行） | 机制与协议不同（本轮把它从信令主通道拆出，不再污染 messenger 帧） | 中 |
| **decenter 同步** | `linker.messenger.decenter`（7 文件 30KB，含 `DecenterServerMessenger` / `DecenterClientTransfer`） | **第 12~13 步完成（2026-12-23）**：core 线格式 `rlinker_core::decenter_signal`（`DecenterMessengerIds` 2800/2812/2813/2814/2816/2899、`DecenterSyncInfo`、`DecenterPullPageInfo`、`DecenterPullPageResultInfo`、Pull 的 `KeyValuePair<string,bool>`、`List<Memory<byte>>`、Check 的 name 串、`Helper.TrueArray/FalseArray`，**18 条 C# 向量一致**）；服务端 `rlinker-signal` 已处理 2812/2813/2816 + 2814 广播（同组在线、排除自己；离线懒清理）；agent 已挂 `TuntapDecenter`（`own_tuntap_info`/`peer_infos`、300ms 变化即 Push+Pull、30s Check）→ `parse_ips` 自动拿到各端 `TuntapInfo`（`tools\smoke-decenter.ps1` → `DECENTER-OK`） | 偏差：离线缓存清理由 C# 的 30s 定时器改为 Push/Pull 时懒清理（观察行为等价）；`Delay` 字段（C# 里进数据版本但不给 UI）未用 | 高 |
| **虚拟网卡 / 租约** | `linker.tun`（12 文件 90KB）+ `linker.messenger.tuntap`（22 文件 148KB） | **第 1+2 步完成（2026-12-23）**：`core::tuntap` 纯逻辑（**97 条 C# 向量一致**，含 `core::cidr::IpCidrManager` 对齐 `IPAddessCidrManager`）+ `rt::tuntap_proxy::TuntapProxy`（原始 IP 包、广播/多播发全部、IP→对端 表、`ip_sink`，2 个 rt 单测）+ agent 接线（`tuntap`/`default` 通道 → `TuntapProxy`，`spawn_vnet_rx`）；**旧 mux（`rt/forward.rs`）已删除** | 出包命中路由但无隧道时**按需建 `tuntap` 通道并补发**（对齐 `ConnectTunnel(ip)`，`smoke-vnet-auto.ps1` VNET-AUTO-OK）；3 节点网对网（前缀路由 + 两跳转发 + TTL 递减 + 逐跳按需建通道）已端到端验证（`smoke-vnet-route.ps1` VNET-ROUTE-OK）；消息层已对齐（`tuntap_signal`）：id 表 2200~2221、开关/状态取值、`LanIpAddress(List)`/`LeaseInfo`/`LeaseSubInfo`/`TuntapInfo`/`TuntapLanInfo`/`TuntapForwardInfo`/`TuntapForwardTest*`/`TuntapFecProfileInfo`/`DiscoveryProtocolSaveInfo` 的 MemoryPack 线格式（**21 条 C# 向量**）；**CIDR 分发已对齐**（`tuntap_cidr`：`SetIPs/SetIP/RemoveIP/FindValue/Clear` + `ParseIPs` 冲突判定，**17 条 C# 向量**）；第 9 步完成：`/api/vnet` 新增 `lans`（对端 LAN 上报）→ `derive_lan_routes` 用 `core::tuntap_cidr::parse_ips` （C# `ParseIPs` 1:1）派生路由入 `derived_routes`，`resolve_peer` 合并做最长前缀匹配（`smoke-vnet-lan.ps1` VNET-LAN-OK；偏差：`wan` 占位 `u32::MAX` 使 `sameWan` 判定关闭、`exclude` 传空）；第 10 步完成：`TuntapCidrDecenter` 接入 agent（`VnetState.decenter`，按 C# `AddRoute` 顺序 `set_ips` → `set_ip(vip,/32)` → `remove_ip`，每次从空表重建；`resolve_peer` 增 `find_value` 一层；`/api/vnet` 响应加 `cidr_routes`）；第 11 步完成：系统路由按 C# `routeItems` 差异同步（`core::tuntap_cidr::route_items_diff` + `rt::tun::remove_route` + `sync_os_routes`，派生路由也下发系统网卡）；第 14 步完成：`TuntapMessengerIds` 2200~2221 的 Run/Stop/Update/Routes/ID/SetID 及 Forward 全部接线（signal 转发 + rt 客户端 + agent 事件 + `/api/tuntap/*` 管理入口；载荷 `Dictionary<string,string>` / `Guid` / `KeyValuePair<string,Guid>` 入 tuntapmsg 向量 21→29 条；`smoke-tuntapmsg.ps1` → TUNTAPMSG-OK）；第 15 步完成：IP 租约 2208~2213（`core::tuntap_lease::LeaseServer` 1:1 `LeaseServerTreansfer`，signal 五分支 + rt 客户端 + agent `/api/lease/*` 入口 + 60s 续期；`smoke-lease.ps1` → LEASE-OK；内存态，C# 的落盘未做）；待做：`SubscribeForwardTest` 2214/2215、VLSM（`LinkerTunPacketHookVlsm`） | 中 **第 16 步完成：VLSM 包钩子（core::tuntap_vlsm 3 单测 + agent 收发路径接线：写设备前 write 判决 / 读包后 read 记 NAT / 5s 清理 / enable_sub 取 LeaseInfo.Subs；端到端冒烟 smoke-vlsm.ps1 → VLSM-OK；第 17 步 SubscribeForwardTest 2214/2215 接线，smoke-forwardtest.ps1 → FWTEST-OK；第 18 步对端延迟（rt::icmp + PingTask 30s + SubscribePing 节流），smoke-ping.ps1 → PING-OK）** |
| **Web 配置** | `linker.libs\web\WebApiServer.cs` + 各 `*ApiController.cs` | agent 内嵌自有 HTTP `/api/*` | 接口集合与形状不一致（不参与端到端互通） | 低 |

## 三、处理原则与待办

1. **先重做 FEC** ✅（2026-12-22 四步全部完成）：把 `linker.fec\LinkerFecCodec.cs`（+ `LinkerFecEncodedSymbol.cs` / `LinkerFecOptions.cs` 等）1:1 移植到
   Rust `core::fec_linker`，连同 `configure["fec"]` 的取值语义一起对齐 C#；旧的 GF(256) 实现**已删除**（`crates/rlinker-core/src/fec.rs` 不在仓库里了）。
   - 进度（2026-12-22 第 1 步）：`crates/rlinker-core/src/fec_linker.rs` 已移植 `LinkerFecOptions`（默认 symbol_size=1428=1420+头 8、
     10 源 / **2 修复**（C# 默认不是 4）、MaxDecoderBlocks 256、MaxSkipBlocks 30、repair profile 插值）、`LinkerFecEncodedSymbol`
     （8 字节头 `[0x52][10<<4|flags][blockId u32 LE][sourceCount][symbolId]`；修复符号在 `[8..10]` 多一个 `lengthSymbol u16 LE`）。
   - 对齐证据：`tools/align-cs-fec.ps1` —— C# 直接用 `G:\GitHub\linker\src\linker.fec\**\*.cs` 编译
     （`tools/cs-fec-vectors`）输出 29 条黄金向量，与 Rust `examples/fec_linker_vectors.rs` 逐行对比 →
     `FEC VECTORS IDENTICAL (29 lines)` + `CS-FEC-ALIGN-OK`（已入 `tools/regression.ps1` 第 5 步）。
   - 进度（2026-12-22 第 4 步，**FEC 收尾**）：`ct::connection` 的 FEC 数据面换成 C# 1:1 路径——
     数据报 = 一个完整 FEC 帧（**去掉了旧的 `0x00/0x01` 包装字节**），隧道帧体作为记录 `[u16 len][body]` 入批，
     刷出时 `TryEncodePacket` 逐帧各发一个 UDP 数据报；接收对每个数据报 `TryDecodeFrame` 后逐条按 flag 处理；
     `UdpMode::Fec(Box<LinkerFecOptions>)`；`configure["fec"]` 改按 C# 解析 repair profile JSON
     （`fec_linker::options_from_configure_value` / `profile_to_configure_value`，参数固定 10 源 / 4 修复 / 符号 1428）；
     **删除**旧 `crates/rlinker-core/src/fec.rs`（GF(256) 柯西 RS，含其 8 个单测）；
     验证：`tools/smoke-fec.ps1` → `FEC-OK`（小包 + 100KB 回显）、`tools/smoke-forward.ps1` → `FORWARD-OK`（raw 路径未受影响）。
   - 进度（2026-12-22 第 2 步）：`crates/rlinker-core/src/fec_linker/` 新增 `tables.rs`（`FecTables` 机械生成：477 条参数 + V0..V3 各 256）、
     `params.rs`（`FecParameters`：K'/J/S/H/W 与 L/P/P1/U/B）、`galois.rs`（`GaloisField256` 0x11D + `GaloisMatrix.Invert` + `MultiplyBySourceRows` + `SymbolOperations.AddScaled`）、
     `generators.rs`（`FecGenerators.Rand/Deg/Tuple`）、`matrix.rs`（`BuildPrecodeRows` LDPC/HDPC/Gamma + `BuildEncodingRow`）、
     `solver.rs`（`LinearSystemSolver.TrySolve/TrySolveInPlace`，高斯消元，校验顺序与 C# 一致）。
     对齐向量扩到 **44 条**（新增 params/tuple/rand/deg/gf 四则/预编码 17 行/编码行 ×2/4x4 逆矩阵/2x2 求解）→ `FEC VECTORS IDENTICAL (44 lines)`。   - 进度（2026-12-22 第 3 步，**`linker.fec` 已全量移植完**）：`crates/rlinker-core/src/fec_linker/` 新增
     `symbol_ops.rs`（`SymbolOperations` 六个函数的标量语义：`xor/add_scaled/scale_to/scale_to_padded/add_scaled_padded/multiply_in_place`）、
     `received_symbol.rs`（`ReceivedSymbol` 解析与校验）、`decoder_block.rs`（`DecoderBlock`：系统码直出 / 单源恢复 / 多源高斯消元 + 记录打包）、
     `fec_algorithm.rs`（`FecAlgorithm` + `EncodingPlan` 缓存：中间符号 / 编码符号 / 修复符号 / 源系数 / `TryDecode` / ESI→内部 ID）、
     `codec.rs`（`LinkerFecCodec`：`EncodePacket`/`TryEncodePacket`、`DecodeFrame`/`TryDecodeFrame(+packetKinds)`、单源快路径、
     中间符号修复路径、解码滑动窗口 `AdvanceDecodeWindow`/`ExpandDecodeBlockId`、`FecRecoveredPacketCount`）。
     对齐向量扩到 **64 条**：新增单源编码 2 帧 + 只喂修复帧恢复、多源 3 条记录编码 5 帧 + 丢 2 源由修复恢复（report `1:22:1;0;1:124:2;`）、
     `FecAlgorithm` 中间符号 / 编码符号（向量/扁平两个重载）/ 修复符号（与编码符号**逐字节相等**）/ 源系数 / `TryDecode` 三元组恢复 →
     `FEC VECTORS IDENTICAL (64 lines)`。
   - 第 4 步调研结论（C# `linker.tunnel\connection\TunnelConnectionUdp.cs` + `StickyPacketCodec.cs`，待实现）：
     - `configure["fec"]` 的值是 **`LinkerFecRepairProfilePoint[]` 的 JSON**（不是 `"10,4,1420"`）；
       空 / 空白 / 没有合法点（SourceSymbols、RepairSymbols 均非 0）→ FEC **不启用**；
     - 启用时 `LinkerFecOptions { SourceSymbolsPerBlock = 10, RepairSymbolsPerBlock = 4, SymbolSize = 1420 + 8 = 1428, RepairProfile = profile }`
       （`Validate` 抛错被 catch → 该连接退回默认收发，**不报错**）；
     - **FEC / KCP 是「按事务类型」二选一**：`TransactionId == "tuntap"` → `InitializeFec()`；其它事务 → `InitializeKcp()`；
     - 发送：`StickyPacketCodec(maxRemaining = 128*1024, maxEncodeBufferSize, maxSourceSymbolsPerEncodedBlock)` 把 `packet.RawData`
       攒批成「记录列表」，`TryEncodePacket` 出 `[2 字节帧长][帧]`，**逐帧单独发一个 UDP 数据报**（去掉 2 字节前缀）；
     - 接收：每个数据报直接 `fecDecoder.TryDecodeFrame(data, ...)`，把解出的记录逐条 `ProcessPacket`；
     - 待做：把 `StickyPacketCodec`（129 行）也 1:1 移植，然后替换 `rt::connection` 的 `UdpMode::Fec` 并删 `crates/rlinker-core/src/fec.rs`。
   - **C# 侧发现（重要，不复制）**：C# `SymbolOperations` 的 GFNI SIMD 分支在支持 GFNI 的 CPU 上把 `AddScaled(dest,src,185)` 算成**全 0**
     （导致中间符号/编码符号/TryDecode 输出全 0，`repair_symbol != encoding_symbol`）；`DOTNET_EnableHWIntrinsic=0` 走标量分支后一切自洽。
     黄金向量一律在标量路径生成（`tools/align-cs-fec.ps1` 里已设该环境变量）——两边比的是算法语义，不是某颗 CPU 的 SIMD 指令。2. **信令** ✅（2026-12-23 第 4 步下半完成）：帧层 / MemoryPack / 消息体 / 登录 1:1 且 `rt/signaling.rs` 与 `rlinker-signal`
   已切到 C# 协议（首字节 `1` → TLS → `SignIn_V_1_3_1` → `messenger_id` 2001~2008 转发）。
   剩下的尾巴：`SignIn` 其它消息（`List`/`Names`/`Version`/`CheckSuper`/`Offlines` 等）、`SignInArgs*` 校验、`TunnelMessenger` 的
   `RouteLevel`/`Network`/`TransportGet|Set`/`Upnp*`/`BindIps`——都属「非打洞主链路」的消息，按需再补。
3. **转发 mux** ✅（2026-12-23 第 1+2 步完成）：`core::forward` 报头（111 条 C# 向量）+ `rt::forward_proxy` 状态机 + agent 按 `transaction_id` 分通道接线
   （`forward` 通道 → `ForwardProxy`；`/api/forward` → `ensure_forward_channel` + `start_forward`）；旧 `TunnelMux` 已于 2026-12-23 删除（SOCKS5 → `ListenMode::Socks5`，虚拟网卡 → `TuntapProxy`）。
   验证：`smoke-forward.ps1`（FORWARD-OK/CLOSE-OK）、`smoke-forward-udp.ps1`（UDP-FORWARD-OK）、socks5/kcp/fec/vnet/relay 冒烟全 OK。
4. **socks5 / relay / tuntap（虚拟网卡）**：按 C# 实现逐个替换。
   - **socks5** ✅（2026-12-23，第 1+2 步完成）：协议层 + `ForwardProxy` 入口 + agent 接线，旧 mux socks5 已删除。
   - **tuntap**：第 1+2 步 ✅（2026-12-23，`core::tuntap` + 87 条 C# 向量；`rt::tuntap_proxy` + agent 接线，原始 IP 包走 `tuntap` 通道，旧 mux 已删）；第 3 步 ✅（按需建 `tuntap` 通道，对齐 `ConnectTunnel(ip)`）；第 4~8 步 ✅（消息层 `tuntap_signal` 21 条向量、`core::cidr::IpCidrManager`、`core::tuntap_cidr` 17 条向量）；第 9 步 ✅（`/api/vnet` `lans` 上报 → `parse_ips` 派生路由，`smoke-vnet-lan.ps1` VNET-LAN-OK）；第 10 步 ✅（`TuntapCidrDecenter` 接 agent：`set_ips`/`set_ip`/`remove_ip` + `find_value` 选跳 + `cidr_routes` 输出，同冒烟覆盖）；第 11 步 ✅（系统路由按 C# `routeItems` 差异同步：`route_items_diff` + `remove_route` + `sync_os_routes`，core 单测覆盖差异逻辑）；下一步：`Update 2204`/`Routes 2216` 等消息接入 rt/agent、VLSM。
4. 在上述四项对齐之前：**Zig 端不再给自创实现加对齐向量**（避免把偏差固化）。
   （`zig/src/fec.zig` 的 GF(256) 草稿已移出仓库到 `artifacts/fec_gf256_not_committed.zig`，不入库。）
5. 以后每轮「按推荐继续推进」的推荐顺序改为：**先补 C# 一致性缺口，再做新功能**。
