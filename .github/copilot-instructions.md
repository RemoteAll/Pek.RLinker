# Pek.RLinker · 项目指令

> 全项目通用规则见用户级《跨项目接续协议》。
> **开工先读（存在则读，按序）**：`.github/copilot-instructions.md` → `docs/项目接续指南.md` → `docs/用户档案.md` → `docs/项目记忆.md` → `docs/决策记录.md` 最新节。

## 项目定位

复刻 [snltty/linker](https://github.com/snltty/linker)（C#）的 **P2P 打洞逻辑**，用于 P2P 打洞与多地内部办公组网，多端可复用（桌面 / App / 嵌入式 / Web 配置）。

- **分层**：`crates/rlinker-core`（纯逻辑、无 I/O，语言无关，**Zig 对齐基线**）/ `crates/rlinker-rt`（tokio+socket2 运行时）/ `crates/rlinker-signal`（信令+信标+STUN 服务端）/ `crates/rlinker-agent`（无头客户端 + 内嵌 Web 配置）/ `src-tauri`（桌面/App 壳，独立于主工作区）。
- **平台/语言差异只出现在 I/O 层**（`rlinker-rt`）；`rlinker-core` 不得引入 tokio / 网络 / 平台 API（Zig 端按 `docs/协议规范.md` 对齐）。
- 协议细节见 `docs/协议规范.md`；架构见 `docs/架构设计.md`。

## 关键约定

| 事项 | 约定 |
|---|---|
| **与 C# 一致（铁律）** | 用户 2026-12-22：「一定要记住一点，**一定要和C#版本的功能实现一模一样**」。任何功能先在 `G:\GitHub\linker\src` 找对应 C# 实现照做（字段名/线格式/算法/参数/边界）；做不到 1:1 必须先用户确认，**禁止自创替代算法或自创协议**。现状缺口见 `docs/C#一致性审计.md`（FEC / 信令 / 转发 mux / relay / tuntap）。 |
| 打洞逻辑来源 | 以 `G:\GitHub\linker`（C#）为准；改动前先对照原实现 |
| 分帧/加密 | TunnelPacket 分帧；AES-128-GCM（key=SHA256(machineId)[..16]、nonce=TickCount64\|\|TickCount） |
| messenger 心跳 | `[u32 len][body]` **裸帧** `snltty.tcp.ping` / `snltty.tcp.pong`（C# `IConnection.CallbackPacket` 先按字节比对，ping 回 pong、pong 记延迟，都不进上层）；空闲 ≥3s 发 ping（`rlinker-rt::messenger_conn` 写任务兼心跳，`rlinker-core::messenger::TCP_PING_BODY`）—— 不实现会把心跳帧当请求解成 `messenger_id=11897` |
| 信令 | **已按 C# 对齐**（2026-12-23）：控制端口首字节 `ResolverType` 分流（`1`=messenger：TLS + `SignIn_V_1_3_1` 登录 + `messenger_id` 2001~2008 转发；**旧的 `2`=自创中继第 29 步已删**）；细节见 `docs/协议规范.md` §6 |
| 端口映射 | UPnP/NAT-PMP 按 `linker.upnp` 实现（SSDP/SOAP/NAT-PMP 报文逐字节对齐） |
| 中继节点对外 host | **控制端口**（不是 `--relay-port`）：control 端口按首字节 `1`/`2`/`9` 分流（= C# 一个 `ServicePort` 全角色），`--relay-port` 只是额外的 relay 监听；`set_host` 会打 C# 同格式日志 `build relay share key : <b64>` / `share key manager: <b64>` |
| 端口转发 | **已按 C# 对齐**（2026-12-23）：`core::forward` 17 字节报头 + `rt::forward_proxy` 状态机（向量 111 条、rt 单测 4 个）；agent 按 `transaction_id` 分通道（`forward` → `ForwardProxy`；`/api/forward` 走 `ensure_forward_channel` + `start_forward`）；旧 `TunnelMux` 已删除 |
| 虚拟网卡 | **第 14 步完成**（2026-12-23）：`core::tuntap`（向量 97 条）+ `rt::tuntap_proxy`（rt 单测 2 个）+ agent 接线（`spawn_vnet_rx`、按需建 `tuntap` 通道、三节点网对网）；消息层 `tuntap_signal`（21 条向量）、`core::cidr::IpCidrManager`、`core::tuntap_cidr`（17 条向量，`ParseIPs` 1:1）；`/api/vnet` 的 `lans` 上报 → `parse_ips` 派生路由 + `TuntapCidrDecenter` 接入（`VnetState.decenter`、`resolve_peer` 增 `find_value` 层、响应含 `lan_routes`/`cidr_routes`）；**系统路由按 C# `routeItems` 差异同步**（`core::tuntap_cidr::route_items_diff` + `rt::tun::remove_route` + `sync_os_routes`）；**`TuntapMessengerIds` 2200~2221 已接线**（Run/Stop/Update/Routes/ID/SetID + Forward，signal 转发 + rt 客户端 + agent 事件 + `/api/tuntap/*` 入口，`smoke-tuntapmsg.ps1` TUNTAPMSG-OK）；**IP 租约 2208~2213 已接线**（`core::tuntap_lease::LeaseServer` 1:1 `LeaseServerTreansfer`，signal 五分支 + rt 客户端 + agent `/api/lease/*` + 60s 续期，`smoke-lease.ps1` LEASE-OK）；**第 16 步 VLSM**（`core::tuntap_vlsm` 1:1 `LinkerTunPacketHookVlsm`，3 单测，core 113；**已接 agent**：`spawn_vnet_rx` 写设备前 `write` 判决、设备读包后 `read` 记 NAT、5s `cleanup`、`enable_sub` = `LeaseInfo.Subs` 非 0 条数>0、`/api/vnet` 增 `vlsm` 字段；`smoke-lease` 实测 `enable_sub:true`）；旧 mux 已删；`smoke-vlsm.ps1` VLSM-OK（T1 拦包 / T2 eq / T3 NAT 反向 / 不匹配仍拦）；**第 17 步 SubscribeForwardTest 2214/2215 已接线**（`/api/tuntap/forwardtest`，`smoke-forwardtest.ps1` FWTEST-OK）；**第 18 步对端延迟**（`rt::icmp`：Win `IcmpSendEcho` / Unix `SOCK_DGRAM` ICMP；`/api/tuntap/subscribeping` + 30s `PingTask`，`smoke-ping.ps1` PING-OK）；**第 19 步 relay 线格式**（`core::relay_signal`：2100~2199 常量、`RelayMessageInfo`(5)/`RelayServerNodeStoreInfo`(20)/`RelayAskResultInfo`(2)、`AesCrypto` 握手加密 AES-128-CBC+ANSIX923、`[2][len][enc]` 握手帧，20 条 C# 向量一致）；**第 20 步中继节点**（`rt::relay_node`：握手解密 / 按 `{from}->{to}->{flow}` 查许可 / Ask 回 `0x01` + 15s 等待 / Answer 配对 / 双向透传；`rlinker-signal --relay-port`，0=不启用；rt 单测 4 个）；**第 21 步主控 2103 Ask / 2105 Nodes**（`SignalState.relay_master`：Ask 校验同组 → 建许可 → 回 `RelayAskResultInfo{master_id, nodes}`；`RelayCacheInfo`(9) 与 `nodes_payload`/`relay_ask_request` 助手；Ask 请求体 FlowId 是 **uint**）；**第 22 步**：客户端 `rt::SignalClient::relay_ask/relay_nodes` + agent `/api/relay/{ask,nodes,handshake}`，`smoke-relay-node.ps1` RELAYNODE-OK（Ask → 许可 → 节点配对 → 双向透传）；**第 23 步** `rt::relay_transport`（发起 `relay_connect_initiator` = Ask 握手 + TLS 客户端；应答 `relay_connect_answerer` = Answer 握手 + TLS 服务端，5s 超时；rt 单测 2 个 → rt 21）；**第 24 步** `connection::start_stream`（任意流接管隧道分帧，`start_tcp` 改为走它；rt 单测 → 22）；**第 27/28 步**：`RelayInfo::resolve_node`（C# `GetEndpoint`）+ `rt::transfer` 接中继（`relay_connect` → 2103 Ask + `configure["relay"]` + Begin + 节点 TLS 客户端；`on_begin_relay` → Answer + TLS 服务端；`start_stream(..., "TcpRelay", false, None)`），`smoke-relay.ps1` RELAY-OK；**第 29 步已删旧自创中继全套**（`core::signaling`、`start_relay`、`relay_open/take_relay_rx/on_relay_offer/relay_channel`、`ResolverType=2` 分支）；**第 30 步**：`2112 GetCache`（`(key,nodeId)` 向量 21 行）+ 许可 **TTL 15s**（主控 `add_relay` `TryAdd` + `try_get_relay_cache`，节点许可表过期）+ agent `/api/relay/getcache`，`smoke-relay-node` RELAYNODE-OK；**第 31 步**：`RelayServerNodeReportInfo`(15) + `2134 SignIn` 三串请求体线格式；**第 33 步**：`NodeShareInfo`(4)+base64+shareKey、`2134 SignIn`（节点侧校验）、`2135 Report`（主控侧改节点表）、`set_host` 时 `BuildShareKey` + 本机节点入表（relay 向量 **25** 行）；待做：`GetNodes` 过滤排序（`2105/2103` 现仍回本机节点）、`2140/2141 Update`、主控→节点拨号 `SignInTask`、`2128`/`2136~2153` |
| decenter 同步 | **第 12~13 步完成**（2026-12-23）：`core::decenter_signal`（id 2800/2812/2813/2814/2816/2899、`DecenterSyncInfo`、`DecenterPullPageInfo`/`ResultInfo`、Pull 的 `KeyValuePair<string,bool>`、`List<Memory<byte>>`、`Helper.TrueArray/FalseArray`，**18 条 C# 向量一致**）；`rlinker-signal` 处理 2812/2813/2816 + 广播 2814（同组在线、排除自己）；agent 挂 `TuntapDecenter`（`own_tuntap_info`/`peer_infos`、300ms 变化即 Push+Pull、30s Check）→ `parse_ips` 自动拿到各端 `TuntapInfo`（`smoke-decenter.ps1` DECENTER-OK） |
| SOCKS5 | **已按 C# 对齐**（2026-12-23）：`core::socks5` 1:1 移植 C# `Socks5Parser.cs`（向量 32 条）+ `rt::forward_proxy` 的 `ListenMode::Socks5` / `start_socks5`（rt 单测 2 个）+ agent 接线（独立 `socks5_proxy`、`socks5` 通道、`/api/socks5`）；旧 mux socks5 已删（旧 `TunnelMux` 只剩虚拟网卡） |
| 更新（updater） | **第 50 步**：`core::updater_signal`（2601~2620 常量 + 6 个 DTO，向量 `relay.upd.*`）+ signal 按 C# `UpdaterServerMessenger` 实现服务端侧（查询 2607/2617/2619/2620、2614 Msg、2608 ConfirmServer、2609 ExitServer、2603/2601/2615/2605/2611/2613 转发）；`UpdaterHelper` 下载/安装未移植（`SignalState.updater`：Status=Checked、Version=null） |
| 内网穿透（reverse） | **第 51 步**：`core::reverse_signal`（2305~2361 全部 41 个 id + `ReverseServerNodeReportInfo`(17) / `ReverseServerNodeStoreInfo`(22；`Delay`/`ShareKey` 不上线) + `reverse_nodes_payload`/`parse_reverse_nodes_payload`，向量 `relay.rev.*`）+ signal `2328 Nodes` （`SignalState.reverse_nodes` + `reverse_get_nodes`：过滤/排序/清 ShareKey·MasterKey/`LastTicks=|now-last|`，白名单表未移植→非 super 恒空）|
| 内网穿透（reverse）· 节点表 | **第 52 步**：`crates/rlinker-signal/src/reverse.rs` 的 `ReverseMaster`（照 C# `NodeReportTransfer` 基类：BuildShareKey / get_nodes / SignIn / Report / Masters / Update / Import / Remove / deny 一份独立表）；signal 接 **20 个 id**（2321 NodeReport、2334 Heart、2328 Nodes、2336~2347、2354~2361）+ reverse 拨号（10s `2336`）与上报（5s `2337`）；`main.rs` `set_reverse_host`；vector `relay.rev.old.hex` → relay align **46** 行；signal 单测 **14**（含 Rust↔Rust 端到端）|
| 内网穿透（reverse）· 控制面 | **第 53 步**：6 个控制面 DTO（Add/Result/Info/AddForward/RemoveForward/Proxy，向量 `relay.rev.{add,result,info,addfwd,removefwd,proxy}.hex` → align **52** 行）+ `ReverseServerCahing` 1:1 + `node_start/node_stop`（2348/2350，逐字文案）/`master_start/master_stop`（2349/2351，`node not found` 等）+ signal 接 11 个 id（2305/2308/2310/2312/2314/2316 六转发 + 2348/2350 + 2349/2351 + 2353 ProxyForward→2352）；signal 单测 **15**；**数据面 `ReverseProxyTcp/Udp` 与客户端 `ReverseClientMessenger` 未接（第 54 步）** |
| 内网穿透（reverse）· 数据面(TCP) | **第 54 步**：`crates/rlinker-signal/src/reverse_proxy.rs` 的 `ReverseProxy`（照 C# `ReverseProxyTcp.cs`：`FLAG="snltty.Reverse"`、`ns` 起 65537、`start_tcp` 双栈监听（socket2 设 IPV6_V6ONLY=false）+ EADDRINUSE 重试、`handle_conn` 回连配对 / `2353 ProxyForward` / 5s 等回连 / 补发首包 / `copy_bidirectional`）；`node_start`/`node_stop` 变 async 真起停监听；signal 单测 **16**（含 `tcp_proxy_forwards_after_flag_pairing` 端到端）；**UDP 数据面 / HTTP Host 路由 / 客户端侧 `ReverseClientMessenger` 未接（第 55 步）** |
| 内网穿透（reverse）· 数据面(UDP) | **第 55 步**：`reverse_proxy.rs` 增 UDP（照 C# `ReverseProxyUdp.cs`：`udp_listens`/`udp_pending`/`udp_conns` 双向 source↔remote/`udp_waiting` 占位、`start_udp`（0.0.0.0 + broadcast + EADDRINUSE 重试）、`udp_loop`（已映射→转发 / FLAG+id→交等待者 / 新源→`udp_connect`）、`udp_connect`（2353 `PROTOCOL_TYPE_UDP` → 等回连 5s → 双向映射 → 补发首包）；`start_port`=StartTcp+StartUdp、`stop`=stop_tcp+stop_udp；signal 单测 **17**（`udp_proxy_forwards_after_flag_pairing`）；**过期清理 / HTTP Host 路由 / 客户端侧未接（第 56 步）** |
| 内网穿透（reverse）· 客户端 | **第 56 步**：`crates/rlinker-rt/src/reverse_client.rs` 的 `ReverseClient`（store `get_all/add/remove/get_by_domain` + `local_ep_for`（含区间推进）+ `handle_proxy`（2352 → Tcp/Udp）+ `on_connect_tcp/on_connect_udp`（先发 `snltty.Reverse`+u64 LE id）+ `start`(2349)/`stop`(2351)/`test_local`(2311)）；`signaling.rs` 入站加 7 个分支（2306/2307/2309/2311/2313/2315/2352）；rt 单测 **30**；**agent `/api/reverse/*`、HTTP Host 路由、UDP 过期清理未接（第 57 步）** |
| 内网穿透（reverse）· 清理与 API | **第 57 步**：`udp_conns` 带 `last_ticks` + 转发刷新 + `udp_cleanup_at`（>5 分钟摘，正好 5 分钟不算）+ `spawn_udp_cleanup`（60s，main.rs 起）；agent 加 `GET /api/reverse/list` 与 `POST /api/reverse/{add,remove,start,stop,test}`（`reverse_info_json`/`reverse_info_from_json`）；signal 单测 **18**；HTTP Host 路由见第 58 步 |
| 内网穿透（reverse）· HTTP Host 路由 | **第 58 步**：`reverse_proxy.rs` 增 `start_http`（C# `StartHttp(port,3)` → `is_web` 监听）/ `get_host`（`Host: ` 到 `\r\n`，再被 `:` 截断）/ `write_404`（`GET / HTTP/` 前缀 + `web/404.html`→`web/404_default.html` + `{{msg}}` 替换 + `Content-Length` 按 **UTF-16 码元数** = C# `f0f.Length`）/ `http_conns`（`remove_http` 关同 Host 连接）；`reverse.rs` 增 `web_connect`（`ReverseServerCahing.TryGet(host)` → 去 `.Config.Domain` 再查 → 2353 `ProxyForward{Domain}`，文案 `Node domain not found`/`Host to machine not found`/`Proxy node fail`）与 `WebRoute`；`main.rs` 加 `--reverse-web-port`（C# `Config.WebPort`）；signal 单测 **21**；测试夹具 `crates/rlinker-signal/web/404_default.html`；流量统计/限速见第 59 步 |
| 内网穿透（reverse）· 流量统计与限速 | **第 59 步**：`reverse.rs` 增 `SpeedLimit`（令牌桶 `SetLimit`/`TryLimit`/`TryLimitPacket`，0 = 不限速）+ `TrafficCacheInfo`（`flow_id` 起点 65537 → 首值 65538、`sendt`、`limit`）+ `add_traffic_cache`（`Bandwidth<0` 回落 `Config.Bandwidth`、`ceil(Bandwidth*1024*1024/8)` 字节/秒）/`remove_traffic_cache`/`add_bytes`（节点总字节 + 月度配额 `DataEachMonth`/`DataRemain`）/`need_limit_total`·`try_limit_total`·`try_limit_total_packet`/`reset_node_bytes`（3s：`Sendt` 累减 `DataRemain` + 跨月重置 `DataMonth`·`DataRemain=DataEachMonth*1024^3`）+ `traffic_task`（main.rs 起）；`send_reports` 改 `take_ratios`：`ConnectionsRatio=connectionNum`、`BandwidthRatio=round((bytes-lastBytes)*8/1024/1024/5,2)`（银行家舍入）；`reverse_proxy.rs` 把缓存接到监听（`start_port(super,bandwidth)`、`start_udp`、`http_caches: host→cache`）与数据面（`pump`/`pump_both` 每块 `AddBytes` + 整机/单条限速 pacing 30ms；UDP 超额丢包）；`stop`/`stop_tcp` 回 `FlowId` → `remove_traffic_cache`；signal 单测 **26**；**白名单（`AddTrafficCache(cache)` 重载）未接，`IncrementConnectionNum` C# 也没人调** |
| 更新（updater）· 下载/安装 | **第 60 步**：新 `crates/rlinker-signal/src/updater.rs`（C# `UpdaterHelper` + `UpdaterInstaller`）：`check`（`GET {UpdateUrl}/version.txt`，15s、**不校链**，按 `Environment.NewLine` 切 + `Trim('\r').Trim('\n')`，`arr[0]` 版本 / `arr[1]` 时间规范化 `yyyy-MM-dd HH:mm:ss` / 其余说明）、`download_url_and_save_path`（`linker.dll` 在 → `linker-any.zip`；否则 `linker-{win|linux|osx}-[musl-]{arch}.zip`，存 `updater.zip`）、`download`（`Downloading`→`Downloaded`，`Length`/`Current` 进度、磁盘剩余空间检查、失败删文件还状态）、`install_inner`（清 `./web/*.css|*.js` → 解 zip（entry 去掉第一段目录 `FullName.Substring(IndexOf('/'))`）、旧文件改名 `.temp`、目录 entry 跳过 → 删 `updater.zip` → Linux/macOS `chmod +x ./linker` → 删 `linker.service.exe`/`linker.ics.exe` → C# `AppExit(1)`）、`confirm`（`Status >= Downloading` 时忽略）、`get_update_info`（`Checking→Checked`，空时间还原状态）、`spawn_check_task`（`CheckUpdate` 时先跑一次再每 `UpdateIntervalSeconds` 秒）；`UpdaterState` 挪来并补 `msg`/`date_time`（`2614 Msg` 现在带它们）；`ConfirmServer`(2608) 与节点 `Upgrade`(2145/2347) 真调 `confirm`；`main.rs` 加 `--update-url/--update-interval/--update-check`（C# `ConfigCommonInfo` 默认 `https://static.snltty.com/downloads/linker`、60s、true）；依赖 `reqwest`(rustls-tls) + `zip`(deflate)；signal 单测 **30**（4 个 updater：version.txt 解析 / DateTime 格式 / 平台 zip 名 / 本地 HTTP 全流程）；客户端侧见第 61 步 |
| 更新（updater）· rt 共用 + 客户端线格式 | **第 61 步**：`UpdaterHelper` 从 signal 下沉到 `crates/rlinker-rt/src/updater.rs`（signal / agent 共用；`reqwest`+`zip` 依赖挪到 rt）；`UpdaterState` 补 `machine_id` + `counter`（C# `Updated = Interlocked.And(counter,0)>0` / `Update()` / `Status`·`Length`·`Current` setter 各 +1）+ `set_status/set_length/set_current/add_current/touch/take_updated/to_info/to_info170`；`rt/signaling.rs` 加 10 个出站：`updater_update_server170`(2617)/`updater_update_server186`(2620)/`updater_msg`(2614)/`updater_confirm_server`(2608)/`updater_exit_server`(2609)/`updater_confirm_forward`(2603)/`updater_update_forward170`(2615)/`updater_update_forward`(2601)/`updater_exit_forward`(2605)/`updater_subscribe_forward`(2611)/`updater_check_forward`(2613) + 入站 6 分支（2604 Confirm / 2602 Update / 2616 Update170 / 2606 Exit / 2610 Subscribe / 2612 Check）+ `SignalEvent::Updater{Confirm,Update,Update170,Exit,Subscribe,Check}`；门槛 `$minRt` 30 → **35**（5 个 updater 单测挪到 rt + `updater_state_counter_and_dto_match_csharp`）；**agent 侧 `UpdaterClient`/`/api/updater/*` 未接（第 62 步）** |
| 更新（updater）· agent 侧 `UpdaterClient` | **第 62 步**：新 `crates/rlinker-agent/src/updater.rs`（1:1 C# `UpdaterClientTransfer`）：`update`(2602)/`update170`(2616)（`MachineId` 非空才入表 + `version+1`）、`subscribe_machine`(2610：新机或 >60s → `state.touch()`，并刷新 `last_ticks`)、`subscribe_self`（`Downloading`/`Extracting` 才通告）、`confirm`、`check`、`get_update_info`（2620：`status > Checked` 早退 / 两边都 `< Downloading` 时抄 `status`·`version` / `sync2_server` 且 `ServerVersion != APP_VERSION` → `Confirm`）、`spawn_update_task`（先跑一次，间隔 `活跃 5s 内 ? 3000 : 15000`）+ `flush_updates`（`take_updated` → `2615 UpdateForward170` 给 15s 内订阅者，`Info` 不带 `Version` → 再 `update` 入表）；agent `main.rs`：`--update-url/--update-interval/--no-update-check/--sync2server`、`UpdaterState::default()`(None) + `UpdaterHelper::new(…, cwd)` + `UpdaterClient::new`、`AppState.updater` 字段、登录后起 `UpdateTask` + `touch()`、6 个 `SignalEvent::Updater*` 臂实接（`Exit` → `exit(1)`）；agent 首个单测 **4** 个 + 回归 `$minAgent = 4` / 新步骤 `[3/15]`（原 14 步 → 15 步）；**`/api/updater/*`（13 入口）未接（第 63 步）** |
| Web 配置 | `rlinker-agent` 内嵌 HTTP 配置面 + `/api/*` 令牌鉴权；前端禁止原生 `alert/confirm/prompt` |
| 依赖镜像 | `.cargo/config.toml` 已配 rsproxy-sparse |

## 常用命令

```powershell
cargo test -p rlinker-core           # 纯逻辑单测（当前 132 个）
cargo test -p rlinker-rt             # 运行时单测（当前 30 个）
cargo check --workspace              # 工作区编译
cargo build --workspace --bins       # 出信令服务端 / agent 二进制
.\tools\regression.ps1               # 一键回归（tests + check + Zig 对齐，退出码 0/1）
.\tools\align-core.ps1               # Rust <-> Zig 对齐向量逐行对比（ALIGN-OK）
.\tools\smoke.ps1                    # 端到端打洞冒烟（起服务端 + 两 agent）
.\tools\smoke-relay.ps1              # 中继冒烟（--relay-only，2 端走 C# 中继节点 + TLS，RELAY-OK）
.\tools\smoke-relay-node.ps1           # 中继节点端到端冒烟（2103 Ask → 节点配对 → 透传，RELAYNODE-OK）
.\tools\align-cs-forward.ps1          # C# <-> Rust 转发报头向量逐行对比（CS-FORWARD-ALIGN-OK）
.\tools\align-cs-socks5.ps1           # C# <-> Rust SOCKS5 协议向量逐行对比（CS-SOCKS5-ALIGN-OK，32 行）
.\tools\align-cs-tuntap.ps1           # C# <-> Rust tuntap 纯逻辑向量逐行对比（CS-TUNTAP-ALIGN-OK，97 行）
.\tools\align-cs-tuntapmsg.ps1        # C# <-> Rust tuntap 消息体 MemoryPack 向量对比（CS-TUNTAPMSG-ALIGN-OK，21 行）
.\tools\align-cs-tuntapcidr.ps1       # C# <-> Rust tuntap CIDR 分发向量对比（CS-TUNTAPCIDR-ALIGN-OK，17 行）
.\tools\align-cs-decenter.ps1        # C# <-> Rust decenter 同步消息向量对比（CS-DECENTER-ALIGN-OK，18 行）
.\tools\align-cs-relay.ps1           # C# <-> Rust relay 线格式向量逐行对比（CS-RELAY-ALIGN-OK，52 行）
.\tools\smoke-vnet-auto.ps1            # 虚拟网卡按需建 tuntap 通道冒烟（VNET-AUTO-OK）
.\tools\smoke-vnet-route.ps1           # 3 节点网对网前缀路由 + TTL 递减冒烟（VNET-ROUTE-OK）
.\tools\smoke-vnet-lan.ps1             # 对端 LAN 上报 → ParseIPs 派生路由冒烟（VNET-LAN-OK）
.\tools\smoke-decenter.ps1            # decenter 互报 TuntapInfo 自动配对端冒烟（DECENTER-OK）
.\tools\smoke-tuntapmsg.ps1           # TuntapMessenger 2200~2221 管理消息冒烟（TUNTAPMSG-OK）
.\tools\smoke-lease.ps1                # IP 租约 2208~2213 冒烟（LEASE-OK）
.\tools\smoke-vlsm.ps1                 # VLSM 包钩子端到端冒烟（VLSM-OK）
.\tools\smoke-forwardtest.ps1           # 转发连通测试 2214/2215 冒烟（FWTEST-OK）
.\tools\smoke-ping.ps1                # 对端延迟 ICMP + SubscribePing 节流冒烟（PING-OK）
.\tools\interop-multimaster.ps1       # C#↔Rust 多主控双向互通（Rust 主控 → C# 节点；C# 主控 → Rust 节点，INTEROP-MULTIMASTER-OK）
.\tools\interop-agent-cs-master.ps1   # Rust agent 登录 C# 主控（SignIn_V_1_3_1 → 2138 Import → C# 拨 Rust 节点 → 2105 节点表，INTEROP-AGENT-CS-MASTER-OK）
```

## 互通验证（用户 2026-12-23 口径）

- 用户原话：「zig的后面再弄，先把Rust版本和C#对齐弄好，而且同样也需要验证相互之间对接是接做为多节点中继能否打通」。
- **Zig 后置**：`zig/` 暂不动；重心 = Rust ↔ C# 1:1 + **Rust↔C# 互通** + **多节点中继打通**（1 主控 + 多中继节点）。
- C# 侧可构建（实测）：`tools/cs-interop-build.ps1`（复制到 `G:\Temp\linker-cs` 并删 `global.json` → `dotnet build src\linker\linker.csproj -c Debug`，0 错）。
- **已实测互通**：C# `linker.exe` 以客户端登录 Rust `rlinker-signal`（`tools/interop-cs-login.ps1` → `INTEROP-LOGIN-OK`；TLS + `SignIn_V_1_3_1` 对上；C# 必须 `common.json` 里 `Install: true` 才会发起登录）。
- **已实测（反向客户端）**：Rust agent 登录 **C# 主控**（`tools/interop-agent-cs-master.ps1` → `INTEROP-AGENT-CS-MASTER-OK`：`--server 127.0.0.1 --control-port 1802` → `2138 Import`（发给 C# 主控）→ C# 拨 Rust 节点 → `2105 Nodes` 同时见两端节点）。
  ★ 对外版本号用 `rlinker_core::signin_signal::APP_VERSION = "v2.0.22"`（C# `SignInArgsVersionServer` 拒 `Compare(version,"v1.9.8")<0`，crate 0.1.0 会被拒；`SignInfo.Version`、`7 Version`、`2135 Report` 同一份值）；因版本相同，C# 不再回 `2145 Upgrade`。
- **已实测中继互通**：Rust agent A → Rust 中继节点 → C# `linker.exe`（`tools/interop-relay-cs.ps1` → `INTEROP-RELAY-OK`；`TcpRelay`、`remote_addr=中继节点`、C# 侧 `relay SendMessage recv 1->1` + TLS）。
- **已实测多主控互通（双向）**：`tools/interop-multimaster.ps1` → `INTEROP-MULTIMASTER-OK`：
  - 正向 Rust 主控 → C# 节点：agent `POST /api/relay/import` 导入 C# 的 `share key manager` → Rust 主控 10s 拨号 1802（首字节 9 + TLS + `2134 SignIn`）→ 主控 `SignIn 成功 manageable=true` → C# 每 5s `2135 Report`（节点表 `protocol` 0→1）→ `2137 ShareForward` 回 C# `Config.ShareKey` 与日志 128 字节逐字节相同 → `2139 Remove`。
  - 反向 C# 主控 → Rust 节点：Rust 日志取 `build relay share key manager` → C# 客户端实例 CS-C（`G:\Temp\linker-cs-b`，`Host=127.0.0.1:1802`、`WebPort 1806`）的 WebSocket API `relay/import` 向 C# 主控发 2138 → C# 主控 10s 拨号 18080（9+TLS+`2134 SignIn`，C# 日志 `relay sign in to node default 127.0.0.1:18080 recv success`）→ Rust 5s `2135 Report` → C# 回 `2145 Upgrade`（Rust 日志 `relay Upgrade：… version=v2.0.22`）。
  - 坑：C# `RelayApiController.Import` 是**客户端侧**（发给自己的 signin server），不能给"自己这台主控"导入；本机 **1804** 被 `F:\Soft\linker-win-x64\linker.exe` 的 http.sys 占着 → 测试实例 `CApi.WebPort` 用 1805/1806。
  - agent 新增 `POST /api/relay/{import,share,remove}`（`{"share_key":...}` / `{"node":...}`）。
- C# 配置写在 **exe 同目录** `configs/`：`client.json` 的 `Servers[0].Host`（signin 地址端口，默认 127.0.0.1:1802）、`Groups[0].Id`；`server.json` 的 `ServicePort:1802`/`ApiPort:1803`、`Relay{MasterKey,NodeId,ShareKey…}`；`common.json` 的 `Modes:["client","server"]`（同进程双角色）。

## 每轮收尾（务必）

① 决策/审计文档新增一节（**含用户原话**）— `docs/决策记录.md`；
② 运行 `tools/continuity/sync-memory.ps1` 同步记忆；
③ 跑回归验证并如实汇报；
④ **提交并推送**（中文提交信息必须用 `git commit -F <UTF-8 无 BOM 文件>`，不能用 `-m`；推送失败要如实说明原因，比如远端仓库不存在）。
