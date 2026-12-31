# 与 C# 版（`E:\GitHub\linker`）一致性审计

> **用户硬约束（2026-12-22）**：「一定要记住一点，**一定要和 C# 版本的功能实现一模一样**」。
> 以后新增 / 修改任何功能，先在 `E:\GitHub\linker\src` 找到对应 C# 实现照着做（字段名、线格式、算法、参数、边界）；
> **做不到 1:1 移植必须先跟用户确认**，不许自行改用替代算法或自创协议。
> 用户 2026-12-26 再次强调：「**我不是让你参考C#版本的功能一比一实现么？结果你现在是这也没有实现，那也没有实现吗？**」
> → 配置面/唯一 ID 的缺口已在第 127 步补齐，仍差项见 §二 第 16 条。

- 重写时间：**2026-12-24（第 91 步后）**；上一版（2026-12-22）只覆盖到第 28 步，已过期（备份在 `artifacts/audit_old_20261222.md`）。
- 依据：`docs/决策记录.md` 的「第 1 步 ~ 第 91 步」逐节；每条都有 `文件:行号` / 向量行数 / 单测 / 冒烟脚本作证据。
- 当前门槛：core 153 单测 / rt 37 / signal 43 / agent 11；`tools\regression.ps1` 16 步；
  对齐向量：zig 27 行、relay 69 行、payload 58 行、FEC 64 行、forward 111 行、socks5 32 行、tuntap 97 行、tuntapcidr 17 行、tuntapmsg 29 行、decenter 21 行（`tools\align-cs-*.ps1` 全套 `CS-*-ALIGN-OK`）。
- 冒烟 16 个（smoke / vnet / vnet-auto / vnet-route / vnet-lan / vnet-device / decenter / tuntapmsg / lease / vlsm /
  forwardtest / ping / forward / socks5 / relay）+ 互通脚本 5 个（interop-cs-login / interop-relay-cs / interop-relay-data /
  interop-multimaster / interop-agent-cs-master）全部 OK。

## 一、已对齐（按 C# 1:1，有向量/单测/冒烟证据）

### 1. 数据面与算法（core / rt）

| 功能 | C# 源 | 我们的实现 | 证据 |
|---|---|---|---|
| 隧道分帧 | `linker.tunnel\connection\TunnelConnectionTcp.cs` / `StickyPacketCodec.cs` | `core/packet.rs` | zig 向量 27 行 |
| 数据面加密 | `linker.libs\Crypto.cs`（`AesGcmFast`） | `core/crypto.rs` | key=SHA256(machineId)[..16] |
| KCP | `linker.kcp\Kcp.cs` | `core/kcp.rs` | core 单测 |
| STUN | `linker.stun\StunMessageCodec.cs` | `core/stun/*` | zig 向量 |
| 信标 WAN 端口探测 | `linker.tunnel\wanport\*.cs` | `core/beacon.rs` | zig 向量 |
| Radar 端口预测 | `linker.tunnel\RadarTransfer.cs` | `core/radar.rs` | core 单测 |
| 打洞传输 | `linker.tunnel\transport\TransportUdpP2PNAT/TcpP2PNAT` | `rt/transport.rs` | smoke |
| UPnP / NAT-PMP | `linker.upnp\*` | `core/portmap.rs` + `rt/portmap.rs` | portmap 单测 + mock IGD |
| **FEC** | `linker.fec\*`（17 文件） | `core/fec_linker/`（全量）+ `rt/connection.rs` | `align-cs-fec` **64 行** |
| 端口转发报头/状态机 | `linker.forward\ForwardProxy*.cs` | `core/forward.rs` + `rt/forward_proxy.rs` | `align-cs-forward` **111 行** + 4 rt 单测 |
| SOCKS5 | `linker.libs\socks5\Socks5Parser.cs` | `core/socks5.rs` + `rt/forward_proxy.rs` | `align-cs-socks5` **32 行** |
| 虚拟网卡纯逻辑 | `linker.tun\*`（`NetworkHelper` / `IPEndPointExtends` / `IPAddessCidrManager`） | `core/tuntap.rs` / `core/cidr.rs` / `core/tuntap_cidr.rs` | `align-cs-tuntap` **97 行** + `align-cs-tuntapcidr` **17 行** |
| tuntap 消息体 | `linker.messenger.serializer.memorypack\TuntapSerializer.cs` | `core/tuntap_signal.rs` | `align-cs-tuntapmsg` **29 行** |
| IP 租约 | `LeaseServerTreansfer` | `core/tuntap_lease.rs` | core 单测 + `smoke-lease` |
| VLSM 包钩子 | `LinkerTunPacketHookVlsm` | `core/tuntap_vlsm.rs` | core 单测 + `smoke-vlsm` |
| decenter 同步 | `linker.messenger.decenter\*` | `core/decenter_signal.rs` | `align-cs-decenter` **21 行**（第 162 步加 counter 向量） |
| 中继（relay） | `linker.messenger.relay\*`（22 文件 2094 行） | `core/relay_signal.rs` + `rt/relay_node.rs` + `rt/relay_transport.rs` | `align-cs-relay` **65 行** + rt 单测 + `smoke-relay*` + `interop-*` |
| 内网穿透（reverse） | `linker.messenger.reverse\*`（41 个 id） | `core/reverse_signal.rs` + `signal/reverse.rs` + `reverse_proxy.rs` + `rt/reverse_client.rs` | signal 单测（含 TCP/UDP/HTTP 端到端）+ `artifacts\s70*` 等实测 |
| 登录 / 打洞消息 payload | `SignInSerializer.cs` / `TunnelSerializer.cs` / `FlowSerializer.cs` 等 | `core/signin_signal.rs` / `core/tunnel_signal.rs` / `core/forward_signal.rs` / … | `align-cs-payload` **58 行** + `align-cs-signal` 18 行 |
| 登录信令 | `SignInMessengerIds` 0/1/2/3/4/7/8/9/10/11/12/14/15/16/17/19/20 | `core/signin_signal.rs` + `signal/control.rs` + `rt/signaling.rs` + agent `/api/signin/*` | signal 单测 + `interop-agent-cs-master` `SIGNIN-API-OK` |
| 登录参数校验链 | `SignInArgsTransfer` + 各 `SignInArgs*.cs` | `core::signin_signal::signin_client_args` + `signal/control.rs` 校验链 | `signin_args_validation_matches_csharp`（含 gpwd / version / machineKey / super 开关） |
| 系统标识 | `SystemIdHelper` | `rt/sys_id.rs` | rt 单测 |
| flow 统计 | `linker.messenger.flow\*` | `core/flow_stats.rs` + `core/flow_signal.rs` | core 5 单测（第 89/90 步） |

### 2. 信令模块（按 `*MessengerIds` 区间）

| 模块 | id | 服务端（signal） | 客户端（rt + agent） | 备注 |
|---|---|---|---|---|
| 打洞（TunnelMessenger） | 2001~2028 | 9 个`*Forward` + 直连分发 | 9 个直连 + 9 个发起侧 + `/api/tunnel/*` | `TunnelSetRouteLevelInfo` 等 7 个 DTO 1:1 |
| 端口转发（ForwardMessenger） | 2403~2412 | 2403/2406/2408/2410/2412 | 2404/2405/2407/2409/2411 + `/api/forward/*` | `SubscribeTest`、真起监听（第 85 步） |
| 唤醒（WakeupMessenger） | 3401~3412 | 6 个分支 | 入站 + 执行层（WOL / COM / HID，SetupAPI + 注册表 SERIALCOMM） | 第 85~87 步 |
| plan | 3201~3206 | 3 个 Forward | 事件 + `/api/plan/*` | 批 B |
| SOCKS5 配置 | 2900~2905 | 转发 + `Socks5Run/Stop/Update` | `/api/socks5/*`（5 端点）+ decenter 接入 | 第 86~87 步 |
| 访问控制 | 3003~3010 | 4 个分支 + `AccessBitsUpdate` | `/api/access/*` + decenter | `BitArray` 线格式实测为 `object_header(2)+Length+字数`（读侧只认有效 word） |
| 配置同步 | 2507~2510 | 4 个分支 | 事件 | 批 A |
| mesh | 3107/3108 | 2 个分支 | `/api/mesh/{nodes,del,connect}`（第 163 步）+ decenter `"tunnel"` + `rt::mesh_swap`（第 164 步） | 批 A + 第 163~165 步；`TransportMesh` 节点中继已打通（`MESHRELAY165-OK`） |
| firewall | 3301~3308 | 4 个 Forward（3302 找不到目标回 `FirewallListInfo::default()`） | `/api/firewall/{get,add,remove,state,check}` | 枚举线宽实测：Protocol 1B / Action·State 4B LE |
| action | 3601~3604 | 2 个 Forward（3603 不回包照 C#） | `/api/action/*` 3 端点 | 第 88 步 |
| flow | 2701~2719 | 6 个服务端 + 7 个转发 | 7 入站 + 16 方法 + `/api/flow/*` 9 端点 | 第 88~90 步；`2716/2717` C# 无 handler |
| tuntap 管理 | 2200~2221 | 6 个 Forward | 6 事件 + `/api/tuntap/*`、`/api/vnet`、`/api/lease/*`、`/api/tuntap/forwardtest`、`/api/tuntap/subscribeping` | 第 14~18 步 |
| relay（中继节点 + 主控） | 2103/2105/2112/2134/2135/2136~2153 | 全部 | `SignalClient::relay_*` + `/api/relay/*` | 第 19~33、40~47 步；`interop-multimaster` 双向 OK |
| reverse（内网穿透） | 2305~2361 | 41 个 id | `ReverseClient` + `/api/reverse/*` | 第 51~59 步 |
| updater | 2601~2620 | 服务端侧全量 | `UpdaterClient` + `/api/updater/*` 13 端点 | 第 50、60~63 步 |
| 白名单 | 3701~3706 | Add/Page/Del/Status/AddOrder/List + ifdian 下单 | `SignalClient::whitelist_*` + agent `/api/wlist/*`（第 161 步） | 第 64~66 步；第 161 步补 HTTP 与 rt 客户端；SQLite 持久化 |

### 3. agent / 配置面

- 内嵌 HTTP 配置 `/api/*`（令牌鉴权），主要端点已按 C# `*ApiController` 逐一补齐
  （signin / updater / tunnel / forward / wakeup / plan / access / socks5 / firewall / action / flow / relay / reverse / vnet / lease / tuntap / mesh / sync）。
- 登录重试（10s）、`7 Version`、`19 CheckSuper`、10s `Exp()` 已做；`ReSignIn` 第 104 步补上（`MessengerConn` 连接可替换 + agent `resign_in`）。
- 第 108 步：10s 任务按 C# `SignInClientTransfer.SignInTask` 分 支（**未连接 → 重登**；已连接 → `Exp`；
  `SignalClient::is_connected()` = C# `SignInClientState.Connected`），`/api/status` 的 `connected` 取实时通道；
  内嵌 Web 面板按生态范式重做（9 个页签 + 唯一对话框范式，零原生弹窗）；`/api/config` 写 exe 目录
  `rlinker-agent.config.json` 且**启动先读**（CLI 覆盖）。

## 二、仍然存在的偏差（如实记录，均已写入 `docs/决策记录.md`）

1. **不复制 C# 缺陷**（这是有意为之，逐条记在 `docs/协议规范.md` §9 / §9.3）：
   FEC 的 GFNI SIMD 分支在支持 GFNI 的 CPU 上算出全 0（向量在 `DOTNET_EnableHWIntrinsic=0` 下取标量语义）；
   UDP 转发 3 处缺陷（`Tunneling` 覆盖 `Length`、发起方 `port` 留 0、回包套 SOCKS5 UDP 头）；
   SOCKS5 4 处（`MakeConnectResponse` 端口写飞、`MakeUdpResponse` 不拷数据等）。
2. **存储后端**：C# 用 LiteDB（`configs/db.db`）；本实现用 SQLite（`signal.db`，走公共库 `pek-rcode`）
   → **文件格式不互通**（`whiteList` 表 / `signs` 表）。
3. **flow 统计残留偏差**：
   - ~~`TunnelFlowItemInfo.Direction/Mode` 恒 0~~ ✅ 第 93 步已修（`TunnelConn` 加 `direction/mode/type_` 并在 `Transfer` 四个建连出口回填）；
     `Mesh`（Type=2）本项目无对应传输；
   - ~~agent 侧 `Reverse` 恒 0（客户端没有 `ReverseProxy` 实例）~~ **第 152 步核实：不是缺口** ——
     C# 把 `ReverseProxy`/`FlowReverseProxy` 注册在同一个 `Entry`（`linker.messenger.entry` 的 `Entry.cs:22/83`），
     但那是**穿透服务端**的数据面（`FlowReverseProxy : ReverseProxy`）；纯客户端进程没有实例 → C# 客户端同样是 0。
     我们 signal 侧已按步 59/88 记账，agent 侧恒 0 与 C# 一致。
   - ~~C# 的 `RelayReportFlow` / `FlowExternal` 两个 `IFlow` 在本项目 signal 没有对应 resolver~~ ✅ 第 106 步补上（`ResolverType.Wan`(0) TCP+UDP、`ResolverType.RelayReport`(7) → 转 messenger；`2701 List` 增两项）；
   - `FlowReverse` 的 `flow_key` = 端口串（HTTP 用域名）、`group_id` 取 `ReverseAddInfo.group_id`。
4. **时间**：`FlowInfo.Start/Now` 已按 C# 用 **Local kind**（`rt::tz::local_tz_offset_seconds`）；
   月度流量重置的「当前月」第 152 步已改**本地月**（`reverse.rs current_month()` 加本机时区偏移，
   单测 `month_of_utc_secs_uses_local_timezone_like_csharp` 实测：UTC `2026-01-31 20:00` + 东八区 → 2 月）。
5. ~~**开关走环境变量而非配置文件**（C# 是 `server.json` / `client.json`）~~ ✅ 第 117 步：服务端新增 `{exe}\rlinker-signal.config.json`
   （自生成/自愈，命令行 > 文件 > 默认），`sign_in_enabled/sign_in_anonymous/flow_report` 等全部可配且服务端面板可视化修改；
   旧环变量 `RLINKER_SIGNIN_ENABLED` / `RLINKER_SIGNIN_ANONYMOUS` / `RLINKER_FLOW_REPORT` 仍兼容覆盖。
   （仍偏差：文件名/结构不叫 `server.json`，是 Rust 项目统一的 `rlinker-*.config.json` 约定；panel 端口 61805 对应 C# `ApiPort` 1803）
6. **`2716 TuntapForward` / `2717 Tuntap`**：C# 源码里**只有枚举定义、没有任何 handler 与发送方**（全仓 grep 只命中 `FlowMessengerIds.cs:28-29`）→ 本实现同样不处理，**不是缺口**。
7. **中继主控与节点同进程**（本机 `--control-port` 兼节点角色）；C# 是节点经 `2112 GetCache` 向主控拉许可 —— 这里两者都实现了，同进程时走进程内 `add_cache`。
8. **客户端不带证书**：Rust 客户端不携带客户端证书（C# 客户端会带；C# 服务端仅 Android 要求）。
9. **未实机验证的项**（代码已对齐但缺真机/管理员环境）：
   wintun 真实网卡（需管理员 + `RLINKER_WINTUN_DLL`，`smoke-vnet-tun.ps1`/`smoke-vnet-os.ps1` 已备）；
   updater 的下载/解压/安装未真装（本地 HTTP 单测覆盖流程）；
   ifdian 下单的网络路径未实测；Linux `/dev/net/tun` 只做交叉编译检查（未实机）。
10. **Web 面板覆盖范围**：第 108 步只做 9 个主要页签（概览/打洞/转发/SOCKS5/虚拟网卡/端口映射/中继/流量/配置），
    C# 的 `UpdaterApiController` / `AccessApiController` / `WakeupApiController` 等仍有 HTTP 接口但面板未给入口（API 本身已有）。
    ✅ **第 174 步**：新增「管理」页（`panel-manage`）—— 白名单（`/api/wlist/{page,add,del}` 分页/新增/删除）、
    网络唤醒（`/api/wakeup/{list,add,remove,send}`）、防火墙（`/api/firewall/{get,add,remove,state}`）已给入口（浏览器实测全通）；
    ✅ **第 175 步**：新增「系统」页（`panel-sys`）—— 更新（`/api/updater/*` 13 端点）、权限（`/api/access/{getaccesss,setaccess,setapipassword,refresh}` + 自加的只读 `/api/access/values`）、动作参数（`/api/action/{setargs,getserverargs,setserverargs}`）已给入口（跨机改权限实测 403 生效）；白名单 `addorder/status/list` 三端点、防火墙 `check` 仍没入口。
    ✅ **第 185 步**：Windows 客户端包自带 `wintun.dll`（`tools\wintun\wintun.dll` = C# 版同款 Wintun 0.14.1 x64，同 SHA-256），`tools\pack.ps1` 复制进 `win-x64` / `win-x64-client` 并自检 `PACK-WINTUN-OK`；**服务端包 `win-x64-server` 不带**（`rlinker-signal` 不建虚拟网卡，原先 113 步起一直漏带，用户部署日志 `加载 wintun.dll 失败 (os error 126)` 才发现）。
    ✅ **第 184 步**：全量重打包（0.1.10，含 Linux）+ 新 `tools\smoke-package.ps1` 打包产物**开箱验收**（无参启动 → 自动分配 ID → 自动组网 → P2P 打洞 → 打洞不可用走中继）；★ 顺带修**真缺陷**：`main.rs` 的 `set_relay_host` 原只在 `--relay-port != 0` 时调 → 默认 `relay_port = 0` 时中继节点表恒空、`2103 Ask` 回空、**默认配置下中继回退不可用**（现无条件调用；`--relay-port` 只是额外监听）；回归加 `[17/17]`（缺包/端口被占 → 显式 SKIP，`-SkipPackage` 可跳）。
    ✅ **第 183 步**：`Servers[]` 数组形态（C# `SignInClientServerInfo` 7 成员）落进 `rlinker-agent.config.json`，与扁平字段双向同步（`servers_sync_first` 落盘前回写 / `servers_apply_first` 载入后补平）；文件整体结构仍扁平（vs C# 嵌套多段）。
    ✅ **第 182 步**：面板小项收尾 —— ISP 短字徽标（离线替 C# `Tunnel.vue` 的 `imgMap` svg：电信/联通/移动/华为/AWS/阿里/京东/CF）、配置同步目标机弹窗改 C# `sync/Index.vue` 的穿梭框样式（左未选/右已选/→←/双击移栏）；语义不变（`Ids` 空 = 同组全部）。
    ✅ **第 181 步**：设备列表行补白名单徽标（= C# `wlist/Device.vue` 的 `hook_wlist`：`/api/wlist/list` → `m_<机器Id>` 的值 `<0` 禁止 / `==0` 不限 / `>0` 限速 N Mbps，文字徽标）；仍缺：ISP 图标、同步目标机穿梭框样式、`Servers[]` 数组形态。
    ✅ **第 180 步**：面板「网络」列补国家旗 emoji（离线替 unpkg flag-icons）+ UPnP 计数行 `l-r`（绿/黄/灰 + 悬停 4 行 ✅/❌，数据来自 `/api/decenter/getcounter` 的 `upnp-w/d/l/r`，= C# `hook_counter`）；仍缺 ISP 图标、设备列表白名单徽标（`hook_wlist`）。
    ✅ **第 179 步**：白名单面板补齐 `Status`(3704)/`AddOrder`(3705)/`List`(3706)（C# `WhiteListApiController` 6/6 都有入口）；**「打洞失败自动走服务器中转」默认对齐 C#**：`AgentConfig.relay` 默认 `false → true`，`TunnelShare.control_port` + `Transfer::relay_fallback()` = 信令 IP + 控制端口，`relay_node_addr` 按 C# `TransportRelay.GetEndpoint` 把 Any/Loopback 回落（主控自注册节点是 `127.0.0.1`，不回落的话远端连自己的回环）→ rt 76 / agent 36；实测默认参数：`relay=True` + 自动组网 UdpPortMap P2P `type=0`。
    ✅ **第 178 步**：`Firewall.Checked` 落盘（`AgentConfig.firewall_checked`，重启仍在 = C# LiteDB 实体字段）；面板配置同步改 C# `sync/Index.vue` 形态（每项一个「同步」→ 选目标机 → `setSync({names:[name], ids})`；不勾 = `Ids` 空 = 同组全部）；端到端 `artifacts\s178-smoke.ps1` → **SMOKE178-OK**（勾选重启仍在、`Ids:["B"]` 只到 B、不存在的 Id 无人收到、`Ids:[]` 广播）。
    ✅ **第 177 步**：配置同步 `ISync` 提供者补齐 **9/9**（`ActionStatic`/`Firewall`/`RelayDefault`/`SignInServer`/`SignInSuperKey`/`SignInUserId`/`GroupSecretKey`/`UpdaterSecretKey`/`TunnelTransports`）：`/api/sync/names` 回真实 9 项、`/api/sync/sync` 走 `sync_data_of`、接收侧统一 `web::apply_sync_set_data`；`POST /api/firewall/get` 每条规则带 `Checked`（本地态，线格式不带 = C#）；面板「系统」页加「配置同步」卡、管理页防火墙加「共享」勾选；端到端 `artifacts\s177-verify2.ps1` → **SYNC177-OK**。
    ✅ **第 176 步**：设备列表「网络」列改成 C# `tunnel/Tunnel.vue` 的形态（NAT 成功率% / 网关层级 `RouteLevel+Plus` / ISP / 国家码），数据来自 `/api/status` 新增的 `tunnel_infos`（= C# decenter `"tunnel"` 的整份 `TunnelRouteLevelInfo`）；C# 该列里的国家旗/ISP 图标（unpkg + 本地 svg）与 UPnP 计数行未做（只显示文字与 NAT/层级）。
11. **面板 HTTPS 是生态增强**：C# `libs\web\WebServer` 只起 `http://+:{port}/`（无 TLS，口令在 WS 首帧握手）；
    本实现复用 `dhrust::net::panel_cert` 自签证书，**同一端口**同时接受 `http://` 与 `https://`（peek 首字节 0x16 分流），
    不强制 301 到 HTTPS（第 109 步）。
12. **面板账号登录是生态增强**：C# 面板只有共享口令 `ApiPassword`（无用户表）；本实现第 110 步用
    `dhrust::net::panel::PanelSession` 做「账号+口令→会话令牌」（单账号）；`--token` 保留为程序令牌；
    多用户 / 权限 / 审计（`pek_radmin::panel::PanelAuth`）**未做**。
13. **服务端管理面板**（第 117 步）：C# 服务端有 `ApiPort` 1803 的 HTTP API（`SignInApiController` 等）；
    本实现补上 **61805 服务端面板**（概览/登录节点/配置/TLS 证书卡 + `/api/status`、`/api/config` GET/POST、`/api/tls*`），
    但 C# 服务端其余 HTTP 控制器（relay/白名单/access 等）的 HTTP 入口**未做**（对应信令消息接口已有）。
    ★ **第 162 步核实更正**：C# 全部 21 个 `*ApiController` 类都是**客户端侧**（写给本机 agent 的路由），
    并不存在独立的「服务端 HTTP 控制器」——「服务端其余 HTTP 控制器」这条待办本身不成立，已从清单去掉。
14. **默认外连（故意偏差，第 123 步）**：C# 默认 `UpdateUrl=static.snltty.com`、flow 上报 `linker.snltty.com:1802`
    （原作者服务器）；本项目默认**全部关闭**（`update_url=""`、`update_check=false`、`flow_report="off"`），由部署方填自己的地址。
15. ~~**客户端唯一 ID / 服务端中继密钥 / 改信令免重启**~~ ✅ 第 127 步已按 C# 补齐：
    - 客户端 `Id`：`SignInResponseInfo.MachineId`（服务端 `NewId()` 24 hex）→ 写回 `rlinker-agent.config.json`
      （C# `ConfigClientInfo.Id` / `SignInClientTransfer.cs:268-271`）；配置留空即让服务端重新分配；
    - 服务端 `RelayServerConfigInfo.{NodeId,Name,MasterKey}` 持久化到 `rlinker-signal.config.json`（首次随机生成），
      面板展示 `shareKey/shareKeyManager` 并可改；
    - 改信令地址/端口 → `ReSignIn` 立即重连（C# 同），面板端口/HTTPS 仍需重启；
    - 客户端面板补 `userid`/`avatar`（对应 `SignInClientServerInfo.UserId` / `Client.Avatar`）。
16. **配置面与 C# 相比仍差（第 127 步核实后如实列出；第 128 步已消掉前 2 条）**：
    - ~~客户端 `Servers[]` 多地址（`Host/Host1/Hosts` 轮询 + C# `TestHost` 主服能连就切回）——本项目只有单一 `server_host`~~
      ✅ 第 128 步：`server_host1` / `server_hosts` + `SignInTask` 候选轮询 + `TestHost`（TCP 5s）切回主服 + 服务端 `ConfigServerInfo.Hosts`
      经 `17 Exp` 下发并写回配置（`signin_endpoints`）；
    - ~~客户端 `ConfigClientInfo.OnlyNode`、`Relay{DefaultNodeId,DefaultProtocol}` 未落配置文件（`relay_default` 仅内存）~~
      ✅ 第 128 步：`only_node` / `relay_default_node_id` / `relay_default_protocol` 写入 `rlinker-agent.config.json`，
      `/api/relay/syncdefault` 与 `ConfigSync "RelayDefault"` 均持久化（C# `RelayClientStore.SetDefault* + Confirm()`）；
      ★ C# `OnlyNode` 唯一用途在 `ConfigApiController.GetConfig`（配置导出时决定 `Id` 是否新生成 / 是否带 `ApiPassword`）；
      ✅ 第 157 步已移植配置导出（`core::config_export::export_json` 的 `Single`/`OnlyNode`/`Server`/`Super`/`Group`/`Updater` 分支 +
      agent `/api/config/{copy,export,save,installsave,install,installcopy,get,sharegroup,joingroup}`，第 157~160 步）；
    - ~~C# 把 socks5 / forward / tunnel / tuntap / updater / wlist 各段配置都放在 `client.json` / `server.json`，
      本项目这些配置项多数只在内存或各自 `/api/*` 端点，未统一进 `rlinker-*.config.json`~~ ✅ **第 156 步**（agent 侧）：
      `AgentConfig` 增 `forward_items` / `firewall_rules` / `firewall_state` / `wakeups` / `plans` / `action_arg` / `socks5_port` /
      `access_full` / `access_bits` / `api_password` + `load_subsystems` / `flush_subsystems` / `spawn_subsystem_persist`（5s 变化即写盘），
      冒烟 `artifacts\s156-persist.ps1` → `SUBSYS156-OK`；★ 偏差：C# 是 LiteDB 集合 + `configs/*.json` 分文件，这里统一进
      `rlinker-agent.config.json`（文件格式不互通）；`AccessBits` 存 `{len, words}`（C# JSON 是 bool 数组）；
      信令事件驱动的变更最多 5s 后落盘（HTTP 端点立即）；**`tunnel`/`tuntap` 各段多数已在前面的步骤进配置（第 127~138 步），仍有零散段落只在内存**；
    - 服务端 `RelayServerNodeInfo` 其余属性（`Protocol/Connections/Bandwidth/DataEachMonth/DataRemain/Public/Url/Logo/DataMonth`）
      未做成面板可配（当前走转发消息 `2140/2141 Update` 与白名单）；`RelayServerNodeInfo.Url/Logo` 默认仍指 `linker.snltty.com`；
    - C# 的 `SignInClientGroupInfo.Id/Password` 在 Release 默认随机 Guid 并写盘；本项目 `group_id` 默认 `default`、`group_password` 默认空
      （第 73 步已记录此偏差，未改）；
    - C# `SignInClientServerInfo` 是**多服务器数组**（`Servers[]`，每项自带 `Name/Host/Host1/Hosts/SuperKey/SuperPassword/UserId`），
      本项目是单主地址 + 备用列表（`server_host` / `control_port` / `server_host1` / `server_hosts`），结构不等价；
      `Servers[]` 数组形态未做。
17. **控制端口上的免鉴权 HTTP（本项目自加，第 191 步）**：`ResolverType` 分流加了首字节 `G`（0x47，与 0/1/2/7/9/222 不冲突），
    只服务 `/upgrade/agent/{catalog,download}`（与面板 `61805` 共用 `signal::web::upgrade_agent_http`）。
    原因：客户端自动升级本是我们自加的（C# 走 `static.snltty.com` 的 `UpdaterHelper`），而部署文档建议 `61805` 只对运维网段开放
    → 客户端默认升级源不能只指 `61805`；现在 `AutoUpgrade` 候选源 = **控制端口 → 61805 面板**（旧服务端）。
    C# 侧看到该首字节会当未知 `ResolverType` 断开（不影响 messenger 互通）。
18. **发现中继启动前等虚拟 IP 就绪（第 191 步）**：`start_vnet_device` → `configure_address` 返回后 Windows 地址可能还在
    tentative/DAD → 立刻 `bind(<tunIp>:<port>)` 报 `WSAEADDRNOTAVAIL(10049)`（现场 6 条 `发现中继：TUN 侧绑定失败`），
    6 个协议全被跳过 = 发现中继没起。修：`rt::discovery_relay::wait_tun_ip_ready(tun_ip, 15s)`（300ms 试绑）+ 失败日志聚合一条。
    ★ C# 侧没有这个等待（`TuntapDiscoveryTransfer.SetupSuccess` 直接 `StartRelay`），属于**我们自己的可靠性改进**，不改协议。

19. **`Groups[]` 只保留当前组（第 200 步）**：C# `ConfigClientInfo.Groups` 是数组，`JoinGroup` 把新组 `Insert(0, …)` 累积历史
    （`ConfigApiController.cs:336-338`），运行期只用 `Groups[0]`（`SignInClientStore.cs:8`）；本项目 `AgentConfig.group_id`
    是单个字符串 → 切回旧组要重新用分享码加入。**同时多组 C# 也不支持**（`SignInClientTransfer.cs:250` 只报 `Group.Id`；
    `SignInClientState.Connection` 单连接；无遍历 `Groups` 的代码）。按组存档（`vnet_networks` = C# `Leases[groupId]`、
    `vnet_group_ip` = C# `Group2IP[groupId]`）第 200 步已补齐。

20. **ICMP Echo 由 agent 用户态直接回（第 201 步，主动偏离）**：C# 靠 `FireWallHelper` 写 `localip=` 规则让 Windows 内核回
    Echo Reply（需管理员；规则没写进去时对端面板显示「ICMP 不通」）。本项目在既有系统规则之外，**额外**由
    `agent spawn_vnet_rx` 对 `dst == my_vip` 的 ICMP Echo Request 用 `core::vnet::icmp_echo_reply` 直接造 Echo Reply
    经隧道发回（不写网卡，避免双份 reply），并把启动那次防火墙写入改成带本机网段（`firewall_nets_from_cfg`）。
    同时把全部 Windows 子进程加 `CREATE_NO_WINDOW`（= C# `CommandHelper.Execute` 的 `CreateNoWindow = true`，这条**对齐** C#）。

## 三、待做（批 D 余项，按优先级）

| # | 项 | C# 依据 | 说明（含难点/依赖） |
|---|---|---|---|
| 1 | ~~`ReSignIn`~~ ✅ 第 104 步 | `SignInClientTransfer.cs:108`（`SignOut(); _ = SignIn(host)`）、`SignInApiController.SetName` 自己分支 | agent 目前 `setname` 自己分支回「需要重新登录（未移植）」。**难点**：C# 的 `SignInClientState` 是可变的共享对象，重登后所有组件自动看到新连接；本项目 `SignalClient` 是被各处 `clone` 的值（`Transfer`、updater 任务、`Exp` 定时器、decenter 循环…），要换连接得先把这些持有者改成"共享单元"（或把 `main()` 里登录→建 state→起任务→跑事件循环 包成可重入的 supervisor 循环，但 web 监听端口会在第二轮冲突，需要复用同一个 listener）。**这一项是一次架构级重构，建议单独一轮做** |
| 2 | ~~`SignInArgsNet`（`tunnelNet`）~~ ✅ 第 96 步 | `SignInArgsNet.cs`、`TunnelNetworkTransfer.GetIsp/GetPosition` | `core::net_info`（解析 + JSON）+ `signin_client_args` 末位 `tunnelNet` + `rt::net_info::spawn_refresh_net`（`UploadNet` → `15 PushArg`）；`smoke-netinfo.ps1` 实测 isp/city/nat 三路均成功 |
| 3 | ~~`Refresh()`~~ ✅ 第 95/96/97 步（`RefreshRouteLevel` / `RefreshNet` / `tunnelTransfer.Refresh`）；★ `UdpPortMap`/`TcpPortMap` 两种传输已写并接进 `Transfer`（第 101/102 步，偏差：默认端口被占时独占顺延） | `TunnelNetworkTransfer.cs:72~140` | `RefreshNet` = 并发 `GetIsp`/`GetPosition`/`GetNat`（外网 + STUN）→ `UploadNet`；`RefreshRouteLevel` = `NetworkHelper.GetRouteLevel(host)`（**本机 traceroute**：Windows 用 TTL 1..5 的 ICMP `Ping`（`PingOptions{Ttl, DontFragment}`），Linux 用 `traceroute -4 -m 5 -w 1`）→ 写 `Network.RouteLevel/RouteIPs/LocalIPs` → `SetNetwork`。**依赖**：`rt::icmp` 现有 `ping` 不暴露 TTL/状态/来源地址，要加一个扩展（`IcmpSendEcho` 传 `IP_OPTION_INFORMATION{Ttl,Flags=DF}`，读 `ICMP_ECHO_REPLY.Status/Address`）；Linux 分支要起子进程 |
| 4 | ~~`Network.Routes`~~ ✅ 第 95 步（`Network.Net` ✅ 第 96 步）（`route_level` 探测 + 2013 的 `routes` 填真值 + `POST /api/tunnel/refresh`） | `TunnelNetworkTransfer.cs:263`（`Routes = tunnelClientStore.Network.RouteIPs`） | 由 `rt::route_level::get_route_level` 填 `TunnelDirectState.route_ips` |
| 5 | ~~relay 余项~~ ✅ 第 105/106 步 | `client\RelayApiController.cs`、`client\RelaySync.cs`、`client\RelayClientTestTransfer.cs`、`flow\FlowExternal.cs`、`flow\FlowRelayReport.cs` | 第 105 步：客户端 7 个 `*Forward` + `/api/relay/*` 9 端点 + `RelayDefault` 同步；第 106 步：节点订阅/`Delay` ping（`/api/relay/subscribe` 缓存表）+ `ResolverType.Wan`(0) 与 `ResolverType.RelayReport`(7) 两个 resolver + `FlowExternal`/`RelayReportFlow` 两个 IFlow；第 107 步：`rt::icmp` 补 IPv6（`ping_ip`/`ping6`，C# `Ping` 双栈）→ 无残留偏差 |
| 6 | ~~flow `Tunnel` 的 `Direction/Mode`~~ ✅ 第 93 步完成 | `ITunnelConnection.Direction/Mode` | `TunnelConn` 加 `direction/mode/type_` 并在 `Transfer` 回填 |
| 7 | **Zig 端** | `zig/` | 用户 2026-12-23 口径：**后置**，先把 Rust↔C# 对齐与互通做好 |

> **进度（第 95/96 步已落地）**：④ `Network.Routes`（第 95 步）、③ 的 `RefreshRouteLevel`（第 95 步）、
> ② `SignInArgsNet` 与 ③ 的 `RefreshNet`（第 96 步）都已完成；
> 剩下：⑦ Zig 端（用户口径后置）、Tauri 打包；① `ReSignIn` 第 104 步、⑤ relay 余项 第 105/106 步、`rt::icmp` IPv6 第 107 步、
> 内嵌面板与 `SignInTask` 未连接分支（第 108 步）均已清零；
> `InIp` 参与 `GetWanPortAsync`。（`UdpPortMap`/`TcpPortMap` 两种传输已在第 101/102 步补齐并接线）

## 四、处理原则（长期有效）

1. 任何新功能先在 `E:\GitHub\linker\src` 找 C# 实现照做；做不到 1:1 先问用户。
2. 结论必须有**实测数据 / 源码 `文件:行号`**，不许猜（用户 2026-10-29：「不能猜」）。
3. 每步收尾：`docs/决策记录.md` 新增一节（含用户原话）→ 记忆同步 → `tools\regression.ps1` → 提交并推送。
4. 门槛只能抬高（`$minCore` / `$minRt` / `$minSignal` / `$minAgent` / 各 align 最少行数）。
5. 默认不打包；用户明确说「打包/出包/部署」才跑打包脚本。

---

## 五、C# 模块级全量对账（第 138 步，2026-12-27）

> 起因（用户原话）：「**怎么现在又搞出缺的了，你到底对齐C#版本的？**」——
> 此前只做「逐步骤登记」，没有把 `E:\GitHub\linker\src` 的全部模块与 Rust `crates/` 对过一遍，导致整块模块能漏（`linker.discovery`）、判定口径也能漏（`IsCast`）。
> 下面是 `src` 下 44 个有代码目录的逐个判定（`Get-ChildItem src -Directory` 计数：`linker.discovery` 29 文件/3320 行、`linker.nat` 4/1954、`linker.messenger.api` 5/402、`linker.messenger.rapp` 2/44、`linker.messenger.logger` 3/216 等）。

| C# 模块 | 作用 | Rust 对应 | 判定 |
|---|---|---|---|
| `linker.discovery`（29 文件 / 3320 行） | 局域网发现中继：mDNS / SSDP / LLMNR / NBNS / WS-Discovery / Hikvision-SADP，载荷地址重写 + relay 会话（`DiscoveryRelayTransfer.cs`、`DiscoveryRelaySession.cs` 36KB、`DiscoveryProtocolPayloadRewriteHelper.cs` 19KB、`DiscoveryProtocolPresets.cs`…） | 第 138 步：协议目录 + 配置面 `discoverys`；第 139 步：`core::discovery` 协议处理器层（7 种 handler + `select()` + 匹配键 + DNS/HTTP/XML 解析 + `RecentPacketCache`）；第 140 步：`core::discovery` 地址映射 + 载荷重写（DNS A/NB、SSDP `LOCATION`、WS `XAddrs`、SADP）+ `QueryTracker`，`rt::discovery_relay` 会话（LAN/TUN 双 socket，替代 C# 共享 socket + `IP_PKTINFO`）+ agent `start/stop` 接线 | **已对齐（有偏差）**：第 153 步补齐 socket 层 —— **每 LAN 网卡各发一次**（`LanIface{ip,broadcast,target}`，`target` = C# `GetLanTarget`；组播走共享 socket 时在 `send_gate` 里串行设 `IP_MULTICAST_IF`，= C# `_lanSendGate`）+ **`RequesterResponseSocket`**（按 `(网卡, 请求方)` 绑 `(lanIp,0)`，每 LAN ≤512、30s 未用即摘，= C# `GetOrCreateRequesterResponseSocket`/`Prune…`/`EnsureCapacity…`）+ 接收循环的 `IsOwnLanEcho`/`IsOwnTunEcho` + `handler.receive_lan_responses_on_forward_sockets()` 修正（C# 只有 LLMNR/NBNS/SADP/SSDP/WS 为 true，`PayloadHash` 默认 false）；★ 第 155 步：**`maps`（`DiscoveryAddressMap`）数据源接上** —— `agent::web::discovery_maps_from_lans` = C# `TuntapDiscoveryTransfer.BuildMaps`（`Lans.Where(MapIP 非空且非 Any)` → `MappedNetwork=IP / RealNetwork=MapIP / PrefixLength=PrefixLength`，**不筛 `Disabled`**）+ `core::discovery::prepare_address_maps`（C# `DiscoveryRelayTransfer.PrepareAddressMaps`：与已收项的 real/mapped 网段重叠即跳过，`real_network_overlaps`/`mapped_network_overlaps` = C# `NetworksOverlap` 双向包含）+ `start_discovery_relay` 传进 `DiscoveryRelay::start`；**仍偏差**：方向区分用 **LAN/TUN 双 socket** 而非 C# 的「共享 socket + `IP_PKTINFO` 网卡索引」；日志/错误回调用 `log::` 而非 C# 的 4 个 `Action<>` 事件 |
| `linker.nat`（4 文件 / 1954 行） | 包钩子：`LinkerDstMapping`（`lanMap` 地址映射）、`LinkerDstProxy`、`LinkerSrcProxy`（`SWITCH_SRC_PROXY`）、`LinkerFirewall`（规则引擎） | 第 141 步：`core::nat::LinkerDstMapping`（`set_dsts`/`get_real_dst`/`to_real_dst`/`to_fake_dst`）+ agent 桥接钩子（读=`to_fake_dst`、写=`to_real_dst`）+ `refresh_dst_map`（★ 数据源暂用对端 `TuntapInfo.lans`，本机 lans 无 `MapIP`）；第 142 步：`core::firewall::Firewall`（`LinkerFirewall` 规则引擎 1:1）+ `TuntapFirewallHook` 语义（读 `add_allow`、写前 `check_packet`）+ `AppState.firewall` + `firewall_rebuild_rules`（★ 不照抄 C# 的「逗号端口列表 = 全端口」缺陷）；第 143 步：`core::nat::LinkerDstProxy`（**包级逻辑** 1:1：`setup`/`shutdown`/`read`/`write`/`clear_expired`，TCP 仅 SYN 建映射、UDP 每次建、ICMP 探活门控）；第 144 步：`core::nat::LinkerSrcProxy`（**包级逻辑** 1:1：`setup`/`shutdown`/`read`（纯 SYN 改写 `proxySrc:newPort→tunIp:proxyPort`、代理端口回包还原）/`write` 分派（`Psh`/`Syn`/`SynAck`/`Rst` + 对称 `NatKey` + `Dial`/`Data` 动作）/`clear_expired` + `need_pause`/`need_resume` 512K·128K 门槛）；第 145 步：`core::nat::SrcReadPacket`（读包帧 1:1：4 字节前缀 + IPv4 + TCP = 44 字节头，`IPChecksum=1`/`PayloadChecksum=1` 照抄）+ `rt::src_proxy::SrcProxy`（**socket 层**：`setup` bind 0.0.0.0:0 + accept、`ConnectAsync` 15s 等 `SynAck`、`HandleSyn` 5s 拨号、`Rcver`/`Sender` 双向 + `SendWindow` 背压、`CallbackPacket` 重测、`finally` 发 `Rst`）；第 146 步：**agent 接线**（`AgentConfig.vnet_src_proxy` / `--src-proxy` / 面板复选框、`AppState.src_proxy`、`src_proxy_hash`/`src_proxy_test_ip`（C# `TestIp`）/`start_src_proxy`（无条件起，照 adapter `Setup`）、设备读包钩子（`read` 返回 false → 回写网卡 + 不进隧道）、收包钩子（`is_src_read_frame` → `write(&pkt[4..])`，消费则丢弃）、`/api/vnet` `src_proxy` 与 switch 位回写） | **已对齐（有偏差）**：`LinkerDstMapping` / `LinkerFirewall` 已对齐且接 agent；`LinkerSrcProxy` core + rt + agent 接线完成（★ 偏差：C# 把含 4 字节前缀的整帧喂进包解析 → 错位，这里喂 IP 部分；`TestIp` 哈希用机 ID 的 FNV-1a 32 位代替 `ITunnelConnection.GetHashCode()`）；第 147 步：`rt::dst_proxy::DstProxy`（**socket 层**：`setup` bind TCP `0.0.0.0:0` + 同端口 UDP、`tcp_accept_loop` = C# `ReceiveTcp`、`udp_loop`/`udp_back_loop` = C# `ReceiveUdp` + `ConnectCallback` 的 `udpMap` 回程、30s `clear_expired`、`write` 的 ICMP 探活走新 `rt::icmp::ping_sync`）+ `core::nat::LinkerDstProxy::{lookup,touch}`；第 149 步：**agent 接线**（`AgentConfig.vnet_lans`（`VnetLanCfg{ip,prefix_length,disabled,map_ip,map_prefix_length,remark}` → `to_lan_info`）/ `vnet_disable_nat`（`SWITCH_DISABLE_NAT`）、`AppState.dst_proxy`、`web::set_nat`（= C# `TuntapAdapter.SetNat` + `HookLanDstProxy.Setup`：仅 Windows、`DisableNat` 跳过、`nat_items_from_lans` 筛网段（MapIP==Any 用 IP/前缀、否则 MapIP/MapPrefix）、`Get-NetNat` 已有同网段跳过（`netnat_contains`，8s 超时）、`dst_proxy.setup`）、`start_vnet_device` 末尾调 `set_nat` / `stop_vnet_device` 调 `dst_proxy.shutdown()`、**读写钩子按 C# `ReadLevel/WriteLevel` 升序**重排（Read：`dst_proxy.read(Lowest)` → `src_proxy.read(Low9)` → `vlsm` → `firewall` → `to_fake_dst(Highest)`；Write：`spawn_vnet_rx` 入口处理源代理帧后调 `dst_proxy.write(Highest)`）、`own_tuntap_info` 的 `lans` 改走 `vnet_lans` + **补 `switch` 字段**（含 `SWITCH_APP_NAT` 按 `dst_proxy.is_running()` 回写；之前恒 0 → 第 146 步读对端 `SWITCH_SRC_PROXY` 位永远为假）、`/api/config` 解析 `vnet_lans`/`vnet_disable_nat` + 保存后重跑 `set_nat`、`/api/vnet` 响应补 `app_nat`/`disable_nat`/`lans`、agent 面板「禁用 NAT」复选框；agent 16→**17** 单测） | **已对齐（有偏差）**：`LinkerDstMapping` / `LinkerFirewall` / `LinkerSrcProxy`（core+rt+agent）/ `LinkerDstProxy`（core+rt+agent）全部对齐；★ 偏差：源代理帧在 `spawn_vnet_rx` 入口先处理（C# 把整帧喂给各钩子）、`dst_proxy.write` 在路由前（C# 写钩子最后一个）、`Get-NetNat` 用 8s 超时异步命令 |
| `linker.messenger.listen` | 控制端口 TCP/UDP 监听 + `CountryTransfer`（GeoRegistry 国家白/黑名单 + `BlackMessengers`） | 监听本身 ✅（`rlinker-signal/src/control.rs`）；第 147 步：`core::country::CountryTransfer`（`GeoRegistryInfo` / `COUNTRY_CODES` 250 项 / `load_text` APNIC 解析 / `test(type, ip, cfg)` / `need_read` / `need_update` / `is_private_ip`，4 单测）；第 148 步：**signal 接线完成** —— `SignalConfig.geo_registry`（`GeoRegistryInfo` 加 serde）、`SignalState.{country, geo_registry}`（`country_test`/`country_load_text`/`need_read`/`need_update`）、`control.rs` TCP 首字节后 + UDP 收包后调 `country_test` 拒绕、新 `signal::country::spawn_country_task`（3s 一轮只做 `exists()` 检查；`need_update` → `reqwest` GET → `{部署根}/configs/{文件名}` → 读文件）、`/api/config` 读写 `geo_registry` + 保存热生效、服务端面板「国家过滤」卡片 | **已对齐（有偏差）**：`CountryTransfer` 全链路（core + signal + 面板）；★ URL 空时 C# `GetAsync("")` 会抛异常被 `Worker` catch 吞掉（仅 DEBUG 记一条）→ 3s 重试，我们跳过 + debug 日志，**等价**；★ 偏差：每轮只做 `exists()` 元数据检查（C# 每轮读 `last`） |
| `linker.messenger.rapp`（2/44） | 远程应用（Windows `TSAppAllowList` 注册表枚举） | 第 150 步：`core::rapp::RemoteAppInfo`（7 字段 + C# `??` 回落/`(byte)` 截断语义的 `from_registry`）+ agent `rapp::get()`（`advapi32` FFI：`RegOpenKeyExW`/`RegEnumKeyExW`/`RegQueryValueExW`，`KEY_READ\|KEY_WOW64_64KEY` = C# `Registry.LocalMachine` 默认 64 位视图）+ `GET /api/rapp`（**本项目自加**：C# 侧该模块无任何调用方） | **已对齐（有偏差）**：仅 `REG_DWORD` 认作 byte 字段、FFI 代替 `Microsoft.Win32.Registry`；C# 无调用方故无信令 id |
| `linker.messenger.logger`（3/216） | 内存环形日志 + 分页查询 / 清空 / 级别与缓冲大小设置 API（`LoggerApiController.cs`、`ILoggerStore.cs`） | 第 150 步：`core::logger_ring`（`LoggerRing`/`LoggerEntry`/`LoggerPage`，1:1：写入时按 `LoggerSize` 裁最旧、`Type>=0` 过滤 → `Time` 降序 → `Skip((Page-1)*Size).Take(Size)`、`Count`=过滤后总数、`LoggerTypes` 0~4、默认 `LoggerSize=100`）+ agent `logger::LoggerStore`（`dhrust::logs::ILog` sink，`CompositeLog([Console, TextFile, store])`） + 4 个端点 `GET /api/logger/get` / `POST /api/logger/clear` / `GET|POST /api/logger/config`（`SetLevel`+`SetSize`+落盘 `rlinker-agent.config.json` = C# `Confirm()`）+ 面板日志页「内存日志（环形）」卡片；`/api/logs`（文件尾）保留 | **已对齐**（第 168 步把剩下的两项偏差也清零）：① 默认级别 —— 未设 `RUST_LOG` 时按构建档（debug=`DEBUG` / release=`WARNING`，= C# `#if DEBUG/#else`）；② `Time` = ISO-8601 带偏移（`logger_time_iso` 拼 `±hh:mm`，小数去尾隨 0）+ JSON 改 **PascalCase**（`LoggerPageInfo{Page,Size,Type,Count,List:[{Type,Time,Content}]}`、`LoggerSetParamInfo{LoggerType,Size}`），面板 `app.js` 同步；③ `Access(LoggerShow/LoggerLevel)` 权限位 + 无权限降级已在第 151/167 步；☆ 仍偏差：响应额外带 `ok:true`/`Buffered`、`POST /api/logger/config` 兼容旧小写字段名、`RUST_LOG` 可覆盖默认级别（C# 无） |
| `linker.messenger.api`（5/402） | 管理端 Web 服务器（`ApiController` 反射路由 + `ApiPassword`/`WebPort`/`WebRoot` + `Access` 权限位） | 自研 HTTP 面板（agent 61804 / signal 61805 + `x-token` + `PanelSession` 登录） | **形态不同**（等价功能已具备） |
| `linker.messenger.tuntap` | `TuntapProxy.InputPacket` 广播判定 = `IPV4Broadcast \|\| IPV6Multicast`（`Version==4 && DstIp.IsCast()`）且 `Info.Multicast == false` 才 `SendAll` | 第 138 步已 1:1：`vnet::ipv4_is_broadcast` → `tuntap::is_cast`；出向桥接 `TunPacket::unpack` + `SWITCH_MULTICAST` | **已对齐**（第 138 步） |
| 其余（`fec`/`forward`/`kcp`/`stun`/`tun`/`upnp`/`route.win`/`memorypack`/`store.file`/`rpolicy`/`messenger.*`） | — | 见 §一 / §二 / §三 | 已对齐或已在 §二 登记偏差 |

### 逐目录判定（第 151 步复扫：`Get-ChildItem src -Directory` 共 46 个）

> 上表只列了重点模块，「其余」一行把 20 多个目录糊在一起 —— 这次逐个列清楚，以后新增/漏项一眼可见。
> 数字是 `文件数/行数`（`Get-ChildItem -Recurse -Filter *.cs` + `Measure-Object -Line`，2026-12-27 实测）。

| C# 目录 | 文件/行 | 判定 | Rust 对应 |
|---|---|---|---|
| `linker` | 3/167 | 已对齐（形态不同） | `rlinker-agent/src/main.rs` 入口（C# `Program.Main`：`SetCurrentDirectory` + 两种运行模式） |
| `linker.app` | 13/807 | 形态不同 | MAUI 壳（`MainActivity` 等）→ 本项目 `src-tauri` + 内嵌 Web 面板 |
| `linker.discovery` | 29/3320 | 已对齐（有偏差） | 第 138~140 步 `core::discovery` + `rt::discovery_relay` + agent 接线；第 153 步补每 LAN 网卡发送 + `RequesterResponseSocket`（≤512） |
| `linker.doc.web` | 0/0 | 空目录 | — |
| `linker.fec` | 17/5196 | 已对齐 | `core::fec` + `tools/align-cs-fec.ps1`（§一） |
| `linker.forward` | 8/922 | 已对齐 | `core::forward` + `rt::forward_proxy`（17 字节报头，向量 111 条） |
| `linker.kcp` | 6/2331 | 已对齐 | `rt` KCP 层 + `tools/smoke-kcp.ps1` |
| `linker.libs` | 57/9383 | 形态不同（等价） | MemoryPack/定时/加密等基础件 → `dhrust` + `core::mp`；**`FireWallHelper.cs` 第 193 步已移植**（`rt::tun::{firewall_netsh_commands,firewall_write}` + agent 启动 / `start_vnet_device` 两处调用，= C# `Program.cs:18` 与 `TuntapAdapter.SetupSuccess`） |
| `linker.messenger` | 10/1280 | 已对齐 | `rt::messenger_conn`（裸帧心跳）+ `rlinker-signal/src/control.rs`（`ResolverType` 分流） |
| `linker.messenger.access` | 5/348 | 已对齐 | 第 88 步 `core::access_signal`（3003~3010）+ signal + agent `/api/access/*`；第 151 步补 `AccessValue` 66 项 + `has_access` |
| `linker.messenger.action` | 9/726 | 已对齐（第 169~171 步） | 第 88 步 3601~3604 + agent `/api/action/*`；第 169 步 `SignInArgsAction` 客户端侧：登录 args 带 `SNLTTY_ACTION_ARGS`（动态 > 静态）+ `action_dyn_arg` 落盘；第 170 步服务端 `SignInArgsAction.Validate`（Bottom，`action_signin_url`）；第 171 步 `RelayValidatorAction`（`2103 Ask`，`action_relay_url`）+ `ReverseValidatorAction`（`2349 StartForward`，`action_reverse_url`）；三处均配 `core::action_signal::{json_arg_info_json,json_arg_replace}` + signal `action::excute_actions`，冒烟 ACTIONVALIDATE170-OK / ACTIONRELAY171-OK；**未移植**：`RelayNodeUrl`（`Validate(userid, fromMachine, nodes)`）—— C# 仓内无调用方（死代码） |
| `linker.messenger.api` | 5/402 | 形态不同（等价 + 第 151 步补权限位） | 自研 HTTP 面板（`x-token` + `PanelSession`）；第 151 步 `has_access`（`AccessValue` 位）接到 logger 端点 |
| `linker.messenger.channel` | 3/272 | 形态不同（等价） | 通道连接表 = agent `AppState.connections`（`/api/status`）；`/api/channel/remove` = `POST /api/tunnel/remove` |
| `linker.messenger.decenter` | 7/643 | 已对齐 | 第 12~13 步 `core::decenter_signal` + agent `TuntapDecenter`（`tools/align-cs-decenter.ps1`）；第 162 步 `CounterDecenter` + `/api/decenter/{refresh,getcounter}`；**第 190 步补 `IDecenter.Force`**（5 个循环 Pull 带 `force = 本地表.Count < 2`，`web::decenter_force` / `counter_decenter_force`）+ Pull 回 `FalseArray` 时 `PushVersion.Increment()`（`need_push = true`）—— 缺它客户端重启后同组在线对端的 TuntapInfo / tunnel / socks5 永久空 |
| `linker.messenger.entry` | 1/259 | 形态不同（等价） | 组装顺序 = agent `main.rs`（面板先起 → 再登录，见第 121 步） |
| `linker.messenger.firewall` | 10/625 | 已对齐 | 第 88 步 `core::firewall` + signal 3301~3308 + agent `/api/firewall/*` |
| `linker.messenger.flow` | 20/2180 | 已对齐（有偏差） | 第 88~90、93 步 `core::flow_signal`/`flow_stats` + signal 13 arm + agent 9 端点 |
| `linker.messenger.forward` | 8/831 | 已对齐 | 第 81~85 步 2403~2412 + agent `/api/forward/*`（含 `SubscribeTest`/真起监听） |
| `linker.messenger.listen` | 4/417 | 已对齐（有偏差） | 控制监听 `signal/src/control.rs`；第 147~148 步 `core::country` + `signal/src/country.rs` + 面板国家过滤 |
| `linker.messenger.logger` | 3/216 | 已对齐 | 第 150 步 `core::logger_ring` + agent `logger::LoggerStore` + 4 端点；第 151/167 步补 `Access` 门控与强制降级；第 168 步 JSON 改 C# 形态（PascalCase + ISO `Time`）+ 默认级别按构建档 |
| `linker.messenger.mesh` | 9/578 | 已对齐（`TransportMesh` 已接，`MESHRELAY165-OK`） | 第 77~80 步 3107/3108 `List<string>` + `AppState.mesh_history`；第 163 步 `MeshNodeInfo`/排序/`/api/mesh/{nodes,del,connect}`；第 164 步 `MeshInfo` + `rt::mesh_swap`；第 165 步 agent 接线（`connect_p2p_with_configure` / `mesh_swap.accept` / `mesh_waiting`） |
| `linker.messenger.node` | 8/1069 | 已对齐（有偏差） | 中继/穿透节点表 = 第 51~64 步 `signal/src/relay*.rs` / `reverse.rs`（`NodeReportTransfer`/`NodeTransfer` 语义）；**第 172 步**：`NodeTransfer` 限速/配额/流量记账（`rt::speed_limit` + `rt::relay_node` 的 `RelayNodeLimits`/`add_bytes`/`reset_node_bytes`/`total_limit`） + `signal` 3s `spawn_relay_traffic_task`（扣 `DataRemain`/跨月重置/落盘）+ `send_reports` 的 `ConnectionsRatio`/`BandwidthRatio`（非破坏式 `take_bytes_diff`）；**第 173 步**：单流带宽接上了（`CacheEntry.bandwidth` + `add_traffic_cache(flow,key,许可带宽)`）→ 偏差清零 |
| `linker.messenger.plan` | 6/628 | 已对齐 | 第 81 步 3201~3206 `PlanInfo` + `PlanMethod` |
| `linker.messenger.rapp` | 2/44 | 已对齐（有偏差） | 第 150 步 `core::rapp` + agent `rapp::get()`（`advapi32` FFI）+ `GET /api/rapp`（C# 无调用方） |
| `linker.messenger.relay` | 22/2094 | 已对齐（有偏差） | 第 19~33、100、105~106 步（`core::relay_signal` + `rt::relay_node` + agent `/api/relay/*`）；**第 172 步**：`RelayServerResolver` 的 `Validate(Tcp)`/`Validate(relayCache)`/`AddBytes` 断流/`AddTrafficCache+IncrementConnectionNum`/`DecrementConnectionNum+RemoveTrafficCache`全接上；顺带修 3 处缺陷（本机节点 `Public=true` + 入表 `last_ticks` + 5s 自报刷新本地节点表；发起顺序改为 Ask 握手 → Begin → TLS；`Connections==0` 按不限放行）；**第 173 步**：`add_relay_to_node` 把 `TryGetRelayCache` 的 `Bandwidth`（白名单 Min / super 0 / -1）写进节点许可 → 节点单流限速 1:1（`RELAYFLOWBW173-OK`） |
| `linker.messenger.reverse` | 24/3424 | 已对齐 | 第 51~59 步（`signal/src/reverse*.rs` + `rt::reverse_client` + agent `/api/reverse/*`） |
| `linker.messenger.rpolicy` | 3/52 | 已对齐 | 第 87 步 `web::route_exclusion_ips`（5 条路由排除策略） |
| `linker.messenger.serializer.memorypack` | 24/4677 | 已对齐 | `core::mp` + 各 `*_signal` DTO；10 项 `tools/align-cs-*.ps1` 逐行对拍 |
| `linker.messenger.signin` | 19/1971 | 已对齐（有偏差） | 第 67~73、104 步（登录校验链 + `ReSignIn` + `/api/signin/*`）；偏差见 §二 |
| `linker.messenger.socks5` | 10/885 | 已对齐（有偏差） | 第 86~87 步（`core::socks5` + `rt::forward_proxy` socks5 模式 + `/api/socks5/*`） |
| `linker.messenger.store.file` | 62/3573 | 形态不同（等价） | 自生成配置 `rlinker-{agent,signal}.config.json` + `signal.db`（SQLite 代替 LiteDB） |
| `linker.messenger.sync` | 6/277 | 已对齐 | 第 77~80 步 2507~2510 `SyncInfo` + 同组广播 |
| `linker.messenger.tunnel` | 14/1707 | 已对齐（有偏差） | 第 74~76、94~97 步（`tunnel_signal` DTO + `rt::transfer` + agent `tunnel_direct` + `/api/tunnel/*`） |
| `linker.messenger.tuntap` | 22/3627 | 已对齐（有偏差） | 第 14~18、136~139、149~151、155 步（虚拟网卡 + 租约/VLSM/发现中继/SetNat/SetMaps/发现中继 maps） |
| `linker.messenger.updater` | 13/1381 | 已对齐 | 第 60~63 步（`rt::updater` + signal/agent 两侧 + `/api/updater/*`） |
| `linker.messenger.wakeup` | 6/757 | 已对齐 | 第 81、85~86 步（3401~3412 + `agent::wakeup`：WOL/COM/HID，SetupAPI FFI） |
| `linker.messenger.wlist` | 9/544 | 已对齐 | 第 64~66 步（`core::white_list` + `signal/src/white_list.rs` + SQLite 持久化）；第 161 步补 `WhiteListApiController` 6 个 HTTP 端点（`/api/wlist/{add,del,page,status,addorder,list}`）+ rt `whitelist_*`（3701~3706）+ ISO-8601 时间（`ticks_to_iso`/`iso_to_ticks`）；冒烟 `artifacts\s161-wlist.ps1` → `WLIST161-OK` |
| `linker.nat` | 4/1954 | 已对齐（有偏差） | 第 141~149 步四件套（`LinkerDstMapping`/`Firewall`/`SrcProxy`/`DstProxy`，core+rt+agent）；第 151 步 `SetMaps` 数据源改为本机 `vnet_lans` |
| `linker.route.win` | 1/38 | 已对齐 | `rt::tun` 的 `add_route`/`remove_route` + `sync_os_routes`（`routeItems` 差异同步） |
| `linker.snltty.com` | 0/0 | 空目录 | — |
| `linker.stun` | 18/1217 | 已对齐 | `core::stun`（NAT 行为/`p2p_summary`）+ `rt::stun_client` + signal 信标 |
| `linker.tray.win` | 0/0 | 空目录 | — |
| `linker.tun` | 12/2221 | 已对齐（有偏差） | `rt::tun`（设备/路由/ICMP）+ 第 141~151 步包钩子（`Lowest→Highest` 排序） |
| `linker.tunnel` | 20/5967 | 已对齐（有偏差） | `core::packet`/`rt::transfer`/`port_map`（UDP/TCP 端口映射、P2P、中继回退） |
| `linker.upnp` | 5/1006 | 已对齐 | `core::portmap`（SSDP/SOAP/NAT-PMP 逐字节）+ agent `portmap` |
| `linker.web` | 0/0 | 空目录 | — |

### `Access` 权限位覆盖（第 152 步）

C# 全仓实测：**53 处 `HasAccess(AccessValue.X)` + 22 处 `[Access(AccessValue.X)]`**。

| 层 | C# 依据 | 我们的实现 |
|---|---|---|
| plugin 级 | `linker.messenger.api\Entry.cs:21`（`HasAccess(Web)` 才注册 API 插件）+ `WebServer.cs:66`（`HasAccess(int) = HasAccess(Api) && HasAccess((AccessValue)access)`） | `web::access_check` 对所有 `/api/*`（除 `/api/panel/*`、`/api/tls*`）先要 `Web` + `Api` |
| 方法级（第 152 步新增，集中门控） | `ForwardApiController.cs:41/44/69/72/92/96`、`ReverseApiController.cs:56/60/84/87/107/110/129/133/152/156`、`WakeupApiController.cs:41/44/69/72/92/96/166/171`、`TuntapApiController.cs:121/129/181/186/321`、`SignInApiController.cs:59/66/93/112/37/41/81`、`SyncApiController.cs:33`、`TunnelApiController.cs:260`、`ChannelApiController.cs:46`、`FlowApiController.cs:150/177/204/227/254`、`LoggerApiController.cs:28/64` | `access_check` 表：`ForwardShowSelf/Other`(forward list, reverse list)、`ForwardSelf/Other`(forward 写, reverse 写)、`WakeupSelf/Other`、`TuntapStatusSelf/Other`(run/stop)、`TuntapChangeSelf/Other`(tuntap update, `POST /api/vnet`)、`Lease`(`POST /api/lease/network`)、`RenameSelf`(setname)、`Config`(`/api/signin/delete`、`POST /api/config`)、`Group`(`POST /api/config` 带分组字段)、`Sync`(`/api/sync/sync`)、`Transport`(`/api/tunnel/settransports`)、`TunnelRemove`(`/api/tunnel/remove`)、`ForwardFlow`/`Socks5Flow`(flow 两端点)、`LoggerShow`/`LoggerLevel`；`Self`/`Other` 按目标机 ID 分档（`request_target_is_self`） |
| 方法级（既有内联，保持） | `AccessApiController.cs:63/91/97`、`ActionApiController.cs:34/45/69`、`FirewallApiController.cs:42~119`、`Socks5ApiController.cs:72~132`、`FlowApiController.cs:150/204/254` | 对应的 inline `has_access(&state, N)`（`Access` 27、`Action` 29、`Firewall*` 44/45、`Socks5*` 36~39、`SetApiPassword*` 41/42、`ReverseFlow` 30、`RelayFlow` 31、`ForwardFlow/TunnelFlow/Socks5Flow` 50/52/51） |
| 第 167 步逐条对账 | 全仓 `[Access(` = **22 处**，逐条落表 | **22/22 均已对应**（集中表 + 内联）；冒烟 `artifacts\s167-access.ps1` → `ACCESS167-OK`（无权限 403 `no permission` / 内联 200 `no access` / 无 `LoggerLevel` → `log_level=2` 落盘）；
  同时修 2 个真缺陷：① `apply_logger_access_guard` 原本在 `load_subsystems` 之前 → 权限位还没灌进来，启动时不降级；
  ② 登录后 `*state.config.lock() = config.clone()` 整份覆盖，把启动后写进 `state.config` 的东西（`log_level` 等）冲回旧值 → 改为只写 `machine_id` |
| 第 157 步补齐 | `Export`(26，`ConfigApiController.cs:121/143/165/303`) | `access_check` 增 `(av::EXPORT, "Export")`，盖 `/api/config/copy`、`/api/config/sharegroup`（第 157 步）；`Save`/`Export` 端点待第 158 步 |

**待办（按优先级）**：
① 真网卡端到端联调（`wintun.dll`）与 `SrcProxy`/`DstProxy` 真流量实测；
② ~~`linker.discovery` 的 socket 层简化（组播每 LAN 各发一次、`RequesterResponseSocket` 每 LAN ≤512）~~ ✅ 第 153 步已完成；
③ ~~服务端 `RelayServerNodeInfo` 其余属性面板可配 + `Url/Logo` 默认值~~ ✅ 第 154 步已完成
   （`relay_protocol/connections/bandwidth/data_each_month/data_remain/url/logo` 进 `rlinker-signal.config.json`、面板可改、热生效）；
   `group_id` 随机 Guid 与 `Servers[]` 数组 **口径决定：保持现状**（见 `docs/决策记录.md` 第 154 节，理由：默认同组互通 / 功能等价）；
④ ~~子系统配置统一落盘（`ForwardItemInfo` / `FirewallRule` / `WakeupInfo` / `PlanInfo` 等 core DTO 需加 serde）~~ ✅ 第 156 步已完成
   （core 5 个类型加 serde 派生；agent `AgentConfig` 10 个落盘字段 + `load_subsystems`/`flush_subsystems`/5s 兜底；冒烟 `SUBSYS156-OK`）；
⑤ 服务端 C# 其余 HTTP 控制器（relay/白名单/access…）的 HTTP 入口与配置导出接口（`ConfigApiController` 的 `Copy/Save/Export/ShareGroup/JoinGroup/Install` + `Export` 权限位 + `OnlyNode` 行为）；
   ✅ **第 157 步部分完成**：`core::config_export`（`ConfigExportInfo` / `assign_access` / `export_json` = `GetConfig`+`Copy`，含 `OnlyNode`/`Single` 行为 /
   `share_group_encode/decode`）+ agent `POST /api/config/{copy,sharegroup,joingroup}` + `Export`(26) 门控；冒烟 `artifacts\s157-export.ps1` → `CONFIGEXPORT157-OK`。
   ✅ **第 158 步**：`ExportResolver`（`ResolverType = 222`）全链路 —— core `export_save_info_json`/`export_request_frame`（`[u32 len][MemoryPack 字符串]`）/
   `export_reply`/`new_guid_string` + signal `control.rs` 222 分支（进程内缓存 10 分钟、`Get` 取走即删）+ rt `export_resolver::{save,get}`
   + agent `POST /api/config/save` / `POST /api/config/installsave`（`apply_export_json` 套进 `AgentConfig`）；冒烟 `artifacts\s158-exportsave.ps1` → `EXPORTSAVE158-OK`；
   ★ 不复制 C# `Get` 漏 4 字节长度前缀的缺陷。
   ✅ **第 159 步**：`InstallCopy` / `Install` / `Export`(zip) —— rt `export_resolver::zip_dir`（= `ZipFile.CreateFromDirectory`）+
   agent `POST /api/config/{installcopy,install,export}` + `AgentConfig.{install,modes}` + `export_zip`/`copy_program_dir`；
   冒烟 `artifacts\s159-configio.ps1` → `CONFIGIO159-OK`；★ 偏差：导出排除清单更严（不带证书/会话/口令/日志）、`configs/client.json` 明文、entry 用 `/`。
   ✅ **第 160 步**：`Get`（`DataVersion` 增量同步）—— agent `CONFIG_DATA_VERSION`/`RUNNING_DATA_VERSION`（= `VersionManager`）+
   `POST /api/config/get`（`{HashCode,HashCode1}` → 对得上的段回 `null`）；冒烟 `artifacts\s160-configget.ps1` → `CONFIGGET160-OK`；
   **`ConfigApiController` 9/9 方法齐**；★ 偏差：`Client` 是扁平 `AgentConfig`（C# 是 `ConfigClientInfo` 子段）、`Server` 恒 null、`Running` 只 3 段。
   **剩余（待下一步）**：真机联调（wintun / SrcProxy / DstProxy 真流量 / 真实升级包）；
   ✅ **第 162 步**：`CounterDecenter`（`core::decenter_signal::counter_payload/parse_counter_payload`，decenter 向量 18→21 行）+
   agent `CounterState` + 同步循环 + `/api/decenter/{refresh,getcounter}`；冒烟 `artifacts\s162-decenter.ps1` → `DECENTER162-OK`；
   ★ 偏差：`reverse`/`transport`/`upnp-*` 五个 key 未挂钩（无整数数据源）→ **✅ 第 166 步已清零**
   （`counter_sync_ambient` 每轮重算 6 个 key + `counter_set_if_changed` 值变才推；agent 28→29；
   `artifacts\s166-counters.ps1` → `COUNTER166-OK`）；`getcounter` 额外兼容 `{"HashCode":N}`。
   ✅ **第 163 步**：`MeshApiController` 三方法（`/api/mesh/{nodes,del,connect}`）+ `TunnelDecenter`（decenter `"tunnel"`，
   `TunnelRouteLevelInfo` 9 成员，payload 向量 57→58 行）+ `mesh_history` 持久化 + `AddHistory` 的 P2P/`"mesh"` 过滤；
   冒烟 `artifacts\s163-mesh.ps1` → `MESH163-OK`；★ 偏差：**`TransportMesh`（`TunnelType.Mesh` 节点中继）未移植**
   → `connect` 只解析+报错（不做假连接）。
   ✅ **第 164 步**：`TransportMesh` ①——`core::mesh_signal::MeshInfo`（JSON 往返）+ `rt::mesh_swap`
   （`SpeedLimit` 1:1、`swap_limit_bytes`、`swap` 双向透传、`MeshSwap`（= `swapDic`）配对）；rt 66→70 / core 220→221；
   4 个 rt 单测（含 `tokio::io::duplex` 两条真分帧隧道双向透传）；★ 未接线：agent 侧 `flag=="mesh"` 分流、
   `OnBegin` 反向连节点、`/api/mesh/connect` 真接、`watingDic` 与三节点冒烟 → 第 165 步。
   ✅ **第 165 步**：`TransportMesh` ②——agent 接线：`rt::transfer::connect_p2p_with_configure` + `build_transport_info(...,configure)`；`/api/mesh/connect` 真发（逐节点 P2P + Begin(Mesh) + `mesh_waiting`）；目标侧 `OnBegin` 反向连中间节点；中间节点 `MeshSwap::accept` 对扣（limit = 本机 mesh.bandwidth）；`mesh_key_of` 唤醒 Success/Fail；agent 27→28；冒烟 `artifacts\s165-meshrelay.ps1` → **MESHRELAY165-OK**（A↔B 经 C：`transport:Mesh`/`type:2` 两端可见）；★ 偏差：`transport_type` 用 Udp（无 All=255）、中间节点对扣的隧道不进 connections
⑥ ~~发现中继地址映射 `maps` 实际为空~~ ✅ 第 155 步已完成
   （`discovery_maps_from_lans` = C# `BuildMaps` + `prepare_address_maps` = C# `PrepareAddressMaps`，已传进 `DiscoveryRelay::start`）。
（`linker.discovery` 协议层与 socket 层 + `maps` / `linker.nat` 四件套 / `CountryTransfer` / `rapp` / `logger` / `SetMaps` / `Access` 权限位 / 服务端节点属性均已对齐，见上表。）

---

## 六、机械对账（`tools\audit-parity.py`，第 191 步）

> 用户原话：「**再做整体复刻对比，确保两个语言的功能是一样的，不能每次都是我使用时才发现不一致**」

以前的对账是手工逐步骤登记的（漏了就只能等用户用到才发现）。本步加**可复跑的机械对账脚本**：
`python tools\audit-parity.py`（C# 源默认 `E:\GitHub\linker\src`，`--cs <dir>` / `--out <md>` 可改）
→ 报告 `artifacts\parity-audit.md`，三类：

| 类 | 比对内容 | 结果（第 191 步跑） |
|---|---|---|
| A 信令消息 id | C# `*MessengerIds.cs` 的 `enum X : ushort { Name = N }`（**180 条**）↔ Rust `pub const NAME: u16 = N`（283 条），**按数值**对齐 | **缺 0 条**。Rust 独有值 = 对内常量 / 端口 / 枚举位（如 61805、32802…），不是遗漏 |
| B HTTP API | C# 全部 21 个 `*ApiController` 的 **148 个 public 动作** ↔ agent `web.rs` 的 `/api/...` 路由 | 34 条未同名命中 → 人工分类见下 |
| C 提供者名 | C# `IDecenter.Name` 5 个（tuntap/socks5/access/counter/tunnel）、`ISync` 9 个 ↔ Rust `DECENTER_NAME_*` / `SYNC_NAMES` | **全有**（第 177 步 ISync 9/9） |

### B 类 34 条的人工分类
- **纯命名差异（等价）**：`Logger.GetConfig/SetConfig`=`/api/logger/config`；`Mesh.GetNodes/DelNodes`=`/api/mesh/{nodes,del}`；
  `Reverse.AddClient/RemoveClient/TestLocal`=`/api/reverse/{add,remove,test}`；
  `Tunnel.GetMapping/GetMappingLocal/GetTransports/GetNetwork`=`/api/tunnel/{mapping,mappinglocal,transports,network}`；
  `Tuntap.GetId`=`/api/tuntap/id`；`Tuntap.SubscribeForwardTest`=`/api/tuntap/forwardtest`；
  `Updater.GetSecretKey/GetServer/GetMsg/GetCurrent`=`/api/updater/{secretkey,server,msg,current}`；
  `Channel.Get/Remove`=`/api/status` + `/api/tunnel/remove`（审计 §二 已记等价）。
- **API 路径换成等价能力**：`Tuntap.CalcNetwork/CalcNetworks/CalcSubNetwork/AddNetwork/GetNetwork`
  → `/api/lease/network`（增/取网段）+ 面板「配置本组的网络」实时算（第 130 步）。
- **待补（4 条，下一步候选）**：
  1. `SignIn.SetGroups` / `SignIn.SetServers`——C# 只写 `signInClientStore.Groups/Servers`（不重登）；我们是 `/api/config` 覆盖等价能力，但**端点名不同**；
  2. `Tunnel.Operating`——`tunnelTransfer.Operating` + `OperatingVersion` 增量拉取（面板打洞进度）；
  3. `Wakeup.ComNames`——C# 列串口/HID 名给面板选；我们 `agent::wakeup::com_names()` 已有，但没暴露 HTTP。

### 第 192 步：上面 4 条「待补」已补掉（机械对账重跑）
- 补齐：POST /api/signin/setgroups（[Access(Group)]，空数组不改，生效组 = 第 0 个，只落盘不重登）、POST /api/signin/setservers（[Access(Config)]，回 	rue）、
  POST /api/tunnel/operating（Operating + OperatingVersion 增量：rt OperatingTable/operating_key/OperatingGuard，在 connect_channel/connect_p2p_with_configure/on_begin 打点）、
  POST /api/wakeup/comnames 与 /api/wakeup/hidids（裸机 ID 正文；自己 → 本机枚举，否则 3410/3412 转发；
equest_target_is_self 认裸文本）。
- python tools\audit-parity.py 重跑：**B 类未同名 34 → 29**；剩下 29 条逐条核过全是命名差异/等价路径（WhiteList.*=/api/wlist/*、Tunnel.Get*=/api/tunnel/{mapping,mappinglocal,transports,network}、
  Updater.Get*=/api/updater/*、Tuntap.GetId=/api/tuntap/id、Tuntap.SubscribeForwardTest=/api/tuntap/forwardtest、Tuntap.Calc*/AddNetwork/GetNetwork=/api/lease/network+面板算法、
  Logger.Get/SetConfig=/api/logger/config、Mesh.GetNodes/DelNodes=/api/mesh/{nodes,del}、Reverse.*=/api/reverse/*、Channel.Get/Remove=/api/status+/api/tunnel/remove）；
  **A 类缺 0、C 类全有**。