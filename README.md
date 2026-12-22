# Pek.RLinker

复刻 [snltty/linker](https://github.com/snltty/linker)（C#）的 **P2P 打洞逻辑**，用于后续 P2P 打洞与
多地内部办公组网。设计上保证 **Rust 与 Zig 都能实现一模一样的逻辑**，并支持 **桌面 / App / 嵌入式 / 浏览器（Web 配置）** 多端。

> **铁律（用户 2026-12-22）**：所有功能必须与 C# 版（`G:\GitHub\linker`）**实现一模一样**（字段/线格式/算法/参数）；
> 做不到 1:1 先跟用户确认，禁止自创替代实现。现状差距见 `docs/C#一致性审计.md`（FEC / 信令 / 转发 mux / relay / tuntap 待改）。

> 当前状态：**Rust 端**为主体（打洞、转发、虚拟组网、KCP/FEC、Relay、端口映射）；
> **Zig 端已开始**（`zig/`）：已移植 `crypto` / `packet` / `mux` / `beacon` / `signaling`分帧 / `stun` / `nat` / `vnet`，
> 31 条对齐向量与 Rust 逐字节一致（`tools/align-core.ps1` → `ALIGN-OK`）；其余模块待移植（见 `zig/README.md`）。

## 架构分层（语言无关、多端复用）

| 层 | crate | 说明 |
|---|---|---|
| 纯逻辑层 | `crates/rlinker-core` | 无 I/O、无异步运行时。分帧、AES-GCM KDF、STUN 编解码、NAT 行为分类、Radar 端口预测、候选端点生成、信令 schema、信标编解码。**Zig 移植的对齐基线**。 |
| 运行时层 | `crates/rlinker-rt` | tokio + socket2。STUN 客户端、信标 WAN 端口探测、UDP/TCP 同时打开打洞、连接数据面、信令客户端、打洞编排；虚拟网卡设备（Linux `/dev/net/tun`、Windows wintun.dll、进程内 loopback）与地址/路由配置。 |
| 信令服务 | `crates/rlinker-signal` | 服务端：控制通道（登录/端点请求/信令转发）+ UDP/TCP 信标（回传公网端点，UDP 兼 STUN）。 |
| 无头客户端 | `crates/rlinker-agent` | 连接信令、打洞、建隧道（回显验证），并内嵌 **Web 配置面板 + JSON API**（令牌鉴权）。 |
| 桌面壳 | `src-tauri` | Tauri 2 桌面/App 壳（薄封装，指向 agent 的 Web 配置，独立于主工作区构建）。 |
| Zig 纯逻辑 | `zig/` | `rlinker-core` 的 Zig 实现（`zig build test` / `zig build vectors`，与 Rust 逐字节对比）。 |

> 协议/算法细节见 `docs/协议规范.md`；架构说明见 `docs/架构设计.md`；需求清单（原话→设计→状态）见 `docs/需求清单.md`。

## 已实现的核心打洞逻辑（与 linker 对齐）

- **信标 WAN 端口探测**：UDP/TCP 向信标服务发探测包，服务端回传其观测到的公网 `IP:端口`（字节异或编码，与 linker 一致）；失败回退 STUN。
- **STUN（RFC 5389/5780）**：Binding 编解码、NAT 映射/过滤行为发现、P2P 成功概率估算。
- **Radar 端口预测**：STUN 探针识别 NAT 端口分配模式（稳定/递增/递减/固定步长/聚集/随机），预测对端端口（步进/环形近邻/热点段/分布式候选）。
- **候选端点生成**：同网段内网 → 外网（UDP 预测/扫描，TCP +0/+1/+2）→ IPv6，含排除 CIDR / 无 v6 / 回环 / 本机 / Addrs 掩码过滤。
- **同时打开打洞**：UDP/TCP 并发连接对方候选端点，固定握手串，5 轮重试、每轮 500ms。
- **数据面**：`[len][flag][rsv][data]`（TCP）/ `[flag][rsv][data]`（UDP）分帧 + AES-128-GCM（key=SHA256(machineId)[..16]）+ 心跳。
- **端口映射（UPnP IGD / NAT-PMP，对齐 linker.upnp）**：`core::portmap` 纯逻辑（SSDP/SOAP/NAT-PMP 编解码）+ `rt::portmap`（组播发现 / 映射增删查 / 网关发现）；agent `/api/portmap`；详 `docs/协议规范.md §13`。
- **服务端 Relay 兜底（TcpRelay）**：复用信令控制 TCP 通道做中继承载（`[len:u32 LE][0x01][relay_id:u64 LE][data]`），P2P 失败时自动回退（`--relay`）或直接走中继（`--relay-only`）；线格式见 `docs/协议规范.md §6.1`。
- **KCP 可靠层（UDP 可选，对齐 linker.kcp）**：`core::kcp` 纯逻辑移植（ACK_RANGE 压缩、FastAck 快速重传、RTO、窗口探测、死链检测）；`configure["kcp"]="1"` 或 agent `--kcp` / `/api/config` 开启；参数 `conv=12138, mtu=1500, window=8192, nodelay=1, interval=10, resend=2, nc=1`。
- **块级 FEC（UDP 可选，抗丢包）**：`core::fec` GF(256) 柯西 RS 系统码（10 源 + 4 修复、符号容量 1420；帧头 Magic 0x52 / Version 10）；`configure["fec"]="10,4,1420"` 或 agent `--fec` / `/api/config` 开启，优先于 KCP；线格式见 `docs/协议规范.md §11`。
- **信令**：GetInfo/InfoReply、Begin、Success、Fail 经服务端转发；JSON 长度前缀分帧。
- **端口转发**：隧道上做流多路复用（`core::mux` + `rt::forward`），本地端口 → 对端 `host:port`。
- **SOCKS5 代理（点对网）**：本地 SOCKS5 → 隧道 → 对端出口（`rt::socks5`，`/api/socks5`）。
- **虚拟组网（L3 路由）**：虚拟 IP + 子网路由（最长前缀匹配）→ 隧道 IP 包（`core::vnet` + `MUX_IP_PACKET`）；OS TUN 设备适配（Linux `/dev/net/tun`、Windows `wintun.dll`）+ 地址/路由自动配置；点对网/网对网转发（TTL 递减、split horizon）；进程内 loopback 设备用于无特权验证。

## 快速开始（本地验证）

```powershell
# 1. 编译
cargo build --workspace --bins

# 2. 启动信令/信标服务端（控制端口 18080，信标 UDP/TCP 端口 18081）
target\debug\rlinker-signal.exe --host 127.0.0.1 --control-port 18080 --beacon-port 18081

# 3. 启动两个 agent（各自 Web 配置端口不同）
target\debug\rlinker-agent.exe --machine-id A --server 127.0.0.1 --control-port 18080 --beacon-port 18081 --web-port 18090 --token test
target\debug\rlinker-agent.exe --machine-id B --server 127.0.0.1 --control-port 18080 --beacon-port 18081 --web-port 18091 --token test
```

打开浏览器 `http://127.0.0.1:18090/`，输入令牌 `test`，在「连接到对端机 ID」填 `B`，发起打洞。
（Tauri 桌面壳 `src/index.html` 直接 iframe 嵌入同一 Web 配置页，浏览器 / 手机 / 桌面共用入口。）

无头/嵌入式也可用命令行直接起虚拟网卡：

```powershell
# 需要管理员（Windows，wintun.dll 放在程序目录或用 RLINKER_WINTUN_DLL 指定）或 root（Linux）
target\debug\rlinker-agent.exe --machine-id A --server 1.2.3.4 --web-port 18090 --token test `
  --vnet-ip 10.0.0.1/24 --vnet-name rlinker --vnet-route 10.0.1.0/24=B
# 可选：--vnet-kind loopback（进程内回环，无需权限）；--vnet-no-config（不自动配置地址/路由）
# 可选：--kcp（UDP 隧道启用 KCP 可靠层）；--fec（UDP 隧道启用块级 FEC，优先于 KCP）；--relay（P2P 失败回退服务端中继）；--relay-only（跳过 P2P 直走中继）
# 以上开关也可通过 Web /api/config 随时切换
```

## Web 配置 API

所有 `/api/*` 需带令牌（`X-Token: <token>`、`Authorization: Bearer <token>` 或 `?token=`）。
启动时若未传 `--token`，会随机生成令牌并打印到日志。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 配置面板（HTML） |
| GET | `/api/config` | 读取配置（机 ID / 信令地址 / 端口） |
| POST | `/api/config` | 修改配置（`server_host` / `control_port` / `beacon_port` / `kcp` / `fec` / `relay` / `relay_only`），写回 `rlinker-agent.config.json`（这些开关同时热更新打洞编排器） |
| GET | `/api/status` | 连接状态、当前隧道路由列表 |
| GET | `/api/info` | 本端公网端点信息（信标 + Radar 预测） |
| POST | `/api/connect` | `{"to":"对端机ID"}` 发起打洞，返回成功连接信息 |
| POST | `/api/forward` | `{"peer","local_port","target"}` 启用 TCP 端口转发 |
| POST | `/api/forward/udp` | `{"peer","local_port","target"}` 启用 UDP 端口转发 |
| GET | `/api/forwards` | 已启用的转发规则列表 |
| POST | `/api/forward/close` | `{"local_port"}` 关闭本地监听（端口转发 / SOCKS5） |
| POST | `/api/socks5` | `{"peer","local_port"}` 启用 SOCKS5 代理（经该对端出口，点对网） |
| GET | `/api/portmap` | 端口映射快照（默认网关、已发现的 UPnP/NAT-PMP 设备、网关映射、本端已添加映射） |
| POST | `/api/portmap` | `{"action":"discover"\|"add"\|"delete"\|"list", ...}`：发现（可带 `location` 手工指定 IGD 描述地址）/ 添加（`protocol`、`internal_port`、`external_port`、`lease`、`client_ip`）/ 删除（`external_port`）/ 枚举网关映射 |
| GET | `/api/vnet` | 读取虚拟组网状态（vip/prefix/peers/routes/device） |
| POST | `/api/vnet` | `{"vip":"10.0.0.1/24","peers":{vip:peer},"routes":[{"cidr":"10.0.1.0/24","peer":"B"}]}` 配置虚拟组网 |
| POST | `/api/vnet/device` | `{"kind":"os"\|"loopback","name":"rlinker","auto_config":true}` 启动虚拟网卡设备并接通桥接（可同时带 vip/peers/routes） |
| POST | `/api/vnet/device/close` | 关闭虚拟网卡设备与桥接 |
| POST | `/api/vnet/inject` | `{"dst","payload"}` 从虚拟网卡侧注入 IPv4 包（经隧道路由到对端） |
| GET | `/api/vnet/rx` | 已接收的对端 IP 包（`?clear=1` 清空） |
| POST | `/api/vnet/dev/os-inject` | loopback 设备专用：`{"dst","payload"\|"payload_hex","protocol":1}` 模拟 OS 发包含经桥接 |
| GET | `/api/vnet/dev/out` | loopback 设备专用：取走桥接写给「OS 侧」的包（含 ttl） |

## 工具链与约定

- 依赖镜像：`.cargo/config.toml` 已配置 `rsproxy-sparse`。
- 构建分档：日常 `cargo check`；交付 `cargo build --profile fast`；发布 `--release`。
- 单元测试（纯逻辑层）：`cargo test -p rlinker-core`（分帧/AES/STUN/NAT/Radar/信标/候选/信令/mux/vnet/kcp/fec/portmap，共 56 个）；运行时：`cargo test -p rlinker-rt`（5 个，含 mock IGD / mock NAT-PMP 网关）。
- 端到端冒烟：`tools\smoke.ps1`（打洞）、`tools\smoke-forward.ps1`（TCP 转发）、`tools\smoke-forward-udp.ps1`（UDP 转发）、`tools\smoke-socks5.ps1`（SOCKS5）、`tools\smoke-kcp.ps1`（KCP 隧道转发，小包+100KB 回显）、`tools\smoke-fec.ps1`（FEC 隧道转发，小包+100KB 回显）、`tools\smoke-relay.ps1`（服务端中继 TcpRelay，小包+100KB 回显）、`tools\smoke-portmap.ps1`（mock IGD 的 UPnP 发现/增/查/删）、`tools\smoke-vnet.ps1`（L3 注入）、`tools\smoke-vnet-device.ps1`（loopback 设备：直连 VIP / 点对网 / 网对网转发）、`tools\smoke-vnet-tun.ps1`（Windows wintun 创建设备+配地址+删除）、`tools\smoke-vnet-os.ps1`（真实 wintun + ping 端到端，需管理员与 `RLINKER_WINTUN_DLL`）。
- 一键回归：`tools\regression.ps1`（core ≥ 56、rt ≥ 5、workspace check、Zig 对齐校验）。
- Zig 端：`cd zig; zig build test`（单测）、`zig build vectors`（对齐向量）；`tools\align-core.ps1` 把 Rust 与 Zig 向量逐行对比（`ALIGN-OK`）。
- C# 端（FEC）：`tools\cs-fec-vectors` 直接编译 `G:\GitHub\linker\src\linker.fec\**\*.cs` 输出黄金向量，`tools\align-cs-fec.ps1` 与 Rust `examples/fec_linker_vectors.rs` 逐行对比（`CS-FEC-ALIGN-OK`）。
- 跨平台：平台相关代码集中在两处（`rt::net::ignore_udp_connreset`、`rt::tun` 的 Linux /dev/net/tun 与 Windows wintun；其它平台创建 os 设备返回「不支持」）；已交叉校验 `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-musl`；出包用 `cargo zigbuild`。
- Windows 虚拟网卡需要 `wintun.dll`（放到 agent 同目录、系统 PATH，或设 `RLINKER_WINTUN_DLL=<路径>`）与管理员权限；Linux 需要 root/CAP_NET_ADMIN。`wintun.dll` 不随仓库分发（仅为运行期依赖）。

## 后续路线（未含于本次）

- **跨语言/跨平台互通**：Rust ↔ Zig、桌面/App/嵌入式/Web 各端**直接互通** —— `docs/协议规范.md` 为唯一对齐基线，线格式不得任一语言私改。
- 端口映射接入打洞候选 / linker 的 `UdpPortMap`/`TcpPortMap` 传输、Mesh 中继、IPv6 直连优化。
- Tauri 正式封装（多端打包）、Zig 端继续移植剩余 core 模块（`model`/`stun`/`candidates`/`radar`/`vnet`/`kcp`/`fec`/`portmap`）与 rt/agent。
- 虚拟网卡进阶（按 linker 对齐）：多网段/组网密钥、租约与发现（DHCP/广播回环）、IPv6/双栈、MTU/MSS 自动调整。
