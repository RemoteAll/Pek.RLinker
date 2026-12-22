# Pek.RLinker

复刻 [snltty/linker](https://github.com/snltty/linker)（C#）的 **P2P 打洞逻辑**，用于后续 P2P 打洞与
多地内部办公组网。设计上保证 **Rust 与 Zig 都能实现一模一样的逻辑**，并支持 **桌面 / App / 嵌入式 / 浏览器（Web 配置）** 多端。

## 架构分层（语言无关、多端复用）

| 层 | crate | 说明 |
|---|---|---|
| 纯逻辑层 | `crates/rlinker-core` | 无 I/O、无异步运行时。分帧、AES-GCM KDF、STUN 编解码、NAT 行为分类、Radar 端口预测、候选端点生成、信令 schema、信标编解码。**Zig 移植的对齐基线**。 |
| 运行时层 | `crates/rlinker-rt` | tokio + socket2。STUN 客户端、信标 WAN 端口探测、UDP/TCP 同时打开打洞、连接数据面、信令客户端、打洞编排。 |
| 信令服务 | `crates/rlinker-signal` | 服务端：控制通道（登录/端点请求/信令转发）+ UDP/TCP 信标（回传公网端点，UDP 兼 STUN）。 |
| 无头客户端 | `crates/rlinker-agent` | 连接信令、打洞、建隧道（回显验证），并内嵌 **Web 配置面板 + JSON API**（令牌鉴权）。 |
| 桌面壳 | `src-tauri` | Tauri 2 桌面/App 壳（薄封装，指向 agent 的 Web 配置，独立于主工作区构建）。 |

> 协议/算法细节见 `docs/协议规范.md`；架构说明见 `docs/架构设计.md`；需求清单（原话→设计→状态）见 `docs/需求清单.md`。

## 已实现的核心打洞逻辑（与 linker 对齐）

- **信标 WAN 端口探测**：UDP/TCP 向信标服务发探测包，服务端回传其观测到的公网 `IP:端口`（字节异或编码，与 linker 一致）；失败回退 STUN。
- **STUN（RFC 5389/5780）**：Binding 编解码、NAT 映射/过滤行为发现、P2P 成功概率估算。
- **Radar 端口预测**：STUN 探针识别 NAT 端口分配模式（稳定/递增/递减/固定步长/聚集/随机），预测对端端口（步进/环形近邻/热点段/分布式候选）。
- **候选端点生成**：同网段内网 → 外网（UDP 预测/扫描，TCP +0/+1/+2）→ IPv6，含排除 CIDR / 无 v6 / 回环 / 本机 / Addrs 掩码过滤。
- **同时打开打洞**：UDP/TCP 并发连接对方候选端点，固定握手串，5 轮重试、每轮 500ms。
- **数据面**：`[len][flag][rsv][data]`（TCP）/ `[flag][rsv][data]`（UDP）分帧 + AES-128-GCM（key=SHA256(machineId)[..16]）+ 心跳。
- **信令**：GetInfo/InfoReply、Begin、Success、Fail 经服务端转发；JSON 长度前缀分帧。
- **端口转发**：隧道上做流多路复用（`core::mux` + `rt::forward`），本地端口 → 对端 `host:port`。
- **SOCKS5 代理（点对网）**：本地 SOCKS5 → 隧道 → 对端出口（`rt::socks5`，`/api/socks5`）。
- **虚拟组网（L3 路由）**：虚拟 IP 路由 + 隧道 IP 包（`core::vnet` + `MUX_IP_PACKET`）；OS TUN 设备适配待接。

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

## Web 配置 API

所有 `/api/*` 需带令牌（`X-Token: <token>`、`Authorization: Bearer <token>` 或 `?token=`）。
启动时若未传 `--token`，会随机生成令牌并打印到日志。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 配置面板（HTML） |
| GET | `/api/config` | 读取配置（机 ID / 信令地址 / 端口） |
| POST | `/api/config` | 修改配置（`server_host` / `control_port` / `beacon_port`），写回 `rlinker-agent.config.json` |
| GET | `/api/status` | 连接状态、当前隧道路由列表 |
| GET | `/api/info` | 本端公网端点信息（信标 + Radar 预测） |
| POST | `/api/connect` | `{"to":"对端机ID"}` 发起打洞，返回成功连接信息 |
| POST | `/api/forward` | `{"peer","local_port","target"}` 启用 TCP 端口转发 |
| POST | `/api/forward/udp` | `{"peer","local_port","target"}` 启用 UDP 端口转发 |
| GET | `/api/forwards` | 已启用的转发规则列表 |
| POST | `/api/forward/close` | `{"local_port"}` 关闭本地监听（端口转发 / SOCKS5） |
| POST | `/api/socks5` | `{"peer","local_port"}` 启用 SOCKS5 代理（经该对端出口，点对网） |
| POST | `/api/vnet` | `{"vip","peers":{vip:peer}}` 配置本端虚拟 IP 与对端虚拟 IP 路由 |
| POST | `/api/vnet/inject` | `{"dst","payload"}` 从虚拟网卡侧注入 IPv4 包（经隧道路由到对端） |
| GET | `/api/vnet/rx` | 已接收的对端 IP 包（`?clear=1` 清空） |

## 工具链与约定

- 依赖镜像：`.cargo/config.toml` 已配置 `rsproxy-sparse`。
- 构建分档：日常 `cargo check`；交付 `cargo build --profile fast`；发布 `--release`。
- 单元测试（纯逻辑层）：`cargo test -p rlinker-core`（分帧/AES/STUN/NAT/Radar/信标/候选/信令/mux，共 29 个）。
- 端到端冒烟：`tools\smoke.ps1`（打洞）、`tools\smoke-forward.ps1`（TCP 转发）、`tools\smoke-forward-udp.ps1`（UDP 转发）、`tools\smoke-socks5.ps1`（SOCKS5）、`tools\smoke-vnet.ps1`（虚拟网卡 L3 路由）。
- 跨平台：仅 1 处平台相关代码（`net.rs::ignore_udp_connreset`，按 `cfg` 隔离）；已交叉校验 `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-musl`；出包用 `cargo zigbuild`。

## 后续路线（未含于本次）

- 接 OS TUN 设备适配（Linux /dev/net/tun、Windows wintun）+ 点对网 / 网对网路由（L3 路由与隧道 IP 包已完成）。
- KCP / FEC 数据面增强（linker 在 UDP 隧道中的可靠性/抗丢包增强）。
- UPnP/NAT-PMP 端口映射、Mesh 中继、服务端 Relay 兜底、IPv6 直连优化。
- Tauri 正式封装（多端打包）、Zig 端按 `docs/协议规范.md` 实现并跑同一测试向量。
