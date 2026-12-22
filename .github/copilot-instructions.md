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
| 打洞逻辑来源 | 以 `G:\GitHub\linker`（C#）为准；改动前先对照原实现 |
| 分帧/加密 | TunnelPacket 分帧；AES-128-GCM（key=SHA256(machineId)[..16]、nonce=TickCount64\|\|TickCount） |
| 信令 | JSON 长度前缀帧（自有端到端；Zig 易实现） |
| Web 配置 | `rlinker-agent` 内嵌 HTTP 配置面 + `/api/*` 令牌鉴权；前端禁止原生 `alert/confirm/prompt` |
| 依赖镜像 | `.cargo/config.toml` 已配 rsproxy-sparse |

## 常用命令

```powershell
cargo test -p rlinker-core           # 纯逻辑单测（26 个）
cargo check --workspace              # 工作区编译
cargo build --workspace --bins       # 出信令服务端 / agent 二进制
.\tools\regression.ps1               # 一键回归（tests + check，退出码 0/1）
.\tools\smoke.ps1                    # 端到端打洞冒烟（起服务端 + 两 agent）
```

## 每轮收尾（务必）

① 决策/审计文档新增一节（**含用户原话**）— `docs/决策记录.md`；
② 运行 `tools/continuity/sync-memory.ps1` 同步记忆；
③ 跑回归验证并如实汇报；
④ **提交并推送**（中文提交信息必须用 `git commit -F <UTF-8 无 BOM 文件>`，不能用 `-m`；推送失败要如实说明原因，比如远端仓库不存在）。
