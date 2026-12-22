# rlinker-core（Zig 实现）

对齐 Rust 侧 `crates/rlinker-core` 的纯逻辑层（无 I/O、无异步运行时），
与 Rust 端用**同一组向量逐字节对比**：`tools/align-core.ps1`。

```powershell
cd zig
zig build test        # Zig 端单元测试（与 Rust 同一组向量）
zig build vectors     # 打印对齐向量（key=hex 行）
cd ..
powershell -NoProfile -ExecutionPolicy Bypass -File tools\align-core.ps1   # Rust <-> Zig 向量逐行对比 -> ALIGN-OK
```

## 已移植（第一批，2026-12-22）

| 模块 | 对应 Rust | 说明 |
|---|---|---|
| `src/crypto.zig` | `crypto.rs` | `deriveKey`（SHA256 前 16 字节）+ AES-128-GCM `[nonce:12][ct][tag:16]` |
| `src/packet.zig` | `packet.rs` | TunnelPacket 分帧：TCP `[len:u16 LE][flag][rsv][data]` / UDP `[flag][rsv][data]` |
| `src/mux.zig` | `mux.rs` | `[stream_id:u16 LE][kind:u8][payload]`（OPEN/DATA/CLOSE/UDP_OPEN/IP_PACKET） |
| `src/beacon.zig` | `beacon.rs` | 信标请求/响应（`[family][ip][port LE]` 逐字节 `^0xFF` + 16 字节尾部） |
| `src/signaling.zig` | `signaling.rs`（分帧部分） | 控制通道 `[len:u32 LE][body]`、中继数据帧 `[len][0x01][relay_id:u64 LE][data]`；HelloOk / Hello / RelayReady 的 JSON 字节 |
| `src/stun.zig` | `stun/message.rs` | STUN 编解码（RFC 5389/5780）：Binding 请求、成功/错误响应、XOR-MAPPED/MAPPED/OTHER/ORIGIN/ALTERNATE、`tryReadMappedEndpoint` |
| `src/nat.zig` | `stun/nat.rs` | NAT 映射/过滤行为与 P2P 成功概率估算（同一张分数表） |
| `src/vnet.zig` | `vnet.rs` | IPv4 包构造/解析/校验和、TTL 递减、前缀匹配与最长前缀路由 |
| `src/vectors.zig` | `examples/vectors.rs` | 31 条固定向量（`crypto / packet / mux / beacon / signaling / stun / nat / vnet`，hex + 文本） |

对齐证据（`tools/align-core.ps1`）：

```
rust: exit=0 lines=31
zig : exit=0 testExit=0 lines=31
VECTORS IDENTICAL (31 lines)
ALIGN-OK
```

## 尚未移植（下一步）

`model` / `candidates` / `radar` / `kcp` / `fec` / `portmap`，
以及完整的信令 JSON 消息结构（当前只覆盖分帧与 3 条消息的字节输出）、
`rlinker-rt` 等价层（socket / 定时器 / 设备）与 Zig 版 agent / 信令服务端。

## 约定

- 纯逻辑层不得引入 I/O / 平台 API（与 Rust 侧 `rlinker-core` 一样，方便互相移植）。
- 向量顺序与键名必须与 `crates/rlinker-core/examples/vectors.rs` 完全一致；新增向量两边同时加。
- 本机 Zig 版本：0.17.1（`build.zig` 使用 `std.Io` 新 API，如 `std.Io.File.stdout().writer(io, &buf)`）。
