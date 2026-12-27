//! rlinker-core：Pek.RLinker 的纯逻辑层（语言无关）。
//!
//! 本 crate 不含异步运行时、不含 syscall / 定时器 / 平台 API，只做：
//! 字节编解码、加解密 KDF、纯算法与决策。Rust 与 Zig 两端都以 `docs/协议规范.md`
//! 与本 crate 的单元测试向量为对齐基线，保证打洞逻辑「一模一样」。
//!
//! 分层：
//! - `rlinker-core`（本 crate）：纯逻辑
//! - `rlinker-rt`：运行时 / I/O 层（tokio + socket2）
//! - 壳：`src-tauri`（桌面/App）、`rlinker-agent`（嵌入式/无头 + Web 配置）

pub mod beacon;
pub mod access_signal;
pub mod action_signal;
pub mod candidates;
pub mod cidr;
// 配置导出 / 组共享（C# `ConfigApiController` 纯逻辑，第 157 步）
pub mod config_export;
// 国家过滤（C# `linker.messenger.listen\CountryTransfer.cs` + `GeoRegistryInfo`，第 147 步）
pub mod country;
pub mod crypto;
pub mod decenter_signal;
pub mod discovery;
pub mod fec_linker;
pub mod firewall;
pub mod forward;
pub mod flow_signal;
pub mod flow_stats;
pub mod forward_signal;
pub mod firewall_signal;
pub mod kcp;
pub mod memorypack;
pub mod messenger;
pub mod mesh_signal;
pub mod logger_ring;
pub mod model;
pub mod mux;
pub mod nat;
pub mod packet;
pub mod net_info;
pub mod portmap;
pub mod plan_signal;
pub mod radar;
pub mod rapp;
pub mod relay_signal;
pub mod reverse_signal;
pub mod signin_signal;
pub mod socks5;
pub mod socks5_signal;
pub mod stun;
pub mod sync_signal;
pub mod tunnel_signal;
pub mod updater_signal;
pub mod tuntap;
pub mod tuntap_cidr;
pub mod tuntap_lease;
pub mod tuntap_signal;
pub mod tuntap_vlsm;
pub mod vnet;
pub mod white_list;
pub mod wakeup_signal;
