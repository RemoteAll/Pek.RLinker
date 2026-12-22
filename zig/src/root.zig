//! rlinker-core（Zig 实现）：Pek.RLinker 纯逻辑层，对齐 Rust `crates/rlinker-core`。
//!
//! 本 crate 不含 I/O / 定时器 / 平台 API，只做字节编解码、KDF、纯算法与判定。
//! 与 Rust 端用同一组向量逐字节对齐（`zig build vectors` vs `cargo run -p rlinker-core --example vectors`）。

pub const crypto = @import("crypto.zig");
pub const packet = @import("packet.zig");
pub const mux = @import("mux.zig");
pub const beacon = @import("beacon.zig");
pub const signaling = @import("signaling.zig");
pub const stun = @import("stun.zig");
pub const nat = @import("nat.zig");
pub const vnet = @import("vnet.zig");
pub const vectors = @import("vectors.zig");

test {
    _ = @import("crypto.zig");
    _ = @import("packet.zig");
    _ = @import("mux.zig");
    _ = @import("beacon.zig");
    _ = @import("signaling.zig");
    _ = @import("stun.zig");
    _ = @import("nat.zig");
    _ = @import("vnet.zig");
}
