//! 隧道内多路复用帧（对齐 Rust `rlinker-core::mux`）。
//!
//! 帧格式：`[stream_id:u16 LE][kind:u8][payload...]`
//! `kind`：`0=OPEN`（TCP，payload = `"host:port"`）、`1=DATA`、`2=CLOSE`、
//! `3=UDP_OPEN`、`4=IP_PACKET`（stream_id 固定 0，payload = 完整 IP 包）。

const std = @import("std");

pub const MUX_OPEN: u8 = 0;
pub const MUX_DATA: u8 = 1;
pub const MUX_CLOSE: u8 = 2;
pub const MUX_UDP_OPEN: u8 = 3;
pub const MUX_IP_PACKET: u8 = 4;

pub const MuxFrame = struct {
    stream_id: u16,
    kind: u8,
    payload: []const u8,
};

/// 编码一个 mux 帧。
pub fn encodeMux(alloc: std.mem.Allocator, stream_id: u16, kind: u8, payload: []const u8) ![]u8 {
    const out = try alloc.alloc(u8, 3 + payload.len);
    out[0] = @truncate(stream_id);
    out[1] = @truncate(stream_id >> 8);
    out[2] = kind;
    @memcpy(out[3..], payload);
    return out;
}

/// 解码一个 mux 帧（payload 指向 buf 内部，不拷贝）。
pub fn decodeMux(buf: []const u8) ?MuxFrame {
    if (buf.len < 3) return null;
    const stream_id: u16 = @as(u16, buf[0]) | (@as(u16, buf[1]) << 8);
    return .{ .stream_id = stream_id, .kind = buf[2], .payload = buf[3..] };
}

const testing = std.testing;

test "mux: open roundtrip" {
    const a = testing.allocator;
    const f = try encodeMux(a, 7, MUX_OPEN, "127.0.0.1:19000");
    defer a.free(f);
    try testing.expectEqualSlices(u8, &[_]u8{ 7, 0, MUX_OPEN }, f[0..3]);
    const d = decodeMux(f).?;
    try testing.expectEqual(@as(u16, 7), d.stream_id);
    try testing.expectEqual(MUX_OPEN, d.kind);
    try testing.expectEqualStrings("127.0.0.1:19000", d.payload);
}

test "mux: data / close / too short" {
    const a = testing.allocator;
    const d = try encodeMux(a, 1, MUX_DATA, "hello");
    defer a.free(d);
    const f = decodeMux(d).?;
    try testing.expectEqual(MUX_DATA, f.kind);
    try testing.expectEqualStrings("hello", f.payload);
    const c = try encodeMux(a, 1, MUX_CLOSE, "");
    defer a.free(c);
    const g = decodeMux(c).?;
    try testing.expectEqual(MUX_CLOSE, g.kind);
    try testing.expectEqual(@as(usize, 0), g.payload.len);
    try testing.expect(decodeMux(&[_]u8{ 1, 2 }) == null);
}
