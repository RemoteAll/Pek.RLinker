//! 隧道数据包分帧（对齐 Rust `rlinker-core::packet` / linker `TunnelPacket`）。
//!
//! 载荷标志 `Flag`：DATA=0 / PING=1 / PONG=2 / FIN=4；`Rsv` 保留置 0。
//! - UDP 线格式（单报文）：`[Flag:1][Rsv:1][Data:N]`（无长度前缀）
//! - TCP 线格式（粘包）：`[Len:u16 LE][Flag:1][Rsv:1][Data:N]`，`Len = N + 2`

const std = @import("std");

pub const PACKET_LENGTH_SIZE: usize = 2;
pub const PACKET_FLAG_SIZE: usize = 2;
pub const PACKET_HEADER_SIZE: usize = PACKET_LENGTH_SIZE + PACKET_FLAG_SIZE; // 4

pub const FLAG_DATA: u8 = 0;
pub const FLAG_PING: u8 = 1;
pub const FLAG_PONG: u8 = 2;
pub const FLAG_FIN: u8 = 4;

/// 构造长度前缀帧（TCP 线格式，LE）：`[len:u16 LE][flag][rsv][data]`。
pub fn encodeFrame(alloc: std.mem.Allocator, flag: u8, rsv: u8, data: []const u8) ![]u8 {
    const len: u16 = @intCast(data.len + PACKET_FLAG_SIZE);
    const out = try alloc.alloc(u8, PACKET_HEADER_SIZE + data.len);
    out[0] = @truncate(len);
    out[1] = @truncate(len >> 8);
    out[2] = flag;
    out[3] = rsv;
    @memcpy(out[PACKET_HEADER_SIZE..], data);
    return out;
}

/// 构造 UDP 线格式（无长度前缀）：`[flag][rsv][data]`。
pub fn encodeDatagram(alloc: std.mem.Allocator, flag: u8, rsv: u8, data: []const u8) ![]u8 {
    const out = try alloc.alloc(u8, PACKET_FLAG_SIZE + data.len);
    out[0] = flag;
    out[1] = rsv;
    @memcpy(out[2..], data);
    return out;
}

pub const Datagram = struct {
    flag: u8,
    rsv: u8,
    data: []const u8,
};

/// 解析 UDP 单报文。
pub fn decodeDatagram(buf: []const u8) ?Datagram {
    if (buf.len < PACKET_FLAG_SIZE) return null;
    return .{ .flag = buf[0], .rsv = buf[1], .data = buf[2..] };
}

/// 读取帧长度（TCP 线格式头里的 `Len`，LE）。
pub fn readLength(buf: []const u8) ?usize {
    if (buf.len < PACKET_LENGTH_SIZE) return null;
    return @as(usize, buf[0]) | (@as(usize, buf[1]) << 8);
}

pub const Frame = struct {
    flag: u8,
    rsv: u8,
    data: []const u8,
    used: usize,
};

/// 解一帧 TCP 线格式，不足一帧（或长度非法）返回 null。
pub fn decodeFrame(buf: []const u8) ?Frame {
    const len = readLength(buf) orelse return null;
    if (len < PACKET_FLAG_SIZE) return null;
    const total = PACKET_LENGTH_SIZE + len;
    if (buf.len < total) return null;
    return .{
        .flag = buf[2],
        .rsv = buf[3],
        .data = buf[PACKET_HEADER_SIZE..total],
        .used = total,
    };
}

const testing = std.testing;

test "packet: frame roundtrip" {
    const a = testing.allocator;
    const f = try encodeFrame(a, FLAG_DATA, 0, "hello");
    defer a.free(f);
    try testing.expectEqualSlices(u8, &[_]u8{ 7, 0 }, f[0..2]); // len = 5 + 2
    const d = decodeFrame(f).?;
    try testing.expectEqual(FLAG_DATA, d.flag);
    try testing.expectEqual(@as(u8, 0), d.rsv);
    try testing.expectEqualStrings("hello", d.data);
    try testing.expectEqual(f.len, d.used);
    // 不足一帧
    try testing.expect(decodeFrame(f[0 .. f.len - 1]) == null);
    try testing.expect(decodeFrame(&[_]u8{ 1 }) == null);
}

test "packet: datagram roundtrip" {
    const a = testing.allocator;
    const d = try encodeDatagram(a, FLAG_PING, 0, "abc");
    defer a.free(d);
    const p = decodeDatagram(d).?;
    try testing.expectEqual(FLAG_PING, p.flag);
    try testing.expectEqual(@as(u8, 0), p.rsv);
    try testing.expectEqualStrings("abc", p.data);
    try testing.expect(decodeDatagram(&[_]u8{1}) == null);
}
