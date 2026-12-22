//! 信标协议（WAN 端口探测，对齐 Rust `rlinker-core::beacon` / linker `TunnelWanPortProtocolLinker`）。
//!
//! 客户端向信标服务发探测包，服务端把它**观测到的源地址**编码回传。
//! 编解码字节精确对齐 linker（family 值用 `AddressFamily` 数值：IPv4=2、IPv6=23）。

const std = @import("std");

/// System.Net.Sockets.AddressFamily.InterNetwork
const FAMILY_INTERNET: u8 = 2;
/// System.Net.Sockets.AddressFamily.InterNetworkV6
const FAMILY_INTERNET_V6: u8 = 23;

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

pub const Endpoint = struct {
    ip: IpAddr,
    port: u16,
};

/// 客户端请求：`[0x00][attempt:u8][填充 0x5A...]`。
pub fn buildRequest(alloc: std.mem.Allocator, attempt: u8, filler_len: usize) ![]u8 {
    const out = try alloc.alloc(u8, 2 + filler_len);
    out[0] = 0;
    out[1] = attempt;
    @memset(out[2..], 0x5A);
    return out;
}

/// 服务端响应：`[family][ip][port LE]` 逐字节 `^0xFF`，再追加 16 字节 `0x3C` 随机尾部（客户端忽略）。
pub fn encodeResponse(alloc: std.mem.Allocator, ep: Endpoint) ![]u8 {
    var head: [19]u8 = undefined; // family(1) + ip(16) + port(2) 的最长情况
    var n: usize = 0;
    switch (ep.ip) {
        .v4 => |oct| {
            head[0] = FAMILY_INTERNET;
            @memcpy(head[1..5], &oct);
            n = 5;
        },
        .v6 => |oct| {
            // IPv4-mapped（::ffff:a.b.c.d）按 IPv4 编码
            if (isV4Mapped(oct)) {
                head[0] = FAMILY_INTERNET;
                @memcpy(head[1..5], oct[12..16]);
                n = 5;
            } else {
                head[0] = FAMILY_INTERNET_V6;
                @memcpy(head[1..17], &oct);
                n = 17;
            }
        },
    }
    head[n] = @truncate(ep.port);
    head[n + 1] = @truncate(ep.port >> 8);
    n += 2;
    for (head[0..n]) |*b| b.* ^= 0xFF;

    const out = try alloc.alloc(u8, n + 16);
    @memcpy(out[0..n], head[0..n]);
    @memset(out[n..], 0x3C);
    return out;
}

fn isV4Mapped(oct: [16]u8) bool {
    const prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    return std.mem.eql(u8, oct[0..12], &prefix);
}

/// 客户端解析服务端响应（对整包逐字节 `^0xFF`）。
pub fn decodeResponse(buf: []const u8) ?Endpoint {
    if (buf.len < 3) return null;
    const family = buf[0] ^ 0xFF;
    const iplen: usize = switch (family) {
        FAMILY_INTERNET => 4,
        FAMILY_INTERNET_V6 => 16,
        else => return null,
    };
    if (buf.len < 1 + iplen + 2) return null;
    const ip: IpAddr = if (iplen == 4)
        .{ .v4 = .{
            buf[1] ^ 0xFF,
            buf[2] ^ 0xFF,
            buf[3] ^ 0xFF,
            buf[4] ^ 0xFF,
        } }
    else blk: {
        var oct: [16]u8 = undefined;
        for (0..16) |i| oct[i] = buf[1 + i] ^ 0xFF;
        break :blk .{ .v6 = oct };
    };
    const port: u16 = @as(u16, buf[1 + iplen] ^ 0xFF) | (@as(u16, buf[2 + iplen] ^ 0xFF) << 8);
    return .{ .ip = ip, .port = port };
}

const testing = std.testing;

test "beacon: v4 roundtrip" {
    const a = testing.allocator;
    const ep = Endpoint{ .ip = .{ .v4 = .{ 203, 0, 113, 7 } }, .port = 45123 };
    const resp = try encodeResponse(a, ep);
    defer a.free(resp);
    // 头部 5+2 字节被 XOR，尾部 16 字节 0x3C
    try testing.expectEqual(@as(usize, 7 + 16), resp.len);
    try testing.expectEqual(@as(u8, 0x3C), resp[resp.len - 1]);
    const got = decodeResponse(resp).?;
    try testing.expectEqual(ep.port, got.port);
    try testing.expectEqualSlices(u8, &[_]u8{ 203, 0, 113, 7 }, &got.ip.v4);
}

test "beacon: v6 roundtrip + request" {
    const a = testing.allocator;
    const ep = Endpoint{
        .ip = .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 } },
        .port = 3478,
    };
    const resp = try encodeResponse(a, ep);
    defer a.free(resp);
    try testing.expectEqual(@as(usize, 19 + 16), resp.len);
    const got = decodeResponse(resp).?;
    try testing.expectEqual(ep.port, got.port);
    try testing.expectEqualSlices(u8, &ep.ip.v6, &got.ip.v6);

    const req = try buildRequest(a, 3, 16);
    defer a.free(req);
    try testing.expectEqual(@as(usize, 18), req.len);
    try testing.expectEqual(@as(u8, 0), req[0]);
    try testing.expectEqual(@as(u8, 3), req[1]);
    try testing.expectEqual(@as(u8, 0x5A), req[2]);
}
