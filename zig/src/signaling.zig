//! 信令控制通道分帧（对齐 Rust `rlinker-core::signaling`）。
//!
//! 控制通道统一 `[len:u32 LE][body]`；body 首字节 `{` = JSON 控制消息，
//! `0x01`（`RELAY_DATA_TAG`）= 中继数据帧 `[len][0x01][relay_id:u64 LE][data]`。

const std = @import("std");

/// 中继数据帧 body 的标签字节。
pub const RELAY_DATA_TAG: u8 = 0x01;

pub const Frame = struct {
    body: []const u8,
    used: usize,
};

/// 读一个长度前缀帧：`[len:u32 LE][body]`，不足一帧返回 null。
pub fn nextFrame(buf: []const u8) ?Frame {
    if (buf.len < 4) return null;
    const len: usize = @as(usize, buf[0]) | (@as(usize, buf[1]) << 8) |
        (@as(usize, buf[2]) << 16) | (@as(usize, buf[3]) << 24);
    if (buf.len < 4 + len) return null;
    return .{ .body = buf[4 .. 4 + len], .used = 4 + len };
}

/// 控制通道分帧：`[len:u32 LE][json]`。
pub fn encodeControlJson(alloc: std.mem.Allocator, json: []const u8) ![]u8 {
    const out = try alloc.alloc(u8, 4 + json.len);
    const n: u32 = @intCast(json.len);
    out[0] = @truncate(n);
    out[1] = @truncate(n >> 8);
    out[2] = @truncate(n >> 16);
    out[3] = @truncate(n >> 24);
    @memcpy(out[4..], json);
    return out;
}

/// 中继数据帧：`[len:u32 LE][0x01][relay_id:u64 LE][data...]`。
pub fn encodeRelayData(alloc: std.mem.Allocator, relay_id: u64, data: []const u8) ![]u8 {
    const body_len = 1 + 8 + data.len;
    const out = try alloc.alloc(u8, 4 + body_len);
    const n: u32 = @intCast(body_len);
    out[0] = @truncate(n);
    out[1] = @truncate(n >> 8);
    out[2] = @truncate(n >> 16);
    out[3] = @truncate(n >> 24);
    out[4] = RELAY_DATA_TAG;
    std.mem.writeInt(u64, out[5..13], relay_id, .little);
    @memcpy(out[13..], data);
    return out;
}

pub const RelayData = struct {
    relay_id: u64,
    data: []const u8,
};

/// 解析中继数据帧 body（已剥长度前缀）。
pub fn decodeRelayData(body: []const u8) ?RelayData {
    if (body.len < 9 or body[0] != RELAY_DATA_TAG) return null;
    const relay_id = std.mem.readInt(u64, body[1..9], .little);
    return .{ .relay_id = relay_id, .data = body[9..] };
}

/// body 是否为 JSON 控制消息（首字节 `{`）。
pub fn isControlBody(body: []const u8) bool {
    return body.len > 0 and body[0] == '{';
}

/// 向 JSON 文本写入一个字符串（转义 `"` `\` 与控制字符）。
pub fn writeJsonString(w: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    try w.append(alloc, '"');
    for (s) |c| {
        switch (c) {
            '"' => try w.appendSlice(alloc, "\\\""),
            '\\' => try w.appendSlice(alloc, "\\\\"),
            '\n' => try w.appendSlice(alloc, "\\n"),
            '\r' => try w.appendSlice(alloc, "\\r"),
            '\t' => try w.appendSlice(alloc, "\\t"),
            else => {
                if (c < 0x20) {
                    try w.print(alloc, "\\u{x:0>4}", .{c});
                } else {
                    try w.append(alloc, c);
                }
            },
        }
    }
    try w.append(alloc, '"');
}

/// `ServerToClient::HelloOk` 控制帧（serde 内部标签：`{"t":"HelloOk"}`）。
pub fn encodeHelloOk(alloc: std.mem.Allocator) ![]u8 {
    return encodeControlJson(alloc, "{\"t\":\"HelloOk\"}");
}

/// `ClientToServer::Hello { machine_id }` 控制帧。
pub fn encodeHello(alloc: std.mem.Allocator, machine_id: []const u8) ![]u8 {
    var b = std.ArrayList(u8).empty;
    defer b.deinit(alloc);
    try b.appendSlice(alloc, "{\"t\":\"Hello\",\"machine_id\":");
    try writeJsonString(&b, alloc, machine_id);
    try b.append(alloc, '}');
    return encodeControlJson(alloc, b.items);
}

/// `ServerToClient::RelayReady { relay_id, peer, transaction_id }` 控制帧。
pub fn encodeRelayReady(
    alloc: std.mem.Allocator,
    relay_id: u64,
    peer: []const u8,
    transaction_id: []const u8,
) ![]u8 {
    var b = std.ArrayList(u8).empty;
    defer b.deinit(alloc);
    try b.print(alloc, "{{\"t\":\"RelayReady\",\"relay_id\":{d},\"peer\":", .{relay_id});
    try writeJsonString(&b, alloc, peer);
    try b.appendSlice(alloc, ",\"transaction_id\":");
    try writeJsonString(&b, alloc, transaction_id);
    try b.append(alloc, '}');
    return encodeControlJson(alloc, b.items);
}

const testing = std.testing;

test "signaling: relay frame roundtrip" {
    const a = testing.allocator;
    const f = try encodeRelayData(a, 7, &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    defer a.free(f);
    // body_len = 1 + 8 + 4 = 13
    try testing.expectEqualSlices(u8, &[_]u8{ 13, 0, 0, 0, RELAY_DATA_TAG }, f[0..5]);
    try testing.expectEqualSlices(u8, &[_]u8{ 7, 0, 0, 0, 0, 0, 0, 0 }, f[5..13]);
    const fr = nextFrame(f).?;
    try testing.expectEqual(f.len, fr.used);
    const d = decodeRelayData(fr.body).?;
    try testing.expectEqual(@as(u64, 7), d.relay_id);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xde, 0xad, 0xbe, 0xef }, d.data);
    // 不足一帧
    try testing.expect(nextFrame(f[0 .. f.len - 1]) == null);
}

test "signaling: control frames" {
    const a = testing.allocator;
    const ok = try encodeHelloOk(a);
    defer a.free(ok);
    const fr = nextFrame(ok).?;
    try testing.expect(isControlBody(fr.body));
    try testing.expectEqualStrings("{\"t\":\"HelloOk\"}", fr.body);

    const hello = try encodeHello(a, "A");
    defer a.free(hello);
    try testing.expectEqualStrings("{\"t\":\"Hello\",\"machine_id\":\"A\"}", nextFrame(hello).?.body);

    const rr = try encodeRelayReady(a, 7, "B", "tx1");
    defer a.free(rr);
    try testing.expectEqualStrings(
        "{\"t\":\"RelayReady\",\"relay_id\":7,\"peer\":\"B\",\"transaction_id\":\"tx1\"}",
        nextFrame(rr).?.body,
    );

    // body 首字节非 `{` 则不是控制消息
    try testing.expect(!isControlBody(&[_]u8{ RELAY_DATA_TAG, 0 }));
}
