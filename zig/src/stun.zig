//! STUN 编解码（RFC 5389 / 5780，对齐 Rust `rlinker-core::stun::message` / linker `StunMessageCodec`）。
//! 纯字节运算，无 I/O。

const std = @import("std");

pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
pub const BINDING_ERROR_RESPONSE: u16 = 0x0111;

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
pub const HEADER_SIZE: usize = 20;
pub const TRANSACTION_ID_LENGTH: usize = 12;

pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_CHANGE_REQUEST: u16 = 0x0003;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_UNKNOWN_ATTRIBUTES: u16 = 0x000A;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_RESPONSE_PORT: u16 = 0x0027;
pub const ATTR_SOFTWARE: u16 = 0x8022;
pub const ATTR_ALTERNATE_SERVER: u16 = 0x8023;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const ATTR_RESPONSE_ORIGIN: u16 = 0x802B;
pub const ATTR_OTHER_ADDRESS: u16 = 0x802C;

const ADDRESS_FAMILY_IPV4: u8 = 0x01;
const ADDRESS_FAMILY_IPV6: u8 = 0x02;

pub const SOFTWARE: []const u8 = "linker.stun";

/// XOR 端口用的掩码：MAGIC_COOKIE 高 16 位。
const PORT_XOR: u16 = @truncate(MAGIC_COOKIE >> 16);

pub const IpAddr = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

pub const SockAddr = struct {
    ip: IpAddr,
    port: u16,
};

/// CHANGE-REQUEST 位（RFC 5780，值写在 4 字节属性里）。
pub const ChangeRequest = enum {
    none,
    change_ip,
    change_port,
    change_ip_and_port,

    pub fn value(self: ChangeRequest) u32 {
        return switch (self) {
            .none => 0,
            .change_ip => 0x04,
            .change_port => 0x02,
            .change_ip_and_port => 0x06,
        };
    }
};

pub const StunError = struct {
    code: u16,
    reason: []const u8,
};

pub const StunMessage = struct {
    message_type: u16,
    transaction_id: [TRANSACTION_ID_LENGTH]u8,
    xor_mapped: ?SockAddr = null,
    mapped: ?SockAddr = null,
    other_address: ?SockAddr = null,
    response_origin: ?SockAddr = null,
    alternate_server: ?SockAddr = null,
    err: ?StunError = null,
};

pub const ParseError = error{
    PacketShorterThanHeader,
    TwoMostSignificantBitsMustBeZero,
    MessageLengthMustBeMultipleOfFour,
    PacketShorterThanLengthField,
    UnsupportedMagicCookie,
    AttributeHeaderTruncated,
    AttributeValueTruncated,
};

pub fn parseReason(err: ParseError) []const u8 {
    return switch (err) {
        error.PacketShorterThanHeader => "packet shorter than header",
        error.TwoMostSignificantBitsMustBeZero => "two most significant bits must be zero",
        error.MessageLengthMustBeMultipleOfFour => "message length must be a multiple of four",
        error.PacketShorterThanLengthField => "packet shorter than length field",
        error.UnsupportedMagicCookie => "unsupported magic cookie",
        error.AttributeHeaderTruncated => "attribute header truncated",
        error.AttributeValueTruncated => "attribute value truncated",
    };
}

fn pad4(len: usize) usize {
    return (4 - (len % 4)) % 4;
}

fn appendU16Be(out: *std.ArrayList(u8), alloc: std.mem.Allocator, v: u16) !void {
    try out.append(alloc, @truncate(v >> 8));
    try out.append(alloc, @truncate(v));
}

fn writeHeader(out: *std.ArrayList(u8), alloc: std.mem.Allocator, msg_type: u16, tid: *const [TRANSACTION_ID_LENGTH]u8) !void {
    try appendU16Be(out, alloc, msg_type);
    try appendU16Be(out, alloc, 0); // 长度占位
    try appendU16Be(out, alloc, @truncate(MAGIC_COOKIE >> 16));
    try appendU16Be(out, alloc, @truncate(MAGIC_COOKIE));
    try out.appendSlice(alloc, tid);
}

fn writeMessageLength(out: *std.ArrayList(u8)) void {
    const len: u16 = @intCast(out.items.len - HEADER_SIZE);
    out.items[2] = @truncate(len >> 8);
    out.items[3] = @truncate(len);
}

fn writeAttribute(out: *std.ArrayList(u8), alloc: std.mem.Allocator, attr_type: u16, value: []const u8) !void {
    try appendU16Be(out, alloc, attr_type);
    try appendU16Be(out, alloc, @intCast(value.len));
    try out.appendSlice(alloc, value);
    var pad = pad4(value.len);
    while (pad > 0) : (pad -= 1) try out.append(alloc, 0);
}

fn writeAddressAttribute(
    out: *std.ArrayList(u8),
    alloc: std.mem.Allocator,
    attr_type: u16,
    addr: SockAddr,
    tid: *const [TRANSACTION_ID_LENGTH]u8,
    xor: bool,
) !void {
    var value: [20]u8 = undefined;
    value[0] = 0; // 保留
    var port = addr.port;
    if (xor) port ^= PORT_XOR;
    var n: usize = 0;
    switch (addr.ip) {
        .v4 => |oct| {
            value[1] = ADDRESS_FAMILY_IPV4;
            value[2] = @truncate(port >> 8);
            value[3] = @truncate(port);
            var raw = std.mem.readInt(u32, &oct, .big);
            if (xor) raw ^= MAGIC_COOKIE;
            std.mem.writeInt(u32, value[4..8], raw, .big);
            n = 8;
        },
        .v6 => |oct| {
            value[1] = ADDRESS_FAMILY_IPV6;
            value[2] = @truncate(port >> 8);
            value[3] = @truncate(port);
            var o = oct;
            if (xor) {
                var mask: [16]u8 = undefined;
                std.mem.writeInt(u32, mask[0..4], MAGIC_COOKIE, .big);
                @memcpy(mask[4..16], tid);
                for (0..16) |i| o[i] ^= mask[i];
            }
            @memcpy(value[4..20], &o);
            n = 20;
        },
    }
    try writeAttribute(out, alloc, attr_type, value[0..n]);
}

/// 构造 Binding 请求。
pub fn writeBindingRequest(
    alloc: std.mem.Allocator,
    tid: *const [TRANSACTION_ID_LENGTH]u8,
    change: ChangeRequest,
    software: ?[]const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(alloc);
    try writeHeader(&out, alloc, BINDING_REQUEST, tid);
    if (change != .none) {
        const v: [4]u8 = .{ 0, 0, 0, @intCast(change.value()) };
        try writeAttribute(&out, alloc, ATTR_CHANGE_REQUEST, &v);
    }
    const sw = software orelse SOFTWARE;
    if (sw.len != 0) {
        try writeAttribute(&out, alloc, ATTR_SOFTWARE, sw);
    }
    writeMessageLength(&out);
    return out.toOwnedSlice(alloc);
}

/// 构造 Binding 成功响应。
pub fn writeBindingSuccessResponse(
    alloc: std.mem.Allocator,
    tid: *const [TRANSACTION_ID_LENGTH]u8,
    xor_mapped: SockAddr,
    mapped: ?SockAddr,
    response_origin: ?SockAddr,
    other_address: ?SockAddr,
    software: ?[]const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(alloc);
    try writeHeader(&out, alloc, BINDING_SUCCESS_RESPONSE, tid);
    try writeAddressAttribute(&out, alloc, ATTR_XOR_MAPPED_ADDRESS, xor_mapped, tid, true);
    if (mapped) |a| try writeAddressAttribute(&out, alloc, ATTR_MAPPED_ADDRESS, a, tid, false);
    if (response_origin) |a| try writeAddressAttribute(&out, alloc, ATTR_RESPONSE_ORIGIN, a, tid, false);
    if (other_address) |a| try writeAddressAttribute(&out, alloc, ATTR_OTHER_ADDRESS, a, tid, false);
    const sw = software orelse SOFTWARE;
    if (sw.len != 0) {
        try writeAttribute(&out, alloc, ATTR_SOFTWARE, sw);
    }
    writeMessageLength(&out);
    return out.toOwnedSlice(alloc);
}

/// 构造 Binding 错误响应。
pub fn writeBindingErrorResponse(
    alloc: std.mem.Allocator,
    tid: *const [TRANSACTION_ID_LENGTH]u8,
    error_code: u16,
    reason: []const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(alloc);
    try writeHeader(&out, alloc, BINDING_ERROR_RESPONSE, tid);
    var value = std.ArrayList(u8).empty;
    defer value.deinit(alloc);
    try value.appendSlice(alloc, &[_]u8{ 0, 0, @intCast(error_code / 100), @intCast(error_code % 100) });
    try value.appendSlice(alloc, reason);
    try writeAttribute(&out, alloc, ATTR_ERROR_CODE, value.items);
    writeMessageLength(&out);
    return out.toOwnedSlice(alloc);
}

fn parseAddress(value: []const u8, tid: *const [TRANSACTION_ID_LENGTH]u8, xor: bool) ?SockAddr {
    if (value.len < 4 or value[0] != 0) return null;
    const family = value[1];
    var port: u16 = (@as(u16, value[2]) << 8) | value[3];
    if (xor) port ^= PORT_XOR;
    switch (family) {
        ADDRESS_FAMILY_IPV4 => {
            if (value.len < 8) return null;
            const raw0: [4]u8 = value[4..8].*;
            var raw = std.mem.readInt(u32, &raw0, .big);
            if (xor) raw ^= MAGIC_COOKIE;
            var oct: [4]u8 = undefined;
            std.mem.writeInt(u32, &oct, raw, .big);
            return .{ .ip = .{ .v4 = oct }, .port = port };
        },
        ADDRESS_FAMILY_IPV6 => {
            if (value.len < 20) return null;
            var oct: [16]u8 = value[4..20].*;
            if (xor) {
                var mask: [16]u8 = undefined;
                std.mem.writeInt(u32, mask[0..4], MAGIC_COOKIE, .big);
                @memcpy(mask[4..16], tid);
                for (0..16) |i| oct[i] ^= mask[i];
            }
            return .{ .ip = .{ .v6 = oct }, .port = port };
        },
        else => return null,
    }
}

fn parseError(value: []const u8) ?StunError {
    if (value.len < 4) return null;
    const class: u16 = value[2] & 0x07;
    const number: u16 = value[3];
    const code = class * 100 + number;
    var reason = value[4..];
    while (reason.len > 0 and reason[reason.len - 1] == 0) reason = reason[0 .. reason.len - 1];
    return .{ .code = code, .reason = reason };
}

/// 解析 STUN 报文。
pub fn parse(packet: []const u8) ParseError!StunMessage {
    if (packet.len < HEADER_SIZE) return error.PacketShorterThanHeader;
    if (packet[0] & 0xC0 != 0) return error.TwoMostSignificantBitsMustBeZero;
    const message_type: u16 = (@as(u16, packet[0]) << 8) | packet[1];
    const message_length: usize = (@as(usize, packet[2]) << 8) | packet[3];
    if (message_length % 4 != 0) return error.MessageLengthMustBeMultipleOfFour;
    const total_length = HEADER_SIZE + message_length;
    if (packet.len < total_length) return error.PacketShorterThanLengthField;
    const cookie: u32 = std.mem.readInt(u32, packet[4..8], .big);
    if (cookie != MAGIC_COOKIE) return error.UnsupportedMagicCookie;
    var msg = StunMessage{
        .message_type = message_type,
        .transaction_id = packet[8..20].*,
    };

    var offset: usize = HEADER_SIZE;
    while (offset < total_length) {
        if (total_length - offset < 4) return error.AttributeHeaderTruncated;
        const attr_type: u16 = (@as(u16, packet[offset]) << 8) | packet[offset + 1];
        const attr_len: usize = (@as(usize, packet[offset + 2]) << 8) | packet[offset + 3];
        offset += 4;
        if (offset + attr_len > total_length) return error.AttributeValueTruncated;
        const value = packet[offset .. offset + attr_len];
        switch (attr_type) {
            ATTR_XOR_MAPPED_ADDRESS => {
                if (parseAddress(value, &msg.transaction_id, true)) |ep| msg.xor_mapped = ep;
            },
            ATTR_MAPPED_ADDRESS => {
                if (parseAddress(value, &msg.transaction_id, false)) |ep| msg.mapped = ep;
            },
            ATTR_OTHER_ADDRESS => {
                if (parseAddress(value, &msg.transaction_id, false)) |ep| msg.other_address = ep;
            },
            ATTR_RESPONSE_ORIGIN => {
                if (parseAddress(value, &msg.transaction_id, false)) |ep| msg.response_origin = ep;
            },
            ATTR_ALTERNATE_SERVER => {
                if (parseAddress(value, &msg.transaction_id, false)) |ep| msg.alternate_server = ep;
            },
            ATTR_ERROR_CODE => msg.err = parseError(value),
            else => {},
        }
        offset += attr_len + pad4(attr_len);
    }
    return msg;
}

/// 轻量解析：只取映射端点（优先 XOR-MAPPED-ADDRESS，其次 MAPPED-ADDRESS），
/// 并校验 transaction id 与消息类型为 Binding 成功响应。
pub fn tryReadMappedEndpoint(packet: []const u8, tid: *const [TRANSACTION_ID_LENGTH]u8) ?SockAddr {
    if (packet.len < HEADER_SIZE) return null;
    const message_type: u16 = (@as(u16, packet[0]) << 8) | packet[1];
    if (message_type != BINDING_SUCCESS_RESPONSE) return null;
    const message_length: usize = (@as(usize, packet[2]) << 8) | packet[3];
    if (packet.len < HEADER_SIZE + message_length) return null;
    const cookie: u32 = std.mem.readInt(u32, packet[4..8], .big);
    if (cookie != MAGIC_COOKIE or !std.mem.eql(u8, packet[8..20], tid)) return null;
    const end = HEADER_SIZE + message_length;
    var offset: usize = HEADER_SIZE;
    var mapped: ?SockAddr = null;
    while (offset + 4 <= end) {
        const attr_type: u16 = (@as(u16, packet[offset]) << 8) | packet[offset + 1];
        const attr_len: usize = (@as(usize, packet[offset + 2]) << 8) | packet[offset + 3];
        offset += 4;
        if (offset + attr_len > end) return null;
        const value = packet[offset .. offset + attr_len];
        if (attr_type == ATTR_XOR_MAPPED_ADDRESS) {
            if (parseAddress(value, tid, true)) |ep| return ep;
        }
        if (attr_type == ATTR_MAPPED_ADDRESS) {
            if (parseAddress(value, tid, false)) |ep| mapped = ep;
        }
        offset += attr_len + pad4(attr_len);
    }
    return mapped;
}

const testing = std.testing;

test "stun: request parse roundtrip" {
    const a = testing.allocator;
    const tid: [TRANSACTION_ID_LENGTH]u8 = @splat(9);
    const req = try writeBindingRequest(a, &tid, .change_port, null);
    defer a.free(req);
    try testing.expect(req.len >= HEADER_SIZE);
    const msg = try parse(req);
    try testing.expectEqual(BINDING_REQUEST, msg.message_type);
    try testing.expectEqualSlices(u8, &tid, &msg.transaction_id);
}

test "stun: success response xor address v4 + v6 roundtrip" {
    const a = testing.allocator;
    const tid: [TRANSACTION_ID_LENGTH]u8 = @splat(1);
    const ep = SockAddr{ .ip = .{ .v4 = .{ 203, 0, 113, 5 } }, .port = 40000 };
    const resp = try writeBindingSuccessResponse(a, &tid, ep, null, null, null, null);
    defer a.free(resp);
    const got = try parse(resp);
    try testing.expectEqual(BINDING_SUCCESS_RESPONSE, got.message_type);
    const x = got.xor_mapped.?;
    try testing.expectEqual(ep.port, x.port);
    try testing.expectEqualSlices(u8, &ep.ip.v4, &x.ip.v4);
    try testing.expectEqual(@as(?SockAddr, ep), tryReadMappedEndpoint(resp, &tid));

    const ep6 = SockAddr{
        .ip = .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 } },
        .port = 3478,
    };
    const resp6 = try writeBindingSuccessResponse(a, &tid, ep6, null, null, null, null);
    defer a.free(resp6);
    const got6 = try parse(resp6);
    const x6 = got6.xor_mapped.?;
    try testing.expectEqual(ep6.port, x6.port);
    try testing.expectEqualSlices(u8, &ep6.ip.v6, &x6.ip.v6);
    // tid 不匹配 → null
    const bad_tid: [TRANSACTION_ID_LENGTH]u8 = @splat(2);
    try testing.expect(tryReadMappedEndpoint(resp, &bad_tid) == null);
}

test "stun: error response parse + invalid packets" {
    const a = testing.allocator;
    const tid: [TRANSACTION_ID_LENGTH]u8 = @splat(2);
    const err = try writeBindingErrorResponse(a, &tid, 400, "Bad Request");
    defer a.free(err);
    const got = try parse(err);
    try testing.expectEqual(BINDING_ERROR_RESPONSE, got.message_type);
    const e = got.err.?;
    try testing.expectEqual(@as(u16, 400), e.code);
    try testing.expectEqualStrings("Bad Request", e.reason);
    // 过短 / 高两位非零 / 长度非 4 倍数 / cookie 错
    try testing.expectError(error.PacketShorterThanHeader, parse(&[_]u8{ 0, 1, 0 }));
    var bad: [20]u8 = @splat(0);
    bad[0] = 0xC0;
    try testing.expectError(error.TwoMostSignificantBitsMustBeZero, parse(&bad));
    var bad2: [20]u8 = @splat(0);
    bad2[2] = 0;
    bad2[3] = 3;
    try testing.expectError(error.MessageLengthMustBeMultipleOfFour, parse(&bad2));
    var bad3: [20]u8 = @splat(0);
    std.mem.writeInt(u32, bad3[4..8], 0x2112_A443, .big);
    try testing.expectError(error.UnsupportedMagicCookie, parse(&bad3));
}
