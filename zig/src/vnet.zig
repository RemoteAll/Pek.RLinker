//! 虚拟网卡 L3 包工具（纯逻辑、IPv4；对齐 Rust `rlinker-core::vnet`）。

const std = @import("std");

/// IPv4 头最短长度。
pub const IPV4_MIN_HEADER: usize = 20;

pub const V4 = [4]u8;

fn isIpv4(packet: []const u8) bool {
    return packet.len >= IPV4_MIN_HEADER and (packet[0] >> 4) == 4;
}

/// 取 IPv4 源地址。
pub fn ipv4Src(packet: []const u8) ?V4 {
    if (!isIpv4(packet)) return null;
    return .{ packet[12], packet[13], packet[14], packet[15] };
}

/// 取 IPv4 目的地址。
pub fn ipv4Dest(packet: []const u8) ?V4 {
    if (!isIpv4(packet)) return null;
    return .{ packet[16], packet[17], packet[18], packet[19] };
}

/// 取 IPv4 载荷（按 IHL 跳过头部）。
pub fn ipv4Payload(packet: []const u8) ?[]const u8 {
    if (!isIpv4(packet)) return null;
    const ihl: usize = @as(usize, packet[0] & 0x0f) * 4;
    if (ihl < IPV4_MIN_HEADER or packet.len < ihl) return null;
    return packet[ihl..];
}

/// 取 IPv4 协议号 / TTL。
pub fn ipv4Protocol(packet: []const u8) ?u8 {
    if (!isIpv4(packet)) return null;
    return packet[9];
}

pub fn ipv4Ttl(packet: []const u8) ?u8 {
    if (!isIpv4(packet)) return null;
    return packet[8];
}

/// 目的地址是否为广播/多播（255.255.255.255 或 224/4）。
pub fn ipv4IsBroadcast(packet: []const u8) bool {
    const d = ipv4Dest(packet) orelse return false;
    return (d[0] == 255 and d[1] == 255 and d[2] == 255 and d[3] == 255) or (d[0] & 0xf0) == 0xe0;
}

/// 互联网校验和（结果已经是反码；对含校验和字段的头整体算应为 0）。
pub fn checksum(data: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += (@as(u32, data[i]) << 8) | data[i + 1];
    }
    if (i < data.len) sum += @as(u32, data[i]) << 8;
    while ((sum >> 16) != 0) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return ~@as(u16, @truncate(sum));
}

/// 构造最小 IPv4 数据包（20 字节头 + payload）；协议号固定 253（实验）。
pub fn buildIpv4(alloc: std.mem.Allocator, src: V4, dst: V4, payload: []const u8) ![]u8 {
    return buildIpv4Proto(alloc, src, dst, 253, payload);
}

/// 构造最小 IPv4 数据包（指定 IP 协议号，如 1=ICMP、17=UDP、253=实验）。
pub fn buildIpv4Proto(alloc: std.mem.Allocator, src: V4, dst: V4, protocol: u8, payload: []const u8) ![]u8 {
    const total = IPV4_MIN_HEADER + payload.len;
    const p = try alloc.alloc(u8, total);
    @memset(p, 0);
    p[0] = 0x45; // version 4, IHL 5
    const tot: u16 = @intCast(total);
    p[2] = @truncate(tot >> 8);
    p[3] = @truncate(tot);
    p[8] = 64; // TTL
    p[9] = protocol;
    @memcpy(p[12..16], &src);
    @memcpy(p[16..20], &dst);
    @memcpy(p[20..], payload);
    const csum = checksum(p[0..IPV4_MIN_HEADER]);
    p[10] = @truncate(csum >> 8);
    p[11] = @truncate(csum);
    return p;
}

/// 校验 IPv4 头校验和。
pub fn ipv4ChecksumValid(packet: []const u8) bool {
    if (!isIpv4(packet)) return false;
    const ihl: usize = @as(usize, packet[0] & 0x0f) * 4;
    if (ihl < IPV4_MIN_HEADER or packet.len < ihl) return false;
    return checksum(packet[0..ihl]) == 0;
}

/// 递减 IPv4 TTL 并重算头校验和；TTL<=1 或非法包返回 false（应丢弃）。
pub fn decrementTtl(packet: []u8) bool {
    if (!isIpv4(packet)) return false;
    const ihl: usize = @as(usize, packet[0] & 0x0f) * 4;
    if (ihl < IPV4_MIN_HEADER or packet.len < ihl) return false;
    if (packet[8] <= 1) return false;
    packet[8] -= 1;
    packet[10] = 0;
    packet[11] = 0;
    const csum = checksum(packet[0..ihl]);
    packet[10] = @truncate(csum >> 8);
    packet[11] = @truncate(csum);
    return true;
}

/// 前缀长度转 IPv4 掩码（超过 32 按 32 处理）。
pub fn prefixToMask(prefix_len: u8) V4 {
    const bits: u8 = @min(prefix_len, 32);
    const mask: u32 = if (bits == 0) 0 else (~@as(u32, 0)) << @intCast(32 - bits);
    var oct: V4 = undefined;
    std.mem.writeInt(u32, &oct, mask, .big);
    return oct;
}

/// 计算 network/prefix_len 的网络地址（主机位清零）。
pub fn ipv4Network(ip: V4, prefix_len: u8) V4 {
    const mask = prefixToMask(prefix_len);
    return .{ ip[0] & mask[0], ip[1] & mask[1], ip[2] & mask[2], ip[3] & mask[3] };
}

/// ip 是否位于 network/prefix_len 子网内（prefix_len 超过 32 返回 false）。
pub fn ipv4InPrefix(ip: V4, network: V4, prefix_len: u8) bool {
    if (prefix_len > 32) return false;
    const mask = prefixToMask(prefix_len);
    for (0..4) |i| {
        if ((ip[i] & mask[i]) != (network[i] & mask[i])) return false;
    }
    return true;
}

pub const Route = struct {
    network: V4,
    prefix: u8,
};

/// 最长前缀匹配：返回命中项下标；无命中返回 null。
pub fn matchRoute(dst: V4, routes: []const Route) ?usize {
    var best: ?struct { idx: usize, prefix: u8 } = null;
    for (routes, 0..) |r, i| {
        if (r.prefix <= 32 and ipv4InPrefix(dst, r.network, r.prefix)) {
            if (best) |b| {
                if (b.prefix >= r.prefix) continue;
            }
            best = .{ .idx = i, .prefix = r.prefix };
        }
    }
    return if (best) |b| b.idx else null;
}

const testing = std.testing;

test "vnet: build and parse roundtrip" {
    const a = testing.allocator;
    const src: V4 = .{ 10, 0, 0, 1 };
    const dst: V4 = .{ 10, 0, 0, 2 };
    const pkt = try buildIpv4(a, src, dst, "hello-vnet");
    defer a.free(pkt);
    try testing.expectEqual(src, ipv4Src(pkt).?);
    try testing.expectEqual(dst, ipv4Dest(pkt).?);
    try testing.expectEqualStrings("hello-vnet", ipv4Payload(pkt).?);
    try testing.expectEqual(@as(u8, 253), ipv4Protocol(pkt).?);
    try testing.expectEqual(@as(u8, 64), ipv4Ttl(pkt).?);
    try testing.expectEqual(@as(u16, 0), checksum(pkt[0..IPV4_MIN_HEADER]));
    try testing.expect(ipv4ChecksumValid(pkt));
}

test "vnet: ttl decrement / routes / masks" {
    const a = testing.allocator;
    const pkt = try buildIpv4Proto(a, .{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 }, 1, &[_]u8{ 0xde, 0xad });
    defer a.free(pkt);
    try testing.expect(decrementTtl(pkt));
    try testing.expectEqual(@as(u8, 63), ipv4Ttl(pkt).?);
    try testing.expect(ipv4ChecksumValid(pkt));
    // TTL=1 → 丢弃
    pkt[8] = 1;
    try testing.expect(!decrementTtl(pkt));

    try testing.expectEqual(V4{ 255, 255, 255, 0 }, prefixToMask(24));
    try testing.expectEqual(V4{ 0, 0, 0, 0 }, prefixToMask(0));
    try testing.expectEqual(V4{ 10, 1, 0, 0 }, ipv4Network(.{ 10, 1, 2, 3 }, 16));
    try testing.expect(ipv4InPrefix(.{ 10, 1, 2, 3 }, .{ 10, 1, 0, 0 }, 16));
    try testing.expect(!ipv4InPrefix(.{ 10, 2, 2, 3 }, .{ 10, 1, 0, 0 }, 16));
    try testing.expect(!ipv4InPrefix(.{ 10, 1, 2, 3 }, .{ 10, 1, 0, 0 }, 33));
    const routes = [_]Route{
        .{ .network = .{ 10, 0, 0, 0 }, .prefix = 8 },
        .{ .network = .{ 10, 1, 0, 0 }, .prefix = 16 },
        .{ .network = .{ 192, 168, 0, 0 }, .prefix = 16 },
    };
    try testing.expectEqual(@as(?usize, 1), matchRoute(.{ 10, 1, 2, 3 }, &routes));
    try testing.expectEqual(@as(?usize, 0), matchRoute(.{ 10, 2, 2, 3 }, &routes));
    try testing.expectEqual(@as(?usize, null), matchRoute(.{ 8, 8, 8, 8 }, &routes));
}
