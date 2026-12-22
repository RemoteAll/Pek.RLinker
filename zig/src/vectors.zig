//! 对齐向量：固定输入 → 固定输出（`key=hex` 行）。
//!
//! Rust 侧对应 `crates/rlinker-core/examples/vectors.rs`，两边输出必须逐行逐字节一致
//! （由 `tools/align-core.ps1` 对比）。

const std = @import("std");
const crypto = @import("crypto.zig");
const packet = @import("packet.zig");
const mux = @import("mux.zig");
const beacon = @import("beacon.zig");
const signaling = @import("signaling.zig");
const stun = @import("stun.zig");
const nat = @import("nat.zig");
const vnet = @import("vnet.zig");

fn emit(out: *std.ArrayList(u8), alloc: std.mem.Allocator, key: []const u8, bytes: []const u8) !void {
    try out.appendSlice(alloc, key);
    try out.append(alloc, '=');
    for (bytes) |b| try out.print(alloc, "{x:0>2}", .{b});
    try out.append(alloc, '\n');
}

fn emitText(out: *std.ArrayList(u8), alloc: std.mem.Allocator, key: []const u8, value: []const u8) !void {
    try out.appendSlice(alloc, key);
    try out.append(alloc, '=');
    try out.appendSlice(alloc, value);
    try out.append(alloc, '\n');
}

/// 端点格式化（与 Rust `SocketAddr::to_string` 的 IPv4 形式一致；IPv6 文本向量未使用）。
pub fn fmtEndpoint(buf: []u8, ep: ?stun.SockAddr) []const u8 {
    const e = ep orelse return "none";
    return switch (e.ip) {
        .v4 => |o| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{ o[0], o[1], o[2], o[3], e.port }) catch "err",
        .v6 => "ipv6",
    };
}

/// 把全部向量写入 `out`（每行 `key=hex`）。
pub fn writeAll(alloc: std.mem.Allocator, out: *std.ArrayList(u8)) !void {
    // crypto
    const key = crypto.deriveKey("machine-abc");
    try emit(out, alloc, "crypto.key(machine-abc)", &key);

    const gcm = crypto.SymmetricGcm.fromKey(key);
    const nonce: [crypto.NONCE_SIZE]u8 = @splat(7);
    const enc = try gcm.allocEncode(alloc, nonce, "hello tunnel payload");
    defer alloc.free(enc);
    try emit(out, alloc, "crypto.encode(machine-abc,nonce=07x12,pt=hello tunnel payload)", enc);

    // packet
    const f = try packet.encodeFrame(alloc, packet.FLAG_DATA, 0, "hello");
    defer alloc.free(f);
    try emit(out, alloc, "packet.frame(flag=0,rsv=0,data=hello)", f);

    const d = try packet.encodeDatagram(alloc, packet.FLAG_PING, 0, "abc");
    defer alloc.free(d);
    try emit(out, alloc, "packet.datagram(flag=1,rsv=0,data=abc)", d);

    // mux
    const m1 = try mux.encodeMux(alloc, 7, mux.MUX_OPEN, "127.0.0.1:19000");
    defer alloc.free(m1);
    try emit(out, alloc, "mux.open(7,127.0.0.1:19000)", m1);

    const m2 = try mux.encodeMux(alloc, 1, mux.MUX_DATA, "hello");
    defer alloc.free(m2);
    try emit(out, alloc, "mux.data(1,hello)", m2);

    const m3 = try mux.encodeMux(alloc, 1, mux.MUX_CLOSE, "");
    defer alloc.free(m3);
    try emit(out, alloc, "mux.close(1)", m3);

    const m4 = try mux.encodeMux(alloc, 0, mux.MUX_IP_PACKET, &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    defer alloc.free(m4);
    try emit(out, alloc, "mux.ip(0,deadbeef)", m4);

    // beacon
    const req = try beacon.buildRequest(alloc, 3, 16);
    defer alloc.free(req);
    try emit(out, alloc, "beacon.request(attempt=3,filler=16)", req);

    const r4 = try beacon.encodeResponse(alloc, .{
        .ip = .{ .v4 = .{ 203, 0, 113, 7 } },
        .port = 45123,
    });
    defer alloc.free(r4);
    try emit(out, alloc, "beacon.response(203.0.113.7:45123)", r4);

    const r6 = try beacon.encodeResponse(alloc, .{
        .ip = .{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42 } },
        .port = 3478,
    });
    defer alloc.free(r6);
    try emit(out, alloc, "beacon.response([2001:db8::42]:3478)", r6);

    // signaling（控制 JSON 帧 + 中继数据帧）
    const ok = try signaling.encodeHelloOk(alloc);
    defer alloc.free(ok);
    try emit(out, alloc, "signaling.hello_ok", ok);

    const hello = try signaling.encodeHello(alloc, "A");
    defer alloc.free(hello);
    try emit(out, alloc, "signaling.hello(A)", hello);

    const rr = try signaling.encodeRelayReady(alloc, 7, "B", "tx1");
    defer alloc.free(rr);
    try emit(out, alloc, "signaling.relay_ready(7,B,tx1)", rr);

    const rd = try signaling.encodeRelayData(alloc, 7, &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    defer alloc.free(rd);
    try emit(out, alloc, "signaling.relay_data(7,deadbeef)", rd);

    // stun
    const tid9: [stun.TRANSACTION_ID_LENGTH]u8 = @splat(9);
    const sreq = try stun.writeBindingRequest(alloc, &tid9, .change_port, null);
    defer alloc.free(sreq);
    try emit(out, alloc, "stun.request(tid=09x12,change=port)", sreq);

    const tid1: [stun.TRANSACTION_ID_LENGTH]u8 = @splat(1);
    const xor_ep = stun.SockAddr{ .ip = .{ .v4 = .{ 203, 0, 113, 5 } }, .port = 40000 };
    const s1 = try stun.writeBindingSuccessResponse(alloc, &tid1, xor_ep, null, null, null, null);
    defer alloc.free(s1);
    try emit(out, alloc, "stun.success_v4(tid=01x12,xor=203.0.113.5:40000)", s1);

    const tid2: [stun.TRANSACTION_ID_LENGTH]u8 = @splat(2);
    const serr = try stun.writeBindingErrorResponse(alloc, &tid2, 400, "Bad Request");
    defer alloc.free(serr);
    try emit(out, alloc, "stun.error(tid=02x12,code=400,reason=Bad Request)", serr);

    const mapped_ep = stun.SockAddr{ .ip = .{ .v4 = .{ 198, 51, 100, 9 } }, .port = 3478 };
    const origin_ep = stun.SockAddr{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 3478 };
    const other_ep = stun.SockAddr{ .ip = .{ .v4 = .{ 10, 0, 0, 2 } }, .port = 5000 };
    const sfull = try stun.writeBindingSuccessResponse(alloc, &tid1, xor_ep, mapped_ep, origin_ep, other_ep, null);
    defer alloc.free(sfull);
    try emit(out, alloc, "stun.success_full(tid=01x12,xor=203.0.113.5:40000,mapped=198.51.100.9:3478,origin=10.0.0.1:3478,other=10.0.0.2:5000)", sfull);

    const parsed = try stun.parse(sfull);
    var eb1: [64]u8 = undefined;
    var eb2: [64]u8 = undefined;
    var eb3: [64]u8 = undefined;
    var eb4: [64]u8 = undefined;
    {
        var tb: [256]u8 = undefined;
        const text = try std.fmt.bufPrint(&tb, "type={d} xor={s} mapped={s} origin={s} other={s}", .{
            parsed.message_type,
            fmtEndpoint(&eb1, parsed.xor_mapped),
            fmtEndpoint(&eb2, parsed.mapped),
            fmtEndpoint(&eb3, parsed.response_origin),
            fmtEndpoint(&eb4, parsed.other_address),
        });
        try emitText(out, alloc, "stun.parse.success_full", text);
    }
    const perr = try stun.parse(serr);
    {
        var tb: [256]u8 = undefined;
        const text = try std.fmt.bufPrint(&tb, "type={d} code={d} reason={s}", .{
            perr.message_type,
            if (perr.err) |e| e.code else 0,
            if (perr.err) |e| e.reason else "",
        });
        try emitText(out, alloc, "stun.parse.error", text);
    }
    {
        var eb: [64]u8 = undefined;
        try emitText(out, alloc, "stun.try_read_mapped", fmtEndpoint(&eb, stun.tryReadMappedEndpoint(sfull, &tid1)));
    }

    // nat
    {
        var tb: [16]u8 = undefined;
        const s = nat.estimateP2p(false, .endpoint_independent, .endpoint_independent);
        try emitText(out, alloc, "nat.estimate(ei,ei)", try std.fmt.bufPrint(&tb, "{d}", .{if (s) |e| e.score else 0}));
    }
    {
        var tb: [16]u8 = undefined;
        const s = nat.estimateP2p(false, .address_dependent, .address_and_port_dependent);
        try emitText(out, alloc, "nat.estimate(ad,aapd)", try std.fmt.bufPrint(&tb, "{d}", .{if (s) |e| e.score else 0}));
    }

    // vnet
    const src: vnet.V4 = .{ 10, 0, 0, 1 };
    const dst: vnet.V4 = .{ 10, 0, 0, 2 };
    const v1 = try vnet.buildIpv4(alloc, src, dst, "hello-vnet");
    defer alloc.free(v1);
    try emit(out, alloc, "vnet.build_ipv4(10.0.0.1->10.0.0.2,hello-vnet)", v1);

    const v2 = try vnet.buildIpv4Proto(alloc, src, dst, 1, &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    defer alloc.free(v2);
    try emit(out, alloc, "vnet.build_ipv4_proto(10.0.0.1->10.0.0.2,proto=1,deadbeef)", v2);

    const v3 = try vnet.buildIpv4Proto(alloc, src, dst, 1, &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    defer alloc.free(v3);
    const ttl_ok = vnet.decrementTtl(v3);
    try emit(out, alloc, "vnet.decrement_ttl(64)", if (ttl_ok) v3 else "");

    {
        var ph: [128]u8 = undefined;
        var n: usize = 0;
        if (vnet.ipv4Payload(v2)) |p| {
            for (p) |b| {
                const h = std.fmt.bufPrint(ph[n..], "{x:0>2}", .{b}) catch break;
                n += h.len;
            }
        }
        var tb: [256]u8 = undefined;
        const sv = vnet.ipv4Src(v2).?;
        const dv = vnet.ipv4Dest(v2).?;
        const text = try std.fmt.bufPrint(&tb, "src={d}.{d}.{d}.{d} dst={d}.{d}.{d}.{d} proto={d} ttl={d} payload={s}", .{
            sv[0],                   sv[1],              sv[2],    sv[3], dv[0], dv[1], dv[2], dv[3],
            vnet.ipv4Protocol(v2).?, vnet.ipv4Ttl(v2).?, ph[0..n],
        });
        try emitText(out, alloc, "vnet.parse(build_ipv4_proto)", text);
    }

    const m24 = vnet.prefixToMask(24);
    try emit(out, alloc, "vnet.prefix_to_mask(24)", &m24);
    const net = vnet.ipv4Network(.{ 10, 1, 2, 3 }, 16);
    try emit(out, alloc, "vnet.network(10.1.2.3/16)", &net);

    const routes = [_]vnet.Route{
        .{ .network = .{ 10, 0, 0, 0 }, .prefix = 8 },
        .{ .network = .{ 10, 1, 0, 0 }, .prefix = 16 },
        .{ .network = .{ 192, 168, 0, 0 }, .prefix = 16 },
    };
    {
        var tb: [64]u8 = undefined;
        const hit = vnet.matchRoute(.{ 10, 1, 2, 3 }, &routes);
        const text = try std.fmt.bufPrint(&tb, "index={d}", .{if (hit) |i| @as(i64, @intCast(i)) else -1});
        try emitText(out, alloc, "vnet.match_route(10.1.2.3)", text);
    }
}
