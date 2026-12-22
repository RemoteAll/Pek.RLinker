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

fn emit(out: *std.ArrayList(u8), alloc: std.mem.Allocator, key: []const u8, bytes: []const u8) !void {
    try out.appendSlice(alloc, key);
    try out.append(alloc, '=');
    for (bytes) |b| try out.print(alloc, "{x:0>2}", .{b});
    try out.append(alloc, '\n');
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
}
