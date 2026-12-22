//! AES-128-GCM 数据面加密（对齐 Rust `rlinker-core::crypto` / linker `AesGcmFast`）。
//!
//! - 密钥：`K = SHA256(password)[0..16]`；password = `machineId`
//! - 线格式：`[Nonce:12][Ciphertext:N][Tag:16]`，无 AAD
//! - Nonce：`TickCount64(8 LE) || TickCount(4 LE)`（由运行时填充）

const std = @import("std");

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const KEY_SIZE: usize = 16;

const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;

/// 从 password 派生 16 字节密钥（SHA256 前 16 字节）。
pub fn deriveKey(password: []const u8) [KEY_SIZE]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(password);
    var full: [32]u8 = undefined;
    h.final(&full);
    return full[0..KEY_SIZE].*;
}

/// 加密后的总长度。
pub fn encodedLen(plaintext_len: usize) usize {
    return NONCE_SIZE + plaintext_len + TAG_SIZE;
}

pub const SymmetricGcm = struct {
    key: [KEY_SIZE]u8,

    pub fn init(password: []const u8) SymmetricGcm {
        return .{ .key = deriveKey(password) };
    }

    pub fn fromKey(key: [KEY_SIZE]u8) SymmetricGcm {
        return .{ .key = key };
    }

    /// 用指定 nonce 加密，写入 `out`（`out.len >= encodedLen(pt.len)`），返回有效切片 `[nonce:12][ct][tag:16]`。
    pub fn encodeWithNonce(self: SymmetricGcm, nonce: [NONCE_SIZE]u8, plaintext: []const u8, out: []u8) []u8 {
        std.debug.assert(out.len >= encodedLen(plaintext.len));
        @memcpy(out[0..NONCE_SIZE], &nonce);
        const ct = out[NONCE_SIZE .. NONCE_SIZE + plaintext.len];
        var tag: [TAG_SIZE]u8 = undefined;
        Aes128Gcm.encrypt(ct, &tag, plaintext, "", nonce, self.key);
        @memcpy(out[NONCE_SIZE + plaintext.len .. NONCE_SIZE + plaintext.len + TAG_SIZE], &tag);
        return out[0..encodedLen(plaintext.len)];
    }

    /// 分配版加密（返回新分配的 `[nonce:12][ct][tag:16]`）。
    pub fn allocEncode(self: SymmetricGcm, alloc: std.mem.Allocator, nonce: [NONCE_SIZE]u8, plaintext: []const u8) ![]u8 {
        const out = try alloc.alloc(u8, encodedLen(plaintext.len));
        const used = self.encodeWithNonce(nonce, plaintext, out);
        return alloc.realloc(out, used.len) catch out[0..used.len];
    }

    /// 解密 `[nonce:12][ciphertext][tag:16]`，明文写入 `out`，返回有效切片；失败返回 null。
    pub fn decode(self: SymmetricGcm, encrypted: []const u8, out: []u8) ?[]u8 {
        if (encrypted.len < NONCE_SIZE + TAG_SIZE) return null;
        const nonce: [NONCE_SIZE]u8 = encrypted[0..NONCE_SIZE].*;
        const ct_len = encrypted.len - NONCE_SIZE - TAG_SIZE;
        const ct = encrypted[NONCE_SIZE .. NONCE_SIZE + ct_len];
        const tag: [TAG_SIZE]u8 = encrypted[NONCE_SIZE + ct_len ..][0..TAG_SIZE].*;
        if (out.len < ct_len) return null;
        Aes128Gcm.decrypt(out[0..ct_len], ct, tag, "", nonce, self.key) catch return null;
        return out[0..ct_len];
    }
};

const testing = std.testing;

test "crypto: deriveKey 与 Rust 向量一致" {
    // Rust: derive_key("machine-abc") —— 由 tools/align-core.ps1 与 Rust 端逐字节对比
    const k1 = deriveKey("machine-abc");
    const k2 = deriveKey("machine-abc");
    const k3 = deriveKey("machine-xyz");
    try testing.expectEqualSlices(u8, &k1, &k2);
    try testing.expect(!std.mem.eql(u8, &k1, &k3));
    // 固定期望值：SHA256("machine-abc")[0..16]（python hashlib + Rust 端向量双确认）
    try testing.expectEqualSlices(u8, &[_]u8{
        0xb2, 0x4d, 0x7a, 0xaa, 0x95, 0x0c, 0xc2, 0xda,
        0x9d, 0xb2, 0xfc, 0xac, 0x18, 0x0c, 0x77, 0x10,
    }, &k1);
}

test "crypto: 加解密往返 + 线格式" {
    const c = SymmetricGcm.init("machine-abc");
    const nonce: [NONCE_SIZE]u8 = @splat(7);
    const pt = "hello tunnel payload";
    var buf: [128]u8 = undefined;
    const enc = c.encodeWithNonce(nonce, pt, &buf);
    try testing.expectEqual(@as(usize, NONCE_SIZE + pt.len + TAG_SIZE), enc.len);
    try testing.expectEqualSlices(u8, &nonce, enc[0..NONCE_SIZE]);
    var dec_buf: [128]u8 = undefined;
    const dec = c.decode(enc, &dec_buf).?;
    try testing.expectEqualStrings(pt, dec);
    // 篡改 tag → 解密失败
    var bad: [128]u8 = undefined;
    @memcpy(bad[0..enc.len], enc);
    bad[enc.len - 1] ^= 0xFF;
    try testing.expect(c.decode(bad[0..enc.len], &dec_buf) == null);
    // 过短输入 → null
    try testing.expect(c.decode(enc[0 .. NONCE_SIZE + TAG_SIZE - 1], &dec_buf) == null);
}
