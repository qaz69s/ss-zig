//! 加密方法、密钥派生与 AEAD 封装。
//!
//! SIP004（经典 AEAD）：key = EVP_BytesToKey(password)，
//!   subkey = HKDF-SHA1(key, salt, "ss-subkey")。
//! SIP022（2022 版）：key = base64 PSK，
//!   subkey = BLAKE3.derive_key("shadowsocks 2022 session subkey", key || salt)。
//! 两者的 TCP nonce 都是 12 字节小端计数器，每次加/解密后 +1。
const std = @import("std");
const fast_gcm = @import("fast_gcm.zig");

const Aes128Gcm = fast_gcm.Aes128Gcm;
const Aes256Gcm = fast_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
pub const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const HkdfSha1 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.HmacSha1);
const Md5 = std.crypto.hash.Md5;
const Blake3 = std.crypto.hash.Blake3;

pub const tag_len = 16;
pub const max_key_len = 32;

pub const Kind = enum { aes128gcm, aes256gcm, chacha20poly1305 };

pub const Method = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_ietf_poly1305,
    blake3_aes_128_gcm,
    blake3_aes_256_gcm,
    blake3_chacha20_poly1305,

    const names = [_]struct { []const u8, Method }{
        .{ "aes-128-gcm", .aes_128_gcm },
        .{ "aes-256-gcm", .aes_256_gcm },
        .{ "chacha20-ietf-poly1305", .chacha20_ietf_poly1305 },
        .{ "chacha20-poly1305", .chacha20_ietf_poly1305 },
        .{ "2022-blake3-aes-128-gcm", .blake3_aes_128_gcm },
        .{ "2022-blake3-aes-256-gcm", .blake3_aes_256_gcm },
        .{ "2022-blake3-chacha20-poly1305", .blake3_chacha20_poly1305 },
    };

    pub fn fromName(s: []const u8) ?Method {
        for (names) |n| if (std.ascii.eqlIgnoreCase(n[0], s)) return n[1];
        return null;
    }

    pub fn name(m: Method) []const u8 {
        return switch (m) {
            .aes_128_gcm => "aes-128-gcm",
            .aes_256_gcm => "aes-256-gcm",
            .chacha20_ietf_poly1305 => "chacha20-ietf-poly1305",
            .blake3_aes_128_gcm => "2022-blake3-aes-128-gcm",
            .blake3_aes_256_gcm => "2022-blake3-aes-256-gcm",
            .blake3_chacha20_poly1305 => "2022-blake3-chacha20-poly1305",
        };
    }

    pub fn keyLen(m: Method) usize {
        return switch (m) {
            .aes_128_gcm, .blake3_aes_128_gcm => 16,
            else => 32,
        };
    }

    pub fn saltLen(m: Method) usize {
        return m.keyLen();
    }

    pub fn is2022(m: Method) bool {
        return switch (m) {
            .blake3_aes_128_gcm, .blake3_aes_256_gcm, .blake3_chacha20_poly1305 => true,
            else => false,
        };
    }

    pub fn kind(m: Method) Kind {
        return switch (m) {
            .aes_128_gcm, .blake3_aes_128_gcm => .aes128gcm,
            .aes_256_gcm, .blake3_aes_256_gcm => .aes256gcm,
            .chacha20_ietf_poly1305, .blake3_chacha20_poly1305 => .chacha20poly1305,
        };
    }

    /// TCP 单个 payload chunk 的最大明文长度。
    pub fn maxPayload(m: Method) usize {
        return if (m.is2022()) 0xFFFF else 0x3FFF;
    }

    pub const list = "aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305";
};

fn incNonce(n: *[12]u8) void {
    for (n) |*b| {
        b.* +%= 1;
        if (b.* != 0) return;
    }
}

/// 一个方向上的 AEAD 状态（子密钥 + nonce 计数器）。
pub const Aead = struct {
    kind: Kind,
    key: [max_key_len]u8,
    nonce: [12]u8 = @splat(0),

    pub fn init(k: Kind, subkey: []const u8) Aead {
        var a: Aead = .{ .kind = k, .key = @splat(0) };
        @memcpy(a.key[0..subkey.len], subkey);
        return a;
    }

    /// 原地加密 data，tag 写到 tag，nonce 自增。
    pub fn seal(self: *Aead, data: []u8, tag: *[tag_len]u8) void {
        sealWith(self.kind, &self.key, self.nonce, data, tag);
        incNonce(&self.nonce);
    }

    /// 原地解密，nonce 自增（失败时也不再使用该流）。
    pub fn open(self: *Aead, data: []u8, tag: [tag_len]u8) !void {
        defer incNonce(&self.nonce);
        try openWith(self.kind, &self.key, self.nonce, data, tag);
    }
};

pub fn sealWith(k: Kind, key: *const [max_key_len]u8, nonce: [12]u8, data: []u8, tag: *[tag_len]u8) void {
    switch (k) {
        .aes128gcm => Aes128Gcm.encrypt(data, tag, data, &.{}, nonce, key[0..16].*),
        .aes256gcm => Aes256Gcm.encrypt(data, tag, data, &.{}, nonce, key.*),
        .chacha20poly1305 => ChaCha20Poly1305.encrypt(data, tag, data, &.{}, nonce, key.*),
    }
}

pub fn openWith(k: Kind, key: *const [max_key_len]u8, nonce: [12]u8, data: []u8, tag: [tag_len]u8) !void {
    switch (k) {
        .aes128gcm => try Aes128Gcm.decrypt(data, data, tag, &.{}, nonce, key[0..16].*),
        .aes256gcm => try Aes256Gcm.decrypt(data, data, tag, &.{}, nonce, key.*),
        .chacha20poly1305 => try ChaCha20Poly1305.decrypt(data, data, tag, &.{}, nonce, key.*),
    }
}

/// 全局配置：方法 + 主密钥（经典方法为 EVP_BytesToKey 结果，2022 为 PSK）。
pub const Config = struct {
    method: Method,
    key: [max_key_len]u8 = @splat(0),

    pub fn init(method: Method, password: []const u8) !Config {
        var c: Config = .{ .method = method };
        const kl = method.keyLen();
        if (method.is2022()) {
            const dec = std.base64.standard.Decoder;
            const n = dec.calcSizeForSlice(password) catch return error.InvalidPsk;
            if (n != kl) return error.InvalidPskLength;
            dec.decode(c.key[0..kl], password) catch return error.InvalidPsk;
        } else {
            evpBytesToKey(password, c.key[0..kl]);
        }
        return c;
    }

    pub fn keySlice(c: *const Config) []const u8 {
        return c.key[0..c.method.keyLen()];
    }

    /// 由 salt（或 2022 UDP 的 session id）派生子密钥。
    pub fn deriveSubkey(c: *const Config, salt: []const u8) [max_key_len]u8 {
        var out: [max_key_len]u8 = @splat(0);
        const kl = c.method.keyLen();
        if (c.method.is2022()) {
            var h = Blake3.initKdf("shadowsocks 2022 session subkey", .{});
            h.update(c.keySlice());
            h.update(salt);
            h.final(out[0..kl]);
        } else {
            const prk = HkdfSha1.extract(salt, c.keySlice());
            HkdfSha1.expand(out[0..kl], "ss-subkey", prk);
        }
        return out;
    }

    pub fn sessionAead(c: *const Config, salt: []const u8) Aead {
        const sk = c.deriveSubkey(salt);
        return Aead.init(c.method.kind(), sk[0..c.method.keyLen()]);
    }
};

/// OpenSSL EVP_BytesToKey(MD5, 无 salt, 1 轮)。
pub fn evpBytesToKey(password: []const u8, out: []u8) void {
    var prev: [Md5.digest_length]u8 = undefined;
    var off: usize = 0;
    var first = true;
    while (off < out.len) {
        var h = Md5.init(.{});
        if (!first) h.update(&prev);
        h.update(password);
        h.final(&prev);
        first = false;
        const n = @min(prev.len, out.len - off);
        @memcpy(out[off..][0..n], prev[0..n]);
        off += n;
    }
}

test "evp bytes to key" {
    // 与 shadowsocks-libev / python 实现一致的已知值。
    var k: [16]u8 = undefined;
    evpBytesToKey("foobar", &k);
    var expect: [16]u8 = undefined;
    Md5.hash("foobar", &expect, .{});
    try std.testing.expectEqualSlices(u8, &expect, &k);
    var k32: [32]u8 = undefined;
    evpBytesToKey("foobar", &k32);
    try std.testing.expectEqualSlices(u8, &expect, k32[0..16]);
}

test "nonce increment" {
    var n: [12]u8 = @splat(0);
    n[0] = 0xff;
    incNonce(&n);
    try std.testing.expectEqual(@as(u8, 0), n[0]);
    try std.testing.expectEqual(@as(u8, 1), n[1]);
}

test "aead roundtrip in place" {
    inline for (.{ Kind.aes128gcm, Kind.aes256gcm, Kind.chacha20poly1305 }) |k| {
        var key: [32]u8 = @splat(7);
        var a = Aead.init(k, key[0..if (k == .aes128gcm) 16 else 32]);
        var b = a;
        var data = "hello shadowsocks".*;
        var tag: [16]u8 = undefined;
        a.seal(&data, &tag);
        try b.open(&data, tag);
        try std.testing.expectEqualStrings("hello shadowsocks", &data);
        key[0] = 1;
    }
}

test "2022 psk" {
    const c = try Config.init(.blake3_aes_128_gcm, "AAAAAAAAAAAAAAAAAAAAAA==");
    try std.testing.expectEqual(@as(u8, 0), c.key[0]);
    try std.testing.expectError(error.InvalidPskLength, Config.init(.blake3_aes_256_gcm, "AAAAAAAAAAAAAAAAAAAAAA=="));
}
