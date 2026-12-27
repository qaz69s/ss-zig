//! 加密方法、密钥派生与 AEAD 封装。
//!
//! SIP004（经典 AEAD）：key = EVP_BytesToKey(password)，
//!   subkey = HKDF-SHA1(key, salt, "ss-subkey")。
//! SIP022（2022 版）：key = base64 PSK，
//!   subkey = BLAKE3.derive_key("shadowsocks 2022 session subkey", key || salt)。
//! 两者的 TCP nonce 都是 12 字节小端计数器，每次加/解密后 +1。
const std = @import("std");
const fast_gcm = @import("fast_gcm.zig");
const fast_chacha = @import("fast_chacha.zig");

const Aes128Gcm = fast_gcm.Aes128Gcm;
const Aes256Gcm = fast_gcm.Aes256Gcm;
pub const fast_gcm_aes128 = Aes128Gcm;
const ChaCha20Poly1305 = fast_chacha.ChaCha20Poly1305;
pub const XChaCha20Poly1305 = fast_chacha.XChaCha20Poly1305;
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

/// 预先展开好 AES 轮密钥与 GHASH 密钥幂的 AES-GCM 上下文。
///
/// std 的 `AesGcm.encrypt/decrypt` 每次调用都要重做 AES 密钥扩展、计算 H 及其幂；
/// SS 的 TCP 流每个 chunk 要做两次 AEAD（长度 + payload），所以把这些放到每条流
/// 初始化时做一次，之后每个 chunk 只拷贝一份 GHASH 模板。输出与 std 逐位一致。
pub fn GcmCtx(comptime Aes: type) type {
    const Ghash = std.crypto.onetimeauth.Ghash;
    const modes = std.crypto.core.modes;
    return struct {
        const Self = @This();
        pub const key_length = Aes.key_bits / 8;
        const Ctx = @TypeOf(Aes.initEnc(@as([key_length]u8, @splat(0))));

        aes: Ctx,
        /// 已算好全部 16 个 H 幂的 GHASH 初始状态。
        mac0: Ghash,
        h: [16]u8,

        pub fn init(key: [key_length]u8) Self {
            const aes = Aes.initEnc(key);
            var h: [16]u8 = undefined;
            aes.encrypt(&h, &@splat(0));
            return .{ .aes = aes, .h = h, .mac0 = Ghash.initForBlockCount(&h, 1 << 20) };
        }

        fn tagFor(self: *const Self, c: []const u8, j: *[16]u8, out: *[tag_len]u8) void {
            var mac = self.mac0;
            mac.update(c);
            mac.pad();
            var final_block: [16]u8 = undefined;
            std.mem.writeInt(u64, final_block[0..8], 0, .big);
            std.mem.writeInt(u64, final_block[8..16], @as(u64, c.len) * 8, .big);
            mac.update(&final_block);
            mac.final(out);
            var t: [16]u8 = undefined;
            std.mem.writeInt(u32, j[12..16], 1, .big);
            self.aes.encrypt(&t, j);
            for (out, t) |*o, x| o.* ^= x;
        }

        /// 原地加密（无附加数据）。
        pub fn seal(self: *const Self, data: []u8, tag: *[tag_len]u8, nonce: [12]u8) void {
            var j: [16]u8 = undefined;
            j[0..12].* = nonce;
            std.mem.writeInt(u32, j[12..16], 2, .big);
            modes.ctr(Ctx, self.aes, data, data, j, .big);
            self.tagFor(data, &j, tag);
        }

        /// 原地解密（无附加数据）。
        pub fn open(self: *const Self, data: []u8, tag: [tag_len]u8, nonce: [12]u8) !void {
            var j: [16]u8 = undefined;
            j[0..12].* = nonce;
            var computed: [tag_len]u8 = undefined;
            self.tagFor(data, &j, &computed);
            if (!std.crypto.timing_safe.eql([tag_len]u8, computed, tag)) return error.AuthenticationFailed;
            std.mem.writeInt(u32, j[12..16], 2, .big);
            modes.ctr(Ctx, self.aes, data, data, j, .big);
        }
    };
}

pub const Gcm128 = GcmCtx(std.crypto.core.aes.Aes128);
pub const Gcm256 = GcmCtx(std.crypto.core.aes.Aes256);

/// 一个方向上的 AEAD 状态（子密钥 + nonce 计数器）。
///
/// AES 方法在建流时就把轮密钥和 GHASH 密钥幂算好（快速实现或 std 回落实现），
/// 之后每个 chunk 只做 CTR + GHASH，不再重复密钥扩展。
pub const Aead = struct {
    kind: Kind,
    key: [max_key_len]u8,
    nonce: [12]u8 = @splat(0),
    ctx: Ctx = .none,

    const Fast128 = if (fast_gcm.compiled) fast_gcm.Ctx128 else void;
    const Fast256 = if (fast_gcm.compiled) fast_gcm.Ctx256 else void;
    const Ctx = union(enum) { none, aes128: Gcm128, aes256: Gcm256, fast128: Fast128, fast256: Fast256 };

    pub fn init(k: Kind, subkey: []const u8) Aead {
        var a: Aead = .{ .kind = k, .key = @splat(0) };
        @memcpy(a.key[0..subkey.len], subkey);
        switch (k) {
            .aes128gcm => a.ctx = if (fast_gcm.compiled and fast_gcm.available())
                .{ .fast128 = Fast128.init(a.key[0..16].*) }
            else
                .{ .aes128 = Gcm128.init(a.key[0..16].*) },
            .aes256gcm => a.ctx = if (fast_gcm.compiled and fast_gcm.available())
                .{ .fast256 = Fast256.init(a.key) }
            else
                .{ .aes256 = Gcm256.init(a.key) },
            .chacha20poly1305 => {},
        }
        return a;
    }

    /// 原地加密 data，tag 写到 tag，nonce 自增。
    pub fn seal(self: *Aead, data: []u8, tag: *[tag_len]u8) void {
        self.sealAt(data, tag, self.nonce);
        incNonce(&self.nonce);
    }

    /// 原地解密，nonce 自增（失败时也不再使用该流）。
    pub fn open(self: *Aead, data: []u8, tag: [tag_len]u8) !void {
        defer incNonce(&self.nonce);
        try self.openAt(data, tag, self.nonce);
    }

    /// 指定 nonce 原地加密（UDP 2022 AES：nonce 来自包头）。
    pub fn sealAt(self: *const Aead, data: []u8, tag: *[tag_len]u8, nonce: [12]u8) void {
        switch (self.ctx) {
            .none => sealWith(self.kind, &self.key, nonce, data, tag),
            .aes128 => |*c| c.seal(data, tag, nonce),
            .aes256 => |*c| c.seal(data, tag, nonce),
            .fast128 => |*c| if (fast_gcm.compiled) c.encrypt(data, tag, data, &.{}, nonce) else unreachable,
            .fast256 => |*c| if (fast_gcm.compiled) c.encrypt(data, tag, data, &.{}, nonce) else unreachable,
        }
    }

    /// 指定 nonce 原地解密。
    pub fn openAt(self: *const Aead, data: []u8, tag: [tag_len]u8, nonce: [12]u8) !void {
        switch (self.ctx) {
            .none => try openWith(self.kind, &self.key, nonce, data, tag),
            .aes128 => |*c| try c.open(data, tag, nonce),
            .aes256 => |*c| try c.open(data, tag, nonce),
            .fast128 => |*c| if (fast_gcm.compiled) try c.decrypt(data, data, tag, &.{}, nonce) else unreachable,
            .fast256 => |*c| if (fast_gcm.compiled) try c.decrypt(data, data, tag, &.{}, nonce) else unreachable,
        }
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
    /// 2022 AES UDP 独立头用的 AES-ECB(PSK) 上下文，建配置时展开一次。
    hdr: Hdr = .none,

    const A128 = std.crypto.core.aes.Aes128;
    const A256 = std.crypto.core.aes.Aes256;
    pub const Hdr = union(enum) {
        none,
        a128: struct { enc: @TypeOf(A128.initEnc(@splat(0))), dec: @TypeOf(A128.initDec(@splat(0))) },
        a256: struct { enc: @TypeOf(A256.initEnc(@splat(0))), dec: @TypeOf(A256.initDec(@splat(0))) },
    };

    pub fn hdrEncrypt(c: *const Config, blk: *[16]u8) void {
        const src = blk.*;
        switch (c.hdr) {
            .a128 => |*h| h.enc.encrypt(blk, &src),
            .a256 => |*h| h.enc.encrypt(blk, &src),
            .none => unreachable,
        }
    }

    pub fn hdrDecrypt(c: *const Config, blk: *[16]u8) void {
        const src = blk.*;
        switch (c.hdr) {
            .a128 => |*h| h.dec.decrypt(blk, &src),
            .a256 => |*h| h.dec.decrypt(blk, &src),
            .none => unreachable,
        }
    }

    pub fn init(method: Method, password: []const u8) !Config {
        var c: Config = .{ .method = method };
        const kl = method.keyLen();
        if (method.is2022()) {
            const dec = std.base64.standard.Decoder;
            const n = dec.calcSizeForSlice(password) catch return error.InvalidPsk;
            if (n != kl) return error.InvalidPskLength;
            dec.decode(c.key[0..kl], password) catch return error.InvalidPsk;
            switch (method) {
                .blake3_aes_128_gcm => c.hdr = .{ .a128 = .{ .enc = A128.initEnc(c.key[0..16].*), .dec = A128.initDec(c.key[0..16].*) } },
                .blake3_aes_256_gcm => c.hdr = .{ .a256 = .{ .enc = A256.initEnc(c.key), .dec = A256.initDec(c.key) } },
                else => {},
            }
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

test "cached gcm matches std" {
    const Std128 = std.crypto.aead.aes_gcm.Aes128Gcm;
    const Std256 = std.crypto.aead.aes_gcm.Aes256Gcm;
    var prng = std.Random.DefaultPrng.init(1);
    const r = prng.random();
    var m: [70000]u8 = undefined;
    r.bytes(&m);
    const lens = [_]usize{ 0, 1, 2, 15, 16, 17, 100, 352, 1400, 5248, 16383, 16384, 65535, 70000 };
    var k32: [32]u8 = undefined;
    r.bytes(&k32);
    var nonce: [12]u8 = undefined;
    r.bytes(&nonce);
    const g128 = Gcm128.init(k32[0..16].*);
    const g256 = Gcm256.init(k32);
    for (lens) |len| {
        var a: [70000]u8 = undefined;
        var b: [70000]u8 = undefined;
        var ta: [16]u8 = undefined;
        var tb: [16]u8 = undefined;
        // 128
        Std128.encrypt(a[0..len], &ta, m[0..len], &.{}, nonce, k32[0..16].*);
        @memcpy(b[0..len], m[0..len]);
        g128.seal(b[0..len], &tb, nonce);
        try std.testing.expectEqualSlices(u8, a[0..len], b[0..len]);
        try std.testing.expectEqualSlices(u8, &ta, &tb);
        try g128.open(b[0..len], tb, nonce);
        try std.testing.expectEqualSlices(u8, m[0..len], b[0..len]);
        // 256
        Std256.encrypt(a[0..len], &ta, m[0..len], &.{}, nonce, k32);
        @memcpy(b[0..len], m[0..len]);
        g256.seal(b[0..len], &tb, nonce);
        try std.testing.expectEqualSlices(u8, a[0..len], b[0..len]);
        try std.testing.expectEqualSlices(u8, &ta, &tb);
        tb[3] ^= 1;
        try std.testing.expectError(error.AuthenticationFailed, g256.open(b[0..len], tb, nonce));
    }
}

test "aead (cached contexts) matches std one-shot" {
    const S128 = std.crypto.aead.aes_gcm.Aes128Gcm;
    const S256 = std.crypto.aead.aes_gcm.Aes256Gcm;
    const SC = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    var prng = std.Random.DefaultPrng.init(3);
    const r = prng.random();
    var key: [32]u8 = undefined;
    r.bytes(&key);
    inline for (.{ Kind.aes128gcm, Kind.aes256gcm, Kind.chacha20poly1305 }) |k| {
        var a = Aead.init(k, key[0..if (k == .aes128gcm) 16 else 32]);
        var b = a;
        for ([_]usize{ 2, 0, 1, 100, 1400, 16383, 65535 }) |len| {
            var m: [65535]u8 = undefined;
            r.bytes(m[0..len]);
            var c1: [65535]u8 = undefined;
            var t1: [16]u8 = undefined;
            const nonce = a.nonce;
            switch (k) {
                .aes128gcm => S128.encrypt(c1[0..len], &t1, m[0..len], &.{}, nonce, key[0..16].*),
                .aes256gcm => S256.encrypt(c1[0..len], &t1, m[0..len], &.{}, nonce, key),
                .chacha20poly1305 => SC.encrypt(c1[0..len], &t1, m[0..len], &.{}, nonce, key),
            }
            var c2 = m;
            var t2: [16]u8 = undefined;
            a.seal(c2[0..len], &t2);
            try std.testing.expectEqualSlices(u8, c1[0..len], c2[0..len]);
            try std.testing.expectEqualSlices(u8, &t1, &t2);
            try b.open(c2[0..len], t2);
            try std.testing.expectEqualSlices(u8, m[0..len], c2[0..len]);
        }
    }
}

test "2022 psk" {
    const c = try Config.init(.blake3_aes_128_gcm, "AAAAAAAAAAAAAAAAAAAAAA==");
    try std.testing.expectEqual(@as(u8, 0), c.key[0]);
    try std.testing.expectError(error.InvalidPskLength, Config.init(.blake3_aes_256_gcm, "AAAAAAAAAAAAAAAAAAAAAA=="));
}
