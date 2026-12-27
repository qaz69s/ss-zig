//! AES-GCM fast path for AArch64 (Crypto Extensions) and x86_64 (AES-NI + PCLMULQDQ).
//! Originally the anytls-zig AArch64 patch; ss-zig adds the x86_64 port (same
//! one-pass structure: 8-block CTR interleaved with 8-block aggregated GHASH).
//!
//! Drop-in replacement for `std.crypto.aead.aes_gcm.Aes{128,256}Gcm`
//! (same `encrypt`/`decrypt` signature, bit-identical output).
//!
//! The fast path is selected at runtime (HWCAP_AES + HWCAP_PMULL on Linux),
//! so even a `-Dcpu=baseline` AArch64 binary uses the Crypto Extensions when
//! the CPU has them; when it is built for a CPU that has them (e.g.
//! `-Dcpu=neoverse_n1`) the check is resolved at compile time. Everywhere
//! else (x86_64, other backends, CPUs without the extension) the std
//! implementation is used.
//!
//! Why: std's AArch64 path issues `aese` with a zero key followed by a
//! separate `eor` with the round key (no AESE/AESMC fusion with the key) and
//! its GHASH keeps the state in 128-bit integers (general-purpose register
//! pairs), moving every operand between GPRs and SIMD registers around each
//! `pmull`. Here the whole thing stays in vector registers, CTR runs 8 blocks
//! at a time and GHASH aggregates 8 blocks per reduction. About 4.5x faster
//! than std on Neoverse V2 (16 KiB records: ~4.5-5 GB/s vs ~1.05 GB/s).
const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;
const crypto = std.crypto;

/// The fast code can be compiled for this target (the instructions are
/// enabled per asm block with `.arch_extension`).
const is_arm = builtin.cpu.arch == .aarch64;
const is_x86 = builtin.cpu.arch == .x86_64;
pub const compiled = (is_arm or is_x86) and builtin.zig_backend == .stage2_llvm;
/// When the compiler itself emits VEX/EVEX code, our asm must be VEX encoded
/// too: mixing legacy-SSE `aesenc`/`pclmulqdq` with dirty upper vector state
/// is catastrophically slow on some Intel cores (measured ~20 MB/s instead of
/// ~3.5 GB/s on a Xeon Platinum 8573C).
const use_vex = is_x86 and builtin.cpu.has(.x86, .avx);

/// x86_64 built for a CPU with VAES + VPCLMULQDQ (e.g. `-Dcpu=x86_64_v4` /
/// native on Ice Lake+, Zen 3+... Zen 4): the 8-block loop runs on 256-bit
/// registers, two blocks per AES / carry-less multiply instruction.
const use_vaes = is_x86 and compiled and use_vex and builtin.cpu.has(.x86, .vaes) and
    builtin.cpu.has(.x86, .vpclmulqdq) and builtin.cpu.has(.x86, .avx2);

/// Known at compile time to be usable.
const static_ok = compiled and (if (is_arm)
    builtin.cpu.has(.aarch64, .aes)
else
    builtin.cpu.has(.x86, .aes) and builtin.cpu.has(.x86, .pclmul));

var runtime_state: std.atomic.Value(u8) = .init(0); // 0 unknown, 1 no, 2 yes

/// True when the fast AES-GCM path runs on this CPU.
pub fn available() bool {
    if (static_ok) return true;
    if (!compiled) return false;
    if (is_arm and builtin.os.tag != .linux) return false;
    const st = runtime_state.load(.monotonic);
    if (st != 0) return st == 2;
    const ok = if (is_arm) blk: {
        const hwcap = std.os.linux.getauxval(std.elf.AT.HWCAP);
        const hwcap_aes = 1 << 3;
        const hwcap_pmull = 1 << 4;
        break :blk hwcap & hwcap_aes != 0 and hwcap & hwcap_pmull != 0;
    } else blk: {
        // CPUID.1:ECX bit 25 = AES, bit 1 = PCLMULQDQ, bit 27 = OSXSAVE (unused: SSE only).
        const ecx = cpuid1Ecx();
        break :blk (ecx >> 25) & 1 != 0 and (ecx >> 1) & 1 != 0;
    };
    runtime_state.store(if (ok) 2 else 1, .monotonic);
    return ok;
}

fn cpuid1Ecx() u32 {
    if (!is_x86) return 0;
    var eax: u32 = 1;
    var ebx: u32 = undefined;
    var ecx: u32 = 0;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (eax),
          [_] "{ecx}" (ecx),
    );
    return ecx;
}

/// Cached per-key contexts (only valid to use when `available()`).
pub const Ctx128 = AesGcm(crypto.core.aes.Aes128).Ctx;
pub const Ctx256 = AesGcm(crypto.core.aes.Aes256).Ctx;

pub const Aes128Gcm = if (compiled) Dispatch(crypto.core.aes.Aes128, crypto.aead.aes_gcm.Aes128Gcm) else crypto.aead.aes_gcm.Aes128Gcm;
pub const Aes256Gcm = if (compiled) Dispatch(crypto.core.aes.Aes256, crypto.aead.aes_gcm.Aes256Gcm) else crypto.aead.aes_gcm.Aes256Gcm;

fn Dispatch(comptime Aes: type, comptime Std: type) type {
    const Fast = AesGcm(Aes);
    return struct {
        pub const tag_length = 16;
        pub const nonce_length = 12;
        pub const key_length = Aes.key_bits / 8;
        pub const FastCtx = Fast.Ctx;

        pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) void {
            if (available()) Fast.encrypt(c, tag, m, ad, npub, key) else Std.encrypt(c, tag, m, ad, npub, key);
        }

        pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) crypto.errors.AuthenticationError!void {
            return if (available()) Fast.decrypt(m, c, tag, ad, npub, key) else Std.decrypt(m, c, tag, ad, npub, key);
        }
    };
}

/// Per-direction cache of the expanded key for an AEAD type: re-expanded only
/// when the key changes (new connection / TLS KeyUpdate). For types other than
/// the fast AES-GCM ones it just forwards to the one-shot functions.
pub fn KeyCache(comptime T: type) type {
    if (!@hasDecl(T, "FastCtx")) return struct {
        pub inline fn encrypt(_: *@This(), key: [T.key_length]u8, c: []u8, tag: *[T.tag_length]u8, m: []const u8, ad: []const u8, npub: [T.nonce_length]u8) void {
            T.encrypt(c, tag, m, ad, npub, key);
        }
        pub inline fn decrypt(_: *@This(), key: [T.key_length]u8, m: []u8, c: []const u8, tag: [T.tag_length]u8, ad: []const u8, npub: [T.nonce_length]u8) crypto.errors.AuthenticationError!void {
            return T.decrypt(m, c, tag, ad, npub, key);
        }
    };
    return struct {
        key: [T.key_length]u8 = undefined,
        ctx: T.FastCtx = undefined,
        valid: bool = false,

        fn get(self: *@This(), key: *const [T.key_length]u8) *const T.FastCtx {
            if (!self.valid or !mem.eql(u8, &self.key, key)) {
                self.key = key.*;
                self.ctx = T.FastCtx.init(key.*);
                self.valid = true;
            }
            return &self.ctx;
        }

        pub fn encrypt(self: *@This(), key: [T.key_length]u8, c: []u8, tag: *[T.tag_length]u8, m: []const u8, ad: []const u8, npub: [T.nonce_length]u8) void {
            if (!available()) return T.encrypt(c, tag, m, ad, npub, key);
            self.get(&key).encrypt(c, tag, m, ad, npub);
        }

        pub fn decrypt(self: *@This(), key: [T.key_length]u8, m: []u8, c: []const u8, tag: [T.tag_length]u8, ad: []const u8, npub: [T.nonce_length]u8) crypto.errors.AuthenticationError!void {
            if (!available()) return T.decrypt(m, c, tag, ad, npub, key);
            return self.get(&key).decrypt(m, c, tag, ad, npub);
        }
    };
}

const V = @Vector(16, u8);
const V64 = @Vector(2, u64);

// ---- AArch64 primitives
inline fn aesRound(st: V, rk: V) V {
    return asm (
        \\ .arch_extension aes
        \\ aese  %[o].16b, %[k].16b
        \\ aesmc %[o].16b, %[o].16b
        : [o] "=w" (-> V),
        : [i] "0" (st),
          [k] "w" (rk),
    );
}

inline fn aesLast(st: V, rk: V) V {
    return asm (
        \\ .arch_extension aes
        \\ aese  %[o].16b, %[k].16b
        : [o] "=w" (-> V),
        : [i] "0" (st),
          [k] "w" (rk),
    );
}

// ---- x86_64 primitives
inline fn aesEnc(st: V, rk: V) V {
    if (use_vex) return asm ("vaesenc %[k], %[s], %[o]"
        : [o] "=x" (-> V),
        : [s] "x" (st),
          [k] "x" (rk),
    );
    return asm ("aesenc %[k], %[o]"
        : [o] "=x" (-> V),
        : [i] "0" (st),
          [k] "x" (rk),
    );
}

inline fn aesEncLast(st: V, rk: V) V {
    if (use_vex) return asm ("vaesenclast %[k], %[s], %[o]"
        : [o] "=x" (-> V),
        : [s] "x" (st),
          [k] "x" (rk),
    );
    return asm ("aesenclast %[k], %[o]"
        : [o] "=x" (-> V),
        : [i] "0" (st),
          [k] "x" (rk),
    );
}

/// 64x64 -> 128 carry-less multiply of the low lanes.
inline fn pmullLo(a: V64, b: V64) V64 {
    if (use_vex) {
        return asm ("vpclmulqdq $0x00, %[b], %[a], %[o]"
            : [o] "=x" (-> V64),
            : [a] "x" (a),
              [b] "x" (b),
        );
    } else if (is_x86) {
        return asm ("pclmulqdq $0x00, %[b], %[o]"
            : [o] "=x" (-> V64),
            : [i] "0" (a),
              [b] "x" (b),
        );
    } else return asm (
        \\ .arch_extension aes
        \\ pmull %[o].1q, %[a].1d, %[b].1d
        : [o] "=w" (-> V64),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

/// 64x64 -> 128 carry-less multiply of the high lanes.
inline fn pmullHi(a: V64, b: V64) V64 {
    if (use_vex) {
        return asm ("vpclmulqdq $0x11, %[b], %[a], %[o]"
            : [o] "=x" (-> V64),
            : [a] "x" (a),
              [b] "x" (b),
        );
    } else if (is_x86) {
        return asm ("pclmulqdq $0x11, %[b], %[o]"
            : [o] "=x" (-> V64),
            : [i] "0" (a),
              [b] "x" (b),
        );
    } else return asm (
        \\ .arch_extension aes
        \\ pmull2 %[o].1q, %[a].2d, %[b].2d
        : [o] "=w" (-> V64),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

// ---- x86_64 VAES / VPCLMULQDQ (256-bit) primitives
const W = @Vector(32, u8);
const W64 = @Vector(4, u64);

inline fn aesEncW(st: W, rk: W) W {
    return asm ("vaesenc %[k], %[s], %[o]"
        : [o] "=x" (-> W),
        : [s] "x" (st),
          [k] "x" (rk),
    );
}

inline fn aesEncLastW(st: W, rk: W) W {
    return asm ("vaesenclast %[k], %[s], %[o]"
        : [o] "=x" (-> W),
        : [s] "x" (st),
          [k] "x" (rk),
    );
}

inline fn clmulLoW(a: W64, b: W64) W64 {
    return asm ("vpclmulqdq $0x00, %[b], %[a], %[o]"
        : [o] "=x" (-> W64),
        : [a] "x" (a),
          [b] "x" (b),
    );
}

inline fn clmulHiW(a: W64, b: W64) W64 {
    return asm ("vpclmulqdq $0x11, %[b], %[a], %[o]"
        : [o] "=x" (-> W64),
        : [a] "x" (a),
          [b] "x" (b),
    );
}

inline fn dupW(v: V) W {
    return @shuffle(u8, v, undefined, [32]i32{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 });
}

inline fn pairW(a: V, b: V) W {
    return @shuffle(u8, a, b, [32]i32{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, -1, -2, -3, -4, -5, -6, -7, -8, -9, -10, -11, -12, -13, -14, -15, -16 });
}

inline fn pair64(a: V64, b: V64) W64 {
    return @shuffle(u64, a, b, [4]i32{ 0, 1, -1, -2 });
}

/// Byte-reverse each 128-bit lane (GHASH big-endian block order).
inline fn revW(w: W) W64 {
    return @bitCast(@shuffle(u8, w, undefined, [32]i32{ 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16 }));
}

/// 8 blocks as they flow through the bulk loop.
const Chunk = if (use_vaes) [4]W else [8]V;

inline fn loadChunk(p: *const [128]u8) Chunk {
    var c: Chunk = undefined;
    const n = c.len;
    const sz = 128 / n;
    inline for (0..n) |j| c[j] = p[j * sz ..][0..sz].*;
    return c;
}

inline fn storeChunk(p: *[128]u8, c: *const Chunk) void {
    const n = c.len;
    const sz = 128 / n;
    inline for (0..n) |j| p[j * sz ..][0..sz].* = c[j];
}

inline fn swap(x: V64) V64 {
    return @shuffle(u64, x, undefined, [2]i32{ 1, 0 });
}

/// Load 16 bytes as the big-endian 128-bit integer std's GHASH uses
/// (lane 0 = low 64 bits).
inline fn loadBe(p: *const [16]u8) V64 {
    const v: V = p.*;
    const r = @shuffle(u8, v, undefined, [16]i32{ 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 });
    return @bitCast(r);
}

inline fn revV(v: V) V64 {
    return @bitCast(@shuffle(u8, v, undefined, [16]i32{ 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 }));
}

inline fn storeBe(p: *[16]u8, x: V64) void {
    const v: V = @bitCast(x);
    p.* = @shuffle(u8, v, undefined, [16]i32{ 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 });
}

/// Unreduced 256-bit product accumulator (schoolbook: lo, mid, hi).
const Acc = struct {
    lo: V64 = @splat(0),
    mid: V64 = @splat(0),
    hi: V64 = @splat(0),

    /// acc += x * h, with hs = swap(h) precomputed.
    inline fn mulAdd(a: *Acc, x: V64, h: V64, hs: V64) void {
        a.lo ^= pmullLo(x, h);
        a.hi ^= pmullHi(x, h);
        a.mid ^= pmullLo(x, hs) ^ pmullHi(x, hs);
    }

    /// Same reduction as std.crypto.ghash_polyval (shifted-key GHASH).
    inline fn reduce(a: Acc) V64 {
        const p64: V64 = .{ 0xc200000000000000, 0 };
        const lo: V64 = .{ a.lo[0], a.lo[1] ^ a.mid[0] };
        const hi: V64 = .{ a.hi[0] ^ a.mid[1], a.hi[1] };
        const t = pmullLo(lo, p64);
        const b = swap(lo) ^ t;
        const c = pmullLo(b, p64);
        const d = swap(b) ^ c;
        return d ^ hi;
    }
};

fn gfMul(x: V64, h: V64) V64 {
    var a: Acc = .{};
    a.mulAdd(x, h, swap(h));
    return a.reduce();
}

const Ghash = struct {
    /// h[i] = H^(i+1), hs[i] = swap(h[i]).
    h: [8]V64,
    hs: [8]V64,
    acc: V64 = @splat(0),

    fn init(key: *const [16]u8) Ghash {
        var hh = mem.readInt(u128, key, .big);
        // Shift the key by 1 bit to the left & reduce (as std does for GCM).
        const carry = ((@as(u128, 0xc2) << 120) | 1) & (@as(u128, 0) -% (hh >> 127));
        hh = (hh << 1) ^ carry;
        var g: Ghash = undefined;
        g.acc = @splat(0);
        g.h[0] = @bitCast(hh);
        for (1..8) |i| g.h[i] = gfMul(g.h[i - 1], g.h[0]);
        for (0..8) |i| g.hs[i] = swap(g.h[i]);
        return g;
    }

    inline fn block(g: *Ghash, x: V64) void {
        var a: Acc = .{};
        a.mulAdd(g.acc ^ x, g.h[0], g.hs[0]);
        g.acc = a.reduce();
    }

    /// 8 blocks already in registers (as loaded from memory), one reduction.
    inline fn blocks8v(g: *Ghash, v: *const Chunk) void {
        if (use_vaes) {
            // Block pair k = blocks 2k, 2k+1 times H^(8-2k), H^(7-2k).
            var lo: W64 = @splat(0);
            var hi: W64 = @splat(0);
            var mid: W64 = @splat(0);
            inline for (0..4) |k| {
                var x = revW(v[k]);
                if (k == 0) x ^= pair64(g.acc, @splat(0));
                const h = pair64(g.h[7 - 2 * k], g.h[6 - 2 * k]);
                const hs = pair64(g.hs[7 - 2 * k], g.hs[6 - 2 * k]);
                lo ^= clmulLoW(x, h);
                hi ^= clmulHiW(x, h);
                mid ^= clmulLoW(x, hs) ^ clmulHiW(x, hs);
            }
            const a: Acc = .{
                .lo = @shuffle(u64, lo, undefined, [2]i32{ 0, 1 }) ^ @shuffle(u64, lo, undefined, [2]i32{ 2, 3 }),
                .hi = @shuffle(u64, hi, undefined, [2]i32{ 0, 1 }) ^ @shuffle(u64, hi, undefined, [2]i32{ 2, 3 }),
                .mid = @shuffle(u64, mid, undefined, [2]i32{ 0, 1 }) ^ @shuffle(u64, mid, undefined, [2]i32{ 2, 3 }),
            };
            g.acc = a.reduce();
            return;
        }
        var a: Acc = .{};
        a.mulAdd(g.acc ^ revV(v[0]), g.h[7], g.hs[7]);
        inline for (1..8) |j| a.mulAdd(revV(v[j]), g.h[7 - j], g.hs[7 - j]);
        g.acc = a.reduce();
    }

    /// Any length; a partial last block is zero padded.
    fn update(g: *Ghash, m: []const u8) void {
        var i: usize = 0;
        while (i + 128 <= m.len) : (i += 128) {
            const c = loadChunk(m[i..][0..128]);
            g.blocks8v(&c);
        }
        while (i + 16 <= m.len) : (i += 16) g.block(loadBe(m[i..][0..16]));
        if (i < m.len) {
            var last: [16]u8 = @splat(0);
            @memcpy(last[0 .. m.len - i], m[i..]);
            g.block(loadBe(&last));
        }
    }
};

fn AesGcm(comptime Aes: type) type {
    const rounds = Aes.rounds;
    return struct {
        pub const tag_length = 16;
        pub const nonce_length = 12;
        pub const key_length = Aes.key_bits / 8;

        const Keys = [rounds + 1]V;

        fn expand(key: [key_length]u8) Keys {
            const ctx = Aes.initEnc(key);
            var ks: Keys = undefined;
            inline for (0..rounds + 1) |i| ks[i] = @bitCast(ctx.key_schedule.round_keys[i].toBytes());
            return ks;
        }

        /// N blocks through all rounds, interleaved.
        inline fn encN(comptime N: usize, ks: *const Keys, s: *[N]V) void {
            if (is_x86) {
                inline for (0..N) |j| s[j] ^= ks[0];
                inline for (1..rounds) |r| {
                    inline for (0..N) |j| s[j] = aesEnc(s[j], ks[r]);
                }
                inline for (0..N) |j| s[j] = aesEncLast(s[j], ks[rounds]);
            } else {
                inline for (0..rounds - 1) |r| {
                    inline for (0..N) |j| s[j] = aesRound(s[j], ks[r]);
                }
                inline for (0..N) |j| s[j] = aesLast(s[j], ks[rounds - 1]) ^ ks[rounds];
            }
        }

        inline fn encBlock(ks: *const Keys, b: V) V {
            var s: [1]V = .{b};
            encN(1, ks, &s);
            return s[0];
        }

        inline fn counterBlock(base: @Vector(4, u32), ctr: u32) V {
            var c = base;
            c[3] = @byteSwap(ctr);
            return @bitCast(c);
        }

        /// 8 keystream blocks (counters ctr .. ctr+7).
        inline fn keystream8(ks: *const Keys, base: @Vector(4, u32), ctr: u32) Chunk {
            if (use_vaes) {
                var s: [4]W = undefined;
                inline for (0..4) |k| s[k] = pairW(counterBlock(base, ctr +% @as(u32, 2 * k)), counterBlock(base, ctr +% @as(u32, 2 * k + 1)));
                inline for (0..4) |k| s[k] ^= dupW(ks[0]);
                inline for (1..rounds) |r| {
                    const rk = dupW(ks[r]);
                    inline for (0..4) |k| s[k] = aesEncW(s[k], rk);
                }
                const rl = dupW(ks[rounds]);
                inline for (0..4) |k| s[k] = aesEncLastW(s[k], rl);
                return s;
            }
            var s: [8]V = undefined;
            inline for (0..8) |j| s[j] = counterBlock(base, ctr +% @as(u32, j));
            encN(8, ks, &s);
            return s;
        }

        /// ctr8 that also returns the output blocks.
        inline fn ctr8v(ks: *const Keys, base: @Vector(4, u32), ctr: u32, dst: *[128]u8, src: *const [128]u8, out: *Chunk) void {
            const s = keystream8(ks, base, ctr);
            const in = loadChunk(src);
            inline for (0..out.len) |j| out[j] = in[j] ^ s[j];
            storeChunk(dst, out);
        }

        /// Remaining (< 128 bytes) CTR, block by block.
        fn ctrTail(ks: *const Keys, base: @Vector(4, u32), ctr_in: u32, dst: []u8, src: []const u8) void {
            var ctr = ctr_in;
            var i: usize = 0;
            while (i < src.len) : (i += 16) {
                const k: [16]u8 = @bitCast(encBlock(ks, counterBlock(base, ctr)));
                ctr +%= 1;
                const n = @min(16, src.len - i);
                for (0..n) |x| dst[i + x] = src[i + x] ^ k[x];
            }
        }

        fn setup(npub: [nonce_length]u8, key: [key_length]u8, ks: *Keys, g: *Ghash, base: *@Vector(4, u32)) [16]u8 {
            ks.* = expand(key);
            const h: [16]u8 = @bitCast(encBlock(ks, @splat(0)));
            g.* = Ghash.init(&h);
            var j: [16]u8 = undefined;
            j[0..nonce_length].* = npub;
            mem.writeInt(u32, j[nonce_length..][0..4], 1, .big);
            base.* = @bitCast(j);
            return @bitCast(encBlock(ks, @bitCast(j))); // E(K, J0)
        }

        fn finish(g: *Ghash, t: [16]u8, ad_len: usize, m_len: usize) [16]u8 {
            const lens: V64 = .{ @as(u64, m_len) * 8, @as(u64, ad_len) * 8 };
            g.block(lens);
            var tag: [16]u8 = undefined;
            storeBe(&tag, g.acc);
            for (&tag, t) |*x, y| x.* ^= y;
            return tag;
        }

        /// Per-key state (round keys + GHASH key powers), computed once per
        /// stream instead of once per record.
        pub const Ctx = struct {
            ks: Keys,
            g: Ghash,

            pub fn init(key: [key_length]u8) Ctx {
                var c: Ctx = undefined;
                c.ks = expand(key);
                const h: [16]u8 = @bitCast(encBlock(&c.ks, @splat(0)));
                c.g = Ghash.init(&h);
                return c;
            }

            pub fn encrypt(ctx: *const Ctx, c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8) void {
                var g = ctx.g;
                var base: @Vector(4, u32) = undefined;
                const t = j0(&ctx.ks, npub, &base);
                g.update(ad);
                encryptWith(&ctx.ks, &g, base, t, c, tag, m, ad.len);
            }

            pub fn decrypt(ctx: *const Ctx, m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8) crypto.errors.AuthenticationError!void {
                var g = ctx.g;
                var base: @Vector(4, u32) = undefined;
                const t = j0(&ctx.ks, npub, &base);
                g.update(ad);
                return decryptWith(&ctx.ks, &g, base, t, m, c, tag, ad.len);
            }
        };

        fn j0(ks: *const Keys, npub: [nonce_length]u8, base: *@Vector(4, u32)) [16]u8 {
            var j: [16]u8 = undefined;
            j[0..nonce_length].* = npub;
            mem.writeInt(u32, j[nonce_length..][0..4], 1, .big);
            base.* = @bitCast(j);
            return @bitCast(encBlock(ks, @bitCast(j)));
        }

        pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) void {
            var ks: Keys = undefined;
            var g: Ghash = undefined;
            var base: @Vector(4, u32) = undefined;
            const t = setup(npub, key, &ks, &g, &base);
            g.update(ad);
            encryptWith(&ks, &g, base, t, c, tag, m, ad.len);
        }

        inline fn encryptWith(ks_: *const Keys, g: *Ghash, base: @Vector(4, u32), t: [16]u8, c: []u8, tag: *[tag_length]u8, m: []const u8, ad_len: usize) void {
            std.debug.assert(c.len == m.len);
            std.debug.assert(m.len <= 16 * ((1 << 32) - 2));
            const ks = ks_.*;

            var ctr: u32 = 2;
            var i: usize = 0;
            if (m.len >= 128) {
                // Software-pipelined: GHASH chunk i-1 while chunk i is encrypted.
                // Software-pipelined: GHASH chunk i-1 (kept in registers) while
                // chunk i is encrypted.
                var prev: Chunk = undefined;
                ctr8v(&ks, base, ctr, c[0..128], m[0..128], &prev);
                ctr +%= 8;
                i = 128;
                while (i + 128 <= m.len) : (i += 128) {
                    var cur: Chunk = undefined;
                    ctr8v(&ks, base, ctr, c[i..][0..128], m[i..][0..128], &cur);
                    ctr +%= 8;
                    g.blocks8v(&prev);
                    prev = cur;
                }
                g.blocks8v(&prev);
            }
            if (i < m.len) {
                ctrTail(&ks, base, ctr, c[i..m.len], m[i..]);
                g.update(c[i..m.len]);
            }
            tag.* = finish(g, t, ad_len, m.len);
        }

        pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, key: [key_length]u8) crypto.errors.AuthenticationError!void {
            var ks: Keys = undefined;
            var g: Ghash = undefined;
            var base: @Vector(4, u32) = undefined;
            const t = setup(npub, key, &ks, &g, &base);
            g.update(ad);
            return decryptWith(&ks, &g, base, t, m, c, tag, ad.len);
        }

        inline fn decryptWith(ks_: *const Keys, g: *Ghash, base: @Vector(4, u32), t: [16]u8, m: []u8, c: []const u8, tag: [tag_length]u8, ad_len: usize) crypto.errors.AuthenticationError!void {
            std.debug.assert(c.len == m.len);
            const ks = ks_.*;
            // Single pass: GHASH each 128-byte chunk of ciphertext, then
            // decrypt it (in-place and "dst = src - k" overlaps are safe: a
            // chunk is fully read before any of it is overwritten). On a tag
            // mismatch the output is wiped before returning, so no unverified
            // plaintext is released (same contract as std / Go).
            var ctr: u32 = 2;
            var i: usize = 0;
            while (i + 128 <= c.len) : (i += 128) {
                // Load the chunk once: GHASH and the XOR both use the registers,
                // so the in-place store can't stall the hash.
                const in = loadChunk(c[i..][0..128]);
                const s = keystream8(&ks, base, ctr);
                g.blocks8v(&in);
                var o: Chunk = undefined;
                inline for (0..o.len) |j| o[j] = in[j] ^ s[j];
                storeChunk(m[i..][0..128], &o);
                ctr +%= 8;
            }
            if (i < c.len) {
                g.update(c[i..]);
                ctrTail(&ks, base, ctr, m[i..c.len], c[i..]);
            }
            var computed = finish(g, t, ad_len, c.len);
            if (!crypto.timing_safe.eql([tag_length]u8, computed, tag)) {
                crypto.secureZero(u8, &computed);
                crypto.secureZero(u8, m);
                return error.AuthenticationFailed;
            }
        }
    };
}

test "fast_gcm matches std" {
    if (comptime !compiled) return error.SkipZigTest;
    if (!available()) return error.SkipZigTest;
    const Std128 = crypto.aead.aes_gcm.Aes128Gcm;
    const Std256 = crypto.aead.aes_gcm.Aes256Gcm;
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    var m: [16400]u8 = undefined;
    var c1: [16400]u8 = undefined;
    var c2: [16400]u8 = undefined;
    var back: [16400]u8 = undefined;
    const lens = [_]usize{ 0, 1, 15, 16, 17, 31, 127, 128, 129, 255, 256, 1000, 4096, 16385, 16400 };
    inline for (.{ .{ AesGcm(crypto.core.aes.Aes128), Std128 }, .{ AesGcm(crypto.core.aes.Aes256), Std256 } }) |pair| {
        const F = pair[0];
        const S = pair[1];
        for (lens) |len| {
            for ([_]usize{ 0, 5, 13, 40 }) |adl| {
                var key: [F.key_length]u8 = undefined;
                var nonce: [12]u8 = undefined;
                var ad: [40]u8 = undefined;
                r.bytes(&key);
                r.bytes(&nonce);
                r.bytes(&ad);
                r.bytes(m[0..len]);
                var t1: [16]u8 = undefined;
                var t2: [16]u8 = undefined;
                F.encrypt(c1[0..len], &t1, m[0..len], ad[0..adl], nonce, key);
                S.encrypt(c2[0..len], &t2, m[0..len], ad[0..adl], nonce, key);
                try std.testing.expectEqualSlices(u8, c2[0..len], c1[0..len]);
                try std.testing.expectEqualSlices(u8, &t2, &t1);
                try F.decrypt(back[0..len], c1[0..len], t1, ad[0..adl], nonce, key);
                try std.testing.expectEqualSlices(u8, m[0..len], back[0..len]);
                // Overlapping decrypt as tls.zig does it (cleartext 5 bytes
                // ahead of the ciphertext inside one buffer).
                var ov: [16400 + 5]u8 = undefined;
                @memcpy(ov[5..][0..len], c1[0..len]);
                try F.decrypt(ov[0..len], ov[5..][0..len], t1, ad[0..adl], nonce, key);
                try std.testing.expectEqualSlices(u8, m[0..len], ov[0..len]);
                t1[0] ^= 1;
                try std.testing.expectError(error.AuthenticationFailed, F.decrypt(back[0..len], c1[0..len], t1, ad[0..adl], nonce, key));
            }
        }
    }
}
