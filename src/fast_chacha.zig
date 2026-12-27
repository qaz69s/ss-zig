//! ChaCha20-Poly1305 (RFC 8439) / XChaCha20-Poly1305 fast path.
//!
//! Drop-in replacement for `std.crypto.aead.chacha_poly.{ChaCha20Poly1305,
//! XChaCha20Poly1305}` (same `encrypt`/`decrypt` signatures, bit-identical
//! output).
//!
//! Why: std's ChaCha20 keeps one block per row of vectors and spends most of
//! its time on lane rotations (`@shuffle`) between the column and diagonal
//! rounds; on Neoverse V2 it runs at ~0.69 GB/s. Here the state is laid out
//! "vertically": each of the 16 state words is a vector whose lanes belong to
//! N independent blocks, so a double round is pure add/xor/rotate with no
//! shuffles at all, and the N blocks are transposed back only once at the end.
//! N is 8 on AArch64 (two NEON registers per word, enough ILP for 4 SIMD pipes)
//! and with AVX2, 16 with AVX-512, 4 elsewhere.
//!
//! Poly1305 processes four blocks per reduction (Horner with r^4, r^3, r^2, r
//! in radix 2^44) which breaks the multiply/carry dependency chain of the
//! one-block-at-a-time loop.
const std = @import("std");
const builtin = @import("builtin");
const mem = std.mem;
const crypto = std.crypto;

const native_le = builtin.cpu.arch.endian() == .little;

/// Blocks computed per batch.
pub const lanes: comptime_int = blk: {
    if (builtin.cpu.arch == .x86_64) {
        if (builtin.cpu.has(.x86, .avx512f)) break :blk 16;
        if (builtin.cpu.has(.x86, .avx2)) break :blk 8;
        break :blk 4;
    }
    if (builtin.cpu.arch == .aarch64) break :blk 8;
    break :blk 4;
};

const sigma = [4]u32{ 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };

fn Core(comptime N: comptime_int) type {
    return struct {
        const L = @Vector(N, u32);
        const V4 = @Vector(4, u32);
        const B16 = @Vector(16, u8);

        const LB = @Vector(N * 4, u8);

        /// Byte-granular rotations as byte shuffles (NEON tbl / rev32, x86 pshufb).
        fn byteRotMask(comptime r: usize) [N * 4]i32 {
            var m: [N * 4]i32 = undefined;
            for (0..N) |w| for (0..4) |b| {
                m[w * 4 + b] = @intCast(w * 4 + (b + 4 - r / 8) % 4);
            };
            return m;
        }

        inline fn rotl(x: L, comptime r: u5) L {
            if (r == 8 or r == 16) {
                const bytes: LB = @bitCast(x);
                return @bitCast(@shuffle(u8, bytes, undefined, byteRotMask(r)));
            }
            if (comptime builtin.cpu.arch == .aarch64 and builtin.zig_backend == .stage2_llvm and N % 4 == 0) {
                // ushr + sli (2-cycle ops) instead of LLVM's shl + usra (usra is a
                // 4-cycle accumulate op on Neoverse): shorter rotate latency.
                var out: L = undefined;
                inline for (0..N / 4) |g| {
                    const v = lane4(x, g);
                    const o = asm (
                        \\ ushr %[o].4s, %[v].4s, %[rr]
                        \\ sli  %[o].4s, %[v].4s, %[rl]
                        : [o] "=&w" (-> V4),
                        : [v] "w" (v),
                          [rr] "i" (32 - @as(u32, r)),
                          [rl] "i" (@as(u32, r)),
                    );
                    inline for (0..4) |k| out[g * 4 + k] = o[k];
                }
                return out;
            }
            return (x << @splat(r)) | (x >> @splat(@as(u5, @intCast(32 - @as(u6, r)))));
        }

        inline fn qr(x: *[16]L, comptime a: usize, comptime b: usize, comptime c: usize, comptime d: usize) void {
            x[a] +%= x[b];
            x[d] = rotl(x[d] ^ x[a], 16);
            x[c] +%= x[d];
            x[b] = rotl(x[b] ^ x[c], 12);
            x[a] +%= x[b];
            x[d] = rotl(x[d] ^ x[a], 8);
            x[c] +%= x[d];
            x[b] = rotl(x[b] ^ x[c], 7);
        }

        inline fn lane4(v: L, comptime g: usize) V4 {
            return @shuffle(u32, v, undefined, [4]i32{ g * 4, g * 4 + 1, g * 4 + 2, g * 4 + 3 });
        }

        /// N keystream blocks starting at block counter `ctr`, XORed from src into dst
        /// (64*N bytes; dst may equal src or start before it). With `mac`, the 64*N
        /// bytes at `mdata` are absorbed into Poly1305 while the rounds run, so the
        /// scalar multiplies overlap with the vector work ("stitching"). `mdata`
        /// is read before anything is written to dst.
        fn xorBlocks(key: *const [8]u32, nonce: *const [3]u32, ctr: u32, dst: [*]u8, src: [*]const u8, mac: ?*Poly1305, mdata: [*]const u8) void {
            var cv: L = undefined;
            inline for (0..N) |i| cv[i] = ctr +% @as(u32, i);
            var x: [16]L = undefined;
            inline for (0..4) |i| x[i] = @splat(sigma[i]);
            inline for (0..8) |i| x[4 + i] = @splat(key[i]);
            x[12] = cv;
            inline for (0..3) |i| x[13 + i] = @splat(nonce[i]);
            @setEvalBranchQuota(100000);
            if (mac) |p| {
                var h = p.h;
                var g: usize = 0;
                for (0..10) |r| {
                    doubleRound(&x);
                    const gend = (r + 1) * N / 10;
                    while (g < gend) : (g += 1) h = p.group(h, mdata[g * 64 ..][0..64]);
                }
                p.h = h;
            } else {
                for (0..10) |_| doubleRound(&x);
            }
            // Re-read the inputs instead of keeping 16 more vectors live across
            // the rounds (avoids spills when N = 8 fills all 32 NEON registers).
            const vk: *volatile const [8]u32 = @ptrCast(key);
            const vn: *volatile const [3]u32 = @ptrCast(nonce);
            inline for (0..4) |i| x[i] +%= @as(L, @splat(sigma[i]));
            inline for (0..8) |i| x[4 + i] +%= @as(L, @splat(vk[i]));
            x[12] +%= cv;
            inline for (0..3) |i| x[13 + i] +%= @as(L, @splat(vn[i]));
            // Transpose: block b's 16-byte row q = words 4q..4q+3, lane b.
            // Output goes out in ascending address order (safe for dst < src overlap).
            inline for (0..N / 4) |g| {
                var rows: [4][4]V4 = undefined; // [q][j]
                inline for (0..4) |q| {
                    const a = lane4(x[4 * q + 0], g);
                    const b = lane4(x[4 * q + 1], g);
                    const c = lane4(x[4 * q + 2], g);
                    const d = lane4(x[4 * q + 3], g);
                    const ab0 = @shuffle(u32, a, b, [4]i32{ 0, -1, 1, -2 });
                    const ab1 = @shuffle(u32, a, b, [4]i32{ 2, -3, 3, -4 });
                    const cd0 = @shuffle(u32, c, d, [4]i32{ 0, -1, 1, -2 });
                    const cd1 = @shuffle(u32, c, d, [4]i32{ 2, -3, 3, -4 });
                    rows[q] = .{
                        @shuffle(u32, ab0, cd0, [4]i32{ 0, 1, -1, -2 }),
                        @shuffle(u32, ab0, cd0, [4]i32{ 2, 3, -3, -4 }),
                        @shuffle(u32, ab1, cd1, [4]i32{ 0, 1, -1, -2 }),
                        @shuffle(u32, ab1, cd1, [4]i32{ 2, 3, -3, -4 }),
                    };
                }
                inline for (0..4) |j| {
                    inline for (0..4) |q| {
                        const off = (g * 4 + j) * 64 + q * 16;
                        const in: B16 = src[off..][0..16].*;
                        dst[off..][0..16].* = in ^ @as(B16, @bitCast(rows[q][j]));
                    }
                }
            }
        }

        inline fn doubleRound(x: *[16]L) void {
            qr(x, 0, 4, 8, 12);
            qr(x, 1, 5, 9, 13);
            qr(x, 2, 6, 10, 14);
            qr(x, 3, 7, 11, 15);
            qr(x, 0, 5, 10, 15);
            qr(x, 1, 6, 11, 12);
            qr(x, 2, 7, 8, 13);
            qr(x, 3, 4, 9, 14);
        }
    };
}

const Wide = Core(lanes);
const Narrow = Core(4);

fn keyWords(key: *const [32]u8) [8]u32 {
    var k: [8]u32 = undefined;
    inline for (0..8) |i| k[i] = mem.readInt(u32, key[i * 4 ..][0..4], .little);
    return k;
}

fn nonceWords(n: *const [12]u8) [3]u32 {
    var w: [3]u32 = undefined;
    inline for (0..3) |i| w[i] = mem.readInt(u32, n[i * 4 ..][0..4], .little);
    return w;
}

const wide_bytes = 64 * lanes;

/// ChaCha20 (IETF, 32-bit counter) XOR. dst may equal src or start before it.
pub fn chacha20Xor(dst: []u8, src: []const u8, counter: u32, key: *const [8]u32, nonce: *const [3]u32) void {
    std.debug.assert(dst.len == src.len);
    var ctr = counter;
    var i: usize = 0;
    while (i + wide_bytes <= src.len) : (i += wide_bytes) {
        Wide.xorBlocks(key, nonce, ctr, dst.ptr + i, src.ptr + i, null, undefined);
        ctr +%= lanes;
    }
    xorTail(dst[i..], src[i..], ctr, key, nonce);
}

/// Benchmark helper: ChaCha20 with an explicit lane count (multiple of 4 bytes * 64).
pub fn chacha20XorLanes(comptime N: comptime_int, dst: []u8, src: []const u8, counter: u32, key: *const [8]u32, nonce: *const [3]u32) void {
    const C = Core(N);
    var ctr = counter;
    var i: usize = 0;
    while (i + 64 * N <= src.len) : (i += 64 * N) {
        C.xorBlocks(key, nonce, ctr, dst.ptr + i, src.ptr + i, null, undefined);
        ctr +%= N;
    }
    xorTail(dst[i..], src[i..], ctr, key, nonce);
}

/// < wide_bytes remaining.
fn xorTail(dst: []u8, src: []const u8, counter: u32, key: *const [8]u32, nonce: *const [3]u32) void {
    var ctr = counter;
    var i: usize = 0;
    if (lanes > 4) {
        while (i + 256 <= src.len) : (i += 256) {
            Narrow.xorBlocks(key, nonce, ctr, dst.ptr + i, src.ptr + i, null, undefined);
            ctr +%= 4;
        }
    }
    if (i < src.len) {
        var tmp: [256]u8 = undefined;
        const n = src.len - i;
        @memcpy(tmp[0..n], src[i..]);
        Narrow.xorBlocks(key, nonce, ctr, &tmp, &tmp, null, undefined);
        @memcpy(dst[i..], tmp[0..n]);
    }
}

/// HChaCha20 (XChaCha subkey derivation).
pub fn hchacha20(key: [32]u8, n16: [16]u8) [32]u8 {
    var x: [16]u32 = undefined;
    x[0..4].* = sigma;
    x[4..12].* = keyWords(&key);
    inline for (0..4) |i| x[12 + i] = mem.readInt(u32, n16[i * 4 ..][0..4], .little);
    const S = struct {
        inline fn qr(s: *[16]u32, a: usize, b: usize, c: usize, d: usize) void {
            s[a] +%= s[b];
            s[d] = std.math.rotl(u32, s[d] ^ s[a], 16);
            s[c] +%= s[d];
            s[b] = std.math.rotl(u32, s[b] ^ s[c], 12);
            s[a] +%= s[b];
            s[d] = std.math.rotl(u32, s[d] ^ s[a], 8);
            s[c] +%= s[d];
            s[b] = std.math.rotl(u32, s[b] ^ s[c], 7);
        }
    };
    for (0..10) |_| {
        S.qr(&x, 0, 4, 8, 12);
        S.qr(&x, 1, 5, 9, 13);
        S.qr(&x, 2, 6, 10, 14);
        S.qr(&x, 3, 7, 11, 15);
        S.qr(&x, 0, 5, 10, 15);
        S.qr(&x, 1, 6, 11, 12);
        S.qr(&x, 2, 7, 8, 13);
        S.qr(&x, 3, 4, 9, 14);
    }
    var out: [32]u8 = undefined;
    inline for (0..4) |i| mem.writeInt(u32, out[i * 4 ..][0..4], x[i], .little);
    inline for (0..4) |i| mem.writeInt(u32, out[16 + i * 4 ..][0..4], x[12 + i], .little);
    return out;
}

// ------------------------------------------------------------------ Poly1305

/// x86_64 (mulx / 64x64->128 is cheap and the carry chain is short): radix 2^64,
/// one block at a time, the same arithmetic as std (measured ~1.4x faster than the
/// radix-2^44 aggregated version on a Xeon 6975P). Elsewhere (AArch64 and others):
/// radix 2^44 with 4 blocks per reduction (~1.2x faster than std on Neoverse V2).
pub const Poly1305 = if (builtin.cpu.arch == .x86_64) Poly64 else Poly44;

pub const Poly64 = struct {
    r: [2]u64,
    h: [3]u64 = .{ 0, 0, 0 },
    pad: [2]u64,
    buf: [16]u8 = undefined,
    leftover: usize = 0,

    pub fn init(key: *const [32]u8) Poly64 {
        return .{
            .r = .{
                mem.readInt(u64, key[0..8], .little) & 0x0ffffffc0fffffff,
                mem.readInt(u64, key[8..16], .little) & 0x0ffffffc0ffffffc,
            },
            .pad = .{ mem.readInt(u64, key[16..24], .little), mem.readInt(u64, key[24..32], .little) },
        };
    }

    inline fn adc(a: u64, b: u64, c: u1) struct { u64, u1 } {
        const v1 = @addWithOverflow(a, b);
        const v2 = @addWithOverflow(v1[0], c);
        return .{ v2[0], v1[1] | v2[1] };
    }

    inline fn step(r: [2]u64, h: [3]u64, m: *const [16]u8, hibit: u64) [3]u64 {
        const mulWide = std.math.mulWide;
        const in0 = mem.readInt(u64, m[0..8], .little);
        const in1 = mem.readInt(u64, m[8..16], .little);
        var v = @addWithOverflow(h[0], in0);
        var h0 = v[0];
        v = adc(h[1], in1, v[1]);
        var h1 = v[0];
        var h2 = h[2] +% v[1] +% hibit;

        const m0 = mulWide(u64, h0, r[0]);
        const h1r0 = mulWide(u64, h1, r[0]);
        const h0r1 = mulWide(u64, h0, r[1]);
        const h2r0 = mulWide(u64, h2, r[0]);
        const h1r1 = mulWide(u64, h1, r[1]);
        const m3 = mulWide(u64, h2, r[1]);
        const m1 = h1r0 +% h0r1;
        const m2 = h2r0 +% h1r1;

        const t0: u64 = @truncate(m0);
        v = @addWithOverflow(@as(u64, @truncate(m1)), @as(u64, @truncate(m0 >> 64)));
        const t1 = v[0];
        v = adc(@as(u64, @truncate(m2)), @as(u64, @truncate(m1 >> 64)), v[1]);
        const t2 = v[0];
        v = adc(@as(u64, @truncate(m3)), @as(u64, @truncate(m2 >> 64)), v[1]);
        const t3 = v[0];

        h0 = t0;
        h1 = t1;
        h2 = t2 & 3;
        const cclo = t2 & ~@as(u64, 3);
        const cchi = t3;
        v = @addWithOverflow(h0, cclo);
        h0 = v[0];
        v = adc(h1, cchi, v[1]);
        h1 = v[0];
        h2 +%= v[1];
        const cc = (cclo | (@as(u128, cchi) << 64)) >> 2;
        v = @addWithOverflow(h0, @as(u64, @truncate(cc)));
        h0 = v[0];
        v = adc(h1, @as(u64, @truncate(cc >> 64)), v[1]);
        h1 = v[0];
        h2 +%= v[1];
        return .{ h0, h1, h2 };
    }

    inline fn group(p: *const Poly64, h: [3]u64, m: *const [64]u8) [3]u64 {
        var x = h;
        inline for (0..4) |j| x = step(p.r, x, m[j * 16 ..][0..16], 1);
        return x;
    }

    fn blocks(p: *Poly64, m: []const u8, hibit: u64) void {
        var h = p.h;
        var i: usize = 0;
        while (i + 16 <= m.len) : (i += 16) h = step(p.r, h, m[i..][0..16], hibit);
        p.h = h;
    }

    pub fn update(p: *Poly64, m_: []const u8) void {
        var m = m_;
        if (p.leftover > 0) {
            const want = @min(16 - p.leftover, m.len);
            @memcpy(p.buf[p.leftover..][0..want], m[0..want]);
            p.leftover += want;
            m = m[want..];
            if (p.leftover < 16) return;
            p.blocks(&p.buf, 1);
            p.leftover = 0;
        }
        const full = m.len & ~@as(usize, 15);
        if (full > 0) p.blocks(m[0..full], 1);
        const rest = m.len - full;
        if (rest > 0) {
            @memcpy(p.buf[0..rest], m[full..]);
            p.leftover = rest;
        }
    }

    pub fn pad16(p: *Poly64) void {
        if (p.leftover == 0) return;
        @memset(p.buf[p.leftover..], 0);
        p.blocks(&p.buf, 1);
        p.leftover = 0;
    }

    pub fn final(p: *Poly64, out: *[16]u8) void {
        if (p.leftover > 0) {
            p.buf[p.leftover] = 1;
            @memset(p.buf[p.leftover + 1 ..], 0);
            p.blocks(&p.buf, 0);
        }
        var h0 = p.h[0];
        var h1 = p.h[1];
        const h2 = p.h[2];
        var v = @subWithOverflow(h0, 0xfffffffffffffffb);
        const hp0 = v[0];
        const w = @subWithOverflow(h1, 0xffffffffffffffff);
        const w2 = @subWithOverflow(w[0], v[1]);
        const hp1 = w2[0];
        const b1: u1 = w[1] | w2[1];
        const x = @subWithOverflow(h2, 3);
        const x2 = @subWithOverflow(x[0], b1);
        const borrow: u1 = x[1] | x2[1];
        const mask = @as(u64, borrow) -% 1;
        h0 ^= mask & (h0 ^ hp0);
        h1 ^= mask & (h1 ^ hp1);
        v = @addWithOverflow(h0, p.pad[0]);
        const o1 = h1 +% p.pad[1] +% v[1];
        mem.writeInt(u64, out[0..8], v[0], .little);
        mem.writeInt(u64, out[8..16], o1, .little);
        crypto.secureZero(u8, mem.asBytes(p));
    }
};

/// Radix 2^44 Poly1305 (limbs 44/44/42), 4 blocks per reduction.
pub const Poly44 = struct {
    const mask44: u64 = (1 << 44) - 1;
    const mask42: u64 = (1 << 42) - 1;

    /// r^1..r^4, each 3 limbs, and 20*limb (for the wrap-around terms).
    r: [4][3]u64,
    s: [4][3]u64,
    h: [3]u64 = .{ 0, 0, 0 },
    pad: [2]u64,
    buf: [16]u8 = undefined,
    leftover: usize = 0,

    fn mul(a: [3]u64, b: [3]u64, bs: [3]u64) [3]u64 {
        const d0 = @as(u128, a[0]) * b[0] + @as(u128, a[1]) * bs[2] + @as(u128, a[2]) * bs[1];
        const d1 = @as(u128, a[0]) * b[1] + @as(u128, a[1]) * b[0] + @as(u128, a[2]) * bs[2];
        const d2 = @as(u128, a[0]) * b[2] + @as(u128, a[1]) * b[1] + @as(u128, a[2]) * b[0];
        return carry(d0, d1, d2);
    }

    inline fn carry(d0_: u128, d1_: u128, d2_: u128) [3]u64 {
        var d1 = d1_;
        var d2 = d2_;
        var c: u64 = @intCast(d0_ >> 44);
        var h0: u64 = @as(u64, @truncate(d0_)) & mask44;
        d1 += c;
        c = @intCast(d1 >> 44);
        const h1: u64 = @as(u64, @truncate(d1)) & mask44;
        d2 += c;
        c = @intCast(d2 >> 42);
        var h2: u64 = @as(u64, @truncate(d2)) & mask42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= mask44;
        // h1 may exceed 44 bits by one carry; that is fine for the next multiply.
        _ = &h2;
        return .{ h0, h1 + c, h2 };
    }

    fn sOf(r: [3]u64) [3]u64 {
        // Wrap-around: 2^130 = 5 mod p; limb1*limb2 lands at 2^132 = 2^130*4 -> *20,
        // limb2*limb2 at 2^176 = 2^132*2^44 -> also *20 (in limb 1 position).
        return .{ r[0] * 20, r[1] * 20, r[2] * 20 };
    }

    pub fn init(key: *const [32]u8) Poly44 {
        const t0 = mem.readInt(u64, key[0..8], .little);
        const t1 = mem.readInt(u64, key[8..16], .little);
        const r0 = t0 & 0xffc0fffffff;
        const r1 = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
        const r2 = (t1 >> 24) & 0x00ffffffc0f;
        var p: Poly44 = .{
            .r = undefined,
            .s = undefined,
            .pad = .{ mem.readInt(u64, key[16..24], .little), mem.readInt(u64, key[24..32], .little) },
        };
        p.r[0] = .{ r0, r1, r2 };
        p.s[0] = sOf(p.r[0]);
        for (1..4) |i| {
            p.r[i] = mul(p.r[i - 1], p.r[0], p.s[0]);
            p.s[i] = sOf(p.r[i]);
        }
        return p;
    }

    inline fn load(m: *const [16]u8, hibit: u64) [3]u64 {
        const t0 = mem.readInt(u64, m[0..8], .little);
        const t1 = mem.readInt(u64, m[8..16], .little);
        return .{ t0 & mask44, ((t0 >> 44) | (t1 << 20)) & mask44, ((t1 >> 24) & mask42) | (hibit << 40) };
    }

    inline fn macc(d: *[3]u128, a: [3]u64, b: [3]u64, bs: [3]u64) void {
        d[0] += @as(u128, a[0]) * b[0] + @as(u128, a[1]) * bs[2] + @as(u128, a[2]) * bs[1];
        d[1] += @as(u128, a[0]) * b[1] + @as(u128, a[1]) * b[0] + @as(u128, a[2]) * bs[2];
        d[2] += @as(u128, a[0]) * b[2] + @as(u128, a[1]) * b[1] + @as(u128, a[2]) * b[0];
    }

    /// h' = (h + m0) r^4 + m1 r^3 + m2 r^2 + m3 r (four full blocks).
    inline fn group(p: *const Poly44, h: [3]u64, m: *const [64]u8) [3]u64 {
        var x0 = load(m[0..16], 1);
        x0[0] += h[0];
        x0[1] += h[1];
        x0[2] += h[2];
        var d: [3]u128 = .{ 0, 0, 0 };
        macc(&d, x0, p.r[3], p.s[3]);
        macc(&d, load(m[16..32], 1), p.r[2], p.s[2]);
        macc(&d, load(m[32..48], 1), p.r[1], p.s[1]);
        macc(&d, load(m[48..64], 1), p.r[0], p.s[0]);
        return carry(d[0], d[1], d[2]);
    }

    fn blocks(p: *Poly44, m: []const u8, hibit: u64) void {
        var h = p.h;
        var i: usize = 0;
        while (i + 64 <= m.len) : (i += 64) {
            var x0 = load(m[i..][0..16], hibit);
            x0[0] += h[0];
            x0[1] += h[1];
            x0[2] += h[2];
            var d: [3]u128 = .{ 0, 0, 0 };
            macc(&d, x0, p.r[3], p.s[3]);
            macc(&d, load(m[i + 16 ..][0..16], hibit), p.r[2], p.s[2]);
            macc(&d, load(m[i + 32 ..][0..16], hibit), p.r[1], p.s[1]);
            macc(&d, load(m[i + 48 ..][0..16], hibit), p.r[0], p.s[0]);
            h = carry(d[0], d[1], d[2]);
        }
        while (i + 16 <= m.len) : (i += 16) {
            var x = load(m[i..][0..16], hibit);
            x[0] += h[0];
            x[1] += h[1];
            x[2] += h[2];
            h = mul(x, p.r[0], p.s[0]);
        }
        p.h = h;
    }

    pub fn update(p: *Poly44, m_: []const u8) void {
        var m = m_;
        if (p.leftover > 0) {
            const want = @min(16 - p.leftover, m.len);
            @memcpy(p.buf[p.leftover..][0..want], m[0..want]);
            p.leftover += want;
            m = m[want..];
            if (p.leftover < 16) return;
            p.blocks(&p.buf, 1);
            p.leftover = 0;
        }
        const full = m.len & ~@as(usize, 15);
        if (full > 0) p.blocks(m[0..full], 1);
        const rest = m.len - full;
        if (rest > 0) {
            @memcpy(p.buf[0..rest], m[full..]);
            p.leftover = rest;
        }
    }

    /// Zero-pad to a 16-byte boundary (AEAD construction).
    pub fn pad16(p: *Poly44) void {
        if (p.leftover == 0) return;
        @memset(p.buf[p.leftover..], 0);
        p.blocks(&p.buf, 1);
        p.leftover = 0;
    }

    pub fn final(p: *Poly44, out: *[16]u8) void {
        if (p.leftover > 0) {
            p.buf[p.leftover] = 1;
            @memset(p.buf[p.leftover + 1 ..], 0);
            p.blocks(&p.buf, 0);
        }
        var h0 = p.h[0];
        var h1 = p.h[1];
        var h2 = p.h[2];
        // full carry
        var c = h1 >> 44;
        h1 &= mask44;
        h2 += c;
        c = h2 >> 42;
        h2 &= mask42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= mask44;
        h1 += c;
        c = h1 >> 44;
        h1 &= mask44;
        h2 += c;
        c = h2 >> 42;
        h2 &= mask42;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= mask44;
        h1 += c;
        // g = h + 5 - 2^130
        var g0 = h0 + 5;
        c = g0 >> 44;
        g0 &= mask44;
        var g1 = h1 + c;
        c = g1 >> 44;
        g1 &= mask44;
        const g2 = h2 +% c -% (@as(u64, 1) << 42);
        // select h if h < p, else g
        const sel = (g2 >> 63) -% 1; // all ones if g2 did not underflow
        h0 = (h0 & ~sel) | (g0 & sel);
        h1 = (h1 & ~sel) | (g1 & sel);
        h2 = (h2 & ~sel) | (g2 & sel & mask42);
        // h = h + pad (mod 2^128)
        const lo: u64 = h0 | (h1 << 44);
        const hi: u64 = (h1 >> 20) | (h2 << 24);
        const a = @addWithOverflow(lo, p.pad[0]);
        const b = hi +% p.pad[1] +% a[1];
        mem.writeInt(u64, out[0..8], a[0], .little);
        mem.writeInt(u64, out[8..16], b, .little);
        crypto.secureZero(u8, mem.asBytes(p));
    }
};

// ------------------------------------------------------------------ vector Poly1305
// P-lane Poly1305 in radix 2^26 (32x32->64 widening multiplies), for bulk input.
// Each lane accumulates every P-th block with r^P; the last group multiplies the
// lanes by r^P..r^1 and the lanes are summed.

pub const poly_vec = struct {
const m26: u64 = (1 << 26) - 1;

/// Scalar radix-26 value (5 limbs).
pub const L5 = [5]u64;

fn mul26(a: L5, b: L5) L5 {
    const s = [5]u64{ 0, b[1] * 5, b[2] * 5, b[3] * 5, b[4] * 5 };
    var d: [5]u64 = undefined;
    d[0] = a[0] * b[0] + a[1] * s[4] + a[2] * s[3] + a[3] * s[2] + a[4] * s[1];
    d[1] = a[0] * b[1] + a[1] * b[0] + a[2] * s[4] + a[3] * s[3] + a[4] * s[2];
    d[2] = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * s[4] + a[4] * s[3];
    d[3] = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * s[4];
    d[4] = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
    return carry5(d);
}

fn carry5(d_: [5]u64) L5 {
    var d = d_;
    var c: u64 = 0;
    inline for (0..5) |i| {
        d[i] += c;
        c = d[i] >> 26;
        d[i] &= m26;
    }
    d[0] += c * 5;
    c = d[0] >> 26;
    d[0] &= m26;
    d[1] += c;
    return d;
}

/// r (clamped, 128 bits as two u64) -> radix 26.
pub fn toL5(lo: u64, hi: u64, top: u64) L5 {
    return .{
        lo & m26,
        (lo >> 26) & m26,
        ((lo >> 52) | (hi << 12)) & m26,
        (hi >> 14) & m26,
        (hi >> 40) | (top << 24),
    };
}

/// radix 26 (partially reduced) -> 130-bit value as lo, hi, top (top < 8).
pub fn fromL5(l_: L5) struct { u64, u64, u64 } {
    const l = carry5(l_);
    const v: u128 = @as(u128, l[0]) + (@as(u128, l[1]) << 26) + (@as(u128, l[2]) << 52) + (@as(u128, l[3]) << 78);
    const t = @addWithOverflow(v, @as(u128, l[4] & ((1 << 24) - 1)) << 104);
    return .{ @truncate(t[0]), @truncate(t[0] >> 64), (l[4] >> 24) + t[1] };
}

pub fn Vec(comptime P: comptime_int) type {
    return struct {
        const U = @Vector(P, u32);
        const D = @Vector(P, u64);

        pub const Powers = struct {
            /// r^P for every lane, and [r^P, ..., r^1] for the final step; 5*limb versions.
            rp: [5]U,
            sp: [5]U,
            rf: [5]U,
            sf: [5]U,

            pub fn init(r: L5) Powers {
                var pw: [P]L5 = undefined; // pw[k] = r^(k+1)
                pw[0] = r;
                for (1..P) |k| pw[k] = mul26(pw[k - 1], r);
                var p: Powers = undefined;
                inline for (0..5) |i| {
                    p.rp[i] = @splat(@intCast(pw[P - 1][i]));
                    p.sp[i] = @splat(@intCast(pw[P - 1][i] * 5));
                    inline for (0..P) |l| {
                        p.rf[i][l] = @intCast(pw[P - 1 - l][i]);
                        p.sf[i][l] = @intCast(pw[P - 1 - l][i] * 5);
                    }
                }
                return p;
            }
        };

        inline fn wm(a: U, b: U) D {
            return @as(D, a) * @as(D, b);
        }

        inline fn mulv(h: [5]U, r: *const [5]U, s: *const [5]U) [5]U {
            var d: [5]D = undefined;
            d[0] = wm(h[0], r[0]) + wm(h[1], s[4]) + wm(h[2], s[3]) + wm(h[3], s[2]) + wm(h[4], s[1]);
            d[1] = wm(h[0], r[1]) + wm(h[1], r[0]) + wm(h[2], s[4]) + wm(h[3], s[3]) + wm(h[4], s[2]);
            d[2] = wm(h[0], r[2]) + wm(h[1], r[1]) + wm(h[2], r[0]) + wm(h[3], s[4]) + wm(h[4], s[3]);
            d[3] = wm(h[0], r[3]) + wm(h[1], r[2]) + wm(h[2], r[1]) + wm(h[3], r[0]) + wm(h[4], s[4]);
            d[4] = wm(h[0], r[4]) + wm(h[1], r[3]) + wm(h[2], r[2]) + wm(h[3], r[1]) + wm(h[4], r[0]);
            const mk: D = @splat(m26);
            var c = d[0] >> @splat(26);
            d[0] &= mk;
            d[1] += c;
            c = d[1] >> @splat(26);
            d[1] &= mk;
            d[2] += c;
            c = d[2] >> @splat(26);
            d[2] &= mk;
            d[3] += c;
            c = d[3] >> @splat(26);
            d[3] &= mk;
            d[4] += c;
            c = d[4] >> @splat(26);
            d[4] &= mk;
            d[0] += c * @as(D, @splat(5));
            var out: [5]U = undefined;
            const c0: U = @truncate(d[0] >> @splat(26));
            out[0] = @as(U, @truncate(d[0])) & @as(U, @splat(@intCast(m26)));
            out[1] = @as(U, @truncate(d[1])) + c0;
            out[2] = @truncate(d[2]);
            out[3] = @truncate(d[3]);
            out[4] = @truncate(d[4]);
            return out;
        }

        fn idx(comptime w: usize) [P]i32 {
            var r: [P]i32 = undefined;
            for (0..P) |l| r[l] = @intCast(l * 4 + w);
            return r;
        }

        inline fn loadMsg(m: *const [16 * P]u8) [5]U {
            const w: @Vector(4 * P, u32) = @bitCast(m.*);
            const t0: U = @shuffle(u32, w, undefined, idx(0));
            const t1: U = @shuffle(u32, w, undefined, idx(1));
            const t2: U = @shuffle(u32, w, undefined, idx(2));
            const t3: U = @shuffle(u32, w, undefined, idx(3));
            const mk: U = @splat(@intCast(m26));
            return .{
                t0 & mk,
                ((t0 >> @splat(26)) | (t1 << @splat(6))) & mk,
                ((t1 >> @splat(20)) | (t2 << @splat(12))) & mk,
                ((t2 >> @splat(14)) | (t3 << @splat(18))) & mk,
                (t3 >> @splat(8)) | @as(U, @splat(1 << 24)),
            };
        }

        pub const group = 16 * P;

        /// h (radix 26 scalar) absorbs m (len a nonzero multiple of 16*P): returns new h.
        pub fn blocks(h_in: L5, p: *const Powers, m: []const u8) L5 {
            std.debug.assert(m.len % group == 0 and m.len >= group);
            var h: [5]U = @splat(@splat(0));
            const hc = carry5(h_in);
            inline for (0..5) |i| h[i][0] = @intCast(hc[i]);
            var i: usize = 0;
            while (i + group < m.len) : (i += group) {
                const x = loadMsg(m[i..][0..group]);
                inline for (0..5) |k| h[k] += x[k];
                h = mulv(h, &p.rp, &p.sp);
            }
            const x = loadMsg(m[i..][0..group]);
            inline for (0..5) |k| h[k] += x[k];
            h = mulv(h, &p.rf, &p.sf);
            var out: L5 = undefined;
            inline for (0..5) |k| out[k] = @reduce(.Add, @as(D, h[k]));
            return carry5(out);
        }
    };
}

    /// Benchmark / test helper: full Poly1305 with the P-lane bulk path.
    pub fn mac(comptime P: comptime_int, out: *[16]u8, msg: []const u8, key: *const [32]u8) void {
        const V = Vec(P);
        const t0 = mem.readInt(u64, key[0..8], .little) & 0x0ffffffc0fffffff;
        const t1 = mem.readInt(u64, key[8..16], .little) & 0x0ffffffc0ffffffc;
        const pw = V.Powers.init(toL5(t0, t1, 0));
        const bulk = msg.len / V.group * V.group;
        var h: L5 = .{ 0, 0, 0, 0, 0 };
        if (bulk > 0) h = V.blocks(h, &pw, msg[0..bulk]);
        const v = fromL5(h);
        var st = Poly64.init(key);
        st.h = .{ v[0], v[1], v[2] };
        st.update(msg[bulk..]);
        st.final(out);
    }
};

test "vector poly1305 matches std" {
    var prng = std.Random.DefaultPrng.init(11);
    const rnd = prng.random();
    var msg: [3000]u8 = undefined;
    for (0..200) |it| {
        var key: [32]u8 = undefined;
        rnd.bytes(&key);
        if (it % 4 == 0) @memset(&msg, 0xff) else rnd.bytes(&msg);
        if (it % 3 == 0) @memset(key[0..16], 0xff);
        const len = rnd.uintLessThan(usize, msg.len);
        var a: [16]u8 = undefined;
        crypto.onetimeauth.Poly1305.create(&a, msg[0..len], &key);
        inline for (.{ 4, 8 }) |P| {
            var b: [16]u8 = undefined;
            poly_vec.mac(P, &b, msg[0..len], &key);
            try std.testing.expectEqualSlices(u8, &a, &b);
        }
    }
}

// ------------------------------------------------------------------ AEAD

fn macTail(mac: *Poly1305, ad_len: usize, m_len: usize, tag: *[16]u8) void {
    mac.pad16();
    var lens: [16]u8 = undefined;
    mem.writeInt(u64, lens[0..8], ad_len, .little);
    mem.writeInt(u64, lens[8..16], m_len, .little);
    mac.update(&lens);
    mac.final(tag);
}

pub const ChaCha20Poly1305 = if (native_le) struct {
    pub const tag_length = 16;
    pub const nonce_length = 12;
    pub const key_length = 32;

    pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) void {
        std.debug.assert(c.len == m.len);
        const kw = keyWords(&k);
        const nw = nonceWords(&npub);
        // Blocks 0..3 in one go: block 0 is the Poly1305 key, 1..3 cover the
        // first 192 bytes (a whole small packet needs just this one batch).
        var first: [256]u8 = @splat(0);
        Narrow.xorBlocks(&kw, &nw, 0, &first, &first, null, undefined);
        var mac = Poly1305.init(first[0..32]);
        mac.update(ad);
        mac.pad16();
        const n0 = @min(m.len, 192);
        for (c[0..n0], m[0..n0], first[64..][0..n0]) |*o, x, y| o.* = x ^ y;
        crypto.secureZero(u8, &first);
        mac.update(c[0..n0]);
        // Stitched: MAC ciphertext chunk k-1 while chunk k's keystream is computed.
        var ctr: u32 = 4;
        var i: usize = n0;
        if (m.len - i >= wide_bytes) {
            Wide.xorBlocks(&kw, &nw, ctr, c.ptr + i, m.ptr + i, null, undefined);
            ctr +%= lanes;
            i += wide_bytes;
            while (i + wide_bytes <= m.len) : (i += wide_bytes) {
                Wide.xorBlocks(&kw, &nw, ctr, c.ptr + i, m.ptr + i, &mac, c.ptr + i - wide_bytes);
                ctr +%= lanes;
            }
            mac.update(c[i - wide_bytes .. i]);
        }
        xorTail(c[i..], m[i..], ctr, &kw, &nw);
        mac.update(c[i..]);
        macTail(&mac, ad.len, m.len, tag);
    }

    pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) crypto.errors.AuthenticationError!void {
        std.debug.assert(c.len == m.len);
        const kw = keyWords(&k);
        const nw = nonceWords(&npub);
        var first: [256]u8 = @splat(0);
        Narrow.xorBlocks(&kw, &nw, 0, &first, &first, null, undefined);
        var mac = Poly1305.init(first[0..32]);
        mac.update(ad);
        mac.pad16();
        const n0 = @min(c.len, 192);
        mac.update(c[0..n0]);
        for (m[0..n0], c[0..n0], first[64..][0..n0]) |*o, x, y| o.* = x ^ y;
        crypto.secureZero(u8, &first);
        // Stitched: MAC each ciphertext chunk while its keystream is computed,
        // then XOR. Unverified plaintext is wiped on failure.
        var ctr: u32 = 4;
        var i: usize = n0;
        while (i + wide_bytes <= c.len) : (i += wide_bytes) {
            Wide.xorBlocks(&kw, &nw, ctr, m.ptr + i, c.ptr + i, &mac, c.ptr + i);
            ctr +%= lanes;
        }
        mac.update(c[i..]);
        var computed: [16]u8 = undefined;
        macTail(&mac, ad.len, c.len, &computed);
        const ok = crypto.timing_safe.eql([16]u8, computed, tag);
        crypto.secureZero(u8, &computed);
        if (!ok) {
            crypto.secureZero(u8, m);
            return error.AuthenticationFailed;
        }
        xorTail(m[i..], c[i..], ctr, &kw, &nw);
    }
} else crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const XChaCha20Poly1305 = if (native_le) struct {
    pub const tag_length = 16;
    pub const nonce_length = 24;
    pub const key_length = 32;

    fn sub(npub: [24]u8, k: [32]u8) struct { [32]u8, [12]u8 } {
        var n: [12]u8 = @splat(0);
        n[4..12].* = npub[16..24].*;
        return .{ hchacha20(k, npub[0..16].*), n };
    }

    pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) void {
        var s = sub(npub, k);
        defer crypto.secureZero(u8, &s[0]);
        ChaCha20Poly1305.encrypt(c, tag, m, ad, s[1], s[0]);
    }

    pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) crypto.errors.AuthenticationError!void {
        var s = sub(npub, k);
        defer crypto.secureZero(u8, &s[0]);
        return ChaCha20Poly1305.decrypt(m, c, tag, ad, s[1], s[0]);
    }
} else crypto.aead.chacha_poly.XChaCha20Poly1305;

// ------------------------------------------------------------------ tests

test "fast chacha20poly1305 matches std" {
    const S = crypto.aead.chacha_poly.ChaCha20Poly1305;
    const SX = crypto.aead.chacha_poly.XChaCha20Poly1305;
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    var m: [5000]u8 = undefined;
    var c1: [5000]u8 = undefined;
    var c2: [5000]u8 = undefined;
    var back: [5000]u8 = undefined;
    const lens = [_]usize{ 0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 255, 256, 257, 511, 512, 513, 767, 1000, 1023, 1024, 1025, 1400, 1536, 2048, 4095, 4096, 4097, 5000 };
    for (lens) |len| {
        for ([_]usize{ 0, 1, 13, 16, 40 }) |adl| {
            var key: [32]u8 = undefined;
            var nonce: [12]u8 = undefined;
            var xn: [24]u8 = undefined;
            var ad: [40]u8 = undefined;
            r.bytes(&key);
            r.bytes(&nonce);
            r.bytes(&xn);
            r.bytes(&ad);
            r.bytes(m[0..len]);
            var t1: [16]u8 = undefined;
            var t2: [16]u8 = undefined;
            ChaCha20Poly1305.encrypt(c1[0..len], &t1, m[0..len], ad[0..adl], nonce, key);
            S.encrypt(c2[0..len], &t2, m[0..len], ad[0..adl], nonce, key);
            try std.testing.expectEqualSlices(u8, c2[0..len], c1[0..len]);
            try std.testing.expectEqualSlices(u8, &t2, &t1);
            try ChaCha20Poly1305.decrypt(back[0..len], c1[0..len], t1, ad[0..adl], nonce, key);
            try std.testing.expectEqualSlices(u8, m[0..len], back[0..len]);
            // in place
            @memcpy(back[0..len], c1[0..len]);
            try ChaCha20Poly1305.decrypt(back[0..len], back[0..len], t1, ad[0..adl], nonce, key);
            try std.testing.expectEqualSlices(u8, m[0..len], back[0..len]);
            var ov: [5000 + 5]u8 = undefined;
            @memcpy(ov[5..][0..len], c1[0..len]);
            try ChaCha20Poly1305.decrypt(ov[0..len], ov[5..][0..len], t1, ad[0..adl], nonce, key);
            try std.testing.expectEqualSlices(u8, m[0..len], ov[0..len]);
            t1[5] ^= 0x10;
            try std.testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(back[0..len], c1[0..len], t1, ad[0..adl], nonce, key));

            XChaCha20Poly1305.encrypt(c1[0..len], &t1, m[0..len], ad[0..adl], xn, key);
            SX.encrypt(c2[0..len], &t2, m[0..len], ad[0..adl], xn, key);
            try std.testing.expectEqualSlices(u8, c2[0..len], c1[0..len]);
            try std.testing.expectEqualSlices(u8, &t2, &t1);
            try XChaCha20Poly1305.decrypt(back[0..len], c1[0..len], t1, ad[0..adl], xn, key);
            try std.testing.expectEqualSlices(u8, m[0..len], back[0..len]);
        }
    }
}

test "poly1305 matches std (incremental, edge values)" {
    try polyTest(Poly44);
    try polyTest(Poly64);
}

fn polyTest(comptime P: type) !void {
    var prng = std.Random.DefaultPrng.init(9);
    const r = prng.random();
    var msg: [1000]u8 = undefined;
    for (0..200) |it| {
        var key: [32]u8 = undefined;
        r.bytes(&key);
        if (it % 3 == 0) @memset(&msg, 0xff) else r.bytes(&msg);
        if (it % 5 == 0) @memset(key[0..16], 0xff);
        const len = r.uintLessThan(usize, msg.len + 1);
        var a: [16]u8 = undefined;
        var b: [16]u8 = undefined;
        crypto.onetimeauth.Poly1305.create(&a, msg[0..len], &key);
        var p = P.init(&key);
        var off: usize = 0;
        while (off < len) {
            const n = @min(len - off, r.uintLessThan(usize, 130));
            p.update(msg[off..][0..n]);
            off += n;
        }
        p.final(&b);
        try std.testing.expectEqualSlices(u8, &a, &b);
    }
}
