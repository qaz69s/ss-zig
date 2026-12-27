//! AEAD 微基准：zig build crypto-bench -Doptimize=ReleaseFast
const std = @import("std");
const ss = @import("ss");
const cipher = ss.cipher;

var io: std.Io = undefined;

fn nowNs() i96 {
    return std.Io.Clock.awake.now(io).toNanoseconds();
}

fn report(name: []const u8, size: usize, bytes: usize, ns: i96) void {
    const mbps = @as(f64, @floatFromInt(bytes)) * 1000.0 / @as(f64, @floatFromInt(ns));
    std.debug.print("{s:<28} chunk {d:>6}: {d:>8.1} MB/s\n", .{ name, size, mbps });
}

pub fn main(init: std.process.Init) !void {
    io = init.io;
    const total: usize = 1 << 30;
    var buf: [65536]u8 = undefined;
    @memset(&buf, 0x5a);
    var tag: [16]u8 = undefined;
    const key: [32]u8 = @splat(7);
    const nonce: [12]u8 = @splat(1);
    const Std128 = std.crypto.aead.aes_gcm.Aes128Gcm;
    const Fast128 = cipher.fast_gcm_aes128;
    const Cha = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    const Ghash = std.crypto.onetimeauth.Ghash;
    std.debug.print("aes hw: {}\n", .{std.crypto.core.aes.has_hardware_support});
    for ([_]usize{ 1400, 16384, 65535 }) |size| {
        const iters = total / size;
        const d = buf[0..size];
        var t0 = nowNs();
        for (0..iters) |_| Std128.encrypt(d, &tag, d, &.{}, nonce, key[0..16].*);
        report("std Aes128Gcm", size, iters * size, nowNs() - t0);

        t0 = nowNs();
        for (0..iters) |_| Fast128.encrypt(d, &tag, d, &.{}, nonce, key[0..16].*);
        report("fast_gcm Aes128Gcm", size, iters * size, nowNs() - t0);

        const g = cipher.Gcm128.init(key[0..16].*);
        t0 = nowNs();
        for (0..iters) |_| g.seal(d, &tag, nonce);
        report("cached Gcm128", size, iters * size, nowNs() - t0);

        var a = cipher.Aead.init(.aes128gcm, key[0..16]);
        var lb: [2]u8 = .{ 0, 1 };
        t0 = nowNs();
        for (0..iters) |_| {
            a.seal(&lb, &tag);
            a.seal(d, &tag);
        }
        report("Aead aes128 (len+payload)", size, iters * size, nowNs() - t0);

        t0 = nowNs();
        for (0..iters) |_| Cha.encrypt(d, &tag, d, &.{}, nonce, key);
        report("std ChaCha20Poly1305", size, iters * size, nowNs() - t0);

        t0 = nowNs();
        for (0..iters) |_| ss.fast_chacha.ChaCha20Poly1305.encrypt(d, &tag, d, &.{}, nonce, key);
        report("fast ChaCha20Poly1305", size, iters * size, nowNs() - t0);

        {
            const kw: [8]u32 = @splat(1);
            const nw: [3]u32 = @splat(2);
            inline for (.{ 4, 8, 16 }) |N| {
                t0 = nowNs();
                for (0..iters) |_| ss.fast_chacha.chacha20XorLanes(N, d, d, 1, &kw, &nw);
                report(std.fmt.comptimePrint("fast ChaCha20 only N={d}", .{N}), size, iters * size, nowNs() - t0);
            }
            t0 = nowNs();
            for (0..iters) |_| {
                var p = ss.fast_chacha.Poly1305.init(&key);
                p.update(d);
                p.final(&tag);
            }
            report("fast Poly1305 only", size, iters * size, nowNs() - t0);
            t0 = nowNs();
            for (0..iters) |_| std.crypto.onetimeauth.Poly1305.create(&tag, d, &key);
            report("std Poly1305 only", size, iters * size, nowNs() - t0);
            inline for (.{ 4, 8, 16 }) |P| {
                t0 = nowNs();
                for (0..iters) |_| ss.fast_chacha.poly_vec.mac(P, &tag, d, &key);
                report(std.fmt.comptimePrint("vec Poly1305 P={d}", .{P}), size, iters * size, nowNs() - t0);
            }
        }

        const aes = std.crypto.core.aes.Aes128.initEnc(key[0..16].*);
        var j: [16]u8 = @splat(0);
        t0 = nowNs();
        for (0..iters) |_| std.crypto.core.modes.ctr(@TypeOf(aes), aes, d, d, j, .big);
        report("std AES-128-CTR only", size, iters * size, nowNs() - t0);

        t0 = nowNs();
        for (0..iters) |_| {
            var mac = Ghash.initForBlockCount(&j, size / 16 + 2);
            mac.update(d);
            mac.final(&tag);
        }
        report("std GHASH only", size, iters * size, nowNs() - t0);
        j[0] +%= tag[0];
    }
    std.debug.print("{x}\n", .{tag[0]});
}
