//! Shadowsocks TCP 流（SIP004 / SIP022）的加解密泵与服务端/客户端握手。
//!
//! 加密方向（明文 fd -> 密文 fd）：readv 直接读进每个 chunk 的 payload 槽位，
//! 原地加密，再用一次 writev 把所有 chunk 写出去，全程不做额外拷贝。
//! 解密方向（密文 fd -> 明文 fd）：大缓冲读入，逐 chunk 原地解密，
//! 用 writev 把所有明文片段一次写出；只有跨缓冲尾部的半个 chunk 需要搬移。
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const sys = @import("sys.zig");
const cipher = @import("cipher.zig");
const conn = @import("conn.zig");
const socksaddr = @import("socksaddr.zig");
const evloop = @import("evloop.zig");
const net = std.Io.net;
const Addr = socksaddr.Addr;
const Aead = cipher.Aead;
const Config = cipher.Config;
const tag_len = cipher.tag_len;

const len_chunk = 2 + tag_len;

/// 2022 请求/响应头里允许的最大时间差（秒）。
pub const max_time_diff: i64 = 30;

pub const type_client: u8 = 0;
pub const type_server: u8 = 1;

pub fn timeOk(ts: u64) bool {
    const now = rt.unixSeconds();
    const t: i64 = @intCast(@min(ts, @as(u64, std.math.maxInt(i63))));
    const d = if (now > t) now - t else t - now;
    return d <= max_time_diff;
}

fn chunkSlots(maxp: usize) usize {
    // 一次 readv 最多读约 128 KiB。
    return if (maxp > 0x3FFF) 2 else 8;
}

// ------------------------------------------------------------------ 加密泵

const RawErr = error{ Again, Failed };

fn rawRead(fd: sys.Fd, buf: []u8) RawErr!usize {
    while (true) {
        const rc = std.os.linux.read(fd, buf.ptr, buf.len);
        switch (std.os.linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            .AGAIN => return error.Again,
            else => return error.Failed,
        }
    }
}

pub const EncryptJob = struct {
    src: sys.Fd,
    dst: sys.Fd,
    aead: Aead,
    maxp: usize,
    /// 第一次写出时放在最前面的字节（通常是 salt）。
    prefix: []const u8 = &.{},
    /// 2022 服务端响应：第一个长度 chunk 换成响应头（type=1, ts, 请求 salt, len）。
    req_salt: ?[]const u8 = null,

    buf: []u8 = &.{},
    nslots: usize = 0,
    in_iov: [8]sys.iovec = undefined,
    hdr_buf: [cipher.max_key_len + 1 + 8 + cipher.max_key_len + 2 + tag_len]u8 = undefined,
    first: bool = true,

    pub fn prepare(job: *EncryptJob) !void {
        const maxp = job.maxp;
        const slot = len_chunk + maxp + tag_len;
        job.nslots = chunkSlots(maxp);
        job.buf = try rt.gpa.alloc(u8, slot * job.nslots);
        for (0..job.nslots) |i| job.in_iov[i] = .{ .base = job.buf.ptr + i * slot + len_chunk, .len = maxp };
    }

    pub fn deinit(job: *EncryptJob) void {
        rt.gpa.free(job.buf);
        job.buf = &.{};
    }

    /// 读一批明文并加密，输出片段写进 out（最多 nslots + 2 个）。
    pub fn produce(job: *EncryptJob, out: []sys.iovec_const) evloop.ProduceResult {
        const n = while (true) {
            const rc = std.os.linux.readv(job.src, &job.in_iov, @intCast(job.nslots));
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => break rc,
                .INTR => continue,
                .AGAIN => return .again,
                else => return .err,
            }
        };
        if (n == 0) return .eof;
        const maxp = job.maxp;
        const slot = len_chunk + maxp + tag_len;
        var k: usize = 0;
        var remaining = n;
        var i: usize = 0;
        while (remaining > 0) : (i += 1) {
            const plen = @min(remaining, maxp);
            const base = job.buf[i * slot ..][0..slot];
            if (job.first and i == 0 and job.req_salt != null) {
                const rs = job.req_salt.?;
                const sl = job.prefix.len;
                @memcpy(job.hdr_buf[0..sl], job.prefix);
                const h = job.hdr_buf[sl..];
                const hl = 1 + 8 + rs.len + 2;
                h[0] = type_server;
                std.mem.writeInt(u64, h[1..9], @intCast(rt.unixSeconds()), .big);
                @memcpy(h[9..][0..rs.len], rs);
                std.mem.writeInt(u16, h[9 + rs.len ..][0..2], @intCast(plen), .big);
                job.aead.seal(h[0..hl], h[hl..][0..tag_len]);
                out[k] = sys.iovc(job.hdr_buf[0 .. sl + hl + tag_len]);
                k += 1;
                job.aead.seal(base[len_chunk..][0..plen], base[len_chunk + plen ..][0..tag_len]);
                out[k] = sys.iovc(base[len_chunk .. len_chunk + plen + tag_len]);
                k += 1;
            } else {
                if (job.first and i == 0 and job.prefix.len > 0) {
                    out[k] = sys.iovc(job.prefix);
                    k += 1;
                }
                std.mem.writeInt(u16, base[0..2], @intCast(plen), .big);
                job.aead.seal(base[0..2], base[2..len_chunk]);
                job.aead.seal(base[len_chunk..][0..plen], base[len_chunk + plen ..][0..tag_len]);
                out[k] = sys.iovc(base[0 .. len_chunk + plen + tag_len]);
                k += 1;
            }
            remaining -= plen;
        }
        job.first = false;
        return .{ .out = .{ .n = k, .bytes = n } };
    }

    fn produceOpaque(ctx: *anyopaque, out: []sys.iovec_const) evloop.ProduceResult {
        const job: *EncryptJob = @ptrCast(@alignCast(ctx));
        return job.produce(out);
    }

    /// 阻塞版（事件循环不可用时）。
    pub fn run(job: *EncryptJob) void {
        if (job.buf.len == 0) job.prepare() catch return;
        defer job.deinit();
        var out: [10]sys.iovec_const = undefined;
        while (true) {
            switch (job.produce(&out)) {
                .out => |o| sys.writevAll(job.dst, out[0..o.n]) catch return,
                else => return,
            }
        }
    }
};

// ------------------------------------------------------------------ 解密

pub const Decoder = struct {
    fd: sys.Fd,
    buf: []u8,
    start: usize = 0,
    end: usize = 0,
    max_chunk: usize,

    pub fn init(fd: sys.Fd, maxp: usize) !Decoder {
        const max_chunk = len_chunk + maxp + tag_len;
        const size: usize = if (maxp > 0x3FFF) 4 * 65536 else 8 * 16384 + max_chunk;
        return .{ .fd = fd, .buf = try rt.gpa.alloc(u8, size), .max_chunk = max_chunk };
    }

    pub fn deinit(d: *Decoder) void {
        rt.gpa.free(d.buf);
        d.buf = &.{};
    }

    fn avail(d: *const Decoder) usize {
        return d.end - d.start;
    }

    fn compact(d: *Decoder) void {
        if (d.start == 0) return;
        const n = d.end - d.start;
        @memmove(d.buf[0..n], d.buf[d.start..d.end]);
        d.start = 0;
        d.end = n;
    }

    /// 保证缓冲里至少有 min 字节（阻塞读，握手阶段用）。
    pub fn fill(d: *Decoder, min: usize) !void {
        if (min > d.buf.len) return error.ChunkTooLarge;
        while (d.end - d.start < min) {
            if (d.buf.len - d.start < min) d.compact();
            const n = try sys.read(d.fd, d.buf[d.end..]);
            if (n == 0) return error.EndOfStream;
            d.end += n;
        }
    }

    pub fn take(d: *Decoder, n: usize) []u8 {
        const s = d.buf[d.start..][0..n];
        d.start += n;
        return s;
    }

    /// 读并解密一个完整的 [len][payload] chunk，返回明文 payload（指向内部缓冲）。
    pub fn readChunk(d: *Decoder, aead: *Aead, maxp: usize) ![]u8 {
        try d.fill(len_chunk);
        const lc = d.take(len_chunk);
        try aead.open(lc[0..2], lc[2..len_chunk].*);
        const l = std.mem.readInt(u16, lc[0..2], .big);
        if (l > maxp) return error.BadChunkLength;
        try d.fill(@as(usize, l) + tag_len);
        const p = d.take(@as(usize, l) + tag_len);
        try aead.open(p[0..l], p[l..][0..tag_len].*);
        return p[0..l];
    }
};

pub const DecryptJob = struct {
    dec: *Decoder,
    aead: Aead,
    maxp: usize,
    dst: sys.Fd,
    /// 已知下一个 payload chunk 的长度（2022 响应头之后）。
    pending: ?usize = null,
    /// 客户端方向：开始前先读响应 salt / 头（见 client 握手）。
    client_resp: ?ClientResp = null,

    /// 解析客户端方向的响应 salt / 头。缓冲不够返回 false。
    fn tryResponseHeader(job: *DecryptJob, cr: *const ClientResp) !bool {
        const c = cr.cfg;
        const sl = c.method.saltLen();
        const d = job.dec;
        const need = if (c.method.is2022()) sl + 1 + 8 + sl + 2 + tag_len else sl;
        if (d.avail() < need) return false;
        job.aead = c.sessionAead(d.take(sl));
        if (c.method.is2022()) {
            const hl = 1 + 8 + sl + 2;
            const h = d.take(hl + tag_len);
            try job.aead.open(h[0..hl], h[hl..][0..tag_len].*);
            if (h[0] != type_server) return error.BadHeaderType;
            if (!timeOk(std.mem.readInt(u64, h[1..9], .big))) return error.BadTimestamp;
            if (!std.mem.eql(u8, h[9..][0..sl], cr.req_salt[0..sl])) return error.SaltMismatch;
            job.pending = std.mem.readInt(u16, h[9 + sl ..][0..2], .big);
        }
        return true;
    }

    /// 解密缓冲里所有完整 chunk（最多 out.len 个片段）；一个都没有就读更多。
    pub fn produce(job: *DecryptJob, out: []sys.iovec_const) evloop.ProduceResult {
        const d = job.dec;
        while (true) {
            var ready = true;
            if (job.client_resp) |*cr| {
                const got = job.tryResponseHeader(cr) catch |e| {
                    log.debug("read response header: {t}", .{e});
                    return .err;
                };
                if (got) job.client_resp = null else ready = false;
            }
            var k: usize = 0;
            var bytes: usize = 0;
            var progressed = false;
            if (ready) while (k < out.len) {
                if (job.pending == null) {
                    if (d.avail() < len_chunk) break;
                    const lc = d.buf[d.start..][0..len_chunk];
                    job.aead.open(lc[0..2], lc[2..len_chunk].*) catch return .err;
                    const l = std.mem.readInt(u16, lc[0..2], .big);
                    if (l > job.maxp) return .err;
                    job.pending = l;
                    d.start += len_chunk;
                }
                const p = job.pending.?;
                if (d.avail() < p + tag_len) break;
                const c = d.buf[d.start..][0 .. p + tag_len];
                job.aead.open(c[0..p], c[p..][0..tag_len].*) catch return .err;
                if (p > 0) {
                    out[k] = sys.iovc(c[0..p]);
                    k += 1;
                    bytes += p;
                }
                d.start += p + tag_len;
                job.pending = null;
                progressed = true;
            };
            if (k > 0) return .{ .out = .{ .n = k, .bytes = bytes } };
            if (progressed) continue; // 只有空 chunk：再看看
            // 缓冲里没有完整 chunk：整理缓冲后读更多。
            if (d.start == d.end) {
                d.start = 0;
                d.end = 0;
            } else if (d.buf.len - d.end < d.max_chunk) d.compact();
            const n = rawRead(d.fd, d.buf[d.end..]) catch |e| return switch (e) {
                error.Again => .again,
                error.Failed => .err,
            };
            if (n == 0) return .eof;
            d.end += n;
        }
    }

    fn produceOpaque(ctx: *anyopaque, out: []sys.iovec_const) evloop.ProduceResult {
        const job: *DecryptJob = @ptrCast(@alignCast(ctx));
        return job.produce(out);
    }

    /// 阻塞版（事件循环不可用时）。
    pub fn run(job: *DecryptJob) void {
        var out: [64]sys.iovec_const = undefined;
        while (true) {
            switch (job.produce(&out)) {
                .out => |o| sys.writevAll(job.dst, out[0..o.n]) catch return,
                else => return,
            }
        }
    }
};

pub const ClientResp = struct {
    cfg: *const Config,
    req_salt: [cipher.max_key_len]u8,
};

// ------------------------------------------------------------------ 双向转发

fn runEnc(job: *EncryptJob, a: sys.Fd, b: sys.Fd) void {
    job.run();
    sys.shutdown(a, .both);
    sys.shutdown(b, .both);
}

fn runDec(job: *DecryptJob, a: sys.Fd, b: sys.Fd) void {
    job.run();
    sys.shutdown(a, .both);
    sys.shutdown(b, .both);
}

/// 交给事件循环的连接：两个方向的状态都搬到堆上（握手线程随即返回）。
const EvConn = struct {
    conn: evloop.Conn,
    p_enc: evloop.Pump,
    p_dec: evloop.Pump,
    enc: EncryptJob,
    dec: DecryptJob,
    decoder: Decoder,
    prefix: [cipher.max_key_len]u8,
    req_salt: [cipher.max_key_len]u8,

    fn free(c: *evloop.Conn) void {
        const self: *EvConn = @alignCast(@fieldParentPtr("conn", c));
        self.enc.deinit();
        self.decoder.deinit();
        rt.gpa.destroy(self);
    }
};

/// 尝试交给事件循环。成功后 enc/dec 的缓冲所有权转移（调用方的 Decoder 被清空）。
fn relayEv(enc: *EncryptJob, dec: *DecryptJob) bool {
    if (!evloop.available()) return false;
    const plain = evloop.dup(enc.src) orelse return false;
    const ciph = evloop.dup(enc.dst) orelse {
        _ = std.os.linux.close(plain);
        return false;
    };
    const self = rt.gpa.create(EvConn) catch {
        _ = std.os.linux.close(plain);
        _ = std.os.linux.close(ciph);
        return false;
    };
    self.enc = enc.*;
    self.enc.src = plain;
    self.enc.dst = ciph;
    @memcpy(self.prefix[0..enc.prefix.len], enc.prefix);
    self.enc.prefix = self.prefix[0..enc.prefix.len];
    if (enc.req_salt) |rs| {
        @memcpy(self.req_salt[0..rs.len], rs);
        self.enc.req_salt = self.req_salt[0..rs.len];
    }
    self.enc.buf = &.{};
    self.enc.prepare() catch {
        rt.gpa.destroy(self);
        _ = std.os.linux.close(plain);
        _ = std.os.linux.close(ciph);
        return false;
    };
    self.decoder = dec.dec.*;
    self.decoder.fd = ciph;
    self.dec = dec.*;
    self.dec.dec = &self.decoder;
    self.dec.dst = plain;
    self.p_enc = .{ .src = plain, .dst = ciph, .ctx = &self.enc, .produceFn = EncryptJob.produceOpaque };
    self.p_dec = .{ .src = ciph, .dst = plain, .ctx = &self.dec, .produceFn = DecryptJob.produceOpaque };
    self.conn = .{ .fds = .{ plain, ciph }, .pumps = .{ &self.p_enc, &self.p_dec }, .freeFn = EvConn.free };
    if (!evloop.register(&self.conn)) {
        self.enc.deinit();
        rt.gpa.destroy(self);
        _ = std.os.linux.close(plain);
        _ = std.os.linux.close(ciph);
        return false;
    }
    // 解码缓冲已归事件循环所有。
    dec.dec.buf = &.{};
    return true;
}

/// 优先交给事件循环；不可用时退回每方向一个线程的阻塞版。
fn relay(enc: *EncryptJob, dec: *DecryptJob) void {
    if (relayEv(enc, dec)) return;
    const a = enc.src;
    const b = enc.dst;
    const t = std.Thread.spawn(.{ .stack_size = 256 * 1024 }, runEnc, .{ enc, a, b }) catch {
        sys.shutdown(a, .both);
        sys.shutdown(b, .both);
        return;
    };
    runDec(dec, a, b);
    t.join();
}

// ------------------------------------------------------------------ 服务端

/// 2022 salt 池：60 秒内出现过的请求 salt 一律视为重放。
const salt_pool = struct {
    const ttl_ms: i64 = 60_000;
    var mutex: std.Io.Mutex = .init;
    var map: std.AutoHashMapUnmanaged([cipher.max_key_len]u8, i64) = .empty;
    var last_purge: i64 = 0;

    /// 新 salt 返回 true 并记录；重复返回 false。
    fn checkAndInsert(salt: []const u8) bool {
        var key: [cipher.max_key_len]u8 = @splat(0);
        @memcpy(key[0..salt.len], salt);
        const now = rt.nowMs();
        mutex.lockUncancelable(rt.io);
        defer mutex.unlock(rt.io);
        if (now - last_purge > 5_000) {
            purge(now);
            last_purge = now;
        }
        const gop = map.getOrPut(rt.gpa, key) catch return true;
        if (gop.found_existing and gop.value_ptr.* > now) return false;
        gop.value_ptr.* = now + ttl_ms;
        return true;
    }

    fn purge(now: i64) void {
        var expired: [256][cipher.max_key_len]u8 = undefined;
        while (true) {
            var n: usize = 0;
            var it = map.iterator();
            while (it.next()) |e| {
                if (e.value_ptr.* <= now) {
                    expired[n] = e.key_ptr.*;
                    n += 1;
                    if (n == expired.len) break;
                }
            }
            for (expired[0..n]) |k| _ = map.remove(k);
            if (n < expired.len) break;
        }
    }
};

const SliceReader = struct {
    s: []const u8,
    pos: usize = 0,
    pub fn readFull(self: *SliceReader, buf: []u8) !void {
        if (self.s.len - self.pos < buf.len) return error.EndOfStream;
        @memcpy(buf, self.s[self.pos..][0..buf.len]);
        self.pos += buf.len;
    }
};

const Request = struct {
    target: Addr,
    payload: []const u8,
    salt: [cipher.max_key_len]u8,
};

fn readRequest(c: *const Config, d: *Decoder, aead: *Aead) !Request {
    const sl = c.method.saltLen();
    try d.fill(sl);
    var salt: [cipher.max_key_len]u8 = undefined;
    @memcpy(salt[0..sl], d.take(sl));
    aead.* = c.sessionAead(salt[0..sl]);
    if (c.method.is2022()) {
        try d.fill(11 + tag_len);
        const fh = d.take(11 + tag_len);
        try aead.open(fh[0..11], fh[11..][0..tag_len].*);
        if (fh[0] != type_client) return error.BadHeaderType;
        if (!timeOk(std.mem.readInt(u64, fh[1..9], .big))) return error.BadTimestamp;
        const vl: usize = std.mem.readInt(u16, fh[9..11], .big);
        try d.fill(vl + tag_len);
        const vh = d.take(vl + tag_len);
        try aead.open(vh[0..vl], vh[vl..][0..tag_len].*);
        var r: SliceReader = .{ .s = vh[0..vl] };
        const target = try Addr.decode(&r, .socks);
        var pb: [2]u8 = undefined;
        try r.readFull(&pb);
        const pad: usize = std.mem.readInt(u16, &pb, .big);
        if (pad > 900 or r.pos + pad > vl) return error.BadPadding;
        const payload = vh[r.pos + pad .. vl];
        if (payload.len == 0 and pad == 0) return error.NoPayloadNoPadding;
        if (!salt_pool.checkAndInsert(salt[0..sl])) return error.ReplayedSalt;
        return .{ .target = target, .payload = payload, .salt = salt };
    } else {
        const p = try d.readChunk(aead, c.method.maxPayload());
        var r: SliceReader = .{ .s = p };
        const target = try Addr.decode(&r, .socks);
        return .{ .target = target, .payload = p[r.pos..], .salt = salt };
    }
}

fn dialTarget(t: *const Addr) !net.Stream {
    return switch (t.kind) {
        .fqdn => conn.dialHost(t.fqdn(), t.port),
        else => t.toIpAddress().connect(rt.io, .{ .mode = .stream }),
    };
}

/// 服务端处理一条入站 TCP 连接。
pub fn serveConnection(c: *const Config, stream: net.Stream) void {
    const fd = stream.socket.handle;
    var close_rst = false;
    defer {
        if (close_rst) sys.setLingerZero(fd);
        stream.close(rt.io);
    }
    conn.setNoDelay(fd);
    sys.setKeepAlive(fd);
    const maxp = c.method.maxPayload();
    var dec = Decoder.init(fd, maxp) catch return;
    defer dec.deinit();
    var aead_in: Aead = undefined;

    // 握手阶段限时，防止半开连接占住线程。
    sys.setRecvTimeout(fd, 30_000);
    const req = readRequest(c, &dec, &aead_in) catch |e| {
        log.debug("bad request: {t}", .{e});
        // 认证失败：RST 关闭，不暴露读取了多少字节（SIP022 3.1.3 策略 1）。
        close_rst = true;
        return;
    };
    sys.setRecvTimeout(fd, 0);

    const rs = dialTarget(&req.target) catch |e| {
        log.debug("dial {f}: {t}", .{ &req.target, e });
        return;
    };
    defer rs.close(rt.io);
    const rfd = rs.socket.handle;
    conn.setNoDelay(rfd);
    sys.setKeepAlive(rfd);
    log.debug("tcp {f}", .{&req.target});
    if (req.payload.len > 0) sys.writeAll(rfd, req.payload) catch return;

    var salt: [cipher.max_key_len]u8 = undefined;
    const sl = c.method.saltLen();
    rt.randomBytes(salt[0..sl]);
    const req_salt = req.salt;

    var enc: EncryptJob = .{
        .src = rfd,
        .dst = fd,
        .aead = c.sessionAead(salt[0..sl]),
        .maxp = maxp,
        .prefix = salt[0..sl],
        .req_salt = if (c.method.is2022()) req_salt[0..sl] else null,
    };
    var dj: DecryptJob = .{ .dec = &dec, .aead = aead_in, .maxp = maxp, .dst = rfd };
    relay(&enc, &dj);
}

// ------------------------------------------------------------------ 客户端

pub const Upstream = struct {
    cfg: *const Config,
    host: []const u8,
    port: u16,
};

/// 客户端：本地连接 local（SOCKS 握手已完成并已回复成功）经 SS 服务端连 target。
/// `pre` 是本地连接里已经预读到的应用数据。
pub fn clientConnect(up: *const Upstream, local_fd: sys.Fd, target: *const Addr, pre: []const u8) void {
    const c = up.cfg;
    const m = c.method;
    const maxp = m.maxPayload();
    const sl = m.saltLen();

    const rs = conn.dialHost(up.host, up.port) catch |e| {
        log.warn("dial server {s}:{d}: {t}", .{ up.host, up.port, e });
        return;
    };
    defer rs.close(rt.io);
    const rfd = rs.socket.handle;
    conn.setNoDelay(rfd);
    sys.setKeepAlive(rfd);
    sys.setKeepAlive(local_fd);

    // 第一包：salt + 头 + 初始数据，一次 write 发出。
    const first_cap = sl + len_chunk + 11 + 300 + 2 + 900 + maxp + 2 * tag_len;
    const fb = rt.gpa.alloc(u8, first_cap) catch return;
    defer rt.gpa.free(fb);
    rt.randomBytes(fb[0..sl]);
    var salt: [cipher.max_key_len]u8 = undefined;
    @memcpy(salt[0..sl], fb[0..sl]);
    var aead = c.sessionAead(salt[0..sl]);
    var abuf: [300]u8 = undefined;
    const alen = target.encode(.socks, &abuf);

    var total: usize = 0;
    if (m.is2022()) {
        const fixed = fb[sl..][0 .. 11 + tag_len];
        const vstart = sl + 11 + tag_len;
        const pay_off = vstart + alen + 2;
        const max_init = maxp - alen - 2;
        const n = readInitial(local_fd, pre, fb[pay_off..][0..max_init]) orelse return;
        var pad: usize = 0;
        if (n == 0) {
            pad = 1 + @as(usize, rt.randomInt(u16) % 900);
            @memset(fb[pay_off..][0..pad], 0);
        }
        // padding 放在 payload 之前：payload 为空时才有 padding，两者不会同时存在。
        const vl = alen + 2 + pad + n;
        @memcpy(fb[vstart..][0..alen], abuf[0..alen]);
        std.mem.writeInt(u16, fb[vstart + alen ..][0..2], @intCast(pad), .big);
        fixed[0] = type_client;
        std.mem.writeInt(u64, fixed[1..9], @intCast(rt.unixSeconds()), .big);
        std.mem.writeInt(u16, fixed[9..11], @intCast(vl), .big);
        aead.seal(fixed[0..11], fixed[11..][0..tag_len]);
        aead.seal(fb[vstart..][0..vl], fb[vstart + vl ..][0..tag_len]);
        total = vstart + vl + tag_len;
    } else {
        const lc = fb[sl..][0..len_chunk];
        const pstart = sl + len_chunk;
        const max_init = maxp - alen;
        const n = readInitial(local_fd, pre, fb[pstart + alen ..][0..max_init]) orelse return;
        @memcpy(fb[pstart..][0..alen], abuf[0..alen]);
        const pl = alen + n;
        std.mem.writeInt(u16, lc[0..2], @intCast(pl), .big);
        aead.seal(lc[0..2], lc[2..len_chunk]);
        aead.seal(fb[pstart..][0..pl], fb[pstart + pl ..][0..tag_len]);
        total = pstart + pl + tag_len;
    }
    sys.writeAll(rfd, fb[0..total]) catch return;

    var dec = Decoder.init(rfd, maxp) catch return;
    defer dec.deinit();
    var cr: ClientResp = .{ .cfg = c, .req_salt = undefined };
    @memcpy(cr.req_salt[0..sl], salt[0..sl]);
    var enc: EncryptJob = .{ .src = local_fd, .dst = rfd, .aead = aead, .maxp = maxp };
    var dj: DecryptJob = .{ .dec = &dec, .aead = undefined, .maxp = maxp, .dst = local_fd, .client_resp = cr };
    relay(&enc, &dj);
}

/// 初始数据：优先用预读到的字节，否则最多等 50ms 读一次（客户端先说话的协议
/// 如 TLS 会在这段时间里发 ClientHello，这样它能和头一起发出）。
/// 返回读到的字节数；本地已关闭返回 null。
fn readInitial(fd: sys.Fd, pre: []const u8, out: []u8) ?usize {
    if (pre.len > 0) {
        const n = @min(pre.len, out.len);
        @memcpy(out[0..n], pre[0..n]);
        if (n < pre.len) return null; // 不会发生：预读缓冲只有 1 KiB
        return n;
    }
    if (!sys.pollIn(fd, 50)) return 0;
    const n = sys.read(fd, out) catch return null;
    if (n == 0) return null;
    return n;
}
