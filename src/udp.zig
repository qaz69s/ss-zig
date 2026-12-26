//! Shadowsocks UDP：包编解码（SIP004 / SIP022）、服务端 NAT 会话、滑动窗口防重放。
//!
//! SIP004：salt || AEAD(subkey(salt), nonce=0, addr || payload) || tag
//! SIP022 AES：AES-ECB(PSK, session_id || packet_id) || AEAD(subkey(session_id),
//!   nonce=header[4..16], type || ts || [client_sid] || padlen || padding || addr || payload) || tag
//! SIP022 ChaCha：nonce(24) || XChaCha20-Poly1305(PSK, session_id || packet_id || 主头 || payload) || tag
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const cipher = @import("cipher.zig");
const conn = @import("conn.zig");
const socksaddr = @import("socksaddr.zig");
const tcp = @import("tcp.zig");
const net = std.Io.net;
const Addr = socksaddr.Addr;
const Config = cipher.Config;
const tag_len = cipher.tag_len;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;

/// 包头最大开销（nonce 24 + id 16 + 主头 19 + 地址 259 + tag 16）之上留余量。
pub const max_overhead = 400;
pub const recv_buf_len = 65536;
pub const send_buf_len = recv_buf_len + max_overhead;

/// 2022 发送端会话状态（session id + packet id 计数 + AES 方法的会话子密钥）。
pub const SendState = struct {
    sid: [8]u8 = @splat(0),
    pid: u64 = 0,
    subkey: [cipher.max_key_len]u8 = @splat(0),

    pub fn init(cfg: *const Config) SendState {
        var s: SendState = .{};
        rt.randomBytes(&s.sid);
        if (cfg.method.is2022()) s.subkey = cfg.deriveSubkey(&s.sid);
        return s;
    }
};

pub const Opened = struct {
    sid: [8]u8 = @splat(0),
    pid: u64 = 0,
    typ: u8 = 0,
    csid: [8]u8 = @splat(0),
    addr: Addr = .{},
    payload: []u8 = &.{},
};

fn blockEncrypt(cfg: *const Config, blk: *[16]u8) void {
    const src = blk.*;
    switch (cfg.method) {
        .blake3_aes_128_gcm => Aes128.initEnc(cfg.key[0..16].*).encrypt(blk, &src),
        .blake3_aes_256_gcm => Aes256.initEnc(cfg.key).encrypt(blk, &src),
        else => unreachable,
    }
}

fn blockDecrypt(cfg: *const Config, blk: *[16]u8) void {
    const src = blk.*;
    switch (cfg.method) {
        .blake3_aes_128_gcm => Aes128.initDec(cfg.key[0..16].*).decrypt(blk, &src),
        .blake3_aes_256_gcm => Aes256.initDec(cfg.key).decrypt(blk, &src),
        else => unreachable,
    }
}

/// 编码一个 UDP 包。typ=0 客户端→服务端；typ=1 服务端→客户端（附 csid）。
/// 经典方法忽略 st/typ/csid。
pub fn seal(cfg: *const Config, out: []u8, st: ?*SendState, typ: u8, csid: [8]u8, addr: *const Addr, payload: []const u8) []u8 {
    const m = cfg.method;
    if (!m.is2022()) {
        const sl = m.saltLen();
        rt.randomBytes(out[0..sl]);
        var aead = cfg.sessionAead(out[0..sl]);
        var n = sl;
        n += addr.encode(.socks, out[n..]);
        @memcpy(out[n..][0..payload.len], payload);
        n += payload.len;
        aead.seal(out[sl..n], out[n..][0..tag_len]);
        return out[0 .. n + tag_len];
    }
    const s = st.?;
    const pid = s.pid;
    s.pid +%= 1;
    const chacha = m == .blake3_chacha20_poly1305;
    const idpos: usize = if (chacha) 24 else 0;
    if (chacha) rt.randomBytes(out[0..24]);
    @memcpy(out[idpos..][0..8], &s.sid);
    std.mem.writeInt(u64, out[idpos + 8 ..][0..8], pid, .big);
    var n: usize = idpos + 16;
    out[n] = typ;
    n += 1;
    std.mem.writeInt(u64, out[n..][0..8], @intCast(rt.unixSeconds()), .big);
    n += 8;
    if (typ == tcp.type_server) {
        @memcpy(out[n..][0..8], &csid);
        n += 8;
    }
    std.mem.writeInt(u16, out[n..][0..2], 0, .big); // padding length
    n += 2;
    n += addr.encode(.socks, out[n..]);
    @memcpy(out[n..][0..payload.len], payload);
    n += payload.len;
    if (chacha) {
        const nonce = out[0..24].*;
        cipher.XChaCha20Poly1305.encrypt(out[24..n], out[n..][0..tag_len], out[24..n], &.{}, nonce, cfg.key);
    } else {
        const nonce = out[4..16].*;
        cipher.sealWith(m.kind(), &s.subkey, nonce, out[16..n], out[n..][0..tag_len]);
        blockEncrypt(cfg, out[0..16]);
    }
    return out[0 .. n + tag_len];
}

const SliceReader = struct {
    s: []const u8,
    pos: usize = 0,
    pub fn readFull(self: *SliceReader, buf: []u8) !void {
        if (self.s.len - self.pos < buf.len) return error.EndOfStream;
        @memcpy(buf, self.s[self.pos..][0..buf.len]);
        self.pos += buf.len;
    }
};

pub fn openClassic(cfg: *const Config, pkt: []u8) !Opened {
    const sl = cfg.method.saltLen();
    if (pkt.len < sl + tag_len + 1) return error.ShortPacket;
    var aead = cfg.sessionAead(pkt[0..sl]);
    const body = pkt[sl .. pkt.len - tag_len];
    try aead.open(body, pkt[pkt.len - tag_len ..][0..tag_len].*);
    var r: SliceReader = .{ .s = body };
    var o: Opened = .{};
    o.addr = try Addr.decode(&r, .socks);
    o.payload = body[r.pos..];
    return o;
}

/// 主头：type || ts || [csid] || padlen || padding || addr || payload。
fn parseMain(buf: []u8, o: *Opened) !void {
    if (buf.len < 1 + 8 + 2) return error.ShortPacket;
    o.typ = buf[0];
    if (o.typ != tcp.type_client and o.typ != tcp.type_server) return error.BadHeaderType;
    if (!tcp.timeOk(std.mem.readInt(u64, buf[1..9], .big))) return error.BadTimestamp;
    var p: usize = 9;
    if (o.typ == tcp.type_server) {
        if (buf.len < p + 8 + 2) return error.ShortPacket;
        @memcpy(&o.csid, buf[p..][0..8]);
        p += 8;
    }
    const pad: usize = std.mem.readInt(u16, buf[p..][0..2], .big);
    p += 2;
    if (p + pad > buf.len) return error.BadPadding;
    p += pad;
    var r: SliceReader = .{ .s = buf[p..] };
    o.addr = try Addr.decode(&r, .socks);
    o.payload = buf[p + r.pos ..];
}

pub const SepHeader = struct { sid: [8]u8, pid: u64 };

/// 2022 AES：原地解密独立头。
pub fn openHeaderAes(cfg: *const Config, pkt: []u8) !SepHeader {
    if (pkt.len < 16 + tag_len + 11) return error.ShortPacket;
    blockDecrypt(cfg, pkt[0..16]);
    return .{ .sid = pkt[0..8].*, .pid = std.mem.readInt(u64, pkt[8..16], .big) };
}

/// 2022 AES：用会话子密钥解密包体（独立头已被 openHeaderAes 解密）。
pub fn openBodyAes(cfg: *const Config, pkt: []u8, subkey: *const [cipher.max_key_len]u8) !Opened {
    const body = pkt[16 .. pkt.len - tag_len];
    try cipher.openWith(cfg.method.kind(), subkey, pkt[4..16].*, body, pkt[pkt.len - tag_len ..][0..tag_len].*);
    var o: Opened = .{ .sid = pkt[0..8].*, .pid = std.mem.readInt(u64, pkt[8..16], .big) };
    try parseMain(body, &o);
    return o;
}

pub fn openChacha(cfg: *const Config, pkt: []u8) !Opened {
    if (pkt.len < 24 + 16 + 11 + tag_len) return error.ShortPacket;
    const body = pkt[24 .. pkt.len - tag_len];
    try cipher.XChaCha20Poly1305.decrypt(body, body, pkt[pkt.len - tag_len ..][0..tag_len].*, &.{}, pkt[0..24].*, cfg.key);
    var o: Opened = .{ .sid = body[0..8].*, .pid = std.mem.readInt(u64, body[8..16], .big) };
    try parseMain(body[16..], &o);
    return o;
}

/// 滑动窗口防重放（窗口 1024 个 packet id）。
pub const Window = struct {
    const size: u64 = 1024;
    const words = size / 64;
    last: u64 = 0,
    bits: [words]u64 = @splat(0),
    started: bool = false,

    fn bit(w: *const Window, pid: u64) bool {
        const i = pid % size;
        return (w.bits[i / 64] >> @intCast(i % 64)) & 1 != 0;
    }
    fn setBit(w: *Window, pid: u64, v: bool) void {
        const i = pid % size;
        const mask = @as(u64, 1) << @intCast(i % 64);
        if (v) w.bits[i / 64] |= mask else w.bits[i / 64] &= ~mask;
    }

    pub fn check(w: *const Window, pid: u64) bool {
        if (!w.started or pid > w.last) return true;
        if (w.last - pid >= size) return false;
        return !w.bit(pid);
    }

    pub fn update(w: *Window, pid: u64) void {
        if (!w.started) {
            w.started = true;
            w.bits = @splat(0);
            w.last = pid;
        } else if (pid > w.last) {
            if (pid - w.last >= size) {
                w.bits = @splat(0);
            } else {
                var x = w.last + 1;
                while (x <= pid) : (x += 1) w.setBit(x, false);
            }
            w.last = pid;
        }
        w.setBit(pid, true);
    }
};

test "window" {
    var w: Window = .{};
    try std.testing.expect(w.check(0));
    w.update(0);
    try std.testing.expect(!w.check(0));
    try std.testing.expect(w.check(2));
    w.update(2);
    try std.testing.expect(w.check(1));
    w.update(1);
    try std.testing.expect(!w.check(1));
    w.update(5000);
    try std.testing.expect(!w.check(2));
    try std.testing.expect(w.check(4999));
}

/// 收到的任意 UDP 包按方法解开（客户端用：服务端会话密钥按需派生）。
pub const RecvKeyCache = struct {
    sid: [8]u8 = @splat(0),
    key: [cipher.max_key_len]u8 = @splat(0),
    valid: bool = false,
};

pub fn openAny(cfg: *const Config, pkt: []u8, cache: *RecvKeyCache) !Opened {
    const m = cfg.method;
    if (!m.is2022()) return openClassic(cfg, pkt);
    if (m == .blake3_chacha20_poly1305) return openChacha(cfg, pkt);
    const h = try openHeaderAes(cfg, pkt);
    if (!cache.valid or !std.mem.eql(u8, &cache.sid, &h.sid)) {
        const k = cfg.deriveSubkey(&h.sid);
        const o = try openBodyAes(cfg, pkt, &k);
        cache.* = .{ .sid = h.sid, .key = k, .valid = true };
        return o;
    }
    return openBodyAes(cfg, pkt, &cache.key);
}

test "udp codec roundtrip" {
    const methods = [_]struct { cipher.Method, []const u8 }{
        .{ .aes_128_gcm, "pw" },
        .{ .chacha20_ietf_poly1305, "pw" },
        .{ .blake3_aes_128_gcm, "AAECAwQFBgcICQoLDA0ODw==" },
        .{ .blake3_aes_256_gcm, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" },
        .{ .blake3_chacha20_poly1305, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" },
    };
    rt.init(std.testing.io, std.testing.allocator);
    for (methods) |mm| {
        const cfg = try Config.init(mm[0], mm[1]);
        var st = SendState.init(&cfg);
        var out: [send_buf_len]u8 = undefined;
        const a = try Addr.fromFqdn("example.com", 53);
        const pkt = seal(&cfg, &out, &st, tcp.type_client, @splat(0), &a, "hello");
        var cache: RecvKeyCache = .{};
        const o = try openAny(&cfg, pkt, &cache);
        try std.testing.expectEqualStrings("hello", o.payload);
        try std.testing.expectEqualStrings("example.com", o.addr.fqdn());
        if (cfg.method.is2022()) {
            try std.testing.expectEqual(st.sid, o.sid);
            try std.testing.expectEqual(@as(u8, tcp.type_client), o.typ);
        }
    }
}

// ------------------------------------------------------------------ UDP socket

/// 双栈 [::]:0 出站 socket（失败退回 0.0.0.0:0）。
pub const UdpSock = struct {
    sock: net.Socket,
    dual: bool,

    pub fn open() !UdpSock {
        const any6: net.IpAddress = .{ .ip6 = net.Ip6Address.unspecified(0) };
        if (any6.bind(rt.io, .{ .mode = .dgram, .ip6_only = false })) |s| {
            return .{ .sock = s, .dual = true };
        } else |_| {}
        const any4: net.IpAddress = .{ .ip4 = net.Ip4Address.unspecified(0) };
        return .{ .sock = try any4.bind(rt.io, .{ .mode = .dgram }), .dual = false };
    }

    pub fn sendTo(u: *UdpSock, dest: net.IpAddress, data: []const u8) !void {
        const d: net.IpAddress = if (u.dual) switch (dest) {
            .ip4 => |v| .{ .ip6 = net.Ip6Address.fromIp4(v) },
            .ip6 => dest,
        } else dest;
        try u.sock.send(rt.io, &d, data);
    }

    pub fn close(u: *UdpSock) void {
        u.sock.close(rt.io);
    }
};

pub fn resolve(a: *const Addr) ?net.IpAddress {
    if (a.kind != .fqdn) return a.toIpAddress();
    return conn.resolveHost(a.fqdn(), a.port);
}

pub fn timeoutMs(ms: i64) std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
}

// ------------------------------------------------------------------ 服务端

/// NAT 会话空闲超时（SIP022 要求 >= 60 秒）。
const idle_ms: i64 = 120_000;

const Key = [18]u8;

const Entry = struct {
    key: Key,
    out: UdpSock,
    mu: std.Io.Mutex = .init,
    client: net.IpAddress,
    last: std.atomic.Value(i64),
    // 2022
    csid: [8]u8 = @splat(0),
    recv_key: [cipher.max_key_len]u8 = @splat(0),
    window: Window = .{},
    send: SendState = .{},
};

const Server = struct {
    cfg: *const Config,
    sock: net.Socket,
    mutex: std.Io.Mutex = .init,
    map: std.AutoHashMapUnmanaged(Key, *Entry) = .empty,
};

var server: Server = undefined;

fn addrKey(a: net.IpAddress) Key {
    var k: Key = @splat(0);
    switch (a) {
        .ip4 => |v| {
            k[10] = 0xff;
            k[11] = 0xff;
            @memcpy(k[12..16], &v.bytes);
            std.mem.writeInt(u16, k[16..18], v.port, .big);
        },
        .ip6 => |v| {
            @memcpy(k[0..16], &v.bytes);
            std.mem.writeInt(u16, k[16..18], v.port, .big);
        },
    }
    return k;
}

/// 服务端 UDP 主循环（独立线程）。
pub fn serve(cfg: *const Config, sock: net.Socket) void {
    server = .{ .cfg = cfg, .sock = sock };
    var buf: [recv_buf_len]u8 = undefined;
    while (true) {
        const msg = server.sock.receive(rt.io, &buf) catch |e| {
            log.debug("udp receive: {t}", .{e});
            continue;
        };
        handlePacket(msg.from, msg.data) catch |e| log.debug("udp packet from {f}: {t}", .{ msg.from, e });
    }
}

fn handlePacket(from: net.IpAddress, pkt: []u8) !void {
    const cfg = server.cfg;
    const m = cfg.method;
    var key: Key = @splat(0);
    var o: Opened = undefined;
    var subkey: [cipher.max_key_len]u8 = @splat(0);
    if (!m.is2022()) {
        o = try openClassic(cfg, pkt);
        key = addrKey(from);
    } else if (m == .blake3_chacha20_poly1305) {
        o = try openChacha(cfg, pkt);
        @memcpy(key[0..8], &o.sid);
    } else {
        const h = try openHeaderAes(cfg, pkt);
        @memcpy(key[0..8], &h.sid);
        var cached = false;
        {
            server.mutex.lockUncancelable(rt.io);
            defer server.mutex.unlock(rt.io);
            if (server.map.get(key)) |e| {
                subkey = e.recv_key;
                cached = true;
            }
        }
        if (!cached) subkey = cfg.deriveSubkey(&h.sid);
        o = try openBodyAes(cfg, pkt, &subkey);
    }
    if (m.is2022() and o.typ != tcp.type_client) return error.BadHeaderType;

    const dest = resolve(&o.addr) orelse return error.ResolveFailed;

    server.mutex.lockUncancelable(rt.io);
    defer server.mutex.unlock(rt.io);
    const e = server.map.get(key) orelse blk: {
        const ne = try rt.gpa.create(Entry);
        errdefer rt.gpa.destroy(ne);
        ne.* = .{
            .key = key,
            .out = try UdpSock.open(),
            .client = from,
            .last = .init(rt.nowMs()),
        };
        errdefer ne.out.close();
        if (m.is2022()) {
            ne.csid = o.sid;
            ne.recv_key = subkey;
            ne.send = SendState.init(cfg);
        }
        try server.map.put(rt.gpa, key, ne);
        errdefer _ = server.map.remove(key);
        try rt.spawn(entryLoop, .{ne});
        log.debug("udp session {f} -> new", .{from});
        break :blk ne;
    };
    if (m.is2022()) {
        if (!e.window.check(o.pid)) return error.ReplayedPacket;
        e.window.update(o.pid);
    }
    {
        e.mu.lockUncancelable(rt.io);
        defer e.mu.unlock(rt.io);
        e.client = from;
    }
    e.last.store(rt.nowMs(), .monotonic);
    e.out.sendTo(dest, o.payload) catch |err| log.debug("udp send {f}: {t}", .{ &o.addr, err });
}

fn tryExpire(e: *Entry, force: bool) bool {
    server.mutex.lockUncancelable(rt.io);
    defer server.mutex.unlock(rt.io);
    if (!force and rt.nowMs() - e.last.load(.monotonic) < idle_ms) return false;
    _ = server.map.remove(e.key);
    return true;
}

fn entryLoop(e: *Entry) void {
    const cfg = server.cfg;
    const buf = rt.gpa.alloc(u8, recv_buf_len + send_buf_len) catch {
        _ = tryExpire(e, true);
        e.out.close();
        rt.gpa.destroy(e);
        return;
    };
    defer rt.gpa.free(buf);
    const rbuf = buf[0..recv_buf_len];
    const obuf = buf[recv_buf_len..];
    while (true) {
        const msg = e.out.sock.receiveTimeout(rt.io, rbuf, timeoutMs(1000)) catch |err| switch (err) {
            error.Timeout => {
                if (tryExpire(e, false)) break;
                continue;
            },
            else => {
                _ = tryExpire(e, true);
                break;
            },
        };
        e.last.store(rt.nowMs(), .monotonic);
        const src = Addr.fromIpAddress(msg.from);
        const client = blk: {
            e.mu.lockUncancelable(rt.io);
            defer e.mu.unlock(rt.io);
            break :blk e.client;
        };
        const pkt = seal(cfg, obuf, &e.send, tcp.type_server, e.csid, &src, msg.data);
        server.sock.send(rt.io, &client, pkt) catch |err| log.debug("udp reply: {t}", .{err});
    }
    e.out.close();
    rt.gpa.destroy(e);
}
