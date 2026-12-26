//! 客户端本地入站：SOCKS5（CONNECT + UDP ASSOCIATE）与 HTTP 代理（CONNECT）。
const std = @import("std");
const rt = @import("rt.zig");
const log = @import("log.zig");
const sys = @import("sys.zig");
const cipher = @import("cipher.zig");
const socksaddr = @import("socksaddr.zig");
const conn = @import("conn.zig");
const tcp = @import("tcp.zig");
const udp = @import("udp.zig");
const Addr = socksaddr.Addr;
const TcpConn = conn.TcpConn;
const net = std.Io.net;

pub const Inbound = struct {
    up: tcp.Upstream,
    /// SOCKS5 UDP 中继 socket 绑定的本地 IP。
    udp_bind_ip: net.IpAddress,
};

pub var inbound: Inbound = undefined;

pub fn handleConnection(stream: net.Stream) void {
    var tc = TcpConn.init(stream);
    defer tc.close();
    conn.setNoDelay(tc.fd());
    const first = tc.peekByte() catch return;
    switch (first) {
        5 => socks5(&tc) catch |e| log.debug("socks5: {t}", .{e}),
        else => http(&tc) catch |e| log.debug("http: {t}", .{e}),
    }
}

fn socks5Reply(tc: *TcpConn, rep: u8, bind: ?*const Addr) !void {
    var buf: [300]u8 = undefined;
    buf[0] = 5;
    buf[1] = rep;
    buf[2] = 0;
    const zero: Addr = .{ .kind = .ipv4 };
    const a = bind orelse &zero;
    const n = a.encode(.socks, buf[3..]);
    try tc.writeAll(buf[0 .. 3 + n]);
}

fn socks5(tc: *TcpConn) !void {
    var h: [2]u8 = undefined;
    try tc.readFull(&h);
    var methods: [255]u8 = undefined;
    try tc.readFull(methods[0..h[1]]);
    if (std.mem.indexOfScalar(u8, methods[0..h[1]], 0) == null) {
        try tc.writeAll(&.{ 5, 0xff });
        return error.NoAcceptableAuthMethod;
    }
    try tc.writeAll(&.{ 5, 0 });

    var req: [3]u8 = undefined;
    try tc.readFull(&req);
    if (req[0] != 5) return error.BadVersion;
    const dest = Addr.decode(tc, .socks) catch |e| {
        socks5Reply(tc, 8, null) catch {};
        return e;
    };
    switch (req[1]) {
        1 => { // CONNECT
            // 先回复成功：应用的第一段数据在我们连服务端的同时就到了，
            // 可以和请求头一起发出（省一个 RTT）。
            try socks5Reply(tc, 0, null);
            log.debug("socks5 connect {f}", .{&dest});
            tcp.clientConnect(&inbound.up, tc.fd(), &dest, tc.takeBuffered());
        },
        3 => try udpAssociate(tc),
        else => try socks5Reply(tc, 7, null),
    }
}

// ---------------------------------------------------------------- HTTP CONNECT

fn http(tc: *TcpConn) !void {
    var line_buf: [8192]u8 = undefined;
    const line = try tc.readLine(&line_buf);
    var parts = std.mem.tokenizeScalar(u8, line, ' ');
    const method = parts.next() orelse return error.BadRequest;
    const target = parts.next() orelse return error.BadRequest;
    var hl_buf: [8192]u8 = undefined;
    while (true) {
        const hl = try tc.readLine(&hl_buf);
        if (hl.len == 0) break;
    }
    if (!std.ascii.eqlIgnoreCase(method, "CONNECT")) {
        try tc.writeAll("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n");
        return;
    }
    const hp = socksaddr.splitHostPort(target) catch {
        try tc.writeAll("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };
    const dest = try Addr.fromFqdn(hp.host, hp.port);
    try tc.writeAll("HTTP/1.1 200 Connection established\r\n\r\n");
    tcp.clientConnect(&inbound.up, tc.fd(), &dest, tc.takeBuffered());
}

// ---------------------------------------------------------------- SOCKS5 UDP

const UdpCtx = struct {
    cfg: *const cipher.Config,
    server: net.IpAddress,
    tc: *TcpConn,
    local: net.Socket,
    remote: udp.UdpSock,
    client_addr: ?net.IpAddress = null,
    mutex: std.Io.Mutex = .init,
    stop: std.atomic.Value(bool) = .init(false),
    send: udp.SendState,

    fn getClient(c: *UdpCtx) ?net.IpAddress {
        c.mutex.lockUncancelable(rt.io);
        defer c.mutex.unlock(rt.io);
        return c.client_addr;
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

fn localToRemote(c: *UdpCtx) void {
    const buf = rt.gpa.alloc(u8, udp.recv_buf_len + udp.send_buf_len) catch return;
    defer rt.gpa.free(buf);
    const rbuf = buf[0..udp.recv_buf_len];
    const obuf = buf[udp.recv_buf_len..];
    while (!c.stop.load(.acquire)) {
        const msg = c.local.receiveTimeout(rt.io, rbuf, udp.timeoutMs(500)) catch |e| switch (e) {
            error.Timeout => continue,
            else => break,
        };
        const d = msg.data;
        if (d.len < 4 or d[2] != 0) continue; // 不支持分片
        var r: SliceReader = .{ .s = d[3..] };
        const dest = Addr.decode(&r, .socks) catch continue;
        const payload = d[3 + r.pos ..];
        {
            c.mutex.lockUncancelable(rt.io);
            defer c.mutex.unlock(rt.io);
            c.client_addr = msg.from;
        }
        const pkt = udp.seal(c.cfg, obuf, &c.send, tcp.type_client, @splat(0), &dest, payload);
        c.remote.sendTo(c.server, pkt) catch |e| log.debug("udp send to server: {t}", .{e});
    }
    c.stop.store(true, .release);
    c.tc.abort();
}

fn remoteToLocal(c: *UdpCtx) void {
    const buf = rt.gpa.alloc(u8, udp.recv_buf_len + udp.send_buf_len) catch return;
    defer rt.gpa.free(buf);
    const rbuf = buf[0..udp.recv_buf_len];
    const obuf = buf[udp.recv_buf_len..];
    var cache: udp.RecvKeyCache = .{};
    var window: udp.Window = .{};
    var cur_sid: [8]u8 = @splat(0);
    var have_sid = false;
    const is2022 = c.cfg.method.is2022();
    while (!c.stop.load(.acquire)) {
        const msg = c.remote.sock.receiveTimeout(rt.io, rbuf, udp.timeoutMs(500)) catch |e| switch (e) {
            error.Timeout => continue,
            else => break,
        };
        const o = udp.openAny(c.cfg, msg.data, &cache) catch |e| {
            log.debug("udp from server: {t}", .{e});
            continue;
        };
        if (is2022) {
            if (o.typ != tcp.type_server) continue;
            if (!std.mem.eql(u8, &o.csid, &c.send.sid)) continue;
            if (!have_sid or !std.mem.eql(u8, &o.sid, &cur_sid)) {
                // 新的服务端会话（例如服务端重启）：切换过去并重置窗口。
                cur_sid = o.sid;
                have_sid = true;
                window = .{};
            }
            if (!window.check(o.pid)) continue;
            window.update(o.pid);
        }
        obuf[0] = 0;
        obuf[1] = 0;
        obuf[2] = 0;
        const hl = 3 + o.addr.encode(.socks, obuf[3..]);
        @memcpy(obuf[hl..][0..o.payload.len], o.payload);
        if (c.getClient()) |dst| c.local.send(rt.io, &dst, obuf[0 .. hl + o.payload.len]) catch {};
    }
    c.stop.store(true, .release);
    c.tc.abort();
}

var server_udp_addr: ?net.IpAddress = null;
var server_udp_mutex: std.Io.Mutex = .init;

fn serverAddr() ?net.IpAddress {
    server_udp_mutex.lockUncancelable(rt.io);
    defer server_udp_mutex.unlock(rt.io);
    // 每次关联都重新解析（带 60s 缓存），服务端换 IP 也能跟上。
    server_udp_addr = conn.resolveHost(inbound.up.host, inbound.up.port) orelse server_udp_addr;
    return server_udp_addr;
}

fn udpAssociate(tc: *TcpConn) !void {
    const server = serverAddr() orelse {
        socks5Reply(tc, 4, null) catch {};
        return error.ResolveServerFailed;
    };
    const local = inbound.udp_bind_ip.bind(rt.io, .{ .mode = .dgram }) catch |e| {
        socks5Reply(tc, 1, null) catch {};
        return e;
    };
    defer local.close(rt.io);
    var remote = udp.UdpSock.open() catch |e| {
        socks5Reply(tc, 1, null) catch {};
        return e;
    };
    defer remote.close();

    var bound = Addr.fromIpAddress(local.address);
    if (bound.kind == .ipv4 and std.mem.eql(u8, &bound.ip4, &.{ 0, 0, 0, 0 })) bound.ip4 = .{ 127, 0, 0, 1 };
    if (bound.kind == .ipv6 and std.mem.eql(u8, &bound.ip6, &@as([16]u8, @splat(0)))) bound.ip6[15] = 1;
    try socks5Reply(tc, 0, &bound);
    log.debug("socks5 udp associate, relay at {f}", .{&bound});

    var ctx: UdpCtx = .{
        .cfg = inbound.up.cfg,
        .server = server,
        .tc = tc,
        .local = local,
        .remote = remote,
        .send = udp.SendState.init(inbound.up.cfg),
    };
    const t1 = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, localToRemote, .{&ctx});
    const t2 = std.Thread.spawn(.{ .stack_size = 256 * 1024 }, remoteToLocal, .{&ctx}) catch |e| {
        ctx.stop.store(true, .release);
        t1.join();
        return e;
    };
    // 关联的生命周期与 TCP 控制连接相同。
    var discard: [512]u8 = undefined;
    while (true) {
        const n = tc.read(&discard) catch 0;
        if (n == 0) break;
    }
    ctx.stop.store(true, .release);
    t1.join();
    t2.join();
}
