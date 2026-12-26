//! TCP 辅助：TCP_NODELAY、带 DNS 缓存的 dialHost、TFO 监听、
//! 以及客户端 SOCKS5 握手用的带预读缓冲的 TcpConn。
const std = @import("std");
const rt = @import("rt.zig");
const sys = @import("sys.zig");
const net = std.Io.net;

/// TCP_NODELAY。尽力而为。
pub fn setNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    _ = std.os.linux.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(c_int));
}

/// 带少量预读缓冲的 TCP 连接（只在 SOCKS 握手阶段用）。
pub const TcpConn = struct {
    stream: net.Stream,
    buf: [1024]u8 = undefined,
    start: usize = 0,
    end: usize = 0,

    pub fn init(stream: net.Stream) TcpConn {
        return .{ .stream = stream };
    }

    pub fn fd(self: *const TcpConn) sys.Fd {
        return self.stream.socket.handle;
    }

    /// 0 = EOF。
    pub fn read(self: *TcpConn, out: []u8) !usize {
        if (self.start < self.end) {
            const n = @min(out.len, self.end - self.start);
            @memcpy(out[0..n], self.buf[self.start..][0..n]);
            self.start += n;
            return n;
        }
        return sys.read(self.fd(), out) catch |e| switch (e) {
            error.ConnectionReset => 0,
            else => return e,
        };
    }

    /// 取走预读缓冲里剩下的字节。
    pub fn takeBuffered(self: *TcpConn) []const u8 {
        const s = self.buf[self.start..self.end];
        self.start = self.end;
        return s;
    }

    pub fn readFull(self: *TcpConn, out: []u8) !void {
        var off: usize = 0;
        while (off < out.len) {
            const n = try self.read(out[off..]);
            if (n == 0) return error.EndOfStream;
            off += n;
        }
    }

    pub fn readByte(self: *TcpConn) !u8 {
        const c = try self.peekByte();
        self.start += 1;
        return c;
    }

    pub fn peekByte(self: *TcpConn) !u8 {
        if (self.start >= self.end) {
            self.start = 0;
            self.end = try sys.read(self.fd(), &self.buf);
            if (self.end == 0) return error.EndOfStream;
        }
        return self.buf[self.start];
    }

    pub fn readLine(self: *TcpConn, out: []u8) ![]u8 {
        var n: usize = 0;
        while (true) {
            const c = try self.readByte();
            if (c == '\n') break;
            if (n >= out.len) return error.LineTooLong;
            out[n] = c;
            n += 1;
        }
        if (n > 0 and out[n - 1] == '\r') n -= 1;
        return out[0..n];
    }

    pub fn writeAll(self: *TcpConn, data: []const u8) !void {
        try sys.writeAll(self.fd(), data);
    }

    pub fn abort(self: *TcpConn) void {
        sys.shutdown(self.fd(), .both);
    }

    pub fn close(self: *TcpConn) void {
        self.stream.close(rt.io);
    }
};

/// 连接 host:port。域名走 DNS 缓存：上次连上的地址在 dns_ttl_ms 内直接复用，
/// 省掉一次解析往返；未命中（或缓存地址连不上）时由 std 的 HostName.connect
/// 解析并竞速所有地址，胜出者写入缓存。
pub fn dialHost(host: []const u8, port: u16) !net.Stream {
    var h = host;
    if (h.len >= 2 and h[0] == '[' and h[h.len - 1] == ']') h = h[1 .. h.len - 1];
    if (net.IpAddress.parse(h, port)) |addr| {
        return addr.connect(rt.io, .{ .mode = .stream });
    } else |_| {}
    if (dns_cache.get(h)) |cached| {
        var a = cached;
        a.setPort(port);
        if (a.connect(rt.io, .{ .mode = .stream })) |st| return st else |_| dns_cache.remove(h);
    }
    const hn = try net.HostName.init(h);
    const st = try hn.connect(rt.io, port, .{ .mode = .stream });
    if (peerAddress(st.socket.handle)) |peer| dns_cache.put(h, peer);
    return st;
}

/// 解析 host（UDP 用）：IP 字面量直接返回，否则查缓存 / DNS（取第一个地址）。
pub fn resolveHost(host: []const u8, port: u16) ?net.IpAddress {
    var h = host;
    if (h.len >= 2 and h[0] == '[' and h[h.len - 1] == ']') h = h[1 .. h.len - 1];
    if (net.IpAddress.parse(h, port)) |addr| return addr else |_| {}
    if (dns_cache.get(h)) |cached| {
        var a = cached;
        a.setPort(port);
        return a;
    }
    const hn = net.HostName.init(h) catch return null;
    var buf: [16]net.HostName.LookupResult = undefined;
    var q: std.Io.Queue(net.HostName.LookupResult) = .init(&buf);
    hn.lookup(rt.io, &q, .{ .port = port }) catch return null;
    var first: ?net.IpAddress = null;
    var first4: ?net.IpAddress = null;
    while (q.getOneUncancelable(rt.io)) |r| switch (r) {
        .address => |ip| {
            if (first == null) first = ip;
            if (first4 == null and ip == .ip4) first4 = ip;
        },
        else => {},
    } else |_| {}
    // 优先 IPv4：很多环境没有 IPv6 出口。
    const pick = first4 orelse first orelse return null;
    dns_cache.put(h, pick);
    return pick;
}

/// 已连接 socket 的对端地址（std 的 socket.address 是本端地址）。
pub fn peerAddress(handle: std.posix.fd_t) ?net.IpAddress {
    const linux = std.os.linux;
    var ss: linux.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    if (linux.errno(linux.getpeername(handle, @ptrCast(&ss), &len)) != .SUCCESS) return null;
    switch (ss.family) {
        linux.AF.INET => {
            const in: *const linux.sockaddr.in = @ptrCast(&ss);
            return .{ .ip4 = .{ .bytes = @bitCast(in.addr), .port = std.mem.bigToNative(u16, in.port) } };
        },
        linux.AF.INET6 => {
            const in6: *const linux.sockaddr.in6 = @ptrCast(&ss);
            return .{ .ip6 = .{ .bytes = in6.addr, .port = std.mem.bigToNative(u16, in6.port) } };
        },
        else => return null,
    }
}

pub const dns_ttl_ms: i64 = 60_000;
const dns_max_entries = 4096;

const dns_cache = struct {
    const Entry = struct { addr: net.IpAddress, expires_ms: i64 };
    var mutex: std.Io.Mutex = .init;
    var map: std.StringHashMapUnmanaged(Entry) = .empty;

    fn get(host: []const u8) ?net.IpAddress {
        mutex.lockUncancelable(rt.io);
        defer mutex.unlock(rt.io);
        const e = map.get(host) orelse return null;
        if (e.expires_ms <= rt.nowMs()) return null;
        return e.addr;
    }

    fn put(host: []const u8, addr: net.IpAddress) void {
        mutex.lockUncancelable(rt.io);
        defer mutex.unlock(rt.io);
        const entry: Entry = .{ .addr = addr, .expires_ms = rt.nowMs() + dns_ttl_ms };
        if (map.getPtr(host)) |e| {
            e.* = entry;
            return;
        }
        if (map.count() >= dns_max_entries) clearLocked();
        const key = rt.gpa.dupe(u8, host) catch return;
        map.put(rt.gpa, key, entry) catch rt.gpa.free(key);
    }

    fn remove(host: []const u8) void {
        mutex.lockUncancelable(rt.io);
        defer mutex.unlock(rt.io);
        if (map.fetchRemove(host)) |kv| rt.gpa.free(kv.key);
    }

    fn clearLocked() void {
        var it = map.keyIterator();
        while (it.next()) |k| rt.gpa.free(k.*);
        map.clearRetainingCapacity();
    }
};

/// 监听 socket 开启 TCP Fast Open（需要 net.ipv4.tcp_fastopen & 2）。尽力而为。
pub fn setFastOpenListener(handle: std.posix.fd_t) void {
    const qlen: c_int = 256;
    const TCP_FASTOPEN = 23;
    _ = std.os.linux.setsockopt(handle, std.posix.IPPROTO.TCP, TCP_FASTOPEN, std.mem.asBytes(&qlen), @sizeOf(c_int));
}
