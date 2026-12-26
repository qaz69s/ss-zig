//! sing M.Socksaddr wire format: ATYP + addr + port(BE).
//! `socks` family bytes (1=IPv4, 3=FQDN, 4=IPv6) are used for the stream
//! destination (M.SocksaddrSerializer); `uot` family bytes (0=IPv4, 1=IPv6,
//! 2=FQDN) are used for per-packet addresses in sing udp-over-tcp v2.
const std = @import("std");
const net = std.Io.net;

pub const Family = enum { socks, uot };

pub const Kind = enum { ipv4, ipv6, fqdn };

pub const Addr = struct {
    kind: Kind = .ipv4,
    ip4: [4]u8 = .{ 0, 0, 0, 0 },
    ip6: [16]u8 = @splat(0),
    fqdn_buf: [255]u8 = undefined,
    fqdn_len: u8 = 0,
    port: u16 = 0,

    pub fn fqdn(a: *const Addr) []const u8 {
        return a.fqdn_buf[0..a.fqdn_len];
    }

    pub fn fromFqdn(host: []const u8, port: u16) !Addr {
        // sing: an FQDN that is an IP literal becomes an IP address.
        if (fromIpText(host, port)) |a| return a;
        if (host.len == 0 or host.len > 255) return error.InvalidAddress;
        var a: Addr = .{ .kind = .fqdn, .port = port, .fqdn_len = @intCast(host.len) };
        @memcpy(a.fqdn_buf[0..host.len], host);
        return a;
    }

    pub fn fromIpText(text_in: []const u8, port: u16) ?Addr {
        var text = text_in;
        if (text.len >= 2 and text[0] == '[' and text[text.len - 1] == ']') text = text[1 .. text.len - 1];
        if (net.Ip4Address.parse(text, port)) |ip4| {
            return .{ .kind = .ipv4, .ip4 = ip4.bytes, .port = port };
        } else |_| {}
        if (net.Ip6Address.parse(text, port)) |ip6| {
            return fromIp6Bytes(ip6.bytes, port);
        } else |_| {}
        return null;
    }

    fn fromIp6Bytes(b: [16]u8, port: u16) Addr {
        // Unmap IPv4-mapped IPv6 (::ffff:a.b.c.d), like netip.Addr.Unmap().
        const mapped_prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (std.mem.eql(u8, b[0..12], &mapped_prefix)) {
            return .{ .kind = .ipv4, .ip4 = b[12..16].*, .port = port };
        }
        return .{ .kind = .ipv6, .ip6 = b, .port = port };
    }

    pub fn fromIpAddress(ip: net.IpAddress) Addr {
        return switch (ip) {
            .ip4 => |v| .{ .kind = .ipv4, .ip4 = v.bytes, .port = v.port },
            .ip6 => |v| fromIp6Bytes(v.bytes, v.port),
        };
    }

    /// Only valid for ipv4/ipv6.
    pub fn toIpAddress(a: *const Addr) net.IpAddress {
        return switch (a.kind) {
            .ipv4 => .{ .ip4 = .{ .bytes = a.ip4, .port = a.port } },
            .ipv6 => .{ .ip6 = .{ .bytes = a.ip6, .port = a.port } },
            .fqdn => unreachable,
        };
    }

    fn familyByte(kind: Kind, fam: Family) u8 {
        return switch (fam) {
            .socks => switch (kind) {
                .ipv4 => 1,
                .fqdn => 3,
                .ipv6 => 4,
            },
            .uot => switch (kind) {
                .ipv4 => 0,
                .ipv6 => 1,
                .fqdn => 2,
            },
        };
    }

    fn kindFromByte(b: u8, fam: Family) !Kind {
        return switch (fam) {
            .socks => switch (b) {
                1 => .ipv4,
                3 => .fqdn,
                4 => .ipv6,
                else => error.UnknownAddressType,
            },
            .uot => switch (b) {
                0 => .ipv4,
                1 => .ipv6,
                2 => .fqdn,
                else => error.UnknownAddressType,
            },
        };
    }

    pub fn encodedLen(a: *const Addr) usize {
        return 1 + 2 + switch (a.kind) {
            .ipv4 => @as(usize, 4),
            .ipv6 => 16,
            .fqdn => 1 + @as(usize, a.fqdn_len),
        };
    }

    /// Writes into out (must hold encodedLen bytes), returns bytes written.
    pub fn encode(a: *const Addr, fam: Family, out: []u8) usize {
        out[0] = familyByte(a.kind, fam);
        var i: usize = 1;
        switch (a.kind) {
            .ipv4 => {
                @memcpy(out[1..5], &a.ip4);
                i = 5;
            },
            .ipv6 => {
                @memcpy(out[1..17], &a.ip6);
                i = 17;
            },
            .fqdn => {
                out[1] = a.fqdn_len;
                @memcpy(out[2 .. 2 + a.fqdn_len], a.fqdn());
                i = 2 + @as(usize, a.fqdn_len);
            },
        }
        std.mem.writeInt(u16, out[i..][0..2], a.port, .big);
        return i + 2;
    }

    /// `r` must provide `readFull([]u8) !void`.
    pub fn decode(r: anytype, fam: Family) !Addr {
        var b: [1]u8 = undefined;
        try r.readFull(&b);
        const kind = try kindFromByte(b[0], fam);
        var a: Addr = .{ .kind = kind };
        switch (kind) {
            .ipv4 => try r.readFull(&a.ip4),
            .ipv6 => try r.readFull(&a.ip6),
            .fqdn => {
                try r.readFull(&b);
                a.fqdn_len = b[0];
                try r.readFull(a.fqdn_buf[0..b[0]]);
            },
        }
        var p: [2]u8 = undefined;
        try r.readFull(&p);
        a.port = std.mem.readInt(u16, &p, .big);
        if (kind == .fqdn) {
            if (fromIpText(a.fqdn(), a.port)) |ip| return ip;
        } else if (kind == .ipv6) {
            a = fromIp6Bytes(a.ip6, a.port);
        }
        return a;
    }

    /// host:port, IPv6 bracketed (like M.Socksaddr.String()).
    pub fn format(a: *const Addr, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (a.kind) {
            .ipv4 => try w.print("{d}.{d}.{d}.{d}:{d}", .{ a.ip4[0], a.ip4[1], a.ip4[2], a.ip4[3], a.port }),
            .ipv6 => {
                const ip6: net.Ip6Address = .{ .bytes = a.ip6, .port = a.port };
                try ip6.format(w);
            },
            .fqdn => try w.print("{s}:{d}", .{ a.fqdn(), a.port }),
        }
    }
};

/// Split "host:port" / "[v6]:port".
pub fn splitHostPort(s: []const u8) !struct { host: []const u8, port: u16 } {
    const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return error.MissingPort;
    var host = s[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        host = host[1 .. host.len - 1];
    } else if (std.mem.indexOfScalar(u8, host, ':') != null) {
        return error.TooManyColons;
    }
    const port = std.fmt.parseInt(u16, s[colon + 1 ..], 10) catch return error.InvalidPort;
    return .{ .host = host, .port = port };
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

test "socksaddr roundtrip" {
    var buf: [300]u8 = undefined;
    const a = try Addr.fromFqdn("example.com", 443);
    const n = a.encode(.socks, &buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187 }, buf[0..n]);
    var r: SliceReader = .{ .s = buf[0..n] };
    const b = try Addr.decode(&r, .socks);
    try std.testing.expectEqualStrings("example.com", b.fqdn());
    const ip = try Addr.fromFqdn("127.0.0.1", 80);
    try std.testing.expect(ip.kind == .ipv4);
    const m = ip.encode(.uot, &buf);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 127, 0, 0, 1, 0, 80 }, buf[0..m]);
    const hp = try splitHostPort("[::1]:8443");
    try std.testing.expectEqualStrings("::1", hp.host);
    try std.testing.expectEqual(@as(u16, 8443), hp.port);
}
