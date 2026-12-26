//! ss:// 链接解析。
//!
//! 支持三种形式：
//!   SIP002：ss://base64url(method:password)@host:port[/][?plugin=...][#tag]
//!   SIP002（2022 推荐）：ss://method:percent-encoded-password@host:port#tag
//!   旧式：ss://base64(method:password@host:port)[#tag]
const std = @import("std");

pub const Uri = struct {
    method: []const u8,
    password: []const u8,
    host_port: []const u8,
};

pub fn parse(arena: std.mem.Allocator, s: []const u8) !Uri {
    if (!std.mem.startsWith(u8, s, "ss://")) return error.NotSsUri;
    var rest = s["ss://".len..];
    if (std.mem.indexOfScalar(u8, rest, '#')) |i| rest = rest[0..i];
    if (std.mem.indexOfScalar(u8, rest, '?')) |i| rest = rest[0..i];
    if (rest.len > 0 and rest[rest.len - 1] == '/') rest = rest[0 .. rest.len - 1];

    if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| {
        const userinfo = rest[0..at];
        const host_port = rest[at + 1 ..];
        if (host_port.len == 0) return error.MissingHost;
        // 明文（百分号编码）形式：含 ':'，或者含 '%'。
        if (std.mem.indexOfScalar(u8, userinfo, ':') != null) {
            const dec = try percentDecode(arena, userinfo);
            return splitUser(dec, host_port);
        }
        const pd = try percentDecode(arena, userinfo);
        if (b64Decode(arena, pd)) |dec| {
            if (std.mem.indexOfScalar(u8, dec, ':') != null) return splitUser(dec, host_port);
        } else |_| {}
        return error.InvalidUserInfo;
    }
    // 旧式：整体 base64。
    const pd = try percentDecode(arena, rest);
    const dec = try b64Decode(arena, pd);
    const at = std.mem.lastIndexOfScalar(u8, dec, '@') orelse return error.InvalidUri;
    return splitUser(dec[0..at], dec[at + 1 ..]);
}

fn splitUser(user: []const u8, host_port: []const u8) !Uri {
    const c = std.mem.indexOfScalar(u8, user, ':') orelse return error.InvalidUserInfo;
    if (c == 0) return error.MissingMethod;
    return .{ .method = user[0..c], .password = user[c + 1 ..], .host_port = host_port };
}

/// 同时接受标准 / URL-safe 字母表，有无 '=' 填充均可。
fn b64Decode(arena: std.mem.Allocator, in: []const u8) ![]const u8 {
    var tmp = try arena.alloc(u8, in.len);
    var n: usize = 0;
    for (in) |ch| {
        switch (ch) {
            '-' => tmp[n] = '+',
            '_' => tmp[n] = '/',
            '=', '\n', '\r', ' ' => continue,
            else => tmp[n] = ch,
        }
        n += 1;
    }
    const dec = std.base64.standard_no_pad.Decoder;
    const size = try dec.calcSizeForSlice(tmp[0..n]);
    const out = try arena.alloc(u8, size);
    try dec.decode(out, tmp[0..n]);
    return out;
}

pub fn percentDecode(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out = try arena.alloc(u8, s.len);
    var i: usize = 0;
    var n: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '%' and i + 2 < s.len) {
            out[n] = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch return error.InvalidPercentEncoding;
            i += 2;
        } else out[n] = s[i];
        n += 1;
    }
    return out[0..n];
}

test "sip002 base64url userinfo" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // base64url("aes-128-gcm:test") = YWVzLTEyOC1nY206dGVzdA
    const u = try parse(a, "ss://YWVzLTEyOC1nY206dGVzdA@192.168.100.1:8888#Example1");
    try std.testing.expectEqualStrings("aes-128-gcm", u.method);
    try std.testing.expectEqualStrings("test", u.password);
    try std.testing.expectEqualStrings("192.168.100.1:8888", u.host_port);
}

test "sip002 percent-encoded 2022" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const u = try parse(a, "ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@[::1]:8888/?plugin=x#Example3");
    try std.testing.expectEqualStrings("2022-blake3-aes-256-gcm", u.method);
    try std.testing.expectEqualStrings("YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI=", u.password);
    try std.testing.expectEqualStrings("[::1]:8888", u.host_port);
}

test "legacy base64" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // base64("chacha20-ietf-poly1305:pass@example.com:443")
    const u = try parse(a, "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNzQGV4YW1wbGUuY29tOjQ0Mw==#x");
    try std.testing.expectEqualStrings("chacha20-ietf-poly1305", u.method);
    try std.testing.expectEqualStrings("pass", u.password);
    try std.testing.expectEqualStrings("example.com:443", u.host_port);
}
