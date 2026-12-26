//! ss-client：本地 SOCKS5 / HTTP CONNECT 代理 -> Shadowsocks 服务端。
const std = @import("std");
const ss = @import("ss");
const rt = ss.rt;
const log = ss.log;
const flags = ss.flags;
const cipher = ss.cipher;
const socksaddr = ss.socksaddr;
const net = std.Io.net;

var cfg: cipher.Config = undefined;

pub fn main(init: std.process.Init) !void {
    rt.init(init.io, std.heap.smp_allocator);
    log.setFromEnv(init.environ_map.get("LOG_LEVEL"));
    log.setTimezoneFromEnv(init.environ_map.get("LOG_TZ_OFFSET"));
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    var specs = [_]flags.Spec{
        .{ .name = "l", .kind = .string, .usage = "local SOCKS5/HTTP listen address", .default = "127.0.0.1:1080" },
        .{ .name = "s", .kind = .string, .usage = "server host:port or ss:// link", .default = "" },
        .{ .name = "m", .kind = .string, .usage = "method: " ++ cipher.Method.list, .default = "2022-blake3-aes-128-gcm" },
        .{ .name = "k", .kind = .string, .usage = "password (2022 methods: base64 PSK)", .default = "" },
    };
    flags.parse(args[0], args[1..], &specs);
    const listen = flags.find(&specs, "l").str();
    var server_addr: []const u8 = flags.find(&specs, "s").str();
    var method_name: []const u8 = flags.find(&specs, "m").str();
    var password: []const u8 = flags.find(&specs, "k").str();

    if (std.mem.startsWith(u8, server_addr, "ss://")) {
        const u = ss.uri.parse(arena, server_addr) catch |e| log.fatal("invalid ss:// link: {t}", .{e});
        server_addr = u.host_port;
        method_name = u.method;
        password = u.password;
    }
    if (server_addr.len == 0) log.fatal("please set -s server address", .{});
    if (password.len == 0) log.fatal("please set -k password", .{});
    const method = cipher.Method.fromName(method_name) orelse
        log.fatal("unsupported method {s}; supported: {s}", .{ method_name, cipher.Method.list });
    cfg = cipher.Config.init(method, password) catch |e|
        log.fatal("invalid password for {s}: {t} (2022 methods need a base64 key of {d} bytes)", .{ method_name, e, method.keyLen() });
    const hp = socksaddr.splitHostPort(server_addr) catch |e| log.fatal("server address {s}: {t}", .{ server_addr, e });

    const lhp = socksaddr.splitHostPort(listen) catch |e| log.fatal("listen {s}: {t}", .{ listen, e });
    const laddr = net.IpAddress.parse(if (lhp.host.len == 0) "0.0.0.0" else lhp.host, lhp.port) catch |e|
        log.fatal("listen {s}: {t}", .{ listen, e });
    var server = laddr.listen(rt.io, .{ .mode = .stream, .reuse_address = true }) catch |e|
        log.fatal("listen tcp {s}: {t}", .{ listen, e });

    var udp_ip = laddr;
    udp_ip.setPort(0);
    ss.inbound.inbound = .{
        .up = .{ .cfg = &cfg, .host = hp.host, .port = hp.port },
        .udp_bind_ip = udp_ip,
    };
    log.info("[Client] {s} method={s}", .{ ss.version, method.name() });
    log.info("[Client] socks5/http {s} => {s}", .{ listen, server_addr });

    while (true) {
        const stream = server.accept(rt.io) catch |e| {
            log.err("accept: {t}", .{e});
            rt.sleepMs(100);
            continue;
        };
        rt.spawn(ss.inbound.handleConnection, .{stream}) catch |e| {
            log.err("spawn: {t}", .{e});
            stream.close(rt.io);
        };
    }
}
