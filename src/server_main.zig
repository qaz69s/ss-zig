//! ss-server：Shadowsocks 服务端（TCP + UDP 监听同一地址）。
const std = @import("std");
const ss = @import("ss");
const rt = ss.rt;
const log = ss.log;
const flags = ss.flags;
const cipher = ss.cipher;
const conn = ss.conn;
const socksaddr = ss.socksaddr;
const net = std.Io.net;

var cfg: cipher.Config = undefined;

pub fn main(init: std.process.Init) !void {
    rt.init(init.io, std.heap.smp_allocator);
    log.setFromEnv(init.environ_map.get("LOG_LEVEL"));
    log.setTimezoneFromEnv(init.environ_map.get("LOG_TZ_OFFSET"));

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var specs = [_]flags.Spec{
        .{ .name = "l", .kind = .string, .usage = "listen address (TCP + UDP)", .default = "[::]:8388" },
        .{ .name = "m", .kind = .string, .usage = "method: " ++ cipher.Method.list, .default = "2022-blake3-aes-128-gcm" },
        .{ .name = "k", .kind = .string, .usage = "password (2022 methods: base64 PSK)", .default = "" },
        .{ .name = "no-udp", .kind = .boolean, .usage = "disable UDP relay", .default = "false" },
    };
    flags.parse(args[0], args[1..], &specs);
    const listen = flags.find(&specs, "l").str();
    const method_name = flags.find(&specs, "m").str();
    const password = flags.find(&specs, "k").str();
    const no_udp = flags.find(&specs, "no-udp").boolean();

    const method = cipher.Method.fromName(method_name) orelse
        log.fatal("unsupported method {s}; supported: {s}", .{ method_name, cipher.Method.list });
    if (password.len == 0) log.fatal("please set -k password", .{});
    cfg = cipher.Config.init(method, password) catch |e|
        log.fatal("invalid password for {s}: {t} (2022 methods need a base64 key of {d} bytes)", .{ method_name, e, method.keyLen() });

    const hp = socksaddr.splitHostPort(listen) catch |e| log.fatal("listen {s}: {t}", .{ listen, e });
    const host = if (hp.host.len == 0) "::" else hp.host;
    const addr = net.IpAddress.parse(host, hp.port) catch |e| log.fatal("listen {s}: {t}", .{ listen, e });

    log.info("[Server] {s} method={s}", .{ ss.version, method.name() });
    var server = addr.listen(rt.io, .{ .mode = .stream, .reuse_address = true }) catch |e|
        log.fatal("listen tcp {s}: {t}", .{ listen, e });
    conn.setFastOpenListener(server.socket.handle);
    log.info("[Server] listening TCP {s}", .{listen});

    if (!no_udp) {
        const us = addr.bind(rt.io, .{ .mode = .dgram, .ip6_only = false }) catch |e|
            log.fatal("listen udp {s}: {t}", .{ listen, e });
        rt.spawn(ss.udp.serve, .{ &cfg, us }) catch |e| log.fatal("spawn udp: {t}", .{e});
        log.info("[Server] listening UDP {s}", .{listen});
    }

    while (true) {
        const stream = server.accept(rt.io) catch |e| {
            log.err("accept: {t}", .{e});
            rt.sleepMs(100);
            continue;
        };
        rt.spawn(handle, .{stream}) catch |e| {
            log.err("spawn: {t}", .{e});
            stream.close(rt.io);
        };
    }
}

fn handle(stream: net.Stream) void {
    ss.tcp.serveConnection(&cfg, stream);
}
