//! Minimal leveled logger (stderr), level from LOG_LEVEL env like logrus.
const std = @import("std");
const rt = @import("rt.zig");

pub const Level = enum(u8) { err = 0, warn = 1, info = 2, debug = 3 };
pub var level: Level = .info;

/// 本地时区偏移（秒）。由环境变量 LOG_TZ_OFFSET 设置，取值形如 `+0800` / `+08:00` /
/// `-0530`；未设置或无法解析时为 0，时间戳按 UTC 输出并以 `Z` 结尾。
var tz_offset_secs: i64 = 0;
var tz_suffix_buf: [8]u8 = undefined;
var tz_suffix: []const u8 = "Z";

/// 读 LOG_TZ_OFFSET。init 脚本用 `date +%z` 传入设备当前偏移（含夏令时），
/// 这样日志和系统时间一致，也不需要解析 TZif / TZ 数据库。
pub fn setTimezoneFromEnv(value: ?[]const u8) void {
    const v = value orelse return;
    if (v.len == 0) return;
    if (std.ascii.eqlIgnoreCase(v, "utc") or std.ascii.eqlIgnoreCase(v, "z") or std.ascii.eqlIgnoreCase(v, "gmt")) return;

    var s = v;
    var sign: i64 = 1;
    if (s[0] == '+' or s[0] == '-') {
        if (s[0] == '-') sign = -1;
        s = s[1..];
    }

    var digits: [4]u8 = undefined;
    var n: usize = 0;
    for (s) |c| {
        if (c == ':') continue;
        if (c < '0' or c > '9') return;
        if (n >= digits.len) return;
        digits[n] = c;
        n += 1;
    }
    if (n != 2 and n != 4) return; // HH 或 HHMM

    const hh = std.fmt.parseInt(u8, digits[0..2], 10) catch return;
    const mm: u8 = if (n == 4) (std.fmt.parseInt(u8, digits[2..4], 10) catch return) else 0;
    if (hh > 14 or mm > 59) return;

    const off = sign * (@as(i64, hh) * 3600 + @as(i64, mm) * 60);
    if (off == 0) return;

    const total_min = @divTrunc(off, 60);
    const abs_min = if (total_min < 0) -total_min else total_min;
    const hh_abs = @divTrunc(abs_min, 60);
    const mm_abs = @mod(abs_min, 60);
    // 手写 ±HH:MM，不依赖格式化器的补零行为
    tz_suffix_buf[0] = if (off < 0) '-' else '+';
    tz_suffix_buf[1] = '0' + @as(u8, @intCast(@divTrunc(hh_abs, 10)));
    tz_suffix_buf[2] = '0' + @as(u8, @intCast(@mod(hh_abs, 10)));
    tz_suffix_buf[3] = ':';
    tz_suffix_buf[4] = '0' + @as(u8, @intCast(@divTrunc(mm_abs, 10)));
    tz_suffix_buf[5] = '0' + @as(u8, @intCast(@mod(mm_abs, 10)));
    tz_suffix = tz_suffix_buf[0..6];
    tz_offset_secs = off;
}

pub fn setFromEnv(value: ?[]const u8) void {
    const v = value orelse return;
    if (std.ascii.eqlIgnoreCase(v, "debug") or std.ascii.eqlIgnoreCase(v, "trace")) level = .debug
    else if (std.ascii.eqlIgnoreCase(v, "info")) level = .info
    else if (std.ascii.eqlIgnoreCase(v, "warn") or std.ascii.eqlIgnoreCase(v, "warning")) level = .warn
    else if (std.ascii.eqlIgnoreCase(v, "error") or std.ascii.eqlIgnoreCase(v, "fatal") or std.ascii.eqlIgnoreCase(v, "panic")) level = .err;
}

pub fn enabled(comptime lvl: Level) bool {
    return @intFromEnum(lvl) <= @intFromEnum(level);
}

fn emit(comptime lvl: Level, comptime fmt: []const u8, args: anytype) void {
    if (!enabled(lvl)) return;
    const label = switch (lvl) {
        .err => "ERRO",
        .warn => "WARN",
        .info => "INFO",
        .debug => "DEBU",
    };
    const ts = std.Io.Clock.real.now(rt.io);
    const secs: u64 = @intCast(@max(0, ts.toSeconds() + tz_offset_secs));
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();

    var buf: [512]u8 = undefined;
    const ls = std.debug.lockStderr(&buf);
    defer std.debug.unlockStderr();
    const w = &ls.file_writer.interface;
    w.print("{s}[{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}{s}] ", .{
        label,                    yd.year,                    md.month.numeric(),           md.day_index + 1,
        ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(), tz_suffix,
    }) catch {};
    w.print(fmt ++ "\n", args) catch {};
    w.flush() catch {};
}

pub fn err(comptime fmt: []const u8, args: anytype) void {
    emit(.err, fmt, args);
}
pub fn warn(comptime fmt: []const u8, args: anytype) void {
    emit(.warn, fmt, args);
}
pub fn info(comptime fmt: []const u8, args: anytype) void {
    emit(.info, fmt, args);
}
pub fn debug(comptime fmt: []const u8, args: anytype) void {
    emit(.debug, fmt, args);
}

pub fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    emit(.err, fmt, args);
    std.process.exit(1);
}
