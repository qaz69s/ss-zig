//! Process-wide runtime handles (Io implementation + allocator), set once in main.
const std = @import("std");

pub var io: std.Io = undefined;
pub var gpa: std.mem.Allocator = undefined;

/// Stack size for worker threads .
pub const thread_stack_size: usize = 2 * 1024 * 1024;

pub fn init(io_: std.Io, gpa_: std.mem.Allocator) void {
    io = io_;
    gpa = gpa_;
    disableThp();
}

/// 本进程不用透明大页。THP=always 时，2 MiB 对齐的线程栈一被碰到就整页
/// 2 MiB 常驻，用 100 KiB 栈的线程也要吃 2 MiB 内存。
fn disableThp() void {
    if (@import("builtin").os.tag != .linux) return;
    const L = std.os.linux;
    _ = L.prctl(@intFromEnum(L.PR.SET_THP_DISABLE), 1, 0, 0, 0);
}

/// Monotonic milliseconds.
pub fn nowMs() i64 {
    return std.Io.Clock.awake.now(io).toMilliseconds();
}

/// Unix 时间（秒，系统实时时钟）。
pub fn unixSeconds() i64 {
    return std.Io.Clock.real.now(io).toSeconds();
}

pub fn sleepMs(ms: i64) void {
    std.Io.sleep(io, .fromMilliseconds(ms), .awake) catch {};
}

pub fn randomBytes(buf: []u8) void {
    io.random(buf);
}

pub fn randomInt(comptime T: type) T {
    var b: [@sizeOf(T)]u8 = undefined;
    io.random(&b);
    return std.mem.readInt(T, &b, .little);
}

/// Spawn a detached thread.
pub fn spawn(comptime f: anytype, args: anytype) !void {
    const t = try std.Thread.spawn(.{ .stack_size = thread_stack_size }, f, args);
    t.detach();
}
