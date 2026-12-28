//! 数据通路用的裸系统调用（阻塞 fd）：read / readv / writev / poll / shutdown。
//! std.Io.Threaded 的 socket 本身就是阻塞的，直接调用 syscall 少一层抽象，
//! 也方便做 scatter/gather（零拷贝分块加解密）。
const std = @import("std");
const linux = std.os.linux;

pub const Fd = std.posix.fd_t;
pub const iovec = std.posix.iovec;
pub const iovec_const = std.posix.iovec_const;

pub const Error = error{ ConnectionReset, BrokenPipe, Timeout, IoError };

fn mapErr(e: linux.E) Error {
    return switch (e) {
        .CONNRESET, .CONNABORTED => error.ConnectionReset,
        .PIPE => error.BrokenPipe,
        .AGAIN, .TIMEDOUT => error.Timeout,
        else => error.IoError,
    };
}

/// 0 = EOF。
pub fn read(fd: Fd, buf: []u8) Error!usize {
    while (true) {
        const rc = linux.read(fd, buf.ptr, buf.len);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            else => |e| return mapErr(e),
        }
    }
}

/// 0 = EOF。
pub fn readv(fd: Fd, iov: []const iovec) Error!usize {
    while (true) {
        const rc = linux.readv(fd, iov.ptr, iov.len);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            else => |e| return mapErr(e),
        }
    }
}

pub fn writeAll(fd: Fd, data: []const u8) Error!void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = linux.write(fd, data.ptr + off, data.len - off);
        switch (linux.errno(rc)) {
            .SUCCESS => off += rc,
            .INTR => continue,
            else => |e| return mapErr(e),
        }
    }
}

/// 写完所有 iovec（会修改传入的 iov 以处理部分写）。
pub fn writevAll(fd: Fd, iov_in: []iovec_const) Error!void {
    var iov = iov_in;
    while (iov.len > 0 and iov[0].len == 0) iov = iov[1..];
    while (iov.len > 0) {
        const rc = linux.writev(fd, iov.ptr, @min(iov.len, 1024));
        var n: usize = switch (linux.errno(rc)) {
            .SUCCESS => rc,
            .INTR => continue,
            else => |e| return mapErr(e),
        };
        while (iov.len > 0 and n >= iov[0].len) {
            n -= iov[0].len;
            iov = iov[1..];
        }
        if (iov.len > 0 and n > 0) {
            iov[0].base += n;
            iov[0].len -= n;
        }
        while (iov.len > 0 and iov[0].len == 0) iov = iov[1..];
    }
}

pub fn iovc(s: []const u8) iovec_const {
    return .{ .base = s.ptr, .len = s.len };
}

pub fn iovMut(s: []u8) iovec {
    return .{ .base = s.ptr, .len = s.len };
}

/// 等待 fd 可读，最多 timeout_ms 毫秒。可读（含 EOF/错误）返回 true。
pub fn pollIn(fd: Fd, timeout_ms: i32) bool {
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN }};
    while (true) {
        const rc = linux.poll(&fds, 1, timeout_ms);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc > 0,
            .INTR => continue,
            else => return true,
        }
    }
}

pub const How = enum(i32) { rd = 0, wr = 1, both = 2 };

pub fn shutdown(fd: Fd, how: How) void {
    _ = linux.shutdown(fd, @intFromEnum(how));
}

fn setsockopt(fd: Fd, level: i32, opt: u32, val: []const u8) void {
    _ = linux.setsockopt(fd, level, opt, val.ptr, @intCast(val.len));
}

/// SO_LINGER {1, 0}：close 时直接发 RST（SIP022 防探测策略 1）。
pub fn setLingerZero(fd: Fd) void {
    const l: linux.linger = .{ .onoff = 1, .linger = 0 };
    setsockopt(fd, linux.SOL.SOCKET, linux.SO.LINGER, std.mem.asBytes(&l));
}

/// SO_RCVTIMEO；0 = 取消超时。
pub fn setRecvTimeout(fd: Fd, ms: u32) void {
    const tv: linux.timeval = .{ .sec = @intCast(ms / 1000), .usec = @intCast((ms % 1000) * 1000) };
    setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&tv));
}

/// TCP keepalive：空闲 60 秒开始探测，每 15 秒一次，4 次无响应判死（约 2 分钟）。
/// 对端消失却没发 FIN/RST（路由重拨、NAT 超时）时，半开连接和它的缓冲能被回收。
pub fn setKeepAlive(fd: Fd) void {
    const one: c_int = 1;
    const idle: c_int = 60;
    const intvl: c_int = 15;
    const cnt: c_int = 4;
    setsockopt(fd, linux.SOL.SOCKET, linux.SO.KEEPALIVE, std.mem.asBytes(&one));
    setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE, std.mem.asBytes(&idle));
    setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL, std.mem.asBytes(&intvl));
    setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.KEEPCNT, std.mem.asBytes(&cnt));
}

pub fn setBuf(fd: Fd, bytes: c_int) void {
    setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&bytes));
    setsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&bytes));
}
