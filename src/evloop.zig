//! 数据转发的 epoll 事件循环。
//!
//! 握手（读请求头、拨号、首包）仍在每连接线程里用阻塞 IO 完成；握手结束后，
//! 两个方向的加解密泵交给固定数量的 worker 线程（每 CPU 一个），
//! 非阻塞 fd + 边沿触发 epoll。好处：
//!   - 连接数多时不再是「每连接 2 个线程」，没有大量线程切换和调度开销；
//!   - 一个 worker 一次 epoll_wait 处理一批就绪的连接，缓存更热。
//! 语义与原来的线程版一致：任一方向结束（EOF/错误/认证失败）即关闭两端。
const std = @import("std");
const linux = std.os.linux;
const rt = @import("rt.zig");
const log = @import("log.zig");
const sys = @import("sys.zig");

const Fd = sys.Fd;
const EPOLL = linux.EPOLL;

/// 一个方向的泵。`produce` 在没有待写数据时被调用：读 src、变换、
/// 把要写到 dst 的片段放进 out。
pub const Pump = struct {
    src: Fd,
    dst: Fd,
    ctx: *anyopaque,
    produceFn: *const fn (ctx: *anyopaque, out: []sys.iovec_const) ProduceResult,

    out: [72]sys.iovec_const = undefined,
    out_i: usize = 0,
    out_n: usize = 0,
    eof: bool = false,
    queued: bool = false,
    next: ?*Pump = null,
    conn: *Conn = undefined,
};

pub const ProduceResult = union(enum) {
    /// 产出 n 个 iovec（可以是 0，表示消耗了输入但没有输出，比如只读到半个 chunk）。
    out: struct { n: usize, bytes: usize },
    again,
    eof,
    err,
};

pub const Conn = struct {
    fds: [2]Fd,
    pumps: [2]*Pump,
    dead: bool = false,
    /// 连接结束时调用（释放两个方向的缓冲等）。
    freeFn: *const fn (c: *Conn) void,
    /// 等待 worker 接收的连接链表（register 用，worker 线程里才加进 epoll）。
    next_pending: ?*Conn = null,
};

const Status = enum { wait, budget, done, err };

const budget_bytes: usize = 512 * 1024;

fn wouldBlock(rc: usize) bool {
    return linux.errno(rc) == .AGAIN;
}

/// 把 out 里剩下的写出去。true = 写完；false = EAGAIN；error = 连接坏了。
fn flush(p: *Pump) !bool {
    while (p.out_i < p.out_n) {
        const iov = p.out[p.out_i..p.out_n];
        const rc = linux.writev(p.dst, iov.ptr, @min(iov.len, 1024));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => continue,
            .AGAIN => return false,
            else => return error.Broken,
        }
        var n: usize = rc;
        while (p.out_i < p.out_n and n >= p.out[p.out_i].len) {
            n -= p.out[p.out_i].len;
            p.out_i += 1;
        }
        if (n > 0) {
            p.out[p.out_i].base += n;
            p.out[p.out_i].len -= n;
        }
    }
    return true;
}

fn run(p: *Pump) Status {
    var budget: usize = budget_bytes;
    while (true) {
        if (p.out_i < p.out_n) {
            const done = flush(p) catch return .err;
            if (!done) return .wait;
        }
        if (p.eof) return .done;
        if (budget == 0) return .budget;
        switch (p.produceFn(p.ctx, &p.out)) {
            .out => |o| {
                p.out_i = 0;
                p.out_n = o.n;
                budget -|= @max(o.bytes, 1);
            },
            .again => return .wait,
            .eof => p.eof = true,
            .err => return .err,
        }
    }
}

const Worker = struct {
    ep: Fd,
    /// 唤醒用 eventfd：register 把连接挂到 pending 后写它。
    wake: Fd,
    queue: ?*Pump = null,
    garbage: std.ArrayListUnmanaged(*Conn) = .empty,
    pending_mutex: std.Io.Mutex = .init,
    pending: ?*Conn = null,

    /// 在 worker 线程里把新连接加进 epoll。
    ///
    /// 必须由 worker 自己做：如果在握手线程里逐个 EPOLL_CTL_ADD，第一个 fd 加进去后
    /// worker 就可能已经开始跑这条连接、甚至出错关掉两个 fd 并释放它，这时第二个 ADD
    /// 失败（EBADF），握手线程再按失败回滚就会二次释放解码缓冲（并发连接多时必现的段错误）。
    fn adopt(w: *Worker) void {
        var cnt: u64 = undefined;
        _ = linux.read(w.wake, @ptrCast(&cnt), @sizeOf(u64));
        w.pending_mutex.lockUncancelable(rt.io);
        var list = w.pending;
        w.pending = null;
        w.pending_mutex.unlock(rt.io);
        while (list) |c| {
            list = c.next_pending;
            c.next_pending = null;
            var ok = true;
            for (c.fds, 0..) |fd, i| {
                var ev: linux.epoll_event = .{
                    .events = EPOLL.IN | EPOLL.OUT | EPOLL.RDHUP | EPOLL.ET,
                    .data = .{ .u64 = @as(u64, @intFromPtr(c)) | i },
                };
                const rc = linux.epoll_ctl(w.ep, EPOLL.CTL_ADD, fd, &ev);
                if (linux.errno(rc) != .SUCCESS) {
                    log.warn("epoll_ctl add: {t}", .{linux.errno(rc)});
                    ok = false;
                    break;
                }
            }
            // 加失败的连接直接关掉（kill 会把已加进去的 fd 摘掉）；
            // 两个 fd 都加进去后边沿触发会立刻报 EPOLLOUT，worker 随即跑两个方向。
            if (!ok) w.kill(c);
        }
    }

    fn enqueue(w: *Worker, p: *Pump) void {
        if (p.queued) return;
        p.queued = true;
        p.next = w.queue;
        w.queue = p;
    }

    fn kill(w: *Worker, c: *Conn) void {
        if (c.dead) return;
        c.dead = true;
        // 先从 epoll 里摘掉：握手线程手里的原 fd 可能还没关，文件描述还活着，
        // 不摘的话之后的事件会指向已释放的 Conn。
        for (c.fds) |fd| _ = linux.epoll_ctl(w.ep, EPOLL.CTL_DEL, fd, null);
        for (c.fds) |fd| {
            sys.shutdown(fd, .both);
            _ = linux.close(fd);
        }
        w.garbage.append(rt.gpa, c) catch {
            // 实在分配不了就泄漏这个连接对象，也不能在队列引用它时释放。
        };
    }

    fn drive(w: *Worker, p: *Pump) void {
        if (p.conn.dead) return;
        switch (run(p)) {
            .wait => {},
            .budget => w.enqueue(p),
            .done, .err => w.kill(p.conn),
        }
    }

    fn collect(w: *Worker) void {
        var i: usize = 0;
        while (i < w.garbage.items.len) {
            const c = w.garbage.items[i];
            if (c.pumps[0].queued or c.pumps[1].queued) {
                i += 1;
                continue;
            }
            _ = w.garbage.swapRemove(i);
            c.freeFn(c);
        }
    }

    fn loop(w: *Worker) void {
        var evs: [128]linux.epoll_event = undefined;
        while (true) {
            const timeout: i32 = if (w.queue != null) 0 else -1;
            const rc = linux.epoll_wait(w.ep, &evs, evs.len, timeout);
            const n: usize = switch (linux.errno(rc)) {
                .SUCCESS => rc,
                .INTR => 0,
                else => |e| {
                    log.err("epoll_wait: {t}", .{e});
                    rt.sleepMs(10);
                    continue;
                },
            };
            for (evs[0..n]) |ev| {
                const tagged = ev.data.u64;
                if (tagged == 0) {
                    w.adopt();
                    continue;
                }
                const c: *Conn = @ptrFromInt(@as(usize, @intCast(tagged & ~@as(u64, 1))));
                if (c.dead) continue;
                const fd = c.fds[@intCast(tagged & 1)];
                const bad = ev.events & (EPOLL.ERR | EPOLL.HUP) != 0;
                for (c.pumps) |p| {
                    if (c.dead) break;
                    const hit = bad or
                        (p.src == fd and ev.events & (EPOLL.IN | EPOLL.RDHUP) != 0) or
                        (p.dst == fd and ev.events & EPOLL.OUT != 0);
                    if (hit) w.drive(p);
                }
            }
            // 预算用完的方向轮转着继续跑，保证多连接之间公平。
            var q = w.queue;
            w.queue = null;
            while (q) |p| {
                q = p.next;
                p.queued = false;
                p.next = null;
                w.drive(p);
            }
            w.collect();
        }
    }
};

var workers: []Worker = &.{};
var next_worker: std.atomic.Value(usize) = .init(0);
var init_once: std.atomic.Value(u8) = .init(0); // 0 未初始化，1 进行中，2 完成，3 失败
var init_mutex: std.Io.Mutex = .init;

fn ensureInit() bool {
    const st = init_once.load(.acquire);
    if (st == 2) return true;
    if (st == 3) return false;
    init_mutex.lockUncancelable(rt.io);
    defer init_mutex.unlock(rt.io);
    if (init_once.load(.acquire) == 2) return true;
    if (init_once.load(.acquire) == 3) return false;
    const ok = startWorkers();
    init_once.store(if (ok) 2 else 3, .release);
    return ok;
}

fn startWorkers() bool {
    const ncpu = std.Thread.getCpuCount() catch 1;
    const n = @max(@min(ncpu, 64), 1);
    const ws = rt.gpa.alloc(Worker, n) catch return false;
    var started: usize = 0;
    for (ws) |*w| {
        const rc = linux.epoll_create1(EPOLL.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) break;
        const efd = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(efd) != .SUCCESS) {
            _ = linux.close(@intCast(rc));
            break;
        }
        w.* = .{ .ep = @intCast(rc), .wake = @intCast(efd) };
        var wev: linux.epoll_event = .{ .events = EPOLL.IN | EPOLL.ET, .data = .{ .u64 = 0 } };
        const arc = linux.epoll_ctl(w.ep, EPOLL.CTL_ADD, w.wake, &wev);
        const spawned = linux.errno(arc) == .SUCCESS and if (rt.spawn(Worker.loop, .{w})) |_| true else |_| false;
        if (!spawned) {
            _ = linux.close(w.wake);
            _ = linux.close(w.ep);
            break;
        }
        started += 1;
    }
    if (started == 0) {
        rt.gpa.free(ws);
        return false;
    }
    workers = ws[0..started];
    return true;
}

fn setNonBlock(fd: Fd) bool {
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(fl) != .SUCCESS) return false;
    const nb: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
    return linux.errno(linux.fcntl(fd, linux.F.SETFL, fl | nb)) == .SUCCESS;
}

/// 事件循环可用（worker 已启动或能启动）。
pub fn available() bool {
    return ensureInit();
}

/// 把一条已握手的连接交给事件循环。c.fds 必须是事件循环自己的 fd（调用方先 dup），
/// 成功后由事件循环负责关闭它们并调用 freeFn（即使之后加进 epoll 失败也是）。
/// 失败返回 false，此时 worker 从未见过这条连接，所有权仍在调用方。
pub fn register(c: *Conn) bool {
    if (!ensureInit()) return false;
    for (c.fds) |fd| if (!setNonBlock(fd)) return false;
    c.pumps[0].conn = c;
    c.pumps[1].conn = c;
    const w = &workers[next_worker.fetchAdd(1, .monotonic) % workers.len];
    w.pending_mutex.lockUncancelable(rt.io);
    c.next_pending = w.pending;
    w.pending = c;
    w.pending_mutex.unlock(rt.io);
    // 唤醒 worker（eventfd 计数溢出才会失败，实际不会；即便失败，下次唤醒也会一并接收）。
    const one: u64 = 1;
    _ = linux.write(w.wake, @ptrCast(&one), @sizeOf(u64));
    return true;
}

pub fn dup(fd: Fd) ?Fd {
    const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(rc);
}
