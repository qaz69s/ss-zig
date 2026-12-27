//! ss-zig 库根模块。
pub const rt = @import("rt.zig");
pub const log = @import("log.zig");
pub const flags = @import("flags.zig");
pub const sys = @import("sys.zig");
pub const cipher = @import("cipher.zig");
pub const fast_gcm = @import("fast_gcm.zig");
pub const fast_chacha = @import("fast_chacha.zig");
pub const socksaddr = @import("socksaddr.zig");
pub const conn = @import("conn.zig");
pub const tcp = @import("tcp.zig");
pub const udp = @import("udp.zig");
pub const inbound = @import("inbound.zig");
pub const uri = @import("uri.zig");

pub const version = "ss-zig 0.1.0";

test {
    _ = cipher;
    _ = fast_chacha;
    _ = fast_gcm;
    _ = socksaddr;
    _ = udp;
    _ = uri;
}
