//! Tiny Go-`flag`-compatible parser: -name value, -name=value, --name value,
//! bool flags as -name / -name=true|false. Stops at the first non-flag or "--".
const std = @import("std");

pub const Kind = enum { string, int, boolean };

pub const Spec = struct {
    name: []const u8,
    kind: Kind,
    usage: []const u8,
    default: []const u8,
    value: []const u8 = "",
    set: bool = false,

    pub fn str(s: *const Spec) []const u8 {
        return if (s.set) s.value else s.default;
    }
    pub fn int(s: *const Spec) !i64 {
        return std.fmt.parseInt(i64, s.str(), 10);
    }
    pub fn boolean(s: *const Spec) bool {
        const v = s.str();
        return std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1") or std.mem.eql(u8, v, "t") or
            std.mem.eql(u8, v, "T") or std.mem.eql(u8, v, "TRUE") or std.mem.eql(u8, v, "True");
    }
};

pub fn usage(prog: []const u8, specs: []const Spec) void {
    std.debug.print("Usage of {s}:\n", .{prog});
    for (specs) |s| {
        const ty = switch (s.kind) {
            .string => " string",
            .int => " int",
            .boolean => "",
        };
        std.debug.print("  -{s}{s}\n    \t{s}", .{ s.name, ty, s.usage });
        if (s.default.len > 0 and !(s.kind == .boolean and std.mem.eql(u8, s.default, "false")))
            if (s.kind == .string) std.debug.print(" (default \"{s}\")", .{s.default}) else std.debug.print(" (default {s})", .{s.default});
        std.debug.print("\n", .{});
    }
}

pub fn parse(prog: []const u8, args: []const [:0]const u8, specs: []Spec) void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        var a: []const u8 = args[i];
        if (a.len < 2 or a[0] != '-') break;
        if (std.mem.eql(u8, a, "--")) break;
        a = a[1..];
        if (a[0] == '-') a = a[1..];
        if (std.mem.eql(u8, a, "h") or std.mem.eql(u8, a, "help")) {
            usage(prog, specs);
            std.process.exit(0);
        }
        var name = a;
        var inline_value: ?[]const u8 = null;
        if (std.mem.indexOfScalar(u8, a, '=')) |eq| {
            name = a[0..eq];
            inline_value = a[eq + 1 ..];
        }
        const spec = for (specs) |*s| {
            if (std.mem.eql(u8, s.name, name)) break s;
        } else {
            std.debug.print("flag provided but not defined: -{s}\n", .{name});
            usage(prog, specs);
            std.process.exit(2);
        };
        if (spec.kind == .boolean) {
            spec.value = inline_value orelse "true";
        } else if (inline_value) |v| {
            spec.value = v;
        } else {
            if (i + 1 >= args.len) {
                std.debug.print("flag needs an argument: -{s}\n", .{name});
                usage(prog, specs);
                std.process.exit(2);
            }
            i += 1;
            spec.value = args[i];
        }
        if (spec.kind == .int) {
            _ = std.fmt.parseInt(i64, spec.value, 10) catch {
                std.debug.print("invalid value \"{s}\" for flag -{s}: parse error\n", .{ spec.value, name });
                std.process.exit(2);
            };
        }
        spec.set = true;
    }
}

pub fn find(specs: []Spec, name: []const u8) *Spec {
    for (specs) |*s| if (std.mem.eql(u8, s.name, name)) return s;
    unreachable;
}
