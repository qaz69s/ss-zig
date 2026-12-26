const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Strip debug info from the executables");

    const common = b.createModule(.{
        .root_source_file = b.path("src/ss.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exes = [_]struct { name: []const u8, src: []const u8 }{
        .{ .name = "ss-server", .src = "src/server_main.zig" },
        .{ .name = "ss-client", .src = "src/client_main.zig" },
    };
    for (exes) |e| {
        const exe = b.addExecutable(.{
            .name = e.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(e.src),
                .target = target,
                .optimize = optimize,
                .strip = strip,
                .imports = &.{.{ .name = "ss", .module = common }},
            }),
        });
        b.installArtifact(exe);
        const run = b.addRunArtifact(exe);
        run.addPassthruArgs();
        const step_name = if (std.mem.endsWith(u8, e.name, "server")) "run-server" else "run-client";
        b.step(step_name, b.fmt("Run {s}", .{e.name})).dependOn(&run.step);
    }

    const cb = b.addExecutable(.{
        .name = "ss-crypto-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/crypto_bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "ss", .module = common }},
        }),
    });
    b.step("crypto-bench", "Run AEAD micro benchmark").dependOn(&b.addRunArtifact(cb).step);

    const tests = b.addTest(.{ .root_module = common });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);
}
