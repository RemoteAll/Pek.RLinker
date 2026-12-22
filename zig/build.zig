const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // 库模块：对齐 Rust 侧 crates/rlinker-core（纯逻辑、无 I/O）
    const lib = b.addModule("rlinker_core", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // 单元测试：与 Rust 端同一组向量（字节级断言）
    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "运行 Zig 端单元测试（与 Rust 端同一组向量）");
    test_step.dependOn(&run_tests.step);

    // 对齐向量输出：打印 key=hex 行，供 tools/align-core.ps1 与 Rust 端逐行对比
    const vec_exe = b.addExecutable(.{
        .name = "rlinker-vectors",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/vectors_main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    vec_exe.root_module.addImport("rlinker_core", lib);
    b.installArtifact(vec_exe);
    const run_vec = b.addRunArtifact(vec_exe);
    const vec_step = b.step("vectors", "输出对齐向量（与 Rust rlinker-core 对比）");
    vec_step.dependOn(&run_vec.step);
}
