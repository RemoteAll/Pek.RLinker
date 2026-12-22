//! 对齐向量输出程序：`zig build vectors` → 打印 `key=hex` 行。
//! 与 `cargo run -p rlinker-core --example vectors` 输出逐行对比（tools/align-core.ps1）。

const std = @import("std");
const rcore = @import("rlinker_core");

pub fn main(init: std.process.Init) !u8 {
    const alloc = init.gpa;
    const io = init.io;

    var out = std.ArrayList(u8).empty;
    defer out.deinit(alloc);
    try rcore.vectors.writeAll(alloc, &out);

    var buf: [8192]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    const w = &stdout.interface;
    defer w.flush() catch {};
    try w.writeAll(out.items);
    return 0;
}
