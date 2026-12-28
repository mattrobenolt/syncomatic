//! Native test root for index internals, SQLite comparisons, and benchmarks.

test {
    _ = @import("Index.zig");
    _ = @import("Sqlite.zig");
    _ = @import("checkpoint.zig");
    _ = @import("journal.zig");
    _ = @import("snapshot.zig");
    _ = @import("Store.zig");
    _ = @import("store_test.zig");
    _ = @import("trace.zig");
    _ = @import("types.zig");
    _ = @import("bench.zig");
    _ = @import("bench_checksum.zig");
    _ = @import("churn_test.zig");
    _ = @import("recovery_test.zig");
    _ = @import("write_bench.zig");
}
