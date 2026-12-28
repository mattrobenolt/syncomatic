//! Index prototype for the synthetic three-device index.

pub const checkpoint = @import("checkpoint.zig");
pub const Index = @import("Index.zig");
pub const journal = @import("journal.zig");
pub const snapshot = @import("snapshot.zig");
pub const Sqlite = @import("Sqlite.zig");
pub const Store = @import("Store.zig");
pub const trace = @import("trace.zig");
pub const types = @import("types.zig");
pub const Change = types.Change;
pub const Entry = types.Entry;
pub const Revision = types.Revision;
pub const Visit = types.Visit;

test {
    _ = Index;
    _ = Sqlite;
    _ = checkpoint;
    _ = journal;
    _ = snapshot;
    _ = Store;
    _ = @import("store_test.zig");
    _ = trace;
    _ = types;
    _ = @import("bench.zig");
    _ = @import("bench_checksum.zig");
    _ = @import("churn_test.zig");
    _ = @import("recovery_test.zig");
    _ = @import("write_bench.zig");
}
