//! Block Exchange Protocol message definitions for Syncthing v2.2.0.
//!
//! The Zig descriptors live in `messages.zig`; `interop.zig` checks them
//! against canonical fixtures written by the Go codecs.

const interop = @import("interop.zig");

pub const frame = @import("frame.zig");
pub const messages = @import("messages.zig");
pub const Close = messages.Close;
pub const ClusterConfig = messages.ClusterConfig;
pub const DownloadProgress = messages.DownloadProgress;
pub const Header = messages.Header;
pub const Hello = messages.Hello;
pub const Index = messages.Index;
pub const IndexUpdate = messages.IndexUpdate;
pub const Ping = messages.Ping;
pub const Request = messages.Request;
pub const Response = messages.Response;

test {
    _ = interop;
    _ = frame;
    _ = messages;
}
