//! Build-time bounds shared by the pull client modules.
//!
//! Normal builds keep the sandbox limits; the opt-in Linux scale build
//! generates larger limits without adding runtime flags.

const pull_options = @import("pull_options");

pub const max_files: u32 = pull_options.max_files;
pub const max_pack_records: usize = pull_options.max_pack_records;
pub const pass_bytes: u32 = pull_options.pass_bytes;
