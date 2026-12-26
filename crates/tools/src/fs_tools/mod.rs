//! Workspace-confined filesystem tools: `read_file`, `edit_file`, and `search_files`.
//!
//! Hardening invariants:
//! - `read_file` strips leading UTF-8 BOM for display and records a `(len, mtime, content_hash)`
//!   fingerprint in [`ReadLedger`];
//! - `edit_file` enforces read-before-edit & external-modification conflict checks (for existing
//!   files when `require_read_before_edit` is enabled), preserves original UTF-8 BOM and CRLF/LF
//!   line endings across edits, and commits atomically via unique sibling temp file + `sync_data`
//!   + atomic replace (`MoveFileExW` on Windows, `rename` on Unix);
//! - `search_files` honors workspace `.gitignore` rules (including negation `!` and `**` globs)
//!   when `respect_gitignore` is enabled.

pub(crate) mod common;
mod edit;
pub(crate) mod patch_commit;
mod read;
mod regex_engine;
mod search;
pub use search::list_workspace_files_cancellable;
mod targets;
#[cfg(test)]
mod tests;

pub(crate) use common::{
    create_new_file_atomically, detect_file_eol, fnv1a64, is_binary_bytes, normalize_lf,
    read_regular_file_bounded, FileEol, ReadBoundedError, ReadLedger, ScopedReadLedger,
};
pub(crate) use edit::{
    edit_file_spec, encode_edit_text, exec_edit_file, finalize_and_write_edit, WriteEditParams,
};
pub use read::load_image_from_path;
pub(crate) use read::{
    exec_list_dir, exec_read_file, exec_read_image, list_dir_spec, read_file_spec, read_image_spec,
};
pub(crate) use search::{exec_search_files, search_files_spec};
