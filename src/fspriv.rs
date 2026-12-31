//! Owner-only temporary directories for policy and build staging, plus
//! copy primitives that cannot be raced out of a staged source tree:
//! every copied file is opened without following a final-component link
//! and proven to resolve inside the canonicalized source root, and the
//! bytes stream from that same open handle — a pathname swapped for a
//! link mid-copy can never redirect the read to an out-of-tree target,
//! and the tree walk refuses hard-linked objects whose names the tree
//! does not fully account for.

mod copy;
mod file_io;
mod handle;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) use handle::real_path_of;
#[cfg(target_os = "macos")]
mod macacl;
mod pinned;
mod snapshot;
mod tempdir;
#[cfg(windows)]
mod winout;
#[cfg(windows)]
mod winsec;

pub use copy::{
    CopyBudget, SafeCopyOutcome, canonical_root, safe_copy_dir, safe_copy_file,
    safe_copy_file_bounded, should_skip_build_entry,
};
pub(crate) use file_io::copy_file_atomic;
pub use file_io::{
    read_file_bounded, read_no_follow_bounded, read_no_follow_bounded_in, read_no_follow_prefix,
    read_prefix_follow_links, read_text_bounded, read_text_bounded_follow_links,
    read_text_bounded_follow_links_expecting, read_text_bounded_follow_links_resolved,
    read_trusted_source_no_follow_bounded, write_file_atomic,
};
#[cfg(target_os = "macos")]
pub(crate) use pinned::MACOS_ADMIN_GID;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use pinned::fd_on_fuse_fs;
#[cfg(windows)]
pub(crate) use pinned::link_count;
#[cfg(all(target_os = "linux", test))]
pub(crate) use pinned::path_on_fuse_fs;
#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) use pinned::require_writable_by_admins_at_most;
pub use pinned::{
    FileIdentity, PinnedDir, dir_shared_writable, file_identity, launcher_uid, open_dir_pinned,
    open_file_pinned, permit_replaceable_path, register_share_root, replaceable_paths_permitted,
    require_parent_write_restricted, require_trusted_open_source_file, require_trusted_source_file,
    require_unreplaceable_ancestry, running_as_root,
};
#[cfg(windows)]
#[doc(hidden)]
pub use pinned::{dir_dacl_grants_content_write, file_dacl_grants_write, path_owner_is_trusted};
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub use pinned::{
    path_acl_grants_nonroot_write, path_acl_grants_untrusted_write, path_acl_grants_write,
};
pub(crate) use pinned::{path_under_share_root, replaceable_permitted_for};
#[cfg(unix)]
pub(crate) use pinned::{require_root_controlled_chain, require_root_controlled_file};
pub(crate) use snapshot::TreeSnapshot;
pub(crate) use tempdir::ScratchDir;
#[cfg(target_os = "linux")]
pub(crate) use tempdir::create_held_dir;
#[cfg(windows)]
pub use tempdir::restrict_handle_owner_only;
#[cfg(target_os = "macos")]
pub(crate) use tempdir::take_abandoned;
#[cfg(test)]
pub(crate) use tempdir::unique_suffix;
#[cfg(unix)]
pub(crate) use tempdir::{HELD_SUFFIX, abandoned_dirs, create_held_tempdir};
pub use tempdir::{create_owner_private_dir, create_private_tempdir, restrict_owner_only};
#[cfg(windows)]
pub(crate) use winsec::{
    OnDiskEntryLookupCache, dacl_grants_file_write, dir_dacl_grants_replace_rights,
    handle_all_application_packages_rights, handle_all_application_packages_rights_by_deny_scope,
    handle_dacl_grants_file_write, handle_owner_is_trusted, literal_normalized_path,
    opened_at_literal_path, require_no_reparse_ancestors, windows_trimmed_component,
    windows_verbatim_path,
};

#[cfg(test)]
mod tests;
