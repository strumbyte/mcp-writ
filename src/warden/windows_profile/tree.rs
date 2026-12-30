//! Tree-wide ACL propagation and post-grant verification.

use super::acl::*;
use super::*;

mod dacl;
mod inheritance;
mod propagate;
mod revoke;
mod verify;
mod walk;

pub(super) use dacl::{file_stored_access_mask, stored_dacl_names_sid};
pub(super) use inheritance::{
    ensure_collapsed_tree_inheritance_is_sound, ensure_policy_tree_inheritance_is_reversible,
    verify_collapsed_tree_propagation,
};
#[cfg(test)]
pub(super) use propagate::force_propagation_deadline_after_write_for_test;
pub(super) use propagate::propagate_grant_object_local;
#[cfg(test)]
pub(super) use revoke::{recursive_revoke_sweep_count, reset_recursive_revoke_sweep_count};
pub(super) use revoke::{repair_protected_retained_aces, revoke_granted_aces};
pub(super) use verify::verify_propagated_revoke_with_coverage;
#[cfg(test)]
pub(super) use verify::{
    reset_verify_directory_visit_count, verify_directory_visit_count, verify_propagated_revoke,
    verify_propagated_revoke_with_after_root_pass_for_test,
};
pub(crate) use walk::requires_execute_for_native_image;
#[cfg(test)]
pub(super) use walk::{
    block_directory_query_for_test, directory_query_entered_for_test,
    release_directory_query_for_test,
};
pub(super) use walk::{open_verification_directory_with_access, verify_tree_access};

/// How a recursive grant spreads its rights over a tree. Windows uses one
/// bit for running a file and for passing through a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TreeShape {
    /// Files and folders get the same rights.
    Uniform,
    /// Execute reaches folders only.
    FolderExecute,
    /// Execute reaches folders and program files, and the grant must cover
    /// the whole tree: a protected DACL in it is an error.
    Collapsed,
}

impl TreeShape {
    /// Folders get two entries, so that files do not inherit execute.
    pub(super) fn splits_execute(self) -> bool {
        self != Self::Uniform
    }

    fn object_mask(self, path: &Path, is_dir: bool, mask: u32) -> u32 {
        match self {
            Self::Uniform => mask,
            Self::FolderExecute if is_dir => mask,
            Self::FolderExecute => without_execute(mask),
            Self::Collapsed => walk::collapsed_object_access_mask(path, is_dir, mask),
        }
    }
}

pub(super) fn without_execute(mask: u32) -> u32 {
    mask & !super::capabilities::GENERIC_EXECUTE & !super::capabilities::FILE_TRAVERSE
}

/// `(volume serial, file index)` of an open handle — the stable object
/// identity that survives path renames.
pub(super) struct RetainedGrantResourceAccount {
    base: usize,
    pins: usize,
}

impl RetainedGrantResourceAccount {
    pub(super) fn new(base: usize, pins: usize) -> Self {
        Self { base, pins }
    }

    fn has_pin_capacity(&self) -> bool {
        self.base.saturating_add(self.pins).saturating_add(1) <= MAX_RETAINED_GRANT_RESOURCES
    }

    fn try_reserve_pin(&mut self) -> Result<(), String> {
        if !self.has_pin_capacity() {
            return Err(format!(
                "protected descendants exceed the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
            ));
        }
        self.pins += 1;
        Ok(())
    }

    fn release_pins(&mut self, count: usize) {
        self.pins = self.pins.saturating_sub(count);
    }
}

pub(super) fn acl_object_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // Safety: `info` is a live, correctly-sized out-buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle() as _), &mut info) }.ok()?;
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Some((info.dwVolumeSerialNumber as u64, index))
}

/// Whether this handle is a directory the handle-relative tree walker can
/// actually descend. Directory reparse points are ACL objects but not
/// recursive cleanup roots: the walker deliberately never crosses them.
pub(super) fn file_is_non_reparse_directory(file: &std::fs::File) -> Result<bool, String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let md = file.metadata().map_err(|e| e.to_string())?;
    Ok(md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
}

fn pin_inside_root(root: &Path, obj: &PropagatedObject) -> bool {
    let Ok(pin) = crate::fspriv::real_path_of(&obj.file) else {
        return false;
    };
    pin.starts_with(root)
}
