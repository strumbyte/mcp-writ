//! Inheritance preflight and collapsed-tree propagation postflight.

use super::super::acl::*;
use super::super::*;
use super::acl_object_identity;
use super::dacl::stored_dacl_covers_collapsed_grant;
use super::walk::{collapsed_object_access_mask, walk_tree_objects, walk_tree_objects_impl};

/// Read one descendant's stored DACL for the collapsed-grant inheritance
/// preflight/postflight. Protected and null/absent DACLs are barriers in
/// either direction: protection keeps the ACE out, and propagation through
/// a null/absent DACL cannot be undone back to that state.
pub(super) fn read_inheritance_barrier(
    path: &Path,
    file: &std::fs::File,
) -> Result<StoredDacl, String> {
    let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
        .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
    if stored.dacl.is_null() {
        let kind = if stored.present { "NULL" } else { "absent" };
        return Err(format!(
            "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
            path.display()
        ));
    }
    if stored.state.protected {
        return Err(format!(
            "{} has SE_DACL_PROTECTED; inheritable propagation cannot cover it",
            path.display()
        ));
    }
    Ok(stored)
}

/// Fail a collapsed recursive grant before mutation when a descendant's
/// DACL shape makes inheritance either ineffective or irreversible.
pub(in crate::warden::windows_profile) fn ensure_collapsed_tree_inheritance_is_sound(
    root_file: &std::fs::File,
) -> Result<std::collections::HashSet<(u64, u64)>, String> {
    // The walk visits descendants only. Validate the root's DACL here as
    // well so read-only preflight fails before mutation for a NULL/absent
    // root; SE_DACL_PROTECTED on the root itself is not a propagation
    // barrier and remains permitted. The write path repeats its own root
    // DACL check after preflight, so a later change still fails closed.
    let root_path = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    let root = read_stored_dacl(HANDLE(root_file.as_raw_handle() as _))
        .map_err(|e| format!("read stored DACL of {}: {e}", root_path.display()))?;
    if root.dacl.is_null() {
        let kind = if root.present { "NULL" } else { "absent" };
        return Err(format!(
            "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
            root_path.display()
        ));
    }
    let mut pins = std::collections::HashSet::new();
    walk_tree_objects(root_file, |path, file| {
        read_inheritance_barrier(path, file)?;
        let identity = acl_object_identity(file).ok_or_else(|| {
            format!(
                "identify {}: GetFileInformationByHandle failed",
                path.display()
            )
        })?;
        pins.insert(identity);
        Ok(())
    })?;
    Ok(pins)
}

/// Fail an inheritable policy-directory grant before mutation when a
/// propagation-reachable descendant has a NULL or absent DACL. Windows
/// propagation would turn that descendant into a DACL object carrying only
/// the inherited ACE, and revoke would leave an empty DACL rather than
/// restoring the original unrestricted/absent shape.
///
/// A protected directory is the boundary of the propagation being written:
/// Windows does not modify it or anything below it for this grant, so the
/// walk neither rejects nor descends into that subtree. This deliberately
/// weaker-than-collapsed check preserves the policy grant's existing
/// protected-subtree semantics while closing the irreversible NULL/absent
/// rewrite on the descendants propagation can actually reach.
pub(in crate::warden::windows_profile) fn ensure_policy_tree_inheritance_is_reversible(
    root_file: &std::fs::File,
) -> Result<(), String> {
    walk_tree_objects_impl(root_file, 0, |path, file| {
        let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
            .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
        if stored.state.protected {
            return Ok(false);
        }
        if stored.dacl.is_null() {
            let kind = if stored.present { "NULL" } else { "absent" };
            return Err(format!(
                "{} has a {kind} DACL; inheritable propagation would replace it irreversibly",
                path.display()
            ));
        }
        Ok(true)
    })
}

/// Prove after the propagation write that every descendant present in the
/// live tree during this postflight walk actually carries this profile's
/// inherited ACE. The preflight identity set bounds retained-resource
/// capacity only; it is not an object-stability contract, and this proof is
/// deliberately limited to the current tree rather than a one-to-one match
/// with preflight objects. The pre-resume token walk re-checks the current
/// tree for effective access. `SetSecurityInfo` propagating without an error
/// is not treated as proof: handle sharing and inheritance boundaries can
/// leave individual descendants untouched, while the report must not call a
/// partial recursive grant verified.
pub(in crate::warden::windows_profile) fn verify_collapsed_tree_propagation(
    root_file: &std::fs::File,
    sid: PSID,
    mask: u32,
) -> Result<(), String> {
    let mut shape_by_identity = std::collections::HashMap::new();
    walk_tree_objects(root_file, |path, file| {
        let stored = read_inheritance_barrier(path, file)?;
        let is_dir = file
            .metadata()
            .map_err(|e| format!("inspect object type {}: {e}", path.display()))?
            .is_dir();
        let object_mask = collapsed_object_access_mask(path, is_dir, mask);
        if !is_dir {
            let identity = acl_object_identity(file).ok_or_else(|| {
                format!(
                    "object identity unavailable during recursive coverage verification: {}",
                    path.display()
                )
            })?;
            if let Some(previous) = shape_by_identity.insert(identity, object_mask)
                && previous != object_mask
            {
                return Err(format!(
                    "{} shares one filesystem object with another path that requires a different collapsed access mask",
                    path.display()
                ));
            }
        }
        if !stored_dacl_covers_collapsed_grant(&stored, sid, object_mask, is_dir)? {
            return Err(format!(
                "{} is missing the inherited AppContainer ACE",
                path.display()
            ));
        }
        Ok(())
    })
}
