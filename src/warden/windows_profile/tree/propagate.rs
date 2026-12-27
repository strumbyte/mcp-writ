//! Object-local propagation of inheritable filesystem grants.

use super::super::acl::*;
use super::super::capabilities::*;
use super::super::*;
use super::dacl::{reopen_for_write, stored_dacl_covers_collapsed_grant, stored_dacl_covers_grant};
use super::walk::{collapsed_object_access_mask, walk_tree_objects_impl_with_deadline};
use super::{acl_object_identity, file_is_non_reparse_directory};

#[cfg(test)]
thread_local! {
    static FORCE_PROPAGATION_DEADLINE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static FORCE_PROPAGATION_DEADLINE_AFTER_WRITE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn force_propagation_deadline_after_write_for_test(
    enabled: bool,
) {
    FORCE_PROPAGATION_DEADLINE.with(|slot| slot.set(false));
    FORCE_PROPAGATION_DEADLINE_AFTER_WRITE.with(|slot| slot.set(enabled));
}

/// Copy an inheritable grant onto every propagation-reachable descendant
/// object-locally, appending every NEW object identity to `out` BEFORE the
/// object's DACL is written. `out` is the root grant's retained-pin vector:
/// identities already in it are still inspected and updated on every grant,
/// but are not charged or pinned again when aliases or repeated grants reach
/// the same object. Windows' own propagation pass (`SetSecurityInfo`) is
/// deliberately not used: it rewrites unrelated parent-inherited ACEs on
/// descendants and converts DACL control bits, neither of which a root-only
/// rollback can restore. The object-local copies preserve every unrelated ACE
/// and control bit exactly, and the write-capable pins follow each object
/// across same-volume renames — including moves out of the root, which a
/// revoke-time tree walk cannot see.
///
/// `record_ahead` receives every new pin before the first write to it, so a
/// process killed at any point leaves no copy that recovery cannot find. Files
/// are recorded and then written in batches; a directory ends the batch, which
/// writes its own copy before its entries are listed and entries created later
/// inherit it.
///
/// Failure keeps partial progress accountable: recorded pins stay in `out`
/// even when this returns `Err`, so teardown owns every copy the partial pass
/// wrote. `resource_base` must already account for the pins
/// initially present in `out`; only newly appended identities count against
/// the retained-resource bound here.
///
/// The scan opens objects read-only first. Every propagation-reachable object
/// is then upgraded through `ReOpenFile` — including an object whose DACL
/// already carries sufficient rights — because cleanup must later be able to
/// remove that ACE without depending on a path reopen. The upgrade binds the
/// same object; the DACL is reread on the writable handle before any write.
/// Protected DACLs are inheritance boundaries: with `reject_protected` the
/// walk fails closed (a collapsed grant promises whole-tree coverage);
/// otherwise the protected subtree is skipped before any NULL-DACL
/// inspection, mirroring what Windows propagation would have reached.
/// Reachable null/absent DACLs always fail: copying into them would replace a
/// shape revoke cannot restore.
#[allow(clippy::too_many_arguments)]
pub(in crate::warden::windows_profile) fn propagate_grant_object_local(
    root_file: &std::fs::File,
    sid: PSID,
    access_mask: u32,
    reject_protected: bool,
    resource_base: usize,
    out: &mut Vec<PropagatedObject>,
    record_ahead: &mut dyn FnMut(&[PropagatedObject]) -> Result<(), String>,
    mutation_deadline: Option<std::time::Instant>,
) -> Result<(), String> {
    let deadline_exceeded = || {
        #[cfg(test)]
        if FORCE_PROPAGATION_DEADLINE.with(|slot| slot.get()) {
            return true;
        }
        mutation_deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
    };
    if reject_protected {
        // A hard-linked file has one shared DACL, while the collapsed mask is
        // extension-dependent. If one alias is a native image and another is a
        // data-file spelling, no single DACL can represent the two different
        // shapes; reject the tree before any alias is written.
        let mut shape_by_identity = std::collections::HashMap::new();
        let already_pinned: std::collections::HashSet<(u64, u64)> =
            out.iter().map(|obj| obj.identity).collect();
        let mut preflight_added = 0usize;
        walk_tree_objects_impl_with_deadline(root_file, 0, mutation_deadline, |path, file| {
            if deadline_exceeded() {
                return Err("propagation lock-time budget exhausted".to_string());
            }
            let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _))
                .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
            if stored.state.protected {
                return Err(format!(
                    "{} has SE_DACL_PROTECTED; inheritable coverage cannot reach it",
                    path.display()
                ));
            }
            if stored.dacl.is_null() {
                let kind = if stored.present { "NULL" } else { "absent" };
                return Err(format!(
                    "{} has a {kind} DACL; an inheritable copy would replace it irreversibly",
                    path.display()
                ));
            }
            let is_dir = file.metadata().map_err(|e| e.to_string())?.is_dir();
            let identity = acl_object_identity(file)
                .ok_or_else(|| format!("identify propagated object {}: failed", path.display()))?;
            let mask = collapsed_object_access_mask(path, is_dir, access_mask);
            if let Some(previous) = shape_by_identity.insert(identity, mask) {
                if previous != mask {
                    return Err(format!(
                        "{} shares one filesystem object with another path that requires a different collapsed access mask",
                        path.display()
                    ));
                }
            } else if !already_pinned.contains(&identity) {
                preflight_added += 1;
                if resource_base + preflight_added > MAX_RETAINED_GRANT_RESOURCES {
                    return Err(format!(
                        "propagated descendants exceed the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
                    ));
                }
            }
            Ok(true)
        })?;
    }
    let mut pin_indices: std::collections::HashMap<(u64, u64), usize> = out
        .iter()
        .enumerate()
        .map(|(index, obj)| (obj.identity, index))
        .collect();
    let mut added = 0usize;
    let mut batch = WriteBatch {
        recorded: out.len(),
        writes: Vec::new(),
    };
    let mut write_shape_by_identity = std::collections::HashMap::new();
    let walked = walk_tree_objects_impl_with_deadline(
        root_file,
        0,
        mutation_deadline,
        |path, file| {
            if deadline_exceeded() {
                return Err("propagation lock-time budget exhausted".to_string());
            }
            let handle = HANDLE(file.as_raw_handle() as _);
            let stored = read_stored_dacl(handle)
                .map_err(|e| format!("read stored DACL of {}: {e}", path.display()))?;
            // Protection delimits the subtree before the DACL shape is judged:
            // propagation cannot reach inside it, so a protected NULL DACL is
            // skipped rather than rewritten. In collapsed mode every protected
            // descendant is still a refusal, and a reachable NULL/absent DACL
            // remains irreversible.
            if stored.state.protected {
                if reject_protected {
                    if stored.dacl.is_null() {
                        let kind = if stored.present { "NULL" } else { "absent" };
                        return Err(format!(
                            "{} has a {kind} DACL; an inheritable copy would replace it irreversibly",
                            path.display()
                        ));
                    }
                    return Err(format!(
                        "{} has SE_DACL_PROTECTED; inheritable coverage cannot reach it",
                        path.display()
                    ));
                }
                return Ok(false);
            }
            if stored.dacl.is_null() {
                let kind = if stored.present { "NULL" } else { "absent" };
                return Err(format!(
                    "{} has a {kind} DACL; an inheritable copy would replace it irreversibly",
                    path.display()
                ));
            }
            let is_dir = file.metadata().map_err(|e| e.to_string())?.is_dir();
            let recursive_dir = file_is_non_reparse_directory(file)?;
            let identity = acl_object_identity(file)
                .ok_or_else(|| format!("identify propagated object {}: failed", path.display()))?;
            let object_access_mask = if reject_protected {
                collapsed_object_access_mask(path, is_dir, access_mask)
            } else {
                access_mask
            };
            if reject_protected
                && let Some(previous) = write_shape_by_identity.insert(identity, object_access_mask)
                && previous != object_access_mask
            {
                return Err(format!(
                    "{} shares one filesystem object with another path that requires a different collapsed access mask",
                    path.display()
                ));
            }

            // An identity already reached by this grant reuses the WRITE_DAC
            // handle retained for it; repeating the path reopen would only create
            // another view of the same object and could miss that the pin is the
            // object cleanup already owns. Only a new identity is reopened and
            // pinned, always before the first mutation.
            let pin = if let Some(&index) = pin_indices.get(&identity) {
                // A reused pin may be a survivor of an incomplete revoke. Its old
                // completion bit described only the old ACE; once a new copy can
                // be written through this handle it must not let compaction skip
                // that fresh ACE.
                out[index].complete = false;
                if acl_object_identity(&out[index].file) != Some(identity) {
                    return Err(format!(
                        "retained pin no longer matches {} for the inheritable copy",
                        path.display()
                    ));
                }
                index
            } else {
                let writable = reopen_for_write(file, path)?;
                if acl_object_identity(&writable) != Some(identity) {
                    return Err(format!(
                        "object changed while reopening {} for the inheritable copy",
                        path.display()
                    ));
                }
                // Capacity and the pin come before the write: the object must be
                // tracked before it is mutated, or a failed pass would leave an
                // accountable ACE outside teardown's view. Aliases of an already
                // pinned identity do not consume another retained-resource slot.
                if resource_base + added + 1 > MAX_RETAINED_GRANT_RESOURCES {
                    return Err(format!(
                        "propagated descendants exceed the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
                    ));
                }
                let pin_index = out.len();
                out.push(PropagatedObject {
                    file: writable,
                    identity,
                    path: path.to_path_buf(),
                    recursive: recursive_dir,
                    complete: false,
                });
                pin_indices.insert(identity, pin_index);
                added += 1;
                pin_index
            };
            batch.writes.push(PendingWrite {
                pin,
                path: path.to_path_buf(),
                access_mask: object_access_mask,
                is_dir,
            });
            if is_dir || batch.writes.len() >= WRITE_BATCH {
                batch.flush(out, record_ahead, sid, reject_protected, &deadline_exceeded)?;
            }
            Ok(true)
        },
    );
    let result = walked
        .and_then(|()| batch.flush(out, record_ahead, sid, reject_protected, &deadline_exceeded));
    if result.is_err() {
        // Pins that were never recorded were never written either. Kept, a
        // later grant would take them for recorded ones.
        out.truncate(batch.recorded);
    }
    result
}

/// Files recorded and written together. Each record is encrypted on its own,
/// which takes longer than the write it announces.
const WRITE_BATCH: usize = 256;

struct PendingWrite {
    /// Index of the retained pin the copy is written through.
    pin: usize,
    path: PathBuf,
    access_mask: u32,
    is_dir: bool,
}

struct WriteBatch {
    /// How many retained pins `record_ahead` has been given.
    recorded: usize,
    writes: Vec<PendingWrite>,
}

impl WriteBatch {
    fn flush(
        &mut self,
        pins: &[PropagatedObject],
        record_ahead: &mut dyn FnMut(&[PropagatedObject]) -> Result<(), String>,
        sid: PSID,
        reject_protected: bool,
        deadline_exceeded: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        if self.recorded < pins.len() {
            record_ahead(&pins[self.recorded..])?;
            self.recorded = pins.len();
        }
        for write in self.writes.drain(..) {
            write_inheritable_copy(
                &pins[write.pin].file,
                &write,
                sid,
                reject_protected,
                deadline_exceeded,
            )?;
        }
        Ok(())
    }
}

fn write_inheritable_copy(
    pinned: &std::fs::File,
    write: &PendingWrite,
    sid: PSID,
    reject_protected: bool,
    deadline_exceeded: &dyn Fn() -> bool,
) -> Result<(), String> {
    let write_handle = HANDLE(pinned.as_raw_handle() as _);
    let object_access_mask = write.access_mask;
    let (path, is_dir) = (write.path.as_path(), write.is_dir);
    // Whether the handle was retained already or reopened just now, the
    // DACL compared and rewritten below is always reread on that write
    // handle after the pin decision.
    let current = read_stored_dacl(write_handle)
        .map_err(|e| format!("reread stored DACL of {}: {e}", path.display()))?;
    if current.dacl.is_null() || current.state.protected {
        return Err(format!(
            "{} changed DACL shape while reopening for the inheritable copy",
            path.display()
        ));
    }
    let covered = if reject_protected {
        stored_dacl_covers_collapsed_grant(&current, sid, object_access_mask, is_dir)?
    } else {
        stored_dacl_covers_grant(&current, sid, object_access_mask, true, is_dir)?
    };

    if covered {
        return Ok(());
    }
    let mut flags = windows::Win32::Security::INHERITED_ACE.0 as u8;
    if is_dir {
        flags |= (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8;
    }
    // Extending a grant must not move an older allow ACE across an
    // intervening deny: Windows evaluates this non-canonical order in
    // order, so folding the old rights into one ACE appended at the tail
    // could widen access that the deny previously took away. Keep every
    // pre-existing ACE in place and append exactly the requested grant;
    // repeated copies are removed together by revoke because they all
    // belong to this profile SID.
    let aces = if reject_protected && is_dir {
        let read_mask = object_access_mask & !GENERIC_EXECUTE & !FILE_TRAVERSE;
        let execute_mask = object_access_mask & (GENERIC_EXECUTE | FILE_TRAVERSE);
        let mut aces = Vec::new();
        if read_mask != 0 {
            aces.push(access_allowed_ace_bytes(sid, read_mask, flags)?);
        }
        if execute_mask != 0 {
            aces.push(access_allowed_ace_bytes(
                sid,
                execute_mask,
                flags & !(OBJECT_INHERIT_ACE.0 as u8),
            )?);
        }
        aces
    } else {
        vec![access_allowed_ace_bytes(sid, object_access_mask, flags)?]
    };
    let mut acl: Option<Vec<usize>> = None;
    for ace in &aces {
        let source = match acl.as_mut() {
            Some(copy) => copy.as_mut_ptr() as *mut ACL,
            None => current.dacl,
        };
        acl = Some(ordered_acl_copy_inherited_only(
            source,
            None,
            Some(ace),
            is_dir,
        )?);
    }
    let mut acl =
        acl.ok_or_else(|| format!("propagated grant for {} has no rights", path.display()))?;
    if deadline_exceeded() {
        return Err("propagation lock-time budget exhausted".to_string());
    }
    write_object_dacl(write_handle, acl.as_mut_ptr() as *mut ACL, current.state)
        .map_err(|e| format!("write inheritable copy {}: {e}", path.display()))?;
    #[cfg(test)]
    if FORCE_PROPAGATION_DEADLINE_AFTER_WRITE.with(|slot| slot.get()) {
        FORCE_PROPAGATION_DEADLINE.with(|slot| slot.set(true));
    }
    Ok(())
}
