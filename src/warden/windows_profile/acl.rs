//! DACL locking, serialization, validation, and copying primitives.

use super::capabilities::*;
use super::*;

/// Machine-wide serialization for ACL read/modify/write sequences. A single
/// conservative mutex is intentional: inheritable grants and revokes propagate
/// through overlapping directory trees, so object-only locks cannot serialize
/// every DACL that a propagation pass may rewrite. The named mutex uses the
/// global kernel namespace and an explicit DACL for authenticated users, so
/// product launches in different terminal sessions acquire the same object.
pub(super) struct AclObjectLock(HANDLE);

/// There is no product contract limiting participating local accounts to a
/// trusted set: the machine-wide object intentionally admits authenticated
/// users so independent sessions can synchronize. An uncooperative account can
/// therefore hold the mutex while it remains alive. Waits are bounded and the
/// caller fails closed instead of hanging forever; no ACL mutation is ever
/// performed outside mutex ownership.
pub(super) const ACL_LOCK_WAIT_TIMEOUT_MS: u32 = 30_000;
/// Late reconciliation runs while holding the shared ACL mutex. Keep that
/// locked pass well below the time another launch may wait for the mutex.
pub(super) const ACL_RECONCILIATION_LOCK_BUDGET_MS: u32 = ACL_LOCK_WAIT_TIMEOUT_MS / 3;

pub(super) const ACL_LOCK_TIMEOUT_MESSAGE: &str = "ACL mutex wait timed out";

pub(super) const ACL_REVOKE_LOCK_TIMEOUT_MS: u32 = 45_000;

#[cfg(test)]
pub(crate) struct AclGrantCheckpoint {
    shared: std::sync::Arc<AclGrantCheckpointShared>,
    _serialization: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
struct AclGrantCheckpointShared {
    state: std::sync::Mutex<(usize, usize, bool)>,
    condvar: std::sync::Condvar,
    target_paths: Vec<std::path::PathBuf>,
}

#[cfg(test)]
impl AclGrantCheckpointShared {
    fn registers(&self, path: &std::path::Path) -> bool {
        self.target_paths
            .iter()
            .any(|target| crate::fsoverlap::path_spellings_equal(target, path))
    }
}

#[cfg(test)]
static ACL_GRANT_CHECKPOINT: std::sync::Mutex<Option<std::sync::Weak<AclGrantCheckpointShared>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
static ACL_GRANT_CHECKPOINT_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
impl AclGrantCheckpoint {
    pub(crate) fn install(target_paths: &[std::path::PathBuf]) -> Self {
        let serialization = ACL_GRANT_CHECKPOINT_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let shared = std::sync::Arc::new(AclGrantCheckpointShared {
            state: std::sync::Mutex::new((0, 0, false)),
            condvar: std::sync::Condvar::new(),
            target_paths: target_paths.to_vec(),
        });
        *ACL_GRANT_CHECKPOINT.lock().expect("ACL checkpoint state") =
            Some(std::sync::Arc::downgrade(&shared));
        Self {
            shared,
            _serialization: serialization,
        }
    }

    pub(crate) fn wait_for_overlap(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let state = self.shared.state.lock().expect("ACL checkpoint state");
                if state.0 >= 2 && state.1 >= 1 {
                    return true;
                }
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    pub(crate) fn wait_for_lock_acquired(&self, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let state = self.shared.state.lock().expect("ACL checkpoint state");
                if state.1 >= 1 {
                    return true;
                }
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    pub(crate) fn release(&self) {
        let mut state = self.shared.state.lock().expect("ACL checkpoint state");
        state.2 = true;
        self.shared.condvar.notify_all();
    }
}

#[cfg(test)]
impl Drop for AclGrantCheckpoint {
    fn drop(&mut self) {
        self.release();
        let mut installed = ACL_GRANT_CHECKPOINT.lock().expect("ACL checkpoint state");
        if installed.as_ref().is_some_and(|slot| {
            slot.upgrade()
                .is_none_or(|shared| std::sync::Arc::ptr_eq(&shared, &self.shared))
        }) {
            *installed = None;
        }
    }
}

#[cfg(test)]
pub(crate) fn acl_grant_checkpoint_before_lock(path: &std::path::Path) {
    let shared = ACL_GRANT_CHECKPOINT
        .lock()
        .expect("ACL checkpoint state")
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
        .filter(|shared| shared.registers(path));
    if let Some(shared) = shared {
        let mut state = shared.state.lock().expect("ACL checkpoint state");
        state.0 += 1;
        shared.condvar.notify_all();
    }
}

#[cfg(test)]
pub(crate) fn acl_grant_checkpoint_after_lock(path: &std::path::Path) {
    let shared = ACL_GRANT_CHECKPOINT
        .lock()
        .expect("ACL checkpoint state")
        .as_ref()
        .and_then(std::sync::Weak::upgrade)
        .filter(|shared| shared.registers(path));
    if let Some(shared) = shared {
        let mut state = shared.state.lock().expect("ACL checkpoint state");
        state.1 += 1;
        shared.condvar.notify_all();
        while !state.2 {
            state = shared.condvar.wait(state).expect("ACL checkpoint state");
        }
    }
}

pub(super) fn lock_acl_with_timeout(timeout_ms: u32) -> Result<AclObjectLock, String> {
    // Only the rights acquisition needs: SYNCHRONIZE for waiting and
    // MUTEX_MODIFY_STATE for release. Authenticated Users can synchronize
    // across sessions, but cannot rewrite the mutex's own security descriptor.
    // 0x00100001 is SYNCHRONIZE (0x00100000) | MUTEX_MODIFY_STATE (0x1).
    let sddl = HSTRING::from("D:(A;;0x00100001;;;AU)");
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, 1, &mut sd, None)
            .map_err(|e| format!("ACL mutex security descriptor: {e}"))?;
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        ..Default::default()
    };
    let name = HSTRING::from("Global\\mcp-writ-acl-dacl-v1");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let access = SYNCHRONIZATION_SYNCHRONIZE | MUTEX_MODIFY_STATE;
        let mut create_error = None;
        let mut mutex = HANDLE::default();
        let mut acquired_handle = false;
        for _ in 0..2 {
            if let Ok(existing) = OpenMutexW(access, false, &name) {
                mutex = existing;
                acquired_handle = true;
                break;
            }
            match CreateMutexExW(Some(&attrs), &name, 0, access.0) {
                Ok(created) => {
                    mutex = created;
                    acquired_handle = true;
                    break;
                }
                Err(e) => create_error = Some(e),
            }
        }
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        if !acquired_handle {
            return Err(format!(
                "open/create global ACL mutex: {}",
                create_error.map_or_else(|| "unknown".to_string(), |e| e.to_string())
            ));
        }
        let wait = WaitForSingleObject(mutex, timeout_ms);
        if wait == WAIT_TIMEOUT {
            let _ = CloseHandle(mutex);
            return Err(format!("{ACL_LOCK_TIMEOUT_MESSAGE} after {timeout_ms} ms"));
        }
        if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
            let _ = CloseHandle(mutex);
            return Err(format!("WaitForSingleObject ACL mutex: {}", wait.0));
        }
        Ok(AclObjectLock(mutex))
    }
}

impl Drop for AclObjectLock {
    fn drop(&mut self) {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

/// One filesystem object this sandbox granted — pinned by open handle,
/// never re-resolved by name. The handle keeps the *object* constant
/// across path churn; `identity` is the (volume serial, file index)
/// pair the teardown re-verifies before every mutation.
/// One propagation-reachable descendant whose DACL received an object-local
/// copy of this profile's inheritable ACE. The handle follows the object
/// across same-volume renames, including moves outside the original root.
pub(super) struct PropagatedObject {
    pub(super) file: std::fs::File,
    pub(super) identity: (u64, u64),
    /// Spelling when the copy was written — diagnostics only.
    pub(super) path: PathBuf,
    /// Whether teardown must treat this pinned directory as a recursive
    /// cleanup root. Propagation-time directory pins are recursive because
    /// descendants created after the grant were never pinned individually;
    /// coverage recorded during the root walk avoids sweeping such a pin
    /// again while it remains inside that completed walk.
    pub(super) recursive: bool,
    /// Whether removal already proved this pin and every descendant it is
    /// responsible for clean. Complete pins are dropped during revocation so
    /// their kernel handles do not deadlock the launch-wide resource budget.
    pub(super) complete: bool,
}

/// A propagated descendant while the workload runs. An open handle — even
/// one that shares everything — makes Windows refuse a rename that replaces
/// the file, or that moves a directory above it, so only the identity is
/// kept. The NTFS file reference carries a sequence number: it still names
/// the object after a rename and never names a successor.
pub(super) struct ParkedObject {
    pub(super) identity: (u64, u64),
    /// Spelling when the copy was written — diagnostics only.
    pub(super) path: PathBuf,
    /// See [`PropagatedObject::recursive`].
    pub(super) recursive: bool,
}

pub(super) struct GrantedObject {
    pub(super) file: std::fs::File,
    pub(super) identity: (u64, u64),
    /// Spelling at grant time — diagnostics only.
    pub(super) path: PathBuf,
    /// Any ACE on this object was written inheritable. Copies for existing
    /// descendants are written object-locally rather than by the transitive
    /// `SetSecurityInfo` propagation pass, so unrelated descendant ACEs keep
    /// their original order and host-controlled protected boundaries do not
    /// turn cleanup into an irreversible rewrite.
    pub(super) propagates: bool,
    pub(super) propagated: Vec<PropagatedObject>,
    /// Descendants whose handles were released for the workload's lifetime.
    /// Cleanup reopens them into `propagated` before it starts; one that
    /// cannot be reopened stays here and keeps the grant unretired.
    pub(super) parked: Vec<ParkedObject>,
    /// Entry-local evidence whose coverage is required before this entry may
    /// reuse completed work. Recovery keeps it distinct from the shared
    /// boundary set so one moved directory cannot make every sibling repeat
    /// its independent sweep.
    pub(super) propagation_evidence: std::collections::HashSet<(u64, u64)>,
    /// Boundary identities shared by one recovery group. These prove that
    /// propagation crossed a protected directory, but they are not entry-local
    /// completed-work requirements.
    pub(super) recovery_shared_evidence:
        Option<std::sync::Arc<std::collections::HashSet<(u64, u64)>>>,
}

/// Open an ACL-grant target once so the handle pins the file object.
/// `READ_CONTROL | WRITE_DAC` is exactly what the get/set DACL calls
/// need; `FILE_FLAG_BACKUP_SEMANTICS` opens directories; full sharing
/// keeps the pin from blocking a legitimate rename of the path.
pub(super) fn open_acl_object(
    path: &Path,
    follow_reparse: bool,
    writable_acl: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS.0;
    if !follow_reparse {
        // Open the link itself rather than its target: a pathname inside a
        // world-writable tree can be swapped for a reparse point between
        // enumeration and open, and following it would carry the ACE
        // outside the tree. The flag covers the final component; the
        // reparse-attribute check in the caller rejects the object.
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    std::fs::OpenOptions::new()
        .access_mode(
            (if writable_acl {
                READ_CONTROL | WRITE_DAC
            } else {
                0
            }) | if follow_reparse {
                0
            } else {
                FILE_READ_ATTRIBUTES
            },
        )
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(flags)
        .open(path)
}

/// The DACL state bits of the descriptor an object itself stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DaclState {
    pub(super) protected: bool,
    pub(super) auto_inherited: bool,
}

/// An object's DACL exactly as stored, read through the pinned handle.
///
/// `GetSecurityInfo` must not be the source of a DACL this module writes
/// back. For a descriptor without `SE_DACL_AUTO_INHERITED` it returns a
/// converted view: ACEs matching the parent's inheritable ACEs come back
/// flagged inherited and `SE_DACL_PROTECTED` is cleared. Writing that
/// view back removes the protection of a directory whose inheritance was
/// disabled by copying the inherited ACEs, and every later parent-side
/// grant then propagates into it.
pub(super) struct StoredDacl {
    /// `usize` backing keeps the self-relative descriptor aligned.
    pub(super) _descriptor: Vec<usize>,
    /// Points into `_descriptor`; null for a NULL or absent DACL.
    pub(super) dacl: *mut ACL,
    /// Whether the descriptor has a DACL at all (`dacl` may still be null).
    pub(super) present: bool,
    pub(super) state: DaclState,
}

pub(super) fn read_stored_dacl(handle: HANDLE) -> Result<StoredDacl, String> {
    use windows::Win32::Security::{GetKernelObjectSecurity, GetSecurityDescriptorDacl};

    let mut needed = 0u32;
    // Safety: a sizing call — no buffer is written, `needed` is a live
    // out-parameter.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = GetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed);
    }
    // The descriptor can grow between the sizing call and the read.
    for _ in 0..4 {
        if needed == 0 {
            return Err("GetKernelObjectSecurity reported no descriptor".to_string());
        }
        let mut descriptor = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let capacity = (descriptor.len() * size_of::<usize>()) as u32;
        let sd = PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr() as *mut c_void);
        // Safety: `sd` addresses `capacity` writable bytes that outlive
        // every call below; the remaining arguments are live out-parameters.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if let Err(e) = GetKernelObjectSecurity(
                handle,
                DACL_SECURITY_INFORMATION.0,
                Some(sd),
                capacity,
                &mut needed,
            ) {
                if needed > capacity {
                    continue;
                }
                return Err(format!("GetKernelObjectSecurity: {e}"));
            }
            let mut control = 0u16;
            let mut revision = 0u32;
            GetSecurityDescriptorControl(sd, &mut control, &mut revision)
                .map_err(|e| format!("GetSecurityDescriptorControl: {e}"))?;
            let mut present = windows::core::BOOL::default();
            let mut defaulted = windows::core::BOOL::default();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)
                .map_err(|e| format!("GetSecurityDescriptorDacl: {e}"))?;
            return Ok(StoredDacl {
                _descriptor: descriptor,
                dacl,
                present: present.as_bool(),
                state: DaclState {
                    protected: control & SE_DACL_PROTECTED.0 != 0,
                    auto_inherited: control & SE_DACL_AUTO_INHERITED.0 != 0,
                },
            });
        }
    }
    Err("GetKernelObjectSecurity: the descriptor kept growing".to_string())
}

/// Write `new_dacl` onto the object `handle` pins without touching
/// descendants. `SetSecurityInfo` walks the whole subtree re-applying
/// every inheritable ACE in the written DACL — the right behavior when
/// an inheritable grant or revoke must reach children, but pure waste
/// (and a failure surface on huge or restricted trees) when the ACE
/// being written is not inherited by anything. Non-inherited ACEs
/// therefore go through `SetKernelObjectSecurity`, which mutates only
/// the object the handle pins and stores the ACL verbatim.
///
/// `state` re-applies the stored descriptor's own DACL bits; the
/// descriptor built here is fresh and would otherwise carry neither.
/// The kernel keeps `SE_DACL_AUTO_INHERITED` only when the written
/// descriptor pairs it with `SE_DACL_AUTO_INHERIT_REQ`; without the
/// pair the flag is dropped and the object reads as a pre-inheritance
/// descriptor from then on (see [`StoredDacl`]).
pub(super) fn write_object_dacl(
    handle: HANDLE,
    new_dacl: *mut ACL,
    state: DaclState,
) -> Result<(), String> {
    // A NULL DACL means unrestricted access — never write one; an
    // empty-but-present ACL is the fail-closed spelling.
    if new_dacl.is_null() {
        return Err("merged DACL is null".to_string());
    }
    use windows::Win32::Security::{
        InitializeSecurityDescriptor, MakeSelfRelativeSD, SE_DACL_AUTO_INHERIT_REQ,
        SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, SetKernelObjectSecurity,
        SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    };
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let mut bits = 0u16;
    if state.protected {
        bits |= SE_DACL_PROTECTED.0;
    }
    if state.auto_inherited {
        bits |= SE_DACL_AUTO_INHERITED.0 | SE_DACL_AUTO_INHERIT_REQ.0;
    }
    let bits_of_interest =
        SE_DACL_PROTECTED.0 | SE_DACL_AUTO_INHERITED.0 | SE_DACL_AUTO_INHERIT_REQ.0;

    // Safety: `abs` is initialized before use; `new_dacl` is a live
    // ACL built by the ordered copy; `buf` outlives the kernel call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut abs = SECURITY_DESCRIPTOR::default();
        let abs_ptr = PSECURITY_DESCRIPTOR(&mut abs as *mut _ as _);
        InitializeSecurityDescriptor(abs_ptr, SECURITY_DESCRIPTOR_REVISION)
            .map_err(|e| format!("InitializeSecurityDescriptor: {e}"))?;
        SetSecurityDescriptorDacl(abs_ptr, true, Some(new_dacl), false)
            .map_err(|e| format!("SetSecurityDescriptorDacl: {e}"))?;
        SetSecurityDescriptorControl(
            abs_ptr,
            SECURITY_DESCRIPTOR_CONTROL(bits_of_interest),
            SECURITY_DESCRIPTOR_CONTROL(bits),
        )
        .map_err(|e| format!("SetSecurityDescriptorControl: {e}"))?;
        let mut size = 0u32;
        let _ = MakeSelfRelativeSD(abs_ptr, None, &mut size);
        let mut buf = vec![0u8; size as usize];
        MakeSelfRelativeSD(
            abs_ptr,
            Some(PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as _)),
            &mut size,
        )
        .map_err(|e| format!("MakeSelfRelativeSD: {e}"))?;
        let mut info = DACL_SECURITY_INFORMATION;
        info |= if state.protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        SetKernelObjectSecurity(handle, info, PSECURITY_DESCRIPTOR(buf.as_ptr() as _))
            .map_err(|e| format!("SetKernelObjectSecurity: {e}"))
    }
}

/// `ACCESS_ALLOWED` ace type. The grant only ever writes this simple
/// form; object-specific ACEs in pre-existing DACLs are copied opaquely.
pub(super) const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// Serialize the simple `ACCESS_ALLOWED` ACE this module grants. A
/// `u32` backing allocation keeps the SID correctly aligned; the byte
/// copy is what `AddAce` consumes.
pub(super) fn access_allowed_ace_bytes(sid: PSID, mask: u32, flags: u8) -> Result<Vec<u8>, String> {
    // Safety: `sid` is the live AppContainer SID owned by the sandbox;
    // GetLengthSid sizes exactly the bytes copied out of it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let sid_len = GetLengthSid(sid) as usize;
        if sid_len == 0 || sid_len > 1024 {
            return Err(format!("invalid AppContainer SID length {sid_len}"));
        }
        let ace_len = 8 + sid_len;
        if ace_len > u16::MAX as usize {
            return Err("ACE too large".to_string());
        }
        let mut words = vec![0u32; ace_len.div_ceil(4)];
        let base = words.as_mut_ptr() as *mut u8;
        *base = ACCESS_ALLOWED_ACE_TYPE;
        *base.add(1) = flags;
        std::ptr::write_unaligned(base.add(2) as *mut u16, ace_len as u16);
        std::ptr::write_unaligned(base.add(4) as *mut u32, mask);
        std::ptr::copy_nonoverlapping(sid.0 as *const u8, base.add(8), sid_len);
        let slice = std::slice::from_raw_parts(base, ace_len);
        Ok(slice.to_vec())
    }
}

/// An ACL whose kernel memory shape has been accepted by `IsValidAcl`.
/// The raw pointer is still borrowed memory: values must be used only while
/// the descriptor that owns the ACL remains alive.
pub(super) struct ValidatedAcl {
    pub(super) acl: *const ACL,
    pub(super) count: u16,
    pub(super) revision: u8,
    #[cfg(test)]
    pub(super) size: u16,
}

pub(super) fn validate_acl(acl: *const ACL) -> Result<ValidatedAcl, String> {
    if acl.is_null() {
        return Err("ACL is null".to_string());
    }
    // Safety: the caller keeps the descriptor that owns `acl` alive. Windows
    // validates the ACL header and ACE chain before any ACE is dereferenced.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if !unsafe { IsValidAcl(acl) }.as_bool() {
        return Err("ACL failed Windows structural validation".to_string());
    }
    // Safety: validation succeeded, so the ACL header itself is readable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (count, revision) = unsafe { ((*acl).AceCount, (*acl).AclRevision) };
    #[cfg(test)]
    let size = {
        // Safety: validation succeeded, so the ACL header itself is readable.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { (*acl).AclSize }
    };
    Ok(ValidatedAcl {
        acl,
        count,
        revision,
        #[cfg(test)]
        size,
    })
}

impl ValidatedAcl {
    pub(super) fn count(&self) -> u16 {
        self.count
    }

    fn revision(&self) -> u8 {
        self.revision
    }

    #[cfg(test)]
    pub(super) fn size(&self) -> u16 {
        self.size
    }

    pub(super) fn ace(&self, index: u16) -> Result<std::ptr::NonNull<c_void>, String> {
        if index >= self.count {
            return Err(format!("ACE index {index} is outside the ACL"));
        }
        let mut ace = std::ptr::null_mut();
        // Safety: `acl` passed structural validation and remains alive for
        // this call. The returned pointer is converted to NonNull here, so a
        // nullable out-value never reaches a dereference.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { GetAce(self.acl, u32::from(index), &mut ace) }
            .map_err(|e| format!("GetAce: {e}"))?;
        std::ptr::NonNull::new(ace).ok_or_else(|| "GetAce returned null".to_string())
    }
}

/// Whether `ace` is a simple access-allowed ACE naming `sid`. Other ACE
/// types are never treated as ours — callback/object-specific ACEs are
/// preserved verbatim rather than decoded approximately.
pub(super) fn ace_names_sid(ace: std::ptr::NonNull<c_void>, sid: PSID) -> bool {
    // Safety: `ace` is a non-null live ACE pointer returned for a validated
    // ACL; the simple ACCESS_ALLOWED layout is read only after the type byte
    // matches it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let ace = ace.as_ptr();
        let header = ace as *const ACE_HEADER;
        if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE {
            return false;
        }
        let allowed = ace as *const ACCESS_ALLOWED_ACE;
        let ace_sid = PSID(std::ptr::addr_of!((*allowed).SidStart) as *mut c_void);
        EqualSid(ace_sid, sid).is_ok()
    }
}

/// Copy `existing` while preserving ACE order, optionally dropping every
/// simple access-allowed ACE naming `remove_sid` and appending one raw
/// ACE. `SetEntriesInAclW` canonicalizes inherited ACEs to the tail, so
/// using it for grant+revoke cannot restore a non-canonical pre-existing
/// DACL byte-for-byte; this copy changes only the ACE set it owns.
pub(super) fn ordered_acl_copy(
    existing: *mut ACL,
    remove_sid: Option<PSID>,
    append_ace: Option<&[u8]>,
) -> Result<Vec<usize>, String> {
    ordered_acl_copy_impl(existing, remove_sid, None, append_ace)
}

/// `inherited_scope` restricts the removal filter to simple inherited copies
/// whose inheritance scope matches the replacement being written: propagation
/// rewrites supersede only earlier copies whose rights were folded into the
/// replacement. Explicit ACEs — even one naming this profile's SID — and
/// inherited ACEs with a narrower or different scope are preserved because
/// removing them would silently change where their rights apply.
pub(super) fn ordered_acl_copy_inherited_only(
    existing: *mut ACL,
    remove_sid: Option<PSID>,
    append_ace: Option<&[u8]>,
    is_dir: bool,
) -> Result<Vec<usize>, String> {
    ordered_acl_copy_impl(existing, remove_sid, Some(is_dir), append_ace)
}

const INHERITED_ACE_FLAG: u8 = 0x10;

pub(super) fn ace_has_required_inheritance(flags: u8, is_dir: bool) -> bool {
    let inherited = flags & INHERITED_ACE_FLAG != 0;
    let effective_on_object = flags & windows::Win32::Security::INHERIT_ONLY_ACE.0 as u8 == 0;
    let directory_inheritance = !is_dir
        || flags
            & (windows::Win32::Security::OBJECT_INHERIT_ACE
                | windows::Win32::Security::CONTAINER_INHERIT_ACE)
                .0 as u8
            == (windows::Win32::Security::OBJECT_INHERIT_ACE
                | windows::Win32::Security::CONTAINER_INHERIT_ACE)
                .0 as u8;
    let propagates_through_children =
        flags & windows::Win32::Security::NO_PROPAGATE_INHERIT_ACE.0 as u8 == 0;
    inherited && effective_on_object && directory_inheritance && propagates_through_children
}

fn file_mapped_access_mask(mask: u32) -> u32 {
    use windows::Win32::Storage::FileSystem::{
        FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    };
    const GENERIC_ALL: u32 = 0x1000_0000;
    if mask & GENERIC_ALL != 0 {
        return u32::MAX;
    }
    let mut mapped = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE);
    if mask & GENERIC_READ != 0 {
        mapped |= FILE_GENERIC_READ.0;
    }
    if mask & GENERIC_WRITE != 0 {
        mapped |= FILE_GENERIC_WRITE.0;
    }
    if mask & GENERIC_EXECUTE != 0 {
        mapped |= FILE_GENERIC_EXECUTE.0;
    }
    mapped
}

fn ordered_acl_copy_impl(
    existing: *mut ACL,
    remove_sid: Option<PSID>,
    inherited_scope: Option<bool>,
    append_ace: Option<&[u8]>,
) -> Result<Vec<usize>, String> {
    // Safety: `existing` is the object's stored DACL, kept alive by the
    // caller (or null for a NULL DACL); every ACE pointer is bounded by the ACL's
    // own AceCount/AceSize metadata before being copied.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let validated = if existing.is_null() {
            None
        } else {
            Some(validate_acl(existing)?)
        };
        let count = validated.as_ref().map_or(0, ValidatedAcl::count);
        let revision = validated
            .as_ref()
            .map_or(ACL_REVISION.0 as u8, ValidatedAcl::revision);
        // Size from the bytes the copy actually retains, not the stored
        // `AclSize`: the stored allocation can carry padding past
        // `AclBytesInUse`, and copying that forward would re-emit the
        // slack into the object's next stored DACL — each grant/revoke
        // generation on this path would re-inflate it. In a valid ACL every
        // `AceSize` is already a DWORD multiple (the ACE's own padding is
        // included in that size), so the exact copy size is the ACL header
        // plus each retained ACE and the appended ACE. Align each length
        // defensively rather than relying on a malformed input ACL's shape.
        let align_dword = |size: usize, what: &str| -> Result<usize, String> {
            size.checked_add(3)
                .map(|size| size & !3)
                .ok_or_else(|| format!("{what} size overflows DWORD alignment"))
        };
        let mut required = std::mem::size_of::<ACL>();
        for index in 0..count {
            let ace = validated
                .as_ref()
                .expect("a nonzero ACE count implies a validated ACL")
                .ace(index)?;
            if remove_sid.is_some_and(|sid| ace_names_sid(ace, sid))
                && inherited_scope.is_none_or(|is_dir| {
                    let flags = (*(ace.as_ptr() as *const ACE_HEADER)).AceFlags;
                    ace_has_required_inheritance(flags, is_dir)
                })
            {
                continue;
            }
            let size = (*(ace.as_ptr() as *const ACE_HEADER)).AceSize as usize;
            if size <= std::mem::size_of::<ACE_HEADER>() {
                return Err(format!("malformed ACE size {size}"));
            }
            required = required
                .checked_add(align_dword(size, "ACE")?)
                .ok_or_else(|| "ACL copy size overflow".to_string())?;
        }
        if let Some(raw) = append_ace {
            required = required
                .checked_add(align_dword(raw.len(), "appended ACE")?)
                .ok_or_else(|| "ACL copy size overflow".to_string())?;
        }
        if required > MAX_DWORD_ALIGNED_ACL_SIZE {
            return Err(format!(
                "ACL copy requires {required} bytes, exceeding the {}-byte ACL format limit",
                MAX_DWORD_ALIGNED_ACL_SIZE
            ));
        }
        let mut backing = vec![0usize; required.div_ceil(std::mem::size_of::<usize>())];
        let out = backing.as_mut_ptr() as *mut ACL;
        // The usize backing allocation may round the byte capacity up past
        // the representable ACL limit (0xfffc rounds to 0x10000 on x64).
        // InitializeAcl receives the exact DWORD-aligned required length;
        // the spare backing bytes simply stay outside the ACL.
        InitializeAcl(out, required as u32, ACE_REVISION(revision as u32))
            .map_err(|e| format!("InitializeAcl: {e}"))?;
        const INHERITED_ACE: u8 = 0x10;
        const ACCESS_DENIED_ACE_TYPE: u8 = 1;
        const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0x0A;
        // An inherited copy (a descendant's propagated ACE) belongs to the
        // inherited tail itself: it is always appended at the end rather than
        // inserted before the first inherited ACE.
        let append_is_inherited = append_ace
            .and_then(|raw| raw.get(1))
            .is_some_and(|flags| flags & INHERITED_ACE != 0);
        let first_inherited = (0..count).find(|&index| {
            validated
                .as_ref()
                .and_then(|acl| acl.ace(index).ok())
                .is_some_and(|ace| {
                    (*(ace.as_ptr() as *const ACE_HEADER)).AceFlags & INHERITED_ACE != 0
                })
        });
        let insertion_index = first_inherited.unwrap_or(count);
        let append_mapped_mask = append_ace.and_then(|raw| {
            raw.get(4..8)
                .map(|mask| file_mapped_access_mask(u32::from_le_bytes(mask.try_into().unwrap())))
        });
        let late_explicit_deny = (insertion_index..count).rfind(|&index| {
            validated
                .as_ref()
                .and_then(|acl| acl.ace(index).ok())
                .is_some_and(|ace| {
                    let header = ace.as_ptr() as *const ACE_HEADER;
                    if !matches!(
                        (*header).AceType,
                        ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE
                    ) || (*header).AceFlags & INHERITED_ACE != 0
                        || (*header).AceFlags & windows::Win32::Security::INHERIT_ONLY_ACE.0 as u8
                            != 0
                    {
                        return false;
                    }
                    let denied = ace.as_ptr() as *const windows::Win32::Security::ACCESS_DENIED_ACE;
                    let denied_mask = std::ptr::addr_of!((*denied).Mask).read_unaligned();
                    append_mapped_mask
                        .is_some_and(|mask| file_mapped_access_mask(denied_mask) & mask != 0)
                })
        });
        let mut appended = false;
        for index in 0..count {
            let ace = validated
                .as_ref()
                .expect("a nonzero ACE count implies a validated ACL")
                .ace(index)?;
            if remove_sid.is_some_and(|sid| ace_names_sid(ace, sid))
                && inherited_scope.is_none_or(|is_dir| {
                    let flags = (*(ace.as_ptr() as *const ACE_HEADER)).AceFlags;
                    ace_has_required_inheritance(flags, is_dir)
                })
            {
                continue;
            }
            let header = ace.as_ptr() as *const ACE_HEADER;
            if !appended
                && !append_is_inherited
                && late_explicit_deny.is_none()
                && (*header).AceFlags & INHERITED_ACE != 0
                && let Some(raw) = append_ace
            {
                AddAce(
                    out,
                    ACE_REVISION(revision as u32),
                    u32::MAX,
                    raw.as_ptr() as *const c_void,
                    raw.len() as u32,
                )
                .map_err(|e| format!("AddAce grant: {e}"))?;
                appended = true;
            }
            let size = (*header).AceSize;
            if size as usize <= std::mem::size_of::<ACE_HEADER>() {
                return Err(format!("malformed ACE size {size}"));
            }
            AddAce(
                out,
                ACE_REVISION(revision as u32),
                u32::MAX,
                ace.as_ptr() as *const c_void,
                size as u32,
            )
            .map_err(|e| format!("AddAce copy: {e}"))?;
            if !appended
                && !append_is_inherited
                && late_explicit_deny == Some(index)
                && let Some(raw) = append_ace
            {
                AddAce(
                    out,
                    ACE_REVISION(revision as u32),
                    u32::MAX,
                    raw.as_ptr() as *const c_void,
                    raw.len() as u32,
                )
                .map_err(|e| format!("AddAce grant: {e}"))?;
                appended = true;
            }
        }
        if !appended && let Some(raw) = append_ace {
            AddAce(
                out,
                ACE_REVISION(revision as u32),
                u32::MAX,
                raw.as_ptr() as *const c_void,
                raw.len() as u32,
            )
            .map_err(|e| format!("AddAce grant: {e}"))?;
        }
        Ok(backing)
    }
}
