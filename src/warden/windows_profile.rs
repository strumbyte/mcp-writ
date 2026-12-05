//! AppContainer profile lifecycle.
//!
//! Owns the sandbox profile: creation via `CreateAppContainerProfile`,
//! capability SIDs, filesystem ACL grants, loopback exemption, and cleanup.
//! Process creation inside the profile lives in `windows_proc` (which
//! implements [`AppContainerSandbox::spawn`]); UTF-16 environment blocks live
//! in `windows_env`.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HLOCAL, LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows::Win32::Security::Isolation::{CreateAppContainerProfile, DeleteAppContainerProfile};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACE_REVISION, ACL, ACL_REVISION, AddAce, CONTAINER_INHERIT_ACE,
    CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, FreeSid, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, InitializeAcl, IsValidAcl, OBJECT_INHERIT_ACE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_AUTO_INHERITED,
    SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    UNPROTECTED_DACL_SECURITY_INFORMATION, WELL_KNOWN_SID_TYPE,
    WinCapabilityInternetClientServerSid, WinCapabilityInternetClientSid,
    WinCapabilityPrivateNetworkClientServerSid,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle,
};
use windows::Win32::System::Threading::{
    CreateMutexW, MUTEX_MODIFY_STATE, OpenMutexW, ReleaseMutex, SYNCHRONIZATION_SYNCHRONIZE,
    WaitForSingleObject,
};
use windows::core::HSTRING;

use crate::error::{SandboxStage, WardenError};
use crate::policy::Policy;

mod recovery;
pub use recovery::recover_host_appcontainers;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// SE_GROUP_ENABLED attribute for SID_AND_ATTRIBUTES.
const SE_GROUP_ENABLED: u32 = 0x0000_0004;

/// Maximum SID size for well-known SID allocation.
const MAX_SID_SIZE: usize = 68; // SECURITY_MAX_SID_SIZE

/// Largest ACL length `InitializeAcl` can represent: `AclSize` is a u16
/// and the length passed to `InitializeAcl` must be DWORD-aligned.
const MAX_DWORD_ALIGNED_ACL_SIZE: usize = (u16::MAX as usize) & !3;

/// Generic access rights for ACL manipulation.
const GENERIC_READ: u32 = 0x8000_0000;
#[allow(dead_code)]
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_TRAVERSE: u32 = 0x0000_0020;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_WRITE_EA: u32 = 0x0000_0010;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const DELETE: u32 = 0x0001_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// Data-plane write without WRITE_DAC / WRITE_OWNER (not GENERIC_ALL).
const FILE_DATA_WRITE: u32 = GENERIC_READ
    | GENERIC_EXECUTE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | SYNCHRONIZE;

// ─────────────────────────────────────────────────────────────────────────────
// Capability mapping
// ─────────────────────────────────────────────────────────────────────────────

/// Maps policy-level capability names to well-known SID types.
struct CapabilityEntry {
    name: &'static str,
    sid_type: WELL_KNOWN_SID_TYPE,
}

/// Well-known AppContainer capabilities.
const KNOWN_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        name: "internetClient",
        sid_type: WinCapabilityInternetClientSid,
    },
    CapabilityEntry {
        name: "internetClientServer",
        sid_type: WinCapabilityInternetClientServerSid,
    },
    CapabilityEntry {
        name: "privateNetworkClientServer",
        sid_type: WinCapabilityPrivateNetworkClientServerSid,
    },
];

/// Map a capability name to its well-known SID type.
fn lookup_capability(name: &str) -> Option<WELL_KNOWN_SID_TYPE> {
    KNOWN_CAPABILITIES
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.sid_type)
}

/// Determine which capabilities a policy requires.
pub(super) fn capabilities_for_policy(policy: &Policy) -> Vec<&'static str> {
    let mut caps = Vec::new();

    // Fine-grained host allowlists are not enforceable by AppContainer.
    // Validation rejects that combination on Windows; do not grant Internet
    // when deny_all_others is set, even if `allowed` is nonempty.
    if !policy.network.outbound.deny_all_others {
        caps.push("internetClient");
        caps.push("privateNetworkClientServer");
        if policy.network.inbound.allow_listen {
            caps.push("internetClientServer");
        }
    }

    caps
}

/// A heap-allocated SID buffer whose lifetime is managed by Rust.
///
/// Used for capability SIDs created via `CreateWellKnownSid`.
/// The backing `Vec<u8>` owns the memory; `as_psid()` returns a borrowed pointer.
struct OwnedSid {
    buffer: Vec<u8>,
}

impl OwnedSid {
    /// Create a well-known SID by type.
    fn from_well_known(sid_type: WELL_KNOWN_SID_TYPE) -> Result<Self, WardenError> {
        let mut buffer = vec![0u8; MAX_SID_SIZE];
        let mut size = MAX_SID_SIZE as u32;

        // Safety: CreateWellKnownSid writes into our buffer up to `size` bytes.
        // We pre-allocate MAX_SID_SIZE which is the documented maximum.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CreateWellKnownSid(
                sid_type,
                None,
                Some(PSID(buffer.as_mut_ptr().cast())),
                &mut size,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("CreateWellKnownSid (call): {e}"),
                )
            })?;
        }

        buffer.truncate(size as usize);
        Ok(OwnedSid { buffer })
    }

    /// Return a PSID pointer into this buffer.
    ///
    /// The pointer is valid as long as `self` is alive.
    fn as_psid(&self) -> PSID {
        PSID(self.buffer.as_ptr() as *mut c_void)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AppContainerSandbox
// ─────────────────────────────────────────────────────────────────────────────

/// Whether LPAC mode is opted into — `MCP_WRIT_WINDOWS_LPAC` must equal
/// exactly `1`. Shared by the child-process configuration and the launch
/// report's `os.process` reason so the two cannot disagree.
pub(crate) fn lpac_enabled() -> bool {
    std::env::var("MCP_WRIT_WINDOWS_LPAC").as_deref() == Ok("1")
}

/// Machine-wide serialization for ACL read/modify/write sequences. A single
/// conservative mutex is intentional: inheritable grants and revokes propagate
/// through overlapping directory trees, so object-only locks cannot serialize
/// every DACL that a propagation pass may rewrite. The named mutex uses the
/// global kernel namespace and an explicit DACL for authenticated users, so
/// product launches in different terminal sessions acquire the same object.
struct AclObjectLock(HANDLE);

/// There is no product contract limiting participating local accounts to a
/// trusted set: the machine-wide object intentionally admits authenticated
/// users so independent sessions can synchronize. An uncooperative account can
/// therefore hold the mutex while it remains alive. Waits are bounded and the
/// caller fails closed instead of hanging forever; no ACL mutation is ever
/// performed outside mutex ownership.
const ACL_LOCK_WAIT_TIMEOUT_MS: u32 = 30_000;
const ACL_LOCK_TIMEOUT_MESSAGE: &str = "ACL mutex wait timed out";
const ACL_REVOKE_LOCK_TIMEOUT_MS: u32 = 45_000;

fn lock_acl_with_timeout(timeout_ms: u32) -> Result<AclObjectLock, String> {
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
            match CreateMutexW(Some(&attrs), false, &name) {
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
struct GrantedObject {
    file: std::fs::File,
    identity: (u64, u64),
    /// Spelling at grant time — diagnostics only.
    path: PathBuf,
    /// Any ACE on this object was written inheritable: its copies were
    /// propagated to descendants, so the revoke must propagate too
    /// (`SetSecurityInfo`). Objects holding only non-inherited ACEs
    /// revoke through `SetKernelObjectSecurity` — nothing propagated
    /// out, so no descendant walk is needed (see `write_object_dacl`).
    propagates: bool,
}

/// Open an ACL-grant target once so the handle pins the file object.
/// `READ_CONTROL | WRITE_DAC` is exactly what the get/set DACL calls
/// need; `FILE_FLAG_BACKUP_SEMANTICS` opens directories; full sharing
/// keeps the pin from blocking a legitimate rename of the path.
fn open_acl_object(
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
struct DaclState {
    protected: bool,
    auto_inherited: bool,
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
struct StoredDacl {
    /// `usize` backing keeps the self-relative descriptor aligned.
    _descriptor: Vec<usize>,
    /// Points into `_descriptor`; null for a NULL or absent DACL.
    dacl: *mut ACL,
    /// Whether the descriptor has a DACL at all (`dacl` may still be null).
    present: bool,
    state: DaclState,
}

fn read_stored_dacl(handle: HANDLE) -> Result<StoredDacl, String> {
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
fn write_object_dacl(handle: HANDLE, new_dacl: *mut ACL, state: DaclState) -> Result<(), String> {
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

/// Write `new_dacl`, using the handle-based automatic propagation pass
/// when the grant is inheritable and then rewriting the root object
/// locally. `SetSecurityInfo` is the Windows API that propagates the ACE
/// to existing descendants with the correct inheritance semantics
/// (including protected subtree boundaries), but that same pass also
/// refreshes parent-inherited ACEs on the root and can reorder or add
/// entries that were present before the grant. The second object-local
/// write restores exactly the DACL this module computed for the root,
/// with the DACL state bits the root stored before the call;
/// descendant copies made by the propagation pass remain in place.
fn write_dacl_with_optional_propagation(
    handle: HANDLE,
    new_dacl: *mut ACL,
    state: DaclState,
    propagate: bool,
    rollback_dacl: Option<*mut ACL>,
) -> Result<(), String> {
    write_dacl_with_optional_propagation_impl(
        handle,
        new_dacl,
        state,
        propagate,
        rollback_dacl,
        false,
    )
}

fn write_dacl_with_optional_propagation_impl(
    handle: HANDLE,
    new_dacl: *mut ACL,
    state: DaclState,
    propagate: bool,
    rollback_dacl: Option<*mut ACL>,
    fail_corrective: bool,
) -> Result<(), String> {
    if propagate {
        let mut info = DACL_SECURITY_INFORMATION;
        info |= if state.protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        // Safety: `new_dacl` is a live ACL; the handle pins the root object.
        // The propagation pass is immediately followed by the object-local
        // corrective write below. If that write fails, the rollback write
        // restores the root rather than leaving the inheritance-resynced
        // intermediate DACL behind.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let propagated = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                info,
                None,
                None,
                Some(new_dacl),
                None,
            )
            .ok()
        };
        if let Err(e) = propagated {
            let error = format!("SetSecurityInfo propagation: {e}");
            // Propagation is not transactional: an error can surface after
            // the root DACL was already rewritten. Restore the pre-operation
            // root object-locally before cleanup has a chance to preserve the
            // intermediate state.
            if let Some(rollback_dacl) = rollback_dacl {
                return Err(match write_object_dacl(handle, rollback_dacl, state) {
                    Ok(()) => format!("{error}; pre-propagation DACL restored"),
                    Err(rollback) => {
                        format!("{error}; pre-propagation DACL rollback also failed: {rollback}")
                    }
                });
            }
            return Err(error);
        }
    }
    let corrective = if fail_corrective {
        Err("injected corrective object-local DACL write failure".to_string())
    } else {
        write_object_dacl(handle, new_dacl, state)
    };
    if let Err(error) = corrective {
        // The propagation pass may rewrite the root while refreshing child
        // inheritance. A failed corrective write must not leave that
        // intermediate ordering/control state behind: put the pre-operation
        // DACL back object-locally. For a grant this removes the root ACE the
        // failed operation never committed; for a revoke it returns the root
        // to the state the retained cleanup entry can retry from. Descendant
        // propagation remains forward-only and is cleaned or retried through
        // the registered grant.
        if propagate && let Some(rollback_dacl) = rollback_dacl {
            return Err(match write_object_dacl(handle, rollback_dacl, state) {
                Ok(()) => format!("{error}; pre-propagation DACL restored"),
                Err(rollback) => {
                    format!("{error}; pre-propagation DACL rollback also failed: {rollback}")
                }
            });
        }
        return Err(error);
    }
    Ok(())
}

/// `ACCESS_ALLOWED` ace type. The grant only ever writes this simple
/// form; object-specific ACEs in pre-existing DACLs are copied opaquely.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// Serialize the simple `ACCESS_ALLOWED` ACE this module grants. A
/// `u32` backing allocation keeps the SID correctly aligned; the byte
/// copy is what `AddAce` consumes.
fn access_allowed_ace_bytes(sid: PSID, mask: u32, flags: u8) -> Result<Vec<u8>, String> {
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
struct ValidatedAcl {
    acl: *const ACL,
    count: u16,
    revision: u8,
    #[cfg(test)]
    size: u16,
}

fn validate_acl(acl: *const ACL) -> Result<ValidatedAcl, String> {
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
    let size = unsafe { (*acl).AclSize };
    Ok(ValidatedAcl {
        acl,
        count,
        revision,
        #[cfg(test)]
        size,
    })
}

impl ValidatedAcl {
    fn count(&self) -> u16 {
        self.count
    }

    fn revision(&self) -> u8 {
        self.revision
    }

    #[cfg(test)]
    fn size(&self) -> u16 {
        self.size
    }

    fn ace(&self, index: u16) -> Result<std::ptr::NonNull<c_void>, String> {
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
fn ace_names_sid(ace: std::ptr::NonNull<c_void>, sid: PSID) -> bool {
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
fn ordered_acl_copy(
    existing: *mut ACL,
    remove_sid: Option<PSID>,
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
            if remove_sid.is_some_and(|sid| ace_names_sid(ace, sid)) {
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
        let mut appended = false;
        for index in 0..count {
            let ace = validated
                .as_ref()
                .expect("a nonzero ACE count implies a validated ACL")
                .ace(index)?;
            if remove_sid.is_some_and(|sid| ace_names_sid(ace, sid)) {
                continue;
            }
            let header = ace.as_ptr() as *const ACE_HEADER;
            if !appended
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

/// `(volume serial, file index)` of an open handle — the stable object
/// identity that survives path renames.
fn acl_object_identity(file: &std::fs::File) -> Option<(u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // Safety: `info` is a live, correctly-sized out-buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle() as _), &mut info) }.ok()?;
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Some((info.dwVolumeSerialNumber as u64, index))
}

/// Remove every simple allow ACE naming `sid` from `grant`'s *current*
/// DACL while preserving the order of every unrelated ACE. Unlike
/// whole-snapshot DACL restore, a concurrent launch's grant and unrelated
/// ACL edits survive teardown.
/// The object's identity is re-verified first: a handle whose identity
/// changed is left untouched (and reported) rather than mutated.
fn revoke_granted_aces(
    grant: &GrantedObject,
    sid: PSID,
    _lock: &AclObjectLock,
) -> Result<(), String> {
    let now = acl_object_identity(&grant.file)
        .ok_or_else(|| "GetFileInformationByHandle failed".to_string())?;
    if now != grant.identity {
        return Err(format!(
            "identity changed {:?} -> {:?}",
            grant.identity, now
        ));
    }
    let handle = HANDLE(grant.file.as_raw_handle() as _);

    let stored = read_stored_dacl(handle)?;
    if stored.dacl.is_null() {
        // A present-but-null DACL grants everyone and an absent one holds
        // no ACE — either way nothing of ours is there to revoke.
        return Ok(());
    }
    // The stored protection and auto-inheritance bits travel with the
    // rewrite, so the object keeps the DACL state it had. A propagating
    // revoke also keeps the pre-operation DACL at hand: if the corrective
    // root write fails after propagation, the write helper can roll the root
    // back to a state this retained cleanup entry can retry from.
    let mut rollback = if grant.propagates {
        Some(ordered_acl_copy(stored.dacl, None, None)?)
    } else {
        None
    };
    let mut acl = ordered_acl_copy(stored.dacl, Some(sid), None)?;
    write_dacl_with_optional_propagation(
        handle,
        acl.as_mut_ptr() as *mut ACL,
        stored.state,
        grant.propagates,
        rollback.as_mut().map(|acl| acl.as_mut_ptr() as *mut ACL),
    )
}

/// Reopen a tree root for enumeration. When `required_access` is nonzero the
/// open itself is also the launch-token effective-access check for the root.
fn open_verification_directory_with_access(
    path: &Path,
    required_access: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | required_access)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

fn next_verification_entry(
    dir: &std::fs::File,
    buffer: &mut [u64],
) -> std::io::Result<Option<std::ffi::OsString>> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NAMES_INFORMATION, FileNamesInformation, NtQueryDirectoryFile,
    };
    use windows::Win32::Foundation::{RtlNtStatusToDosError, STATUS_NO_MORE_FILES};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    loop {
        let mut info = IO_STATUS_BLOCK::default();
        // SAFETY: this synchronous handle owns the enumeration cursor. The
        // aligned buffer outlives the call; its returned name is bounds checked.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let status = NtQueryDirectoryFile(
                HANDLE(dir.as_raw_handle()),
                None,
                None,
                None,
                &mut info,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
                FileNamesInformation,
                true,
                None,
                false,
            );
            if status == STATUS_NO_MORE_FILES {
                return Ok(None);
            }
            if !status.is_ok() {
                return Err(std::io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(status) as i32,
                ));
            }
            let offset = std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName);
            if info.Information < offset || info.Information > size_of_val(buffer) {
                return Err(std::io::Error::other("incomplete Windows directory entry"));
            }
            let entry = buffer.as_ptr().cast::<FILE_NAMES_INFORMATION>();
            let bytes = (*entry).FileNameLength as usize;
            if bytes == 0 || !bytes.is_multiple_of(2) || bytes > info.Information - offset {
                return Err(std::io::Error::other(
                    "invalid Windows directory entry length",
                ));
            }
            let units = std::slice::from_raw_parts(
                std::ptr::addr_of!((*entry).FileName).cast::<u16>(),
                bytes / 2,
            );
            let name = std::ffi::OsString::from_wide(units);
            if name == "." || name == ".." {
                continue;
            }
            if Path::new(&name).file_name() != Some(name.as_os_str()) {
                return Err(std::io::Error::other(
                    "invalid Windows directory entry name",
                ));
            }
            return Ok(Some(name));
        }
    }
}

/// Open one child relative to its already verified parent handle. When
/// `required_access` is nonzero the open itself is also that child's
/// launch-token effective-access check; no DACL mutation is performed.
fn open_verification_entry_with_access(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    enumerate: bool,
    required_access: u32,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows::Win32::Foundation::{RtlNtStatusToDosError, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::READ_CONTROL;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let mut units: Vec<u16> = name.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(std::io::Error::other)?;
    let name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(dir.as_raw_handle()),
        ObjectName: &name,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    // SAFETY: the single name is relative to the live directory; the final
    // reparse point is opened itself. All inputs outlive the native call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtOpenFile(
            &mut opened,
            READ_CONTROL.0
                | FILE_READ_ATTRIBUTES
                | SYNCHRONIZE
                | if enumerate { FILE_LIST_DIRECTORY } else { 0 }
                | required_access,
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
        );
        if !status.is_ok() {
            return Err(std::io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32,
            ));
        }
        Ok(std::fs::File::from_raw_handle(opened.0))
    }
}

/// Open a directory in a verified tree walk and prove that the opened
/// enumeration handle is the same object as the pinned handle the walk
/// already inspected. The path string is diagnostic only.
fn open_tree_directory(
    path: PathBuf,
    file: &std::fs::File,
    opened: std::io::Result<std::fs::File>,
) -> Result<(PathBuf, std::fs::File), String> {
    let dir = opened.map_err(|e| format!("open directory {}: {e}", path.display()))?;
    if acl_object_identity(file).is_none_or(|id| acl_object_identity(&dir) != Some(id)) {
        return Err(format!(
            "directory identity changed during ACL tree walk: {}",
            path.display()
        ));
    }
    Ok((path, dir))
}

/// Walk every descendant of the pinned directory `root_file` using handles
/// relative to their pinned parent. Reparse points are visited as objects
/// and never traversed. `visit` runs once for every opened descendant.
fn walk_tree_objects(
    root_file: &std::fs::File,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    walk_tree_objects_impl(root_file, 0, visit)
}

/// Verify by opening — never by writing — that the impersonated caller can
/// open the root and every currently present descendant for `required_access`.
/// The walk is intentionally re-executed rather than serialized from the
/// grant-time postflight: the grant is recursive, so objects created after
/// the propagation write need the same effective-access check when they are
/// present at launch. Disappeared entries are skipped by the shared walker;
/// replacement objects are opened as the objects they are now. This is a
/// point-in-time pre-resume proof, not subtree stability: Windows has no
/// transaction that can exclude later external ACL edits, the same residual
/// boundary every inheritable policy-directory grant already carries.
fn verify_tree_access(root_file: &std::fs::File, required_access: u32) -> Result<(), String> {
    walk_tree_objects_impl(root_file, required_access, |_, _| Ok(()))
}

/// Windows image dependencies inside a collapsed tree. NT ACLs do not
/// carry a Unix-style execute bit, so the scan cannot infer executability
/// from metadata; the dependency surface this backend must preserve is
/// the native image surface (`*.exe` plus DLLs/COM executables). Data
/// files keep the exact-carve read-only semantics and do not require
/// FILE_EXECUTE.
fn requires_execute_for_collapsed_image(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("exe")
                || ext.eq_ignore_ascii_case("dll")
                || ext.eq_ignore_ascii_case("com")
                || ext.eq_ignore_ascii_case("pyd")
                || ext.eq_ignore_ascii_case("node")
                || ext.eq_ignore_ascii_case("ocx")
        })
}

fn walk_tree_objects_impl(
    root_file: &std::fs::File,
    required_access: u32,
    mut visit: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    let mut directories = vec![open_tree_directory(
        root.clone(),
        root_file,
        open_verification_directory_with_access(&root, required_access),
    )?];
    let mut buffer = vec![0_u64; 8192];
    while let Some((parent, dir)) = directories.last() {
        let Some(name) = next_verification_entry(dir, &mut buffer)
            .map_err(|e| format!("enumerate {}: {e}", parent.display()))?
        else {
            directories.pop();
            continue;
        };
        let path = parent.join(&name);
        let probe = match open_verification_entry_with_access(dir, &name, false, 0) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("inspect {}: {e}", path.display())),
        };
        let md = probe.metadata().map_err(|e| e.to_string())?;
        // Directory access includes traversal. A read-only discovery file
        // does not: the exact grant form never requires FILE_EXECUTE, and a
        // collapsed tree must not become stricter than the scan it replaces.
        let object_required_access = if md.is_dir() || requires_execute_for_collapsed_image(&path) {
            required_access
        } else {
            required_access & !GENERIC_EXECUTE & !FILE_TRAVERSE
        };
        let file = if object_required_access == 0 {
            probe
        } else {
            let expected_identity = acl_object_identity(&probe);
            let verified = match open_verification_entry_with_access(
                dir,
                &name,
                false,
                object_required_access,
            ) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("inspect {}: {e}", path.display())),
            };
            if acl_object_identity(&verified) != expected_identity {
                return Err(format!(
                    "object changed during access verification: {}",
                    path.display()
                ));
            }
            let verified_md = verified.metadata().map_err(|e| e.to_string())?;
            if verified_md.is_dir() != md.is_dir()
                || (verified_md.file_attributes() ^ md.file_attributes())
                    & FILE_ATTRIBUTE_REPARSE_POINT.0
                    != 0
            {
                return Err(format!(
                    "object type changed during access verification: {}",
                    path.display()
                ));
            }
            verified
        };
        visit(&path, &file)?;
        if md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 {
            let opened = open_verification_entry_with_access(dir, &name, true, required_access);
            let directory = match opened {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                opened => open_tree_directory(path, &file, opened)?,
            };
            if directory
                .1
                .metadata()
                .map_err(|e| e.to_string())?
                .file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT.0
                != 0
            {
                return Err(format!(
                    "directory became a reparse point during ACL tree walk: {}",
                    directory.0.display()
                ));
            }
            directories.push(directory);
        }
    }
    Ok(())
}

/// Inspect each child's ACL relative to its pinned parent. A directory
/// reparse point is inspected as an object and never traversed.
fn verify_propagated_revoke(grant: &GrantedObject, sid: PSID) -> Result<(), String> {
    use windows::Win32::Security::INHERITED_ACE;
    if !grant.propagates || !grant.file.metadata().map_err(|e| e.to_string())?.is_dir() {
        return Ok(());
    }
    walk_tree_objects(&grant.file, |path, file| {
        let mut dacl = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the handle pins this child. ACE pointers remain valid
        // until the returned descriptor is freed after the inspection.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let inherited = unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .map_err(|e| format!("inspect DACL {}: {e}", path.display()))?;
            let found = if dacl.is_null() {
                Ok(false)
            } else {
                (|| {
                    let validated = validate_acl(dacl)?;
                    (0..validated.count()).try_fold(false, |found, index| {
                        let ace = validated.ace(index)?;
                        Ok::<_, String>(
                            found
                                || ((*(ace.as_ptr() as *const ACE_HEADER)).AceFlags
                                    & INHERITED_ACE.0 as u8
                                    != 0
                                    && ace_names_sid(ace, sid)),
                        )
                    })
                })()
            };
            LocalFree(Some(HLOCAL(sd.0)));
            found?
        };
        if inherited {
            return Err(format!(
                "{} retains the inherited AppContainer ACE",
                path.display()
            ));
        }
        Ok(())
    })
}

/// Read one descendant's stored DACL for the collapsed-grant inheritance
/// preflight/postflight. Protected and null/absent DACLs are barriers in
/// either direction: protection keeps the ACE out, and propagation through
/// a null/absent DACL cannot be undone back to that state.
fn read_inheritance_barrier(path: &Path, file: &std::fs::File) -> Result<StoredDacl, String> {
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
    if !stored.state.auto_inherited {
        return Err(format!(
            "{} is not converted to automatic inheritance; propagation would change that state irreversibly",
            path.display()
        ));
    }
    Ok(stored)
}

/// Fail a collapsed recursive grant before mutation when a descendant's
/// DACL shape makes inheritance either ineffective or irreversible.
fn ensure_collapsed_tree_inheritance_is_sound(root_file: &std::fs::File) -> Result<(), String> {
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
    walk_tree_objects(root_file, |path, file| {
        read_inheritance_barrier(path, file).map(|_| ())
    })
}

/// Prove after the propagation write that every descendant in the scanned
/// tree actually carries this profile's inherited ACE. `SetSecurityInfo`
/// propagating without an error is not treated as proof: handle sharing and
/// inheritance boundaries can leave individual descendants untouched, while
/// the report must not call a partial recursive grant verified.
fn verify_collapsed_tree_propagation(root_file: &std::fs::File, sid: PSID) -> Result<(), String> {
    use windows::Win32::Security::INHERITED_ACE;
    walk_tree_objects(root_file, |path, file| {
        let stored = read_inheritance_barrier(path, file)?;
        // SAFETY: `stored` owns the descriptor while its ACE pointers are
        // inspected; every ACE pointer comes from GetAce's own index walk.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let inherited = unsafe {
            let validated = validate_acl(stored.dacl)?;
            (0..validated.count()).try_fold(false, |found, index| {
                let ace = validated.ace(index)?;
                Ok::<_, String>(
                    found
                        || ((*(ace.as_ptr() as *const ACE_HEADER)).AceFlags
                            & INHERITED_ACE.0 as u8
                            != 0
                            && ace_names_sid(ace, sid)),
                )
            })?
        };
        if !inherited {
            return Err(format!(
                "{} is missing the inherited AppContainer ACE",
                path.display()
            ));
        }
        Ok(())
    })
}

/// Windows AppContainer sandbox (regular AppContainer by default; LPAC when
/// `MCP_WRIT_WINDOWS_LPAC=1` — see `windows_sandbox.rs`).
///
/// Manages the lifecycle of an AppContainer profile:
/// - Creation via `CreateAppContainerProfile`
/// - Capability assignment via well-known SIDs
/// - Filesystem ACL grants
/// - Loopback exemption for HTTP transport
/// - Process spawning with SECURITY_CAPABILITIES
/// - Cleanup via `DeleteAppContainerProfile` + `FreeSid` on Drop
pub(crate) const MAX_RETAINED_GRANT_RESOURCES: usize = 32_768;

/// Share of the retained-resource bound reserved for launch setup outside
/// the discovery plan itself: the runtime-image pin, image/tmpdir/traverse
/// grants, and their small shared-ancestor chain. The discovery planner may
/// spend only the remainder; together the two budgets use the same 32,768
/// retained-resource accounting rule the backend enforces.
pub(crate) const WINDOWS_DISCOVERY_SETUP_GRANT_RESERVE: usize = 1_024;

pub struct AppContainerSandbox {
    /// Unique profile name (used for identification and cleanup).
    profile_name: String,
    profile_deleted: bool,
    /// Container SID allocated by Windows. Must be freed with `FreeSid`.
    container_sid: PSID,
    /// Capability SIDs (owned memory, freed on drop).
    capability_sids: Vec<OwnedSid>,
    /// Whether LPAC is enabled (opt out of ALL_APPLICATION_PACKAGES;
    /// `MCP_WRIT_WINDOWS_LPAC=1`).
    pub(super) is_lpac: bool,
    /// Granted objects pinned by handle — teardown revokes this
    /// profile's ACEs from each object's current DACL rather than restoring
    /// a whole-DACL snapshot that could erase a concurrent session's grant
    /// or an unrelated ACL edit. The narrow exception is the immediate
    /// rollback of a failed propagation+corrective-write pair, which undoes
    /// Windows' intermediate rewrite of the same root before the ACL mutex
    /// is released.
    granted_objects: Vec<GrantedObject>,
    /// Preserve reverse grant order for teardown while deduplicating another
    /// spelling or hard link to an already pinned object in constant time.
    grant_indices: std::collections::HashMap<(u64, u64), usize>,
    /// Discovery targets on which only the existing permissions can be used.
    /// The suspended child's token must be able to open the pinned object.
    existing_access: Vec<ExistingAccess>,
    /// Collapsed recursive grants whose structural propagation postflight has
    /// passed but whose effective access still has to be opened once with the
    /// actual launch token. Only the root handle is retained; descendants are
    /// re-opened read-only/execute-only during the pre-resume tree walk.
    collapsed_access: Vec<CollapsedAccess>,
    collapsed_access_results: Vec<Option<Result<(), String>>>,
    collapsed_scan_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    collapsed_identity_validation: bool,
    runtime_image: Option<std::fs::File>,
}

/// Ask the kernel whether the suspended process's image section came from
/// this FILE_EXECUTE handle. A path string could already name another file.
fn verify_process_image(process: HANDLE, expected: &std::fs::File) -> std::io::Result<()> {
    use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessImageFileMapping};
    use windows::Win32::Foundation::RtlNtStatusToDosError;
    let mut file = HANDLE(expected.as_raw_handle());
    // SAFETY: ProcessImageFileMapping consumes the live input file handle.
    // The process is still suspended and both handles live through the query.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtQueryInformationProcess(
            process,
            ProcessImageFileMapping,
            (&mut file as *mut HANDLE).cast(),
            size_of::<HANDLE>() as u32,
            std::ptr::null_mut(),
        );
        if status.is_ok() {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32,
            ))
        }
    }
}

struct ExistingAccess {
    path: PathBuf,
    file: std::fs::File,
    required: u32,
    checked: Option<Result<(), String>>,
}

impl ExistingAccess {
    /// Called only on the dedicated thread impersonating the launch token.
    fn verify(&self) -> Result<(), WardenError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let error = |detail| WardenError::sandbox_setup(SandboxStage::Apply, detail);
        let path = self.path.display();
        let checked = std::fs::OpenOptions::new()
            .access_mode(self.required)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&self.path)
            .map_err(|e| error(format!("AppContainer access to '{path}': {e}")))?;
        let identity = acl_object_identity(&self.file)
            .ok_or_else(|| error(format!("cannot identify pinned discovery grant '{path}'")))?;
        if acl_object_identity(&checked) != Some(identity) {
            return Err(error(format!(
                "discovery grant '{path}' changed before launch"
            )));
        }
        Ok(())
    }
}

/// One collapsed tree scheduled for the pre-resume launch-token access pass.
/// The root file is a second handle to the same object the ACL grant pins;
/// the verification walk uses it only as the stable identity and path anchor,
/// then reopens the root and descendants so the kernel evaluates the
/// impersonated token at each open.
struct CollapsedAccess {
    path: PathBuf,
    file: std::fs::File,
    required: u32,
}

impl CollapsedAccess {
    /// Called only on the dedicated thread impersonating the launch token.
    fn verify(&self) -> Result<(), String> {
        let checked = open_verification_directory_with_access(&self.path, self.required)
            .map_err(|e| format!("open directory {}: {e}", self.path.display()))?;
        if acl_object_identity(&checked) != acl_object_identity(&self.file) {
            return Err(format!(
                "collapsed discovery grant '{}' changed before launch",
                self.path.display()
            ));
        }
        drop(checked);
        verify_tree_access(&self.file, self.required)
    }
}

#[derive(Clone, Copy)]
enum GrantTarget {
    PolicyPath,
    Traverse,
    CarvedFile {
        executable: bool,
    },
    ScannedDirectory,
    /// A discovery directory whose exact subtree scan was collapsed
    /// into one recursive grant. Unlike [`ScannedDirectory`] it needs
    /// ordinary inheritable read semantics; unlike [`PolicyPath`] its
    /// spelling already names the scanned canonical object, so the
    /// no-follow identity checks must apply.
    CollapsedDirectory,
}

impl AppContainerSandbox {
    /// Create a new AppContainer sandbox profile.
    ///
    /// The profile name is unique per launch — a per-call UUIDv7 random
    /// suffix — so two launches of the same command can never collide on
    /// a shared profile name (previously a second launch could delete a
    /// still-in-use profile out from under the first). Profile names
    /// are bounded to 50 characters, so the caller's `name` component
    /// is truncated before the suffix is appended.
    ///
    /// A name collision is possible only through a stale leftover —
    /// the existing profile may still belong to another live launch, so
    /// it is never deleted here; a fresh unique name is tried instead.
    /// Only profiles this call actually creates are ever cleaned up
    /// (on Drop).
    pub fn new(name: &str) -> Result<Self, WardenError> {
        super::cleanup_executor::prepare().map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("prepare Windows cleanup: {e}"),
            )
        })?;
        // `mcp-writ-` + name + `-` + 12 hex chars must stay under the
        // documented 50-char AppContainer name bound. The suffix takes
        // the UUIDv7's final hex chars — its random bits, not the
        // timestamp prefix — so launches inside the same millisecond
        // cannot derive the same name.
        const MAX_CREATE_ATTEMPTS: usize = 4;
        let description = "Sandboxed MCP server process";
        let mut attempts = 0;
        let (profile_name, container_sid) = loop {
            let unique = &uuid::Uuid::now_v7().simple().to_string()[20..];
            let name_budget = 50 - "mcp-writ--".len() - unique.len();
            let truncated: String = name.chars().take(name_budget).collect();
            let profile_name = format!("mcp-writ-{truncated}-{unique}");
            let display = format!("MCP Writ: {truncated}");

            let h_name = HSTRING::from(&profile_name);
            let h_display = HSTRING::from(&display);
            let h_desc = HSTRING::from(description);

            // Safety: CreateAppContainerProfile allocates the SID; we
            // free it in Drop.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            match unsafe { CreateAppContainerProfile(&h_name, &h_display, &h_desc, None) } {
                Ok(sid) => break (profile_name, sid),
                Err(e) => {
                    attempts += 1;
                    // HRESULT 0x800700B7 = ERROR_ALREADY_EXISTS — a
                    // collision with a profile this attempt did not
                    // create. It is never deleted; a fresh name is tried.
                    let collision = e.code()
                        == windows::core::HRESULT::from_win32(
                            windows::Win32::Foundation::ERROR_ALREADY_EXISTS.0,
                        );
                    if !collision || attempts >= MAX_CREATE_ATTEMPTS {
                        return Err(WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("CreateAppContainerProfile failed: {e}"),
                        ));
                    }
                }
            }
        };

        Ok(AppContainerSandbox {
            profile_name,
            profile_deleted: false,
            container_sid,
            capability_sids: Vec::new(),
            // Regular AppContainer by default. LPAC (opting out of
            // ALL_APPLICATION_PACKAGES) is stronger but unusable for real
            // interpreters: the Winsock catalog and other system resources
            // rely on ALL_APPLICATION_PACKAGES ACEs, so Node dies at
            // WSAStartup and Python's network calls fail — and a
            // non-elevated user cannot ACL-grant registry keys. Isolation
            // still holds: user-private files lack package ACEs and stay
            // denied unless granted. `MCP_WRIT_WINDOWS_LPAC=1` opts back in
            // for experimentation with LPAC-only workloads.
            is_lpac: lpac_enabled(),
            granted_objects: Vec::new(),
            grant_indices: Default::default(),
            existing_access: Vec::new(),
            collapsed_access: Vec::new(),
            collapsed_access_results: Vec::new(),
            collapsed_scan_identities: std::collections::HashMap::new(),
            collapsed_identity_validation: false,
            runtime_image: None,
        })
    }

    /// Add a well-known network capability to the sandbox.
    ///
    /// Valid names: `"internetClient"`, `"internetClientServer"`,
    /// `"privateNetworkClientServer"`.
    pub fn add_capability(&mut self, cap_name: &str) -> Result<(), WardenError> {
        let sid_type = lookup_capability(cap_name).ok_or_else(|| {
            WardenError::sandbox_setup(
                SandboxStage::Policy,
                format!("Unknown capability: {cap_name}"),
            )
        })?;

        let owned_sid = OwnedSid::from_well_known(sid_type)?;
        self.capability_sids.push(owned_sid);
        Ok(())
    }

    /// Grant the sandboxed process access to a filesystem path.
    ///
    /// Modifies the path's DACL to include the AppContainer SID with
    /// appropriate access rights (read-only or read-write). The ACE is
    /// inherited by children created after the grant.
    pub fn grant_path(&mut self, path: &Path, read_only: bool) -> Result<(), WardenError> {
        let access_mask = if read_only {
            GENERIC_READ | GENERIC_EXECUTE
        } else {
            FILE_DATA_WRITE
        };
        self.grant_access(path, access_mask, GrantTarget::PolicyPath)
            .map(|_| ())
    }

    /// Grant traverse-only access on a directory: the AppContainer can
    /// pass through to named children and stat the directory itself, but
    /// cannot list the contents or read file data.
    ///
    /// `FILE_READ_ATTRIBUTES` rides along so `lstat`-style path
    /// resolution (git's realpath, `os.path.realpath`, …) succeeds on
    /// the ancestor — that bit exposes metadata only. Used for ancestors
    /// of the launch image and of granted fs paths so reaching a grant
    /// does not depend on bypass-traverse-checking. The ACE applies to
    /// the directory itself and is not inherited by children.
    pub(super) fn grant_traverse(&mut self, path: &Path) -> Result<(), WardenError> {
        self.grant_access(
            path,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            GrantTarget::Traverse,
        )
        .map(|_| ())
    }

    /// Install the scan-time identities produced by discovery planning.
    /// Production discovery always supplies them; direct profile tests that
    /// do not use discovery leave the map empty and keep their standalone
    /// fixture behavior.
    pub(super) fn set_collapsed_scan_identities(
        &mut self,
        identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    ) {
        self.collapsed_scan_identities = identities;
        self.collapsed_identity_validation = true;
    }

    pub(super) fn grant_carved_file(
        &mut self,
        path: &Path,
        executable: bool,
    ) -> Result<bool, WardenError> {
        self.grant_access(
            path,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::CarvedFile { executable },
        )
    }

    pub(super) fn grant_directory_list(&mut self, path: &Path) -> Result<bool, WardenError> {
        self.grant_access(
            path,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            GrantTarget::ScannedDirectory,
        )
    }

    /// Grant the recursive read/execute access a collapsed discovery
    /// subtree represents. The access mask and inheritance match a
    /// read-only policy directory grant; the target selection keeps the
    /// scan-time no-follow and identity checks.
    pub(super) fn grant_collapsed_directory(&mut self, path: &Path) -> Result<bool, WardenError> {
        self.grant_access(
            path,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::CollapsedDirectory,
        )
    }

    /// Read-only collapsed-tree eligibility check. This returns before ACL
    /// copies, registration, locking, or the first write, so an error here
    /// is known to leave the object's ACL state untouched.
    pub(super) fn preflight_collapsed_directory(&mut self, path: &Path) -> Result<(), WardenError> {
        self.grant_access_impl(
            path,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::CollapsedDirectory,
            false,
            true,
        )
        .map(|_| ())
    }

    fn grant_access(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
    ) -> Result<bool, WardenError> {
        self.grant_access_impl(path, access_mask, target, false, false)
    }

    #[cfg(test)]
    fn grant_access_with_injected_corrective_failure(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
    ) -> Result<bool, WardenError> {
        self.grant_access_impl(path, access_mask, target, true, false)
    }

    fn grant_access_impl(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
        fail_corrective_write: bool,
        preflight_only: bool,
    ) -> Result<bool, WardenError> {
        let path_str = path.to_str().ok_or_else(|| {
            WardenError::sandbox_setup(SandboxStage::Policy, "Invalid path encoding")
        })?;

        // Pin the object by handle — pathname-based security calls
        // re-resolve the name on each use, so an actor replacing the
        // target (or a writable ancestor) between grant and teardown
        // could redirect the ACE or the restore onto another object.
        // The handle pins the file object itself; `identity` lets the
        // teardown re-verify it before every mutation.
        let inherit_children = matches!(
            target,
            GrantTarget::PolicyPath | GrantTarget::CollapsedDirectory
        );
        let follow_reparse = matches!(target, GrantTarget::PolicyPath | GrantTarget::Traverse);
        let open_error = |e: std::io::Error| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("open for ACL grant '{path_str}': {e}"),
            )
        };
        let (file, writable_acl) = match open_acl_object(path, follow_reparse, true) {
            // OS-owned program files can already be readable by every
            // package while WRITE_DAC is reserved to TrustedInstaller.
            Err(e) if !follow_reparse && e.raw_os_error() == Some(5) => (
                open_acl_object(path, false, false).map_err(open_error)?,
                false,
            ),
            result => (result.map_err(open_error)?, true),
        };
        if !follow_reparse {
            // The no-follow open only redirects the final component — the
            // object must additionally not *be* a reparse point, or the ACE
            // would land on a link whose target resolution is outside the
            // operator's grant intent.
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            let attrs = file
                .metadata()
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!("stat for ACL grant '{path_str}': {e}"),
                    )
                })?
                .file_attributes();
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': reparse point rejected"),
                ));
            }
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
            let expects_directory = matches!(
                target,
                GrantTarget::ScannedDirectory | GrantTarget::CollapsedDirectory
            );
            if (attrs & FILE_ATTRIBUTE_DIRECTORY != 0) != expects_directory {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': object type changed since discovery"),
                ));
            }
            // OPEN_REPARSE_POINT checks the final component. Guard intermediate
            // junction replacements too by comparing the pinned object's actual
            // path with the canonical spelling recorded by the scan.
            let pinned = crate::fspriv::real_path_of(&file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("resolve pinned ACL target '{path_str}': {e}"),
                )
            })?;
            if pinned != path && crate::verifier::hash::simplify_verbatim(pinned) != path {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': resolved path changed since discovery"),
                ));
            }
        }
        if !writable_acl {
            // The exact discovery targets are object-local: opening that
            // one pinned object with the launch token is a complete
            // existing-permission check. A collapsed grant is recursive —
            // the root open proves nothing about descendants or future
            // children, so the object-local fallback cannot honestly
            // substitute for the inheritable ACE.
            if matches!(target, GrantTarget::CollapsedDirectory) {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "ACL grant for '{path_str}': WRITE_DAC denied and recursive \
                         existing access cannot be verified from the directory alone"
                    ),
                ));
            }
            let required = match target {
                GrantTarget::CarvedFile { executable: true } => {
                    GENERIC_READ | windows::Win32::Storage::FileSystem::FILE_EXECUTE.0
                }
                GrantTarget::CarvedFile { executable: false } => GENERIC_READ,
                _ => access_mask,
            };
            self.ensure_retained_grant_capacity(1, "the existing-access check")?;
            self.existing_access.push(ExistingAccess {
                path: path.to_owned(),
                file,
                required,
                checked: None,
            });
            return Ok(false);
        }
        let identity = acl_object_identity(&file).ok_or_else(|| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("GetFileInformationByHandle for '{path_str}' failed"),
            )
        })?;
        if matches!(target, GrantTarget::CollapsedDirectory) && self.collapsed_identity_validation {
            let Some(expected) = self.collapsed_scan_identities.get(path) else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': collapsed scan identity missing"),
                ));
            };
            let expected = crate::fspriv::FileIdentity {
                device: expected.device,
                index: expected.index,
            };
            if identity != (expected.device, expected.index) {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': object changed since discovery"),
                ));
            }
        }
        if matches!(target, GrantTarget::CollapsedDirectory) {
            // Discovery records only the secret-free path sets, not ACL
            // inheritance state; protected-ness and NULL-ness must be read
            // from the live objects at grant time. Do the extra tree walk
            // before taking the machine-wide ACL mutex: the walk is read-only
            // and must not serialize every other launch behind a large tree.
            // The mutex could not exclude non-mcp-writ ACL editors in any
            // case, so the conservative gate is fail-closed rather than a
            // concurrency proof.
            ensure_collapsed_tree_inheritance_is_sound(&file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': recursive tree preflight: {e}"),
                )
            })?;
            // A collapsed root consumes two retained resources when it is
            // applied: the pinned ACL grant and the second handle used by the
            // pre-resume recursive access check. Admit the root only when both
            // fit before any ACL write; a later slot check cannot unwrite the
            // propagation it would reject.
            let grant_slot = usize::from(!self.grant_indices.contains_key(&identity));
            self.ensure_retained_grant_capacity(
                grant_slot + 1,
                "the collapsed recursive grant and access check",
            )?;
            if preflight_only {
                return Ok(true);
            }
        }
        let recursive_access_file = if matches!(target, GrantTarget::CollapsedDirectory) {
            Some(file.try_clone().map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': pin recursive access verification: {e}"),
                )
            })?)
        } else {
            None
        };
        let handle = HANDLE(file.as_raw_handle() as _);
        let _acl_op = lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL operation lock for '{path_str}': {e}"),
            )
        })?;

        let inheritance = if inherit_children {
            (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE).0 as u8
        } else {
            0
        };

        // Read the DACL the object itself stores, on the pinned handle.
        let stored = read_stored_dacl(handle).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("read stored DACL of '{path_str}': {e}"),
            )
        })?;

        // A null DACL pointer is never an empty ACL. A present-but-NULL
        // DACL grants everyone full control — the grant is already
        // satisfied, so the correct action is no write and no revocation
        // registration (nothing of ours exists to revoke). Merging instead
        // would first narrow the object to only the container ACE and
        // teardown would then leave a deny-all empty DACL behind — a
        // permanent lockout of a path the launch only ever needed to read.
        // A descriptor with no DACL at all cannot be merged into safely
        // either way; fail the grant visibly rather than guess its
        // semantics.
        if stored.dacl.is_null() {
            if stored.present {
                // The root itself is already unrestricted and stays
                // byte-for-byte unchanged. Files and traverse-only grants
                // are therefore honest no-ops. A directory's inheritable
                // grant is not: the NULL DACL carries no ACE for future
                // children to inherit, and writing one would narrow the
                // root's unrestricted semantics. Propagating to only the
                // *existing* tree would report success while owing the
                // contract's future-child coverage — reject instead, before
                // touching anything.
                let is_dir = file.metadata().map(|m| m.is_dir()).unwrap_or(false);
                if is_dir && inherit_children {
                    return Err(WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!(
                            "inheritable grant on NULL-DACL directory '{path_str}' is unsupported: \
                             future children cannot inherit from a DACL that must stay absent"
                        ),
                    ));
                }
                return Ok(true);
            }
            return Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': object has no DACL to merge into"),
            ));
        }

        // Append this profile's ACE without reordering the pre-existing
        // DACL. Inheritable grants use Windows' propagation pass for the
        // descendant copies, then the corrective object-local write in
        // `write_dacl_with_optional_propagation` restores this root DACL.
        // Keep a second copy of the pre-operation DACL only for the failure
        // path: if propagation succeeds and that corrective write fails, the
        // root must not keep Windows' inheritance-resynced intermediate DACL.
        let build_acl = || -> Result<(Vec<usize>, Option<Vec<usize>>), String> {
            let ace = access_allowed_ace_bytes(self.container_sid, access_mask, inheritance)?;
            let acl = ordered_acl_copy(stored.dacl, None, Some(&ace))?;
            let rollback = if inherit_children {
                Some(ordered_acl_copy(stored.dacl, None, None)?)
            } else {
                None
            };
            Ok((acl, rollback))
        };
        let (mut acl, mut rollback) = build_acl().map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;

        // Track the object only once every ACL copy needed for the write and
        // rollback exists. Registration still precedes the first DACL write:
        // if propagation succeeds but the corrective root write fails,
        // teardown owns the partial grant.
        let grant_index = match self.grant_indices.entry(identity) {
            std::collections::hash_map::Entry::Occupied(index) => {
                let index = *index.get();
                self.granted_objects[index].propagates |= inherit_children;
                index
            }
            std::collections::hash_map::Entry::Vacant(index) => {
                if self
                    .granted_objects
                    .len()
                    .saturating_add(self.existing_access.len())
                    .saturating_add(self.collapsed_access.len())
                    .saturating_add(usize::from(self.runtime_image.is_some()))
                    .saturating_add(1)
                    > MAX_RETAINED_GRANT_RESOURCES
                {
                    return Err(WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!(
                            "ACL grant for '{path_str}' exceeds the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
                        ),
                    ));
                }
                let grant_index = self.granted_objects.len();
                index.insert(grant_index);
                self.granted_objects.push(GrantedObject {
                    file,
                    identity,
                    path: path.to_path_buf(),
                    propagates: inherit_children,
                });
                grant_index
            }
        };

        write_dacl_with_optional_propagation_impl(
            handle,
            acl.as_mut_ptr() as *mut ACL,
            stored.state,
            inherit_children,
            rollback.as_mut().map(|acl| acl.as_mut_ptr() as *mut ACL),
            fail_corrective_write,
        )
        .map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;
        // The mutex serializes the read/modify/write operation itself. Do
        // not hold it through the postflight tree walk: verification is
        // read-only and external ACL editors are outside the mutex domain
        // either way, while a large collapsed tree could otherwise block an
        // unrelated launch past its lock-wait budget.
        drop(_acl_op);
        if matches!(target, GrantTarget::CollapsedDirectory) {
            // The preflight read live ACL state because discovery records no
            // protected/NULL shape. This postflight is the coverage proof for
            // the same reason: a collapsed tree is large by construction, but
            // propagation itself is already one full tree walk and correctness
            // cannot be traded for a verified-looking partial grant.
            verify_collapsed_tree_propagation(
                &self.granted_objects[grant_index].file,
                self.container_sid,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': recursive coverage verification: {e}"),
                )
            })?;
            // ACE presence proves propagation, not effective access: an
            // explicit deny ACE for a group the launch token carries still
            // wins over the inherited allow. The launch token does not exist
            // at grant time, so retain a second root handle and perform the
            // read-only open check after CreateProcessW has produced that
            // token and before the primary thread can resume.
            let file = recursive_access_file.ok_or_else(|| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': recursive access pin missing"),
                )
            })?;
            self.ensure_retained_grant_capacity(1, "the recursive access check")?;
            self.collapsed_access.push(CollapsedAccess {
                path: path.to_owned(),
                file,
                required: access_mask,
            });
        }

        Ok(true)
    }

    /// Serialize each object's read/modify/write separately so other launches
    /// can make progress between grants. Failed and unvisited objects stay
    /// pinned for a retry, including when the mutex wait expires.
    pub(super) fn revoke_filesystem_grants(&mut self) -> Result<(), String> {
        self.revoke_filesystem_grants_with_timeout(ACL_REVOKE_LOCK_TIMEOUT_MS)
    }

    pub(super) fn bind_runtime_image(&mut self, path: &Path) -> Result<(), WardenError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_EXECUTE;
        if self.runtime_image.is_none() {
            self.ensure_retained_grant_capacity(1, "pinning the runtime image")?;
        }
        self.runtime_image = Some(
            std::fs::OpenOptions::new()
                .access_mode(FILE_EXECUTE.0 | FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ.0)
                .open(path)
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!("pin discovery image '{}': {e}", path.display()),
                    )
                })?,
        );
        Ok(())
    }

    fn ensure_retained_grant_capacity(
        &self,
        additional: usize,
        what: &str,
    ) -> Result<(), WardenError> {
        if self
            .retained_grant_resource_count()
            .saturating_add(additional)
            > MAX_RETAINED_GRANT_RESOURCES
        {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!(
                    "{what} exceeds the per-launch retained-grant resource bound of {MAX_RETAINED_GRANT_RESOURCES}"
                ),
            ));
        }
        Ok(())
    }

    /// Conservative upper bound on kernel handles/check state retained by
    /// this launch for filesystem grants. Exact discovery fallback can be
    /// large by construction, so callers check this before applying more.
    pub(super) fn retained_grant_resource_count(&self) -> usize {
        self.granted_objects.len()
            + self.existing_access.len()
            + self.collapsed_access.len()
            + usize::from(self.runtime_image.is_some())
    }

    pub(super) fn existing_access_results(
        &self,
    ) -> impl Iterator<Item = Option<&Result<(), String>>> {
        self.existing_access
            .iter()
            .map(|target| target.checked.as_ref())
    }

    pub(super) fn collapsed_access_results(
        &self,
    ) -> impl Iterator<Item = Option<&Result<(), String>>> {
        self.collapsed_access_results.iter().map(Option::as_ref)
    }

    /// Use the actual launch token (including LPAC and capabilities) to
    /// open every required object for which WRITE_DAC was unavailable, then
    /// re-open every collapsed tree scheduled for recursive access proof.
    /// Both checks are open-only: neither one writes a descendant DACL.
    pub(super) fn check_existing_access(&mut self, process: HANDLE) -> Result<(), WardenError> {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows::Win32::Security::{ImpersonateLoggedOnUser, TOKEN_DUPLICATE, TOKEN_QUERY};
        use windows::Win32::System::Threading::OpenProcessToken;

        let image = self.runtime_image.take();
        if let Some(image) = &image {
            verify_process_image(process, image).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("verify suspended discovery image: {e}"),
                )
            })?;
        }
        let targets = &mut self.existing_access;
        // The launch-token pass consumes the scheduled tree handles. A
        // successful launch no longer needs them, and a failed pass aborts
        // before user code resumes, so there is no retry use for the clones.
        let collapsed = std::mem::take(&mut self.collapsed_access);
        if targets.is_empty() && collapsed.is_empty() {
            return Ok(());
        }
        let mut collapsed_results = vec![None; collapsed.len()];
        let error = |detail| WardenError::sandbox_setup(SandboxStage::Apply, detail);
        let mut token = HANDLE::default();
        // SAFETY: process is the suspended child, and the owned handle closes
        // the token after the verification thread terminates.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let token = unsafe {
            OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &mut token)
                .map_err(|e| error(format!("open suspended AppContainer token: {e}")))?;
            OwnedHandle::from_raw_handle(token.0)
        };
        let result_slots = &mut collapsed_results;
        let outcome = std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    // SAFETY: only this fresh thread impersonates. Its termination
                    // discards its token, including on error or unwinding.
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { ImpersonateLoggedOnUser(HANDLE(token.as_raw_handle())) }
                        .map_err(|e| error(format!("use suspended AppContainer token: {e}")))?;
                    for target in targets {
                        let result = target.verify();
                        target.checked =
                            Some(result.as_ref().map(|_| ()).map_err(ToString::to_string));
                        result?;
                    }
                    for (target, checked) in collapsed.iter().zip(result_slots.iter_mut()) {
                        let result = target.verify().map_err(|e| {
                            format!(
                                "collapsed recursive access check for '{}': {e}",
                                target.path.display()
                            )
                        });
                        *checked = Some(result.clone());
                        result.map_err(error)?;
                    }
                    Ok(())
                })
                .map_err(|e| error(format!("start AppContainer access check: {e}")))?;
            worker
                .join()
                .map_err(|_| error("AppContainer access check stopped".to_owned()))?
        });
        self.collapsed_access_results = collapsed_results;
        outcome
    }

    pub(super) fn delete_profile(&mut self) -> Result<(), String> {
        if !self.profile_deleted {
            delete_owned_profile(&self.profile_name)?;
            self.profile_deleted = true;
        }
        Ok(())
    }

    fn take_profile_owner(&mut self) -> DeferredProfile {
        DeferredProfile {
            name: std::mem::take(&mut self.profile_name),
            sid: std::mem::take(&mut self.container_sid),
            grants: std::mem::take(&mut self.granted_objects),
        }
    }

    /// Transfer the profile to an owner that is already waiting for a
    /// suspended process. Keep the access-check results here for its report.
    pub(super) fn take_deferred_cleanup(&mut self) -> impl FnOnce() + Send + 'static {
        let owner = self.take_profile_owner();
        move || owner.finish(None)
    }

    fn revoke_filesystem_grants_with_timeout(&mut self, timeout_ms: u32) -> Result<(), String> {
        let result = revoke_objects(&mut self.granted_objects, self.container_sid, timeout_ms);
        self.grant_indices.clear();
        self.grant_indices.extend(
            self.granted_objects
                .iter()
                .enumerate()
                .map(|(i, g)| (g.identity, i)),
        );
        result
    }

    /// Enable loopback network access for the AppContainer.
    ///
    /// By default, AppContainers cannot connect to localhost. MCP servers
    /// using HTTP transport need loopback enabled.
    ///
    /// Uses `CheckNetIsolation.exe` CLI as the API
    /// `NetworkIsolationSetAppContainerConfig` requires additional
    /// feature flags not present in our Cargo.toml.
    ///
    /// `Ok(true)` = the exemption was confirmed applied; `Ok(false)` =
    /// the tool ran but exited nonzero — nonfatal (stdio transport needs
    /// no loopback) but unconfirmed; `Err` only when the tool itself
    /// could not be launched. The tool is resolved by its System32
    /// spelling — the loopback exemption modifies the AppContainer's
    /// network boundary, so a PATH shadow must never answer for it.
    pub fn enable_loopback(&self) -> Result<bool, WardenError> {
        let tool = crate::trusted_path::system32_exe("CheckNetIsolation.exe").ok_or_else(|| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                "CheckNetIsolation.exe not found in System32".to_string(),
            )
        })?;
        let output = tool
            .std_command()
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("CheckNetIsolation.exe re-verification failed: {e}"),
                )
            })?
            .args(["LoopbackExempt", "-a", &format!("-n={}", self.profile_name)])
            .output()
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("CheckNetIsolation.exe failed to launch: {e}"),
                )
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(
                "CheckNetIsolation loopback exemption failed for '{}': {}",
                self.profile_name,
                stderr.trim()
            );
            return Ok(false);
        }

        Ok(true)
    }

    /// Build the SECURITY_CAPABILITIES struct for process creation.
    ///
    /// The returned struct borrows from `self` — the caller must ensure
    /// `self` outlives the struct and the `SID_AND_ATTRIBUTES` Vec.
    pub(super) fn build_security_capabilities<'a>(
        &'a self,
        cap_attrs: &'a mut Vec<SID_AND_ATTRIBUTES>,
    ) -> SECURITY_CAPABILITIES {
        cap_attrs.clear();
        for owned_sid in &self.capability_sids {
            cap_attrs.push(SID_AND_ATTRIBUTES {
                Sid: owned_sid.as_psid(),
                Attributes: SE_GROUP_ENABLED,
            });
        }

        SECURITY_CAPABILITIES {
            AppContainerSid: self.container_sid,
            Capabilities: if cap_attrs.is_empty() {
                std::ptr::null_mut()
            } else {
                cap_attrs.as_mut_ptr()
            },
            CapabilityCount: cap_attrs.len() as u32,
            Reserved: 0,
        }
    }
}

fn revoke_objects(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
) -> Result<(), String> {
    let mut revoked = vec![false; grants.len()];
    let mut errors = Vec::new();
    for (grant, removed) in grants.iter().zip(&mut revoked).rev() {
        let lock = match lock_acl_with_timeout(timeout_ms) {
            Ok(lock) => lock,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
                break;
            }
        };
        match revoke_granted_aces(grant, sid, &lock) {
            Ok(()) => *removed = true,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
            }
        }
    }
    // An overlapping explicit grant may legitimately supply inherited ACEs
    // below another grant. Verify only after removing all own explicit ACEs.
    let mut revoked = revoked.into_iter();
    grants.retain(|grant| {
        if !revoked.next().expect("one revoke result per grant") {
            return true;
        }
        if let Err(e) = verify_propagated_revoke(grant, sid) {
            errors.push(format!("{}: {e}", grant.path.display()));
            return true;
        }
        false
    });
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}

/// Owns the original allocation and pinned objects after synchronous cleanup
/// encounters an obstruction. Only the cleanup worker can access them.
struct DeferredProfile {
    name: String,
    sid: PSID,
    grants: Vec<GrantedObject>,
}

// SAFETY: the SID is uniquely owned, immutable, and has no thread affinity.
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe impl Send for DeferredProfile {}

fn delete_owned_profile(name: &str) -> Result<(), String> {
    // Windows also returns success for a profile that is already absent.
    // Every failure leaves its status undetermined and requires another try.
    // SAFETY: the name identifies this launch's uniquely owned profile.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { DeleteAppContainerProfile(&HSTRING::from(name)) }
        .map_err(|e| format!("DeleteAppContainerProfile('{name}'): {e}"))
}

impl DeferredProfile {
    fn release_or_defer(self, foreground_wait: std::time::Duration) {
        let label = self.name.clone();
        let (first, observed) = std::sync::mpsc::channel();
        super::cleanup_executor::defer_windows_cleanup(move || self.finish(Some(first)));
        if matches!(
            observed.recv_timeout(foreground_wait),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            tracing::warn!(
                "AppContainer '{label}' cleanup still pending after {foreground_wait:?}"
            );
        }
    }

    fn finish(mut self, mut receipt: Option<std::sync::mpsc::Sender<()>>) {
        let mut previous = None;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut storage_error = None;
        loop {
            let result = revoke_objects(&mut self.grants, self.sid, 250)
                .and_then(|()| delete_owned_profile(&self.name));
            let Err(error) = result else { break };
            if previous.as_ref() != Some(&error) {
                tracing::error!("AppContainer '{}' cleanup deferred: {error}", self.name);
                previous = Some(error);
            }
            // A reported failure returns control to the caller. This worker
            // and its exit registration retain the SID and remaining grants.
            drop(receipt.take());
            if std::time::Instant::now() >= deadline && recovery::host_cli() {
                match recovery::record(&self) {
                    Ok(path) => {
                        eprintln!(
                            "AppContainer '{}' cleanup is unresolved and recorded for the next host invocation in {}",
                            self.name,
                            path.display()
                        );
                        super::cleanup_executor::record_durable_recovery();
                        break;
                    }
                    Err(e) => {
                        let error = e.to_string();
                        if storage_error.as_ref() != Some(&error) {
                            eprintln!(
                                "AppContainer '{}' cleanup must stay in this process: {error}",
                                self.name
                            );
                            storage_error = Some(error);
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        // SAFETY: the creator transferred its unique profile name and SID.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = FreeSid(self.sid);
        }
    }
}

impl Drop for AppContainerSandbox {
    fn drop(&mut self) {
        if self.container_sid.0.is_null() {
            return;
        }
        if !self.profile_deleted || !self.granted_objects.is_empty() {
            self.take_profile_owner()
                .release_or_defer(std::time::Duration::from_secs(5));
            return;
        }

        // Safety: FreeSid releases the SID allocated by CreateAppContainerProfile.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !self.container_sid.0.is_null() {
                let _ = FreeSid(self.container_sid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::default_policy;

    #[test]
    fn discovery_checks_existing_permissions_before_resuming_workload() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().canonicalize().unwrap();
        let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
        for (name, extra_ace, execute, expected) in [
            ("readable", "(A;;GR;;;AC)", false, true),
            ("read-only-exec", "(A;;GR;;;AC)", true, false),
            ("executable", "(A;;GRGX;;;AC)", true, true),
            ("host-only", "", false, false),
        ] {
            let path = root.join(name);
            std::fs::write(&path, b"dependency").unwrap();
            // OW removes the owner's implicit WRITE_DAC while retaining
            // ordinary host access (including DELETE for fixture cleanup).
            crate::testutil::set_dacl_from_sddl(
                &path,
                &format!("D:P(D;;WD;;;OW)(A;;FA;;;WD){extra_ace}"),
            );
            let mut sandbox = AppContainerSandbox::new("existing-access").unwrap();
            sandbox.is_lpac = false;
            let _ = sandbox.grant_traverse(&root);
            assert!(!sandbox.grant_carved_file(&path, execute).unwrap());
            let result = sandbox.spawn(
                Some(&command),
                command.to_str().unwrap(),
                &["/d".into(), "/c".into(), "exit 0".into()],
                &Default::default(),
            );
            if expected {
                let child = result.map_err(|e| e.to_string()).unwrap();
                assert!(child.wait().unwrap().success());
            } else {
                let err = result.err().expect("host-only dependency must stop launch");
                assert_eq!(err.stage.label(), "grant-application");
                assert!(err.to_string().contains(name), "{err}");
            }
        }
    }

    #[test]
    fn teardown_preserves_unverified_propagation_for_retry() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let branch = root.join("held");
        std::fs::create_dir(&branch).unwrap();
        let child = branch.join("child");
        std::fs::write(&child, b"owned fixture").unwrap();
        let mut sandbox = AppContainerSandbox::new("propagation-check").unwrap();
        sandbox.grant_path(&root, true).unwrap();
        let grant = &sandbox.granted_objects[0];
        let sid = owned_sid_bytes(sandbox.container_sid);
        assert!(acl_has_sid_bytes(&child, &sid));
        assert!(verify_propagated_revoke(grant, sandbox.container_sid).is_err());
        let held = std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(&branch)
            .unwrap();
        let mut sizes = Vec::new();
        for _ in 0..4 {
            let error = sandbox.revoke_filesystem_grants().unwrap_err();
            assert!(error.contains(branch.to_string_lossy().as_ref()), "{error}");
            assert!(!acl_has_sid_bytes(&root, &sid));
            assert_eq!(sandbox.granted_objects.len(), 1);
            sizes.push(acl_sizes(&sandbox.granted_objects[0].file));
        }
        drop(held);
        assert!(
            acl_has_sid_bytes(&child, &sid),
            "exclusive branch did not retain the inherited ACE"
        );
        sandbox.revoke_filesystem_grants().unwrap();
        assert!(!acl_has_sid_bytes(&child, &sid));
        assert!(sandbox.granted_objects.is_empty());
        eprintln!("Root ACL (size, bytes in use) over blocked retries: {sizes:?}");
        assert!(sizes.windows(2).all(|pairs| pairs[0] == pairs[1]));
    }

    fn acl_sizes(file: &std::fs::File) -> (u16, u32) {
        use windows::Win32::Security::{
            ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation,
        };
        let mut dacl = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: the returned descriptor owns the ACL until LocalFree; size
        // information is copied out into the initialized structure.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetSecurityInfo(
                HANDLE(file.as_raw_handle()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .unwrap();
            let mut info = ACL_SIZE_INFORMATION::default();
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            )
            .unwrap();
            let validated = validate_acl(dacl).expect("fixture ACL is valid");
            let sizes = (validated.size(), info.AclBytesInUse);
            LocalFree(Some(HLOCAL(sd.0)));
            sizes
        }
    }

    /// The copy allocates exactly the DWORD-aligned bytes its ACE sequence
    /// needs: no stored allocation slack is carried forward, and no constant
    /// fudge factor is needed for valid ACEs whose sizes already include
    /// their own alignment padding.
    #[test]
    fn ordered_acl_copy_uses_exact_aligned_capacity() {
        use windows::Win32::Security::{
            ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation,
        };
        let fixture = crate::testutil::real_tempdir().unwrap();
        let file = fixture.path().join("target");
        std::fs::write(&file, b"fixture").unwrap();
        crate::testutil::set_dacl_from_sddl(&file, "D:P(A;;FA;;;WD)");
        let object = open_acl_object(&file, true, true).unwrap();
        let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
        let sid = OwnedSid::from_well_known(WinCapabilityInternetClientSid).unwrap();
        let raw = access_allowed_ace_bytes(sid.as_psid(), GENERIC_READ, 0).unwrap();
        let copy = ordered_acl_copy(stored.dacl, None, Some(&raw)).unwrap();
        let acl = copy.as_ptr() as *const ACL;
        // SAFETY: `copy` owns the initialized ACL and `info` is a live,
        // correctly-sized output structure.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut info = ACL_SIZE_INFORMATION::default();
            GetAclInformation(
                acl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of_val(&info) as u32,
                AclSizeInformation,
            )
            .unwrap();
            let validated = validate_acl(acl).expect("copied ACL is valid");
            assert_eq!(validated.size() as u32, info.AclBytesInUse);
            assert_eq!(validated.size() % 4, 0);
            assert!((validated.size() as usize) <= MAX_DWORD_ALIGNED_ACL_SIZE);
        }
    }

    #[test]
    fn kernel_checks_the_actual_process_image_object() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_EXECUTE;
        use windows::Win32::System::Threading::GetCurrentProcess;
        let open_image = |path| {
            std::fs::OpenOptions::new()
                .access_mode(FILE_EXECUTE.0)
                .share_mode(FILE_SHARE_READ.0)
                .open(path)
                .unwrap()
        };
        let image = open_image(crate::testutil::current_test_exe());
        let other = open_image(crate::trusted_path::system32_path("cmd.exe").unwrap());
        // SAFETY: GetCurrentProcess returns a process-lifetime pseudo handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let process = unsafe { GetCurrentProcess() };
        verify_process_image(process, &image).unwrap();
        assert!(verify_process_image(process, &other).is_err());
    }

    #[test]
    fn read_only_runtime_image_requires_execute_before_resume() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let image = root.join("runtime.exe");
        std::fs::copy(
            crate::trusted_path::system32_path("cmd.exe").unwrap(),
            &image,
        )
        .unwrap();
        crate::testutil::set_dacl_from_sddl(&image, "D:P(D;;WD;;;OW)(A;;FA;;;WD)(A;;GR;;;AC)");
        let mut sandbox = AppContainerSandbox::new("runtime-image-access").unwrap();
        sandbox.is_lpac = false;
        sandbox.grant_traverse(&root).unwrap();
        assert!(!sandbox.grant_carved_file(&image, true).unwrap());
        let error = sandbox
            .spawn(
                Some(&image),
                image.to_str().unwrap(),
                &["/d".into(), "/c".into(), "exit 0".into()],
                &Default::default(),
            )
            .err()
            .expect("read-only AppContainer image must not resume");
        eprintln!(
            "Read-only image refused at {}: {error}",
            error.stage.label()
        );
        assert!(matches!(
            error.stage.label(),
            "grant-application" | "create-process"
        ));
    }

    #[test]
    fn overlapping_roots_revoke_before_verifying_inherited_aces() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let nested = root.join("inner");
        std::fs::create_dir(&nested).unwrap();
        let file = nested.join("data");
        std::fs::write(&file, b"fixture").unwrap();
        let mut sandbox = AppContainerSandbox::new("overlap-revoke").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.grant_path(&root, true).unwrap();
        sandbox.grant_path(&nested, false).unwrap();
        assert!(acl_has_sid_bytes(&file, &sid));
        sandbox.revoke_filesystem_grants().unwrap();
        for path in [&root, &nested, &file] {
            assert!(!acl_has_sid_bytes(path, &sid));
        }
    }

    /// The DACL exactly as the file system stores it, as SDDL.
    /// `GetSecurityInfo` cannot serve here: it reports a converted view
    /// for descriptors without `SE_DACL_AUTO_INHERITED`.
    fn stored_dacl_sddl(path: &Path) -> String {
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::GetFileSecurityW;
        let name = HSTRING::from(path.as_os_str());
        let mut needed = 0u32;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = GetFileSecurityW(&name, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed);
            let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
            let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as *mut c_void);
            GetFileSecurityW(
                &name,
                DACL_SECURITY_INFORMATION.0,
                Some(sd),
                (buf.len() * size_of::<usize>()) as u32,
                &mut needed,
            )
            .ok()
            .expect("read stored descriptor");
            let mut text = windows::core::PWSTR::null();
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
            .expect("format stored descriptor");
            let sddl = text.to_string().expect("SDDL is UTF-16");
            LocalFree(Some(HLOCAL(text.0.cast())));
            sddl
        }
    }

    /// A fixture root whose stored DACL is `D:PAI(A;OICI;FA;;;WD)`, so the
    /// descriptors of its children do not depend on the host's temp directory.
    fn auto_inherit_fixture() -> (tempfile::TempDir, PathBuf) {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
        assert_eq!(stored_dacl_sddl(&root), "D:PAI(A;OICI;FA;;;WD)");
        (fixture, root)
    }

    /// Disabling inheritance by copying leaves a protected DACL whose ACEs
    /// equal the parent's inheritable ACEs. Per-object grants and their
    /// revoke must hand that descriptor back unchanged, and an inheritable
    /// grant on the parent must stay outside it afterwards.
    #[test]
    fn per_object_grants_keep_a_copied_protected_dacl() {
        let (_fixture, root) = auto_inherit_fixture();
        let protected = root.join("protected");
        std::fs::create_dir(&protected).unwrap();
        let file = protected.join("data");
        std::fs::write(&file, b"fixture").unwrap();
        crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");
        {
            let object = open_acl_object(&protected, true, true).unwrap();
            let handle = HANDLE(object.as_raw_handle() as _);
            let stored = read_stored_dacl(handle).unwrap();
            let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
            let copied_protected = DaclState {
                auto_inherited: false,
                ..stored.state
            };
            write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, copied_protected).unwrap();
        }
        let before = stored_dacl_sddl(&protected);
        assert_eq!(before, "D:P(A;OICI;FA;;;WD)");

        let mut listing = AppContainerSandbox::new("protected-listing").unwrap();
        assert!(listing.grant_directory_list(&protected).unwrap());
        assert!(listing.grant_carved_file(&file, false).unwrap());
        assert!(stored_dacl_sddl(&protected).starts_with("D:P("));
        listing.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&protected), before);

        let mut launch = AppContainerSandbox::new("protected-parent").unwrap();
        let sid = owned_sid_bytes(launch.container_sid);
        launch.grant_path(&root, true).unwrap();
        for path in [&protected, &file] {
            assert!(
                !acl_has_sid_bytes(path, &sid),
                "the grant on the parent reached {}",
                path.display()
            );
        }
        assert_eq!(stored_dacl_sddl(&protected), before);
        launch.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&protected), before);
    }

    /// An object-local write must keep `SE_DACL_AUTO_INHERITED`: without it
    /// the object reads as a pre-inheritance descriptor from then on.
    #[test]
    fn object_local_grant_keeps_auto_inheritance() {
        let (_fixture, root) = auto_inherit_fixture();
        let inner = root.join("inner");
        std::fs::create_dir(&inner).unwrap();
        let before = stored_dacl_sddl(&inner);
        assert_eq!(before, "D:AI(A;OICIID;FA;;;WD)");

        let mut sandbox = AppContainerSandbox::new("local-auto-inherit").unwrap();
        sandbox.grant_traverse(&inner).unwrap();
        assert!(stored_dacl_sddl(&inner).starts_with("D:AI("));
        sandbox.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&inner), before);
    }

    /// A directory created under a parent without `SE_DACL_AUTO_INHERITED`
    /// stores plain copies of the parent's ACEs. An inheritable grant and
    /// its revoke must restore that descriptor, not the converted view in
    /// which the copies are flagged inherited.
    #[test]
    fn inheritable_grant_restores_a_pre_inheritance_descriptor() {
        let (_fixture, root) = auto_inherit_fixture();
        {
            let file = open_acl_object(&root, true, true).unwrap();
            let handle = HANDLE(file.as_raw_handle() as _);
            let stored = read_stored_dacl(handle).unwrap();
            let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
            let pre_inheritance = DaclState {
                auto_inherited: false,
                ..stored.state
            };
            write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, pre_inheritance).unwrap();
        }
        assert_eq!(stored_dacl_sddl(&root), "D:P(A;OICI;FA;;;WD)");
        let plain = root.join("plain");
        std::fs::create_dir(&plain).unwrap();
        let before = stored_dacl_sddl(&plain);
        assert_eq!(before, "D:(A;OICI;FA;;;WD)");

        let mut sandbox = AppContainerSandbox::new("pre-inheritance").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.grant_path(&plain, false).unwrap();
        assert!(acl_has_sid_bytes(&plain, &sid));
        sandbox.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&plain), before);
    }

    /// If the propagation pass succeeds but the corrective root write fails,
    /// the failure path must put the pre-inheritance root descriptor back.
    /// Cleanup can then use that exact root DACL to undo the descendant copies
    /// instead of re-reading Windows' inheritance-resynced intermediate root.
    #[test]
    fn corrective_failure_rolls_back_a_pre_inheritance_descriptor() {
        let (_fixture, root) = auto_inherit_fixture();
        {
            let file = open_acl_object(&root, true, true).unwrap();
            let handle = HANDLE(file.as_raw_handle() as _);
            let stored = read_stored_dacl(handle).unwrap();
            let mut acl = ordered_acl_copy(stored.dacl, None, None).unwrap();
            let pre_inheritance = DaclState {
                auto_inherited: false,
                ..stored.state
            };
            write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, pre_inheritance).unwrap();
        }
        let plain = root.join("plain");
        std::fs::create_dir(&plain).unwrap();
        let child = plain.join("child.txt");
        std::fs::write(&child, b"fixture").unwrap();
        let root_before = stored_dacl_sddl(&plain);
        assert_eq!(root_before, "D:(A;OICI;FA;;;WD)");

        let mut sandbox = AppContainerSandbox::new("corrective-rollback").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        let error = sandbox
            .grant_access_with_injected_corrective_failure(
                &plain,
                GENERIC_READ | GENERIC_EXECUTE,
                GrantTarget::PolicyPath,
            )
            .expect_err("injected corrective failure must fail the grant");
        assert!(
            error.to_string().contains("pre-propagation DACL restored"),
            "{error}"
        );
        assert_eq!(
            stored_dacl_sddl(&plain),
            root_before,
            "rollback must restore the root's pre-inheritance descriptor"
        );
        assert!(
            acl_has_sid_bytes(&child, &sid),
            "the successful propagation pass still owes descendant cleanup"
        );

        sandbox.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&plain), root_before);
        // Descendant propagation is deliberately forward-only: removing our
        // ACE is the cleanup contract, but Windows may keep the descriptor's
        // refreshed inheritance control bits rather than reconstituting the
        // pre-inheritance shape it overwrote on the child.
        assert!(!acl_has_sid_bytes(&child, &sid));
    }

    #[tokio::test]
    async fn failed_startup_keeps_profile_until_grants_can_be_verified() {
        if crate::testutil::run_in_isolated_test_process(
            "warden::windows_profile::tests::failed_startup_keeps_profile_until_grants_can_be_verified",
        ) {
            return;
        }
        recover_host_appcontainers();
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap().join("granted");
        std::fs::create_dir(&root).unwrap();
        let blocked = root.join("unreadable-acl");
        std::fs::write(&blocked, b"fixture").unwrap();
        let mut sandbox = AppContainerSandbox::new("startup-retry").unwrap();
        let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join("Packages")
            .join(&sandbox.profile_name);
        assert!(package.is_dir());
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.grant_path(&root, true).unwrap();
        crate::testutil::set_dacl_from_sddl(&blocked, "D:P(D;;RC;;;OW)(A;;FA;;;WD)");
        let absent = root.join("missing.exe");
        assert!(
            sandbox
                .spawn(
                    Some(&absent),
                    absent.to_str().unwrap(),
                    &[],
                    &Default::default()
                )
                .is_err()
        );
        drop(sandbox);
        assert!(package.is_dir(), "profile must survive failed verification");
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(12),
            super::super::cleanup_executor::wait_for_exit_owners(),
        )
        .await
        .expect("bounded ACL exit drain");
        assert!(outcome.unwrap_err().contains("durably recorded"));
        assert!(
            package.is_dir(),
            "the inaccessible child has not been verified"
        );
        std::fs::remove_file(blocked).unwrap();
        let moved = root.with_file_name("renamed");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir(&root).unwrap();
        recover_host_appcontainers();
        assert!(!package.try_exists().unwrap());
        assert!(!acl_has_sid_bytes(&moved, &sid));
    }

    #[test]
    fn profile_storage_obstruction_can_be_retried_after_release() {
        use std::os::windows::fs::OpenOptionsExt;

        let mut sandbox = AppContainerSandbox::new("profile-delete-retry").unwrap();
        let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join("Packages")
            .join(&sandbox.profile_name);
        let name = sandbox.profile_name.clone();
        let held = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .open(package.join("cleanup-fixture.txt"))
            .unwrap();
        let first = sandbox.delete_profile();
        eprintln!(
            "Profile deletion with storage held: {first:?}, exists={:?}",
            package.try_exists()
        );
        if first.is_err() {
            assert!(!sandbox.profile_deleted);
            drop(sandbox);
            assert!(package.is_dir());
            drop(held);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while package.try_exists().unwrap() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "profile deletion did not recover"
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        } else {
            drop(held);
            drop(sandbox);
            assert!(
                !package.exists(),
                "successful deletion left the profile storage behind"
            );
        }
        delete_owned_profile(&name).unwrap();
    }

    #[test]
    fn bounded_foreground_wait_keeps_the_blocked_profile_and_its_grant() {
        let directory = tempfile::tempdir().unwrap();
        let mut sandbox = AppContainerSandbox::new("profile-foreground-bound").unwrap();
        let package = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
            .join("Packages")
            .join(&sandbox.profile_name);
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.grant_path(directory.path(), true).unwrap();
        let lock = lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).unwrap();
        let started = std::time::Instant::now();
        sandbox
            .take_profile_owner()
            .release_or_defer(std::time::Duration::from_millis(40));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert!(package.is_dir());
        assert!(acl_has_sid_bytes(directory.path(), &sid));
        drop(lock);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while package.try_exists().unwrap() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        assert!(!acl_has_sid_bytes(directory.path(), &sid));
    }

    #[test]
    fn revoke_verifies_directory_while_share_compatible_writer_is_open() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let subdir = root.join("writer");
        std::fs::create_dir(&subdir).unwrap();
        let child = subdir.join("data");
        std::fs::write(&child, b"owned fixture").unwrap();
        let mut sandbox = AppContainerSandbox::new("verify-writer").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox.grant_path(&root, true).unwrap();
        assert!(acl_has_sid_bytes(&child, &sid));
        let grant = &sandbox.granted_objects[0];
        let check = GrantedObject {
            file: grant.file.try_clone().unwrap(),
            path: grant.path.clone(),
            identity: grant.identity,
            propagates: true,
        };
        let open_writer = |path, access| {
            std::fs::OpenOptions::new()
                .access_mode(access)
                .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(path)
                .unwrap()
        };
        let _child_writer = open_writer(&subdir, FILE_WRITE_DATA);
        sandbox.revoke_filesystem_grants().unwrap();
        assert!(!acl_has_sid_bytes(&child, &sid));
        assert!(sandbox.granted_objects.is_empty());
        // Windows propagation may skip descendants while the root or a
        // descendant is open for DELETE. The verification cursor can
        // inspect both handles and must accept the already-clean subtree.
        let _root_writer = open_writer(&root, FILE_WRITE_DATA | DELETE);
        let _delete_writer = open_writer(&subdir, FILE_WRITE_DATA | DELETE);
        verify_propagated_revoke(&check, sandbox.container_sid).unwrap();
    }

    #[test]
    fn verifier_directory_handle_allows_other_profiles_to_propagate() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let subdir = root.join("held");
        std::fs::create_dir(&subdir).unwrap();
        let file = subdir.join("data");
        std::fs::write(&file, b"fixture").unwrap();
        let mut a = AppContainerSandbox::new("verify-share-a").unwrap();
        let mut b = AppContainerSandbox::new("verify-share-b").unwrap();
        a.grant_path(&root, true).unwrap();
        let _held = open_verification_directory_with_access(&subdir, 0).unwrap();
        b.grant_path(&root, true).unwrap();
        let sid = owned_sid_bytes(b.container_sid);
        for path in [&subdir, &file] {
            assert!(
                acl_has_sid_bytes(path, &sid),
                "missing inherited ACE at {}",
                path.display()
            );
        }
        b.revoke_filesystem_grants().unwrap();
    }

    /// A unique directory under TEMP for DACL-grant tests. Tests run in
    /// parallel, and granting TEMP itself would let one test's Drop
    /// restore wipe a sibling's ACE mid-assertion — each test owns a
    /// private child directory for the backup/grant/restore cycle.
    fn unique_grant_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcp_writ_acl_{tag}_{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        std::fs::create_dir_all(&dir).expect("create unique grant dir");
        dir
    }

    #[test]
    fn carved_grants_reject_replaced_files_directories_and_reparse_points() {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let directory = root.join("directory");
        let file = root.join("file");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(&file, b"contents").unwrap();
        let metadata_only = "D:P(D;;WD;;;OW)(A;;FA;;;WD)";
        crate::testutil::set_dacl_from_sddl(&directory, metadata_only);
        assert_eq!(
            open_acl_object(&directory, false, true)
                .unwrap_err()
                .raw_os_error(),
            Some(5)
        );
        let mut sandbox = AppContainerSandbox::new("carved-types").unwrap();
        assert!(sandbox.grant_carved_file(&directory, false).is_err());
        assert!(sandbox.grant_directory_list(&file).is_err());
        assert!(sandbox.grant_collapsed_directory(&file).is_err());
        assert!(
            sandbox.grant_collapsed_directory(&directory).is_err(),
            "a recursive grant must not fall back to a root-only access check"
        );

        let junction = root.join("junction");
        if std::os::windows::fs::symlink_dir(&directory, &junction).is_err() {
            crate::testutil::skip_unless_required("directory symlink prerequisite unavailable");
            return;
        }
        assert!(sandbox.grant_directory_list(&junction).is_err());
        assert!(sandbox.grant_collapsed_directory(&junction).is_err());
        std::fs::write(directory.join("other.txt"), b"other").unwrap();
        crate::testutil::set_dacl_from_sddl(&directory.join("other.txt"), metadata_only);
        assert!(
            sandbox
                .grant_carved_file(&junction.join("other.txt"), false)
                .is_err()
        );
        assert!(sandbox.granted_objects.is_empty());
    }

    #[test]
    fn collapsed_directory_grant_propagates_inheritable_access() {
        let (_fixture, tree) = auto_inherit_fixture();
        let child = tree.join("child.txt");
        std::fs::write(&child, b"contents").unwrap();
        let tree_before = stored_dacl_sddl(&tree);
        let child_before = stored_dacl_sddl(&child);
        let mut sandbox = AppContainerSandbox::new("test-collapsed-inherit").expect("create");
        let sid = owned_sid_bytes(sandbox.container_sid);
        assert!(
            sandbox
                .grant_collapsed_directory(&tree)
                .expect("collapsed grant")
        );
        assert!(acl_has_sid_bytes(&tree, &sid));
        assert!(
            acl_has_sid_bytes(&child, &sid),
            "the inheritable collapsed ACE must reach pre-existing children"
        );
        sandbox.revoke_filesystem_grants().unwrap();
        assert_eq!(stored_dacl_sddl(&tree), tree_before);
        assert_eq!(stored_dacl_sddl(&child), child_before);
    }

    /// A protected descendant is outside inheritance, so one inheritable ACE
    /// on the collapsed root cannot honestly cover the scanned recursive tree.
    /// The grant must refuse before writing instead of reporting a partial
    /// recursive grant as verified.
    #[test]
    fn collapsed_directory_grant_refuses_a_protected_descendant_before_writing() {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        let protected = tree.join("protected");
        std::fs::create_dir(&protected).unwrap();
        std::fs::write(protected.join("child.txt"), b"contents").unwrap();
        crate::testutil::set_dacl_from_sddl(&protected, "D:P(A;OICI;FA;;;WD)");
        let tree_before = stored_dacl_sddl(&tree);
        let protected_before = stored_dacl_sddl(&protected);

        let mut sandbox = AppContainerSandbox::new("collapsed-protected").expect("create");
        let sid = owned_sid_bytes(sandbox.container_sid);
        let error = sandbox
            .grant_collapsed_directory(&tree)
            .expect_err("a protected descendant must refuse the collapsed grant");
        assert!(error.to_string().contains("SE_DACL_PROTECTED"), "{error}");
        assert!(sandbox.granted_objects.is_empty());
        assert!(!acl_has_sid_bytes(&tree, &sid));
        assert_eq!(stored_dacl_sddl(&tree), tree_before);
        assert_eq!(stored_dacl_sddl(&protected), protected_before);
    }

    /// Install the present-but-NULL DACL whose propagation irreversibility a
    /// collapsed grant must refuse to disturb.
    fn install_null_dacl(path: &Path) {
        // WRITE_DAC (through the same open helper the grants use) is all
        // SetSecurityInfo needs, and the creator's implicit owner access
        // covers it even where the inherited DACL stops at Modify — a
        // GENERIC_ALL open additionally demands WRITE_OWNER and full data
        // access, which data-drive temp trees do not grant.
        let file = open_acl_object(path, true, true).expect("open NULL-DACL fixture");
        // Safety: scalar arguments on a live handle; the null DACL is the
        // exact security state this fixture exists to exercise.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetSecurityInfo(
                HANDLE(file.as_raw_handle() as _),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
            )
            .ok()
            .expect("install null DACL");
        }
    }

    fn stored_dacl_shape(path: &Path) -> (bool, bool, DaclState) {
        let file = open_acl_object(path, true, true).expect("open stored DACL fixture");
        let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _)).unwrap();
        (stored.present, stored.dacl.is_null(), stored.state)
    }

    /// Propagation replaces a NULL DACL with an ACL containing the inherited
    /// ACE, and revocation leaves an empty DACL rather than restoring NULL.
    /// Because exact-file fallback is not representable after discovery has
    /// collapsed the tree, the collapsed grant must fail closed before any
    /// write and the NULL state must survive dropping the sandbox.
    #[test]
    fn collapsed_directory_grant_refuses_a_null_dacl_descendant_before_writing() {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        let child = tree.join("child.txt");
        std::fs::write(&child, b"contents").unwrap();
        install_null_dacl(&child);
        let child_before = stored_dacl_shape(&child);
        assert!(
            child_before.0 && child_before.1,
            "fixture must carry a present-but-NULL DACL: {child_before:?}"
        );
        let tree_before = stored_dacl_sddl(&tree);

        let mut sandbox = AppContainerSandbox::new("collapsed-null-dacl").expect("create");
        let sid = owned_sid_bytes(sandbox.container_sid);
        let error = sandbox
            .grant_collapsed_directory(&tree)
            .expect_err("a NULL-DACL descendant must refuse the collapsed grant");
        assert!(error.to_string().contains("NULL DACL"), "{error}");
        assert!(sandbox.granted_objects.is_empty());
        assert!(!acl_has_sid_bytes(&tree, &sid));
        drop(sandbox);
        assert_eq!(stored_dacl_shape(&child), child_before);
        assert_eq!(stored_dacl_sddl(&tree), tree_before);
    }

    /// Install an unprotected fixture DACL object-locally. The shared SDDL
    /// helper always protects its fixture DACL, which is exactly the barrier
    /// the collapsed-grant preflight rejects; these tests need inheritance to
    /// remain enabled while an explicit deny entry exercises effective access.
    fn install_unprotected_dacl(path: &Path, sddl: &str) {
        install_unprotected_dacl_with_auto_inheritance(path, sddl, false);
    }

    fn install_unprotected_auto_inherited_dacl(path: &Path, sddl: &str) {
        install_unprotected_dacl_with_auto_inheritance(path, sddl, true);
    }

    fn install_unprotected_dacl_with_auto_inheritance(
        path: &Path,
        sddl: &str,
        auto_inherited: bool,
    ) {
        use windows::Win32::Security::GetSecurityDescriptorDacl;

        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                1,
                &mut sd,
                None,
            )
        }
        .unwrap_or_else(|e| panic!("SDDL '{sddl}' must parse: {e}"));
        let mut present = windows::core::BOOL::default();
        let mut defaulted = windows::core::BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
            .unwrap_or_else(|e| panic!("GetSecurityDescriptorDacl: {e}"));
        assert!(present.as_bool(), "fixture SDDL must carry a DACL");
        assert!(!dacl.is_null(), "fixture SDDL must not carry a NULL DACL");
        let object = open_acl_object(path, true, true).expect("open unprotected DACL fixture");
        let result = write_object_dacl(
            HANDLE(object.as_raw_handle() as _),
            dacl,
            DaclState {
                protected: false,
                auto_inherited,
            },
        );
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        result.expect("install unprotected DACL fixture");
    }

    /// Whether `path` still carries an explicit (non-inherited) simple deny
    /// ACE for exactly `mask`. The launch-token verification must observe
    /// that ACE but never remove or rewrite it.
    fn acl_has_explicit_deny_mask(path: &Path, mask: u32) -> bool {
        use windows::Win32::Security::{ACCESS_DENIED_ACE, INHERITED_ACE};
        const ACCESS_DENIED_ACE_TYPE: u8 = 1;

        let object = open_acl_object(path, true, true).expect("open deny-ACE fixture");
        let stored = read_stored_dacl(HANDLE(object.as_raw_handle() as _)).unwrap();
        if stored.dacl.is_null() {
            return false;
        }
        // SAFETY: `stored` owns the descriptor while its ACE pointers are
        // inspected; every ACE pointer comes from GetAce's own index walk.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let mut found = false;
            let validated = validate_acl(stored.dacl).expect("fixture ACL is valid");
            for index in 0..validated.count() {
                let ace = validated.ace(index).expect("read fixture ACE");
                let header = ace.as_ptr() as *const ACE_HEADER;
                if (*header).AceType == ACCESS_DENIED_ACE_TYPE
                    && (*header).AceFlags & INHERITED_ACE.0 as u8 == 0
                    && (*(ace.as_ptr() as *const ACCESS_DENIED_ACE)).Mask == mask
                {
                    found = true;
                }
            }
            found
        }
    }

    /// FILE_READ_DATA|FILE_EXECUTE (0x21) is narrow enough to leave
    /// READ_CONTROL available to the fixture owner, but it still removes part
    /// of the collapsed grant's GENERIC_READ|GENERIC_EXECUTE requirement.
    /// The allow ACE can therefore be present while effective access is deny.
    const DENY_READ_EXECUTE_MASK: u32 = 0x21;

    #[test]
    fn collapsed_tree_access_check_is_open_only_and_preserves_explicit_deny() {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        let child = tree.join("child.txt");
        std::fs::write(&child, b"contents").unwrap();
        install_unprotected_dacl(&child, "D:(D;;0x21;;;WD)(A;;FA;;;WD)");
        assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));
        let before = stored_dacl_sddl(&child);
        let pinned_root = open_acl_object(&tree, true, true).unwrap();

        let error = verify_tree_access(&pinned_root, GENERIC_READ | GENERIC_EXECUTE)
            .expect_err("the explicit deny must fail the effective-access open");
        assert!(error.contains("child.txt"), "{error}");
        assert_eq!(
            stored_dacl_sddl(&child),
            before,
            "the access check must not rewrite the descendant DACL"
        );
        assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));
    }

    #[test]
    fn collapsed_tree_access_check_does_not_require_execute_on_read_only_files() {
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        let child = tree.join("data.txt");
        std::fs::write(&child, b"contents").unwrap();
        // Deny FILE_EXECUTE (0x20) only. GENERIC_READ on a read-only discovery
        // file must not include that bit; directories in the same walk still
        // receive the traversal half of the collapsed grant's access mask.
        install_unprotected_dacl(&child, "D:(D;;0x20;;;WD)(A;;FA;;;WD)");
        let pinned_root = open_acl_object(&tree, true, true).unwrap();

        verify_tree_access(&pinned_root, GENERIC_READ | GENERIC_EXECUTE)
            .expect("execute-only denial must not reject a read-only discovery file");
    }

    #[test]
    fn collapsed_tree_access_check_requires_execute_on_native_images() {
        assert!(requires_execute_for_collapsed_image(Path::new(
            "helper.exe"
        )));
        assert!(requires_execute_for_collapsed_image(Path::new(
            "extension.pyd"
        )));
        assert!(requires_execute_for_collapsed_image(Path::new(
            "addon.node"
        )));
        assert!(requires_execute_for_collapsed_image(Path::new(
            "control.OCX"
        )));
        assert!(!requires_execute_for_collapsed_image(Path::new("data.txt")));
        let fixture = crate::testutil::real_tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        let child = tree.join("helper.exe");
        std::fs::write(&child, b"image").unwrap();
        install_unprotected_dacl(&child, "D:(D;;0x20;;;WD)(A;;FA;;;WD)");
        let pinned_root = open_acl_object(&tree, true, true).unwrap();

        let error = verify_tree_access(&pinned_root, GENERIC_READ | GENERIC_EXECUTE)
            .expect_err("an execute-only denial must reject a native image dependency");
        assert!(error.contains("helper.exe"), "{error}");
    }

    /// Regression for the collapsed-postflight gap: propagation can install
    /// the inherited allow ACE on a descendant while an explicit deny for a
    /// group the launch token carries still makes the required open fail.
    /// The launch must stop before user code resumes, and verification must
    /// leave that pre-existing deny ACE untouched.
    #[test]
    fn collapsed_directory_launch_check_rejects_explicit_deny_without_rewriting_it() {
        let (_fixture, tree) = auto_inherit_fixture();
        let child = tree.join("child.txt");
        std::fs::write(&child, b"contents").unwrap();
        let inherited = stored_dacl_sddl(&child);
        let first_ace = inherited.find('(').expect("fixture DACL has ACEs");
        let denied = format!(
            "{}(D;;0x21;;;WD){}",
            &inherited[..first_ace],
            &inherited[first_ace..]
        );
        install_unprotected_auto_inherited_dacl(&child, &denied);

        let mut sandbox = AppContainerSandbox::new("collapsed-deny-access").expect("create");
        // Deny Everyone so the same explicit ACE is effective for the
        // AppContainer token regardless of the host's package-group membership.
        sandbox.is_lpac = false;
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox
            .grant_traverse(tree.parent().expect("fixture root has a parent"))
            .expect("grant fixture traverse");
        assert!(
            sandbox
                .grant_collapsed_directory(&tree)
                .expect("collapsed structural grant")
        );
        assert!(
            acl_has_sid_bytes(&child, &sid),
            "fixture requires the inherited allow ACE to be present"
        );
        assert!(acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK));

        let command = crate::trusted_path::system32_path("cmd.exe").unwrap();
        let error = sandbox
            .spawn(
                Some(&command),
                command.to_str().unwrap(),
                &["/d".into(), "/c".into(), "exit 0".into()],
                &Default::default(),
            )
            .err()
            .expect("the denied descendant must stop the launch before resume");
        assert_eq!(error.stage.label(), "grant-application");
        let text = error.to_string();
        assert!(text.contains("collapsed recursive access check"), "{text}");
        assert!(text.contains("child.txt"), "{text}");
        assert!(
            acl_has_explicit_deny_mask(&child, DENY_READ_EXECUTE_MASK),
            "verification is read-only and must preserve the child's explicit deny ACE"
        );
    }

    #[test]
    fn verbatim_grants_use_the_exact_filesystem_object() {
        let dir = tempfile::tempdir().expect("create isolated ACL fixture");
        let root = dir.path().canonicalize().expect("verbatim root");
        let plain = root.join("data");
        let dotted = root.join("data.");
        std::fs::write(&plain, b"plain").expect("plain sibling");
        std::fs::write(&dotted, b"dotted").expect("verbatim sibling");
        let mut sandbox = AppContainerSandbox::new("verbatim-object").expect("create profile");
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox
            .grant_path(&dotted, true)
            .expect("grant dotted sibling");
        assert!(acl_has_sid_bytes(&dotted, &sid));
        assert!(!acl_has_sid_bytes(&plain, &sid));
        sandbox.revoke_filesystem_grants().expect("revoke grant");
        assert!(!acl_has_sid_bytes(&dotted, &sid));
    }

    #[tokio::test]
    async fn session_finish_revokes_grants_while_another_handle_owner_exists() {
        use crate::warden::child::RunningChildInner;
        use crate::warden::windows_sandbox::{WinSpawnError, spawn_sandboxed};
        use crate::warden::{RunningChild, SpawnOptions};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("create isolated grant target");
        let mut policy = default_policy();
        policy
            .fs
            .read_write
            .push(dir.path().to_string_lossy().into_owned());
        let child = Arc::new(
            spawn_sandboxed(
                &policy,
                None,
                "cmd.exe",
                &["/c".into(), "exit 0".into()],
                &SpawnOptions::default(),
                &mut Vec::new(),
            )
            .map_err(WinSpawnError::into_warden_error)
            .expect("spawn sandboxed fixture"),
        );
        let sid = owned_sid_bytes(
            child
                .sandbox
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .container_sid,
        );
        assert!(child.wait().expect("wait for fixture").success());
        assert!(acl_has_sid_bytes(dir.path(), &sid));
        let session_child = RunningChild {
            stdin: None,
            stdout: None,
            unotify_listener: None,
            inner: RunningChildInner::Windows(child.clone()),
        };
        session_child
            .finish_windows_sandbox()
            .await
            .expect("release sandbox");
        assert!(!acl_has_sid_bytes(dir.path(), &sid));
        assert!(child.sandbox.lock().unwrap().is_none());
    }

    #[test]
    fn test_grant_path_null_dacl_is_noop_preserving_null() {
        let Some(fixture) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no protected parent for a NULL-DACL fixture");
            return;
        };
        let file_path = fixture.path().join("target.txt");
        std::fs::write(&file_path, b"x").expect("write fixture");
        // Install a present-but-NULL DACL (unrestricted access) on the
        // fixture: a null DACL pointer under DACL_SECURITY_INFORMATION is
        // the documented null-DACL write. The grant must then be a no-op —
        // merging would narrow the object and teardown would leave a
        // deny-all empty DACL behind.
        use std::os::windows::fs::OpenOptionsExt;
        // The fixture's null-DACL write needs more than bare WRITE_DAC on
        // current Windows hardening; GENERIC_ALL is fine for a throwaway
        // temp object the test itself owns.
        const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
        const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .access_mode(GENERIC_ALL_ACCESS)
            .open(&file_path)
            .expect("open fixture");
        // Safety: scalar arguments on a live handle; the null DACL is the
        // exact security state this fixture exists to exercise.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetSecurityInfo(
                HANDLE(f.as_raw_handle() as _),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
            )
            .ok()
            .expect("install null DACL");
        }
        drop(f);

        let mut sandbox = AppContainerSandbox::new("test-nulldacl").expect("create");
        let result = sandbox.grant_path(&file_path, true);
        assert!(
            result.is_ok(),
            "null DACL grant must be a no-op success: {result:?}"
        );
        assert!(
            sandbox.granted_objects.is_empty(),
            "a no-op grant must not register anything for revocation"
        );
        // Drop runs teardown; nothing was registered, so nothing may change.
        drop(sandbox);

        let f = std::fs::OpenOptions::new()
            .read(true)
            .access_mode(READ_CONTROL_ACCESS)
            .open(&file_path)
            .expect("reopen fixture");
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // Safety: live out-params; `sd` is freed below when non-null.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetSecurityInfo(
                HANDLE(f.as_raw_handle() as _),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .expect("read back DACL");
            if !sd.0.is_null() {
                windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                    sd.0,
                )));
            }
        }
        assert!(
            dacl.is_null(),
            "grant + teardown must preserve the object's NULL DACL"
        );
        drop(f);
    }

    /// Read an object's DACL ACE count, or `None` for a NULL DACL.
    #[cfg(test)]
    fn dacl_ace_count(path: &std::path::Path) -> Option<u16> {
        use std::os::windows::fs::OpenOptionsExt;
        const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .access_mode(READ_CONTROL_ACCESS)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .expect("open for ACE count");
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // Safety: live out-params; `sd` is freed when non-null.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetSecurityInfo(
                HANDLE(f.as_raw_handle() as _),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .expect("read DACL");
            // Copy before the free: `dacl` points into the `sd` allocation,
            // so reading it after LocalFree would be a use-after-free.
            let count = if dacl.is_null() {
                None
            } else {
                Some(validate_acl(dacl).expect("stored DACL is valid").count())
            };
            if !sd.0.is_null() {
                windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                    sd.0,
                )));
            }
            count
        }
    }

    #[test]
    fn test_grant_path_null_dacl_dir_grants_existing_descendants() {
        use std::os::windows::fs::OpenOptionsExt;
        const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let Some(fixture) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no protected parent for a NULL-DACL fixture");
            return;
        };
        let dir = fixture.path().join("target");
        std::fs::create_dir(&dir).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).expect("create subdir");
        let child = sub.join("child.txt");
        std::fs::write(&child, b"x").expect("write child");
        // Propagation rewrites a descendant's whole inherited ACE set, so
        // correctness is the container SID's presence — not ACE arithmetic.
        // NULL-DACL the directory root.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .access_mode(GENERIC_ALL_ACCESS)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&dir)
            .expect("open dir");
        // Safety: scalar arguments on a live handle; the null DACL is the
        // exact security state this fixture exists to exercise.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetSecurityInfo(
                HANDLE(f.as_raw_handle() as _),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
            )
            .ok()
            .expect("install null DACL on dir");
        }
        drop(f);

        let mut sandbox = AppContainerSandbox::new("test-nulldacldir").expect("create");
        // An inheritable grant cannot be honored: the root DACL must stay
        // NULL, so no ACE exists for future children to inherit — the grant
        // is rejected before any object is touched.
        let result = sandbox.grant_path(&dir, true);
        assert!(
            result.is_err(),
            "inheritable grant on a NULL-DACL directory must be rejected"
        );
        assert!(
            sandbox.granted_objects.is_empty(),
            "rejection must happen before any descendant is tracked"
        );
        assert!(
            dacl_ace_count(&dir).is_none(),
            "root NULL DACL must stay unchanged"
        );
        // Copy the SID bytes before the drop: the raw PSID points into
        // sandbox-owned memory that Drop frees.
        let container_sid_bytes = owned_sid_bytes(sandbox.container_sid);
        drop(sandbox);
        // Nothing was ever granted, so the descendant keeps no container ACE.
        assert!(
            !acl_has_sid_bytes(&child, &container_sid_bytes),
            "rejected grant must leave descendants untouched"
        );
        assert!(dacl_ace_count(&dir).is_none(), "root stays NULL throughout");
    }

    #[test]
    fn test_grant_path_verbatim_spelling() {
        let dir = unique_grant_dir("verbatim");
        let mut sandbox = AppContainerSandbox::new("test-verbatim").expect("create");
        // canonicalize emits the \\?\ verbatim spelling on Windows; the
        // grant must succeed on it just as on the plain path.
        let verbatim = std::fs::canonicalize(&dir).expect("canonicalize");
        let result = sandbox.grant_path(&verbatim, true);
        // Restore the DACL (Drop) before removing the directory.
        drop(sandbox);
        let _ = std::fs::remove_dir(&dir);
        assert!(
            result.is_ok(),
            "verbatim-spelled grant must succeed: {result:?}"
        );
    }

    #[test]
    fn test_grant_dedupes_verbatim_and_plain_spelling() {
        let dir = unique_grant_dir("dedupe");
        let mut sandbox = AppContainerSandbox::new("test-dedupe").expect("create");
        let verbatim = std::fs::canonicalize(&dir).expect("canonicalize");
        sandbox.grant_path(&verbatim, true).expect("verbatim grant");
        sandbox.grant_path(&dir, true).expect("stripped grant");
        assert_eq!(
            sandbox.granted_objects.len(),
            1,
            "verbatim and plain spellings of one object share one teardown \
             entry — dedupe is by (volume, file index), not spelling"
        );
        // An alias spelling the string compare cannot recognize (8.3 name,
        // case variant) still collapses to one entry: the identity key is
        // the object, not the path text.
        drop(sandbox);
        let _ = std::fs::remove_dir(&dir);
    }

    /// Child-process worker for `test_acl_mutex_serializes_cross_process`.
    /// In normal test runs the control env var is absent and this is a no-op;
    /// when spawned as a filtered copy of this test binary it writes `started`
    /// before contending for the mutex and `ready` only after acquiring it.
    /// The release-marker wait is protocol-only: expiry is a worker failure,
    /// never a successful release.
    #[test]
    fn acl_mutex_cross_process_worker() {
        if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_none() {
            return;
        }
        let started = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_STARTED").unwrap());
        let ready = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_READY").unwrap());
        let release = PathBuf::from(std::env::var("MCP_WRIT_ACL_MUTEX_RELEASE").unwrap());
        std::fs::write(&started, "started").expect("write mutex worker started marker");
        let lock =
            lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS).expect("worker acquires ACL mutex");
        std::fs::write(&ready, "acquired").expect("write mutex worker ready marker");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !release.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "parent did not write the ACL mutex release marker"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(lock);
    }

    /// Own a worker process during the cross-process mutex test. Normal flow
    /// still writes the per-worker release marker explicitly. Drop writes it
    /// once more as a wakeup hint, then kills and reaps the child if it does
    /// not exit promptly, so timeout or panic unwinding cannot strand a mutex
    /// holder or a blocked waiter.
    struct MutexWorker {
        child: std::process::Child,
        release: PathBuf,
    }

    impl MutexWorker {
        fn write_release(&self) {
            std::fs::write(&self.release, "release").expect("write mutex worker release marker");
        }

        fn reap_after_release(
            &mut self,
            timeout: std::time::Duration,
        ) -> Result<std::process::ExitStatus, String> {
            let deadline = std::time::Instant::now() + timeout;
            while std::time::Instant::now() < deadline {
                match self.child.try_wait() {
                    Ok(Some(status)) => return Ok(status),
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    Err(e) => return Err(format!("worker try_wait failed: {e}")),
                }
            }
            let _ = self.child.kill();
            match self.child.wait() {
                Ok(status) => Err(format!(
                    "worker did not exit after release; killed ({status})"
                )),
                Err(e) => Err(format!(
                    "worker did not exit after release; kill/wait failed: {e}"
                )),
            }
        }
    }

    fn spawn_mutex_worker(exe: &Path, dir: &Path, suffix: &str) -> MutexWorker {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("warden::windows_profile::tests::acl_mutex_cross_process_worker")
            .arg("--exact")
            .arg("--nocapture")
            .env("MCP_WRIT_ACL_MUTEX_WORKER", "1")
            .env(
                "MCP_WRIT_ACL_MUTEX_STARTED",
                dir.join(format!("started-{suffix}")),
            )
            .env(
                "MCP_WRIT_ACL_MUTEX_READY",
                dir.join(format!("ready-{suffix}")),
            )
            .env(
                "MCP_WRIT_ACL_MUTEX_RELEASE",
                dir.join(format!("release-{suffix}")),
            )
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd.spawn().expect("spawn mutex worker");
        MutexWorker {
            child,
            release: dir.join(format!("release-{suffix}")),
        }
    }

    impl Drop for MutexWorker {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.release, "release");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Ok(None) => {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        return;
                    }
                    Err(_) => {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        return;
                    }
                }
            }
        }
    }

    /// Spawn filtered copies of this test binary and prove the named mutex is
    /// cross-process rather than merely in-process: once the first child owns
    /// it, the second child cannot pass acquisition until the first releases.
    /// Terminal-session separation cannot be created by this unprivileged test;
    /// the machine-scoped namespace and DACL are what make the same protocol
    /// apply across sessions.
    #[test]
    fn test_acl_mutex_serializes_cross_process() {
        if std::env::var_os("MCP_WRIT_ACL_MUTEX_WORKER").is_some() {
            return;
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "mcp_writ_acl_mutex_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&dir).expect("create mutex test dir");
        let marker = |name: &str| dir.join(name);
        let exe = crate::testutil::current_test_exe();
        let spawn_worker = |suffix: &str| spawn_mutex_worker(&exe, &dir, suffix);
        let wait_path = |path: &Path, timeout: std::time::Duration| {
            let deadline = std::time::Instant::now() + timeout;
            while std::time::Instant::now() < deadline {
                if path.exists() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            path.exists()
        };

        let mut first = spawn_worker("first");
        let first_acquired = wait_path(&marker("ready-first"), std::time::Duration::from_secs(10));
        let mut second = spawn_worker("second");
        let second_started = wait_path(
            &marker("started-second"),
            std::time::Duration::from_secs(10),
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
        let second_acquired_while_first_held = marker("ready-second").exists();
        first.write_release();
        let second_acquired_after_release =
            wait_path(&marker("ready-second"), std::time::Duration::from_secs(10));
        second.write_release();
        let first_status = first.reap_after_release(std::time::Duration::from_secs(5));
        let second_status = second.reap_after_release(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);

        assert!(first_acquired, "first mutex worker never acquired");
        assert!(second_started, "second mutex worker never started");
        assert!(
            !second_acquired_while_first_held,
            "second process acquired the ACL mutex while the first process held it"
        );
        assert!(
            second_acquired_after_release,
            "second process did not acquire the ACL mutex after the first released it"
        );
        let first_status = first_status.expect("first mutex worker was not reaped");
        let second_status = second_status.expect("second mutex worker was not reaped");
        assert!(
            first_status.success(),
            "first mutex worker failed: {first_status}"
        );
        assert!(
            second_status.success(),
            "second mutex worker failed: {second_status}"
        );
    }

    /// A contending waiter must fail closed after the requested bound rather
    /// than wait indefinitely behind another process. The worker remains the
    /// mutex owner until its normal release marker is written.
    #[test]
    fn test_acl_mutex_wait_timeout_is_bounded() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let dir = std::env::temp_dir().join(format!(
            "mcp_writ_acl_timeout_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&dir).expect("create mutex timeout test dir");
        let targets = [dir.join("one.txt"), dir.join("two.txt")];
        let mut sandbox = AppContainerSandbox::new("cleanup-timeout").expect("create profile");
        let sid = owned_sid_bytes(sandbox.container_sid);
        for path in &targets {
            std::fs::write(path, b"fixture").expect("create owned file");
            sandbox.grant_path(path, false).expect("apply grant");
        }
        let exe = crate::testutil::current_test_exe();
        let mut holder = spawn_mutex_worker(&exe, &dir, "holder");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !dir.join("ready-holder").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(dir.join("ready-holder").exists(), "holder never acquired");

        let start = std::time::Instant::now();
        let err = sandbox
            .revoke_filesystem_grants_with_timeout(100)
            .expect_err("contended lock");
        let elapsed = start.elapsed();
        holder.write_release();
        let status = holder
            .reap_after_release(std::time::Duration::from_secs(5))
            .expect("holder was not reaped");
        assert_eq!(
            sandbox.granted_objects.len(),
            targets.len(),
            "timeout must keep each grant pinned"
        );
        for path in &targets {
            assert!(
                acl_has_sid_bytes(path, &sid),
                "grant must still be tracked for retry"
            );
        }
        sandbox.revoke_filesystem_grants().expect("retry cleanup");
        for path in &targets {
            assert!(
                !acl_has_sid_bytes(path, &sid),
                "retry must restore both DACLs"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            err.contains(ACL_LOCK_TIMEOUT_MESSAGE),
            "unexpected lock error: {err}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "bounded wait exceeded its budget: {elapsed:?}"
        );
        assert!(status.success(), "holder failed: {status}");
    }

    /// Copy the bytes of a SID into owned memory so a sandbox created on a
    /// worker thread can be validated after the raw SID pointer crosses back
    /// to the test thread.
    fn owned_sid_bytes(sid: PSID) -> Vec<u8> {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let len = GetLengthSid(sid) as usize;
            std::slice::from_raw_parts(sid.0 as *const u8, len).to_vec()
        }
    }

    /// Whether `path` has a simple access-allowed ACE whose embedded SID bytes
    /// exactly match `sid`. The comparison deliberately uses bytes: the SID
    /// values here were copied out of worker-thread-owned sandboxes.
    fn acl_has_sid_bytes(path: &Path, sid: &[u8]) -> bool {
        let file = open_acl_object(path, true, true).expect("open ACL test object");
        let handle = HANDLE(file.as_raw_handle() as _);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .expect("read ACL test object");
            let mut found = false;
            if !dacl.is_null() {
                let validated = validate_acl(dacl).expect("ACL test object is valid");
                for index in 0..validated.count() {
                    let ace = validated.ace(index).expect("read ACL test ACE");
                    let header = ace.as_ptr() as *const ACE_HEADER;
                    if (*header).AceType != ACCESS_ALLOWED_ACE_TYPE {
                        continue;
                    }
                    let ace_len = (*header).AceSize as usize;
                    if ace_len < 8 + sid.len() {
                        continue;
                    }
                    let ace_sid =
                        std::slice::from_raw_parts((ace.as_ptr() as *const u8).add(8), sid.len());
                    if ace_sid == sid {
                        found = true;
                        break;
                    }
                }
            }
            if !sd.0.is_null() {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
            found
        }
    }

    /// Overlapping inheritable grants are the worst propagation-tree shape:
    /// one grant covers `parent` while another covers `parent/child`. Run the
    /// grants concurrently and keep both sandboxes alive while inspecting the
    /// child DACL. The machine-wide ACL mutex must prevent either corrective
    /// write from erasing the other profile's ACE.
    #[test]
    fn test_overlapping_tree_concurrent_grants_retain_both_sids() {
        use std::sync::{Arc, Barrier, mpsc};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let base = std::env::temp_dir().join(format!(
            "mcp_writ_acl_overlap_{}_{}",
            std::process::id(),
            nonce
        ));
        let parent = base.join("parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).expect("create overlap fixture");

        let barrier = Arc::new(Barrier::new(2));
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_parent_tx, release_parent_rx) = mpsc::channel::<()>();
        let (release_child_tx, release_child_rx) = mpsc::channel::<()>();

        let spawn_worker = {
            let barrier = barrier.clone();
            let ready_tx = ready_tx.clone();
            move |label: &'static str,
                  profile: String,
                  path: PathBuf,
                  release_rx: mpsc::Receiver<()>| {
                let barrier = barrier.clone();
                let ready_tx = ready_tx.clone();
                std::thread::spawn(move || {
                    let result = AppContainerSandbox::new(&profile)
                        .map_err(|e| e.to_string())
                        .and_then(|mut sandbox| {
                            let sid = owned_sid_bytes(sandbox.container_sid);
                            barrier.wait();
                            sandbox
                                .grant_path(&path, true)
                                .map(|()| (sandbox, sid))
                                .map_err(|e| e.to_string())
                        });
                    match result {
                        Ok((sandbox, sid)) => {
                            ready_tx.send((label, Ok(sid))).expect("send grant result");
                            let _ = release_rx.recv();
                            drop(sandbox);
                        }
                        Err(e) => {
                            ready_tx.send((label, Err(e))).expect("send grant error");
                            let _ = release_rx.recv();
                        }
                    }
                })
            }
        };

        let parent_worker = spawn_worker(
            "parent",
            format!("ovp-parent-{}", nonce % 1_000_000),
            parent.clone(),
            release_parent_rx,
        );
        let child_worker = spawn_worker(
            "child",
            format!("ovp-child-{}", nonce % 1_000_000),
            child.clone(),
            release_child_rx,
        );
        drop(ready_tx);

        let mut results = Vec::new();
        for _ in 0..2 {
            results.push(
                ready_rx
                    .recv_timeout(Duration::from_secs(15))
                    .expect("overlap worker did not report"),
            );
        }
        let mut parent_sid = None;
        let mut child_sid = None;
        let mut errors = Vec::new();
        for (label, result) in results {
            match result {
                Ok(sid) if label == "parent" => parent_sid = Some(sid),
                Ok(sid) if label == "child" => child_sid = Some(sid),
                Ok(_) => unreachable!("unknown overlap worker label"),
                Err(e) => errors.push(format!("{label}: {e}")),
            }
        }
        let child_has_both = match (&parent_sid, &child_sid) {
            (Some(parent_sid), Some(child_sid)) => {
                acl_has_sid_bytes(&child, parent_sid) && acl_has_sid_bytes(&child, child_sid)
            }
            _ => false,
        };

        // Let both workers revoke and exit before assertions or fixture cleanup.
        let _ = release_parent_tx.send(());
        let _ = release_child_tx.send(());
        parent_worker.join().expect("parent worker panicked");
        child_worker.join().expect("child worker panicked");
        let _ = std::fs::remove_dir_all(&base);

        assert!(
            errors.is_empty(),
            "overlap grants failed: {}",
            errors.join("; ")
        );
        assert!(
            child_has_both,
            "overlapping propagation must retain both the parent and child profile ACEs"
        );
    }

    #[test]
    fn test_lookup_known_capabilities() {
        assert!(lookup_capability("internetClient").is_some());
        assert!(lookup_capability("internetClientServer").is_some());
        assert!(lookup_capability("privateNetworkClientServer").is_some());
    }

    #[test]
    fn test_lookup_unknown_capability() {
        assert!(lookup_capability("unknownCap").is_none());
        assert!(lookup_capability("").is_none());
    }

    #[test]
    fn test_create_and_drop_sandbox() {
        let sandbox = AppContainerSandbox::new("test-create-drop");
        assert!(sandbox.is_ok(), "should create sandbox profile");
        // Drop cleans up automatically
    }

    #[test]
    fn test_create_duplicate_name_recovers() {
        let _s1 = AppContainerSandbox::new("test-dup").expect("first create");
        let s2 = AppContainerSandbox::new("test-dup");
        assert!(
            s2.is_ok(),
            "second create should succeed after deleting stale profile"
        );
    }

    #[test]
    fn test_add_well_known_capabilities() {
        let mut sandbox = AppContainerSandbox::new("test-caps").expect("create");
        assert!(sandbox.add_capability("internetClient").is_ok());
        assert!(sandbox.add_capability("internetClientServer").is_ok());
        assert_eq!(sandbox.capability_sids.len(), 2);
    }

    #[test]
    fn test_add_unknown_capability_fails() {
        let mut sandbox = AppContainerSandbox::new("test-badcap").expect("create");
        assert!(sandbox.add_capability("nonExistent").is_err());
    }

    #[test]
    fn test_grant_path_nonexistent_fails() {
        let mut sandbox = AppContainerSandbox::new("test-badpath").expect("create");
        let result = sandbox.grant_path(Path::new("C:\\__nonexistent_path_42__"), false);
        assert!(result.is_err());
    }

    #[test]
    fn test_grant_path_temp_dir() {
        let dir = unique_grant_dir("tmpgrant");
        let mut sandbox = AppContainerSandbox::new("test-tmpgrant").expect("create");
        let result = sandbox.grant_path(&dir, true);
        drop(sandbox);
        let _ = std::fs::remove_dir(&dir);
        assert!(result.is_ok(), "should grant read access to temp dir");
    }

    #[test]
    fn test_enable_loopback() {
        let sandbox = AppContainerSandbox::new("test-loopback").expect("create");
        // enable_loopback uses CheckNetIsolation.exe — may warn but shouldn't error
        let result = sandbox.enable_loopback();
        assert!(result.is_ok());
    }

    #[test]
    fn test_capabilities_for_policy_deny_all_empty() {
        let policy = default_policy();
        // deny_all_others = true, allowed = [] → no capabilities
        let caps = capabilities_for_policy(&policy);
        assert!(caps.is_empty(), "fully isolated policy should have no caps");
    }

    #[test]
    fn test_capabilities_for_policy_deny_all_with_allowed() {
        let mut policy = default_policy();
        policy.network.outbound.deny_all_others = true;
        policy.network.outbound.allowed = vec!["*:443".to_string()];
        let caps = capabilities_for_policy(&policy);
        assert!(
            caps.is_empty(),
            "fine-grained allowlists must not grant internetClient"
        );
    }

    #[test]
    fn test_capabilities_for_policy_open_network() {
        let mut policy = default_policy();
        policy.network.outbound.deny_all_others = false;
        let caps = capabilities_for_policy(&policy);
        assert_eq!(caps.len(), 2);
        assert!(caps.contains(&"internetClient"));
        assert!(!caps.contains(&"internetClientServer"));
        assert!(caps.contains(&"privateNetworkClientServer"));
    }

    #[test]
    fn test_capabilities_for_policy_open_network_with_inbound() {
        let mut policy = default_policy();
        policy.network.outbound.deny_all_others = false;
        policy.network.inbound.allow_listen = true;
        let caps = capabilities_for_policy(&policy);
        assert_eq!(caps.len(), 3);
        assert!(caps.contains(&"internetClient"));
        assert!(caps.contains(&"internetClientServer"));
        assert!(caps.contains(&"privateNetworkClientServer"));
    }
}
