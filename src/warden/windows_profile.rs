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
use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
#[cfg(test)]
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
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
    CreateMutexExW, MUTEX_MODIFY_STATE, OpenMutexW, ReleaseMutex, SYNCHRONIZATION_SYNCHRONIZE,
    WaitForSingleObject,
};
use windows::core::HSTRING;

use crate::error::{SandboxStage, WardenError};
use crate::policy::Policy;
use crate::policy::validator::DenyNames;

mod recovery;
mod shared;
pub use recovery::recover_host_appcontainers;
pub(crate) use recovery::{active_store as active_recovery_store, is_recovery_store};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

mod access;
mod acl;
mod ambient;
mod capabilities;
mod journal;
mod lifecycle;
mod listener;
mod tree;

pub(in crate::warden) use access::scan_identity_for_path;
#[cfg(test)]
pub(crate) use access::{
    set_collapsed_grant_prewrite_hook, set_late_collapsed_reconciliation_hook,
};
pub(in crate::warden) use ambient::{ContainerSids, PackageAccess, package_access, usable_by_user};
#[cfg(test)]
pub(super) use capabilities::capability_sid_string;
pub(super) use capabilities::{capabilities_for_policy, lpac_enabled};
pub(crate) use shared::SharedGrants;
pub(in crate::warden) use shared::{GrantKey, GrantNote};
pub(crate) use tree::requires_execute_for_native_image;

use access::{CollapsedAccess, ExistingAccess};
use acl::GrantedObject;
use capabilities::OwnedSid;
use lifecycle::{DeferredProfile, delete_owned_profile, revoke_objects_reusing_completed_work};
use shared::SharedGrant;
use tree::acl_object_identity;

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

/// Why crash recovery cannot name every grant of a launch; empty while it can.
/// Shared, because the sandbox may move to a cleanup owner before the launch
/// is reported.
pub(in crate::warden) type RecordGap = std::sync::Arc<std::sync::OnceLock<String>>;

pub struct AppContainerSandbox {
    /// Whether the launched process must not start others.
    pub(in crate::warden) no_children: bool,
    /// Whether the launched process gets out only through the CONNECT proxy,
    /// and what it is told about that.
    pub(in crate::warden) behind_proxy: bool,
    pub(in crate::warden) proxy_env: super::env::EnvChanges,
    /// Approved canonical policy targets and their traverse-only parents.
    /// Held through the launch-time ACL writes.
    pub(in crate::warden) launch_pins: crate::policy::grant_binding::windows::LaunchPins,
    /// Unique profile name (used for identification and cleanup).
    pub(in crate::warden) profile_name: String,
    profile_deleted: bool,
    /// Whom the entries give access: the container SID allocated by Windows,
    /// to be freed with `FreeSid`, or `grant_sid`.
    container_sid: PSID,
    /// Set where this stands for a [`SharedGrant`] and no profile exists.
    grant_sid: Option<OwnedSid>,
    /// The grants this container uses together with others.
    shared: Vec<std::sync::Arc<SharedGrant>>,
    /// Where the containers of one server find each other's grants.
    pub(in crate::warden) siblings: Option<std::sync::Arc<SharedGrants>>,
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
    /// Names every object above to the next host invocation, should this
    /// process end without its teardown. `None` outside the host CLI, or when
    /// the recovery store is unusable.
    journal: Option<journal::GrantJournal>,
    pub(in crate::warden) record_gap: RecordGap,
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
    file_scan_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    directory_scan_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    /// Policy filesystem denies that discovery-derived grants must enforce
    /// against the pinned object's resolved spelling. Policy paths receive
    /// the same list as an explicit `grant_access_impl` argument; discovery
    /// targets are planned after policy merging, so the sandbox carries the
    /// list for their carved, collapsed, and listing ACE writes.
    discovery_denied_paths: Vec<String>,
    deny_names: DenyNames,
    collapsed_identity_validation: bool,
    carved_identity_validation: bool,
    directory_identity_validation: bool,
    runtime_image: Option<std::fs::File>,
    /// Maintained subtotal of descendant pins across `granted_objects` —
    /// kept constant-time because large collapsed trees make a full scan of
    /// every propagated vector itself a capacity-costly operation. Updated
    /// whenever pins are added, revoked, or transferred.
    pub(in crate::warden) propagated_pin_count: usize,
    /// Maintained subtotal of `existing_access` entries that own a separate
    /// file handle. Grant-backed entries reuse their ACL pin and cost no
    /// additional retained object.
    owned_existing_access_count: usize,
    /// Whether the latest collapsed grant attempt reached its first ACL write.
    /// Exact-scan fallback may use a pre-write failure, but must not treat a
    /// partially written recursive grant as an untouched tree.
    last_collapsed_grant_mutated: bool,
    /// A sandbox is single-use: the pre-resume access checks consume their
    /// handles and verification state, so a second spawn attempt could not
    /// rerun them. Retrying a failed launch means building a fresh sandbox.
    pub(in crate::warden) spawn_attempted: bool,
}

#[cfg(test)]
mod tests;
