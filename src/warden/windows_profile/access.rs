//! Grant-state bookkeeping and AppContainer access checks.

use super::acl::*;
use super::capabilities::*;
use super::lifecycle::{
    DeferredProfile, delete_owned_profile, revoke_objects_with_resource_overhead,
};
use super::tree::*;
use super::*;
use crate::enforcement::FsAccess;
use crate::execution::TargetOs;
use crate::policy::isolation::carve::PieceKind;

/// Ask the kernel whether the suspended process's image section came from
/// this FILE_EXECUTE handle. A path string could already name another file.
pub(super) fn verify_process_image(
    process: HANDLE,
    expected: &std::fs::File,
) -> std::io::Result<()> {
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

fn warn_unrecorded(gap: &RecordGap, error: &std::io::Error) {
    // The first reason stands for the launch; the log has every one.
    let _ = gap.set(error.to_string());
    tracing::warn!(
        "temporary file permissions of this launch are not recorded for recovery, \
         and stay behind if the process is killed: {error} \
         (start mcp-writ in a writable directory, or set MCP_WRIT_ACL_RECOVERY_DIR)"
    );
}

/// A journal for a launch to come, where launches keep one.
fn opened_journal(gap: &RecordGap) -> Option<journal::GrantJournal> {
    if !recovery::host_cli() {
        return None;
    }
    journal::GrantJournal::open()
        .map_err(|e| warn_unrecorded(gap, &e))
        .ok()
}

/// `journal` once it names whom the entries will give access.
fn begun(
    journal: Option<journal::GrantJournal>,
    grantee: &recovery::Grantee,
    gap: &RecordGap,
) -> Option<journal::GrantJournal> {
    let mut journal = journal?;
    match journal.begin(grantee) {
        Ok(()) => Some(journal),
        Err(e) => {
            warn_unrecorded(gap, &e);
            journal.discard();
            None
        }
    }
}

/// Threads that share the pre-resume access check of one launch.
const MAX_ACCESS_CHECK_THREADS: usize = 8;
/// Below this many targets another thread costs more than it saves.
const MIN_ACCESS_CHECKS_PER_THREAD: usize = 64;

enum ExistingAccessBacking {
    Owned(std::fs::File),
    Grant(usize),
}

pub(super) struct ExistingAccess {
    path: PathBuf,
    backing: ExistingAccessBacking,
    required: u32,
    checked: Option<Result<(), String>>,
}

impl ExistingAccess {
    /// Called only on the dedicated thread impersonating the launch token.
    fn verify(&self, pinned_file: &std::fs::File) -> Result<(), WardenError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        let error = |detail| WardenError::sandbox_setup(SandboxStage::Apply, detail);
        let path = self.path.display();
        let checked = std::fs::OpenOptions::new()
            .access_mode(self.required)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&self.path)
            .map_err(|e| error(format!("AppContainer access to '{path}': {e}")))?;
        let identity = acl_object_identity(pinned_file)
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
pub(super) struct CollapsedAccess {
    path: PathBuf,
    file: std::fs::File,
    required: u32,
    grant_index: usize,
}

#[cfg(test)]
thread_local! {
    static LATE_COLLAPSED_RECONCILIATION_HOOK: std::cell::RefCell<
        Option<Box<dyn FnMut()>>,
    > = std::cell::RefCell::new(None);
    static COLLAPSED_GRANT_PREWRITE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::new(None);
    static GRANT_ACL_LOCK_TIMEOUT_OVERRIDE: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_late_collapsed_reconciliation_hook(hook: Option<Box<dyn FnMut()>>) {
    LATE_COLLAPSED_RECONCILIATION_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
pub(crate) fn set_collapsed_grant_prewrite_hook(hook: Option<Box<dyn FnMut()>>) {
    COLLAPSED_GRANT_PREWRITE_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
pub(crate) fn set_grant_acl_lock_timeout_override_for_test(timeout_ms: Option<u32>) {
    GRANT_ACL_LOCK_TIMEOUT_OVERRIDE.with(|slot| slot.set(timeout_ms));
}

#[cfg(test)]
fn grant_acl_lock_timeout_ms() -> u32 {
    GRANT_ACL_LOCK_TIMEOUT_OVERRIDE.with(|slot| slot.get().unwrap_or(ACL_LOCK_WAIT_TIMEOUT_MS))
}

#[cfg(not(test))]
fn grant_acl_lock_timeout_ms() -> u32 {
    ACL_LOCK_WAIT_TIMEOUT_MS
}

impl CollapsedAccess {
    /// Called only on the dedicated thread impersonating the launch token.
    fn verify(&self) -> Result<(), String> {
        let checked = open_verification_directory_with_access(&self.path, self.required)
            .map_err(|e| format!("open directory {}: {e}", self.path.display()))?;
        // Both identity queries must SUCCEED and agree: comparing the
        // Option values directly would pass `None == None` — two failed
        // identity queries are not proof the reopened root is the pinned
        // root.
        let pinned = acl_object_identity(&self.file).ok_or_else(|| {
            format!(
                "cannot identify pinned collapsed discovery grant '{}'",
                self.path.display()
            )
        })?;
        if acl_object_identity(&checked) != Some(pinned) {
            return Err(format!(
                "collapsed discovery grant '{}' changed before launch",
                self.path.display()
            ));
        }
        verify_tree_access(&self.path, &self.file, self.required)?;
        let rechecked = open_verification_directory_with_access(&self.path, self.required)
            .map_err(|e| format!("reopen directory {}: {e}", self.path.display()))?;
        if acl_object_identity(&rechecked) != Some(pinned) {
            return Err(format!(
                "collapsed discovery grant '{}' changed during verification",
                self.path.display()
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum GrantTarget {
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
    /// A place of a version 4 worker, by its path with the links resolved.
    Worker {
        kind: PieceKind,
        /// What the scan saw there. `None` for a range it did not split.
        scanned: Option<crate::fspriv::FileIdentity>,
        executable: bool,
    },
}

impl GrantTarget {
    fn shape(self) -> TreeShape {
        match self {
            Self::CollapsedDirectory => TreeShape::Collapsed,
            Self::Worker {
                executable: false, ..
            } => TreeShape::FolderExecute,
            _ => TreeShape::Uniform,
        }
    }
}

/// Whether `file`, opened from `path`, is still what the scan of a worker's
/// range saw there. The path has no links, so neither may the object's own.
fn check_worker_object(
    file: &std::fs::File,
    path: &Path,
    kind: PieceKind,
    scanned: Option<crate::fspriv::FileIdentity>,
) -> Result<(), WardenError> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let changed = |detail: String| WardenError::ScannedPathChanged {
        path: path.to_path_buf(),
        detail,
    };
    let metadata = file.metadata().map_err(|e| changed(e.to_string()))?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(changed("it is a link now".to_string()));
    }
    if metadata.is_dir() == (kind == PieceKind::File) {
        return Err(changed("a file and a folder were exchanged".to_string()));
    }
    let real = crate::fspriv::real_path_of(file).map_err(|e| changed(e.to_string()))?;
    if !crate::fsoverlap::path_spellings_equal(&real, path) {
        return Err(changed(format!("it leads to '{}' now", real.display())));
    }
    if let Some(scanned) = scanned {
        let now = crate::fspriv::file_identity(file).map_err(|e| changed(e.to_string()))?;
        if now != scanned {
            return Err(changed("it is another object now".to_string()));
        }
    }
    Ok(())
}

/// Look up scan identity evidence by the same spelling normalization used
/// for discovery paths. Canonical scan entries often carry a verbatim prefix
/// while a launch/policy spelling does not; the object-identity comparison
/// after this lookup is the authority that prevents a spelling collision
/// from validating a different object.
pub(in crate::warden) fn scan_identity_for_path<'a>(
    identities: &'a std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    path: &Path,
) -> Option<&'a crate::fspriv::FileIdentity> {
    if let Some(identity) = identities.get(path) {
        return Some(identity);
    }
    let mut matcher = crate::fsoverlap::SpellingMatcher::new(path);
    identities
        .iter()
        .find(|(scan_path, _)| matcher.matches(scan_path))
        .map(|(_, identity)| identity)
}

fn open_share_checked_rename_pin(path: &Path, access: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .access_mode(access)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

fn open_rename_stable_pin(path: &Path) -> std::io::Result<std::fs::File> {
    let mut detail = "no rename-pinning data access was available".to_string();
    for access in [
        FILE_LIST_DIRECTORY,
        FILE_TRAVERSE,
        FILE_WRITE_DATA,
        FILE_APPEND_DATA,
        DELETE,
    ] {
        match open_share_checked_rename_pin(path, access) {
            Ok(file) => return Ok(file),
            Err(e) => detail = format!("access 0x{access:x}: {e}"),
        }
    }
    Err(std::io::Error::other(detail))
}

fn pin_target_against_rename(
    file: &std::fs::File,
    identity: (u64, u64),
    path_str: &str,
) -> Result<std::fs::File, WardenError> {
    const ATTEMPTS: usize = 8;
    let mut detail = "the target path never stabilized".to_string();
    for attempt in 0..ATTEMPTS {
        let current = crate::fspriv::real_path_of(file).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("resolve pinned ACL target '{path_str}' before rename pinning: {e}"),
            )
        })?;
        match open_rename_stable_pin(&current) {
            Ok(pin) if acl_object_identity(&pin) == Some(identity) => return Ok(pin),
            Ok(_) => {
                detail = format!(
                    "'{}' moved while its rename pin was opened",
                    current.display()
                );
            }
            Err(e) => {
                detail = format!("open rename pin for '{}': {e}", current.display());
            }
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    Err(WardenError::sandbox_setup(
        SandboxStage::Apply,
        format!("ACL grant for '{path_str}': cannot pin the target against rename: {detail}"),
    ))
}

fn pin_target_at_path_against_rename(
    file: &std::fs::File,
    identity: (u64, u64),
    path: &Path,
) -> Result<std::fs::File, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| format!("invalid scheduled root path encoding: {}", path.display()))?;
    let pin = pin_target_against_rename(file, identity, path_str).map_err(|e| e.to_string())?;
    let current = crate::fspriv::real_path_of(file)
        .map_err(|e| format!("resolve retained collapsed root '{}': {e}", path.display()))?;
    if !crate::fsoverlap::path_spellings_equal(&current, path) {
        return Err(format!(
            "scheduled root '{}' now resolves to '{}'",
            path.display(),
            current.display()
        ));
    }
    Ok(pin)
}

fn deny_overlaps_resolved_target(
    denied_paths: &[String],
    names: DenyNames,
    target_is_recursive: bool,
    target_is_dir: bool,
    resolved_spelling: &str,
) -> bool {
    let deny_spellings = |denied: &String| {
        let mut spellings = vec![denied.clone()];
        let parts = if names == DenyNames::Whole {
            crate::fsoverlap::resolve_deny_pattern_parts(denied)
        } else {
            crate::fsoverlap::resolve_deny_names_parts(denied)
        };
        if let Some(resolved_deny) = parts
            .map(|parts| parts.into_path().to_string_lossy().into_owned())
            .filter(|spelling| spelling != denied)
        {
            spellings.push(resolved_deny);
        }
        spellings
    };
    if target_is_recursive && target_is_dir {
        denied_paths.iter().any(|denied| {
            deny_spellings(denied).iter().any(|denied| {
                crate::policy::validator::deny_can_match_below(
                    denied,
                    resolved_spelling,
                    TargetOs::Windows,
                    names,
                )
            })
        })
    } else {
        denied_paths.iter().any(|denied| {
            deny_spellings(denied).iter().any(|denied| {
                crate::policy::validator::deny_covers(
                    denied,
                    resolved_spelling,
                    TargetOs::Windows,
                    names,
                )
            })
        })
    }
}

/// Name a grant in the journal: its root together with the descendants passed
/// to each call. Call before the first DACL write of any of them.
fn recorder<'a>(
    journal: &'a mut Option<journal::GrantJournal>,
    gap: &RecordGap,
    grant: &GrantedObject,
) -> impl FnMut(&[PropagatedObject]) -> Result<(), String> + use<'a> {
    let mut target = journal.as_mut().and_then(|journal| {
        // Without a local volume identity recovery could never find the
        // object again; teardown by handle is unaffected.
        recovery::GrantId::from_pin(grant)
            .map_err(|e| warn_unrecorded(gap, &e))
            .ok()
            .map(|id| (journal, id))
    });
    move |descendants| {
        target.as_mut().map_or(Ok(()), |(journal, id)| {
            journal
                .record(id, descendants)
                .map_err(|e| format!("record the grant for crash recovery: {e}"))
        })
    }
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
        super::super::cleanup_executor::prepare().map_err(|e| {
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
        recovery::wait_before_launch();
        let record_gap = RecordGap::default();
        let journal = opened_journal(&record_gap);
        let description = "Sandboxed MCP server process";
        let mut attempts = 0;
        let (profile_name, container_sid) = loop {
            let unique = &uuid::Uuid::now_v7().simple().to_string()[20..];
            let name_budget = 50 - "mcp-writ--".len() - unique.len();
            let display_stem: String = name.chars().take(name_budget).collect();
            // The identifier accepts ASCII alphanumerics, `-`, and `_`.
            // Normalize only that machine identifier; the display name keeps
            // the caller's original text. Already-valid stems are unchanged.
            let identifier_stem: String = display_stem
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let profile_name = format!("mcp-writ-{identifier_stem}-{unique}");
            let display = format!("MCP Writ: {display_stem}");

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
                        if let Some(journal) = journal {
                            journal.discard();
                        }
                        return Err(WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("CreateAppContainerProfile failed: {e}"),
                        ));
                    }
                }
            }
        };

        let grantee = recovery::Grantee::Profile(&profile_name);
        let journal = begun(journal, &grantee, &record_gap);
        Ok(Self::with(
            profile_name,
            container_sid,
            None,
            journal,
            record_gap,
        ))
    }

    /// The entries of a [`SharedGrant`]. There is no profile, so no process
    /// can be started in it.
    pub(super) fn for_shared_grant() -> Result<Self, WardenError> {
        let failed = |what: &str, e| {
            WardenError::sandbox_setup(SandboxStage::Prepare, format!("{what}: {e}"))
        };
        super::super::cleanup_executor::prepare()
            .map_err(|e| failed("prepare Windows cleanup", e))?;
        recovery::wait_before_launch();
        let sid = OwnedSid::of_our_own().map_err(|e| failed("make a capability SID", e))?;
        let record_gap = RecordGap::default();
        let journal = opened_journal(&record_gap);
        let journal = begun(journal, &recovery::Grantee::Sid(&sid.buffer), &record_gap);
        // The SID stays where it is when its owner moves.
        let psid = sid.as_psid();
        Ok(Self::with(
            String::new(),
            psid,
            Some(sid),
            journal,
            record_gap,
        ))
    }

    fn with(
        profile_name: String,
        container_sid: PSID,
        grant_sid: Option<OwnedSid>,
        journal: Option<journal::GrantJournal>,
        record_gap: RecordGap,
    ) -> Self {
        AppContainerSandbox {
            launch_pins: Default::default(),
            no_children: false,
            behind_proxy: false,
            proxy_env: Vec::new(),
            profile_name,
            profile_deleted: grant_sid.is_some(),
            container_sid,
            grant_sid,
            shared: Vec::new(),
            siblings: None,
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
            journal,
            record_gap,
            grant_indices: Default::default(),
            existing_access: Vec::new(),
            collapsed_access: Vec::new(),
            collapsed_access_results: Vec::new(),
            collapsed_scan_identities: std::collections::HashMap::new(),
            file_scan_identities: std::collections::HashMap::new(),
            directory_scan_identities: std::collections::HashMap::new(),
            discovery_denied_paths: Vec::new(),
            deny_names: DenyNames::Whole,
            collapsed_identity_validation: false,
            carved_identity_validation: false,
            directory_identity_validation: false,
            runtime_image: None,
            propagated_pin_count: 0,
            owned_existing_access_count: 0,
            last_collapsed_grant_mutated: false,
            spawn_attempted: false,
        }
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
    #[cfg(test)]
    pub fn grant_path(&mut self, path: &Path, read_only: bool) -> Result<(), WardenError> {
        self.grant_path_with_denied_paths(path, read_only, &[])
    }

    /// Grant a policy path while enforcing the deny list against the object
    /// the opened handle actually resolved to. The pathname-only intent check
    /// cannot see a final symlink target or a file/directory type change.
    pub(in crate::warden) fn grant_path_with_denied_paths(
        &mut self,
        path: &Path,
        read_only: bool,
        denied_paths: &[String],
    ) -> Result<(), WardenError> {
        let access_mask = if read_only {
            GENERIC_READ | GENERIC_EXECUTE
        } else {
            FILE_DATA_WRITE
        };
        self.grant_access_impl(
            path,
            access_mask,
            GrantTarget::PolicyPath,
            false,
            false,
            Some(denied_paths),
        )
        .map(|_| ())
    }

    /// Grant one place of a version 4 worker. `path` has its links resolved
    /// and is refused when it no longer names what the scan saw. Only
    /// [`FsAccess::Execute`] lets the server start programs from files.
    pub(in crate::warden) fn grant_worker_object(
        &mut self,
        path: &Path,
        kind: PieceKind,
        scanned: Option<crate::fspriv::FileIdentity>,
        access: FsAccess,
    ) -> Result<(), WardenError> {
        let executable = access == FsAccess::Execute;
        let rights = if access == FsAccess::ReadWrite {
            FILE_DATA_WRITE
        } else {
            GENERIC_READ | GENERIC_EXECUTE
        };
        let mask = match kind {
            PieceKind::List => {
                FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
            }
            PieceKind::File if !executable => without_execute(rights),
            PieceKind::File | PieceKind::Tree => rights,
        };
        let target = GrantTarget::Worker {
            kind,
            scanned,
            executable,
        };
        self.grant_access(path, mask, target).map(|_| ())
    }

    /// Use the grant for `key` together with the other containers of the
    /// server. The first one that asks adds the entries with `write`.
    pub(in crate::warden) fn use_shared_grant(
        &mut self,
        siblings: &SharedGrants,
        key: GrantKey,
        write: impl FnOnce(&mut AppContainerSandbox) -> Result<GrantNote, WardenError>,
    ) -> Result<GrantNote, WardenError> {
        let pins = &mut self.launch_pins;
        let (grant, note) = siblings.obtain(key, |entries| {
            // They tell whether a path is still the approved one.
            std::mem::swap(&mut entries.launch_pins, pins);
            let result = write(entries);
            std::mem::swap(&mut entries.launch_pins, pins);
            result
        })?;
        if let Some(reason) = grant.record_gap() {
            let _ = self.record_gap.set(reason);
        }
        if !self
            .shared
            .iter()
            .any(|held| std::sync::Arc::ptr_eq(held, &grant))
        {
            self.shared.push(grant);
        }
        note.map_err(|e| WardenError::sandbox_setup(SandboxStage::Apply, e))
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
    pub(in crate::warden) fn grant_traverse(&mut self, path: &Path) -> Result<(), WardenError> {
        self.grant_access(
            path,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
            GrantTarget::Traverse,
        )
        .map(|_| ())
    }

    /// Install the scan-time identities produced by discovery planning.
    /// Production discovery always supplies them; direct profile tests that
    /// do not use discovery leave the maps empty and keep their standalone
    /// fixture behavior.
    pub(in crate::warden) fn set_scan_identities(
        &mut self,
        identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
        file_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
        directory_identities: std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    ) {
        self.collapsed_scan_identities = identities;
        self.file_scan_identities = file_identities;
        self.directory_scan_identities = directory_identities;
        self.collapsed_identity_validation = true;
        self.carved_identity_validation = true;
        self.directory_identity_validation = true;
    }

    /// Install the policy deny list used by discovery-derived grants. These
    /// entries are additive to the policy after scanning, so the pathname-only
    /// intent pass cannot prove that a canonical scan path is outside a deny
    /// spelled through a link or wildcard prefix.
    /// `names` is how the policy's version reads them.
    pub(in crate::warden) fn set_discovery_denied_paths(
        &mut self,
        denied_paths: &[String],
        names: DenyNames,
    ) {
        self.discovery_denied_paths = denied_paths.to_vec();
        self.deny_names = names;
    }

    pub(in crate::warden) fn grant_carved_file(
        &mut self,
        path: &Path,
        executable: bool,
    ) -> Result<bool, WardenError> {
        let mask = GENERIC_READ | if executable { GENERIC_EXECUTE } else { 0 };
        self.grant_access(path, mask, GrantTarget::CarvedFile { executable })
    }

    pub(in crate::warden) fn grant_directory_list(
        &mut self,
        path: &Path,
    ) -> Result<bool, WardenError> {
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
    pub(in crate::warden) fn grant_collapsed_directory(
        &mut self,
        path: &Path,
    ) -> Result<bool, WardenError> {
        self.grant_access(
            path,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::CollapsedDirectory,
        )
    }

    /// Read-only collapsed-tree eligibility check. This returns before ACL
    /// copies, registration, locking, or the first write, so an error here
    /// is known to leave the object's ACL state untouched.
    pub(in crate::warden) fn preflight_collapsed_directory(
        &mut self,
        path: &Path,
    ) -> Result<(), WardenError> {
        self.grant_access_impl(
            path,
            GENERIC_READ | GENERIC_EXECUTE,
            GrantTarget::CollapsedDirectory,
            false,
            true,
            None,
        )
        .map(|_| ())
    }

    fn grant_access(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
    ) -> Result<bool, WardenError> {
        self.grant_access_impl(path, access_mask, target, false, false, None)
    }

    #[cfg(test)]
    pub(super) fn grant_access_with_injected_corrective_failure(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
    ) -> Result<bool, WardenError> {
        self.grant_access_impl(path, access_mask, target, true, false, None)
    }

    fn grant_access_impl(
        &mut self,
        path: &Path,
        access_mask: u32,
        target: GrantTarget,
        fail_corrective_write: bool,
        preflight_only: bool,
        denied_paths: Option<&[String]>,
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
        let target_is_recursive = matches!(
            target,
            GrantTarget::PolicyPath
                | GrantTarget::CollapsedDirectory
                | GrantTarget::Worker {
                    kind: PieceKind::Tree,
                    ..
                }
        );
        let discovery_denied_paths = self.discovery_denied_paths.clone();
        let target_denied_paths = if matches!(target, GrantTarget::PolicyPath) {
            denied_paths
        } else if matches!(
            target,
            GrantTarget::CarvedFile { .. }
                | GrantTarget::ScannedDirectory
                | GrantTarget::CollapsedDirectory
        ) {
            Some(discovery_denied_paths.as_slice())
        } else {
            None
        };
        if matches!(target, GrantTarget::CollapsedDirectory) {
            self.last_collapsed_grant_mutated = false;
        }
        let worker = matches!(target, GrantTarget::Worker { .. });
        let discovery =
            !worker && !matches!(target, GrantTarget::PolicyPath | GrantTarget::Traverse);
        let approved = self.launch_pins.contains(path);
        let follow_reparse = !discovery && !worker && !approved;
        let open_error = |e: std::io::Error| {
            if worker && e.kind() == std::io::ErrorKind::NotFound {
                return WardenError::ScannedPathChanged {
                    path: path.to_path_buf(),
                    detail: "it is gone".to_string(),
                };
            }
            // System-owned objects often deny WRITE_DAC. A vanished or
            // otherwise unopenable approved name must abort the launch.
            let stage = if approved && e.raw_os_error() != Some(5) {
                SandboxStage::Policy
            } else {
                SandboxStage::Apply
            };
            WardenError::sandbox_setup(stage, format!("open for ACL grant '{path_str}': {e}"))
        };
        let (file, writable_acl) = match open_acl_object(path, follow_reparse, true) {
            // OS-owned program files can already be readable by every
            // package while WRITE_DAC is reserved to TrustedInstaller.
            Err(e) if discovery && e.raw_os_error() == Some(5) => (
                open_acl_object(path, false, false).map_err(open_error)?,
                false,
            ),
            result => (result.map_err(open_error)?, true),
        };
        // Identity failures are fatal, distinct from best-effort WRITE_DAC
        // errors on system paths that are already package-readable.
        self.launch_pins
            .verify_acl_target(path, &file)
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    format!("approved ACL target '{path_str}' changed: {e}"),
                )
            })?;
        if let GrantTarget::Worker { kind, scanned, .. } = target {
            check_worker_object(&file, path, kind, scanned)?;
        }
        if discovery {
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
            if !crate::fsoverlap::path_spellings_equal(&pinned, path) {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': resolved path changed since discovery"),
                ));
            }
        }
        let identity = acl_object_identity(&file).ok_or_else(|| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("GetFileInformationByHandle for '{path_str}' failed"),
            )
        })?;
        let scan_identity = |object: &std::fs::File| {
            crate::fspriv::file_identity(object).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': FILE_ID_INFO unavailable: {e}"),
                )
            })
        };
        if matches!(target, GrantTarget::CollapsedDirectory) && self.collapsed_identity_validation {
            let Some(expected) = scan_identity_for_path(&self.collapsed_scan_identities, path)
            else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': collapsed scan identity missing"),
                ));
            };
            if scan_identity(&file)? != *expected {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': object changed since discovery"),
                ));
            }
        }
        if matches!(target, GrantTarget::CarvedFile { .. }) && self.carved_identity_validation {
            let Some(expected) = scan_identity_for_path(&self.file_scan_identities, path) else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': exact scan identity missing"),
                ));
            };
            if scan_identity(&file)? != *expected {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': object changed since discovery"),
                ));
            }
        }
        if matches!(target, GrantTarget::ScannedDirectory) && self.directory_identity_validation {
            let Some(expected) = scan_identity_for_path(&self.directory_scan_identities, path)
            else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': scanned directory identity missing"),
                ));
            };
            if scan_identity(&file)? != *expected {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': object changed since discovery"),
                ));
            }
        }
        if matches!(target, GrantTarget::PolicyPath)
            && self.carved_identity_validation
            && let Some(expected) = scan_identity_for_path(&self.file_scan_identities, path)
            && scan_identity(&file)? != *expected
        {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': object changed since discovery"),
            ));
        }
        if matches!(target, GrantTarget::PolicyPath)
            && self.directory_identity_validation
            && let Some(expected) = scan_identity_for_path(&self.directory_scan_identities, path)
            && scan_identity(&file)? != *expected
        {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': object changed since discovery"),
            ));
        }
        let target_is_dir = file
            .metadata()
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("stat for ACL grant '{path_str}': {e}"),
                )
            })?
            .is_dir();
        let inherit_children = target_is_recursive && target_is_dir;
        let policy_target_is_directory = if matches!(
            target,
            GrantTarget::PolicyPath
                | GrantTarget::Worker {
                    kind: PieceKind::Tree,
                    ..
                }
        ) {
            Some(target_is_dir)
        } else {
            None
        };
        let rename_safe_deny_check = writable_acl
            && !preflight_only
            && target_denied_paths.is_some_and(|paths| !paths.is_empty());
        let deny_overlap_error = |resolved_spelling: &str| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!(
                    "ACL grant for '{path_str}' resolves to '{resolved_spelling}', which overlaps an fs.denied_paths entry — additive ACLs cannot carve out the denied path"
                ),
            )
        };
        if let Some(denied_paths) = target_denied_paths.filter(|paths| !paths.is_empty()) {
            let resolved = crate::fspriv::real_path_of(&file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("resolve pinned ACL target '{path_str}' before the deny check: {e}"),
                )
            })?;
            let resolved_spelling = resolved.to_string_lossy();
            if deny_overlaps_resolved_target(
                denied_paths,
                self.deny_names,
                target_is_recursive,
                target_is_dir,
                &resolved_spelling,
            ) {
                return Err(deny_overlap_error(&resolved_spelling));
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
            self.owned_existing_access_count += 1;
            self.existing_access.push(ExistingAccess {
                path: path.to_owned(),
                backing: ExistingAccessBacking::Owned(file),
                required,
                checked: None,
            });
            return Ok(false);
        }
        // ACL identity tracking uses the legacy NTFS file index. ReFS can
        // duplicate those legacy indices for distinct files, so admission is
        // limited to the filesystem whose identity contract cleanup can prove.
        recovery::verify_ntfs(&file, identity.0).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;
        if policy_target_is_directory == Some(true) {
            // A policy directory grant is inheritable even though discovery
            // did not scan its tree. Windows propagation rewrites every
            // reachable NULL/absent descendant DACL into a form revoke cannot
            // restore, so inspect the live propagation-reachable tree before
            // the first write. Protected directories are propagation
            // boundaries and are not entered or modified by this check.
            ensure_policy_tree_inheritance_is_reversible(&file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': policy tree preflight: {e}"),
                )
            })?;
        }
        #[cfg(test)]
        if matches!(target, GrantTarget::CollapsedDirectory) && !preflight_only {
            COLLAPSED_GRANT_PREWRITE_HOOK.with(|slot| {
                if let Some(hook) = slot.borrow_mut().as_mut() {
                    hook();
                }
            });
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
            let descendant_pins =
                ensure_collapsed_tree_inheritance_is_sound(&file).map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!("ACL grant for '{path_str}': recursive tree preflight: {e}"),
                    )
                })?;
            let already_pinned = self
                .grant_indices
                .get(&identity)
                .map(|index| {
                    self.granted_objects[*index]
                        .propagated
                        .iter()
                        .map(|obj| obj.identity)
                        .collect::<std::collections::HashSet<_>>()
                })
                .unwrap_or_default();
            let unpinned_descendants = descendant_pins.difference(&already_pinned).count();
            // A collapsed root consumes two retained resources when it is
            // applied: the pinned ACL grant and the second handle used by the
            // pre-resume recursive access check. Admit the root only when both
            // fit before any ACL write; a later slot check cannot unwrite the
            // propagation it would reject.
            let grant_slot = usize::from(!self.grant_indices.contains_key(&identity));
            self.ensure_retained_grant_capacity(
                grant_slot + 1 + unpinned_descendants,
                "the collapsed recursive grant, descendant pins, and access check",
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
        let rename_stable_pin = if rename_safe_deny_check {
            let pin = pin_target_against_rename(&file, identity, path_str)?;
            let resolved = crate::fspriv::real_path_of(&file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("resolve pinned ACL target '{path_str}' before the deny check: {e}"),
                )
            })?;
            let resolved_spelling = resolved.to_string_lossy();
            if let Some(denied_paths) = target_denied_paths.filter(|paths| !paths.is_empty())
                && deny_overlaps_resolved_target(
                    denied_paths,
                    self.deny_names,
                    target_is_recursive,
                    target_is_dir,
                    &resolved_spelling,
                )
            {
                return Err(deny_overlap_error(&resolved_spelling));
            }
            Some(pin)
        } else {
            None
        };
        let handle = HANDLE(file.as_raw_handle() as _);
        #[cfg(test)]
        acl_grant_checkpoint_before_lock(path);
        let _acl_op = lock_acl_with_timeout(grant_acl_lock_timeout_ms()).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL operation lock for '{path_str}': {e}"),
            )
        })?;
        #[cfg(test)]
        acl_grant_checkpoint_after_lock(path);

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
                let is_dir = policy_target_is_directory.unwrap_or(target_is_dir);
                if is_dir && inherit_children {
                    return Err(WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!(
                            "inheritable grant on NULL-DACL directory '{path_str}' is unsupported: \
                             future children cannot inherit from a DACL that must stay absent"
                        ),
                    ));
                }
                // A present-but-NULL DACL grants everyone full control, so
                // the object needs no write — but a mandatory exact target
                // must still prove the launch token can actually open it,
                // and `Verified` must never be reported without evidence
                // retained for resume-time verification. Queue the same
                // pre-resume open check other exact targets carry. The NULL
                // DACL itself stays byte-for-byte unchanged either way.
                if matches!(
                    target,
                    GrantTarget::CarvedFile { .. } | GrantTarget::ScannedDirectory
                ) {
                    self.ensure_retained_grant_capacity(1, "the existing-access check")?;
                    self.owned_existing_access_count += 1;
                    self.existing_access.push(ExistingAccess {
                        path: path.to_owned(),
                        backing: ExistingAccessBacking::Owned(file),
                        required: access_mask,
                        checked: None,
                    });
                    return Ok(false);
                }
                return Ok(true);
            }
            return Err(WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': object has no DACL to merge into"),
            ));
        }

        // Append this profile's ACE without reordering the pre-existing
        // DACL. Inheritable grants copy the ACE onto descendants object-
        // locally after this write (see propagate_grant_object_local); the
        // transitive SetSecurityInfo propagation pass is never used, so no
        // unrelated ACE — on the root or any descendant — is rewritten in
        // either direction.
        let build_acl = || -> Result<Vec<usize>, String> {
            if target.shape().splits_execute() && inherit_children {
                let read_mask = without_execute(access_mask);
                let execute_mask = access_mask & (GENERIC_EXECUTE | FILE_TRAVERSE);
                let mut aces = Vec::new();
                if read_mask != 0 {
                    aces.push(access_allowed_ace_bytes(
                        self.container_sid,
                        read_mask,
                        inheritance,
                    )?);
                }
                if execute_mask != 0 {
                    aces.push(access_allowed_ace_bytes(
                        self.container_sid,
                        execute_mask,
                        inheritance & !(OBJECT_INHERIT_ACE.0 as u8),
                    )?);
                }
                let mut acl: Option<Vec<usize>> = None;
                for ace in &aces {
                    let source = match acl.as_mut() {
                        Some(copy) => copy.as_mut_ptr() as *mut ACL,
                        None => stored.dacl,
                    };
                    acl = Some(ordered_acl_copy(source, None, Some(ace))?);
                }
                return acl.ok_or_else(|| "recursive grant produced no root ACE".to_string());
            }
            let ace = access_allowed_ace_bytes(self.container_sid, access_mask, inheritance)?;
            ordered_acl_copy(stored.dacl, None, Some(&ace))
        };
        let mut acl = build_acl().map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;

        let needs_launch_check = matches!(
            target,
            GrantTarget::CarvedFile { .. } | GrantTarget::ScannedDirectory
        );
        // Reserve the ACL pin before the first write. The launch-token
        // verification reuses that same pinned handle, so it does not add a
        // second retained kernel handle for a written exact grant.
        let prewrite_slots = usize::from(!self.grant_indices.contains_key(&identity));
        self.ensure_retained_grant_capacity(prewrite_slots, "the ACL grant and access check")?;
        let grant_index = match self.grant_indices.entry(identity) {
            std::collections::hash_map::Entry::Occupied(index) => {
                let index = *index.get();
                self.granted_objects[index].propagates |= inherit_children;
                index
            }
            std::collections::hash_map::Entry::Vacant(index) => {
                let grant_index = self.granted_objects.len();
                index.insert(grant_index);
                self.granted_objects.push(GrantedObject {
                    file,
                    identity,
                    path: path.to_path_buf(),
                    propagates: inherit_children,
                    propagated: Vec::new(),
                    parked: Vec::new(),
                    propagation_evidence: std::collections::HashSet::new(),
                    recovery_shared_evidence: None,
                });
                grant_index
            }
        };
        recorder(
            &mut self.journal,
            &self.record_gap,
            &self.granted_objects[grant_index],
        )(&[])
        .map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;
        if matches!(target, GrantTarget::CollapsedDirectory) {
            self.last_collapsed_grant_mutated = true;
        }
        let root_write = if fail_corrective_write {
            Err("injected corrective object-local DACL write failure".to_string())
        } else {
            write_object_dacl(handle, acl.as_mut_ptr() as *mut ACL, stored.state)
        };
        root_write.map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Apply,
                format!("ACL grant for '{path_str}': {e}"),
            )
        })?;
        if inherit_children {
            // Descendant copies are written object-locally, never by the
            // transitive SetSecurityInfo pass: that pass rewrites unrelated
            // parent-inherited ACEs on descendants and converts DACL control
            // bits, neither of which a root-only rollback can restore. The
            // pins returned here follow each descendant across same-volume
            // renames — including moves out of the root — so cleanup can prove
            // every copy is gone before the grant retires. Partial copies from
            // a failed pass stay pinned in the registered grant and are
            // cleaned by teardown.
            // The budget accounts for the verification handle a collapsed
            // grant still owes (+1) — resource_base alone would admit a tree
            // whose pins plus that handle cross the bound. Pins are appended
            // to the local before each write and registered with the grant
            // before any error propagates, so a partial pass is always
            // teardown-accountable.
            let base = self.retained_grant_resource_count()
                + usize::from(matches!(target, GrantTarget::CollapsedDirectory));
            let grant = &mut self.granted_objects[grant_index];
            let before_pins = grant.propagated.len();
            let mut record_ahead = recorder(&mut self.journal, &self.record_gap, grant);
            let result = propagate_grant_object_local(
                &grant.file,
                self.container_sid,
                access_mask,
                target.shape(),
                base,
                &mut grant.propagated,
                &mut record_ahead,
                None,
            );
            self.propagated_pin_count += grant.propagated.len() - before_pins;
            result.map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("ACL grant for '{path_str}': recursive grant: {e}"),
                )
            })?;
        }
        drop(rename_stable_pin);
        // The mutex serializes the read/modify/write operation itself. Do
        // not hold it through the postflight tree walk: verification is
        // read-only and external ACL editors are outside the mutex domain
        // either way, while a large collapsed tree could otherwise block an
        // unrelated launch past its lock-wait budget.
        drop(_acl_op);
        if needs_launch_check {
            // The slot is pushed only after the write succeeds so a failed
            // grant does not verify a path it never touched. Its backing is
            // the ACL pin itself rather than another retained handle.
            self.existing_access.push(ExistingAccess {
                path: path.to_owned(),
                backing: ExistingAccessBacking::Grant(grant_index),
                required: access_mask,
                checked: None,
            });
        }
        if matches!(target, GrantTarget::CollapsedDirectory) {
            // The preflight read live ACL state because discovery records no
            // protected/NULL shape. This postflight is the coverage proof for
            // the same reason: a collapsed tree is large by construction, but
            // propagation itself is already one full tree walk and correctness
            // cannot be traded for a verified-looking partial grant.
            verify_collapsed_tree_propagation(
                &self.granted_objects[grant_index].file,
                self.container_sid,
                access_mask,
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
                grant_index,
            });
        }

        Ok(true)
    }

    /// Serialize each object's read/modify/write separately so other launches
    /// can make progress between grants. Failed and unvisited objects stay
    /// pinned for a retry, including when the mutex wait expires.
    pub(in crate::warden) fn revoke_filesystem_grants(&mut self) -> Result<(), String> {
        let shared = shared::release(std::mem::take(&mut self.shared));
        let result = self.revoke_filesystem_grants_with_timeout(ACL_REVOKE_LOCK_TIMEOUT_MS);
        // Retired grants drop their descendant pins with them; resync the
        // maintained subtotal so later admissions are not charged for pins
        // this sandbox no longer holds.
        self.propagated_pin_count = self
            .granted_objects
            .iter()
            .map(|grant| grant.propagated.len() + grant.parked.len())
            .sum();
        match (shared, result) {
            (Err(shared), Err(own)) => Err(format!("{shared}, {own}")),
            (shared, own) => shared.and(own),
        }
    }

    /// Release the descendant pins once every pre-resume check has used
    /// them, so the workload can replace the files it was granted.
    pub(in crate::warden) fn park_propagated_pins(&mut self) {
        for grant in &mut self.granted_objects {
            if let Err(e) = recovery::park_propagated(grant) {
                tracing::warn!(
                    "files below '{}' cannot be replaced by rename during this session: {e}",
                    grant.path.display()
                );
            }
        }
    }

    pub(in crate::warden) fn bind_runtime_image(&mut self, path: &Path) -> Result<(), WardenError> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_EXECUTE;
        if self.runtime_image.is_none() {
            self.ensure_retained_grant_capacity(1, "pinning the runtime image")?;
        }
        let image = std::fs::OpenOptions::new()
            .access_mode(FILE_EXECUTE.0 | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ.0)
            .open(path)
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!("pin discovery image '{}': {e}", path.display()),
                )
            })?;
        if self.carved_identity_validation {
            let Some(expected) = scan_identity_for_path(&self.file_scan_identities, path) else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "pin discovery image '{}': exact scan identity missing",
                        path.display()
                    ),
                ));
            };
            let identity = crate::fspriv::file_identity(&image).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "pin discovery image '{}': FILE_ID_INFO unavailable: {e}",
                        path.display()
                    ),
                )
            })?;
            if identity != *expected {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "pin discovery image '{}': object changed since discovery",
                        path.display()
                    ),
                ));
            }
        }
        self.runtime_image = Some(image);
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
    pub(in crate::warden) fn retained_grant_resource_count(&self) -> usize {
        self.granted_objects.len()
            + self.propagated_pin_count
            + self.owned_existing_access_count
            + self.collapsed_access.len()
            + usize::from(self.runtime_image.is_some())
    }

    pub(in crate::warden) fn last_collapsed_grant_mutated(&self) -> bool {
        self.last_collapsed_grant_mutated
    }

    pub(in crate::warden) fn existing_access_results(
        &self,
    ) -> impl Iterator<Item = Option<&Result<(), String>>> {
        self.existing_access
            .iter()
            .map(|target| target.checked.as_ref())
    }

    pub(in crate::warden) fn collapsed_access_results(
        &self,
    ) -> impl Iterator<Item = Option<&Result<(), String>>> {
        self.collapsed_access_results.iter().map(Option::as_ref)
    }

    /// Use the actual launch token (including LPAC and capabilities) to
    /// open every required object for which WRITE_DAC was unavailable, then
    /// re-open every collapsed tree scheduled for recursive access proof.
    /// Before those token checks, collapsed-tree reconciliation may repair
    /// descendant DACLs while the ACL mutex is held; the impersonated-token
    /// verification phase itself remains open-only.
    pub(in crate::warden) fn check_existing_access(
        &mut self,
        process: HANDLE,
    ) -> Result<(), WardenError> {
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
        // The launch-token pass consumes the scheduled tree handles. A
        // successful launch no longer needs them, and a failed pass aborts
        // before user code resumes, so there is no retry use for the clones.
        let collapsed = std::mem::take(&mut self.collapsed_access);
        if self.existing_access.is_empty() && collapsed.is_empty() {
            return Ok(());
        }
        let mut collapsed_results = vec![None; collapsed.len()];
        let error = |detail| WardenError::sandbox_setup(SandboxStage::Apply, detail);
        if !collapsed.is_empty() {
            #[cfg(test)]
            LATE_COLLAPSED_RECONCILIATION_HOOK.with(|slot| {
                if let Some(hook) = slot.borrow_mut().as_mut() {
                    hook();
                }
            });
            // Windows inheritance gives post-propagation data files the
            // read-only shape, but a native image created in the window before
            // this pre-resume check still lacks execute. Re-run the same
            // object-local propagation once, under the ACL mutex and with the
            // grant's identity-checked pins, before the token-only open walk.
            // Objects appearing after this reconciliation fail the open walk
            // closed instead of being retroactively trusted.
            let reconciliation = lock_acl_with_timeout(ACL_LOCK_WAIT_TIMEOUT_MS)
                .map_err(|e| format!("ACL operation lock for late recursive reconciliation: {e}"));
            let mut reconciliation_error = None;
            match reconciliation {
                Err(detail) => {
                    for slot in &mut collapsed_results {
                        *slot = Some(Err(detail.clone()));
                    }
                    reconciliation_error = Some(error(detail));
                }
                Ok(_acl_op) => {
                    let deadline = std::time::Instant::now()
                        + std::time::Duration::from_millis(
                            ACL_RECONCILIATION_LOCK_BUDGET_MS as u64,
                        );
                    for (target_index, target) in collapsed.iter().enumerate() {
                        if std::time::Instant::now() >= deadline {
                            let detail = format!(
                                "late recursive reconciliation for '{}': propagation lock-time budget exhausted",
                                target.path.display()
                            );
                            collapsed_results[target_index] = Some(Err(detail.clone()));
                            reconciliation_error = Some(error(detail));
                            break;
                        }
                        let base = self.retained_grant_resource_count()
                            + collapsed.len()
                            + usize::from(image.is_some());
                        let mut added_pins = 0;
                        let outcome = (|| -> Result<(), String> {
                            let grant = self
                                .granted_objects
                                .get_mut(target.grant_index)
                                .ok_or_else(|| {
                                    format!(
                                        "pinned collapsed grant for '{}' is missing",
                                        target.path.display()
                                    )
                                })?;
                            let before_pins = grant.propagated.len();
                            let _root_path_pin = pin_target_at_path_against_rename(
                                &grant.file,
                                grant.identity,
                                &target.path,
                            )?;
                            let mut record_ahead =
                                recorder(&mut self.journal, &self.record_gap, grant);
                            let result = propagate_grant_object_local(
                                &grant.file,
                                self.container_sid,
                                target.required,
                                TreeShape::Collapsed,
                                base,
                                &mut grant.propagated,
                                &mut record_ahead,
                                Some(deadline),
                            );
                            added_pins = grant.propagated.len() - before_pins;
                            result
                        })();
                        self.propagated_pin_count += added_pins;
                        match outcome {
                            Ok(()) => {}
                            Err(detail) => {
                                let detail = format!(
                                    "late recursive reconciliation for '{}': {detail}",
                                    target.path.display()
                                );
                                collapsed_results[target_index] = Some(Err(detail.clone()));
                                reconciliation_error = Some(error(detail));
                                break;
                            }
                        }
                    }
                }
            }
            if let Some(err) = reconciliation_error {
                self.collapsed_access_results = collapsed_results;
                return Err(err);
            }
        }
        let grant_pins = &self.granted_objects;
        let targets = &mut self.existing_access;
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
        // Opening a file that the host's antivirus has not seen yet waits for
        // its scan, milliseconds each. A runtime has thousands of files, so
        // several threads share the exact targets.
        let workers = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(MAX_ACCESS_CHECK_THREADS);
        let per_worker = targets
            .len()
            .div_ceil(workers)
            .max(MIN_ACCESS_CHECKS_PER_THREAD);
        let token = &token;
        // Only fresh threads impersonate. Their termination discards the
        // token, including on error or unwinding.
        let impersonate = move || {
            // SAFETY: the token outlives the scope that joins every worker.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { ImpersonateLoggedOnUser(HANDLE(token.as_raw_handle())) }
                .map_err(|e| error(format!("use suspended AppContainer token: {e}")))
        };
        let outcome = std::thread::scope(|scope| {
            let mut started = Vec::new();
            let mut result = Ok(());
            for chunk in targets.chunks_mut(per_worker) {
                let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                    impersonate()?;
                    for target in chunk {
                        let pinned = match &target.backing {
                            ExistingAccessBacking::Owned(file) => file,
                            ExistingAccessBacking::Grant(index) => {
                                &grant_pins
                                    .get(*index)
                                    .ok_or_else(|| {
                                        error(format!(
                                            "pinned ACL grant for '{}' is missing",
                                            target.path.display()
                                        ))
                                    })?
                                    .file
                            }
                        };
                        let result = target.verify(pinned);
                        target.checked =
                            Some(result.as_ref().map(|_| ()).map_err(ToString::to_string));
                        result?;
                    }
                    Ok(())
                });
                match worker {
                    Ok(worker) => started.push(worker),
                    Err(e) => {
                        result = Err(error(format!("start AppContainer access check: {e}")));
                        break;
                    }
                }
            }
            // Joined in target order, so the reported failure is the first
            // one whatever the scheduling. Every worker must have passed.
            let mut checked = Ok(());
            for worker in started {
                let outcome = worker
                    .join()
                    .unwrap_or_else(|_| Err(error("AppContainer access check stopped".to_owned())));
                checked = checked.and(outcome);
            }
            checked.and(result)?;
            if collapsed.is_empty() {
                return Ok(());
            }
            let collapsed = &collapsed;
            std::thread::Builder::new()
                .spawn_scoped(scope, move || {
                    impersonate()?;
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
                .map_err(|e| error(format!("start AppContainer access check: {e}")))?
                .join()
                .map_err(|_| error("AppContainer access check stopped".to_owned()))?
        });
        // The launch stops at the first failure, and its report shows what
        // follows as unchecked, also where another thread got further.
        if let Some(failed) = self
            .existing_access
            .iter()
            .position(|target| matches!(target.checked, Some(Err(_))))
        {
            for target in &mut self.existing_access[failed + 1..] {
                target.checked = None;
            }
        }
        self.collapsed_access_results = collapsed_results;
        outcome
    }

    pub(in crate::warden) fn delete_profile(&mut self) -> Result<(), String> {
        if !self.granted_objects.is_empty() {
            return Err(format!(
                "profile '{}' still owns {} unverified filesystem grants",
                self.profile_name,
                self.granted_objects.len()
            ));
        }
        if !self.profile_deleted {
            delete_owned_profile(&self.profile_name)?;
            self.profile_deleted = true;
        }
        if let Some(journal) = self.journal.take() {
            journal.discard();
        }
        Ok(())
    }

    pub(super) fn take_profile_owner(&mut self) -> DeferredProfile {
        DeferredProfile {
            name: std::mem::take(&mut self.profile_name),
            sid: std::mem::take(&mut self.container_sid),
            grant_sid: self.grant_sid.take(),
            shared: std::mem::take(&mut self.shared),
            grants: std::mem::take(&mut self.granted_objects),
            journal: self.journal.take(),
        }
    }

    /// Transfer the profile to an owner that is already waiting for a
    /// suspended process. Keep the access-check results here for its report.
    pub(in crate::warden) fn take_deferred_cleanup(
        &mut self,
    ) -> impl FnOnce() -> bool + Send + 'static {
        let owner = self.take_profile_owner();
        move || owner.finish(None)
    }

    pub(super) fn revoke_filesystem_grants_with_timeout(
        &mut self,
        timeout_ms: u32,
    ) -> Result<(), String> {
        let resource_overhead = self.owned_existing_access_count
            + self.collapsed_access.len()
            + usize::from(self.runtime_image.is_some());
        let result = revoke_objects_with_resource_overhead(
            &mut self.granted_objects,
            self.container_sid,
            timeout_ms,
            resource_overhead,
        );
        self.grant_indices.clear();
        self.grant_indices.extend(
            self.granted_objects
                .iter()
                .enumerate()
                .map(|(i, g)| (g.identity, i)),
        );
        result
    }

    /// Build the SECURITY_CAPABILITIES struct for process creation.
    ///
    /// The returned struct borrows from `self` — the caller must ensure
    /// `self` outlives the struct and the `SID_AND_ATTRIBUTES` Vec.
    pub(in crate::warden) fn build_security_capabilities<'a>(
        &'a self,
        cap_attrs: &'a mut Vec<SID_AND_ATTRIBUTES>,
    ) -> SECURITY_CAPABILITIES {
        cap_attrs.clear();
        let shared = self.shared.iter().map(|grant| grant.sid());
        for owned_sid in self.capability_sids.iter().chain(shared) {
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
