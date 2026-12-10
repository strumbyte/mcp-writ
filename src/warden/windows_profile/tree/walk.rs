//! Handle-relative tree enumeration and launch-token access verification.

use super::super::capabilities::*;
use super::super::*;

use super::acl_object_identity;

pub(super) fn record_descended_directory_coverage(
    coverage: &mut std::collections::HashSet<(u64, u64)>,
    path: &Path,
    file: &std::fs::File,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;

    let md = file.metadata().map_err(|e| e.to_string())?;
    if !md.is_dir()
        || md.file_attributes()
            & windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
    {
        return Ok(());
    }
    let identity = acl_object_identity(file).ok_or_else(|| {
        format!(
            "identify recursive cleanup object {}: failed",
            path.display()
        )
    })?;
    coverage.insert(identity);
    Ok(())
}

/// Reopen a tree root for enumeration. When `required_access` is nonzero the
/// open itself is also the launch-token effective-access check for the root.
pub(in crate::warden::windows_profile) fn open_verification_directory_with_access(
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

#[cfg(test)]
static BLOCK_DIRECTORY_QUERY_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static DIRECTORY_QUERY_ENTERED_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(in crate::warden::windows_profile) fn block_directory_query_for_test() {
    use std::sync::atomic::Ordering;
    DIRECTORY_QUERY_ENTERED_FOR_TEST.store(false, Ordering::SeqCst);
    BLOCK_DIRECTORY_QUERY_FOR_TEST.store(true, Ordering::SeqCst);
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn directory_query_entered_for_test() -> bool {
    use std::sync::atomic::Ordering;
    DIRECTORY_QUERY_ENTERED_FOR_TEST.load(Ordering::SeqCst)
}

#[cfg(test)]
pub(in crate::warden::windows_profile) fn release_directory_query_for_test() {
    use std::sync::atomic::Ordering;
    BLOCK_DIRECTORY_QUERY_FOR_TEST.store(false, Ordering::SeqCst);
}

#[cfg(test)]
fn block_directory_query_if_test_hooked() {
    use std::sync::atomic::Ordering;
    if BLOCK_DIRECTORY_QUERY_FOR_TEST.load(Ordering::SeqCst) {
        DIRECTORY_QUERY_ENTERED_FOR_TEST.store(true, Ordering::SeqCst);
        while BLOCK_DIRECTORY_QUERY_FOR_TEST.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

#[cfg(test)]
thread_local! {
    static DIRECTORY_QUERY_SUBMISSIONS_FOR_TEST: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

enum DirectoryQueryJob {
    SetDirectory(std::fs::File),
    Query {
        request: std::sync::Arc<DirectoryQueryRequest>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectoryQueryPhase {
    Queued,
    Submitting,
    Submitted,
    BetweenSubmissions,
    Finished,
}

struct DirectoryQueryRequestState {
    phase: DirectoryQueryPhase,
    cancel_requested: bool,
}

struct DirectoryQueryRequest {
    deadline: std::time::Instant,
    cancel_file: std::fs::File,
    state: std::sync::Mutex<DirectoryQueryRequestState>,
}

impl DirectoryQueryRequest {
    fn new(deadline: std::time::Instant, cancel_file: std::fs::File) -> Self {
        Self {
            deadline,
            cancel_file,
            state: std::sync::Mutex::new(DirectoryQueryRequestState {
                phase: DirectoryQueryPhase::Queued,
                cancel_requested: false,
            }),
        }
    }

    fn prepare_submission(&self) -> bool {
        let mut state = self.state.lock().expect("directory query request state");
        if state.cancel_requested || std::time::Instant::now() >= self.deadline {
            state.phase = DirectoryQueryPhase::Finished;
            return false;
        }
        state.phase = DirectoryQueryPhase::Submitting;
        true
    }

    fn submission_still_allowed(&self) -> bool {
        let mut state = self.state.lock().expect("directory query request state");
        if state.cancel_requested || std::time::Instant::now() >= self.deadline {
            state.phase = DirectoryQueryPhase::Finished;
            return false;
        }
        true
    }

    fn mark_submitted(&self) {
        let mut state = self.state.lock().expect("directory query request state");
        debug_assert_eq!(state.phase, DirectoryQueryPhase::Submitting);
        state.phase = DirectoryQueryPhase::Submitted;
    }

    fn mark_native_complete(&self) {
        let mut state = self.state.lock().expect("directory query request state");
        if state.phase != DirectoryQueryPhase::Finished {
            state.phase = DirectoryQueryPhase::BetweenSubmissions;
        }
    }

    fn finish(&self) {
        self.state
            .lock()
            .expect("directory query request state")
            .phase = DirectoryQueryPhase::Finished;
    }

    fn request_cancellation(&self) -> bool {
        let mut state = self.state.lock().expect("directory query request state");
        state.cancel_requested = true;
        matches!(
            state.phase,
            DirectoryQueryPhase::Submitting | DirectoryQueryPhase::Submitted
        )
    }
}

struct BoundedDirectoryQuery {
    job_tx: std::sync::mpsc::Sender<DirectoryQueryJob>,
    outcome_rx: std::sync::mpsc::Receiver<std::io::Result<Option<std::ffi::OsString>>>,
    active_directory: Option<(u64, u64)>,
    active_cancel_file: Option<std::fs::File>,
    _worker: std::thread::JoinHandle<()>,
}

fn issue_directory_query_cancel(dir: &std::fs::File) {
    use windows::Wdk::Storage::FileSystem::NtCancelIoFileEx;
    use windows::Win32::System::IO::IO_STATUS_BLOCK;

    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: cancellation is synchronous, so the status block outlives the
    // call. The worker's duplicated handle references this same file object;
    // cancellation is best-effort cleanup after the caller stops waiting.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = NtCancelIoFileEx(HANDLE(dir.as_raw_handle()), None, &mut status);
    }
}

fn cancel_directory_query(request: &std::sync::Arc<DirectoryQueryRequest>) {
    if !request.request_cancellation() {
        return;
    }
    let request = std::sync::Arc::clone(request);
    let _ = std::thread::Builder::new()
        .name("mcp-writ-acl-dir-cancel".to_string())
        .spawn(move || {
            let mut delay = std::time::Duration::from_millis(1);
            for _ in 0..20 {
                let active = {
                    let state = request
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    matches!(
                        state.phase,
                        DirectoryQueryPhase::Submitting | DirectoryQueryPhase::Submitted
                    )
                };
                if !active {
                    break;
                }
                // This native cancellation can itself block on a hostile or
                // broken filesystem. Only this detached cleanup thread may
                // wait for it; the ACL-mutating caller has already returned.
                // Repeat it while the same request lifecycle is active so a
                // cancellation that arrives just before the native submission
                // cannot be lost in that gap. The bounded exponential backoff
                // keeps a query that ignores cancellation from also keeping an
                // unbounded retry loop alive.
                issue_directory_query_cancel(&request.cancel_file);
                std::thread::sleep(delay);
                delay = (delay * 2).min(std::time::Duration::from_millis(128));
            }
        });
}

impl BoundedDirectoryQuery {
    fn start() -> Result<Self, String> {
        let (job_tx, job_rx) = std::sync::mpsc::channel::<DirectoryQueryJob>();
        let (outcome_tx, outcome_rx) =
            std::sync::mpsc::channel::<std::io::Result<Option<std::ffi::OsString>>>();
        let worker = std::thread::Builder::new()
            .name("mcp-writ-acl-dir-query".to_string())
            .spawn(move || {
                let mut buffer = vec![0_u64; 8192];
                let mut current_directory = None;
                while let Ok(job) = job_rx.recv() {
                    match job {
                        DirectoryQueryJob::SetDirectory(dir) => {
                            current_directory = Some(dir);
                        }
                        DirectoryQueryJob::Query { request } => {
                            let cancelled = || {
                                std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "propagation lock-time budget exhausted",
                                )
                            };
                            let result = if !request.prepare_submission() {
                                Err(cancelled())
                            } else {
                                #[cfg(test)]
                                block_directory_query_if_test_hooked();
                                if !request.submission_still_allowed() {
                                    Err(cancelled())
                                } else {
                                    request.mark_submitted();
                                    let result = current_directory.as_ref().map_or_else(
                                        || {
                                            Err(std::io::Error::other(
                                                "directory enumeration worker missing directory",
                                            ))
                                        },
                                        |dir| next_verification_entry(dir, &mut buffer),
                                    );
                                    request.mark_native_complete();
                                    result
                                }
                            };
                            request.finish();
                            if outcome_tx.send(result).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("start bounded directory enumeration worker: {e}"))?;
        Ok(Self {
            job_tx,
            outcome_rx,
            active_directory: None,
            active_cancel_file: None,
            _worker: worker,
        })
    }

    fn next(
        &mut self,
        identity: (u64, u64),
        dir: &std::fs::File,
        deadline: std::time::Instant,
    ) -> Result<std::io::Result<Option<std::ffi::OsString>>, String> {
        if self.active_directory != Some(identity) {
            let query = dir
                .try_clone()
                .map_err(|e| format!("clone directory enumeration handle: {e}"))?;
            let cancel_file = query
                .try_clone()
                .map_err(|e| format!("clone directory cancellation handle: {e}"))?;
            self.job_tx
                .send(DirectoryQueryJob::SetDirectory(query))
                .map_err(|_| "directory enumeration worker stopped".to_string())?;
            self.active_directory = Some(identity);
            self.active_cancel_file = Some(cancel_file);
        }
        if deadline
            .checked_duration_since(std::time::Instant::now())
            .is_none()
        {
            return Err("propagation lock-time budget exhausted".to_string());
        }
        let cancel_file = self
            .active_cancel_file
            .as_ref()
            .expect("an active directory was selected before query submission")
            .try_clone()
            .map_err(|e| format!("clone directory cancellation handle: {e}"))?;
        let request = std::sync::Arc::new(DirectoryQueryRequest::new(deadline, cancel_file));
        self.job_tx
            .send(DirectoryQueryJob::Query {
                request: std::sync::Arc::clone(&request),
            })
            .map_err(|_| "directory enumeration worker stopped".to_string())?;
        #[cfg(test)]
        DIRECTORY_QUERY_SUBMISSIONS_FOR_TEST.with(|count| count.set(count.get() + 1));
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            cancel_directory_query(&request);
            return Err("propagation lock-time budget exhausted".to_string());
        };
        match self.outcome_rx.recv_timeout(remaining) {
            Ok(result) => Ok(result),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                cancel_directory_query(&request);
                Err("propagation lock-time budget exhausted".to_string())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("directory enumeration worker stopped".to_string())
            }
        }
    }
}

fn verification_entry_name(
    buffer: &[u64],
    information: usize,
) -> std::io::Result<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Wdk::Storage::FileSystem::FILE_NAMES_INFORMATION;

    let offset = std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName);
    if information < offset || information > size_of_val(buffer) {
        return Err(std::io::Error::other("incomplete Windows directory entry"));
    }
    // SAFETY: `information` was bounds-checked against the aligned buffer
    // before the entry header or name bytes are read.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let entry = buffer.as_ptr().cast::<FILE_NAMES_INFORMATION>();
        let bytes = (*entry).FileNameLength as usize;
        if bytes == 0 || !bytes.is_multiple_of(2) || bytes > information - offset {
            return Err(std::io::Error::other(
                "invalid Windows directory entry length",
            ));
        }
        let units = std::slice::from_raw_parts(
            std::ptr::addr_of!((*entry).FileName).cast::<u16>(),
            bytes / 2,
        );
        Ok(std::ffi::OsString::from_wide(units))
    }
}

pub(super) fn next_verification_entry(
    dir: &std::fs::File,
    buffer: &mut [u64],
) -> std::io::Result<Option<std::ffi::OsString>> {
    use windows::Wdk::Storage::FileSystem::{FileNamesInformation, NtQueryDirectoryFile};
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
        }
        let name = verification_entry_name(buffer, info.Information)?;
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

/// Open one child relative to its already verified parent handle. When
/// `required_access` is nonzero the open itself is also that child's
/// launch-token effective-access check; no DACL mutation is performed.
pub(super) fn open_verification_entry_with_access(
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
pub(super) fn open_tree_directory(
    path: PathBuf,
    file: &std::fs::File,
    opened: std::io::Result<std::fs::File>,
) -> Result<(PathBuf, std::fs::File, (u64, u64)), String> {
    let dir = opened.map_err(|e| format!("open directory {}: {e}", path.display()))?;
    let Some(identity) = acl_object_identity(file) else {
        return Err(format!(
            "directory identity changed during ACL tree walk: {}",
            path.display()
        ));
    };
    if acl_object_identity(&dir) != Some(identity) {
        return Err(format!(
            "directory identity changed during ACL tree walk: {}",
            path.display()
        ));
    }
    Ok((path, dir, identity))
}

/// Walk every descendant of the pinned directory `root_file` using handles
/// relative to their pinned parent. Reparse points are visited as objects
/// and never traversed. `visit` runs once for every opened descendant.
pub(super) fn walk_tree_objects(
    root_file: &std::fs::File,
    mut visit: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    walk_tree_objects_impl(root_file, 0, |path, file| visit(path, file).map(|()| true))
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
pub(in crate::warden::windows_profile) fn verify_tree_access(
    root_file: &std::fs::File,
    root_dir: &std::fs::File,
    required_access: u32,
) -> Result<(), String> {
    let root = crate::fspriv::real_path_of(root_dir).map_err(|e| e.to_string())?;
    let opened = open_verification_directory_with_access(&root, required_access);
    walk_tree_objects_impl_with_root_open(root_file, opened, required_access, |_, _| Ok(true))
}

/// Windows image dependencies inside a discovery carve. NT ACLs do not
/// carry a Unix-style execute bit, so the scan cannot infer executability
/// from metadata; the dependency surface this backend must preserve is
/// the native image surface (`*.exe` plus DLLs/COM executables). Data
/// files keep the exact-carve read-only semantics and do not require
/// FILE_EXECUTE.
pub(crate) fn requires_execute_for_native_image(path: &Path) -> bool {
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

pub(super) fn collapsed_object_access_mask(path: &Path, is_dir: bool, access_mask: u32) -> u32 {
    if is_dir || requires_execute_for_native_image(path) {
        access_mask
    } else {
        access_mask & !GENERIC_EXECUTE & !FILE_TRAVERSE
    }
}

/// Shared handle-relative tree walk. `visit` returns whether a directory
/// should be descended into; the result is ignored for files. Existing
/// callers that need the whole tree map their visitor to `true`.
pub(super) fn walk_tree_objects_impl(
    root_file: &std::fs::File,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
) -> Result<(), String> {
    walk_tree_objects_impl_with_deadline(root_file, required_access, None, visit)
}

pub(super) fn walk_tree_objects_impl_with_deadline(
    root_file: &std::fs::File,
    required_access: u32,
    deadline: Option<std::time::Instant>,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
) -> Result<(), String> {
    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    walk_tree_objects_impl_with_root_open_completion(
        root_file,
        open_verification_directory_with_access(&root, required_access),
        required_access,
        deadline,
        visit,
        |_, _| Ok(()),
    )
}

fn walk_tree_objects_impl_with_root_open(
    root_file: &std::fs::File,
    root_open: std::io::Result<std::fs::File>,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
) -> Result<(), String> {
    walk_tree_objects_impl_with_root_open_completion(
        root_file,
        root_open,
        required_access,
        None,
        visit,
        |_, _| Ok(()),
    )
}

pub(super) fn walk_tree_objects_impl_with_completion(
    root_file: &std::fs::File,
    required_access: u32,
    visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
    directory_finished: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    walk_tree_objects_impl_with_root_open_completion(
        root_file,
        open_verification_directory_with_access(&root, required_access),
        required_access,
        None,
        visit,
        directory_finished,
    )
}

fn walk_tree_objects_impl_with_root_open_completion(
    root_file: &std::fs::File,
    root_open: std::io::Result<std::fs::File>,
    required_access: u32,
    deadline: Option<std::time::Instant>,
    mut visit: impl FnMut(&Path, &std::fs::File) -> Result<bool, String>,
    mut directory_finished: impl FnMut(&Path, &std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    let root = crate::fspriv::real_path_of(root_file).map_err(|e| e.to_string())?;
    let mut directories = vec![open_tree_directory(root.clone(), root_file, root_open)?];
    let mut buffer = deadline.is_none().then(|| vec![0_u64; 8192]);
    let mut bounded_query = None;
    let deadline_exceeded =
        || deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline);
    while let Some((parent, dir, identity)) = directories.last() {
        if deadline_exceeded() {
            return Err("propagation lock-time budget exhausted".to_string());
        }
        let entry = if let Some(deadline) = deadline {
            if bounded_query.is_none() {
                bounded_query = Some(BoundedDirectoryQuery::start()?);
            }
            bounded_query
                .as_mut()
                .expect("the bounded query worker is initialized before use")
                .next(*identity, dir, deadline)?
        } else {
            next_verification_entry(
                dir,
                buffer
                    .as_mut()
                    .expect("unbounded walks own an enumeration buffer"),
            )
        };
        if deadline_exceeded() {
            return Err("propagation lock-time budget exhausted".to_string());
        }
        let Some(name) = entry.map_err(|e| format!("enumerate {}: {e}", parent.display()))? else {
            let (finished_path, finished_dir, _) = directories
                .pop()
                .expect("a directory cursor is present while the walk is nonempty");
            directory_finished(&finished_path, &finished_dir)?;
            continue;
        };
        let path = parent.join(&name);
        let probe = match open_verification_entry_with_access(dir, &name, false, 0) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("inspect {}: {e}", path.display())),
        };
        let md = probe.metadata().map_err(|e| e.to_string())?;
        // Directory access includes traversal. A read-only discovery data
        // file does not: its exact grant form never requires FILE_EXECUTE,
        // and a collapsed tree must not become stricter than the scan it replaces.
        let object_required_access =
            collapsed_object_access_mask(&path, md.is_dir(), required_access);
        let file = if object_required_access == 0 {
            probe
        } else {
            let expected_identity = acl_object_identity(&probe).ok_or_else(|| {
                format!(
                    "object identity unavailable during access verification: {}",
                    path.display()
                )
            })?;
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
            if acl_object_identity(&verified) != Some(expected_identity) {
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
        let descend = visit(&path, &file)?;
        if descend && md.is_dir() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0 {
            if deadline_exceeded() {
                return Err("propagation lock-time budget exhausted".to_string());
            }
            let opened = open_verification_entry_with_access(dir, &name, true, required_access);
            let directory = match opened {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if required_access != 0 {
                        continue;
                    }
                    return Err(format!(
                        "recorded directory {} vanished during ACL tree walk: {e}",
                        path.display()
                    ));
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_deadline_is_checked_before_query_is_queued() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        std::fs::write(root.join("child.txt"), b"child").unwrap();
        let dir = open_verification_directory_with_access(&root, 0).unwrap();
        let identity = acl_object_identity(&dir).unwrap();
        let mut query = BoundedDirectoryQuery::start().unwrap();
        DIRECTORY_QUERY_SUBMISSIONS_FOR_TEST.with(|count| count.set(0));
        let error = query
            .next(
                identity,
                &dir,
                std::time::Instant::now() - std::time::Duration::from_millis(1),
            )
            .expect_err("an expired deadline must stop before query submission");
        assert!(error.contains("lock-time budget"), "{error}");
        assert_eq!(
            DIRECTORY_QUERY_SUBMISSIONS_FOR_TEST.with(|count| count.get()),
            0,
            "the expired deadline still submitted a directory query"
        );
        let first = query
            .next(
                identity,
                &dir,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            first,
            Some(std::ffi::OsString::from("child.txt")),
            "the expired deadline consumed the first directory entry"
        );
        assert_eq!(
            DIRECTORY_QUERY_SUBMISSIONS_FOR_TEST.with(|count| count.get()),
            1,
            "the valid deadline did not reach the directory query worker"
        );
    }
}
