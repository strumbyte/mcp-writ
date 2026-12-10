//! Shared fixtures for Windows profile tests.

use super::super::acl::*;
use super::super::*;

pub(super) fn acl_sizes(file: &std::fs::File) -> (u16, u32) {
    use windows::Win32::Security::{ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation};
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

/// The DACL exactly as the file system stores it, as SDDL.
/// `GetSecurityInfo` cannot serve here: it reports a converted view
/// for descriptors without `SE_DACL_AUTO_INHERITED`.
pub(super) fn stored_dacl_sddl(path: &Path) -> String {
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
pub(super) fn auto_inherit_fixture() -> (tempfile::TempDir, PathBuf) {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    crate::testutil::set_dacl_from_sddl(&root, "D:P(A;OICI;FA;;;WD)");
    assert_eq!(stored_dacl_sddl(&root), "D:PAI(A;OICI;FA;;;WD)");
    (fixture, root)
}

/// A uniquely created temporary directory for DACL-grant tests. Tests run
/// in parallel, and granting TEMP itself would let one test's Drop restore
/// wipe a sibling's ACE mid-assertion — each test owns a fresh directory
/// for the backup/grant/restore cycle. The returned `TempDir` must stay
/// bound until after the sandbox has released its grants.
pub(super) fn unique_grant_dir(tag: &str) -> (tempfile::TempDir, PathBuf) {
    let prefix = format!("mcp-writ-acl-{tag}-");
    let fixture = tempfile::Builder::new()
        .prefix(&prefix)
        .tempdir()
        .expect("create unique grant tempdir");
    let dir = fixture.path().to_path_buf();
    (fixture, dir)
}

/// The per-profile storage directory Windows creates for an AppContainer.
pub(super) fn profile_package_dir(profile_name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA"))
        .join("Packages")
        .join(profile_name)
}

/// Install the present-but-NULL DACL whose propagation irreversibility a
/// collapsed grant must refuse to disturb.
pub(super) fn install_null_dacl(path: &Path) {
    install_unprotected_dacl(path, "D:(A;;FA;;;WD)");
    // WRITE_DAC (through the same open helper the grants use) is all
    // the object-local security write needs, and the creator's implicit owner
    // access covers it even where the inherited DACL stops at Modify — a
    // GENERIC_ALL open additionally demands WRITE_OWNER and full data
    // access, which data-drive temp trees do not grant.
    let file = open_acl_object(path, true, true).expect("open NULL-DACL fixture");
    // Safety: scalar arguments on a live handle; the null DACL is the
    // exact security state this fixture exists to exercise.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        use windows::Win32::Security::{
            InitializeSecurityDescriptor, MakeSelfRelativeSD, SE_DACL_AUTO_INHERIT_REQ,
            SECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, SetKernelObjectSecurity,
            SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        };
        const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

        let mut abs = SECURITY_DESCRIPTOR::default();
        let abs_ptr = PSECURITY_DESCRIPTOR(&mut abs as *mut _ as _);
        InitializeSecurityDescriptor(abs_ptr, SECURITY_DESCRIPTOR_REVISION)
            .expect("initialize NULL-DACL descriptor");
        SetSecurityDescriptorDacl(abs_ptr, true, None, false)
            .expect("mark the fixture DACL present-but-NULL");
        let control_bits =
            SE_DACL_PROTECTED.0 | SE_DACL_AUTO_INHERITED.0 | SE_DACL_AUTO_INHERIT_REQ.0;
        SetSecurityDescriptorControl(
            abs_ptr,
            SECURITY_DESCRIPTOR_CONTROL(control_bits),
            SECURITY_DESCRIPTOR_CONTROL(0),
        )
        .expect("clear fixture DACL protection bits");
        let mut size = 0u32;
        let _ = MakeSelfRelativeSD(abs_ptr, None, &mut size);
        let mut buf = vec![0u8; size as usize];
        MakeSelfRelativeSD(
            abs_ptr,
            Some(PSECURITY_DESCRIPTOR(buf.as_mut_ptr() as _)),
            &mut size,
        )
        .expect("serialize NULL-DACL descriptor");
        SetKernelObjectSecurity(
            HANDLE(file.as_raw_handle() as _),
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR(buf.as_ptr() as _),
        )
        .expect("install null DACL");
    }
}

pub(super) fn stored_dacl_shape(path: &Path) -> (bool, bool, DaclState) {
    let file = open_acl_object(path, true, true).expect("open stored DACL fixture");
    let stored = read_stored_dacl(HANDLE(file.as_raw_handle() as _)).unwrap();
    (stored.present, stored.dacl.is_null(), stored.state)
}

/// Install an unprotected fixture DACL object-locally. The shared SDDL
/// helper always protects its fixture DACL, which is exactly the barrier
/// the collapsed-grant preflight rejects; these tests need inheritance to
/// remain enabled while an explicit deny entry exercises effective access.
pub(super) fn install_unprotected_dacl(path: &Path, sddl: &str) {
    install_unprotected_dacl_with_auto_inheritance(path, sddl, false);
}

pub(super) fn install_unprotected_auto_inherited_dacl(path: &Path, sddl: &str) {
    install_unprotected_dacl_with_auto_inheritance(path, sddl, true);
}

pub(super) fn install_unprotected_dacl_with_auto_inheritance(
    path: &Path,
    sddl: &str,
    auto_inherited: bool,
) {
    use windows::Win32::Security::GetSecurityDescriptorDacl;

    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), 1, &mut sd, None)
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
pub(super) fn acl_has_explicit_deny_mask(path: &Path, mask: u32) -> bool {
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
pub(super) const DENY_READ_EXECUTE_MASK: u32 = 0x21;

/// Read an object's DACL ACE count, or `None` for a NULL DACL.
#[cfg(test)]
pub(super) fn dacl_ace_count(path: &std::path::Path) -> Option<u16> {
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
            windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(sd.0)));
        }
        count
    }
}

/// Own a worker process during the cross-process mutex test. Normal flow
/// still writes the per-worker release marker explicitly. Drop writes it
/// once more as a wakeup hint, then kills and reaps the child if it does
/// not exit promptly, so timeout or panic unwinding cannot strand a mutex
/// holder or a blocked waiter.
pub(super) struct MutexWorker {
    child: std::process::Child,
    release: PathBuf,
}

impl MutexWorker {
    pub(super) fn write_release(&self) {
        std::fs::write(&self.release, "release").expect("write mutex worker release marker");
    }

    pub(super) fn reap_after_release(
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
        if let Err(e) = self.child.kill() {
            return Err(format!(
                "worker did not exit after release; kill failed: {e}"
            ));
        }
        match wait_for_killed_worker(&mut self.child, std::time::Duration::from_secs(5)) {
            Ok(Some(status)) => Err(format!(
                "worker did not exit after release; killed ({status})"
            )),
            Ok(None) => Err(
                "worker did not exit after release; termination was not confirmed before the deadline"
                    .to_string(),
            ),
            Err(e) => Err(format!(
                "worker did not exit after release; termination wait failed: {e}"
            )),
        }
    }
}

fn wait_for_killed_worker(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

pub(super) fn spawn_mutex_worker(exe: &Path, dir: &Path, suffix: &str) -> MutexWorker {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("warden::windows_profile::tests::acl::concurrency::acl_mutex_cross_process_worker")
        .arg("--exact")
        .arg("--nocapture")
        .env("MCP_WRIT_ACL_MUTEX_WORKER", "1")
        .env(
            "MCP_WRIT_ACL_MUTEX_STARTED",
            dir.join(format!("started-{suffix}")),
        )
        .env(
            "MCP_WRIT_ACL_MUTEX_ATTEMPT",
            dir.join(format!("attempt-{suffix}")),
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
                    let _ =
                        wait_for_killed_worker(&mut self.child, std::time::Duration::from_secs(2));
                    return;
                }
                Err(_) => {
                    let _ = self.child.kill();
                    let _ =
                        wait_for_killed_worker(&mut self.child, std::time::Duration::from_secs(2));
                    return;
                }
            }
        }
    }
}

/// Copy the bytes of a SID into owned memory so a sandbox created on a
/// worker thread can be validated after the raw SID pointer crosses back
/// to the test thread.
pub(super) fn owned_sid_bytes(sid: PSID) -> Vec<u8> {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let len = GetLengthSid(sid) as usize;
        std::slice::from_raw_parts(sid.0 as *const u8, len).to_vec()
    }
}

/// Whether an already-open object has a simple access-allowed ACE whose
/// embedded SID bytes exactly match `sid`.
pub(super) fn acl_handle_has_sid_bytes(file: &std::fs::File, sid: &[u8]) -> bool {
    let handle = HANDLE(file.as_raw_handle() as _);
    let stored = read_stored_dacl(handle).expect("read stored ACL test object");
    if stored.dacl.is_null() {
        return false;
    }
    let validated = validate_acl(stored.dacl).expect("ACL test object is valid");
    let mut found = false;
    // SAFETY: `validate_acl` bounds-checked every ACE inside `stored`, whose
    // backing descriptor remains alive for the whole loop.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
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
            let ace_sid = std::slice::from_raw_parts((ace.as_ptr() as *const u8).add(8), sid.len());
            if ace_sid == sid {
                found = true;
                break;
            }
        }
    }
    found
}

/// Whether `path` has a simple access-allowed ACE whose embedded SID bytes
/// exactly match `sid`. The comparison deliberately uses bytes: the SID
/// values here were copied out of worker-thread-owned sandboxes.
pub(super) fn acl_has_sid_bytes(path: &Path, sid: &[u8]) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0000_0080;
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL_ACCESS | FILE_READ_ATTRIBUTES_ACCESS)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .expect("open ACL test object");
    acl_handle_has_sid_bytes(&file, sid)
}

pub(super) fn acl_sid_ace_shapes(path: &Path, sid: &[u8]) -> Vec<(u8, u32)> {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0000_0080;
    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL_ACCESS | FILE_READ_ATTRIBUTES_ACCESS)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .expect("open ACL test object");
    let handle = HANDLE(file.as_raw_handle() as _);
    let stored = read_stored_dacl(handle).expect("read stored ACL test object");
    if stored.dacl.is_null() {
        return Vec::new();
    }
    let validated = validate_acl(stored.dacl).expect("ACL test object is valid");
    let mut shapes = Vec::new();
    // SAFETY: `validate_acl` bounds-checked every ACE inside `stored`, whose
    // backing descriptor remains alive for the whole loop.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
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
            let ace_sid = std::slice::from_raw_parts((ace.as_ptr() as *const u8).add(8), sid.len());
            if ace_sid == sid {
                let allowed = ace.as_ptr() as *const ACCESS_ALLOWED_ACE;
                shapes.push((
                    (*header).AceFlags,
                    std::ptr::addr_of!((*allowed).Mask).read_unaligned(),
                ));
            }
        }
    }
    shapes
}
