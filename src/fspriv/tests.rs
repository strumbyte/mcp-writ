use std::fs;

use super::*;

#[cfg(windows)]
use super::winsec::{
    OnDiskEntryLookupCache, SdGuard, dacl_grants_replace_rights, dacl_has_untrusted_grant,
    dir_content_write_rights, dir_replace_rights, file_write_rights,
    handle_all_application_packages_rights, handle_all_application_packages_rights_by_deny_scope,
    handle_dacl_grants_file_write, on_disk_entry_name_in_parent, opened_at_literal_path,
    process_user_sid, win32_long_path_spelling,
};
#[cfg(unix)]
use std::io;
#[cfg(windows)]
use std::path::{Path, PathBuf};

#[cfg(windows)]
fn plain_drive_spelling(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// Create a directory junction for race fixtures. `mklink /J` does not
/// require the symlink privilege on normal Windows hosts, unlike
/// `symlink_dir`.
#[cfg(windows)]
fn create_junction_fixture(link: &Path, target: &Path) -> std::io::Result<()> {
    run_junction_command(&[
        "mklink",
        "/J",
        link.to_str().expect("junction path must be Unicode"),
        target.to_str().expect("junction target must be Unicode"),
    ])
}

/// Remove only the junction namespace entry. `cmd /c rmdir` preserves the
/// target even when that target is non-empty.
#[cfg(windows)]
fn remove_junction_fixture(link: &Path) -> std::io::Result<()> {
    run_junction_command(&[
        "rmdir",
        link.to_str().expect("junction path must be Unicode"),
    ])
}

#[cfg(windows)]
fn run_junction_command(args: &[&str]) -> std::io::Result<()> {
    let output = std::process::Command::new("cmd")
        .arg("/d")
        .arg("/c")
        .args(args)
        .output()
        .expect("run cmd for junction fixture");
    if output.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "junction fixture command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

#[test]
fn private_tempdir_is_directory() {
    let dir = create_private_tempdir("test").unwrap();
    assert!(dir.is_dir());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_owner_private_dir_reports_already_exists() {
    let dir = create_private_tempdir("test-exists").unwrap();
    let err = create_owner_private_dir(&dir).expect_err("an existing directory must not be reused");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    let _ = fs::remove_dir_all(&dir);
}

/// Apply one `chmod +a` ACE spelling for a macOS ACL fixture.
#[cfg(target_os = "macos")]
fn chmod_plus_acl(path: &std::path::Path, ace: &str) {
    let output = std::process::Command::new("chmod")
        .arg("+a")
        .arg(ace)
        .arg(path)
        .output()
        .expect("spawn chmod for macOS ACL fixture");
    assert!(
        output.status.success(),
        "chmod +a '{ace}' failed for '{}': {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Owner-only restriction is a confidentiality boundary, not merely an
/// integrity one: a Darwin allow ACE overrides the mode bits, so a
/// read/list grant to an untrusted trustee defeats mode 0700 and must
/// refuse the directory just as a write grant does.
#[cfg(target_os = "macos")]
#[test]
fn macos_restrict_owner_only_rejects_untrusted_read_grant() {
    let dir = create_private_tempdir("macacl-read").unwrap();
    chmod_plus_acl(&dir, "group:everyone allow read");
    let err = restrict_owner_only(&dir)
        .expect_err("an untrusted read/list grant must fail owner-only restriction");
    assert!(
        err.to_string().contains("ACL grants access"),
        "the refusal must identify the ACL grant: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The inherited form is the realistic exposure: a permissive parent
/// plants a read grant on every child created beneath it, and chmod-ing
/// the child to 0700 does not strip the inherited ACE. A control child
/// created before the parent ACE proves the rejection is caused by the
/// inherited grant rather than by restriction itself.
#[cfg(target_os = "macos")]
#[test]
fn macos_restrict_owner_only_rejects_inherited_read_grant() {
    let parent = create_private_tempdir("macacl-inherit").unwrap();
    let control = parent.join("control");
    fs::create_dir(&control).unwrap();
    restrict_owner_only(&control).expect("a child without any ACL grant stays usable");
    chmod_plus_acl(
        &parent,
        "group:everyone allow read,file_inherit,directory_inherit,only_inherit",
    );
    restrict_owner_only(&parent)
        .expect("an inherit-only grant does not apply to the object carrying it");
    let child = parent.join("child");
    fs::create_dir(&child).unwrap();
    let err = restrict_owner_only(&child)
        .expect_err("an inherited read/list grant must fail owner-only restriction");
    assert!(
        err.to_string().contains("ACL grants access"),
        "the refusal must identify the ACL grant: {err}"
    );
    let _ = fs::remove_dir_all(&parent);
}

/// Deny entries never widen access, so a deny-only ACL must not make an
/// owner-only directory unusable; write/control grants remain rejected
/// under the broader access check.
#[cfg(target_os = "macos")]
#[test]
fn macos_restrict_owner_only_distinguishes_deny_and_write() {
    let denied = create_private_tempdir("macacl-deny").unwrap();
    chmod_plus_acl(&denied, "user:daemon deny read,write,writesecurity");
    restrict_owner_only(&denied).expect("a deny-only ACL does not widen access");
    let _ = fs::remove_dir_all(&denied);

    let writable = create_private_tempdir("macacl-write").unwrap();
    chmod_plus_acl(&writable, "group:everyone allow add_file");
    assert!(
        restrict_owner_only(&writable).is_err(),
        "an untrusted write grant must still fail owner-only restriction"
    );
    let _ = fs::remove_dir_all(&writable);
}

/// Policy provenance trusts uid 0 alone, not the invoking user. An ACL
/// write grant to that invoking user therefore remains a provenance
/// hazard even though the generic caller-aware ACL helper treats it as
/// trusted.
#[cfg(target_os = "macos")]
#[test]
fn macos_policy_acl_check_does_not_trust_the_invoking_user() {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = create_private_tempdir("macacl-provenance").unwrap();
    let file = dir.join("policy.kdl");
    fs::write(&file, "policy version=1\n").unwrap();
    assert!(!path_acl_grants_nonroot_write(&file).expect("initial ACL query"));

    let user = std::process::Command::new("id")
        .arg("-un")
        .output()
        .expect("spawn id -un for macOS ACL fixture");
    assert!(
        user.status.success(),
        "id -un failed: {}",
        String::from_utf8_lossy(&user.stderr)
    );
    let user = String::from_utf8(user.stdout).expect("id output utf-8");
    chmod_plus_acl(&file, &format!("user:{} allow write", user.trim_end()));

    assert!(path_acl_grants_write(&file).expect("any-trustee ACL query"));
    assert!(!path_acl_grants_untrusted_write(&file).expect("caller-aware ACL query"));
    assert!(path_acl_grants_nonroot_write(&file).expect("provenance ACL query"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn skip_nested_secrets() {
    assert!(should_skip_build_entry(".env"));
    assert!(should_skip_build_entry("node_modules"));
    assert!(!should_skip_build_entry("src"));
}

/// The Windows restriction is a real protected DACL — user + SYSTEM
/// only — that children inherit, not a default-ACL no-op.
#[cfg(windows)]
#[test]
fn windows_restriction_is_protected_owner_and_system_dacl() {
    use windows::Win32::Foundation::HLOCAL;
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };
    use windows::core::HSTRING;

    let dir = create_private_tempdir("acl").unwrap();
    let child = dir.join("child.txt");
    fs::write(&child, "credentials").unwrap();

    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        windows::Win32::Security::Authorization::GetNamedSecurityInfoW(
            &HSTRING::from(dir.to_string_lossy().as_ref()),
            windows::Win32::Security::Authorization::SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
        .ok()
        .expect("DACL query");
        let mut control = 0u16;
        let mut revision = 0u32;
        windows::Win32::Security::GetSecurityDescriptorControl(sd, &mut control, &mut revision)
            .expect("SD control");
        assert_ne!(
            control & SE_DACL_PROTECTED.0,
            0,
            "session DACL must block inherited entries"
        );
        // SetEntriesInAclW splits each entry into a direct ACE and an
        // inherit-only (OI|CI|IO) ACE: user + SYSTEM twice over.
        assert_eq!((*dacl).AceCount, 4, "user + SYSTEM ACEs only");
        windows::Win32::Foundation::LocalFree(Some(HLOCAL(sd.0)));
    }
    // The restriction inherits to files created after it was applied.
    let mut child_dacl: *mut ACL = std::ptr::null_mut();
    let mut child_sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        windows::Win32::Security::Authorization::GetNamedSecurityInfoW(
            &HSTRING::from(child.to_string_lossy().as_ref()),
            windows::Win32::Security::Authorization::SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut child_dacl),
            None,
            &mut child_sd,
        )
        .ok()
        .expect("child DACL query");
        assert_eq!((*child_dacl).AceCount, 2, "children inherit the DACL");
        windows::Win32::Foundation::LocalFree(Some(HLOCAL(child_sd.0)));
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Creation-time protection is atomic, not merely repaired afterwards:
/// even when the parent carries an inherit-only Everyone full-control ACE,
/// the raw Windows creation helper must produce a directory whose initial
/// DACL is already protected owner+SYSTEM. This test intentionally calls
/// the creation half directly; the public wrapper's idempotent
/// post-create restriction would otherwise hide whether inheritance had
/// applied transiently.
#[cfg(windows)]
#[test]
fn windows_create_owner_private_dir_blocks_inheritance_at_creation() {
    use windows::Win32::Foundation::HLOCAL;
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };
    use windows::core::HSTRING;

    let parent = create_private_tempdir("acl-create-inherit").unwrap();
    let shared = parent.join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)");
    let control = shared.join("control");
    fs::create_dir(&control).unwrap();
    assert!(
        dir_dacl_grants_content_write(&control, true).expect("query unprotected control DACL"),
        "the unprotected control must prove that the parent ACE is inheritable"
    );
    let child = shared.join("child");
    super::tempdir::create_owner_private_dir_windows_for_test(&child)
        .expect("create a directory with a creation-time owner-only DACL");

    assert!(
        !dir_dacl_grants_content_write(&child, true).expect("query creation-time DACL"),
        "the inherited Everyone grant must never become part of the new directory DACL"
    );
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        windows::Win32::Security::Authorization::GetNamedSecurityInfoW(
            &HSTRING::from(child.to_string_lossy().as_ref()),
            windows::Win32::Security::Authorization::SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
        .ok()
        .expect("creation DACL query");
        let mut control = 0u16;
        let mut revision = 0u32;
        windows::Win32::Security::GetSecurityDescriptorControl(sd, &mut control, &mut revision)
            .expect("creation SD control");
        assert_ne!(
            control & SE_DACL_PROTECTED.0,
            0,
            "the creation-time DACL must be protected from parent inheritance"
        );
        windows::Win32::Foundation::LocalFree(Some(HLOCAL(sd.0)));
    }
    let _ = fs::remove_dir_all(&parent);
}

/// The conversion used for direct Win32 object calls must preserve an
/// explicitly verbatim spelling while normalizing a plain long spelling
/// before adding the extended-length prefix. The latter is what keeps a
/// long path containing `..` bound to the same object ordinary Win32
/// normalization would have chosen.
#[cfg(windows)]
#[test]
fn win32_long_path_spelling_preserves_verbatim_and_normalizes_plain_long_paths() {
    let long = PathBuf::from(format!(r"C:\{}\..\leaf", "a".repeat(260)));
    assert_eq!(
        win32_long_path_spelling(&long).expect("canonicalize a plain long path"),
        PathBuf::from(r"\\?\C:\leaf")
    );
    let verbatim = PathBuf::from(r"\\?\C:\foo\bar.");
    assert_eq!(
        win32_long_path_spelling(&verbatim).expect("preserve a verbatim path"),
        verbatim
    );
    let short = PathBuf::from(r"C:\short");
    assert_eq!(
        win32_long_path_spelling(&short).expect("keep a short absolute path"),
        short
    );
}

/// Owner/DACL queries and DACL replacement must work beyond MAX_PATH in
/// both canonical verbatim and plain spellings. The inherited Everyone
/// grant proves the query is reading the real object DACL rather than
/// succeeding vacuously; the child created beneath it proves the direct
/// `CreateDirectoryW` path is converted without losing creation-time
/// inheritance protection.
#[cfg(windows)]
#[test]
fn windows_security_metadata_handles_long_plain_and_verbatim_paths() {
    use std::os::windows::ffi::OsStrExt;

    let parent = create_private_tempdir("acl-long").unwrap();
    let shared = parent.join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)");

    let mut deep = shared.clone();
    for _ in 0..10 {
        deep = deep.join("component-name-padding-the-path-past-max-path");
    }
    fs::create_dir_all(&deep).unwrap();
    let plain_deep = plain_drive_spelling(&deep);
    assert!(
        plain_deep.as_os_str().encode_wide().count() > 260,
        "fixture must exceed MAX_PATH without the verbatim prefix: {plain_deep:?}"
    );

    assert!(
        dir_dacl_grants_content_write(&deep, true).expect("query verbatim deep DACL"),
        "the inherited Everyone grant must be visible through the verbatim spelling"
    );
    assert!(
        dir_dacl_grants_content_write(&plain_deep, true).expect("query plain deep DACL"),
        "the inherited Everyone grant must be visible through the plain long spelling"
    );
    assert!(
        path_owner_is_trusted(&plain_deep, true).expect("query plain deep owner"),
        "the current user's deep directory must remain owner-trusted"
    );
    let missing = plain_deep.join("missing-child");
    assert_eq!(
        path_owner_is_trusted(&missing, true)
            .expect_err("a missing deep path must not have a trusted owner")
            .kind(),
        std::io::ErrorKind::NotFound,
        "ancestor walks depend on missing components remaining NotFound"
    );
    assert_eq!(
        dir_dacl_grants_content_write(&missing, true)
            .expect_err("a missing deep path must not have a DACL")
            .kind(),
        std::io::ErrorKind::NotFound,
        "ancestor walks depend on missing components remaining NotFound"
    );

    let leaf = deep.join("leaf.txt");
    fs::write(&leaf, b"x").unwrap();
    let plain_leaf = plain_deep.join("leaf.txt");
    assert!(
        file_dacl_grants_write(&plain_leaf, true).expect("query plain deep file DACL"),
        "the inherited Everyone grant must be visible on a deep file"
    );

    let plain_child = plain_deep.join("created-child");
    create_owner_private_dir(&plain_child).expect("create an owner-private deep directory");
    assert!(
        !dir_dacl_grants_content_write(&plain_child, true).expect("query created deep child DACL"),
        "creation-time protection must block the inherited Everyone grant beyond MAX_PATH"
    );

    restrict_owner_only(&plain_deep).expect("restrict a plain long directory");
    assert!(
        !dir_dacl_grants_content_write(&plain_deep, true).expect("query restricted deep DACL"),
        "handle-based restriction must replace the deep directory DACL"
    );
    let _ = fs::remove_dir_all(&parent);
}

/// Directory security queries keep the legacy named-API behavior of
/// following a final junction to its target. DACL replacement is stricter:
/// the pre-open check and the reparse-aware open both refuse to retarget a
/// junction instead of rewriting the target object's DACL.
#[cfg(windows)]
#[test]
fn security_queries_follow_junctions_but_restriction_refuses_to_retarget() {
    let parent = create_private_tempdir("acl-junction").unwrap();
    let grant_parent = parent.join("grant-parent");
    fs::create_dir(&grant_parent).unwrap();
    crate::testutil::set_dacl_from_sddl(
        &grant_parent,
        "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)",
    );
    let target = grant_parent.join("target");
    fs::create_dir(&target).unwrap();
    assert!(
        dir_dacl_grants_content_write(&target, true).expect("query junction target DACL"),
        "fixture target must inherit the Everyone grant"
    );

    let junction = parent.join("junction");
    let status = std::process::Command::new("cmd")
        .args([
            "/c",
            "mklink",
            "/J",
            junction.to_str().expect("junction path must be Unicode"),
            target.to_str().expect("junction target must be Unicode"),
        ])
        .output()
        .expect("run mklink for junction fixture");
    if !status.status.success() {
        crate::testutil::skip_unless_required(&format!(
            "junction fixture unavailable: {}",
            String::from_utf8_lossy(&status.stderr)
        ));
        let _ = fs::remove_dir_all(&parent);
        return;
    }

    assert!(
        dir_dacl_grants_content_write(&junction, true).expect("query DACL through junction"),
        "security queries must keep following the junction to its target"
    );
    let err =
        restrict_owner_only(&junction).expect_err("DACL replacement must not retarget a junction");
    assert!(
        err.to_string().contains("link/reparse"),
        "the junction rejection must be explicit: {err}"
    );
    assert!(
        dir_dacl_grants_content_write(&target, true).expect("requery junction target DACL"),
        "the rejected restriction must not rewrite the junction target"
    );
    let _ = fs::remove_dir_all(&parent);
}

/// The package-access proof must be a direct package-SID ACL evaluation:
/// broad user access is not package access, installed `GR`/`GX` ACEs are
/// evaluated in the file-specific form the filesystem stores, and a package
/// deny removes the overlapping allow bits. This is the scan-side package
/// half of the access proof; it must never use `Users` or `Everyone` as
/// evidence that the package half grants AppContainer reachability.
#[cfg(windows)]
#[test]
fn package_acl_rights_are_direct_deny_aware() {
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

    let fixture = tempfile::tempdir().unwrap();
    let path = fixture.path().join("target.txt");
    fs::write(&path, b"payload").unwrap();
    // Open before replacing the DACL. The handle retains its initial
    // READ_CONTROL access even when a later fixture ACL would deny a fresh
    // write, which lets every case query the same object.
    let file = fs::File::open(&path).unwrap();

    crate::testutil::set_dacl_from_sddl(&path, "D:P(A;;FA;;;WD)");
    assert_eq!(
        handle_all_application_packages_rights(&file).unwrap(),
        0,
        "Everyone/user access is not evidence of package access"
    );

    crate::testutil::set_dacl_from_sddl(&path, "D:P(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let read_execute = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
    let rights = handle_all_application_packages_rights(&file).unwrap();
    assert_eq!(
        rights & read_execute,
        read_execute,
        "installed generic package read+execute is stored as file-specific rights: {rights:#x}"
    );

    crate::testutil::set_dacl_from_sddl(&path, "D:P(D;;GR;;;AC)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let rights = handle_all_application_packages_rights(&file).unwrap();
    assert_eq!(
        rights & FILE_GENERIC_READ.0,
        0,
        "the package deny must remove the overlapping read rights: {rights:#x}"
    );
    assert_eq!(
        rights & FILE_GENERIC_EXECUTE.0,
        FILE_GENERIC_EXECUTE.0 & !FILE_GENERIC_READ.0,
        "the execute grant must remain exactly apart from the read overlap: {rights:#x}"
    );

    crate::testutil::set_dacl_from_sddl(&path, "D:P(D;;GR;;;S-1-15-2-2)(A;;FA;;;WD)(A;;GRGX;;;AC)");
    let rights = handle_all_application_packages_rights(&file).unwrap();
    assert_eq!(
        rights & FILE_GENERIC_READ.0,
        0,
        "a deny aimed at the wider application-package authority must not be ignored: {rights:#x}"
    );
    let rights = handle_all_application_packages_rights_by_deny_scope(&file).unwrap();
    assert_eq!(
        rights.all_package_authority & FILE_GENERIC_READ.0,
        0,
        "the paired conservative scope must still count the foreign package deny: {rights:?}"
    );
    assert_eq!(
        rights.exact_package_only & read_execute,
        read_execute,
        "the paired exact-package scope must ignore only that foreign deny: {rights:?}"
    );
}

#[cfg(windows)]
fn package_sid_bytes() -> Vec<u8> {
    use windows::Win32::Security::{
        CreateWellKnownSid, GetLengthSid, PSID, WinBuiltinAnyPackageSid,
    };

    let mut sid_buf = vec![0u8; 68];
    let mut sid_size = sid_buf.len() as u32;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            None,
            Some(PSID(sid_buf.as_mut_ptr().cast())),
            &mut sid_size,
        )
        .unwrap();
        let sid_len = GetLengthSid(PSID(sid_buf.as_mut_ptr().cast())) as usize;
        sid_buf.truncate(sid_len);
    }
    sid_buf
}

#[cfg(windows)]
fn package_ace_bytes(ace_type: u8, mask: u32) -> Vec<u8> {
    let sid = package_sid_bytes();
    let ace_len = 8 + sid.len();
    let mut ace = vec![0u8; ace_len];
    ace[0] = ace_type;
    ace[2..4].copy_from_slice(&(ace_len as u16).to_le_bytes());
    ace[4..8].copy_from_slice(&mask.to_le_bytes());
    ace[8..].copy_from_slice(&sid);
    ace
}

#[cfg(windows)]
fn package_object_ace_bytes(ace_type: u8, mask: u32) -> Vec<u8> {
    let sid = package_sid_bytes();
    let ace_len = 12 + sid.len();
    let mut ace = vec![0u8; ace_len];
    ace[0] = ace_type;
    ace[2..4].copy_from_slice(&(ace_len as u16).to_le_bytes());
    ace[4..8].copy_from_slice(&mask.to_le_bytes());
    ace[12..].copy_from_slice(&sid);
    ace
}

#[cfg(windows)]
#[test]
fn package_acl_rights_follow_windows_ace_order() {
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERITED_ACE: u8 = 0x10;

    let read_execute = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
    let explicit_allow = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, read_execute);
    let mut inherited_deny = package_ace_bytes(ACCESS_DENIED_ACE_TYPE, FILE_GENERIC_READ.0);
    inherited_deny[1] = INHERITED_ACE;
    let rights = evaluate_package_aces(&[explicit_allow.clone(), inherited_deny.clone()]);
    assert_eq!(
        rights & read_execute,
        read_execute,
        "an inherited deny after an explicit allow must not revoke already granted bits: {rights:#x}"
    );

    let rights = evaluate_package_aces(&[inherited_deny, explicit_allow]);
    assert_eq!(
        rights & FILE_GENERIC_READ.0,
        0,
        "the same deny still blocks read when it precedes the allow: {rights:#x}"
    );
    assert_eq!(
        rights & FILE_GENERIC_EXECUTE.0,
        FILE_GENERIC_EXECUTE.0 & !FILE_GENERIC_READ.0,
        "only the non-overlapping execute bits survive the earlier deny: {rights:#x}"
    );
}

#[cfg(windows)]
fn evaluate_package_aces(aces: &[Vec<u8>]) -> u32 {
    use std::ffi::c_void;

    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAce, GetAce, InitializeAcl,
    };

    let acl_len = size_of::<ACL>()
        + aces
            .iter()
            .map(|ace| ace.len().div_ceil(4) * 4)
            .sum::<usize>();
    let mut backing = vec![0usize; acl_len.div_ceil(size_of::<usize>())];
    let acl = backing.as_mut_ptr() as *mut ACL;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        InitializeAcl(acl, acl_len as u32, ACL_REVISION).unwrap();
        for ace in aces {
            AddAce(
                acl,
                ACL_REVISION,
                u32::MAX,
                ace.as_ptr() as *const c_void,
                ace.len() as u32,
            )
            .unwrap();
        }
        for (index, expected) in aces.iter().enumerate() {
            let mut stored = std::ptr::null_mut();
            GetAce(acl, index as u32, &mut stored).unwrap();
            let stored_mask = (*(stored as *const ACCESS_ALLOWED_ACE)).Mask;
            assert_eq!(
                stored_mask,
                u32::from_le_bytes(expected[4..8].try_into().unwrap()),
                "the in-memory ACL fixture itself must retain the input mask"
            );
        }
    }
    super::winsec::dacl_all_application_packages_rights_with_deny_scope(
        acl,
        super::winsec::ApplicationPackageDenyScope::AllPackageAuthority,
    )
    .unwrap()
}

#[cfg(windows)]
fn evaluate_raw_package_aces(aces: &[Vec<u8>]) -> std::io::Result<u32> {
    use windows::Win32::Security::{ACL, ACL_REVISION};

    let acl_len = size_of::<ACL>()
        + aces
            .iter()
            .map(|ace| ace.len().div_ceil(4) * 4)
            .sum::<usize>();
    assert!(acl_len <= u16::MAX as usize);
    assert!(aces.len() <= u16::MAX as usize);
    let padded_len = acl_len.div_ceil(size_of::<u64>()) * size_of::<u64>();
    let mut bytes = vec![0u8; padded_len];
    bytes[0] = ACL_REVISION.0 as u8;
    bytes[2..4].copy_from_slice(&(acl_len as u16).to_le_bytes());
    bytes[4..6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
    let mut offset = size_of::<ACL>();
    for ace in aces {
        bytes[offset..offset + ace.len()].copy_from_slice(ace);
        offset += ace.len().div_ceil(4) * 4;
    }
    let (words, remainder) = bytes.as_chunks::<{ size_of::<u64>() }>();
    debug_assert!(remainder.is_empty());
    let mut backing: Vec<u64> = words.iter().copied().map(u64::from_ne_bytes).collect();
    super::winsec::dacl_all_application_packages_rights_with_deny_scope(
        backing.as_mut_ptr().cast(),
        super::winsec::ApplicationPackageDenyScope::AllPackageAuthority,
    )
}

#[cfg(windows)]
#[test]
fn malformed_simple_ace_trustee_is_bounded() {
    use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    let rights = evaluate_raw_package_aces(&[package_ace_bytes(
        ACCESS_ALLOWED_ACE_TYPE,
        FILE_GENERIC_READ.0,
    )])
    .unwrap();
    assert_eq!(
        rights & FILE_GENERIC_READ.0,
        FILE_GENERIC_READ.0,
        "the raw ACL fixture must reproduce a valid package ACE first: {rights:#x}"
    );

    let mut truncated = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, FILE_GENERIC_READ.0);
    truncated.truncate(12);
    truncated[2..4].copy_from_slice(&(12u16).to_le_bytes());
    let err = evaluate_raw_package_aces(&[truncated]).expect_err("truncated trustee must fail");
    assert!(
        err.to_string().contains("truncated simple ACE trustee"),
        "{err}"
    );

    let mut escaping = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, FILE_GENERIC_READ.0);
    escaping[9] = 15;
    let err = evaluate_raw_package_aces(&[escaping]).expect_err("escaping trustee must fail");
    assert!(
        err.to_string().contains("ACE trustee escapes its ACE"),
        "{err}"
    );
}

#[cfg(windows)]
#[test]
fn malformed_object_ace_trustee_is_bounded() {
    use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x06;

    let mut truncated =
        package_object_ace_bytes(ACCESS_DENIED_OBJECT_ACE_TYPE, FILE_GENERIC_READ.0);
    truncated.truncate(16);
    truncated[2..4].copy_from_slice(&(16u16).to_le_bytes());
    let err = evaluate_raw_package_aces(&[truncated]).expect_err("truncated trustee must fail");
    assert!(
        err.to_string().contains("truncated object ACE trustee"),
        "{err}"
    );

    let mut escaping = package_object_ace_bytes(ACCESS_DENIED_OBJECT_ACE_TYPE, FILE_GENERIC_READ.0);
    escaping[13] = 15;
    let err = evaluate_raw_package_aces(&[escaping]).expect_err("escaping trustee must fail");
    assert!(
        err.to_string()
            .contains("object ACE trustee escapes its ACE"),
        "{err}"
    );
}

/// Raw generic bits in an already stored Allow ACE are resource-manager
/// dependent rather than positive file-access proof. They are stripped
/// from the allow half while explicit object-specific bits in the same ACE
/// still count. The same raw bits in a deny remain conservative evidence
/// against access. Ordinary NTFS `GR`/`GX` installation is normalized to
/// file-specific bits before this evaluator sees it, so this test uses an
/// in-memory ACL for the non-normalized shape.
#[cfg(windows)]
#[test]
fn raw_generic_allow_bits_are_not_positive_package_proof() {
    use windows::Win32::Foundation::GENERIC_READ;
    use windows::Win32::Storage::FileSystem::{FILE_EXECUTE, FILE_GENERIC_READ, FILE_READ_DATA};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    let mixed = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, GENERIC_READ.0 | FILE_EXECUTE.0);
    assert_eq!(
        u32::from_le_bytes(mixed[4..8].try_into().unwrap()),
        GENERIC_READ.0 | FILE_EXECUTE.0,
        "the in-memory fixture itself must retain the raw generic bit"
    );
    let rights = evaluate_package_aces(&[mixed]);
    assert_eq!(
        rights & FILE_READ_DATA.0,
        0,
        "raw GENERIC_READ must not prove file data access: {rights:#x}"
    );
    assert_ne!(
        rights & FILE_EXECUTE.0,
        0,
        "explicit object-specific bits in the same ACE still count: {rights:#x}"
    );

    let explicit_read = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, FILE_GENERIC_READ.0);
    let rights = evaluate_package_aces(&[explicit_read]);
    assert_ne!(
        rights & FILE_READ_DATA.0,
        0,
        "the normalized file-specific form remains positive proof: {rights:#x}"
    );

    let raw_deny = package_ace_bytes(ACCESS_DENIED_ACE_TYPE, GENERIC_READ.0);
    let allow_read = package_ace_bytes(ACCESS_ALLOWED_ACE_TYPE, FILE_GENERIC_READ.0);
    let rights = evaluate_package_aces(&[raw_deny, allow_read]);
    assert_eq!(
        rights & FILE_GENERIC_READ.0,
        0,
        "a raw generic deny remains conservative negative evidence: {rights:#x}"
    );
}

// ── safe_copy_file / safe_copy_dir ───────────────────────────────

#[test]
fn safe_copy_file_copies_contents() {
    let dir = create_private_tempdir("cp").unwrap();
    let src = dir.join("src.txt");
    fs::write(&src, b"payload bytes").unwrap();
    let dst = dir.join("nested").join("dst.txt");
    let root = canonical_root(&dir).unwrap();
    assert_eq!(
        safe_copy_file(&src, &dst, &root).unwrap(),
        SafeCopyOutcome::Copied(13)
    );
    assert_eq!(fs::read(&dst).unwrap(), b"payload bytes");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_copy_file_refuses_outside_root() {
    let dir = create_private_tempdir("cp-out").unwrap();
    let outside = create_private_tempdir("cp-root").unwrap();
    let src = dir.join("src.txt");
    fs::write(&src, b"data").unwrap();
    let dst = outside.join("dst.txt");
    let wrong_root = canonical_root(&outside).unwrap();
    // A root that does not contain the source fails the containment
    // proof — the same check a swapped-in link trips.
    assert!(safe_copy_file(&src, &dst, &wrong_root).is_err());
    assert!(!dst.exists());
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn safe_copy_file_skips_symlink() {
    let dir = create_private_tempdir("cp-link").unwrap();
    let real = dir.join("real.txt");
    fs::write(&real, b"secret").unwrap();
    let link = dir.join("link.txt");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let dst = dir.join("dst.txt");
    let root = canonical_root(&dir).unwrap();
    assert_eq!(
        safe_copy_file(&link, &dst, &root).unwrap(),
        SafeCopyOutcome::Skipped
    );
    assert!(!dst.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn safe_copy_dir_skips_links_and_filtered_names() {
    let dir = create_private_tempdir("cpdir").unwrap();
    let src = dir.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("main.js"), "code").unwrap();
    fs::write(src.join("sub/helper.js"), "more").unwrap();
    fs::write(src.join(".env"), "SECRET=x").unwrap();
    std::os::unix::fs::symlink(&src, src.join("loop")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", src.join("evil")).unwrap();

    let dst = dir.join("dst");
    let root = canonical_root(&src).unwrap();
    safe_copy_dir(
        &src,
        &dst,
        &root,
        0,
        &|name| should_skip_build_entry(name),
        &mut CopyBudget::new(1024, 1 << 20, 1 << 20),
    )
    .unwrap();

    assert!(dst.join("main.js").exists());
    assert!(dst.join("sub/helper.js").exists());
    assert!(!dst.join(".env").exists());
    assert!(!dst.join("loop").exists());
    assert!(!dst.join("evil").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_copy_dir_copies_internal_hardlink_pairs() {
    let dir = create_private_tempdir("cp-hl-internal").unwrap();
    let src = dir.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("a.txt"), "shared-bytes").unwrap();
    // Both names of the object live inside the tree — its bytes are
    // genuinely in-tree content, so the copy admits them (once per name).
    fs::hard_link(src.join("a.txt"), src.join("sub").join("b.txt")).unwrap();

    let dst = dir.join("dst");
    let root = canonical_root(&src).unwrap();
    safe_copy_dir(
        &src,
        &dst,
        &root,
        0,
        &|name| should_skip_build_entry(name),
        &mut CopyBudget::new(1024, 1 << 20, 1 << 20),
    )
    .unwrap();

    assert_eq!(fs::read(dst.join("a.txt")).unwrap(), b"shared-bytes");
    assert_eq!(
        fs::read(dst.join("sub").join("b.txt")).unwrap(),
        b"shared-bytes"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_copy_dir_refuses_hardlink_to_outside_tree_object() {
    let dir = create_private_tempdir("cp-hl-outside").unwrap();
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    // A second name for this object lives outside the staged tree: its
    // bytes are out-of-tree content the pathname containment proof
    // cannot see. The walk must refuse the whole copy rather than
    // stream them into the staging area.
    let outside = dir.join("outside.txt");
    fs::write(&outside, "OUTSIDE-SECRET").unwrap();
    fs::hard_link(&outside, src.join("alias.txt")).unwrap();
    fs::write(src.join("normal.txt"), "fine").unwrap();

    let dst = dir.join("dst");
    let root = canonical_root(&src).unwrap();
    let err = safe_copy_dir(
        &src,
        &dst,
        &root,
        0,
        &|name| should_skip_build_entry(name),
        &mut CopyBudget::new(1024, 1 << 20, 1 << 20),
    )
    .expect_err("a hardlink to out-of-tree bytes must fail the staging");

    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!dst.join("alias.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safe_copy_dir_refuses_hardlink_laundering_a_skipped_name() {
    let dir = create_private_tempdir("cp-hl-skip").unwrap();
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    // `.env` is filtered out of image contexts by name — but a hard
    // link at a visible name shares the same object. Skipped names do
    // not count as in-tree aliases, so the laundering attempt fails
    // closed instead of baking the filtered bytes into the copy.
    fs::write(src.join(".env"), "TOKEN=secret").unwrap();
    fs::hard_link(src.join(".env"), src.join("visible.txt")).unwrap();

    let dst = dir.join("dst");
    let root = canonical_root(&src).unwrap();
    let err = safe_copy_dir(
        &src,
        &dst,
        &root,
        0,
        &|name| should_skip_build_entry(name),
        &mut CopyBudget::new(1024, 1 << 20, 1 << 20),
    )
    .expect_err("a hardlink laundering a filtered file must fail the staging");

    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!dst.join("visible.txt").exists());
    assert!(!dst.join(".env").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_file_bounded_refuses_oversize() {
    let dir = create_private_tempdir("bounded").unwrap();
    let path = dir.join("f.bin");
    fs::write(&path, vec![0xABu8; 100]).unwrap();
    assert_eq!(read_file_bounded(&path, 100).unwrap().len(), 100);
    assert!(read_file_bounded(&path, 99).is_err());
    assert!(read_text_bounded(&path, 4).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_file_atomic_writes_and_overwrites() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for atomic output fixture");
        return;
    };
    let dir = root.path();
    let path = dir.join("report.json");
    write_file_atomic(&path, b"one").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"one");
    // A second write replaces via rename — no residue.
    write_file_atomic(&path, b"two").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"two");
    assert_eq!(
        fs::read_dir(dir).unwrap().count(),
        1,
        "temp file leaked alongside destination"
    );
}

/// A report destination beneath a directory whose DACL lets an
/// untrusted principal replace entries must be refused before any
/// create/rename effect: that principal could swap an ancestor for a
/// junction and redirect the publication across the filesystem boundary.
#[cfg(windows)]
#[test]
fn write_file_atomic_rejects_broad_dacl_parent() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for DACL fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;WD)");
    let path = shared.join("report.json");

    let err = write_file_atomic(&path, b"report")
        .expect_err("a broadly replaceable output parent must refuse publication");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        !path.exists(),
        "the refused publication must not create the destination"
    );
    assert!(
        fs::read_dir(&shared).unwrap().next().is_none(),
        "the refused publication must not leave a temporary file"
    );

    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)");
    write_file_atomic(&path, b"report")
        .expect("an owner/SYSTEM-only output parent must accept publication");
    assert_eq!(fs::read(&path).unwrap(), b"report");
}

/// An exemption registered under a relative spelling must reach the writer
/// even though it works on the absolute path, and must cover that one
/// output only. A leaf-only name that does not exist yet is stored exactly
/// as spelled, so only the caller's own spelling can match it.
#[cfg(windows)]
#[test]
fn write_file_atomic_honors_a_relative_exemption_for_its_output_only() {
    // Changes the process cwd and the exemption registry.
    if crate::testutil::run_in_isolated_test_process(
        "fspriv::tests::write_file_atomic_honors_a_relative_exemption_for_its_output_only",
    ) {
        return;
    }
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for exemption fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;WD)");
    let absolute = shared.join("absolute.json");
    permit_replaceable_path(&absolute);

    let original_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&shared).unwrap();
    permit_replaceable_path(Path::new("report.json"));
    let exempted = write_file_atomic(Path::new("report.json"), b"first");
    // The leaf now exists, so it canonicalizes; the one registration must
    // still match.
    let rewritten = write_file_atomic(Path::new("report.json"), b"report");
    let sibling = write_file_atomic(Path::new("sibling.json"), b"report");
    let by_absolute = write_file_atomic(Path::new("absolute.json"), b"report");
    std::env::set_current_dir(original_cwd).unwrap();

    exempted.expect("the registered relative output is exempt");
    rewritten.expect("the exemption outlives the write that created the output");
    assert_eq!(fs::read(shared.join("report.json")).unwrap(), b"report");
    by_absolute.expect("an absolute registration still covers a relative spelling");
    let err = sibling.expect_err("an unregistered sibling must still be refused");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!shared.join("sibling.json").exists());
}

/// Output creation must carry the owner+SYSTEM DACL atomically. The probe
/// runs before the post-create tightening pass, so an inherited Everyone
/// grant appearing there would prove a transient lower-trust open window.
#[cfg(windows)]
#[test]
fn write_file_atomic_blocks_inherited_access_at_creation() {
    fn write_report(file: &mut fs::File) -> std::io::Result<()> {
        std::io::Write::write_all(file, b"report")
    }

    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for output DACL fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;OICIIO;FA;;;WD)");
    let control = shared.join("control");
    fs::write(&control, b"control").unwrap();
    assert!(
        file_dacl_grants_write(&control, true).expect("query unprotected control DACL"),
        "the unprotected control must prove that the parent ACE is inheritable"
    );
    let path = shared.join("report.json");

    super::winout::write_file_atomic_windows_with_probes(
        &path,
        write_report,
        || Ok(()),
        || Ok(()),
        |file| {
            assert!(
                !handle_dacl_grants_file_write(file, true)
                    .expect("query creation-time output DACL"),
                "the inherited Everyone grant must never become part of the temporary output DACL"
            );
            Ok(())
        },
        || Ok(()),
    )
    .expect("publish beneath an inherit-only broad parent ACE");
    assert_eq!(fs::read(&path).unwrap(), b"report");
}

/// Swap an ancestor for a junction after validation but before the parent
/// open. Once that parent handle exists, Windows refuses to rename an
/// ancestor with open descendants, so this validation→open window is the
/// deterministic local race point. The write must fail closed before any
/// create, replace, or delete occurs in the junction target.
#[cfg(windows)]
fn exercise_junction_swap_before_open() {
    fn write_report(file: &mut fs::File) -> std::io::Result<()> {
        std::io::Write::write_all(file, b"report")
    }

    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for junction race fixture");
        return;
    };
    let outer = root.path().join("outer");
    let parent = outer.join("parent");
    let target = root.path().join("target");
    let target_parent = target.join("parent");
    fs::create_dir_all(&parent).unwrap();
    fs::create_dir_all(&target_parent).unwrap();
    let sentinel_path = target_parent.join("report.json");
    fs::write(&sentinel_path, b"sentinel").unwrap();

    let probe_link = root.path().join("junction-probe");
    if let Err(e) = create_junction_fixture(&probe_link, &target) {
        crate::testutil::skip_unless_required(&format!("junction fixture unavailable: {e}"));
        return;
    }
    remove_junction_fixture(&probe_link).expect("remove junction capability probe");

    let path = parent.join("report.json");
    let outer_away = root.path().join("outer-away");
    let junction_link = outer.clone();
    let junction_target = target.clone();
    let moved_outer = outer_away.clone();
    let swap = move || {
        fs::rename(&junction_link, &moved_outer)?;
        create_junction_fixture(&junction_link, &junction_target)
    };
    let result = super::winout::write_file_atomic_windows_with_probes(
        &path,
        write_report,
        swap,
        || Ok(()),
        |_| Ok(()),
        || Ok(()),
    );

    assert!(
        outer_away.is_dir(),
        "the race fixture must really move the original ancestor aside"
    );
    use std::os::windows::fs::MetadataExt;
    assert!(
        fs::symlink_metadata(&outer)
            .expect("junction must exist after the fixture swap")
            .file_attributes()
            & 0x400
            != 0,
        "the race fixture must really install a junction at the original ancestor"
    );
    let err = result.expect_err("a moved operator-visible path must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read(&sentinel_path).unwrap(),
        b"sentinel",
        "the junction target's same-named file must remain untouched"
    );
    assert_eq!(
        fs::read_dir(&target_parent).unwrap().count(),
        1,
        "the junction target must not gain or lose entries"
    );
    assert!(
        !outer_away.join("parent").join("report.json").exists(),
        "failed publication must clean up the object created in the pinned parent"
    );
    remove_junction_fixture(&outer).expect("remove junction fixture");
    assert_eq!(
        fs::read(&sentinel_path).unwrap(),
        b"sentinel",
        "junction cleanup must not recurse into the target"
    );
}

#[cfg(windows)]
#[test]
fn write_file_atomic_junction_swap_before_open_cannot_reach_target() {
    exercise_junction_swap_before_open();
}

/// If a post-rename proof fails, cleanup must delete the moved output object
/// rather than the foreign file now occupying the original leaf. Moving the
/// object and planting that occupant inside the probe makes a pathname-based
/// cleanup deterministic: it would delete `foreign`; object-bound cleanup
/// must not.
#[cfg(windows)]
#[test]
fn write_file_atomic_post_rename_cleanup_cannot_delete_foreign_leaf() {
    fn write_report(file: &mut fs::File) -> std::io::Result<()> {
        std::io::Write::write_all(file, b"report")
    }

    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for cleanup race fixture");
        return;
    };
    let dir = root.path();
    let path = dir.join("report.json");
    let moved = dir.join("moved.json");
    let probe_path = path.clone();
    let probe_moved = moved.clone();

    let result = super::winout::write_file_atomic_windows_with_probes(
        &path,
        write_report,
        || Ok(()),
        || Ok(()),
        |_| Ok(()),
        move || {
            fs::rename(&probe_path, &probe_moved)?;
            fs::write(&probe_path, b"foreign")
        },
    );

    let err = result.expect_err("moving the renamed leaf must fail the object proof");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        !moved.exists(),
        "cleanup must delete the output object even though its leaf moved"
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        b"foreign",
        "cleanup must not delete the foreign file occupying the original leaf"
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
}

/// If the temporary object is moved into another directory before the
/// rename, a same-directory rename would place the destination leaf there —
/// replacing the same-named file waiting in it. The rename must stay
/// anchored to the pinned parent instead: the output lands at the
/// destination and the other directory's file remains untouched.
#[cfg(windows)]
#[test]
fn write_file_atomic_rename_stays_anchored_when_temporary_moves() {
    fn write_report(file: &mut fs::File) -> std::io::Result<()> {
        std::io::Write::write_all(file, b"report")
    }

    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for move race fixture");
        return;
    };
    let parent = root.path().join("out");
    let other = root.path().join("other");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&other).unwrap();
    fs::write(other.join("report.json"), b"sentinel").unwrap();
    let path = parent.join("report.json");
    let probe_other = other.clone();

    let result = super::winout::write_file_atomic_windows_with_probes(
        &path,
        write_report,
        || Ok(()),
        || Ok(()),
        move |file| {
            let tmp = super::real_path_of(file)?;
            let name = tmp
                .file_name()
                .ok_or_else(|| std::io::Error::other("temporary object real path has no leaf"))?;
            fs::rename(&tmp, probe_other.join(name))
        },
        || Ok(()),
    );

    result.expect("the rename must re-anchor the moved object into the pinned parent");
    assert_eq!(
        fs::read(&path).unwrap(),
        b"report",
        "the output must land at the pinned destination"
    );
    assert_eq!(
        fs::read(other.join("report.json")).unwrap(),
        b"sentinel",
        "the other directory's same-named file must remain untouched"
    );
    assert_eq!(
        fs::read_dir(&other).unwrap().count(),
        1,
        "the other directory must not keep the moved temporary object"
    );
}

/// Native relative creation must preserve the Win32 leaf spelling callers
/// had: trailing dots/spaces are normalized away in a plain path, while a
/// verbatim path treats them as literal filename characters.
#[cfg(windows)]
#[test]
fn write_file_atomic_preserves_win32_leaf_semantics() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for Win32 leaf fixture");
        return;
    };
    let dir = root.path();

    let dotted = dir.join("report.json...");
    write_file_atomic(&dotted, b"plain").unwrap();
    assert_eq!(fs::read(dir.join("report.json")).unwrap(), b"plain");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    fs::remove_file(dir.join("report.json")).unwrap();

    let verbatim_dir = PathBuf::from(format!(r"\\?\{}", dir.display()));
    let literal_dotted = verbatim_dir.join("report.json...");
    write_file_atomic(&literal_dotted, b"verbatim").unwrap();
    assert_eq!(fs::read(&literal_dotted).unwrap(), b"verbatim");
    let names = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [std::ffi::OsString::from("report.json...")],
        "the verbatim trailing-dot leaf must be the only on-disk entry"
    );
}

/// A non-verbatim leaf Win32 would interpret as a device or reject as an
/// invalid wildcard-bearing name must not silently become a literal on-disk
/// file merely because native relative creation bypasses that namespace
/// rewriting.
#[cfg(windows)]
#[test]
fn write_file_atomic_rejects_win32_reserved_leaf() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for reserved-leaf fixture");
        return;
    };
    let dir = root.path();
    for leaf in ["NUL", "nul.txt", "COM1", "report*.json"] {
        let path = dir.join(leaf);
        let err = write_file_atomic(&path, b"report")
            .expect_err("reserved Win32 leaves must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "leaf {leaf}");
    }
    assert!(
        fs::read_dir(dir).unwrap().next().is_none(),
        "reserved-leaf rejection must not create files"
    );
}

/// A colon in the leaf is the NTFS/Win32 stream separator, not a file
/// name character: native relative creation would otherwise interpret
/// `report.json:stream` as a stream write, implicitly create the base
/// file, and then fail the rename mid-publication — leaving a stray
/// zero-length `report.json` behind. The writer must reject the leaf up
/// front, plainly *and* verbatim, without touching the directory.
#[cfg(windows)]
#[test]
fn write_file_atomic_rejects_colon_stream_leaf() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for stream-leaf fixture");
        return;
    };
    let dir = root.path();

    let plain = dir.join("report.json:stream");
    let err = write_file_atomic(&plain, b"report")
        .expect_err("a stream leaf must be rejected before creation");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    let verbatim_dir = PathBuf::from(format!(r"\\?\{}", dir.display()));
    let verbatim = verbatim_dir.join("report.json:stream");
    let err = write_file_atomic(&verbatim, b"report")
        .expect_err("a verbatim stream leaf must be rejected before creation");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    assert!(
        fs::read_dir(dir).unwrap().next().is_none(),
        "stream-leaf rejection must not implicitly create the base file"
    );
}

/// Error cleanup is object-bound: a failing writer must delete the temporary
/// object it created without performing another pathname lookup.
#[cfg(windows)]
#[test]
fn write_file_atomic_failed_writer_cleans_created_object() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for cleanup fixture");
        return;
    };
    let dir = root.path();
    let path = dir.join("report.json");

    let result = super::winout::write_file_atomic_windows_with_probe(
        &path,
        |_| Err(std::io::Error::other("writer failure")),
        || Ok(()),
    );

    assert!(result.is_err(), "writer failure must propagate");
    assert!(
        fs::read_dir(dir).unwrap().next().is_none(),
        "failed publication must not leave a temporary file or destination"
    );
}

#[test]
fn copy_file_atomic_copies_regular_file() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for atomic copy fixture");
        return;
    };
    let dir = root.path();
    let source = dir.join("audit.jsonl");
    let dest = dir.join("snapshot.jsonl");
    let bytes = (0..100_000).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    fs::write(&source, &bytes).unwrap();

    let copied = copy_file_atomic(&source, &dest).unwrap();
    assert_eq!(copied, bytes.len() as u64);
    assert_eq!(fs::read(&dest).unwrap(), bytes);
    assert_eq!(
        fs::read_dir(dir).unwrap().count(),
        2,
        "temp file leaked alongside destination"
    );
}

/// The copy must not propagate a loosely readable source mode: atomic
/// publication owns the destination's initial restrictive mode.
#[cfg(unix)]
#[test]
fn copy_file_atomic_uses_restrictive_destination_mode() {
    use std::os::unix::fs::PermissionsExt;

    let dir = create_private_tempdir("atomic-copy-mode").unwrap();
    let source = dir.join("audit.jsonl");
    let dest = dir.join("snapshot.jsonl");
    fs::write(&source, b"audit").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();

    copy_file_atomic(&source, &dest).unwrap();
    let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "snapshot mode was {mode:o}");
    let _ = fs::remove_dir_all(&dir);
}

/// When the temp create itself fails (unwritable directory), the
/// destination and every sibling must be left exactly as found —
/// cleanup only runs on files we created.
#[cfg(unix)]
#[test]
fn write_file_atomic_failed_create_touches_nothing() {
    use std::os::unix::fs::PermissionsExt;
    if running_as_root() {
        eprintln!("SKIP: root bypasses the 0o555 mode — cannot exercise EACCES");
        return;
    }
    let dir = create_private_tempdir("atomic-ro").unwrap();
    let dest = dir.join("report.json");
    fs::write(&dest, b"pre-existing").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

    let err = write_file_atomic(&dest, b"new").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(fs::read(&dest).unwrap(), b"pre-existing");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// The pinned mode must not depend on the process umask: a report
/// carries policy detail and is never other-readable.
#[cfg(unix)]
#[test]
fn write_file_atomic_uses_restrictive_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = create_private_tempdir("atomic-mode").unwrap();
    let path = dir.join("report.json");
    write_file_atomic(&path, b"{}").unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "report mode was {mode:o}");
    let _ = fs::remove_dir_all(&dir);
}

/// A pinned directory verifies while it is the same object, and a
/// rename-away + recreate (a replacement that would redirect a
/// guest mount) fails verification.
#[cfg(unix)]
#[test]
fn pinned_dir_detects_replacement() {
    let root = create_private_tempdir("pin").unwrap();
    let dir = root.join("logs");
    fs::create_dir(&dir).unwrap();
    let pinned = PinnedDir::pin(&dir).unwrap();
    pinned.verify_current().expect("same object verifies");

    // Swap: rename the real dir away and plant a fresh one —
    // same path, different inode.
    let decoy = root.join("logs-moved");
    fs::rename(&dir, &decoy).unwrap();
    fs::create_dir(&dir).unwrap();
    assert!(
        pinned.verify_current().is_err(),
        "a replaced directory must fail the identity check"
    );

    let _ = fs::remove_dir_all(&root);
}

/// A symlink where the directory is expected never pins — the mount
/// would otherwise follow the link to an unintended host path.
#[cfg(unix)]
#[test]
fn pinned_dir_rejects_symlink() {
    let root = create_private_tempdir("pin-link").unwrap();
    let real = root.join("real");
    fs::create_dir(&real).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(PinnedDir::pin(&link).is_err());
    let _ = fs::remove_dir_all(&root);
}

/// A group/world-writable parent without the sticky bit allows a
/// lower-trust principal to rename the pinned object away — the
/// launch must refuse it. A sticky parent (/tmp-style) is fine.
#[cfg(unix)]
#[test]
fn parent_write_restriction() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("parent-restrict").unwrap();
    let loose = root.join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
    let child = loose.join("logs");
    fs::create_dir(&child).unwrap();
    assert!(
        require_parent_write_restricted(&child).is_err(),
        "world-writable non-sticky parent must refuse"
    );

    fs::set_permissions(&loose, fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(
        require_parent_write_restricted(&child).is_ok(),
        "sticky world-writable parent (/tmp-style) is safe"
    );
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(require_parent_write_restricted(&child).is_ok());

    let _ = fs::remove_dir_all(&root);
}

/// Resolution follows the link into the target chain, so a writable
/// intermediate directory that only exists on the target side is
/// exactly where a lower-trust principal retargets the tree — the
/// walk must reject it even though every spelled ancestor and the
/// final canonical destination are individually protected.
#[cfg(unix)]
#[test]
fn parent_write_restriction_covers_symlink_target_chain() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("parent-link-chain").unwrap();
    let other = root.join("other");
    fs::create_dir(&other).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o777)).unwrap();
    let target = other.join("target");
    fs::create_dir(&target).unwrap();
    let sub = target.join("sub");
    fs::create_dir(&sub).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let spelled = link.join("sub");
    assert!(
        require_parent_write_restricted(&spelled).is_err(),
        "writable intermediate on the target side must refuse"
    );

    fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        require_parent_write_restricted(&spelled).is_ok(),
        "restricted target chain passes"
    );
    let _ = fs::remove_dir_all(&root);
}

/// The walk itself is iterative: a lexical chain hundreds of
/// components deep — and a symlink hop carrying a second deep chain —
/// must validate to completion rather than recurse the validator into
/// a stack overflow. Every level is restricted explicitly so the pass
/// does not depend on the host umask.
#[cfg(unix)]
#[test]
fn parent_write_restriction_handles_deeply_nested_chains() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("parent-deep-chain").unwrap();
    let mut deep = root.clone();
    for n in 0..200 {
        deep = deep.join(format!("d{n:02x}"));
    }
    fs::create_dir_all(&deep).unwrap();
    for ancestor in deep.ancestors() {
        if ancestor == root {
            break;
        }
        fs::set_permissions(ancestor, fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        require_parent_write_restricted(&deep).is_ok(),
        "a restricted 200-deep lexical chain must validate"
    );

    // A symlink hop whose target chain is itself deep: the worklist
    // absorbs both expansions without compounding stack depth.
    let link = root.join("deep-link");
    std::os::unix::fs::symlink(&deep, &link).unwrap();
    let through_link = link.join("leaf");
    assert!(
        require_parent_write_restricted(&through_link).is_ok(),
        "a deep chain reached through a symlink hop must validate"
    );
    let _ = fs::remove_dir_all(&root);
}

/// The hop bound survives the iterative walk: a chain of symlinks
/// longer than the kernel's ELOOP limit is refused rather than
/// walked forever, and the error names the hop limit.
#[cfg(unix)]
#[test]
fn parent_write_restriction_bounds_symlink_hops() {
    let root = create_private_tempdir("parent-hop-chain").unwrap();
    let target = root.join("target");
    fs::create_dir(&target).unwrap();
    // l0 → target, l1 → l0, … — spelled through the last link, every
    // hop is owned by the caller and individually passes restriction,
    // so only the hop count can refuse it.
    let mut previous = target.clone();
    for n in 0..45 {
        let link = root.join(format!("l{n:02}"));
        std::os::unix::fs::symlink(&previous, &link).unwrap();
        previous = link;
    }
    let spelled = previous.join("sub");
    let err = require_parent_write_restricted(&spelled)
        .expect_err("a 45-hop symlink chain must hit the hop bound");
    assert!(
        err.to_string().contains("symlink hops"),
        "the refusal must name the hop limit: {err}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn parent_write_restriction_hop_limit_precedes_visited_shortcut() {
    let root = create_private_tempdir("parent-hop-exact").unwrap();
    let target = root.join("target");
    fs::create_dir(&target).unwrap();
    let mut previous = target;
    for n in 0..40 {
        let link = root.join(format!("a{n:02}"));
        std::os::unix::fs::symlink(&previous, &link).unwrap();
        previous = link;
    }
    assert!(
        require_parent_write_restricted(&previous.join("sub")).is_ok(),
        "a 40-hop chain remains valid"
    );

    let mut previous = root.clone();
    for n in 0..41 {
        let link = root.join(format!("v{n:02}"));
        std::os::unix::fs::symlink(&previous, &link).unwrap();
        previous = link;
    }
    let err = require_parent_write_restricted(&previous.join("sub"))
        .expect_err("a 41st hop to an already-visited ancestor must hit the hop bound");
    assert!(
        err.to_string().contains("symlink hops"),
        "the refusal must name the hop limit: {err}"
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn parent_write_restriction_expands_separator_masked_symlink_target() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("parent-link-separator").unwrap();
    let loose = root.join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o777)).unwrap();
    let real = loose.join("real");
    fs::create_dir(&real).unwrap();
    fs::create_dir(real.join("sub")).unwrap();
    let target_link = root.join("target-link");
    std::os::unix::fs::symlink(&real, &target_link).unwrap();

    for (name, suffix) in [("slash-link", "/"), ("dot-link", "/.")] {
        let link = root.join(name);
        let mut target = target_link.to_string_lossy().into_owned();
        target.push_str(suffix);
        std::os::unix::fs::symlink(target, &link).unwrap();
        assert!(
            require_parent_write_restricted(&link.join("sub")).is_err(),
            "{suffix} must not hide the target-link hop or its writable chain"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// The Windows counterpart of `parent_write_restriction`: the
/// ancestor walk reads DACLs instead of mode bits. A parent whose
/// DACL hands Everyone replace rights lets any principal rename the
/// child away; an owner/SYSTEM-only parent passes. The walk covers
/// every ancestor up to the volume root, so the fixture needs a root
/// whose whole chain is write-restricted — a host whose temp
/// ancestry already grants lower-trust workers `Modify` (sandbox
/// tooling, domain group ACEs) fails the pass-case on the
/// environment, not the fixture.
#[cfg(windows)]
#[test]
fn windows_parent_write_restriction_follows_dacl() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for DACL fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    let child = shared.join("logs");
    fs::create_dir(&child).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;WD)");
    assert!(
        require_parent_write_restricted(&child).is_err(),
        "a parent granting Everyone replace rights must refuse"
    );
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;OW)(A;;FA;;;SY)");
    assert!(
        require_parent_write_restricted(&child).is_ok(),
        "an owner/SYSTEM-only parent must pass"
    );
}

/// The trusted-source gate under a DACL-broad ancestor: the file
/// itself is untouched, but its parent can be renamed by anyone, so
/// the source is refused until the parent is restricted. The same
/// write-restricted-root requirement as the DACL tests above — the
/// ancestry walk reads every level above the fixture.
#[cfg(windows)]
#[test]
fn windows_trusted_source_rejects_broad_dacl_ancestor() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for DACL fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    // The ancestor alone carries the broad grant: `shared` gets an
    // Everyone full-access DACL, and the leaf gets its own protected
    // owner/SYSTEM-only DACL, so the refusal below can only come from
    // the ancestor walk — never from an untrusted grant inherited by
    // the leaf itself.
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;WD)");
    let leaf = shared.join("real.py");
    fs::write(&leaf, b"entry\n").unwrap();
    crate::testutil::set_dacl_from_sddl(&leaf, "D:P(A;;FA;;;OW)(A;;FA;;;SY)");
    let err = require_trusted_source_file(&leaf)
        .expect_err("a source under a broadly replaceable ancestor must refuse");
    assert!(
        err.to_string().contains(&format!(
            "ancestor '{}'",
            shared.canonicalize().unwrap().display()
        )),
        "the refusal must identify the replaceable ancestor: {err}"
    );
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)");
    assert!(
        require_trusted_source_file(&leaf).is_ok(),
        "the same source under an owner/SYSTEM-only parent must pass"
    );
}

/// The default drive-root DACL carries an *inherit-only*
/// `Authenticated Users` Modify ACE — it grants rights to children
/// created below, never to the root itself. An earlier revision
/// tested `AceFlags` against `INHERITED_ACE` (0x10) instead of
/// `INHERIT_ONLY_ACE` (0x08): the root's inherit-only grant was
/// evaluated and refused every absolute path on the volume, while
/// genuinely inherited broad ACEs on deeper directories were
/// skipped. The root must pass; a path under a *broadly
/// replaceable* ancestor must still fail.
#[cfg(windows)]
#[test]
fn inherit_only_grants_do_not_replace_the_directory_itself() {
    let root = PathBuf::from(r"C:\");
    if !root.exists() {
        return;
    }
    assert!(
        matches!(dacl_grants_replace_rights(&root, true), Ok(false)),
        "drive root's inherit-only Authenticated Users ACE must be skipped: {:?}",
        dacl_grants_replace_rights(&root, true)
    );
}

/// Parent enumeration folds a spelled component to the real
/// directory-entry name — a case-only variant resolves to the on-disk
/// casing, while a missing entry or a wildcard-shaped spelling returns
/// `None` rather than folding to an unrelated entry.
#[cfg(windows)]
#[test]
fn on_disk_entry_name_in_parent_resolves_and_refuses() {
    let dir = create_private_tempdir("entry-name").unwrap();
    fs::write(dir.join("MixedCase.txt"), b"x").unwrap();
    assert_eq!(
        on_disk_entry_name_in_parent(&dir, std::ffi::OsStr::new("mixedcase.txt"))
            .unwrap()
            .as_deref(),
        Some("MixedCase.txt")
    );
    assert_eq!(
        on_disk_entry_name_in_parent(&dir, std::ffi::OsStr::new("absent.txt")).unwrap(),
        None
    );
    // `*`/`?` are FindFirstFileW metacharacters, never real names —
    // the spelled component must not fold to a sibling.
    assert_eq!(
        on_disk_entry_name_in_parent(&dir, std::ffi::OsStr::new("*.txt")).unwrap(),
        None
    );
    assert_eq!(
        on_disk_entry_name_in_parent(&dir, std::ffi::OsStr::new("Mixed?.txt")).unwrap(),
        None
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The scoped enumeration cache is a per-invocation snapshot of each
/// completed parent scan: a cached miss stays a miss and a cached error
/// stays distinct from it, while a newly-created cache sees the current
/// directory contents. This pins both reuse and the absence of any
/// cross-invocation persistence.
#[cfg(windows)]
#[test]
fn on_disk_entry_lookup_cache_scopes_misses_and_errors() {
    let dir = create_private_tempdir("entry-cache").unwrap();
    let parent = dir.join("parent");
    fs::create_dir(&parent).unwrap();

    let mut cache = OnDiskEntryLookupCache::default();
    assert_eq!(
        cache
            .lookup(&parent, std::ffi::OsStr::new("created-later.txt"))
            .unwrap(),
        None
    );
    fs::write(parent.join("created-later.txt"), b"x").unwrap();
    let alternate_parent = if parent.to_string_lossy().starts_with(r"\\?\") {
        plain_drive_spelling(&parent)
    } else {
        PathBuf::from(format!(r"\\?\{}", parent.display()))
    };
    assert_eq!(
        cache
            .lookup(&alternate_parent, std::ffi::OsStr::new("created-later.txt"))
            .unwrap(),
        None,
        "plain and verbatim spellings of the parent must share the cached miss"
    );
    assert_eq!(
        OnDiskEntryLookupCache::default()
            .lookup(&parent, std::ffi::OsStr::new("created-later.txt"))
            .unwrap()
            .as_deref(),
        Some("created-later.txt"),
        "a new scope must enumerate the current directory"
    );

    let file_parent = dir.join("not-a-directory");
    fs::write(&file_parent, b"x").unwrap();
    assert!(
        cache
            .lookup(&file_parent, std::ffi::OsStr::new("child.txt"))
            .is_err(),
        "a non-directory parent is an enumeration error, not a miss"
    );
    fs::remove_file(&file_parent).unwrap();
    fs::create_dir(&file_parent).unwrap();
    fs::write(file_parent.join("child.txt"), b"x").unwrap();
    assert!(
        cache
            .lookup(&file_parent, std::ffi::OsStr::new("child.txt"))
            .is_err(),
        "the enumeration error must be cached within its scope"
    );
    assert_eq!(
        OnDiskEntryLookupCache::default()
            .lookup(&file_parent, std::ffi::OsStr::new("child.txt"))
            .unwrap()
            .as_deref(),
        Some("child.txt"),
        "a new scope must re-enumerate after the error is gone"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Parent enumeration must preserve literal intermediate names that an
/// exact-path `FindFirstFileW` query would fold as though they were the
/// final component: trailing-space and dot-only directory entries are
/// distinct objects in the middle of a path.
#[cfg(windows)]
#[test]
fn on_disk_entry_name_in_parent_preserves_literal_names() {
    let dir = create_private_tempdir("entry-parent").unwrap();
    let plain_dir = plain_drive_spelling(&dir);
    for name in ["child ", "..."] {
        let literal = plain_dir.join(name);
        let verbatim_literal = PathBuf::from(format!(r"\\?\{}", literal.display()));
        fs::create_dir(&verbatim_literal).unwrap();
        assert_eq!(
            on_disk_entry_name_in_parent(&dir, std::ffi::OsStr::new(name))
                .unwrap()
                .as_deref(),
            Some(name),
            "literal parent entry '{name}' must not fold away"
        );
        fs::remove_dir(&verbatim_literal).unwrap();
    }
    let _ = fs::remove_dir_all(&plain_dir);
}

/// The literal-path proof must model the same position-dependent Win32
/// normalization as the open it validates: a single terminal dot folds
/// in an intermediate component, the whole trailing dot run folds in a
/// final component, and an intermediate trailing-space directory remains
/// a literal object rather than collapsing into its parent.
#[cfg(windows)]
#[test]
fn opened_at_literal_path_uses_position_dependent_win32_names() {
    let dir = create_private_tempdir("literal-open").unwrap();
    let plain_dir = plain_drive_spelling(&dir);
    let work = plain_dir.join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("f.txt"), b"x").unwrap();

    let alias_open = plain_dir.join("work.").join("f.txt...");
    let file = fs::File::open(&alias_open).unwrap();
    assert!(
        opened_at_literal_path(&file, &alias_open).unwrap(),
        "intermediate `work.` and final `f.txt...` must both fold"
    );

    for (dir_name, file_name) in [("space ", "inner.txt"), ("dots...", "inner.txt")] {
        let literal = plain_dir.join(dir_name);
        let verbatim_literal = PathBuf::from(format!(r"\\?\{}", literal.display()));
        fs::create_dir(&verbatim_literal).unwrap();
        let verbatim_file = PathBuf::from(format!(r"\\?\{}", literal.join(file_name).display()));
        fs::write(&verbatim_file, b"x").unwrap();
        let ordinary_open = plain_dir.join(dir_name).join(file_name);
        let file = fs::File::open(&ordinary_open).unwrap();
        assert!(
            opened_at_literal_path(&file, &ordinary_open).unwrap(),
            "intermediate literal `{dir_name}` must not fold away"
        );
        fs::remove_file(&verbatim_file).unwrap();
        fs::remove_dir(&verbatim_literal).unwrap();
    }
    let _ = fs::remove_dir_all(&plain_dir);
}

/// A path past MAX_PATH resolves under its verbatim `\\?\` spelling —
/// the form `literal_normalized_path` hands the query for deep
/// driver/audit trees.
#[cfg(windows)]
#[test]
fn on_disk_entry_name_in_parent_resolves_verbatim_long_path() {
    use std::os::windows::ffi::OsStrExt;
    let dir = create_private_tempdir("entry-long").unwrap();
    let mut p = dir.canonicalize().unwrap();
    for _ in 0..10 {
        p = p.join("component-name-padding-the-path-past-max-path");
    }
    fs::create_dir_all(&p).unwrap();
    let leaf = p.join("leaf-entry.txt");
    fs::write(&leaf, b"x").unwrap();
    assert!(
        leaf.as_os_str().encode_wide().count() > 260,
        "fixture must exceed MAX_PATH: {leaf:?}"
    );
    assert_eq!(
        on_disk_entry_name_in_parent(&p, leaf.file_name().unwrap())
            .unwrap()
            .as_deref(),
        Some("leaf-entry.txt")
    );
    let plain_leaf = plain_drive_spelling(&leaf);
    let plain_parent = plain_drive_spelling(&p);
    assert!(
        plain_leaf.as_os_str().encode_wide().count() > 260,
        "the plain spelling must still exceed MAX_PATH: {plain_leaf:?}"
    );
    assert_eq!(
        on_disk_entry_name_in_parent(&plain_parent, leaf.file_name().unwrap())
            .unwrap()
            .as_deref(),
        Some("leaf-entry.txt"),
        "the directory-entry query must convert plain long paths"
    );
    let _ = fs::remove_dir_all(dir.canonicalize().unwrap());
}

/// Evaluate `dacl_has_untrusted_grant` on a DACL spelled in SDDL —
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` builds a
/// real descriptor in memory, so trustee-matrix tests need no file
/// mutation and no machine-specific accounts.
#[cfg(windows)]
fn sddl_untrusted_grant(sddl: &str, rights: u32, caller_ok: bool) -> bool {
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{ACL, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR};
    use windows::core::HSTRING;

    let mut sd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            1, // SDDL_REVISION_1
            &mut sd,
            None,
        )
    }
    .unwrap_or_else(|e| panic!("SDDL '{sddl}' must parse: {e}"));
    let _sd = SdGuard(sd.0);
    let mut present = windows::core::BOOL(0);
    let mut defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
        .unwrap_or_else(|e| panic!("GetSecurityDescriptorDacl: {e}"));
    assert!(present.as_bool(), "test SDDL must carry a DACL");
    dacl_has_untrusted_grant(dacl, rights, caller_ok)
        .expect("the SDDL fixture's ACEs are all inspectable")
}

/// The process token's user SID as an SDDL string — the fixture for
/// grants to the caller itself.
#[cfg(windows)]
fn current_user_sddl() -> String {
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::TOKEN_USER;

    let user = process_user_sid().expect("process user SID");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = windows::core::PWSTR::null();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { ConvertSidToStringSidW(sid, &mut text) }
        .unwrap_or_else(|e| panic!("ConvertSidToStringSidW: {e}"));
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let s = unsafe { text.to_string() }.expect("SID text");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(
            text.0.cast(),
        )));
    }
    s
}

/// A null DACL is unrestricted access — everyone, full control.
/// The classification must answer "untrusted grant possible" for
/// both rights masks rather than treating the object as safe.
#[cfg(windows)]
#[test]
fn null_dacl_counts_as_untrusted_grant() {
    assert!(
        dacl_has_untrusted_grant(std::ptr::null_mut(), file_write_rights(), false)
            .expect("null DACL classification"),
        "a null DACL must count as an untrusted grant (file rights)"
    );
    assert!(
        dacl_has_untrusted_grant(std::ptr::null_mut(), dir_replace_rights(), true)
            .expect("null DACL classification"),
        "a null DACL must count as an untrusted grant (replace rights)"
    );
}

/// The finding-2 matrix, evaluated on real DACLs built from SDDL:
/// every allow-ACE trustee carrying dangerous rights must be a
/// trusted principal — administrators, TrustedInstaller, or the
/// owner-delegating placeholders (and the caller under the caller
/// class). A grant to any *named* non-administrative trustee —
/// user or group — flags the object replaceable under either
/// class: exactly the gap the old broad-SID check missed.
#[cfg(windows)]
#[test]
fn dacl_trustee_matrix_flags_named_principals() {
    let file_rights = file_write_rights();
    // Administrators and SYSTEM are the trusted class.
    assert!(!sddl_untrusted_grant("D:(A;;FA;;;BA)", file_rights, false));
    assert!(!sddl_untrusted_grant("D:(A;;FA;;;SY)", file_rights, false));
    // TrustedInstaller's well-known string SID is trusted too.
    assert!(!sddl_untrusted_grant(
        "D:(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)",
        file_rights,
        false
    ));
    // Owner-delegating placeholders resolve to the (separately
    // verified) owner — not an untrusted grant.
    assert!(!sddl_untrusted_grant("D:(A;;FA;;;CO)", file_rights, false));
    assert!(!sddl_untrusted_grant("D:(A;;FA;;;OW)", file_rights, false));
    // The caller counts only under the caller class — administrator
    // provenance flags a grant to the invoking user itself.
    let caller = current_user_sddl();
    let caller_dacl = format!("D:(A;;FA;;;{caller})");
    assert!(!sddl_untrusted_grant(&caller_dacl, file_rights, true));
    assert!(sddl_untrusted_grant(&caller_dacl, file_rights, false));
    // Named non-administrative trustees — a specific domain-style
    // user and the local Guests group — carry write rights: the
    // scan's exact miss, flagged under both classes.
    let named_user = "D:(A;;GW;;;S-1-5-21-1000-1000-1000-1001)";
    assert!(sddl_untrusted_grant(named_user, file_rights, true));
    assert!(sddl_untrusted_grant(named_user, file_rights, false));
    let guests = "D:(A;;GW;;;BG)";
    assert!(sddl_untrusted_grant(guests, file_rights, true));
    assert!(sddl_untrusted_grant(guests, file_rights, false));
    // A named group holding full access on a directory is the
    // ancestor-replacement right — flagged too.
    let dir_rights = dir_replace_rights();
    let guests_dir = "D:(A;;FA;;;BG)";
    assert!(sddl_untrusted_grant(guests_dir, dir_rights, true));
    // Read-only grants to untrusted trustees carry no replacement
    // right and stay unflagged.
    assert!(!sddl_untrusted_grant("D:(A;;GR;;;BG)", file_rights, false));
    // A mixed DACL: one untrusted grant among trusted ones flags.
    assert!(sddl_untrusted_grant(
        "D:(A;;FA;;;BA)(A;;FA;;;SY)(A;;GW;;;BG)",
        file_rights,
        false
    ));
}

/// Content directories are stricter than replacement-only ancestors:
/// add-file/add-subdirectory bits count as untrusted write access even
/// though they cannot retarget an existing component. Inherit-only ACEs
/// still do not apply to the directory itself, and read-only or trusted
/// grants remain acceptable.
#[cfg(windows)]
#[test]
fn dir_content_write_rights_include_add_only_grants() {
    let content_rights = dir_content_write_rights();
    // FILE_ADD_FILE/FILE_WRITE_DATA, FILE_ADD_SUBDIRECTORY/FILE_APPEND_DATA,
    // and FILE_DELETE_CHILD respectively.
    for mask in ["0x2", "0x4", "0x40"] {
        let sddl = format!("D:(A;;{mask};;;BG)");
        assert!(
            sddl_untrusted_grant(&sddl, content_rights, true),
            "{mask} must count as content write access"
        );
    }
    // FILE_WRITE_ATTRIBUTES can alter the directory object itself.
    assert!(sddl_untrusted_grant(
        "D:(A;;0x100;;;BG)",
        content_rights,
        true
    ));
    // The narrower replacement mask intentionally does not flag add-only
    // access: content-write validation is a separate, stricter contract.
    assert!(!sddl_untrusted_grant(
        "D:(A;;0x2;;;BG)",
        dir_replace_rights(),
        true
    ));
    // Inherit-only ACEs do not grant rights on this directory object.
    assert!(!sddl_untrusted_grant(
        "D:(A;OICIIO;0x2;;;BG)",
        content_rights,
        true
    ));
    // Read-only and trusted-principal grants are not write exposure.
    assert!(!sddl_untrusted_grant(
        "D:(A;;GR;;;BG)",
        content_rights,
        true
    ));
    assert!(!sddl_untrusted_grant(
        "D:(A;;0x2;;;SY)",
        content_rights,
        true
    ));
}

/// A trusted file reached through a *spelling* a lower-trust
/// principal controls is refused: canonicalizing first inspects only
/// the resolved target's chain, but the use-time open re-traverses
/// the spelling — a shared-writable ancestor there retargets it.
#[cfg(unix)]
#[test]
fn trusted_source_rejects_spelling_through_shared_dir() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("spelled-chain").unwrap();
    let real = root.join("real.py");
    fs::write(&real, b"entry\n").unwrap();
    // Pin the leaf's mode so the no-group/other-write contract does
    // not depend on the process umask.
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let link = shared.join("link.py");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(
        require_trusted_source_file(&real).is_ok(),
        "the resolved target is trusted and must pass"
    );
    assert!(
        require_trusted_source_file(&link).is_err(),
        "a spelling through a shared-writable ancestor must refuse"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A sticky shared directory (/tmp-style) passes the ancestor
/// gate, yet a link inside it is still retargetable by its owner —
/// the per-component check refuses it even though the leaf's
/// resolved target is fully trusted.
#[cfg(unix)]
#[test]
fn trusted_source_rejects_link_in_sticky_shared_dir() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("sticky-link").unwrap();
    let real = root.join("real.py");
    fs::write(&real, b"entry\n").unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
    let sticky = root.join("sticky");
    fs::create_dir(&sticky).unwrap();
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777)).unwrap();
    let link = sticky.join("link.py");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(
        require_trusted_source_file(&link).is_err(),
        "a link under a shared-writable directory must refuse"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A link whose parent is write-restricted cannot be retargeted by
/// any lower-trust principal — the spelled chain stays acceptable.
#[cfg(unix)]
#[test]
fn trusted_source_allows_link_under_restricted_dir() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("private-link").unwrap();
    let real = root.join("real.py");
    fs::write(&real, b"entry\n").unwrap();
    // Pin the leaf's mode so the is_ok assertion does not depend on
    // the process umask granting group/other write bits.
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
    let link = root.join("link.py");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(
        require_trusted_source_file(&link).is_ok(),
        "a link whose parent only the owner can write is not replaceable"
    );
    let _ = fs::remove_dir_all(&root);
}

/// permit_replaceable_path exempts exactly the registered path —
/// a sibling under the same replaceable ancestor still fails every
/// gate. The registry is the in-guest runner's contract-path
/// mechanism: host-mounted channels whose host-side uid cannot map
/// to a guest principal.
#[cfg(unix)]
#[test]
fn scoped_exemption_covers_only_the_registered_path() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("scoped-exempt").unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let exempted = shared.join("registered.py");
    let neighbor = shared.join("neighbor.py");
    fs::write(&exempted, b"registered\n").unwrap();
    fs::write(&neighbor, b"neighbor\n").unwrap();
    permit_replaceable_path(&exempted);
    assert!(
        require_trusted_source_file(&exempted).is_ok(),
        "the registered contract path is exempt"
    );
    assert!(
        require_trusted_source_file(&neighbor).is_err(),
        "an unregistered sibling under the same ancestor still refuses"
    );
    let _ = fs::remove_dir_all(&root);
}

// -- handle-bound trusted-source reads -------------------------------------

/// The handle-bound read authenticates the opened object: an unchanged
/// trusted installation — a regular file in a write-restricted private
/// tree — passes, and the retained bytes are the file's own.
#[cfg(unix)]
#[test]
fn trusted_open_source_accepts_unchanged_installation() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-trusted").unwrap();
    let real = root.join("runner");
    fs::write(&real, b"genuine-bytes").unwrap();
    // Pin the leaf's mode so the no-group/other-write contract does
    // not depend on the process umask.
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

    let bytes = read_trusted_source_no_follow_bounded(&real, 4096)
        .expect("a write-restricted owner file is a trusted source")
        .expect("a regular file is not a link");
    assert_eq!(bytes, b"genuine-bytes");
    let _ = fs::remove_dir_all(&root);
}

/// A group/world-writable leaf fails the leaf check read off the open
/// handle, exactly as the path-based gate refuses it.
#[cfg(unix)]
#[test]
fn trusted_open_source_rejects_writable_leaf() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-writable").unwrap();
    let leaf = root.join("runner");
    fs::write(&leaf, b"bytes").unwrap();
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o666)).unwrap();

    assert!(
        read_trusted_source_no_follow_bounded(&leaf, 4096).is_err(),
        "a group/world-writable artifact must be refused"
    );
    let _ = fs::remove_dir_all(&root);
}

/// Validation follows the *opened object*, not the spelling's
/// appearance: a spelling that traverses only private directories
/// still fails when the object it reaches lives under a
/// shared-writable ancestor — the ancestry walk covers the opened
/// object's real chain.
#[cfg(unix)]
#[test]
fn trusted_open_source_validates_the_opened_object() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-object").unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let target = shared.join("runner");
    fs::write(&target, b"bytes").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let linkdir = root.join("clean-looking-linkdir");
    std::os::unix::fs::symlink(&shared, &linkdir).unwrap();

    assert!(
        read_trusted_source_no_follow_bounded(&linkdir.join("runner"), 4096).is_err(),
        "an object under a shared-writable ancestor must be refused \
         however clean the spelling looks"
    );
    let _ = fs::remove_dir_all(&root);
}

/// The complement of the object-binding semantics: because nothing
/// re-traverses the spelling, a symlinked directory inside a
/// *shared-writable* directory cannot confuse validation either — the
/// proof covers the opened object, and the bytes returned are that
/// object's. A target that is itself fully trusted passes however the
/// path was spelled.
#[cfg(unix)]
#[test]
fn trusted_open_source_binds_object_not_spelling() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-binding").unwrap();
    let real_dir = root.join("real");
    fs::create_dir(&real_dir).unwrap();
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let real = real_dir.join("runner");
    fs::write(&real, b"genuine-bytes").unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let linkdir = shared.join("linkdir");
    std::os::unix::fs::symlink(&real_dir, &linkdir).unwrap();

    let bytes = read_trusted_source_no_follow_bounded(&linkdir.join("runner"), 4096)
        .expect("the opened object is trusted — the spelling chain is never re-traversed")
        .expect("the target is a regular file");
    assert_eq!(bytes, b"genuine-bytes");
    let _ = fs::remove_dir_all(&root);
}

/// A final-component link is never opened through: the read reports
/// the entry as a non-regular object rather than validating either
/// side of it.
#[cfg(unix)]
#[test]
fn trusted_open_source_leaf_link_is_not_opened() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-leaflink").unwrap();
    let real = root.join("real-runner");
    fs::write(&real, b"bytes").unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    // `link` *is* the final component here — never followed.
    assert!(
        read_trusted_source_no_follow_bounded(&link, 4096)
            .expect("the open itself succeeds")
            .is_none(),
        "a final-component link must report as a non-regular entry"
    );
    let _ = fs::remove_dir_all(&root);
}

/// The byte budget is enforced after validation: an over-limit trusted
/// file is a hard error, never a silent truncation.
#[cfg(unix)]
#[test]
fn trusted_open_source_enforces_the_byte_limit() {
    use std::os::unix::fs::PermissionsExt;
    let root = create_private_tempdir("open-limit").unwrap();
    let real = root.join("runner");
    fs::write(&real, vec![b'x'; 64]).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();

    assert!(
        read_trusted_source_no_follow_bounded(&real, 16).is_err(),
        "an over-limit artifact must be refused"
    );
    let _ = fs::remove_dir_all(&root);
}

/// Windows counterpart of the broad-ancestor refusal for the
/// handle-bound read: the leaf DACL is owner/SYSTEM-only, so the
/// refusal can only come from the real-path ancestry walk — proof the
/// walk covers the opened object's true location. The owner/SYSTEM
/// parent then passes and yields the file's bytes.
#[cfg(windows)]
#[test]
fn windows_trusted_open_source_follows_dacl_ancestry() {
    let Some(root) = crate::testutil::restricted_tempdir() else {
        crate::testutil::skip_unless_required("no write-restricted root for DACL fixture");
        return;
    };
    let shared = root.path().join("shared");
    fs::create_dir(&shared).unwrap();
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;;FA;;;WD)");
    let leaf = shared.join("runner.exe");
    fs::write(&leaf, b"genuine-bytes").unwrap();
    crate::testutil::set_dacl_from_sddl(&leaf, "D:P(A;;FA;;;OW)(A;;FA;;;SY)");

    assert!(
        read_trusted_source_no_follow_bounded(&leaf, 4096).is_err(),
        "an artifact under a broadly replaceable ancestor must be refused"
    );
    crate::testutil::set_dacl_from_sddl(&shared, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)");
    let bytes = read_trusted_source_no_follow_bounded(&leaf, 4096)
        .expect("the same artifact under an owner/SYSTEM-only parent must pass")
        .expect("a regular file is not a link");
    assert_eq!(bytes, b"genuine-bytes");
}

/// The replacement-chain walk validates objects that exist: a missing
/// component must surface as `NotFound`, never as a skipped check. The
/// leaf itself is the discriminating case — before the propagation fix
/// its absence was swallowed and the walk continued into the ancestors,
/// so the error kind was whatever the user-owned fixture ancestry
/// produced (`PermissionDenied`) instead of the true cause.
#[cfg(unix)]
#[test]
fn root_controlled_chain_propagates_notfound() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-component");
    let err = require_root_controlled_chain(&missing, &missing)
        .expect_err("a missing chain component must refuse validation");
    assert_eq!(
        err.kind(),
        io::ErrorKind::NotFound,
        "the missing component itself must be the error, not a later ancestor check: {err}"
    );
}
/// The pre-read containment proof: the handle's real path is compared
/// before a single byte is consumed, so a mismatch refuses the read
/// outright — and a match reads through the same handle the comparison
/// ran on, which is what closes the validate-then-open substitution
/// window for confined schema resolution.
#[test]
fn read_text_bounded_follow_links_expecting_enforces_before_reading() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("schema.json");
    fs::write(&target, br#"{"type":"object"}"#).unwrap();
    let canonical = target.canonicalize().unwrap();

    let (content, real, _identity) =
        read_text_bounded_follow_links_expecting(&target, 4096, &canonical)
            .expect("the handle's own real path must accept");
    assert!(content.contains("object"));
    assert_eq!(real, canonical);

    // A mismatched expectation is exactly the retargeted-open shape:
    // the object the handle names is not the object containment
    // validated, so not one byte of it may be consumed.
    let elsewhere = dir.path().join("elsewhere.json");
    fs::write(&elsewhere, b"{}").unwrap();
    let wrong = elsewhere.canonicalize().unwrap();
    let err = read_text_bounded_follow_links_expecting(&target, 4096, &wrong)
        .expect_err("a real path other than the validated one must refuse before reading");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");

    // The ordering proof needs a read that *would* fail on its own:
    // undecodable bytes surface their decode error when the expectation
    // matches — the read genuinely happens — while the same file with a
    // mismatched expectation still returns PermissionDenied, so the
    // containment refusal provably precedes the first byte consumed.
    let undecodable = dir.path().join("undecodable.json");
    fs::write(&undecodable, [0xff, 0xfe, 0xfd, 0xfa]).unwrap();
    let undecodable_canonical = undecodable.canonicalize().unwrap();
    let err = read_text_bounded_follow_links_expecting(&undecodable, 4096, &undecodable_canonical)
        .expect_err("invalid UTF-8 must fail the read when the expectation matches");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    let err = read_text_bounded_follow_links_expecting(&undecodable, 4096, &wrong)
        .expect_err("a mismatched expectation must refuse even an unreadable file");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied,
        "the containment refusal must precede the read that would have failed: {err}"
    );
}

// ---- finding D: user-controlled filesystem detection (Linux) ----

/// The statfs magic is kernel-selected rather than server-selected.
/// Keep the exact Linux UAPI value pinned: misreading it as decimal or
/// dropping a digit would silently disable every FUSE rejection.
#[cfg(target_os = "linux")]
#[test]
fn fuse_statfs_magic_matches_linux_uapi() {
    assert_eq!(super::pinned::FUSE_SUPER_MAGIC, 0x6573_5546);
}

/// Exercise the syscall plumbing on a kernel-enforced filesystem. The
/// positive half is covered by the live snapfuse probe: unit tests
/// cannot assume an unprivileged FUSE mount facility is present.
#[cfg(target_os = "linux")]
#[test]
fn fuse_statfs_passes_an_ordinary_kernel_filesystem() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        !path_on_fuse_fs(dir.path()).unwrap(),
        "a normal temporary-directory filesystem must not be classified as FUSE"
    );
}

/// Exercise the descriptor-based plumbing the pin anchor now relies on:
/// the check runs on the opened object itself, so a swap of the
/// resolution chain cannot redirect it. The positive (FUSE-hosted) half
/// needs a live userspace mount, same as the path-based probe.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn fd_fuse_check_passes_an_ordinary_kernel_filesystem() {
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("f")).unwrap();
    assert!(
        !super::pinned::fd_on_fuse_fs(&file).unwrap(),
        "a normal temporary-directory filesystem must not be classified as FUSE"
    );
}

#[cfg(unix)]
#[test]
fn only_roots_group_and_the_administrators_are_administrative() {
    use super::pinned::group_is_administrative;
    assert!(group_is_administrative(0, 80));
    assert!(group_is_administrative(80, 80));
    // macOS `staff`, every ordinary user's primary group.
    assert!(!group_is_administrative(20, 80));
}

#[cfg(unix)]
#[test]
fn only_the_marked_directories_of_a_gone_owner_are_abandoned() {
    use super::tempdir::{HELD_SUFFIX, abandoned_dirs, create_held_dir};
    let root = tempfile::tempdir().unwrap();
    let make = |name: String| {
        let dir = root.path().join(name);
        std::fs::create_dir(&dir).map(|()| dir)
    };
    let (live, held) = create_held_dir(|| make(format!("writ-live{HELD_SUFFIX}"))).unwrap();
    make("writ-unmarked".into()).unwrap();
    make(format!("other{HELD_SUFFIX}")).unwrap();
    let target = make("target".into()).unwrap();
    std::os::unix::fs::symlink(target, root.path().join(format!("writ-link{HELD_SUFFIX}")))
        .unwrap();
    let abandoned = || abandoned_dirs(root.path(), "writ-");
    assert!(abandoned().is_empty(), "the owner still lives");

    drop(held);
    // A process that a parallel test is starting shares the lock from its
    // fork to its exec.
    let mut taken = abandoned();
    for _ in 0..500 {
        if !taken.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        taken = abandoned();
    }
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].0, live);
    assert!(abandoned().is_empty(), "another process is removing it");
}

/// A sweep can take a directory between its creation and its lock.
#[cfg(unix)]
#[test]
fn a_directory_taken_before_its_lock_is_created_again() {
    use super::tempdir::create_held_dir;
    let root = tempfile::tempdir().unwrap();
    let mut made = 0;
    let mut sweeper = None;
    let (dir, _held) = create_held_dir(|| {
        made += 1;
        let dir = root.path().join(made.to_string());
        std::fs::create_dir(&dir)?;
        match made {
            1 => std::fs::remove_dir(&dir)?,
            2 => {
                let lock = std::fs::File::open(&dir)?;
                lock.lock()?;
                sweeper = Some(lock);
            }
            _ => {}
        }
        Ok(dir)
    })
    .unwrap();
    assert_eq!(dir, root.path().join("3"));
}

#[cfg(unix)]
#[test]
fn a_scratch_directory_removes_what_a_killed_process_left() {
    use super::ScratchDir;
    use super::tempdir::HELD_SUFFIX;
    use std::os::unix::fs::PermissionsExt;
    let label = format!("scratch-test-{}", std::process::id());
    let live = ScratchDir::create(&label).unwrap();
    let mode = std::fs::metadata(live.path()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let left = live
        .path()
        .with_file_name(format!("mcp-writ-{label}-left{HELD_SUFFIX}"));
    std::fs::create_dir(&left).unwrap();
    std::fs::write(left.join("file"), "x").unwrap();

    let next = ScratchDir::create(&label).unwrap();
    assert!(!left.exists(), "nobody holds it");
    assert!(live.path().exists(), "its owner still lives");

    let paths = [live.path().to_path_buf(), next.path().to_path_buf()];
    drop((live, next));
    assert!(paths.iter().all(|path| !path.exists()));
}

/// A job that starts while others sweep still gets a directory that a later
/// job can recognize.
#[cfg(unix)]
#[test]
fn scratch_directories_created_at_the_same_time_are_all_held() {
    use super::ScratchDir;
    use super::tempdir::HELD_SUFFIX;
    let label = format!("scratch-race-{}", std::process::id());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..100 {
                    let dir = ScratchDir::create(&label).unwrap();
                    assert!(dir.path().is_dir());
                    assert!(dir.path().to_string_lossy().ends_with(HELD_SUFFIX));
                }
            });
        }
    });
}
