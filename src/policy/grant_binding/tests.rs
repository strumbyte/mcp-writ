use super::*;
use crate::policy::Policy;

#[test]
fn reused_file_id_is_not_sufficient_for_a_new_lifetime() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    fs::create_dir(&dir).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(dir.to_str().unwrap().into());
    let spelling = &policy.fs.read_write[0];
    let reviewed = GrantBindings::capture(&policy).unwrap().unwrap();
    let id = reviewed.get(spelling).unwrap().anchor_id;
    let old_id_only = reviewed.digest("policy");
    let approved = reviewed
        .approval_digest_with("policy", |_| Ok([1; 32]))
        .unwrap();
    drop(reviewed);

    fs::rename(&dir, root.path().join("old")).unwrap();
    fs::create_dir(&dir).unwrap();
    let mut launch = GrantBindings::capture(&policy).unwrap().unwrap();
    // Simulate immediate file ID reuse independently of the test volume.
    let entry = Arc::get_mut(&mut launch)
        .unwrap()
        .entries
        .get_mut(spelling)
        .unwrap();
    entry.identity = Some(id);
    entry.anchor_id = id;
    assert_eq!(launch.digest("policy"), old_id_only);
    // The policy above is absolute-only, so the generation iteration
    // covers exactly the grant entries — the same object lifetime
    // evidence either way, just without the cwd object mixed in.
    let changed = launch
        .approval_digest_with("policy", |_| Ok([2; 32]))
        .unwrap();
    assert_ne!(changed, approved);
    assert!(
        launch
            .approval_digest_with("policy", |_| Err(io::Error::other("no generation")))
            .is_err()
    );
}

/// The working directory is authenticated exactly when a relative
/// spelling makes enforcement depend on it. An absolute-only approval
/// must survive a cwd-object change; a relative one must not.
#[test]
fn cwd_is_bound_exactly_when_a_relative_grant_exists() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    fs::create_dir(&dir).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(dir.to_str().unwrap().into());

    let bindings = GrantBindings::capture(&policy).unwrap().unwrap();
    assert!(!bindings.binds_cwd());
    let digest = bindings.digest("doc");
    let mut moved = GrantBindings::capture(&policy).unwrap().unwrap();
    let cwd = &mut Arc::get_mut(&mut moved).unwrap().cwd;
    cwd.anchor_id = FileIdentity {
        device: cwd.anchor_id.device ^ 1,
        index: cwd.anchor_id.index ^ 1,
    };
    assert_eq!(
        moved.digest("doc"),
        digest,
        "an absolute-only policy authenticates no cwd state"
    );
    let saw_cwd = std::cell::Cell::new(false);
    bindings
        .approval_digest_with("doc", |file| {
            saw_cwd.set(saw_cwd.get() || std::ptr::eq(file, bindings.cwd.pin.as_ref()));
            Ok([0; 32])
        })
        .unwrap();
    assert!(
        !saw_cwd.get(),
        "the generation iteration must skip the cwd pin for absolute-only policies"
    );

    // A relative spelling resolves against the cwd object, so the same
    // mutation must invalidate the approval there. The target need not
    // exist — capture pins the nearest ancestor either way.
    let mut relative_policy = Policy::default();
    relative_policy
        .fs
        .read_write
        .push("mcp-writ-test-missing-rel/out".into());
    let rel = GrantBindings::capture(&relative_policy).unwrap().unwrap();
    assert!(rel.binds_cwd());
    let rel_digest = rel.digest("doc");
    let mut rel_moved = GrantBindings::capture(&relative_policy).unwrap().unwrap();
    let cwd = &mut Arc::get_mut(&mut rel_moved).unwrap().cwd;
    cwd.anchor_id = FileIdentity {
        device: cwd.anchor_id.device ^ 1,
        index: cwd.anchor_id.index ^ 1,
    };
    assert_ne!(
        rel_moved.digest("doc"),
        rel_digest,
        "relative grants resolve against the cwd object — its identity is authenticated"
    );
    let saw_cwd = std::cell::Cell::new(false);
    rel.approval_digest_with("doc", |file| {
        saw_cwd.set(saw_cwd.get() || std::ptr::eq(file, rel.cwd.pin.as_ref()));
        Ok([0; 32])
    })
    .unwrap();
    assert!(
        saw_cwd.get(),
        "the generation iteration must include the cwd pin when relative grants exist"
    );
}

/// Environment probe for the procfs boot-evidence prerequisites,
/// implemented independently of the production generation path: statx
/// the pinned `/proc` root and the `boot_id` object beneath it through
/// the fixed UAPI layout and compare the mount identities. The gate
/// below must decide from the environment — never from the outcome it
/// gates — so a regression in the generation path is a test failure,
/// not a silent skip.
///
/// Returns `Some(root_mount)` when the root exposes a unique mount ID
/// at all, and the boolean is whether the boot object lives in that
/// same mount.
#[cfg(target_os = "linux")]
fn probe_proc_boot_evidence() -> Option<(u64, bool)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const STATX_INO_PROBE: libc::c_uint = 0x0000_0100;
    const STATX_MNT_ID_UNIQUE_PROBE: libc::c_uint = 0x0000_4000;
    // Fixed `struct statx` UAPI field offsets — the same layout the
    // production assertions pin.
    const STX_MASK_OFF: usize = 0x00;
    const STX_INO_OFF: usize = 0x20;
    const STX_MNT_ID_OFF: usize = 0x90;

    fn statx_fields(fd: i32, mask: libc::c_uint) -> Option<(u32, u64, u64)> {
        let mut buf = [0u8; 0x100];
        // SAFETY: `buf` is a writable 0x100-byte statx buffer, the empty
        // path is statically valid, and AT_EMPTY_PATH queries the fd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                fd,
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                mask,
                buf.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return None;
        }
        let stx_mask = u32::from_ne_bytes(buf[STX_MASK_OFF..STX_MASK_OFF + 4].try_into().ok()?);
        let ino = u64::from_ne_bytes(buf[STX_INO_OFF..STX_INO_OFF + 8].try_into().ok()?);
        let mnt = u64::from_ne_bytes(buf[STX_MNT_ID_OFF..STX_MNT_ID_OFF + 8].try_into().ok()?);
        Some((stx_mask, ino, mnt))
    }

    let proc = File::open("/proc").ok()?;
    let mask = STATX_INO_PROBE | STATX_MNT_ID_UNIQUE_PROBE;
    let (root_mask, root_ino, root_mount) = statx_fields(proc.as_raw_fd(), mask)?;
    if root_mask & mask != mask || root_ino != 1 {
        return None;
    }
    // SAFETY: the root fd stays alive for the call, the path is a static
    // NUL-terminated string, and openat does not consume the dirfd.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        libc::openat(
            proc.as_raw_fd(),
            c"sys/kernel/random/boot_id".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return Some((root_mount, false));
    }
    // SAFETY: `raw` is the freshly returned descriptor, owned exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let boot = unsafe { OwnedFd::from_raw_fd(raw) };
    let same_mount = statx_fields(boot.as_raw_fd(), STATX_MNT_ID_UNIQUE_PROBE)
        .map(|(m, _, id)| {
            m & STATX_MNT_ID_UNIQUE_PROBE == STATX_MNT_ID_UNIQUE_PROBE && id == root_mount
        })
        .unwrap_or(false);
    Some((root_mount, same_mount))
}

/// `/proc` has no replaceable root object inside one mount, but many
/// kernels expose neither a birth time nor an export handle for it. On
/// kernels with unique mount IDs that mount identity is enough lifetime
/// evidence for the approval digest. Success is required exactly when
/// the host can supply the evidence — a unique mount ID on the root
/// plus a boot object living in that same mount; hosts that genuinely
/// cannot (older kernels, containers masking `boot_id` with a read-only
/// bind) skip, but a regression anywhere else fails the test.
#[cfg(target_os = "linux")]
#[test]
fn proc_root_generation_uses_unique_mount_id_when_btime_is_absent() {
    let Some((_, same_mount)) = probe_proc_boot_evidence() else {
        crate::testutil::skip_unless_required("procfs root exposes no unique mount ID");
        return;
    };
    if !same_mount {
        crate::testutil::skip_unless_required(
            "boot_id does not live in the procfs root mount (container-masked host)",
        );
        return;
    }
    let proc = File::open("/proc").unwrap();
    generation::read(&proc).expect("procfs root generation with available boot evidence");

    let mut policy = Policy::default();
    policy.fs.read_only.push("/proc".into());
    let snapshot = GrantBindings::capture(&policy)
        .expect("capture a procfs root grant")
        .expect("a filesystem grant produces bindings");
    snapshot.verify().expect("verify the procfs root pin");
    snapshot
        .approval_digest("document")
        .expect("procfs root approval digest with available boot evidence");
}

/// Re-executed mount-scenario probe exit codes: 0 = the forged evidence
/// was refused, 2 = this host cannot stage the scenario at all.
#[cfg(target_os = "linux")]
const BOOTID_BIND_INNER_ENV: &str = "MCP_WRIT_TEST_BOOTID_BIND_INNER";
#[cfg(target_os = "linux")]
const BOOTID_BIND_RC_UNSUPPORTED: i32 = 2;

/// A UUID-shaped file bind-mounted over `sys/kernel/random/boot_id` is
/// not kernel boot evidence: the walk crosses into the bind's own mount
/// object, whose unique mount ID cannot equal the pinned root's. The
/// scenario needs mount privileges, so it runs in a re-executed copy of
/// this test binary inside a private user+pid+mount namespace — never
/// in the host test process.
#[cfg(target_os = "linux")]
#[test]
fn bind_mounted_boot_id_is_not_boot_evidence() {
    if std::env::var_os(BOOTID_BIND_INNER_ENV).is_some() {
        std::process::exit(bind_mounted_boot_id_inner());
    }
    let flags = ["--map-root-user", "--pid", "--fork", "--mount-proc"];
    let probe = std::process::Command::new("unshare")
        .env("LC_ALL", "C")
        .args(flags)
        .arg("true")
        .output();
    let probe = match probe {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            crate::testutil::skip_unless_required("unshare utility unavailable");
            return;
        }
        other => other.expect("run user namespace prerequisite"),
    };
    if !probe.status.success() {
        crate::testutil::skip_unless_required(&format!(
            "private user namespace unavailable: {}",
            String::from_utf8_lossy(&probe.stderr)
        ));
        return;
    }
    let output = std::process::Command::new("unshare")
        .args(flags)
        .arg(crate::testutil::current_test_exe())
        .args([
            "--exact",
            "policy::grant_binding::tests::bind_mounted_boot_id_is_not_boot_evidence",
            "--test-threads=1",
        ])
        .env(BOOTID_BIND_INNER_ENV, "1")
        .output()
        .expect("spawn inner mount-scenario probe");
    match output.status.code() {
        Some(0) => {}
        Some(c) if c == BOOTID_BIND_RC_UNSUPPORTED => {
            crate::testutil::skip_unless_required(
                "host cannot stage the boot_id bind-mount scenario",
            );
        }
        other => panic!(
            "inner probe exited {other:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Inner leg of [`bind_mounted_boot_id_is_not_boot_evidence`] — runs
/// only inside the re-executed, namespaced binary.
#[cfg(target_os = "linux")]
fn bind_mounted_boot_id_inner() -> i32 {
    use std::os::unix::ffi::OsStrExt;

    let Ok(proc) = File::open("/proc") else {
        return BOOTID_BIND_RC_UNSUPPORTED;
    };
    // Control: the fresh namespace procfs must yield generation evidence
    // at all — older kernels and restricted hosts cannot stage the test.
    if generation::read(&proc).is_err() {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    let Ok(scratch) = tempfile::tempdir() else {
        return BOOTID_BIND_RC_UNSUPPORTED;
    };
    let target = std::ffi::CString::new("/proc/sys/kernel/random/boot_id").unwrap();
    let bind_over_boot_id = |source: &Path| -> bool {
        let Ok(src) = std::ffi::CString::new(source.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: both paths are NUL-terminated CStrings that outlive the
        // call; a bind mount takes null fstype and null data.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe {
            libc::mount(
                src.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        rc == 0
    };
    let unbind = || {
        // SAFETY: the target is a NUL-terminated static string;
        // MNT_DETACH detaches the bind even while the pinned fd is open.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        (unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) }) == 0
    };

    // Leg 1: a UUID-shaped regular file bind-mounted over boot_id is
    // not kernel boot evidence — the walk crosses into the bind's own
    // mount object, whose unique mount ID cannot equal the root's.
    let fake = scratch.path().join("boot-id");
    if fs::write(&fake, b"00000000-0000-0000-0000-000000000000\n").is_err() {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    if !bind_over_boot_id(&fake) {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    let regular_refused = generation::read(&proc).is_err();
    if !unbind() {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    if !regular_refused {
        return 1;
    }
    // The bind is gone — the genuine kernel object must be evidence
    // again before the next leg can mean anything.
    if generation::read(&proc).is_err() {
        return 1;
    }

    // Leg 2: a FIFO bind-mounted over boot_id must be *rejected*, not
    // block the probe inside openat — without O_NONBLOCK an
    // empty-writer FIFO open for read never returns.
    let fifo = scratch.path().join("boot-id-fifo");
    let Ok(fifo_c) = std::ffi::CString::new(fifo.as_os_str().as_bytes()) else {
        return BOOTID_BIND_RC_UNSUPPORTED;
    };
    // SAFETY: the path is a NUL-terminated CString that outlives the
    // call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if (unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }) != 0 {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    if !bind_over_boot_id(&fifo) {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    let fifo_refused = generation::read(&proc).is_err();
    if !unbind() {
        return BOOTID_BIND_RC_UNSUPPORTED;
    }
    if fifo_refused { 0 } else { 1 }
}

#[test]
fn missing_grant_rejects_a_new_intermediate_redirect() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    let outside = root.path().join("outside");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&outside).unwrap();
    let spelling = project
        .join("new")
        .join("output")
        .to_str()
        .unwrap()
        .to_owned();
    let mut policy = Policy::default();
    policy.fs.read_write.push(spelling.clone());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    snapshot.verify().unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, project.join("new")).unwrap();
    #[cfg(windows)]
    {
        let output = std::process::Command::new("cmd.exe")
            .current_dir(&project)
            .args(["/d", "/c", "mklink", "/J", "new", r"..\outside"])
            .output()
            .unwrap();
        if !output.status.success() {
            crate::testutil::skip_unless_required("junction fixture unavailable");
            return;
        }
    }
    // The previously pinned ancestor itself is still there. Even if the
    // final leaf is still absent, a new intermediate redirect must fail.
    assert!(snapshot.get(&spelling).unwrap().anchor_unchanged().unwrap());
    assert!(snapshot.verify().is_err());
    assert!(snapshot.approved_pattern(&spelling).is_err());
    fs::create_dir(outside.join("output")).unwrap();
    assert!(snapshot.verify().is_err());
    assert!(snapshot.approved_pattern(&spelling).is_err());
}

#[cfg(windows)]
#[test]
fn ordinary_relative_and_absolute_grants_agree_but_verbatim_dot_is_literal() {
    let root = tempfile::tempdir().unwrap();
    let cwd = root.path().canonicalize().unwrap();
    let plain = root.path().join("report.txt");
    let literal = cwd.join("report.txt.");
    fs::write(&plain, "ordinary").unwrap();
    fs::write(&literal, "verbatim").unwrap();
    let relative = bind("report.txt.", &cwd, false).unwrap();
    let absolute = bind(
        root.path().join("report.txt.").to_str().unwrap(),
        &cwd,
        false,
    )
    .unwrap();
    let verbatim = bind(literal.to_str().unwrap(), &cwd, false).unwrap();
    assert_eq!(relative.resolved, plain.canonicalize().unwrap());
    assert_eq!(absolute.identity, relative.identity);
    assert_eq!(verbatim.resolved, literal);
    assert_ne!(relative.identity, verbatim.identity);
    let normal = crate::pathutil::to_match_string(&relative.resolved);
    let dotted = crate::pathutil::to_match_string(&verbatim.resolved);
    assert!(!crate::pathutil::path_matches_lexical(
        &normal,
        &verbatim.resolved_pattern()
    ));
    assert!(crate::pathutil::path_matches_lexical(
        &dotted,
        &verbatim.resolved_pattern()
    ));
    assert!(!crate::pathutil::path_matches_lexical(
        &dotted,
        &relative.resolved_pattern()
    ));
}

/// Version 4 resolves the folder of `*.pem`; before it, that is a file name.
#[cfg(unix)]
#[test]
fn a_part_of_a_name_is_a_pattern_from_version_4_on() {
    let root = tempfile::tempdir().unwrap();
    let cwd = root.path().canonicalize().unwrap();
    fs::create_dir(cwd.join("real")).unwrap();
    std::os::unix::fs::symlink("real", cwd.join("alias")).unwrap();
    for (spelling, suffix) in [("alias/*.pem", "*.pem"), ("alias/k?/x", "k?/x")] {
        let pattern = bind(spelling, &cwd, true).unwrap();
        assert_eq!(pattern.resolved, cwd.join("real"));
        assert_eq!(pattern.suffix.as_deref(), Some(suffix));
        let name = bind(spelling, &cwd, false).unwrap();
        assert_eq!(name.resolved, cwd.join("real").join(suffix));
        assert_eq!(name.suffix, None);
    }
}

#[test]
fn grant_patterns_can_share_a_prefix_without_granting_that_prefix() {
    let mut policy = Policy::default();
    policy.fs.executable.push("users/*/bin".into());
    policy.fs.read_write.push("users/*/data".into());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    let data = snapshot.get("users/*/data").unwrap();
    assert_eq!(data.suffix.as_deref(), Some("*/data"));
    assert!(data.resolved_pattern().ends_with("/users/*/data"));
    policy.fs.read_write.push("users/*/bin".into());
    assert!(GrantBindings::capture(&policy).is_err());
}

#[test]
fn missing_output_is_bound_to_its_ancestor_without_granting_the_parent() {
    let project = tempfile::tempdir().unwrap();
    let parent = project.path().join("parent");
    fs::create_dir(&parent).unwrap();
    let output = parent.join("new").join("out");
    let spelling = output.to_str().unwrap();
    let mut policy = Policy::default();
    policy.fs.read_write.push(spelling.into());
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    let grant = snapshot.get(spelling).unwrap();
    assert!(grant.identity.is_none());
    assert_eq!(grant.anchor, parent.canonicalize().unwrap());
    assert_eq!(grant.resolved, grant.anchor.join("new").join("out"));
    assert_ne!(grant.resolved, grant.anchor);
    fs::create_dir_all(&output).unwrap();
    // An active Auditor may authorize creation under the approved parent.
    // A subsequent launch must review the new object's identity.
    assert_eq!(
        snapshot.approved_pattern(spelling).unwrap(),
        grant.resolved_pattern()
    );
    assert!(snapshot.verify().is_err());
    let updated = GrantBindings::capture(&policy).unwrap().unwrap();
    assert_ne!(snapshot.digest("doc"), updated.digest("doc"));
    // Windows prevents renaming a directory containing an open child.
    drop(updated);
    fs::rename(&parent, project.path().join("old")).unwrap();
    fs::create_dir_all(&output).unwrap();
    assert!(snapshot.approved_pattern(spelling).is_err());
}

#[test]
fn guest_app_root_is_fixed_and_parent_escapes_are_refused() {
    if crate::testutil::run_in_isolated_test_process(
        "policy::grant_binding::tests::guest_app_root_is_fixed_and_parent_escapes_are_refused",
    ) {
        return;
    }
    let old = std::env::current_dir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let app = project.path().join("app");
    fs::create_dir_all(app.join("data")).unwrap();
    std::env::set_current_dir(&app).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only.push("data/**".into());
    assert!(bind_guest(&mut policy, project.path()).is_err());
    bind_guest(&mut policy, &app.canonicalize().unwrap()).unwrap();
    policy.fs.read_only = vec!["../outside/**".into()];
    assert!(GrantBindings::capture(&policy).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("data", "alias").unwrap();
        policy.fs.read_only = vec!["alias/**".into()];
        assert!(GrantBindings::capture(&policy).is_ok());
        if crate::fspriv::launcher_uid() != 0 {
            assert!(bind_guest(&mut policy, &app.canonicalize().unwrap()).is_err());
        }
        std::os::unix::fs::symlink("absent", "dangling").unwrap();
        policy.fs.read_only = vec!["dangling/**".into()];
        assert!(GrantBindings::capture(&policy).is_err());
    }
    std::env::set_current_dir(old).unwrap();
}

#[cfg(unix)]
#[test]
fn absolute_alias_and_deny_bind_to_the_resolved_objects() {
    let root = tempfile::tempdir().unwrap();
    let alias = root.path().join("alias");
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    std::os::unix::fs::symlink("data", &alias).unwrap();
    let mut policy = Policy::default();
    policy
        .fs
        .denied_paths
        .push(format!("{}/*/private", alias.display()));
    let snapshot = GrantBindings::capture(&policy).unwrap().unwrap();
    if crate::fspriv::launcher_uid() != 0 {
        assert!(snapshot.require_static(None).is_err());
    }
    fs::rename(&data, root.path().join("old")).unwrap();
    fs::create_dir(&data).unwrap();
    assert!(snapshot.verify().is_err());
    assert_ne!(
        snapshot.digest("doc"),
        GrantBindings::capture(&policy)
            .unwrap()
            .unwrap()
            .digest("doc")
    );
    policy.fs.read_write.push(data.to_str().unwrap().into());
    policy.fs.executable.push(alias.to_str().unwrap().into());
    assert!(GrantBindings::capture(&policy).is_err());
}

/// A handle that pins a grant asks for no more than naming it: what the
/// user can search but not list is pinned, and a FIFO without a writer
/// does not hold up the launch.
#[cfg(unix)]
#[test]
fn a_pin_needs_no_right_to_list_and_does_not_wait() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(root.path()).unwrap();
    let dir = base.join("search-only");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o111)).unwrap();
    let fifo = base.join("fifo");
    let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: `name` is a NUL-terminated path that outlives the call.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let link = base.join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();

    let (done, result) = std::sync::mpsc::channel();
    let paths = [dir, fifo];
    std::thread::spawn(move || {
        let pinned = paths.map(|path| pin(&path).map(|file| real_path_of(&file).unwrap() == path));
        done.send(pinned).unwrap();
    });
    let pinned = result
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("a pin waited for the object");
    assert!(pinned.iter().all(|p| matches!(p, Ok(true))), "{pinned:?}");
    assert!(pin(&link).is_err(), "a link must not be followed");
}

/// macOS mounts its automounter on `/home`, which refuses to be opened for
/// reading. A deny below it binds to the real directory all the same.
#[cfg(target_os = "macos")]
#[test]
fn a_deny_below_the_automount_directory_is_bound() {
    let Ok(home) = fs::canonicalize("/home") else {
        crate::testutil::skip_unless_required("/home does not exist");
        return;
    };
    let spelling = "/home/*/.ssh/**";
    let mut policy = Policy::default();
    policy.fs.denied_paths.push(spelling.into());
    let bindings = GrantBindings::capture(&policy).unwrap().unwrap();
    let grant = bindings.get(spelling).unwrap();
    assert_eq!(grant.resolved, home);
    assert!(grant.identity.is_some());
    assert_eq!(
        bindings.approved_pattern(spelling).unwrap(),
        format!("{}/*/.ssh/**", home.display())
    );
    bindings.verify().unwrap();
    bindings.approval_digest("policy").unwrap();
}
