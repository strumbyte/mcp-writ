use super::*;

#[test]
fn audit_validation_path_prefers_snapshot_and_falls_back_to_live_log() {
    let dir = tempfile::tempdir().unwrap();
    let report_dir = dir.path().join("report");
    let audit_dir = dir.path().join("logs");
    std::fs::create_dir(&report_dir).unwrap();
    std::fs::create_dir(&audit_dir).unwrap();
    let live = audit_dir.join("audit.jsonl");
    std::fs::write(&live, b"live\n").unwrap();

    let selected = guest_audit_validation_path(&report_dir, &audit_dir);
    assert_eq!(selected, live);

    let snapshot = guest_report::guest_audit_snapshot_path(&report_dir);
    std::fs::write(&snapshot, b"snapshot\n").unwrap();
    let selected = guest_audit_validation_path(&report_dir, &audit_dir);
    assert_eq!(selected, snapshot);
}

#[test]
fn unconfirmed_cleanup_retains_the_staged_launch_tree() {
    for (error, retained) in [
        (
            backends::BackendError::LaunchFailed("refused".into()),
            false,
        ),
        (
            backends::BackendError::CleanupFailed("unit still present".into()),
            true,
        ),
    ] {
        let mut stage = TempLaunchDir::new("docker", uuid::Uuid::new_v4()).unwrap();
        let path = stage.dir.clone();
        for dir in [stage.policy_dir(), stage.runner_dir(), stage.report_dir()] {
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("handoff"), b"payload").unwrap();
        }
        let detail = stage.backend_error(error);
        drop(stage);
        assert_eq!(path.exists(), retained);
        if retained {
            assert!(detail.contains(path.to_str().unwrap()));
            for dir in ["policy", "runner", "report"] {
                assert_eq!(
                    std::fs::read(path.join(dir).join("handoff")).unwrap(),
                    b"payload"
                );
            }
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}

/// Resolve a path to an absolute path, using the current directory as base.
fn resolve_path(path: &str) -> std::io::Result<PathBuf> {
    let p = PathBuf::from(path);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

fn member<'text, 'raw>(
    v: nojson::RawJsonValue<'text, 'raw>,
    name: &str,
) -> nojson::RawJsonValue<'text, 'raw> {
    v.to_member(name).unwrap().required().unwrap()
}

fn pinned_image_options() -> RunImageOptions {
    RunImageOptions {
        engine: Some(EngineKind::Docker),
        isolation: None,
        image: "img@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
        policy: None,
        log_dir: None,
        verbose: false,
        allow_mutable_tag: false,
        server: None,
        report: None,
        runner_binary: None,
        max_frame_bytes: None,
    }
}

/// A command-only isolation is refused before any engine or image
/// work — never an implicit fallback to a normal container, and the
/// refusal records itself on the report.
#[tokio::test]
async fn command_backend_refuses_image_before_engine_work() {
    let temp_dir = tempfile::tempdir().unwrap();
    let report_path = temp_dir.path().join("report.json");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&report_path);
    let options = RunImageOptions {
        isolation: Some(IsolationKind::WindowsSandbox),
        report: Some(report_path.clone()),
        ..pinned_image_options()
    };
    let err = run_image(&options)
        .await
        .expect_err("windows-sandbox is refused");
    assert!(err.to_string().contains("windows-sandbox"), "got: {err}");
    assert!(
        err.to_string().contains("requires a command payload"),
        "got: {err}"
    );

    // The failed report still carries the configured isolation and
    // shows the backend never confirmed it.
    let json = std::fs::read_to_string(&report_path).unwrap();
    let parsed = nojson::RawJson::parse(&json).unwrap();
    let root = parsed.value();
    let isolation = member(root, "isolation");
    assert_eq!(
        member(isolation, "configured").as_string_str().unwrap(),
        "windows-sandbox"
    );
    assert!(member(isolation, "verified").kind().is_null());
    assert!(member(isolation, "unit").kind().is_null());
    assert_eq!(
        member(root, "result").to_object().unwrap().count(),
        3,
        "status/detail/exit_code"
    );
}

/// The refusal identifies the command-only backend to the caller.
#[tokio::test]
async fn command_backend_image_refusal_identifies_backend() {
    let kind = IsolationKind::WindowsSandbox;
    let options = RunImageOptions {
        isolation: Some(kind),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err("refuses");
    assert!(
        err.to_string().contains(kind.name()),
        "kind {}: {err}",
        kind.name()
    );
}

/// `hyperv` is implemented — it passes the "not implemented" gate.
/// On a non-Windows host the declared-capability gate refuses it
/// before any engine work (the substrate is Hyper-V on a Windows
/// docker daemon); on Windows it proceeds to engine resolution, so
/// the failure — if any — is downstream of the isolation gate
/// (docker absent, image foreign, or the guest-build gate).
#[tokio::test]
async fn hyperv_isolation_passes_the_implemented_gate() {
    let temp_dir = tempfile::tempdir().unwrap();
    let report_path = temp_dir.path().join("report.json");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&report_path);
    let options = RunImageOptions {
        isolation: Some(IsolationKind::HyperV),
        engine: Some(EngineKind::Docker),
        report: Some(report_path.clone()),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err(
        "this test does not supply a launchable hyperv environment — the \
         run must fail somewhere after the implemented gate",
    );
    assert!(
        !err.to_string().contains("not implemented in this build"),
        "hyperv is implemented — it must not refuse as unimplemented: {err}"
    );
    if cfg!(target_os = "windows") {
        // Past the gate the run proceeds to engine resolution and
        // image/policy work — whatever fails there is a real
        // prerequisite, not an alias to the OCI container path.
        assert!(
            !err.to_string().contains("not supported on this host OS"),
            "the declared-capability gate only refuses off-Windows: {err}"
        );
    } else {
        assert!(
            err.to_string().contains("not supported on this host OS"),
            "hyperv needs a Windows host: {err}"
        );
    }
    // Either way the refusal is recorded: configured hyperv, never
    // verified (the backend never got to confirm).
    let json = std::fs::read_to_string(&report_path).unwrap();
    let parsed = nojson::RawJson::parse(&json).unwrap();
    let isolation = member(parsed.value(), "isolation");
    assert_eq!(
        member(isolation, "configured").as_string_str().unwrap(),
        "hyperv"
    );
    assert!(member(isolation, "verified").kind().is_null());
}

/// `apple-container` is implemented — it passes the "not
/// implemented" gate. On a non-macOS host the declared-capability
/// gate refuses it before any driver work (the substrate is a
/// macOS-only Virtualization.framework product); on macOS it
/// proceeds to driver resolution, so the failure — if any — is
/// downstream of the isolation gate (the `container` CLI absent, the
/// apiserver stopped, or the image foreign).
#[tokio::test]
async fn apple_isolation_passes_the_implemented_gate() {
    let temp_dir = tempfile::tempdir().unwrap();
    let report_path = temp_dir.path().join("report.json");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&report_path);
    let options = RunImageOptions {
        isolation: Some(IsolationKind::AppleContainer),
        engine: None, // the substrate's own `container` CLI drives it
        report: Some(report_path.clone()),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err(
        "this test does not supply a launchable apple environment — the \
         run must fail somewhere after the implemented gate",
    );
    assert!(
        !err.to_string().contains("not implemented in this build"),
        "apple-container is implemented — it must not refuse as \
         unimplemented: {err}"
    );
    if cfg!(target_os = "macos") {
        // Past the gate the run proceeds to driver resolution and
        // image/policy work — whatever fails there is a real
        // prerequisite, not an alias to the OCI container path.
        assert!(
            !err.to_string().contains("not supported on this host OS"),
            "the declared-capability gate only refuses off-macOS: {err}"
        );
    } else {
        assert!(
            err.to_string().contains("not supported on this host OS"),
            "apple-container needs a macOS host: {err}"
        );
    }
    // Either way the refusal is recorded: configured apple-container,
    // never verified (the backend never got to confirm).
    let json = std::fs::read_to_string(&report_path).unwrap();
    let parsed = nojson::RawJson::parse(&json).unwrap();
    let isolation = member(parsed.value(), "isolation");
    assert_eq!(
        member(isolation, "configured").as_string_str().unwrap(),
        "apple-container"
    );
    assert!(member(isolation, "verified").kind().is_null());
}

/// `--engine` does not apply to a substrate-driven isolation — the
/// flag is refused rather than silently ignored, so a user who
/// passes `--engine podman --isolation apple-container` cannot
/// believe podman launched anything. (On non-macOS hosts the
/// host-OS gate still refuses first.)
#[tokio::test]
async fn apple_isolation_refuses_an_engine_flag() {
    let options = RunImageOptions {
        isolation: Some(IsolationKind::AppleContainer),
        engine: Some(EngineKind::Docker),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err("refuses");
    if cfg!(target_os = "macos") {
        assert!(
            err.to_string().contains("--engine"),
            "--engine must be refused explicitly on a macOS host: {err}"
        );
    } else {
        assert!(
            err.to_string().contains("not supported on this host OS"),
            "the host-OS gate precedes the engine flag: {err}"
        );
    }
}

/// `kata` is implemented — it passes the "not implemented" gate. On
/// a non-Linux host the declared-capability gate refuses it before
/// any engine work (the validated stack needs dockerd + KVM); on
/// Linux it proceeds to engine resolution, so the failure — if any —
/// is downstream of the isolation gate (engine missing, image
/// absent, or the kata runtime unregistered).
#[tokio::test]
async fn kata_isolation_passes_the_implemented_gate() {
    let temp_dir = tempfile::tempdir().unwrap();
    let report_path = temp_dir.path().join("report.json");
    #[cfg(windows)]
    crate::fspriv::permit_replaceable_path(&report_path);
    let options = RunImageOptions {
        isolation: Some(IsolationKind::Kata),
        engine: Some(EngineKind::Docker),
        report: Some(report_path.clone()),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err(
        "this test does not supply a launchable kata environment — the \
         run must fail somewhere after the implemented gate",
    );
    assert!(
        !err.to_string().contains("not implemented in this build"),
        "kata is implemented — it must not refuse as unimplemented: {err}"
    );
    if cfg!(target_os = "linux") {
        // Past the gate the run proceeds to engine resolution and
        // image/policy work — whatever fails there is a real
        // prerequisite, not an alias to container.
        assert!(
            !err.to_string().contains("not supported on this host OS"),
            "the declared-capability gate only refuses off-Linux: {err}"
        );
    } else {
        assert!(
            err.to_string().contains("not supported on this host OS"),
            "kata needs a Linux host: {err}"
        );
    }
    // Either way the refusal is recorded: configured kata, never
    // verified (the backend never got to confirm).
    let json = std::fs::read_to_string(&report_path).unwrap();
    let parsed = nojson::RawJson::parse(&json).unwrap();
    let isolation = member(parsed.value(), "isolation");
    assert_eq!(
        member(isolation, "configured").as_string_str().unwrap(),
        "kata"
    );
    assert!(member(isolation, "verified").kind().is_null());
}

/// `container` (the default) does not refuse at the isolation gate —
/// the run proceeds to engine resolution and fails there on a host
/// without docker, which proves the isolation check passed it
/// through rather than rejecting it.
#[tokio::test]
async fn default_container_isolation_passes_the_gate() {
    let options = RunImageOptions {
        engine: Some(EngineKind::Buildah),
        ..pinned_image_options()
    };
    let err = run_image(&options).await.expect_err("buildah cannot run");
    // The refusal is the engine's, not the isolation gate's.
    assert!(
        !err.to_string().contains("not implemented in this build"),
        "isolation gate must pass container through, got: {err}"
    );
}

/// The resolved runner source sits outside the log share when its
/// configured spelling traverses a share-local symlink — the spelled
/// comparison must still refuse, since the workload can repoint the
/// link and seize the location the next launch resolves.
#[cfg(unix)]
#[test]
fn log_share_refuses_runner_spelled_through_share_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&real).unwrap();
    let runner = real.join("mcp-secure-runner");
    std::fs::write(&runner, b"#!").unwrap();
    std::os::unix::fs::symlink(&real, share.join("runner-parent")).unwrap();
    let spelled = share.join("runner-parent").join("mcp-secure-runner");
    let log_resolved = std::fs::canonicalize(&share).unwrap();

    // Sanity: the spelled path resolves outside the share — only the
    // spelled-chain comparison catches the overlap.
    let resolved = std::fs::canonicalize(&spelled).unwrap();
    assert!(!resolved.starts_with(&log_resolved));
    assert!(
        log_share_conflicts_artifact(&log_resolved, &spelled),
        "a runner spelled through a share-local symlink must conflict"
    );
    // The real object itself is honestly outside the share — clean.
    assert!(!log_share_conflicts_artifact(&log_resolved, &runner));
}

/// A two-link chain — `outside/alias` → `share/runner-parent` →
/// `real` — hides the share-local hop behind an outside spelling: the
/// final object and every lexical ancestor sit outside the share, so
/// only the intermediate-hop comparison catches that resolution
/// traverses a link the workload can repoint.
#[cfg(unix)]
#[test]
fn log_share_refuses_artifact_resolved_through_chained_share_link() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let outside = dir.path().join("outside");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&real).unwrap();
    let runner = real.join("mcp-secure-runner");
    std::fs::write(&runner, b"#!").unwrap();
    let log_resolved = std::fs::canonicalize(&share).unwrap();
    // The chain is spelled through the *resolved* share so the hop
    // location comparison holds wherever the tempdir itself is linked.
    std::os::unix::fs::symlink(&real, log_resolved.join("runner-parent")).unwrap();
    std::os::unix::fs::symlink(log_resolved.join("runner-parent"), outside.join("alias")).unwrap();
    let spelled = outside.join("alias").join("mcp-secure-runner");

    // Sanity: the spelled path resolves outside the share and names no
    // share path lexically — the traversed hop is the only tell.
    let resolved = std::fs::canonicalize(&spelled).unwrap();
    assert!(!resolved.starts_with(&log_resolved));
    assert!(
        log_share_conflicts_artifact(&log_resolved, &spelled),
        "an artifact whose resolution traverses a share-local link must conflict"
    );
    assert!(!log_share_conflicts_artifact(&log_resolved, &runner));
}

/// A hop target's own parent hides the share traversal: the alias
/// points at `mid/runner-parent`, and `mid` resolves through the
/// share-local link `x`. Resolving the hop's parent to its final
/// object misses the intermediate — only walking each hop component's
/// own link chain sees the repointable link the workload controls.
#[cfg(unix)]
#[test]
fn log_share_refuses_artifact_whose_hop_parent_chains_through_share() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let outside = dir.path().join("outside");
    let mid_parent = dir.path().join("mid-parent");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&mid_parent).unwrap();
    std::fs::create_dir_all(real.join("runner-parent")).unwrap();
    let runner = real.join("runner-parent").join("mcp-secure-runner");
    std::fs::write(&runner, b"#!").unwrap();
    let log_resolved = std::fs::canonicalize(&share).unwrap();
    // `mid` is an outside-spelled link whose target is a *link inside
    // the share*: the hop's parent path traverses a chain the workload
    // can repoint while every fully-resolved comparison lands outside.
    std::os::unix::fs::symlink(&real, log_resolved.join("x")).unwrap();
    std::os::unix::fs::symlink(log_resolved.join("x"), mid_parent.join("mid")).unwrap();
    std::os::unix::fs::symlink(
        mid_parent.join("mid").join("runner-parent"),
        outside.join("alias"),
    )
    .unwrap();
    let spelled = outside.join("alias").join("mcp-secure-runner");

    // Sanity: the spelled path resolves outside the share and names no
    // share path lexically — the hop's ancestor chain is the only tell.
    let resolved = std::fs::canonicalize(&spelled).unwrap();
    assert!(!resolved.starts_with(&log_resolved));
    assert!(
        log_share_conflicts_artifact(&log_resolved, &spelled),
        "an artifact whose hop parent traverses a share-local link must conflict"
    );
    assert!(!log_share_conflicts_artifact(&log_resolved, &runner));
}

/// A `..` component is applied to the *resolved* prefix, not the
/// spelled one: `a_link/../x` collapses to `x` lexically and drops the
/// link from the spelled path entirely, but the filesystem resolves
/// `a_link` first — through a share-local link — so the traversal
/// still crosses a hop the workload can repoint.
#[cfg(unix)]
#[test]
fn log_share_refuses_artifact_spelling_dotdot_across_link() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let aparent = dir.path().join("aparent");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&aparent).unwrap();
    std::fs::create_dir_all(real.join("y")).unwrap();
    std::fs::create_dir_all(real.join("x")).unwrap();
    let runner = real.join("x").join("mcp-secure-runner");
    std::fs::write(&runner, b"#!").unwrap();
    let log_resolved = std::fs::canonicalize(&share).unwrap();
    // `a_link` resolves through the share-local link `L2` to `real/y`;
    // the spelled `..` then pops `y`, landing the artifact in `real/x`
    // — outside — while the traversal touched `share/L2` all along.
    std::os::unix::fs::symlink(real.join("y"), log_resolved.join("L2")).unwrap();
    std::os::unix::fs::symlink(log_resolved.join("L2"), aparent.join("a_link")).unwrap();
    let spelled = aparent
        .join("a_link")
        .join("..")
        .join("x")
        .join("mcp-secure-runner");

    // Sanity: the spelled path resolves outside the share, and its
    // lexical collapse drops every share-bearing component.
    let resolved = std::fs::canonicalize(&spelled).unwrap();
    assert!(!resolved.starts_with(&log_resolved));
    let collapsed = crate::fsoverlap::absolutize_lexical(&spelled);
    assert!(!collapsed.starts_with(&log_resolved));
    assert!(
        log_share_conflicts_artifact(&log_resolved, &spelled),
        "a `..` traversal through a share-local link must conflict"
    );
    assert!(!log_share_conflicts_artifact(&log_resolved, &runner));
}

/// Windows spelling of the chained-share-link refusal: the canonical
/// share root carries the `\\?\` verbatim prefix while `read_link`
/// hands the traversal the target's stored — plain — spelling, so
/// containment must compare normalized forms rather than the stored
/// prefixes. (Win32 collapses `..` lexically before following links,
/// so the `..` traversal shape from the unix tests does not exist
/// here.) Directory symlinks need privilege; the test skips honestly
/// when the host cannot create them.
#[cfg(windows)]
#[test]
fn log_share_refuses_artifact_through_plain_spelled_share_link() {
    use std::os::windows::fs::symlink_dir;
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let aparent = dir.path().join("aparent");
    let real = dir.path().join("real");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::create_dir_all(&aparent).unwrap();
    std::fs::create_dir_all(&real).unwrap();
    let runner = real.join("mcp-secure-runner");
    std::fs::write(&runner, b"MZ").unwrap();
    let log_resolved = std::fs::canonicalize(&share).unwrap();
    // Canonical-but-plain spellings for the link targets — the spelled
    // `dir.path()` may carry short names the canonical root does not,
    // so the fixture spells the canonical components without the
    // `\\?\` prefix: exactly the plain-vs-verbatim mismatch the
    // containment fold must normalize.
    let plain = |p: &std::path::Path| {
        let s = p.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return std::path::PathBuf::from(format!(r"\\{rest}"));
        }
        std::path::PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
    };
    let plain_share = plain(&log_resolved);
    let plain_real = plain(&std::fs::canonicalize(&real).unwrap());
    // `a_link` lands on a share-local link whose own target resolves
    // outside — `read_link` returns the *plain* `C:\…` spelling the
    // link was created with, under a `\\?\`-prefixed share root.
    if !crate::testutil::symlink_fixture_available(
        symlink_dir(&plain_real, plain_share.join("L2"))
            .and_then(|()| symlink_dir(plain_share.join("L2"), aparent.join("a_link"))),
    ) {
        return;
    }
    let spelled = aparent.join("a_link").join("mcp-secure-runner");

    // Sanity: the spelled path resolves outside the share — yet the
    // traversal touched the repointable `share\L2` hop to get there.
    let resolved = std::fs::canonicalize(&spelled).unwrap();
    assert!(!resolved.starts_with(&log_resolved));
    assert!(
        log_share_conflicts_artifact(&log_resolved, &spelled),
        "a traversal through a share-local link must conflict"
    );
    assert!(!log_share_conflicts_artifact(&log_resolved, &runner));
}

/// The plain overlap directions still hold: an artifact inside the
/// share refuses, an unrelated path stays clean, and a share inside a
/// sensitive ancestor refuses.
#[test]
fn log_share_overlap_directions() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    std::fs::create_dir_all(&share).unwrap();
    let log_resolved = std::fs::canonicalize(&share).unwrap();

    assert!(log_share_conflicts_artifact(
        &log_resolved,
        &share.join("policy.kdl")
    ));
    assert!(log_share_conflicts_artifact(&log_resolved, dir.path()));
    assert!(!log_share_conflicts_artifact(
        &log_resolved,
        &dir.path().join("elsewhere")
    ));
}

/// An unavailable `current_exe` (`/proc/self/exe` unreadable, a
/// renamed-away image) must abort the launch — the overlap check
/// cannot prove the running image is outside the share.
#[test]
fn current_exe_failure_aborts_launch() {
    let mut sensitive = Vec::new();
    let err = push_current_exe(
        &mut sensitive,
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no /proc/self/exe",
        )),
    )
    .expect_err("an unavailable executable path must abort");
    assert!(err.contains("cannot establish"), "{err}");
    assert!(sensitive.is_empty());

    // The success path keeps the resolved image in the sensitive set —
    // any `Ok` path exercises it; the host executable's own location
    // is not what is under test.
    push_current_exe(&mut sensitive, Ok(PathBuf::from("mcp-writ"))).unwrap();
    assert_eq!(sensitive.len(), 1);
}

/// `canonicalize` spells every artifact `\\?\`-verbatim on Windows —
/// a policy inside the log share must still conflict when both sides
/// reach the check verbatim-spelled. `resolve_grant_spelling` keeps
/// the verbatim prefix, so the fallback comparison resolves links
/// rather than stopping at the spelled form.
#[cfg(windows)]
#[test]
fn log_share_detects_nested_policy_through_verbatim_spellings() {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    let sub = share.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let policy = sub.join("policy.kdl");
    std::fs::write(&policy, b"policy").unwrap();
    let log_resolved =
        crate::fsoverlap::resolve_grant_spelling(&share.canonicalize().unwrap().to_string_lossy())
            .expect("a canonicalized dir must resolve");
    let artifact = std::fs::canonicalize(&policy).unwrap();
    assert!(
        artifact.to_string_lossy().starts_with(r"\\?\"),
        "fixture must produce a verbatim spelling: {}",
        artifact.display()
    );
    assert!(
        log_share_conflicts_artifact(&log_resolved, &artifact),
        "a policy nested beneath the verbatim log dir must conflict"
    );
}

/// A verbatim `\\?\…\audit.` component names a *different* object than
/// its normalized sibling `…\audit` — non-verbatim resolution strips
/// the trailing dot. The overlap check must keep the verbatim spelling
/// so a mount of `audit.` is compared against `audit.`, never the
/// normalized `audit`: a policy inside `audit.` conflicts with that
/// mount, and the sibling `audit` mount must not conflate the two.
#[cfg(windows)]
#[test]
fn log_share_verbatim_audit_dot_dir_is_not_normalized_away() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap(); // `\\?\…` verbatim
    let audit_dot = PathBuf::from(format!(r"{}\audit.", base.display()));
    std::fs::create_dir(&audit_dot).expect("create the literal `audit.` dir");
    let audit_plain = PathBuf::from(format!(r"{}\audit", base.display()));
    std::fs::create_dir(&audit_plain).expect("create the sibling `audit` dir");
    let policy = audit_dot.join("policy.kdl");
    std::fs::write(&policy, b"policy").unwrap();
    let artifact = std::fs::canonicalize(&policy).unwrap();
    assert!(
        artifact.to_string_lossy().contains(r"audit.\"),
        "fixture must keep the literal `audit.` component: {}",
        artifact.display()
    );

    let audit_dot_resolved = crate::fsoverlap::resolve_grant_spelling(&audit_dot.to_string_lossy())
        .expect("a verbatim dir must resolve");
    assert!(
        audit_dot_resolved.to_string_lossy().contains("audit."),
        "resolution must preserve the `audit.` component, got {}",
        audit_dot_resolved.display()
    );
    assert!(
        log_share_conflicts_artifact(&audit_dot_resolved, &artifact),
        "a policy inside the verbatim `audit.` mount must conflict — \
         the check may not inspect the normalized `audit` instead"
    );
    // Distinct objects stay distinct: a mount of `audit` does not
    // cover a policy inside `audit.`, and vice versa.
    let audit_plain_resolved =
        crate::fsoverlap::resolve_grant_spelling(&audit_plain.to_string_lossy())
            .expect("the plain sibling must resolve");
    assert!(
        !log_share_conflicts_artifact(&audit_plain_resolved, &artifact),
        "`audit` and `audit.` are different objects — no conflation"
    );
}

/// A verbatim `\\?\…\audit ` component (trailing space) is likewise a
/// different object from its unspaced sibling. `grant_spellings` must not
/// trim the space away before the overlap comparison, or a policy inside
/// the literal trailing-space mount would be judged against `audit`.
#[cfg(windows)]
#[test]
fn log_share_verbatim_trailing_space_dir_is_not_trimmed_to_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap(); // `\\?\…` verbatim
    let audit_space = PathBuf::from(format!(r"{}\audit ", base.display()));
    std::fs::create_dir(&audit_space).expect("create the literal trailing-space dir");
    let audit_plain = PathBuf::from(format!(r"{}\audit", base.display()));
    std::fs::create_dir(&audit_plain).expect("create the sibling `audit` dir");
    let policy = audit_space.join("policy.kdl");
    std::fs::write(&policy, b"policy").unwrap();
    let artifact = std::fs::canonicalize(&policy).unwrap();
    assert!(
        artifact.to_string_lossy().contains("audit \\"),
        "fixture must keep the trailing-space component: {}",
        artifact.display()
    );

    let audit_space_resolved =
        crate::fsoverlap::resolve_grant_spelling(&audit_space.to_string_lossy())
            .expect("a verbatim trailing-space dir must resolve");
    assert!(
        audit_space_resolved.to_string_lossy().ends_with("audit "),
        "resolution must preserve the trailing-space component, got {}",
        audit_space_resolved.display()
    );
    assert!(
        log_share_conflicts_artifact(&audit_space_resolved, &artifact),
        "a policy inside the trailing-space mount must conflict with that mount"
    );
    let audit_plain_resolved =
        crate::fsoverlap::resolve_grant_spelling(&audit_plain.to_string_lossy())
            .expect("the plain sibling must resolve");
    assert!(
        !log_share_conflicts_artifact(&audit_plain_resolved, &artifact),
        "`audit` and `audit ` are different objects — no whitespace trimming"
    );
}

/// Image reference/digest pair the fake engine inspects. The policy's
/// docker-manifest pin matches it exactly, so the vulnerable embedded-runner
/// fallback would be admissible if one existed.
fn runner_trust_image() -> (String, String) {
    let hex = "a".repeat(64);
    (format!("img@sha256:{hex}"), format!("sha256:{hex}"))
}

/// Write the policy that admits the fake image digest, returning its path and
/// the operator approval digest the launch-time authority gate requires.
fn write_runner_trust_policy(dir: &Path) -> (PathBuf, String) {
    let (_image, digest) = runner_trust_image();
    let policy = dir.join("policy.kdl");
    std::fs::write(
        &policy,
        format!(
            "policy version=1\n\
             server \"img-only\" {{\n\
             \x20   tool \"read_file\"\n\
             \x20   docker-manifest-hash \"{digest}\" target=\"img\"\n\
             }}\n"
        ),
    )
    .unwrap();
    let loaded = crate::policy::loader::load_policy(&policy).unwrap();
    let bound = loaded.bind_to_server(None).unwrap();
    let approval = crate::policy::authority::document_hash_for_approval(&bound).unwrap();
    (policy, approval)
}

/// Inspect metadata for the digest-admitted image. Its ENV deliberately
/// claims report capability and a version no host runner ever emitted: image
/// metadata must never authenticate the enforcement component.
fn runner_trust_inspect_json() -> String {
    let (_image, digest) = runner_trust_image();
    let arch = std::env::consts::ARCH;
    let inspect_json = format!(
        "[{{\"Id\":\"{digest}\",\"RepoDigests\":[\"docker.io/library/img@{digest}\"],\
         \"Os\":\"linux\",\"Architecture\":\"{arch}\",\"Config\":{{\
         \"Entrypoint\":[\"/usr/local/bin/mcp-secure-runner\"],\
         \"Env\":[\"MCP_WRIT_RUNNER_CAPS={{\\\"v\\\":\\\"9.9.9-image\\\",\\\"caps\\\":[\\\"guest-report-1\\\"]}}\"]\
         }}}}]"
    );
    nojson::RawJson::parse(&inspect_json).expect("fake inspect JSON must parse");
    inspect_json
}

/// Engine test double. It carries the launch through image inspection, and
/// records whether a vulnerable fallback reached container execution.
struct FakeDockerEngine {
    inspect_json: String,
    run_invoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ContainerEngine for FakeDockerEngine {
    fn name(&self) -> &str {
        "docker"
    }

    fn build<'a>(
        &'a self,
        _dockerfile_path: &'a str,
        _tag: &'a str,
        _context_dir: &'a str,
        _no_cache: bool,
    ) -> crate::container::engine::BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move { Err(EngineError::Unsupported("test engine".into())) })
    }

    fn inspect<'a>(
        &'a self,
        _image: &'a str,
    ) -> crate::container::engine::BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move { Ok(self.inspect_json.clone()) })
    }

    fn tag<'a>(
        &'a self,
        _source: &'a str,
        _target: &'a str,
    ) -> crate::container::engine::BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move { Err(EngineError::Unsupported("test engine".into())) })
    }

    fn remove_image<'a>(
        &'a self,
        _image: &'a str,
    ) -> crate::container::engine::BoxFuture<'a, Result<(), EngineError>> {
        Box::pin(async move { Err(EngineError::Unsupported("test engine".into())) })
    }

    fn info<'a>(&'a self) -> crate::container::engine::BoxFuture<'a, Result<String, EngineError>> {
        Box::pin(async move { Ok("{\"OSType\":\"linux\"}".to_string()) })
    }

    fn run<'a>(
        &'a self,
        _image: &'a str,
        _args: &'a [&'a str],
        _stdin_pipe: bool,
    ) -> crate::container::engine::BoxFuture<'a, Result<tokio::process::Child, EngineError>> {
        Box::pin(async move {
            self.run_invoked
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Err(EngineError::Unsupported(
                "test engine reached container execution".into(),
            ))
        })
    }

    fn is_available(&self) -> bool {
        true
    }
}

/// A digest-admitted malicious image must not supply the enforcement runner:
/// with no host-authenticated runner, launch refuses before the engine's `run`
/// even though image ENV claims a report-capable runner and the digest pin
/// matches exactly.
#[tokio::test]
async fn pinned_image_embedded_runner_never_substitutes_for_host_runner() {
    const NAME: &str =
        "container::runner::tests::pinned_image_embedded_runner_never_substitutes_for_host_runner";
    const FIXTURE_ENV: &str = "MCP_WRIT_RUNNER_TRUST_FIXTURE";

    if std::env::var("MCP_WRIT_ISOLATED_LIBTEST").as_deref() != Ok(NAME) {
        let fixture = tempfile::tempdir().unwrap();
        let (_policy, approval) = write_runner_trust_policy(fixture.path());
        assert!(crate::testutil::run_in_isolated_test_process_with_env(
            NAME,
            &[
                (
                    crate::policy::authority::POLICY_APPROVAL_SHA256_ENV,
                    std::ffi::OsStr::new(&approval),
                ),
                (FIXTURE_ENV, fixture.path().as_os_str()),
                ("MCP_SECURE_RUNNER_PATH", std::ffi::OsStr::new("")),
            ],
        ));
        return;
    }

    // Cargo unit-test executables live in target/*/deps without a sibling
    // runners/ drop. Assert that layout: if one appears, this test no longer
    // models the no-host-runner path and must be restructured rather than
    // silently testing a mounted-host-runner launch.
    let exe = crate::testutil::current_test_exe();
    let runner_dir = exe.parent().unwrap().join("runners");
    for name in [
        "mcp-secure-runner-linux-amd64",
        "mcp-secure-runner-linux-x86_64",
        "mcp-secure-runner-linux-arm64",
        "mcp-secure-runner-linux-aarch64",
    ] {
        assert!(
            !runner_dir.join(name).exists(),
            "test layout must not auto-discover {}",
            runner_dir.join(name).display()
        );
    }

    let fixture = PathBuf::from(std::env::var_os(FIXTURE_ENV).unwrap());
    let (image, _) = runner_trust_image();
    let report = fixture.join("report.json");
    let options = RunImageOptions {
        engine: Some(EngineKind::Docker),
        isolation: None,
        image,
        policy: Some(fixture.join("policy.kdl")),
        log_dir: None,
        verbose: false,
        allow_mutable_tag: false,
        server: None,
        report: Some(report),
        runner_binary: None,
        max_frame_bytes: None,
    };
    let run_invoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let engine = Box::new(FakeDockerEngine {
        inspect_json: runner_trust_inspect_json(),
        run_invoked: run_invoked.clone(),
    });
    let mut rec = HostRunRec::new(
        Some(crate::execution::EngineName::Docker),
        IsolationKind::Container,
    );
    let err = run_image_inner_with_engine(&options, &mut rec, engine)
        .await
        .expect_err("a policy-admitted image must not authenticate its own runner");
    let text = err.to_string();
    assert!(
        text.contains("no host-authenticated mcp-secure-runner"),
        "refusal must name the missing host-authenticated runner: {text}"
    );
    assert!(
        !run_invoked.load(std::sync::atomic::Ordering::SeqCst),
        "the fake engine must never receive a container run invocation"
    );
}

#[test]
fn test_image_ref_is_digest_pinned() {
    assert!(image_ref_is_digest_pinned(
        "example.com/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ));
    assert!(!image_ref_is_digest_pinned("example.com/app:latest"));
    assert!(!image_ref_is_digest_pinned("example.com/app"));
}

#[test]
fn test_resolve_path_absolute() {
    #[cfg(windows)]
    let abs_str = "C:\\absolute\\path";
    #[cfg(not(windows))]
    let abs_str = "/absolute/path";

    let result = resolve_path(abs_str);
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), PathBuf::from(abs_str));
}

#[test]
fn test_resolve_path_relative() {
    let result = resolve_path("relative/path");
    assert!(result.is_ok());
    let resolved = result.unwrap();
    assert!(resolved.is_absolute());
    assert!(resolved.ends_with("relative/path"));
}
