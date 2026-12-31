//! Launches of a version 4 worker, which may be denied a part of what it is
//! allowed.

use std::io::Read as _;
use std::path::Path;

use crate::enforcement::{ControlState, GrantSubject};
use crate::policy::{Policy, default_policy};
use crate::warden::SpawnOptions;

use super::super::grants::grant_intents_for_spawn_with_selected;
use super::super::{WinApply, WinSpawnError, planned_intents, prepare_worker, spawn_sandboxed};
use super::require_appcontainer;

fn worker(allowed: &Path, denied: &[String]) -> Policy {
    let mut policy = default_policy();
    policy.version = 4;
    policy.fs.read_only.clear();
    policy.fs.read_write = vec![allowed.to_string_lossy().into_owned()];
    policy.fs.denied_paths = denied.to_vec();
    policy
}

fn deny(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn a_denied_part_stays_closed_to_the_server() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::create_dir(root.join("open")).unwrap();
    for (name, text) in [
        (".env", "hidden-env"),
        ("private\\key", "hidden-key"),
        ("open\\.env", "hidden-nested"),
        ("open\\data", "shown-nested"),
        ("data", "shown-data"),
        ("changed", "before"),
    ] {
        std::fs::write(root.join(name), text).unwrap();
    }
    let at = |name: &str| root.join(name).display().to_string().replace(r"\\?\", "");
    // No batch file: cmd.exe did not start one in a container, whatever
    // access was granted. No `>nul`: a container cannot open that device on
    // every machine.
    let mut steps = Vec::new();
    for name in [".env", "private\\key", "open\\.env", "open\\data", "data"] {
        steps.push(format!("type {}", at(name)));
    }
    steps.push(format!("echo after> {}", at("changed")));
    for name in [".env", "private\\new", "new"] {
        steps.push(format!("echo broken> {}", at(name)));
    }
    assert!(!root.to_string_lossy().contains(' '), "cmd.exe would split");

    let policy = worker(
        &root,
        &[
            deny(&root.join("private")),
            format!("{}\\**\\.env", root.display()),
        ],
    );
    let mut grants = Vec::new();
    let mut child = spawn_sandboxed(
        &policy,
        None,
        "cmd.exe",
        &["/d", "/s", "/c", &steps.join(" & ")].map(String::from),
        &SpawnOptions::default(),
        &mut grants,
    )
    .map_err(WinSpawnError::into_warden_error)
    .expect("start the worker");
    drop(child.stdin.take());
    let mut shown = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut shown)
        .unwrap();
    for text in ["shown-data", "shown-nested"] {
        assert!(
            shown.contains(text),
            "{text} is allowed: {shown}\n{grants:?}"
        );
    }
    assert!(!shown.contains("hidden"), "{shown}\n{grants:?}");
    let text = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    assert_eq!(text("changed").trim(), "after");
    assert_eq!(text(".env"), "hidden-env");
    assert!(!root.join("private\\new").exists());
    assert!(!root.join("new").exists(), "the folder is granted by entry");
}

#[test]
fn child_processes_start_only_where_allowed() {
    if !require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let image = root.join("server.exe");
    crate::testutil::compile_windows_fixture("windows_isolation/child_process_fixture.rs", &image);
    for allowed in [None, Some(false), Some(true)] {
        let mut policy = worker(&root, &[]);
        policy.fs.executable = std::mem::take(&mut policy.fs.read_write);
        policy.runtime_process = allowed;
        let mut grants = Vec::new();
        let mut child = spawn_sandboxed(
            &policy,
            Some(&image),
            &image.to_string_lossy(),
            &[],
            &SpawnOptions::default(),
            &mut grants,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("start the worker");
        drop(child.stdin.take());
        let text = std::io::read_to_string(child.stdout.take().unwrap()).unwrap();
        assert!(text.contains("thread=ok"), "{allowed:?}: {text}");
        let expected = if allowed == Some(true) {
            "child=ok"
        } else {
            "child=fail:"
        };
        assert!(text.contains(expected), "{allowed:?}: {text}\n{grants:?}");
    }
}

#[test]
fn a_denied_place_open_to_every_package_stops_the_launch() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let secret = root.join("secret");
    std::fs::write(&secret, "x").unwrap();
    let policy = worker(&root, &[deny(&secret)]);
    prepare_worker(&policy, None).expect("nothing else can open it");
    crate::testutil::set_dacl_from_sddl(&secret, "D:P(A;;FA;;;OW)(A;;FR;;;AC)");
    let text = match prepare_worker(&policy, None) {
        Ok(_) => panic!("a deny cannot take this access away"),
        Err(e) => e.to_string(),
    };
    assert!(text.contains("ALL APPLICATION PACKAGES"), "{text}");
}

/// A file named in `allow` that a wildcard deny covers is a denied place too.
#[test]
fn an_open_file_both_allowed_and_denied_stops_the_launch() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let secret = root.join("x.env");
    std::fs::write(&secret, "x").unwrap();
    let policy = worker(&secret, &[deny(&root.join("**\\*.env"))]);
    prepare_worker(&policy, None).expect("nothing else can open it");
    crate::testutil::set_dacl_from_sddl(&secret, "D:P(A;;FA;;;OW)(A;;FR;;;AC)");
    let text = match prepare_worker(&policy, None) {
        Ok(_) => panic!("a deny cannot take this access away"),
        Err(e) => e.to_string(),
    };
    assert!(text.contains("ALL APPLICATION PACKAGES"), "{text}");
    assert!(text.contains("x.env"), "{text}");
}

#[test]
fn an_open_file_below_a_denied_folder_stops_the_launch() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("private\\sub")).unwrap();
    let file = root.join("private\\sub\\file");
    std::fs::write(&file, "x").unwrap();
    let policy = worker(&root, &[deny(&root.join("private"))]);
    prepare_worker(&policy, None).expect("nothing else can open it");
    crate::testutil::set_dacl_from_sddl(&file, "D:P(A;;FA;;;OW)(A;;FR;;;AC)");
    let text = match prepare_worker(&policy, None) {
        Ok(_) => panic!("the file stays open to every container"),
        Err(e) => e.to_string(),
    };
    assert!(text.contains("ALL APPLICATION PACKAGES"), "{text}");
    assert!(text.contains("sub\\file"), "{text}");
}

#[test]
fn a_folder_without_a_listing_below_a_denied_one_stops_the_launch() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let closed = root.join("private\\closed");
    std::fs::create_dir_all(&closed).unwrap();
    std::fs::create_dir(root.join("work")).unwrap();
    let policy = worker(&root, &[deny(&root.join("private"))]);
    prepare_worker(&policy, None).expect("everything can be inspected");
    // Everything but listing it.
    crate::testutil::set_dacl_from_sddl(&closed, "D:P(D;;0x1;;;WD)(A;;FA;;;WD)");
    let result = prepare_worker(&policy, None).map(|_| ());
    let outside = worker(&root.join("work"), &[deny(&root.join("private"))]);
    let reported = prepare_worker(&outside, None).map(|files| {
        planned_intents(
            &outside,
            None,
            "cmd.exe",
            &SpawnOptions::default(),
            Some(&files),
        )
        .into_iter()
        .filter_map(|(grant, _)| grant.reason)
        .any(|reason| reason.contains("their own permissions open"))
    });
    crate::testutil::set_dacl_from_sddl(&closed, "D:P(A;OICI;FA;;;WD)");
    let text = result
        .expect_err("what the folder holds is unknown")
        .to_string();
    assert!(text.contains("private\\closed"), "{text}");
    assert!(text.contains("cannot be listed"), "{text}");
    assert!(reported.expect("the deny is outside the allowed range"));
}

#[test]
fn a_denied_file_with_unreadable_permissions_stops_the_launch_if_usable() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    // The folder does not let its owner delete what it holds.
    let held = root.join("held");
    std::fs::create_dir(&held).unwrap();
    std::fs::create_dir(root.join("work")).unwrap();
    // Read the attributes, and in the second case delete. Neither may read
    // the permissions, which let every container read the file.
    let files = [("0x100080", false), ("0x110080", true)].map(|(mask, usable)| {
        let path = held.join(mask);
        std::fs::write(&path, "x").unwrap();
        crate::testutil::set_dacl_from_sddl(&path, &format!("D:P(A;;{mask};;;OW)(A;;FR;;;AC)"));
        (path, usable)
    });
    crate::testutil::set_dacl_from_sddl(&held, "D:P(A;;0x1600A9;;;OW)");
    let results = files.map(|(path, usable)| {
        let policy = worker(&root.join("work"), &[deny(&path)]);
        let result = prepare_worker(&policy, None).map(|_| ());
        (result.map_err(|e| e.to_string()), usable)
    });
    crate::testutil::set_dacl_from_sddl(&held, "D:P(A;OICI;FA;;;OW)");
    for (result, usable) in results {
        match result {
            Ok(()) => assert!(!usable, "the server could delete the file"),
            Err(text) => {
                assert!(usable, "no server can use the file: {text}");
                assert!(text.contains("permissions cannot be read"), "{text}");
            }
        }
    }
}

#[test]
fn a_program_that_is_a_second_name_of_a_denied_file_is_not_granted() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("work")).unwrap();
    let (server, private) = (root.join("server.exe"), root.join("private.exe"));
    std::fs::write(&server, "inert").unwrap();
    std::fs::hard_link(&server, &private).unwrap();
    for (denied, expected) in [
        (root.join("other.exe"), ControlState::Planned),
        (private, ControlState::Skipped),
    ] {
        let policy = worker(&root.join("work"), &[deny(&denied)]);
        let files = prepare_worker(&policy, None).unwrap_or_else(|e| panic!("{e}"));
        let (intents, image) = grant_intents_for_spawn_with_selected(
            &policy,
            Some(&server),
            "server.exe",
            &SpawnOptions::default(),
            None,
            Some(&files),
        );
        let (grant, _) = &intents[image.expect("the plan has a launch image")];
        assert_eq!(grant.state, expected, "{grant:?}");
    }
}

#[test]
fn the_private_folder_is_granted_beside_wildcard_denies() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let opts = SpawnOptions {
        tmpdir: Some(tmp.path().to_path_buf()),
        ..SpawnOptions::default()
    };
    let policy = worker(&root, &[format!("{}\\**\\.env", root.display())]);
    let files = prepare_worker(&policy, opts.tmpdir.as_deref()).unwrap();
    let intents = planned_intents(&policy, None, "cmd.exe", &opts, Some(&files));
    let mine = tmp.path().canonicalize().unwrap();
    assert!(intents.iter().any(|(grant, apply)| {
        grant.state == ControlState::Planned
            && matches!(apply, Some(WinApply::Worker(granted)) if granted.path() == &mine)
    }));
    assert!(intents.iter().any(|(grant, _)| {
        matches!(
            &grant.subject,
            GrantSubject::Rule {
                kind: "fs_deny",
                ..
            }
        ) && grant.state == ControlState::Skipped
    }));

    let closed = worker(&root, &[deny(tmp.path())]);
    assert!(prepare_worker(&closed, opts.tmpdir.as_deref()).is_err());
}
