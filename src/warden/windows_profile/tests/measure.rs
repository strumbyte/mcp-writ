//! What the ACL limits and the plan for several workers rest on. These print
//! numbers and check nothing:
//! `cargo test --lib windows_profile::tests::measure -- --ignored --nocapture`

use std::io::Read as _;
use std::time::{Duration, Instant};

use windows::Win32::Security::DeriveCapabilitySidsFromName;

use super::super::*;
use super::support::owned_sid_bytes;
use crate::enforcement::FsAccess;
use crate::policy::isolation::carve::PieceKind;
use crate::warden::SpawnOptions;

const FILES_PER_FOLDER: usize = 100;

fn report(label: &str, entries: usize, took: Duration, result: Result<(), String>) {
    println!(
        "MEASURE {label}: {entries} entries in {took:?}, {:.1} us each, {result:?}",
        took.as_secs_f64() * 1e6 / entries as f64
    );
}

#[test]
#[ignore = "a measurement, not a check"]
fn time_of_one_acl_entry() {
    for (count, by_entry) in [
        (1_000, false),
        (1_000, true),
        (10_000, false),
        (10_000, true),
        (30_000, false),
    ] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let mut files = Vec::new();
        for index in 0..count {
            let folder = root.join((index / FILES_PER_FOLDER).to_string());
            if index % FILES_PER_FOLDER == 0 {
                std::fs::create_dir(&folder).unwrap();
            }
            let file = folder.join(index.to_string());
            std::fs::write(&file, b"").unwrap();
            files.push(file);
        }
        let mut sandbox = AppContainerSandbox::new("measure").unwrap();
        let (shape, entries) = if by_entry {
            ("by entry", count)
        } else {
            ("tree", 1 + count / FILES_PER_FOLDER + count)
        };
        let start = Instant::now();
        let granted = if by_entry {
            files.iter().try_for_each(|file| {
                sandbox.grant_worker_object(file, PieceKind::File, None, FsAccess::Read)
            })
        } else {
            sandbox.grant_worker_object(&root, PieceKind::Tree, None, FsAccess::Read)
        };
        let took = start.elapsed();
        report(
            &format!("grant, {shape}"),
            entries,
            took,
            granted.map_err(|e| e.to_string()),
        );
        let start = Instant::now();
        let revoked = sandbox.revoke_filesystem_grants();
        report(
            &format!("revoke, {shape}"),
            entries,
            start.elapsed(),
            revoked,
        );
    }
}

/// The SID Windows derives from a capability name of our own.
fn derived_sid(name: &str) -> OwnedSid {
    let mut groups = std::ptr::null_mut();
    let mut group_count = 0;
    let mut sids = std::ptr::null_mut();
    let mut sid_count = 0;
    // SAFETY: on success both arrays and every SID in them belong to the
    // caller, who frees each with LocalFree; the SID is copied out before.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        DeriveCapabilitySidsFromName(
            &HSTRING::from(name),
            &mut groups,
            &mut group_count,
            &mut sids,
            &mut sid_count,
        )
        .unwrap();
        assert_ne!(sid_count, 0, "no SID for {name}");
        let buffer = owned_sid_bytes(*sids);
        for (array, count) in [(groups, group_count), (sids, sid_count)] {
            for index in 0..count as usize {
                let _ = LocalFree(Some(HLOCAL((*array.add(index)).0)));
            }
            let _ = LocalFree(Some(HLOCAL(array.cast())));
        }
        OwnedSid { buffer }
    }
}

/// Run `script` in a new AppContainer whose token also holds `sids`.
fn run(sids: Vec<OwnedSid>, script: &str) -> Result<String, String> {
    let mut sandbox = AppContainerSandbox::new("measure").unwrap();
    sandbox.capability_sids = sids;
    run_in(&mut sandbox, script)
}

fn run_in(sandbox: &mut AppContainerSandbox, script: &str) -> Result<String, String> {
    let system = std::env::var_os("SystemRoot").expect("SystemRoot");
    let cmd = PathBuf::from(system).join("System32\\cmd.exe");
    let args = ["/d", "/s", "/c", script].map(String::from);
    let mut child = sandbox
        .spawn(Some(&cmd), "cmd.exe", &args, &SpawnOptions::default())
        .map_err(|e| e.into_warden_error().to_string())?;
    drop(child.stdin.take());
    let mut shown = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut shown)
        .map_err(|e| e.to_string())?;
    Ok(shown.trim().to_string())
}

#[test]
#[ignore = "a measurement, not a check"]
fn capability_sids_of_our_own() {
    let id = uuid::Uuid::new_v4().simple().to_string();
    let sid = |name: &str| derived_sid(&format!("mcpWrit{name}{id}"));
    let text = |name: &str| sid(name).text().unwrap();
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let sddl = format!(
        "D:P(A;OICI;FA;;;WD)(A;OICI;0x1200a9;;;{})(A;OICI;0x1301bf;;;{})",
        text("Read"),
        text("Write")
    );
    println!("MEASURE capability ACL: {sddl}");
    crate::testutil::set_dacl_from_sddl(&root, &sddl);
    std::fs::write(root.join("data"), "readable").unwrap();
    let plain = root.display().to_string().replace(r"\\?\", "");
    for names in [&[][..], &["Other"], &["Read"], &["Write"]] {
        let made = format!("made{}", names.concat());
        let script = format!("type {plain}\\data & echo x> {plain}\\{made}");
        let shown = run(names.iter().map(|name| sid(name)).collect(), &script);
        println!(
            "MEASURE capability {names:?}: read {}, wrote {}, {shown:?}",
            shown.as_ref().is_ok_and(|text| text.contains("readable")),
            root.join(&made).exists()
        );
    }
    for count in [1, 16, 64, 128, 256, 512, 1_024, 2_048] {
        let sids = (0..count).map(|index| sid(&index.to_string())).collect();
        println!(
            "MEASURE {count} capabilities: {:?}",
            run(sids, "echo started")
        );
    }
}

/// Whether cmd.exe starts a batch file it may read but not execute.
#[test]
#[ignore = "a measurement, not a check"]
fn batch_files_by_access() {
    for access in [FsAccess::Read, FsAccess::ReadWrite, FsAccess::Execute] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let file = root.join("probe.cmd");
        std::fs::write(&file, "@echo started\r\n").unwrap();
        let plain = file.display().to_string().replace(r"\\?\", "");
        let mut sandbox = AppContainerSandbox::new("measure").unwrap();
        sandbox
            .grant_worker_object(&root, PieceKind::Tree, None, access)
            .unwrap();
        println!(
            "MEASURE batch file, {access:?}: type {:?}",
            run_in(&mut sandbox, &format!("type {plain} & {plain}"))
        );
    }
}
