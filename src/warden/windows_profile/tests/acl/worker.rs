//! Entries for the files of a version 4 worker.

use super::super::super::acl::*;
use super::super::super::capabilities::*;
use super::super::super::tree::*;
use super::super::super::*;
use super::super::support::*;
use crate::enforcement::FsAccess;
use crate::policy::isolation::carve::PieceKind;

const EXECUTE: u32 = FILE_TRAVERSE;

fn rights(path: &Path, sid: &[u8]) -> Vec<(u8, u32)> {
    acl_sid_ace_shapes(path, sid)
        .into_iter()
        .map(|(flags, mask)| (flags, file_stored_access_mask(mask)))
        .collect()
}

fn any(path: &Path, sid: &[u8], right: u32) -> bool {
    rights(path, sid).iter().any(|(_, mask)| mask & right != 0)
}

fn identity(path: &Path) -> crate::fspriv::FileIdentity {
    let file = open_acl_object(path, false, false).unwrap();
    crate::fspriv::file_identity(&file).unwrap()
}

#[test]
fn only_exec_grants_let_files_run() {
    if !crate::testutil::require_appcontainer() {
        return;
    }
    for access in [FsAccess::Read, FsAccess::ReadWrite, FsAccess::Execute] {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("folder");
        let file = folder.join("program.exe");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(&file, b"").unwrap();
        let mut sandbox = AppContainerSandbox::new("worker-shape").unwrap();
        let sid = owned_sid_bytes(sandbox.container_sid);
        sandbox
            .grant_worker_object(&root, PieceKind::Tree, None, access)
            .unwrap();
        let late = folder.join("late.exe");
        std::fs::write(&late, b"").unwrap();
        for folder in [&root, &folder] {
            assert!(any(folder, &sid, EXECUTE), "folders must open: {access:?}");
        }
        for file in [&file, &late] {
            assert!(any(file, &sid, FILE_LIST_DIRECTORY), "{access:?}");
            assert_eq!(any(file, &sid, EXECUTE), access == FsAccess::Execute);
            assert_eq!(
                any(file, &sid, FILE_WRITE_DATA),
                access == FsAccess::ReadWrite
            );
        }
        sandbox.revoke_filesystem_grants().unwrap();
        for path in [&root, &folder, &file, &late] {
            assert!(!acl_has_sid_bytes(path, &sid), "{}", path.display());
        }
    }
}

#[test]
fn a_listed_folder_passes_nothing_on() {
    if !crate::testutil::require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let mut sandbox = AppContainerSandbox::new("worker-list").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    sandbox
        .grant_worker_object(
            &root,
            PieceKind::List,
            Some(identity(&root)),
            FsAccess::ReadWrite,
        )
        .unwrap();
    let late = root.join(".env");
    std::fs::write(&late, b"secret").unwrap();
    assert!(any(&root, &sid, FILE_LIST_DIRECTORY));
    assert!(!any(&root, &sid, FILE_WRITE_DATA));
    assert!(!acl_has_sid_bytes(&late, &sid));
}

#[test]
fn what_was_swapped_in_after_the_scan_gets_no_entry() {
    if !crate::testutil::require_appcontainer() {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let file = root.join("file");
    std::fs::write(&file, b"scanned").unwrap();
    let scanned = identity(&file);
    // Kept, so that its number is not given to the new file.
    std::fs::rename(&file, root.join("old")).unwrap();
    std::fs::write(&file, b"other").unwrap();
    let mut sandbox = AppContainerSandbox::new("worker-swap").unwrap();
    let sid = owned_sid_bytes(sandbox.container_sid);
    let gone = root.join("gone");
    for (path, kind) in [
        (&file, PieceKind::File),
        (&file, PieceKind::Tree),
        (&gone, PieceKind::File),
    ] {
        let error = sandbox
            .grant_worker_object(path, kind, Some(scanned), FsAccess::Read)
            .unwrap_err();
        assert!(
            matches!(&error, WardenError::ScannedPathChanged { path: named, .. } if named == path),
            "{error}"
        );
    }
    assert!(!acl_has_sid_bytes(&file, &sid));
}

#[test]
fn access_every_package_has_is_found() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let file = root.join("file");
    let folder = root.join("folder");
    std::fs::write(&file, b"").unwrap();
    std::fs::create_dir(&folder).unwrap();
    const NONE: PackageAccess = PackageAccess::NONE;
    const READ: PackageAccess = PackageAccess::READ;
    const WRITE: PackageAccess = PackageAccess::WRITE;
    let both = |access: PackageAccess| access.and(PackageAccess::EXECUTE);
    let sids = |lpac, capabilities: &[&str]| ContainerSids::new(lpac, capabilities).unwrap();
    let (all, few) = (sids(false, &[]), sids(true, &[]));
    // AC: all application packages; WD: everyone, which no container is.
    for (path, sddl, open) in [
        (&file, "D:P(A;;FA;;;OW)(A;;FR;;;WD)", NONE),
        (&file, "D:P(A;;FA;;;OW)(A;;FR;;;AC)", READ),
        (&file, "D:P(A;;FA;;;OW)(A;;0x80;;;AC)", NONE),
        (&file, "D:P(A;;FA;;;OW)(A;;FX;;;AC)", both(NONE)),
        (&file, "D:P(A;;FA;;;OW)(A;;0x1200A9;;;AC)", both(READ)),
        (&file, "D:P(A;;FA;;;OW)(A;;FA;;;AC)", PackageAccess::ALL),
        (&file, "D:P(A;;FA;;;OW)(A;;SD;;;AC)", WRITE),
        (&file, "D:P(A;;FA;;;OW)(A;;0x2;;;AC)", WRITE),
        // Whoever may change the permissions or the owner can take the rest.
        (&file, "D:P(A;;FA;;;OW)(A;;WD;;;AC)", PackageAccess::ALL),
        (&file, "D:P(A;;FA;;;OW)(A;;WO;;;AC)", PackageAccess::ALL),
        // A condition is taken as met.
        (
            &file,
            "D:P(A;;FA;;;OW)(XA;;FR;;;AC;(Member_of {SID(BA)}))",
            READ,
        ),
        (
            &file,
            "D:P(A;;FA;;;OW)(XA;;FR;;;WD;(Member_of {SID(BA)}))",
            NONE,
        ),
        (&folder, "D:P(A;OICI;FA;;;OW)(A;;0x20;;;AC)", NONE),
        (&folder, "D:P(A;OICI;FA;;;OW)(A;OICIIO;FR;;;AC)", READ),
        (&folder, "D:P(A;OICI;FA;;;OW)(A;;0x2;;;AC)", WRITE),
    ] {
        crate::testutil::set_dacl_from_sddl(path, sddl);
        assert_eq!(package_access(path, &all).unwrap(), open, "{sddl}");
        assert_eq!(package_access(path, &few).unwrap(), NONE, "{sddl}");
        assert!(usable_by_user(path), "{sddl}");
    }
    let named = capabilities::capability_sid_string("internetClient").unwrap();
    crate::testutil::set_dacl_from_sddl(&file, &format!("D:P(A;;FA;;;OW)(A;;FR;;;{named})"));
    assert_eq!(package_access(&file, &all).unwrap(), NONE);
    for (capability, open) in [("internetClient", READ), ("internetClientServer", NONE)] {
        let sids = sids(true, &[capability]);
        assert_eq!(package_access(&file, &sids).unwrap(), open, "{capability}");
    }
    assert!(ContainerSids::new(false, &["unknown"]).is_err());
}

#[test]
fn only_entries_that_allow_a_container_something_count() {
    let sids = ContainerSids::new(false, &["internetClient"]).unwrap();
    let capability = OwnedSid::from_well_known(lookup_capability("internetClient").unwrap());
    let everyone: [u32; 3] = [0x0000_0101, 0x0100_0000, 0];
    let others = PSID(everyone.as_ptr() as *mut c_void);
    let entry = |sid: PSID, kind: u8, cut: usize| {
        let mut bytes = access_allowed_ace_bytes(sid, 1, 0).unwrap();
        bytes[0] = kind;
        let size = (bytes.len() - cut) as u16;
        bytes[2..4].copy_from_slice(&size.to_le_bytes());
        let words = bytes.as_chunks::<4>().0.iter();
        let mut words: Vec<u32> = words.map(|word| u32::from_ne_bytes(*word)).collect();
        sids.may_be_allowed_by(std::ptr::NonNull::new(words.as_mut_ptr().cast()).unwrap())
    };
    let ours = capability.unwrap();
    // The simple form and the one with a condition say whom they name.
    for kind in [0x0, 0x9] {
        assert!(entry(ours.as_psid(), kind, 0), "{kind:#x}");
        assert!(!entry(ours.as_psid(), kind, 4), "{kind:#x}");
        assert!(!entry(others, kind, 0), "{kind:#x}");
    }
    // The others that allow something are not read further.
    for kind in [0x4, 0x5, 0xb] {
        assert!(entry(others, kind, 0), "{kind:#x}");
    }
    // Entries that deny or audit.
    for kind in [0x1, 0x2, 0x6, 0xa, 0xc, 0xd] {
        assert!(!entry(ours.as_psid(), kind, 0), "{kind:#x}");
    }
}

#[test]
fn a_right_to_delete_counts_as_use() {
    let fixture = tempfile::tempdir().unwrap();
    // Whoever may delete in the folder may delete the file whatever its own
    // permissions say, so this folder does not give that right.
    let held = fixture.path().canonicalize().unwrap().join("held");
    std::fs::create_dir(&held).unwrap();
    let files = [("0x120080", false), ("0x130080", true)].map(|(mask, usable)| {
        let path = held.join(mask);
        std::fs::write(&path, b"").unwrap();
        crate::testutil::set_dacl_from_sddl(&path, &format!("D:P(A;;{mask};;;OW)"));
        (path, usable)
    });
    crate::testutil::set_dacl_from_sddl(&held, "D:P(A;;0x1600A9;;;OW)");
    let found = files.map(|(path, usable)| (usable_by_user(&path), usable));
    crate::testutil::set_dacl_from_sddl(&held, "D:P(A;OICI;FA;;;OW)");
    for (found, usable) in found {
        assert_eq!(found, usable);
    }
}
