use landlock::Ruleset;

use super::*;
use crate::fspriv::ScratchDir;
use crate::policy::FsPolicy;
use crate::warden::landlock_impl::GrantSubject;

fn worker(read: &[String], denied: &[String]) -> Policy {
    Policy {
        version: 4,
        fs: FsPolicy {
            read_only: read.to_vec(),
            denied_paths: denied.to_vec(),
            allow_specified: true,
            ..FsPolicy::default()
        },
        ..Policy::default()
    }
}

fn ruleset() -> RulesetCreated {
    Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V3))
        .unwrap()
        .create()
        .unwrap()
        .no_new_privs(true)
}

fn reason(grants: &[ProcessGrant]) -> &str {
    grants[0].reason.as_deref().unwrap_or_default()
}

#[test]
fn what_was_swapped_in_after_the_scan_gets_no_rule() {
    let root = ScratchDir::create("landlock-swap").unwrap();
    let path = root.path().canonicalize().unwrap();
    for name in [".env", "a", "b", "c"] {
        std::fs::write(path.join(name), name).unwrap();
    }
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &[format!("{text}/.env")]);
    let files = worker_files::prepare(&policy, &[], ScanLimits::default()).unwrap();
    std::fs::rename(path.join(".env"), path.join("a")).unwrap();
    std::fs::remove_file(path.join("b")).unwrap();
    let mut grants = Vec::new();
    add_prepared(ruleset(), &policy, &files, &mut grants).unwrap();
    assert_eq!(grants.len(), 1);
    assert!(reason(&grants).contains("2 entries changed"), "{grants:?}");
}

#[test]
fn too_many_rules_are_refused_with_the_folder() {
    let root = ScratchDir::create("landlock-many").unwrap();
    let path = root.path().canonicalize().unwrap();
    for index in 0..30 {
        std::fs::write(path.join(format!("f{index}")), "").unwrap();
    }
    std::fs::write(path.join(".env"), "").unwrap();
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &["/**/.env".to_string()]);
    let files = worker_files::prepare(&policy, &[], ScanLimits::default()).unwrap();
    // The folder's own rule and one for each file.
    assert_eq!(files.landlock_rules(), 31);
    let text = files.too_many("Landlock rules", 31, 30);
    assert!(text.contains(&format!("'{}'", path.display())), "{text}");
    assert!(text.contains("limit of 30"), "{text}");
}

#[test]
fn a_missing_path_and_a_denied_one_get_no_rule() {
    let root = ScratchDir::create("landlock-missing").unwrap();
    let path = root.path().canonicalize().unwrap();
    std::fs::create_dir(path.join("closed")).unwrap();
    let text = path.display().to_string();
    let policy = worker(
        &[format!("{text}/absent"), format!("{text}/closed")],
        &[format!("{text}/closed")],
    );
    let mut grants = Vec::new();
    add_file_rules(ruleset(), &policy, &mut grants).unwrap();
    let states: Vec<_> = grants.iter().map(|g| g.state).collect();
    assert_eq!(states, [ControlState::Skipped, ControlState::Skipped]);
    assert!(reason(&grants).contains("does not exist"));
}

#[test]
fn only_exec_paths_start_programs() {
    let execute = BitFlags::from(AccessFs::Execute);
    assert!(rights(FsAccess::Execute).contains(execute));
    for access in [FsAccess::Read, FsAccess::ReadWrite] {
        assert!(!rights(access).contains(execute));
        assert!(rights(access).contains(BitFlags::from(AccessFs::ReadFile)));
    }
    let write = BitFlags::from(AccessFs::WriteFile);
    assert!(rights(FsAccess::ReadWrite).contains(write));
    assert!(!rights(FsAccess::Read).contains(write));
    assert!(!rights(FsAccess::Execute).contains(write));
}

#[test]
fn a_check_refuses_what_the_launch_would() {
    let root = ScratchDir::create("landlock-check").unwrap();
    let path = root.path().canonicalize().unwrap();
    for name in [".env", "a", "b"] {
        std::fs::write(path.join(name), name).unwrap();
    }
    let text = path.display().to_string();
    let policy = worker(std::slice::from_ref(&text), &[format!("{text}/.env")]);
    check_file_rules(&policy).unwrap();
    std::fs::create_dir(path.join("pub")).unwrap();
    std::fs::hard_link(path.join(".env"), path.join("pub/alias")).unwrap();
    let error = check_file_rules(&policy).unwrap_err().to_string();
    assert!(error.contains("hard link"), "{error}");
}

#[test]
fn the_list_of_name_servers_opens_only_for_names_and_without_a_deny() {
    use crate::policy::{EgressDest, EgressProto, EgressRule};
    let granted = |host: &str, denied: &[&str]| {
        let denied: Vec<String> = denied.iter().map(|d| d.to_string()).collect();
        let mut policy = worker(&[], &denied);
        policy.network.outbound.deny_all_others = true;
        policy.network.outbound.egress_rules = vec![EgressRule {
            allow: true,
            dest: EgressDest::Host(host.to_string()),
            port: Some(443),
            proto: EgressProto::Tcp,
        }];
        let built = super::super::create_landlock_ruleset_supervised(&policy, None).unwrap();
        let grant = built.grants.iter().find(|grant| {
            matches!(&grant.subject, GrantSubject::Rule { kind, .. } if *kind == "resolv-conf")
        })?;
        Some((grant.state, grant.reason.clone().unwrap_or_default()))
    };
    assert_eq!(granted("192.0.2.1", &[]), None);
    let (_, reason) = granted("a.test", &[]).unwrap();
    assert!(!reason.contains("denied"), "{reason}");
    for deny in ["/etc/**", "/etc/resolv.conf"] {
        let (state, reason) = granted("a.test", &[deny]).unwrap();
        assert_eq!(state, ControlState::Skipped);
        assert_eq!(reason, format!("denied by '{deny}'"));
    }
}

#[test]
fn a_denied_link_denies_what_it_leads_to() {
    use std::os::unix::fs::symlink;
    let root = ScratchDir::create("landlock-denied-link").unwrap();
    let path = root.path().canonicalize().unwrap();
    for folder in ["etc", "run", "other"] {
        std::fs::create_dir(path.join(folder)).unwrap();
    }
    std::fs::write(path.join("run/real"), "").unwrap();
    symlink("../run/second", path.join("etc/first")).unwrap();
    symlink(path.join("run/real"), path.join("run/second")).unwrap();
    symlink("loop", path.join("other/loop")).unwrap();
    // A folder on the way may be a link as well, as `/var/run` is.
    std::fs::create_dir_all(path.join("deep/real/private")).unwrap();
    std::fs::write(path.join("deep/real/private/file"), "").unwrap();
    std::fs::create_dir(path.join("var")).unwrap();
    symlink("../deep/real", path.join("var/folder")).unwrap();
    symlink("../var/folder/private/file", path.join("etc/far")).unwrap();
    let denied = |deny: &str, file: &str| {
        let deny = format!("{}/{deny}", path.display());
        let policy = worker(&[], std::slice::from_ref(&deny));
        let found = denial_of(&policy, &path.join(file)).unwrap();
        assert!(found.iter().all(|found| *found == deny));
        found.is_some()
    };
    for deny in ["etc/first", "etc/**", "run/second", "run/real", "run/**"] {
        assert!(denied(deny, "etc/first"), "{deny}");
    }
    for deny in [
        "etc/f*",
        "var/**",
        "var/fold*",
        "var/*/private/**",
        "deep/*/private/**",
        "deep/real/private/file",
    ] {
        assert!(denied(deny, "etc/far"), "{deny}");
    }
    for deny in ["var/*/other/**", "deep/*/file", "run/**"] {
        assert!(!denied(deny, "etc/far"), "{deny}");
    }
    // `..` leaves the folder that a link leads to, not the one it is in.
    std::fs::create_dir_all(path.join("deep/real/step/low")).unwrap();
    symlink("step/low", path.join("deep/real/down")).unwrap();
    std::fs::create_dir(path.join("deep/real/step/private")).unwrap();
    std::fs::write(path.join("deep/real/step/private/file"), "").unwrap();
    for (link, to, folder) in [
        ("etc/back", "../var/folder/step/../private/file", "private"),
        (
            "etc/down",
            "../var/folder/down/../private/file",
            "step/private",
        ),
    ] {
        symlink(to, path.join(link)).unwrap();
        for deny in [
            format!("var/*/{folder}/**"),
            format!("deep/*/{folder}/**"),
            "var/fold*".to_string(),
        ] {
            assert!(denied(&deny, link), "{deny}");
        }
    }
    assert!(denied("var/*/down", "etc/down"));
    assert!(!denied("var/*/private/**", "etc/down"));
    assert!(!denied("var/private/**", "etc/back"));
    // The way leads past these, but not through them.
    for deny in ["other/**", "etc/second", "run/first"] {
        assert!(!denied(deny, "etc/first"), "{deny}");
    }
    // By its own name too, if the link is denied as it is written.
    assert!(denied("etc/first", "run/real"));
    assert!(!denied("etc/**", "run/real"));
    assert!(denied("other/**", "other/loop"));
    assert!(denied("etc/missing", "etc/missing"));
    // Each of these doubles the names.
    let (mut folder, mut many) = (path.join("other"), path.join("other"));
    for _ in 0..12 {
        symlink("in", folder.join("on")).unwrap();
        folder.push("in");
        std::fs::create_dir(&folder).unwrap();
        many.push("on");
    }
    let policy = worker(&[], &[format!("{}/run/**", path.display())]);
    let error = denial_of(&policy, &many).unwrap_err().to_string();
    assert!(error.contains("too many links"), "{error}");
    assert!(denial_of(&worker(&[], &[]), &many).unwrap().is_none());
}
