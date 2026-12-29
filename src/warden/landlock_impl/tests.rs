use super::*;

// -- landlock_base_path ---------------------------------------------------

#[test]
fn test_landlock_base_path_strips_recursive_glob() {
    assert_eq!(landlock_base_path("/usr/lib/**"), Some("/usr/lib"));
    assert_eq!(landlock_base_path("/workspace/**"), Some("/workspace"));
}

#[test]
fn test_landlock_base_path_strips_single_star() {
    assert_eq!(landlock_base_path("/tmp/*"), Some("/tmp"));
}

#[test]
fn test_landlock_base_path_plain_directory() {
    assert_eq!(landlock_base_path("/usr/bin"), Some("/usr/bin"));
}

#[test]
fn test_landlock_base_path_rejects_mid_glob() {
    assert_eq!(landlock_base_path("/home/*/.ssh/**"), None);
    assert_eq!(landlock_base_path(""), None);
}

// -- collect_allowed_ports -------------------------------------------------

/// Shim for the pre-schema port-collection tests: the policy a set
/// of `host=` spellings produces (trimmed, unnormalized — only the
/// bare-port form is read back as a port rule) then the netport
/// rule set derived from it. [`OutboundPolicy::tcp_port_rules`]
/// sorts and deduplicates, so assertions below expect canonical
/// order.
fn collect_allowed_ports(allowed: &[String]) -> Vec<u16> {
    let policy = crate::policy::OutboundPolicy {
        allowed: allowed.iter().map(|s| s.trim().to_string()).collect(),
        ..Default::default()
    };
    policy.tcp_port_rules()
}

#[test]
fn test_collect_bare_ports() {
    let allowed = vec!["80".to_string(), "443".to_string(), "8080".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![80, 443, 8080]);
}

#[test]
fn test_collect_https_url() {
    let allowed = vec!["https://api.example.com".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_http_url() {
    let allowed = vec!["http://example.com".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_url_with_explicit_port() {
    let allowed = vec!["https://api.example.com:8443".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_http_url_with_explicit_port() {
    let allowed = vec!["http://example.com:3000".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_bare_hostname() {
    let allowed = vec!["api.openai.com".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_bare_hostname_with_port() {
    let allowed = vec!["api.example.com:9090".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_localhost() {
    let allowed = vec!["localhost".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_mixed_inputs() {
    let allowed = vec![
        "443".to_string(),
        "https://api.openai.com".to_string(),
        "http://example.com".to_string(),
        "https://api.anthropic.com:8443".to_string(),
        "cdn.example.com".to_string(),
    ];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![443]);
}

#[test]
fn test_collect_ports_skips_invalid() {
    let allowed = vec![
        "443".to_string(),
        "not_a_port".to_string(), // no dots, not a number → skipped
        "99999".to_string(),      // > u16::MAX, no dots → skipped
        "80".to_string(),
    ];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![80, 443]);
}

#[test]
fn test_collect_ports_empty() {
    let allowed: Vec<String> = vec![];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_ports_boundary_values() {
    let allowed = vec!["0".to_string(), "65535".to_string(), "65536".to_string()];
    let ports = collect_allowed_ports(&allowed);
    // Port 0 is not a valid connect target (skipped), 65536 exceeds u16::MAX (skipped)
    assert_eq!(ports, vec![65535]);
}

#[test]
fn test_collect_ports_negative() {
    let allowed = vec!["-1".to_string(), "443".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![443]); // negative is invalid for u16
}

#[test]
fn test_collect_url_with_path() {
    let allowed = vec!["https://api.example.com/v1/chat".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_deduplicates() {
    let allowed = vec![
        "443".to_string(),
        "https://api.example.com".to_string(),
        "443".to_string(),
    ];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![443]);
}

#[test]
fn test_collect_localhost_with_port() {
    let allowed = vec!["localhost:8080".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert!(ports.is_empty());
}

#[test]
fn test_collect_empty_string_entry() {
    let allowed = vec!["".to_string(), "443".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![443]);
}

#[test]
fn test_collect_whitespace_port() {
    let allowed = vec![" 443 ".to_string()];
    let ports = collect_allowed_ports(&allowed);
    assert_eq!(ports, vec![443]);
}

// -- namespaced_netport_plan -------------------------------------------------

use crate::policy::{EgressDest, EgressProto, EgressRule};

fn allow_rule(dest: &str, proto: EgressProto, port: Option<u16>) -> EgressRule {
    EgressRule {
        allow: true,
        dest: EgressDest::Host(dest.to_string()),
        proto,
        port,
    }
}

/// Regression: a bare `allow host="*"` flips the posture open but
/// is NOT an `egress_rules` entry — the port collection sees an
/// empty set, which must not become a handled deny-all.
#[test]
fn test_namespaced_netport_plan_open_posture_delegates() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: false,
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), None);
}

/// Open posture stays delegated even beside port-qualified
/// (non-TCP) rules — the TCP surface is still "any port".
#[test]
fn test_namespaced_netport_plan_open_posture_with_udp_rules() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: false,
        egress_rules: vec![allow_rule("*", EgressProto::Udp, Some(53))],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), None);
}

/// Deny-all posture with every TCP allow port-qualified → the
/// union of their ports is the netport set.
#[test]
fn test_namespaced_netport_plan_collects_qualified_ports() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: true,
        egress_rules: vec![
            allow_rule("1.1.1.1", EgressProto::Tcp, Some(443)),
            allow_rule("example.com", EgressProto::Tcp, Some(8443)),
            allow_rule("9.9.9.9", EgressProto::Udp, Some(53)),
            allow_rule("*", EgressProto::Tcp, Some(80)),
        ],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), Some(vec![80, 443, 8443]));
}

/// Any TCP-covering allow without a port cannot be expressed —
/// the whole handling delegates to the proxy.
#[test]
fn test_namespaced_netport_plan_unqualified_tcp_allow_delegates() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: true,
        egress_rules: vec![
            allow_rule("1.1.1.1", EgressProto::Tcp, Some(443)),
            allow_rule("example.com", EgressProto::Tcp, None),
        ],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), None);
}

/// `proto="any"` covers TCP — an unport'd any-rule is unqualified
/// for this purpose too.
#[test]
fn test_namespaced_netport_plan_any_proto_without_port_delegates() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: true,
        egress_rules: vec![allow_rule("1.1.1.1", EgressProto::Any, None)],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), None);
}

/// Deny-all posture with no TCP-covering allows at all → `Some([])`
/// keeps `ConnectTcp` handled so every connect is refused — the
/// kernel mirrors the posture as defense-in-depth.
#[test]
fn test_namespaced_netport_plan_deny_all_no_tcp_is_empty_some() {
    let out = crate::policy::OutboundPolicy {
        deny_all_others: true,
        egress_rules: vec![allow_rule("9.9.9.9", EgressProto::Udp, Some(53))],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&out), Some(vec![]));
}

/// A programmatically built policy (`egress_rules` field empty)
/// derives the same plan through the flat lists: a bare-port
/// `allowed` entry is the pre-schema spelling of the port-only
/// rule; a bare hostname is an unqualified TCP allow → delegate.
#[test]
fn test_namespaced_netport_plan_derived_flat_rules() {
    let qualified = crate::policy::OutboundPolicy {
        deny_all_others: true,
        allowed: vec!["443".to_string(), "80".to_string()],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&qualified), Some(vec![80, 443]));
    let unqualified = crate::policy::OutboundPolicy {
        deny_all_others: true,
        allowed: vec!["443".to_string(), "api.example.com".to_string()],
        ..Default::default()
    };
    assert_eq!(namespaced_netport_plan(&unqualified), None);
}

// -- path_beneath file/dir access masking ----------------------------------
// A file rule carrying directory-only rights (e.g. ReadDir on /dev/null)
// makes the crate downgrade the ruleset to PartiallyEnforced, which the
// enforcement gate rejects with EACCES unless allow_degraded is set.
// These tests pin the predicate and the masked right set.

#[test]
fn test_fd_is_non_dir_detects_files_and_dirs() {
    assert!(fd_is_non_dir(&PathFd::new("/dev/null").unwrap()));
    assert!(!fd_is_non_dir(&PathFd::new("/").unwrap()));
}

#[test]
fn test_file_access_mask_drops_directory_only_rights() {
    let file_ok = AccessFs::from_file(ABI::V3);
    let read = AccessFs::from_read(ABI::V3);
    let rw = read | AccessFs::from_write(ABI::V3);
    assert!(file_ok.contains(AccessFs::ReadFile));
    assert!(file_ok.contains(AccessFs::WriteFile));
    assert!(file_ok.contains(AccessFs::Execute));
    assert!(file_ok.contains(AccessFs::Truncate));
    assert!(!file_ok.contains(AccessFs::ReadDir));
    assert!(!file_ok.contains(AccessFs::MakeReg));
    // A masked file rule still keeps the rights that matter for files.
    assert_eq!(read & file_ok, AccessFs::Execute | AccessFs::ReadFile);
    assert_eq!(
        rw & file_ok,
        AccessFs::Execute | AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate
    );
}

// -- apply_landlock is not called in-process ------------------------------
// restrict_self() would lock down the cargo test binary (and parallel tests).
// These tests only verify that the policy used by apply_landlock is well-formed.

#[test]
fn test_network_policy_ports_are_collectable() {
    use crate::policy::{NetworkPolicy, OutboundPolicy, default_policy};

    let mut policy = default_policy();
    policy.network = NetworkPolicy {
        outbound: OutboundPolicy {
            // Pre-schema programmatic spelling of the port-only
            // rules — the derived `egress_rules` maps them to the
            // same `ConnectTcp` netport grants a parsed
            // `allow host="443"` produces.
            allowed: vec!["443".to_string(), "80".to_string()],
            allowed_port_qualified: vec![],
            allowed_cidrs: vec![],
            allowed_cidrs_port_qualified: vec![],
            denied_hosts: vec![],
            denied_cidrs: vec![],
            deny_all_others: true,
            egress_rules: vec![],
            nat64_prefixes: Vec::new(),
        },
        inbound: Default::default(),
    };

    assert_eq!(policy.network.outbound.tcp_port_rules(), vec![80, 443]);
}

#[test]
fn test_empty_network_policy_collects_no_ports() {
    use crate::policy::default_policy;

    let policy = default_policy();
    assert!(policy.network.outbound.tcp_port_rules().is_empty());
}

// -- per-route net handle set ----------------------------------------

/// PR-10: the ebpf route claims `BindTcp` alone — `ConnectTcp`
/// must stay *unhandled* so a denied connect reaches the cgroup
/// hook (the deny event would never be emitted if Landlock
/// short-circuited it first); `BindTcp` handled-with-no-rules
/// keeps the all-bind-denied contract the other routes enforce.
#[test]
fn test_ebpf_net_handle_set_is_bind_only() {
    let set = net_handle_set(NetMode::Ebpf, None);
    assert!(set.contains(AccessNet::BindTcp));
    assert!(!set.contains(AccessNet::ConnectTcp));
    assert_eq!(set, BitFlags::from(AccessNet::BindTcp));
}

/// The default and exactly-expressible namespaced routes claim
/// the full V4 net set; an inexpressible namespaced plan claims
/// nothing (the TUN proxy owns connect decisions).
#[test]
fn test_net_handle_set_default_and_namespaced() {
    assert_eq!(
        net_handle_set(NetMode::Default, None),
        AccessNet::from_all(ABI::V4)
    );
    let ports = vec![443u16];
    assert_eq!(
        net_handle_set(NetMode::Namespaced, Some(&ports)),
        AccessNet::from_all(ABI::V4)
    );
    assert_eq!(net_handle_set(NetMode::Namespaced, None), BitFlags::EMPTY);
}

// -- F85/F86/F87: grant identity and deny coverage -----------------

#[test]
fn test_partial_star_is_literal_not_prefix() {
    // F87: `/a/foo*` names the literal entry `foo*` — it must neither
    // reduce to a base directory the Auditor never authorized nor be
    // dropped merely because its name contains glob punctuation.
    assert_eq!(landlock_base_path("/a/foo*"), Some("/a/foo*"));
    assert_eq!(landlock_base_path("/a/foo*bar"), Some("/a/foo*bar"));
    assert_eq!(landlock_base_path("/a/foo?"), Some("/a/foo?"));
    assert_eq!(landlock_base_path("/a/*"), Some("/a"));
    assert_eq!(landlock_base_path("/a/**"), Some("/a"));
}

#[test]
fn test_whitespace_is_part_of_the_literal_spelling() {
    assert_eq!(landlock_base_path("/a/ trailing "), Some("/a/ trailing "));
    assert_ne!(landlock_base_path("/a/ trailing "), Some("/a/ trailing"));
}

#[test]
fn test_deny_covers_descendant_allow() {
    // F86: a parent deny suppresses a descendant allow — the
    // additive ruleset has no negative rule to carve it out.
    let denies = ["/srv".to_string()];
    assert!(deny_covers_grant(None, denies.iter(), "/srv/child"));
    assert!(deny_covers_grant(None, denies.iter(), "/srv"));
    assert!(!deny_covers_grant(None, denies.iter(), "/other"));
    // Literal-star spellings do not prefix-cover a sibling path.
    let denies = ["/srv/foo*".to_string()];
    assert!(!deny_covers_grant(None, denies.iter(), "/srv/foo"));
}

#[test]
#[cfg(unix)]
fn test_open_landlock_path_binds_resolved_object() {
    // F85: a spelling through a symlink binds the resolved object
    // the Auditor would authorize, not the mutable name.
    let dir = std::env::temp_dir().join(format!("llbind-{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (_fd, resolved) = open_landlock_path(None, &link.to_string_lossy()).unwrap();
    assert_eq!(resolved, real.canonicalize().unwrap());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn approved_grant_uses_the_pinned_fd_even_after_a_name_swap() {
    use std::os::fd::AsRawFd;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let other = dir.path().join("other");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&other).unwrap();
    let spelling = format!("{}/**", data.display());
    let mut policy = Policy::default();
    policy.fs.read_write.push(spelling.clone());
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let bindings = policy.grant_bindings.as_deref().unwrap();
    bindings.verify().unwrap();

    // Force the race between verification and rule installation. The
    // pathname now resolves to a different directory, but the rule uses
    // the original descriptor. A fresh build must reject the stale set.
    std::fs::rename(&data, dir.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&other, &data).unwrap();
    let (fd, resolved) = open_landlock_path(Some(bindings), &spelling).unwrap();
    let bound = bindings.get(&spelling).unwrap();
    assert_eq!(fd.as_fd().as_raw_fd(), bound.pin.as_raw_fd());
    assert_eq!(resolved, bound.resolved);
    assert_ne!(resolved, data.canonicalize().unwrap());
    assert!(bindings.verify().is_err());
    assert!(matches!(
        create_landlock_ruleset(&policy),
        Err(WardenError::SandboxSetup {
            stage: SandboxStage::Policy,
            ..
        })
    ));
}

#[test]
fn approved_relative_tool_write_stays_on_the_original_tree() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    if crate::testutil::run_in_isolated_test_process(
        "warden::landlock_impl::tests::approved_relative_tool_write_stays_on_the_original_tree",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let data = project.join("workspace-data");
    let moved = project.join("moved");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("file"), b"protected").unwrap();
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&project).unwrap();

    let mut policy = Policy::default();
    let mut tool = crate::policy::ToolPolicy::named("writer", true);
    tool.fs = Some(crate::policy::FsToolPolicy {
        allowed_paths: vec!["workspace-data/**".into()],
        read_write_paths: vec!["workspace-data/**".into()],
        allow_specified: true,
        ..Default::default()
    });
    policy.tools.push(tool);
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let build = create_landlock_ruleset(&policy).unwrap();
    std::fs::rename(&data, &moved).unwrap();
    std::os::unix::fs::symlink(&outside, &data).unwrap();
    assert!(create_landlock_ruleset(&policy).is_err());

    // Apply the already built ruleset in a fresh thread, keeping the
    // parent unrestricted for fixture cleanup.
    std::thread::spawn(move || {
        enforcement_gate(&restrict_self_observed(build.ruleset).unwrap(), false).unwrap();
        std::fs::write(moved.join("file"), b"allowed").unwrap();
        let err = std::fs::write(data.join("file"), b"not allowed").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    })
    .join()
    .unwrap();
    std::env::set_current_dir(cwd).unwrap();
    assert_eq!(std::fs::read(outside.join("file")).unwrap(), b"protected");
}

#[test]
fn missing_or_interior_glob_grants_never_grant_the_pinned_ancestor() {
    let dir = tempfile::tempdir().unwrap();
    let missing = format!("{}/missing/**", dir.path().display());
    let interior = format!("{}/*/private", dir.path().display());
    let mut policy = Policy::default();
    policy.fs.read_only = vec![missing.clone(), interior.clone()];
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let bindings = policy.grant_bindings.as_deref().unwrap();
    assert!(bindings.get(&missing).unwrap().identity.is_none());
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    assert!(open_landlock_path(Some(bindings), &missing).is_err());
    assert!(open_landlock_path(Some(bindings), &interior).is_err());
}

#[test]
fn approved_deny_pattern_keeps_its_original_prefix_and_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let data = root.join("data");
    let other = root.join("other");
    let alias = root.join("alias");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&data, &alias).unwrap();
    let mut policy = Policy::default();
    policy
        .fs
        .read_only
        .push(data.to_string_lossy().into_owned());
    policy
        .fs
        .denied_paths
        .push(format!("{}/*/private", alias.display()));
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let bindings = policy.grant_bindings.as_deref().unwrap();
    std::fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&other, &alias).unwrap();
    let denied = |name: &str| {
        deny_covers_open_file_grant(
            Some(bindings),
            policy.fs.denied_paths.iter(),
            &format!("{}/nested/{name}", data.display()),
        )
    };
    assert!(denied("private"));
    assert!(!denied("public"));
    assert!(deny_intersects_recursive_grant(
        Some(bindings),
        policy.fs.denied_paths.iter(),
        &[RecursiveGrantSpelling::Literal(data.to_str().unwrap())],
    ));
}

#[test]
#[cfg(unix)]
fn test_deny_of_target_suppresses_symlinked_allow() {
    // F85+F86: deny the real tree, allow the alias — the resolved
    // coverage check suppresses the grant anyway.
    let dir = std::env::temp_dir().join(format!("llcov-{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let denies = [real.to_string_lossy().to_string()];
    assert!(deny_covers_grant(
        None,
        denies.iter(),
        &format!("{}/inside", link.display())
    ));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
#[cfg(unix)]
fn test_symlinked_allow_covers_denied_real_child() {
    // The launch-gate direction of F85: the allow is spelled through
    // the symlink and the deny names the real child. Landlock grants
    // the resolved parent wholesale — the spelled deny is silently
    // covered unless containment is compared on resolved spellings.
    // The deny's tail need not exist yet for the check to fire.
    // `tempdir()` is unique per call and removes itself on drop —
    // including the panic path — so no cleanup is needed after asserts.
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    // `resolved_covers(allow, deny)` — allow's resolved object covers
    // the deny's resolved spelling.
    assert!(resolved_covers(
        None,
        &link.to_string_lossy(),
        &format!("{}/not-created-yet", real.display())
    ));
    // Spelling-equality direction still holds as well.
    assert!(resolved_covers(
        None,
        &real.to_string_lossy(),
        &format!("{}/inside", real.display())
    ));
    // A disjoint resolved tree is not covered.
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    assert!(!resolved_covers(
        None,
        &other.to_string_lossy(),
        &format!("{}/inside", real.display())
    ));
}

#[test]
fn discovery_read_dir_lists_empty_directories_and_preserves_exact_file_access() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let empty = root.join("empty");
    let file = root.join("module");
    let sibling = root.join("other");
    std::fs::create_dir(&empty).unwrap();
    std::fs::write(&file, b"module").unwrap();
    std::fs::write(&sibling, b"other").unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![file.to_str().unwrap().to_owned()];
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.directories.extend([root.clone(), empty.clone()]);
    scopes.files.insert(file.clone());
    let build = create_landlock_ruleset_for_launch(&policy, Some(&scopes)).unwrap();
    // Apply only to this fresh thread; the test thread retains cleanup access.
    std::thread::spawn(move || {
        enforcement_gate(&restrict_self_observed(build.ruleset).unwrap(), false).unwrap();
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 3);
        assert!(std::fs::read_dir(empty).unwrap().next().is_none());
        assert_eq!(std::fs::read(file).unwrap(), b"module");
        assert_eq!(
            std::fs::read(sibling).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    })
    .join()
    .unwrap();
}

/// The first 9p/v9fs mount on this host the test process can use for a
/// scratch file. WSL2 exposes Windows drives this way; ordinary Linux CI
/// usually has no positive case, so the test below is a no-op there.
fn writable_pseudo_fs_scratch() -> Option<tempfile::TempDir> {
    std::fs::read_to_string("/proc/mounts")
        .ok()
        .and_then(|mounts| {
            mounts.lines().find_map(|line| {
                let mut fields = line.split_whitespace();
                let _dev = fields.next()?;
                let dir = fields.next()?;
                let fstype = fields.next()?;
                if fstype != "9p" && fstype != "v9fs" {
                    return None;
                }
                tempfile::tempdir_in(dir.replace(r"\040", " ")).ok()
            })
        })
}

#[test]
fn unmediatable_grant_dir_probe_reuses_fd_classification() {
    assert_eq!(
        unmediatable_grant_dir_fs(std::path::Path::new("/proc")).unwrap(),
        None,
        "procfs must not be misclassified as 9p/v9fs"
    );
    assert!(
        unmediatable_grant_dir_fs(std::path::Path::new("/definitely-missing-mcp-writ-dir"))
            .is_err(),
        "an open failure is indeterminate and must remain visible to the caller"
    );
    if let Some(scratch) = writable_pseudo_fs_scratch() {
        assert!(
            unmediatable_grant_dir_fs(scratch.path()).unwrap().is_some(),
            "a real 9p/v9fs directory must be positive evidence"
        );
    }
}

#[test]
fn discovery_exact_file_on_unmediatable_fs_fails_before_spawn() {
    if kernel_abi() == 0 {
        crate::testutil::skip_unless_required("Landlock is unavailable");
        return;
    }
    let Some(scratch) = writable_pseudo_fs_scratch() else {
        return;
    };
    std::fs::write(scratch.path().join("module"), b"module").unwrap();
    let file = scratch.path().join("module").canonicalize().unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![file.to_str().unwrap().to_owned()];
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(file);
    let err = create_landlock_ruleset_for_launch(&policy, Some(&scopes))
        .err()
        .expect("an exact discovery grant on a Landlock-unmediatable filesystem must fail closed");
    assert!(
        err.to_string().contains("Landlock cannot mediate"),
        "the failure must name the unmediatable filesystem: {err}"
    );
}

#[test]
fn declared_grant_on_unmediatable_fs_fails_before_spawn() {
    if kernel_abi() == 0 {
        crate::testutil::skip_unless_required("Landlock is unavailable");
        return;
    }
    let Some(scratch) = writable_pseudo_fs_scratch() else {
        return;
    };
    std::fs::write(scratch.path().join("module"), b"module").unwrap();
    let file = scratch.path().join("module").canonicalize().unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![file.to_str().unwrap().to_owned()];
    let err = create_landlock_ruleset(&policy)
        .err()
        .expect("a declared grant on a Landlock-unmediatable filesystem must fail closed");
    assert!(
        err.to_string().contains("Landlock cannot mediate"),
        "the failure must name the unmediatable filesystem: {err}"
    );
}

#[test]
fn discovery_collapsed_directory_grants_recursive_read_access() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let collapsed = root.join("collapsed");
    let nested = collapsed.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let inside = nested.join("module");
    let outside = root.join("outside");
    std::fs::write(&inside, b"inside").unwrap();
    std::fs::write(&outside, b"outside").unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![collapsed.to_str().unwrap().to_owned()];
    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&collapsed).unwrap();
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(collapsed.clone());
    scopes
        .collapsed_identities
        .insert(collapsed.clone(), identity);
    let build = create_landlock_ruleset_for_launch(&policy, Some(&scopes)).unwrap();
    // Apply only to this fresh thread; the test thread retains cleanup access.
    // Reading the nested file proves the collapsed grant carries the full
    // recursive read set, not the directories branch's READ_DIR-only mask.
    std::thread::spawn(move || {
        enforcement_gate(&restrict_self_observed(build.ruleset).unwrap(), false).unwrap();
        assert_eq!(std::fs::read(&inside).unwrap(), b"inside");
        assert_eq!(
            std::fs::read(&outside).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    })
    .join()
    .unwrap();
}

#[test]
fn discovery_collapsed_directory_requires_scan_identity() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let collapsed = tmp.path().canonicalize().unwrap().join("collapsed");
    std::fs::create_dir(&collapsed).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![collapsed.to_str().unwrap().to_owned()];
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(collapsed.clone());
    let err = create_landlock_ruleset_for_launch(&policy, Some(&scopes))
        .err()
        .expect("a collapsed grant without its scan identity must fail closed");
    assert!(
        err.to_string().contains("identity missing"),
        "the failure must name the missing identity: {err}"
    );
}

#[test]
fn discovery_collapsed_directory_rejects_repointed_scan_path() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let scanned = root.join("scanned");
    let attacker = root.join("attacker");
    std::fs::create_dir(&scanned).unwrap();
    std::fs::create_dir(&attacker).unwrap();
    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&scanned).unwrap();
    std::fs::remove_dir(&scanned).unwrap();
    std::os::unix::fs::symlink(&attacker, &scanned).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![scanned.to_str().unwrap().to_owned()];
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(scanned.clone());
    scopes
        .collapsed_identities
        .insert(scanned.clone(), identity);
    let err = create_landlock_ruleset_for_launch(&policy, Some(&scopes))
        .err()
        .expect("a scanned directory replaced by a symlink must fail closed");
    assert!(
        err.to_string().contains("changed"),
        "the failure must name the scan-time identity change: {err}"
    );
}

#[test]
fn discovery_collapsed_directory_rejects_repointed_intermediate_component() {
    if kernel_abi() < 4 {
        crate::testutil::skip_unless_required("Landlock ABI 4 is unavailable");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let parent = root.join("parent");
    let scanned = parent.join("tree");
    let attacker = root.join("attacker");
    std::fs::create_dir_all(&scanned).unwrap();
    std::fs::create_dir_all(attacker.join("tree")).unwrap();
    let (_pinned, identity) = crate::fspriv::open_dir_pinned(&scanned).unwrap();
    std::fs::rename(&parent, root.join("scanned-parent")).unwrap();
    std::os::unix::fs::symlink(&attacker, &parent).unwrap();
    let mut policy = Policy::default();
    policy.fs.read_only = vec![scanned.to_str().unwrap().to_owned()];
    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.collapsed.insert(scanned.clone());
    scopes
        .collapsed_identities
        .insert(scanned.clone(), identity);
    let err = create_landlock_ruleset_for_launch(&policy, Some(&scopes))
        .err()
        .expect("an intermediate-component swap must fail closed");
    assert!(
        err.to_string().contains("changed"),
        "the pinned object's real path must differ from the scan spelling: {err}"
    );
}

// -- PR-18 (D-2): `allow unix=` opt-ins ---------------------------------

/// `unix="*"` supersedes a path-bound opt-in declared beside it: the
/// family is opened without handling `ResolveUnix`, so the path rule
/// must be recorded as superseded — never added (an `UnhandledAccess`
/// failure) — on any kernel ABI.
#[test]
#[cfg(unix)]
fn test_unix_star_supersedes_path_optin() {
    let mut policy = crate::policy::Policy::default();
    policy.network.outbound.deny_all_others = true;
    policy.network.outbound.egress_rules = vec![
        crate::policy::EgressRule {
            allow: true,
            dest: crate::policy::EgressDest::Unix("*".to_string()),
            proto: crate::policy::EgressProto::Tcp,
            port: None,
        },
        crate::policy::EgressRule {
            allow: true,
            dest: crate::policy::EgressDest::Unix("/nonexistent-mcp-writ-dir/sock".to_string()),
            proto: crate::policy::EgressProto::Tcp,
            port: None,
        },
    ];
    let build = create_landlock_ruleset(&policy)
        .expect("a '*' opt-in must supersede a path opt-in, not fail the build");
    let star = build
        .grants
        .iter()
        .find(|g| matches!(&g.subject, GrantSubject::Rule { name, .. } if name == "unix=*"))
        .expect("grant record for unix=*");
    assert_eq!(star.state, ControlState::Planned);
    let path = build
        .grants
        .iter()
        .find(|g| matches!(&g.subject, GrantSubject::Rule { name, .. } if name == "unix=/nonexistent-mcp-writ-dir/sock"))
        .expect("grant record for the path opt-in");
    assert_eq!(path.state, ControlState::Skipped);
    assert!(
        path.reason.as_deref().unwrap_or("").contains("superseded"),
        "the superseded opt-in must say so: {:?}",
        path.reason
    );
}

/// A non-superseded path opt-in still hard-refuses on kernels without
/// `ResolveUnix` (ABI v9); on v9+ an unopenable socket degrades to a
/// skipped grant rather than an error.
#[test]
#[cfg(unix)]
fn test_unix_path_optin_abi_floor() {
    let mut policy = crate::policy::Policy::default();
    policy.network.outbound.deny_all_others = true;
    policy.network.outbound.egress_rules = vec![crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Unix("/nonexistent-mcp-writ-dir/sock".to_string()),
        proto: crate::policy::EgressProto::Tcp,
        port: None,
    }];
    let res = create_landlock_ruleset(&policy);
    if kernel_abi() < 9 {
        assert!(
            res.is_err(),
            "a path opt-in must refuse when the kernel predates ABI v9"
        );
    } else {
        let build = res.expect("v9 kernels build the ruleset");
        let grant = build
            .grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { name, .. } if name == "unix=/nonexistent-mcp-writ-dir/sock"))
            .expect("grant record for the path opt-in");
        assert_eq!(grant.state, ControlState::Skipped);
    }
}

/// The exact-path opt-in opens the socket leaf itself. A directory —
/// including `/` — must never become the rule anchor, because a directory
/// anchor would make `ResolveUnix` recursive beneath it.
#[test]
#[cfg(unix)]
fn test_unix_grant_object_pins_socket_leaf_only() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("allowed.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let (fd, resolved) = open_unix_grant_object(sock.to_str().unwrap())
        .expect("an existing unix socket must be pinnable");
    assert!(fd_is_socket(&fd));
    assert_eq!(resolved, sock.canonicalize().unwrap());

    let file = dir.path().join("regular");
    std::fs::write(&file, b"not a socket").unwrap();
    let err = open_unix_grant_object(file.to_str().unwrap()).unwrap_err();
    assert!(
        err.contains("is not a unix socket"),
        "a regular file must not carry a ResolveUnix rule: {err}"
    );
    let err = open_unix_grant_object("/").unwrap_err();
    assert!(
        err.contains("is not a unix socket"),
        "the filesystem root must never become a recursive unix grant: {err}"
    );
    assert!(
        open_unix_grant_object(dir.path().to_str().unwrap()).is_err(),
        "a directory anchor would be recursive and must be rejected"
    );
}

/// Regression coverage for the file-compatible mask: `ResolveUnix` must
/// survive the non-directory right reduction or the leaf rule would be
/// empty. This check is ABI-independent — it does not install a ruleset.
#[test]
#[cfg(unix)]
fn test_path_beneath_access_preserves_resolve_unix_on_socket() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("allowed.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let fd = PathFd::new(&sock).unwrap();
    let access = BitFlags::from(AccessFs::ResolveUnix);
    assert_eq!(path_beneath_access(&fd, access), access);
}

#[test]
fn test_recursive_deny_glob_intersection_uses_the_recursive_grant_root() {
    let denies = ["/a/**/private".to_string()];
    assert!(deny_intersects_recursive_grant(
        None,
        denies.iter(),
        &[RecursiveGrantSpelling::Policy("/a/b")]
    ));
    assert!(!deny_intersects_recursive_grant(
        None,
        denies.iter(),
        &[RecursiveGrantSpelling::Policy("/other/b")]
    ));
}

#[test]
#[cfg(unix)]
fn test_ruleset_skips_recursive_deny_glob_intersecting_allow() {
    let dir = tempfile::tempdir().unwrap();
    let allowed_parent = dir.path().join("a");
    let allow = allowed_parent.join("b");
    std::fs::create_dir_all(&allow).unwrap();
    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(allow.to_string_lossy().to_string());
    policy
        .fs
        .denied_paths
        .push(format!("{}/**/private", allowed_parent.to_string_lossy()));
    let build = create_landlock_ruleset(&policy).unwrap();
    let spelling = allow.to_string_lossy().to_string();
    let grant = build
        .grants
        .iter()
        .find(|g| matches!(&g.subject, GrantSubject::FsPath { path, .. } if path == &spelling))
        .expect("grant record for the intersected allow");
    assert_eq!(grant.state, ControlState::Skipped);
    assert!(
        grant
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("denied descendant"),
        "{grant:?}"
    );
}

#[test]
#[cfg(unix)]
fn test_ruleset_skips_file_allow_covered_by_resolved_deny_glob() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let real = root.join("real");
    let nested = real.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let denied_file = nested.join("private");
    let allowed_file = nested.join("public");
    std::fs::write(&denied_file, b"private").unwrap();
    std::fs::write(&allowed_file, b"public").unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();

    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(denied_file.to_string_lossy().to_string());
    policy
        .fs
        .read_only
        .push(allowed_file.to_string_lossy().to_string());
    policy
        .fs
        .denied_paths
        .push(format!("{}/**/private", alias.to_string_lossy()));

    let assert_states = |build: &LandlockBuild| {
        let grant = |path: &std::path::Path| {
            let spelling = path.to_string_lossy().to_string();
            build
                .grants
                .iter()
                .find(
                    |g| matches!(&g.subject, GrantSubject::FsPath { path, .. } if path == &spelling),
                )
                .expect("grant record for file allow")
        };
        assert_eq!(grant(&denied_file).state, ControlState::Skipped);
        assert_eq!(grant(&allowed_file).state, ControlState::Planned);
    };
    let build = create_landlock_ruleset(&policy).unwrap();
    assert_states(&build);

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(denied_file.clone());
    scopes.files.insert(allowed_file.clone());
    let build = create_landlock_ruleset_for_launch(&policy, Some(&scopes)).unwrap();
    assert_states(&build);
}

#[test]
#[cfg(unix)]
fn test_ruleset_resolved_deny_glob_covers_scanned_file_named_star() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let real = root.join("real");
    let nested = real.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let denied_file = nested.join("*");
    let allowed_file = real.join("public");
    std::fs::write(&denied_file, b"private").unwrap();
    std::fs::write(&allowed_file, b"public").unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();

    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(denied_file.to_string_lossy().to_string());
    policy
        .fs
        .read_only
        .push(allowed_file.to_string_lossy().to_string());
    policy
        .fs
        .denied_paths
        .push(format!("{}/*/*", alias.to_string_lossy()));

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(denied_file.clone());
    scopes.files.insert(allowed_file.clone());
    let build = create_landlock_ruleset_for_launch(&policy, Some(&scopes)).unwrap();
    let grant = |path: &std::path::Path| {
        let spelling = path.to_string_lossy().to_string();
        build
            .grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::FsPath { path, .. } if path == &spelling))
            .expect("grant record for file allow")
    };
    assert_eq!(grant(&denied_file).state, ControlState::Skipped);
    assert_eq!(grant(&allowed_file).state, ControlState::Planned);
}

#[test]
#[cfg(unix)]
fn test_resolved_literal_deny_prefix_star_stays_literal_for_file_grants() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let literal_star = root.join("*");
    let sibling = root.join("sibling");
    std::fs::create_dir(&literal_star).unwrap();
    std::fs::create_dir(&sibling).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&literal_star, &link).unwrap();
    let matched = literal_star.join("private").to_string_lossy().into_owned();
    let other = sibling.join("private").to_string_lossy().into_owned();
    let denies = [format!("{}/private", link.display())];
    assert!(deny_covers_open_file_grant(None, denies.iter(), &matched));
    assert!(!deny_covers_open_file_grant(None, denies.iter(), &other));
}

#[test]
#[cfg(unix)]
fn test_resolved_deny_prefix_star_stays_literal_before_wildcard_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let literal_star = root.join("*");
    let sibling = root.join("sibling");
    std::fs::create_dir_all(literal_star.join("nested")).unwrap();
    std::fs::create_dir_all(sibling.join("nested")).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&literal_star, &link).unwrap();
    let matched = literal_star
        .join("nested")
        .join("private")
        .to_string_lossy()
        .into_owned();
    let other = sibling
        .join("nested")
        .join("private")
        .to_string_lossy()
        .into_owned();
    let denies = [format!("{}/*/private", link.display())];
    assert!(deny_covers_open_file_grant(None, denies.iter(), &matched));
    assert!(!deny_covers_open_file_grant(None, denies.iter(), &other));
}

#[test]
#[cfg(unix)]
fn test_ruleset_resolved_deny_suffix_dotdot_climbs_resolved_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let real = root.join("real");
    let deep = real.join("deep");
    std::fs::create_dir_all(&deep).unwrap();
    let denied_file = real.join("secret");
    let allowed_file = deep.join("public");
    std::fs::write(&denied_file, b"private").unwrap();
    std::fs::write(&allowed_file, b"public").unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&deep, &alias).unwrap();

    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(denied_file.to_string_lossy().to_string());
    policy
        .fs
        .read_only
        .push(allowed_file.to_string_lossy().to_string());
    policy
        .fs
        .denied_paths
        .push(format!("{}/*/../../secret", alias.to_string_lossy()));

    let assert_states = |build: &LandlockBuild| {
        let grant = |path: &std::path::Path| {
            let spelling = path.to_string_lossy().to_string();
            build
                .grants
                .iter()
                .find(
                    |g| matches!(&g.subject, GrantSubject::FsPath { path, .. } if path == &spelling),
                )
                .expect("grant record for file allow")
        };
        assert_eq!(grant(&denied_file).state, ControlState::Skipped);
        assert_eq!(grant(&allowed_file).state, ControlState::Planned);
    };
    let build = create_landlock_ruleset(&policy).unwrap();
    assert_states(&build);

    let mut scopes = crate::warden::DiscoveryGrants::default();
    scopes.files.insert(denied_file.clone());
    scopes.files.insert(allowed_file.clone());
    let build = create_landlock_ruleset_for_launch(&policy, Some(&scopes)).unwrap();
    assert_states(&build);
}

#[test]
#[cfg(unix)]
fn test_ruleset_skips_deny_covered_allow() {
    // F86 end-to-end: the grant record reports the covered allow as
    // Skipped rather than installing a PathBeneath rule.
    let dir = std::env::temp_dir().join(format!("lldeny-{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let denied = dir.join("deny_root");
    let allow = denied.join("child");
    std::fs::create_dir_all(&allow).unwrap();
    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(allow.to_string_lossy().to_string());
    policy
        .fs
        .denied_paths
        .push(denied.to_string_lossy().to_string());
    let build = create_landlock_ruleset(&policy).unwrap();
    let grant = build
        .grants
        .iter()
        .find(
            |g| matches!(&g.subject, GrantSubject::FsPath { path, .. } if path.ends_with("child")),
        )
        .expect("grant record for the covered allow");
    assert_eq!(grant.state, ControlState::Skipped);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_scanned_path_that_changed_is_told_apart() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let file = base.join("file");
    std::fs::write(&file, "x").unwrap();
    open_discovery_object(&file, false, None).unwrap();
    std::os::unix::fs::symlink("loop", base.join("loop")).unwrap();
    for (path, directory) in [
        (base.join("gone"), false),
        (file.join("below"), false),
        (base.join("loop/below"), false),
        (file.clone(), true),
    ] {
        let error = open_discovery_object(&path, directory, None).unwrap_err();
        assert!(
            matches!(&error, WardenError::ScannedPathChanged { path: named, .. } if *named == path),
            "{error}"
        );
    }
}
