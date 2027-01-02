use std::path::PathBuf;

use super::plan::{IsolationPlan, WorkerPlan, plan_policy};
use super::*;
use crate::execution::{TargetOs, WindowsNativeMechanism};
use crate::policy::kdl_loader::{
    load_kdl_policy_for_resolver, load_kdl_policy_for_target, load_kdl_policy_for_target_scanned,
};
use crate::policy::provenance::LoadDiagnostics;

fn dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir() // nosemgrep: rust.lang.security.temp-dir.temp-dir
        .join("mcp_writ_isolation")
        .join(format!("{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn target(os: TargetOs) -> ExecutionTarget {
    ExecutionTarget {
        host_os: os,
        substrate_os: os,
        workload_os: os,
        ..ExecutionTarget::native()
    }
}

/// A target this machine cannot look at, so only spellings are compared.
fn other_os() -> ExecutionTarget {
    target(if TargetOs::host() == TargetOs::Linux {
        TargetOs::MacOs
    } else {
        TargetOs::Linux
    })
}

fn load_file(path: &Path, to: &ExecutionTarget) -> Result<(Policy, LoadDiagnostics), String> {
    load_kdl_policy_for_target_scanned(path, "default", to).map_err(|e| e.to_string())
}

fn load(
    label: &str,
    text: &str,
    to: &ExecutionTarget,
) -> Result<(Policy, LoadDiagnostics), String> {
    let path = dir(label).join("policy.kdl");
    std::fs::write(&path, text).unwrap();
    load_file(&path, to)
}

fn plan(label: &str, text: &str) -> IsolationPlan {
    let to = other_os();
    let (policy, _) = load(label, text, &to).unwrap();
    plan_policy(&policy, &to).unwrap()
}

fn refused(label: &str, text: &str) -> String {
    load(label, text, &other_os()).expect_err("the policy must be refused")
}

fn tools(plan: &IsolationPlan) -> Vec<Vec<&str>> {
    plan.workers
        .iter()
        .map(|w| w.tools.iter().map(String::as_str).collect())
        .collect()
}

fn messages(diagnostics: &LoadDiagnostics, kind: LoadWarningKind) -> Vec<String> {
    diagnostics
        .warnings
        .iter()
        .filter(|w| w.kind == kind)
        .map(|w| w.message.clone())
        .collect()
}

const EXAMPLE: &str = r#"
policy version=4
runtime {
    filesystem {
        allow "/usr/**" mode="exec"
        allow "/opt/app/venv/**" mode="exec"
    }
    network { deny host="*" }
}
server "files" {
    workers "split"
    tool "read_file" side_effect="read_only" {
        filesystem { allow "/work/in/**" }
    }
    tool "copy_file" side_effect="write" {
        filesystem {
            allow "/work/in/**" argument="source"
            allow "/work/out/**" mode="write" argument="destination"
        }
    }
    tool "convert" side_effect="write" {
        filesystem {
            allow "/work/in/**" argument="source"
            allow "/work/out/**" mode="write" argument="destination"
        }
        process { allow }
    }
}
"#;

fn grants(worker: &WorkerPlan) -> (&[String], &[String], Option<bool>) {
    let policy = &worker.process_policy;
    (
        &policy.fs.read_only,
        &policy.fs.read_write,
        policy.runtime_process,
    )
}

#[test]
fn design_example_becomes_three_workers() {
    let plan = plan("example", EXAMPLE);
    assert_eq!(
        tools(&plan),
        [vec!["read_file"], vec!["copy_file"], vec!["convert"]]
    );
    let read = ["/work/in/**".to_string()];
    let write = ["/work/out/**".to_string()];
    assert_eq!(grants(&plan.workers[0]), (&read[..], &[][..], Some(false)));
    assert_eq!(
        grants(&plan.workers[1]),
        (&read[..], &write[..], Some(false))
    );
    assert_eq!(
        grants(&plan.workers[2]),
        (&read[..], &write[..], Some(true))
    );
    assert!(plan.workers[0].control, "its permissions are in all others");
    assert!(!plan.workers[1].control && !plan.workers[2].control);
    assert!(plan.overlaps.is_empty(), "{:?}", plan.overlaps);
    let shared = plan.workers[1]
        .origins
        .iter()
        .find(|g| g.grant == "write /work/out/**")
        .unwrap();
    assert_eq!(shared.from, ["tool 'copy_file' argument=\"destination\""]);
}

#[test]
fn declared_grants_are_the_same_for_every_os() {
    let mut plans = Vec::new();
    for os in [TargetOs::Linux, TargetOs::MacOs, TargetOs::Windows] {
        let to = target(os);
        let (policy, _) = load(&format!("same_{}", os.name()), EXAMPLE, &to).unwrap();
        plans.push(plan_policy(&policy, &to).unwrap());
    }
    for other in &plans[1..] {
        assert_eq!(plans[0].overlaps, other.overlaps);
        for (a, b) in plans[0].workers.iter().zip(&other.workers) {
            assert_eq!((&a.id, a.control, &a.tools), (&b.id, b.control, &b.tools));
            assert_eq!(a.origins, b.origins);
            assert_eq!(a.process_policy.fs, b.process_policy.fs);
            assert_eq!(a.process_policy.network, b.process_policy.network);
        }
    }
}

#[test]
fn a_split_policy_starts_only_where_the_processes_stay_apart() {
    let path = dir("launch").join("policy.kdl");
    std::fs::write(&path, EXAMPLE).unwrap();
    let native = ExecutionTarget::native();
    let policy = load_kdl_policy_for_target(&path, "default", &native).unwrap();
    let linux = target(TargetOs::Linux);
    let processes = launch::processes(&policy, &linux).unwrap();
    let names: Vec<_> = processes
        .iter()
        .map(|p| p.worker.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["read_file", "copy_file", "convert"]);
    assert!(
        processes
            .iter()
            .all(|p| launch::is_process_policy(&p.policy))
    );
    let windows = target(TargetOs::Windows);
    let psec = windows
        .clone()
        .with_native_windows_mechanism(WindowsNativeMechanism::Psec);
    for target in [target(TargetOs::MacOs), windows, psec] {
        launch::check_launch(&policy, &target).unwrap();
    }
    let container = ExecutionTarget {
        substrate: crate::execution::ExecutionSubstrate::Container,
        ..linux
    };
    // There its runner keeps them apart, and reports them by these names.
    launch::check_launch(&policy, &container).unwrap();
    launch::check_guest_launch(&policy).unwrap();
    let workers = launch::workers(&policy, &container).unwrap();
    let names: Vec<_> = workers.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(names, ["read_file", "copy_file", "convert"]);
    assert!(workers.iter().all(|w| w.tools == [w.name.clone()]));
    let err = load_kdl_policy_for_resolver(&path, "default").unwrap_err();
    assert!(err.to_string().contains("'dns-gate'"), "{err}");
}

/// The reason for each tool, `a` with `network` and `b` without.
#[test]
fn each_mechanism_names_the_network_rules_it_cannot_keep() {
    const UDP: &str = "only for TCP";
    const NO_PORT: &str = "only a port of this machine";
    const LISTEN: &str = "accept connections";
    const LOCAL: &str = "on all loopback addresses";
    let windows = target(TargetOs::Windows);
    let targets = [
        target(TargetOs::Linux),
        target(TargetOs::MacOs),
        windows
            .clone()
            .with_native_windows_mechanism(WindowsNativeMechanism::AppContainer),
        windows.with_native_windows_mechanism(WindowsNativeMechanism::Psec),
    ];
    // Linux, macOS, AppContainer, PSEC. `None`: starts as far as the policy
    // tells. `load`: refused before.
    let load = Some("load");
    let cases = [
        ("", [None; 4]),
        (r#"deny host="*""#, [None; 4]),
        (r#"allow host="192.0.2.1""#, [None, None, None, None]),
        (
            r#"allow host="192.0.2.1" port=443"#,
            [None, None, None, load],
        ),
        (r#"allow host="a.test" port=443"#, [None, None, None, load]),
        (
            r#"allow host="a.test" proto="any""#,
            [None, Some(UDP), Some(UDP), load],
        ),
        (r#"allow cidr="192.0.2.0/24""#, [None, None, None, load]),
        (
            r#"allow host="localhost""#,
            [None, Some(NO_PORT), Some(NO_PORT), load],
        ),
        (
            r#"allow cidr="127.0.0.0/8" port=8080"#,
            [None, Some(NO_PORT), Some(NO_PORT), load],
        ),
        (
            r#"allow host="169.254.169.254""#,
            [None, Some(NO_PORT), Some(NO_PORT), None],
        ),
        (
            r#"allow cidr="224.0.0.0/4""#,
            [None, Some(NO_PORT), Some(NO_PORT), load],
        ),
        (r#"allow cidr="64:ff9b::/96""#, [None, None, None, load]),
        (
            r#"allow host="localhost" port=8080"#,
            [None, None, None, load],
        ),
        (
            r#"allow host="localhost" port=8080 proto="any""#,
            [None, Some(UDP), Some(UDP), load],
        ),
        (
            r#"allow host="localhost" port=8080; deny host="192.0.2.1"; deny host="a.test""#,
            [None, None, None, load],
        ),
        (
            r#"allow host="localhost" port=8080; deny cidr="127.0.0.0/8""#,
            [None, Some(LOCAL), None, load],
        ),
        (
            r#"allow host="localhost" port=8080; deny cidr="0.0.0.0/0""#,
            [None, Some(LOCAL), None, load],
        ),
        (
            r#"allow host="localhost" port=8080; deny host="::1""#,
            [None, Some(LOCAL), None, load],
        ),
        (
            r#"allow host="localhost" port=8080; deny cidr="::ffff:127.0.0.1/128""#,
            [None, Some(LOCAL), None, load],
        ),
        (
            r#"allow host="127.0.0.1" port=8080; deny host="localhost""#,
            [None, Some(LOCAL), None, load],
        ),
        // So it is beside what the proxy reaches.
        (
            r#"allow host="192.0.2.1"; allow host="localhost" port=8080; deny host="127.0.0.1""#,
            [None, Some(LOCAL), None, load],
        ),
        (r#"allow host="*" port=443"#, [None, None, None, load]),
        (r#"allow host="*""#, [None, None, None, load]),
        (
            r#"allow host="*"; deny host="a.test""#,
            [None, None, None, load],
        ),
        // The port is not opened: the proxy judges every connection.
        (
            r#"allow host="*"; allow host="127.0.0.1" port=8080; deny cidr="127.0.0.0/8""#,
            [None, None, None, load],
        ),
        (
            r#"inbound allow=#true"#,
            [Some(LISTEN), Some(LISTEN), Some(LISTEN), load],
        ),
        (
            r#"allow host="192.0.2.1"; inbound allow=#true"#,
            [Some(LISTEN), Some(LISTEN), Some(LISTEN), load],
        ),
        (
            r#"allow host="*"; inbound allow=#true"#,
            [Some(LISTEN), None, None, load],
        ),
        (
            r#"allow host="*"; deny host="a.test"; inbound allow=#true"#,
            [Some(LISTEN), Some(LISTEN), Some(LISTEN), load],
        ),
    ];
    for (at, (network, expected)) in cases.iter().enumerate() {
        let text = two(
            "workers \"split\" control=\"b\"",
            &format!("network {{ {network} }}"),
            "",
        );
        for (to, expected) in targets.iter().zip(expected) {
            let mechanism = to.effective_windows_mechanism();
            let case = format!("{network} on {} {mechanism:?}", to.workload_os.name());
            let policy = match load_case(&format!("mechanisms_{at}"), &text, to) {
                Ok(policy) => policy,
                Err(e) => {
                    assert_eq!(*expected, load, "{case}: {e}");
                    continue;
                }
            };
            launch::check_launch(&policy, to).unwrap();
            let processes = launch::processes(&policy, to).unwrap();
            let processes = processes
                .iter()
                .map(|p| (p.worker.as_deref().unwrap(), &p.policy));
            let found = launch::network_refusal(processes, to);
            match (expected, &found) {
                // What `sandbox-exec` or an AppContainer does by itself needs
                // no proxy.
                (None, None)
                    if to.workload_os == TargetOs::MacOs
                        || mechanism == Some(WindowsNativeMechanism::AppContainer) =>
                {
                    let macos = to.workload_os == TargetOs::MacOs;
                    let plain = ["", r#"deny host="*""#].contains(network)
                        || network.contains("inbound")
                        || macos
                            && (*network == r#"allow host="*""# || network.contains("localhost"));
                    let workers = launch::processes(&policy, to).unwrap();
                    let is_a = |w: &&launch::ProcessPlan| w.worker.as_deref() == Some("a");
                    let worker = workers.iter().find(is_a).unwrap();
                    assert_eq!(
                        super::network::needs_proxy(&worker.policy, to.workload_os),
                        !plain,
                        "{case}"
                    );
                }
                (None, None) => {}
                (Some(text), Some(found)) => {
                    assert!(found.starts_with("worker 'a' "), "{case}: {found}");
                    assert!(found.contains(text), "{case}: {found}");
                }
                _ => panic!("{case}: {found:?}"),
            }
        }
    }

    // What the whole server may do is given to each of its processes. In a
    // container the runner decides.
    let text = "policy version=4\nserver \"s\" {\n\
                runtime { network { inbound allow=#true } }\ntool \"a\" {}\n}\n";
    let policy = load_case("mechanisms_runtime", text, &targets[0]).unwrap();
    let container = ExecutionTarget {
        substrate: crate::execution::ExecutionSubstrate::Container,
        ..target(TargetOs::Linux)
    };
    for (to, refused) in [(&targets[0], true), (&container, false)] {
        let processes = launch::processes(&policy, to).unwrap();
        let processes = processes.iter().map(|p| ("a", &p.policy));
        assert_eq!(launch::network_refusal(processes, to).is_some(), refused);
    }
}

fn load_case(label: &str, text: &str, to: &ExecutionTarget) -> Result<Policy, String> {
    load(label, text, to).map(|(policy, _)| policy)
}

#[test]
fn a_container_limits_the_network_of_a_tool_on_linux() {
    let guest = |os| ExecutionTarget {
        substrate: crate::execution::ExecutionSubstrate::Container,
        ..target(os)
    };
    let allow = two("", r#"network { allow host="a.test" }"#, "");
    let allow = allow.replace("server \"s\" {", "server \"s\" {\nworkers \"shared\"");
    let linux = load_case("container_linux", &allow, &guest(TargetOs::Linux)).unwrap();
    launch::check_launch(&linux, &guest(TargetOs::Linux)).unwrap();
    let reason = launch::check_launch(&linux, &guest(TargetOs::Windows)).unwrap_err();
    let reason = reason.to_string();
    assert!(reason.contains("only if that runs Linux"), "{reason}");
    #[cfg(target_os = "linux")]
    launch::check_guest_launch(&linux).unwrap();

    let listen = two("", r#"network { inbound allow=#true }"#, "");
    let listen = listen.replace("server \"s\" {", "server \"s\" {\nworkers \"shared\"");
    let listen = load_case("container_listen", &listen, &guest(TargetOs::Linux)).unwrap();
    for refused in [
        launch::check_launch(&listen, &guest(TargetOs::Linux)),
        launch::check_guest_launch(&listen),
    ] {
        let reason = refused.unwrap_err().to_string();
        assert!(reason.contains("accept connections"), "{reason}");
    }
}

/// What Landlock keeps by itself needs no supervisor.
#[test]
fn a_container_needs_a_supervisor_for_destinations_only() {
    let container = ExecutionTarget {
        substrate: crate::execution::ExecutionSubstrate::Container,
        ..target(TargetOs::Linux)
    };
    for (rules, needed) in [
        ("", false),
        (r#"deny host="*""#, false),
        (r#"allow host="*" port=443"#, false),
        (r#"allow host="*" port=443; deny host="a.test""#, true),
        (r#"allow host="*" port=443 proto="udp""#, true),
        (r#"allow host="*""#, true),
        (r#"allow host="a.test" port=443"#, true),
        (r#"allow host="192.0.2.1" port=443"#, true),
        (r#"allow cidr="192.0.2.0/24""#, true),
    ] {
        let tool = format!("network {{ {rules} }}");
        let text = two("workers \"split\" control=\"b\"", &tool, "");
        let policy = load_case("container_needs", &text, &container).unwrap();
        let found = |to| launch::needs_supervisor(&policy, to);
        assert_eq!(found(&container), needed, "{rules}");
        assert!(!found(&target(TargetOs::Linux)), "{rules}");
    }
}

#[test]
fn a_container_still_starts_older_versions_with_network_rules() {
    let text =
        "policy version=3\nserver \"s\" { tool \"a\" { network { allow host=\"a.test\" } } }\n";
    let policy = load_case("container_v3", text, &target(TargetOs::Linux)).unwrap();
    assert!(policy.tools[0].network.is_some());
    launch::check_guest_launch(&policy).unwrap();
}

/// Two tools, `extra` in the server block, `a`/`b` in the tools.
fn two(extra: &str, a: &str, b: &str) -> String {
    format!(
        "policy version=4\nserver \"s\" {{\n{extra}\ntool \"a\" {{ {a} }}\ntool \"b\" {{ {b} }}\n}}\n"
    )
}

#[test]
fn different_permissions_need_a_declaration() {
    let a = r#"filesystem { allow "/a/**" }"#;
    let b = r#"filesystem { allow "/b/**" }"#;
    let err = refused("undeclared", &two("", a, b));
    assert!(err.contains("workers \"split\""), "{err}");
    assert!(err.contains("a: read /a"), "{err}");
    assert!(err.contains("b: read /b"), "{err}");

    let same = plan("undeclared_same", &two("", a, a));
    assert_eq!(tools(&same), [vec!["a", "b"]]);
    let shared = plan("undeclared_shared", &two("workers \"shared\"", a, b));
    assert_eq!(tools(&shared), [vec!["a", "b"]]);
    assert_eq!(shared.workers[0].id.name, "shared");
}

#[test]
fn network_and_process_permissions_separate_workers() {
    let https = r#"network { allow host="api.example.com" port=443 }"#;
    let cases = [
        (
            "inbound",
            https,
            r#"network { allow host="api.example.com" port=443; inbound allow=#true }"#,
        ),
        (
            "certificates",
            https,
            r#"network { allow host="api.example.com" port=443; system-certificate-check allow=#true }"#,
        ),
        (
            "port",
            https,
            r#"network { allow host="api.example.com" port=8443 }"#,
        ),
        (
            "proto",
            https,
            r#"network { allow host="api.example.com" port=443 proto="udp" }"#,
        ),
        ("process", "", "process { allow }"),
    ];
    for (label, a, b) in cases {
        let split = plan(
            &format!("net_split_{label}"),
            &two("workers \"split\" control=\"a\"", a, b),
        );
        assert_eq!(tools(&split), [vec!["a"], vec!["b"]], "{label}");
        let shared = plan(
            &format!("net_shared_{label}"),
            &two("workers \"shared\"", a, b),
        );
        assert_eq!(tools(&shared), [vec!["a", "b"]], "{label}");
        refused(&format!("net_none_{label}"), &two("", a, b));
    }
}

/// Through the proxy of macOS and Windows a `*` does not open private addresses,
/// and no range opens a port of this machine. A tool that may go there must not
/// share a process with one that may not, and its process is not the smaller
/// one. On Linux the wider rule includes the address.
#[test]
fn an_address_that_a_wider_rule_does_not_open_makes_its_own_worker() {
    let any = r#"allow host="*" port=8080"#;
    let most = r#"allow host="*"; deny host="a.test""#;
    let range = r#"allow cidr="0.0.0.0/0" port=8080"#;
    let named = |rule: &str| format!("{rule} port=8080");
    for (wide, more, apart) in [
        (any, named(r#"allow cidr="10.0.0.0/8""#), true),
        (any, named(r#"allow host="10.9.9.9""#), true),
        (any, named(r#"allow host="localhost""#), true),
        (range, named(r#"allow host="127.0.0.1""#), true),
        (range, named(r#"allow cidr="10.0.0.0/8""#), false),
        (any, named(r#"allow host="b.test""#), false),
        // The proxy opens a public address for `*` too.
        (any, named(r#"allow host="1.1.1.1""#), false),
        (any, named(r#"allow cidr="8.8.8.0/24""#), false),
        // A `*` for every port takes the place of all other rules.
        (most, named(r#"allow cidr="10.0.0.0/8""#), false),
    ] {
        let text = two(
            r#"workers "split""#,
            &format!("network {{ {wide} }}"),
            &format!("network {{ {wide}; {more} }}"),
        );
        for os in [TargetOs::MacOs, TargetOs::Windows, TargetOs::Linux] {
            let to = target(os);
            let (policy, _) = load("wider_rule", &text, &to).unwrap();
            let plan = plan_policy(&policy, &to).unwrap();
            if apart && os != TargetOs::Linux {
                assert_eq!(tools(&plan), [vec!["a"], vec!["b"]], "{wide}; {more}");
                assert!(plan.workers[0].control, "{wide}; {more}");
            } else {
                assert_eq!(tools(&plan), [vec!["a", "b"]], "{wide}; {more}");
            }
        }
    }
    // All but one host is not all: the address is not open there either.
    let text = two(
        r#"workers "split""#,
        &format!("network {{ {most} }}"),
        r#"network { allow cidr="10.0.0.0/8" port=8080 }"#,
    );
    for os in [TargetOs::MacOs, TargetOs::Windows] {
        let err = load("open_but", &text, &target(os)).unwrap_err();
        assert!(err.contains("control=\"tool name\""), "{err}");
    }
    // Without the exception it is, and this machine is too except on Windows.
    for (rule, os, smaller) in [
        (
            r#"allow cidr="10.0.0.0/8" port=8080"#,
            TargetOs::MacOs,
            true,
        ),
        (
            r#"allow cidr="10.0.0.0/8" port=8080"#,
            TargetOs::Windows,
            true,
        ),
        (r#"allow host="localhost" port=8080"#, TargetOs::MacOs, true),
        (
            r#"allow host="localhost" port=8080"#,
            TargetOs::Windows,
            false,
        ),
    ] {
        let all = r#"network { allow host="*" }"#;
        let text = two(r#"workers "split""#, all, &format!("network {{ {rule} }}"));
        let found = load("open_all", &text, &target(os));
        assert_eq!(found.is_ok(), smaller, "{rule} on {os:?}: {found:?}");
    }
    // A public one is, so its worker has the smaller permissions.
    for wide in [any, most] {
        let text = two(
            r#"workers "split""#,
            &format!("network {{ {wide} }}"),
            r#"network { allow host="1.1.1.1" port=8080 }"#,
        );
        for os in [TargetOs::MacOs, TargetOs::Windows] {
            let to = target(os);
            let (policy, _) = load("public", &text, &to).unwrap();
            let plan = plan_policy(&policy, &to).unwrap();
            assert_eq!(tools(&plan), [vec!["a"], vec!["b"]], "{wide}");
            assert!(plan.workers[1].control, "{wide}");
        }
    }
}

#[test]
fn worker_property_groups_only_the_named_tools() {
    let text = r#"
policy version=4
server "s" {
    workers "split" control="c"
    tool "a" worker="state" { filesystem { allow "/a/**" } }
    tool "b" worker="state" { filesystem { allow "/b/**" mode="write" } }
    tool "c" { filesystem { allow "/a/**" } }
    tool "d" { filesystem { allow "/a" } }
}
"#;
    let plan = plan("worker_name", text);
    assert_eq!(tools(&plan), [vec!["a", "b"], vec!["c", "d"]]);
    assert_eq!(plan.workers[0].id.name, "state");
    assert!(plan.workers[1].control);
}

#[test]
fn argument_names_do_not_change_the_grouping() {
    let a = r#"filesystem { allow "/a/**" argument="x"; deny "/a/k" argument="x" }"#;
    let b = r#"filesystem { allow "/a/**" argument=#false }"#;
    let plan = plan("arg_grouping", &two("", a, b));
    assert_eq!(tools(&plan), [vec!["a", "b"]]);
}

#[test]
fn control_worker_must_be_unambiguous() {
    let a = r#"filesystem { allow "/a/**" }"#;
    let b = r#"filesystem { allow "/b/**" }"#;
    let err = refused("control_none", &two("workers \"split\"", a, b));
    assert!(err.contains("control=\"tool name\""), "{err}");
    let err = refused(
        "control_typo",
        &two("workers \"split\" control=\"x\"", a, b),
    );
    assert!(err.contains("names no allowed tool"), "{err}");
    let plan = plan("control_b", &two("workers \"split\" control=\"b\"", a, b));
    assert!(plan.workers[1].control);
}

#[test]
fn worker_declarations_are_checked() {
    let a = r#"filesystem { allow "/a/**" }"#;
    let without_split = "policy version=4\nserver \"s\" { tool \"a\" worker=\"w\" {} }\n";
    assert!(refused("w_no_split", without_split).contains("needs workers \"split\""));
    let unused = r#"
policy version=4
server "s" { workers "split"; tool "a" {}; tool "b" deny=#true worker="w" {} }
"#;
    assert!(refused("w_unused", unused).contains("has no allowed tool"));
    refused("w_mode", &two("workers \"each\"", a, a));
    refused(
        "w_shared_control",
        &two("workers \"shared\" control=\"a\"", a, a),
    );

    let many = |count: usize| {
        let tools: String = (0..count)
            .map(|i| format!("tool \"t{i}\" {{ filesystem {{ allow \"/d{i}/**\" }} }}\n"))
            .collect();
        format!("policy version=4\nserver \"s\" {{ workers \"split\" control=\"t0\"\n{tools}}}\n")
    };
    assert_eq!(plan("w_eight", &many(8)).workers.len(), 8);
    assert!(refused("w_nine", &many(9)).contains("limit of 8"));
}

#[test]
fn a_deny_must_hold_in_the_whole_worker() {
    let a = r#"filesystem { allow "/in/**"; deny "/secret" }"#;
    let b = r#"filesystem { allow "/in/**"; allow "/secret/**" }"#;
    plan("deny_split", &two("workers \"split\"", a, b));
    let err = refused("deny_shared", &two("workers \"shared\"", a, b));
    assert!(err.contains("tool 'a' denies '/secret'"), "{err}");
    assert!(err.contains("tool 'b' allows"), "{err}");

    // Either direction, and `runtime` too.
    let parent = r#"filesystem { allow "/secret/deep/**" }"#;
    refused("deny_child", &two("workers \"shared\"", a, parent));
    let runtime = r#"workers "shared"; runtime { filesystem { allow "/secret/**" } }"#;
    let err = refused("deny_runtime", &two(runtime, a, ""));
    assert!(err.contains("'runtime' allows"), "{err}");
    assert!(err.contains("tool 'b' does not have that deny"), "{err}");
    // Nobody loses anything if all have it.
    plan("deny_runtime_all", &two(runtime, a, a));

    // An argument's own deny is no promise about the process.
    let named = r#"filesystem { allow "/in/**"; deny "/secret" argument="x" }"#;
    plan("deny_named", &two("workers \"shared\"", named, b));

    let a = r#"network { allow host="a.test"; deny host="*.b.test" }"#;
    let b = r#"network { allow host="x.b.test" }"#;
    plan(
        "deny_net_split",
        &two("workers \"split\" control=\"a\"", a, b),
    );
    refused("deny_net_shared", &two("workers \"shared\"", a, b));
}

#[test]
fn runtime_write_never_covers_a_read_permission() {
    let runtime = r#"runtime { filesystem { allow "/work/**" mode="write" } }"#;
    for tool in [
        r#"filesystem { allow "/work/in/**" }"#,
        r#"filesystem { allow "/work/in/**" argument="x"; deny "/work/**" argument="x" }"#,
        r#"filesystem { allow "/work/in/**" argument=#false }"#,
    ] {
        let err = refused("runtime_write", &two(runtime, tool, tool));
        assert!(err.contains("may only read"), "{err}");
    }
}

#[test]
fn read_only_arguments_that_reach_writable_places_warn() {
    let tool = |deny: &str| {
        format!(
            "policy version=4\nserver \"s\" {{\n tool \"copy\" {{\n  filesystem {{\n   \
             allow \"/work/**\" argument=\"source\"\n   \
             allow \"/work/out/**\" mode=\"write\" argument=\"destination\"\n   {deny}\n  }}\n }}\n}}\n"
        )
    };
    let to = other_os();
    let (_, diagnostics) = load("warn_same", &tool(""), &to).unwrap();
    let found = messages(&diagnostics, LoadWarningKind::WriteOverlap);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("argument 'source'"), "{found:?}");
    assert!(found[0].contains("/work/out/**"), "{found:?}");

    let fixed = tool("deny \"/work/out/**\" argument=\"source\"");
    let (_, diagnostics) = load("warn_fixed", &fixed, &to).unwrap();
    assert!(messages(&diagnostics, LoadWarningKind::WriteOverlap).is_empty());

    // Another tool of the same worker; split removes the overlap.
    let a = r#"filesystem { allow "/work/**" argument="x" }"#;
    let b = r#"filesystem { allow "/work/out/**" mode="write" }"#;
    let (_, shared) = load("warn_other", &two("workers \"shared\"", a, b), &to).unwrap();
    let found = messages(&shared, LoadWarningKind::WriteOverlap);
    assert!(
        found[0].contains("tool 'b' in the same worker"),
        "{found:?}"
    );
    let split = two("workers \"split\" control=\"a\"", a, b);
    let (_, split) = load("warn_split", &split, &to).unwrap();
    assert!(messages(&split, LoadWarningKind::WriteOverlap).is_empty());
}

#[test]
fn everything_that_is_only_tcp_warns() {
    let container = target(TargetOs::Windows);
    let of = |rules: &str, to: &ExecutionTarget| {
        let split = "workers \"split\" control=\"a\"";
        let text = two(split, "", &format!("network {{ {rules} }}"));
        let (_, diagnostics) = load("tcp_only", &text, to).unwrap();
        messages(&diagnostics, LoadWarningKind::TcpOnly)
    };
    let all = r#"allow host="*""#;
    let found = of(all, &container);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("only for TCP"), "{found:?}");
    assert!(of(&format!("{all}; inbound allow=#true"), &container).is_empty());
    assert!(of(r#"allow host="*" port=443"#, &container).is_empty());
    assert!(of(all, &target(TargetOs::MacOs)).is_empty());
}

#[cfg(unix)]
#[test]
fn links_are_followed_when_the_target_is_this_machine() {
    let root = dir("links");
    std::fs::create_dir_all(root.join("out")).unwrap();
    std::os::unix::fs::symlink(root.join("out"), root.join("in")).unwrap();
    let text = |deny: &str| {
        format!(
            "policy version=4\nserver \"s\" {{ tool \"copy\" {{ filesystem {{\n\
             allow \"{0}/in/**\" argument=\"source\"\n\
             allow \"{0}/out/**\" mode=\"write\" argument=\"destination\"\n{deny}\n}} }} }}\n",
            root.display()
        )
    };
    let native = ExecutionTarget::native();
    let (_, found) = load("links_policy", &text(""), &native).unwrap();
    assert_eq!(messages(&found, LoadWarningKind::WriteOverlap).len(), 1);
    let (_, found) = load("links_policy", &text(""), &other_os()).unwrap();
    assert!(messages(&found, LoadWarningKind::WriteOverlap).is_empty());

    // The same link turns a runtime write into a write on a read path.
    let runtime = format!(
        "policy version=4\nruntime {{ filesystem {{ allow \"{0}/out/**\" mode=\"write\" }} }}\n\
         server \"s\" {{ tool \"a\" {{ filesystem {{ allow \"{0}/in/**\" }} }} }}\n",
        root.display()
    );
    let err = load("links_runtime", &runtime, &native).unwrap_err();
    assert!(err.contains("may only read"), "{err}");
}

#[test]
fn missing_paths_are_reported_and_do_not_refuse() {
    let text =
        two("", r#"filesystem { allow "/no/such/place/**" }"#, "").replace("tool \"b\" {  }\n", "");
    let (_, diagnostics) = load("missing", &text, &ExecutionTarget::native()).unwrap();
    let found = messages(&diagnostics, LoadWarningKind::MissingPath);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("/no/such/place/**"));
}

#[test]
fn code_and_writable_data_stay_apart_in_a_worker() {
    let runtime = r#"runtime { filesystem { allow "/opt/app/**" mode="exec" } }"#;
    let write = r#"filesystem { allow "/opt/app/data/**" mode="write" }"#;
    let err = refused("exec_write", &two(runtime, write, write));
    assert!(err.contains("writable and executable"), "{err}");
}

#[test]
fn only_a_trailing_double_star_is_a_wildcard() {
    for path in ["/work/*", "/work/**/x", "/work/a*", "/wo?k"] {
        let tool = format!("filesystem {{ allow \"{path}\" }}");
        let err = refused("glob", &two("", &tool, &tool));
        assert!(err.contains(path), "{path}: {err}");
    }
    let a = r#"filesystem { allow "/work" }"#;
    let b = r#"filesystem { allow "/work/**" }"#;
    assert_eq!(plan("glob_same", &two("", a, b)).workers.len(), 1);
}

#[test]
fn runtime_is_not_argument_permission() {
    let text = "policy version=4\nruntime { filesystem { allow \"/usr/**\" } }\n\
                server \"s\" { tool \"a\" {} }\n";
    let (policy, _) = load("runtime_arg", text, &other_os()).unwrap();
    let fs = policy.tools[0].fs.as_ref().expect("closed, not absent");
    assert!(fs.allow_specified && fs.allowed_paths.is_empty());
}

#[test]
fn versions_do_not_mix() {
    let root = dir("mix");
    let old = "policy version=3\nserver \"s\" { tool \"a\" {} }\n";
    let new = "policy version=4\nserver \"s\" { tool \"a\" {} }\n";
    for (parent, child) in [(old, new), (new, old)] {
        for link in ["extends", "include"] {
            std::fs::write(root.join("parent.kdl"), parent).unwrap();
            let child = format!("{link} \"parent.kdl\"\n{child}");
            std::fs::write(root.join("child.kdl"), child).unwrap();
            load_file(&root.join("child.kdl"), &other_os()).expect_err(link);
        }
    }
    std::fs::write(root.join("parent.kdl"), new).unwrap();
    std::fs::write(
        root.join("child.kdl"),
        format!("extends \"parent.kdl\"\n{new}"),
    )
    .unwrap();
    load_file(&root.join("child.kdl"), &other_os()).unwrap();
}

#[test]
fn old_versions_do_not_accept_the_new_words() {
    for text in [
        "policy version=3\nruntime { process { allow } }\n",
        "policy version=3\nserver \"s\" { workers \"split\" }\n",
        "policy version=3\nserver \"s\" { tool \"a\" worker=\"w\" {} }\n",
        "policy version=3\nserver \"s\" { tool \"a\" { filesystem { allow \"/a\" argument=\"x\" } } }\n",
        "policy version=3\nserver \"s\" { tool \"a\" { network { inbound allow=#true } } }\n",
        "policy version=3\nserver \"s\" { tool \"a\" { network { system-certificate-check allow=#true } } }\n",
        "policy version=2\ndefaults { network { system-certificate-check allow=#true } }\n",
    ] {
        refused("old_words", text);
    }
    for block in ["filesystem { allow \"/a\" }", "network { deny host=\"*\" }"] {
        let err = refused(
            "defaults",
            &format!("policy version=4\ndefaults {{ {block} }}\n"),
        );
        assert!(err.contains("runtime"), "{err}");
    }
}

#[test]
fn readers_may_start_child_processes() {
    let text = |version| {
        format!(
            "policy version={version}\nserver \"s\" {{ tool \"git\" side_effect=\"read_only\" \
             {{ process {{ allow }} }} }}\n"
        )
    };
    load("reader_v4", &text(4), &other_os()).unwrap();
    load("reader_v3", &text(3), &other_os()).unwrap_err();
    let writer = "policy version=4\nserver \"s\" { tool \"a\" side_effect=\"read_only\" \
                  { filesystem { allow \"/a\" mode=\"write\" argument=\"x\" } } }\n";
    refused("reader_write", writer);
}

#[test]
fn composition_keeps_the_new_declarations() {
    let root = dir("compose");
    std::fs::write(
        root.join("base.kdl"),
        r#"
policy version=4
runtime { filesystem { allow "/usr/**" mode="exec" } }
server "s" {
    workers "split" control="b"
    runtime { filesystem { allow "/opt/**" mode="exec" } }
    tool "a" { filesystem { allow "/a/**" argument="x" } }
    tool "b" { filesystem { allow "/b/**" } }
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("child.kdl"),
        r#"
extends "base.kdl"
policy version=4
runtime { process { allow } }
server "s" {
    runtime { filesystem { allow "/srv/**" mode="exec" } }
    tool "a" { filesystem { deny "/a/k" argument="x" } }
}
"#,
    )
    .unwrap();
    let to = other_os();
    let (policy, _) = load_file(&root.join("child.kdl"), &to).unwrap();
    let plan = plan_policy(&policy, &to).unwrap();
    assert_eq!(tools(&plan).len(), 2);
    for worker in &plan.workers {
        let policy = &worker.process_policy;
        assert_eq!(policy.fs.executable, ["/usr/**", "/opt/**", "/srv/**"]);
        assert_eq!(policy.runtime_process, Some(true));
    }
    let tool = policy.tools.iter().find(|t| t.name == "a").unwrap();
    assert_eq!(tool.fs.as_ref().unwrap().scoped.len(), 2);
}

#[test]
fn a_when_block_and_shared_layers_carry_the_new_rules() {
    let text = r#"
policy version=4
profile "writer" { filesystem { allow "/out/**" mode="write" argument="to" } }
server "s" {
    server-defaults { filesystem { allow "/in/**" argument="from" } }
    tool "a" profile="writer" {}
}
when environment="ci" {
    runtime { process { allow } }
    server "s" { tool "a" { network { inbound allow=#true } } }
}
"#;
    let path = dir("when").join("policy.kdl");
    std::fs::write(&path, text).unwrap();
    for (env, on) in [("default", false), ("ci", true)] {
        let to = other_os();
        let (policy, _) = load_kdl_policy_for_target_scanned(&path, env, &to).unwrap();
        let plan = plan_policy(&policy, &to).unwrap();
        let policy = &plan.workers[0].process_policy;
        assert_eq!(policy.fs.read_only, ["/in/**"], "{env}");
        assert_eq!(policy.fs.read_write, ["/out/**"], "{env}");
        assert_eq!(policy.runtime_process, Some(on), "{env}");
        assert_eq!(policy.network.inbound.allow_listen, on, "{env}");
    }
}

#[test]
fn a_part_of_an_allowed_range_can_be_denied() {
    let text = |allow: &str, deny: &str| {
        format!(
            "policy version=4\nruntime {{ filesystem {{ allow \"{allow}\" }} }}\n\
             server \"s\" {{ runtime {{ filesystem {{ deny \"{deny}\" }} }}; tool \"a\" {{}} }}\n"
        )
    };
    for (deny, not_kept_in) in [
        ("/usr/x", &[][..]),
        ("/usr/**/.env", &[]),
        ("/**/.env", &["/proc", "/sys"]),
    ] {
        let allow = if not_kept_in.is_empty() {
            "/usr/**"
        } else {
            "/**"
        };
        let to = target(TargetOs::Linux);
        let (policy, _) = load("part", &text(allow, deny), &to).unwrap();
        let plan = plan_policy(&policy, &to).unwrap();
        let worker = &plan.workers[0];
        assert_eq!(worker.process_policy.fs.read_only, [allow]);
        assert_eq!(worker.process_policy.fs.denied_paths, [deny]);
        assert_eq!(worker.path_denials.len(), 1, "{deny}");
        assert_eq!(worker.path_denials[0].from, ["runtime"]);
        assert_eq!(worker.path_denials[0].not_kept_in, not_kept_in, "{deny}");
    }
    // Out of reach, so there is nothing to leave out.
    let plan = plan("part_other", &text("/srv", "/home/**/.env"));
    assert!(plan.workers[0].path_denials.is_empty());
}

#[test]
fn a_deny_of_one_tool_makes_its_own_worker() {
    let runtime = r#"workers "split"; runtime { filesystem { allow "/srv/**" } }"#;
    let deny = r#"filesystem { deny "/srv/keys" }"#;
    let plan = plan("own_deny", &two(runtime, deny, ""));
    assert_eq!(tools(&plan), [vec!["a"], vec!["b"]]);
    let denied = |w: &WorkerPlan| w.process_policy.fs.denied_paths.clone();
    assert_eq!(denied(&plan.workers[0]), ["/srv/keys"]);
    assert!(denied(&plan.workers[1]).is_empty());
    assert!(plan.workers[0].control, "it can do less");
    assert_eq!(plan.workers[0].path_denials[0].from, ["tool 'a'"]);

    // A deny nobody can reach does not take part in the grouping.
    let far = r#"filesystem { deny "/home/keys" }"#;
    assert_eq!(
        tools(&self::plan("far_deny", &two(runtime, far, ""))).len(),
        1
    );

    // One that takes the whole allow away leaves no grant behind.
    let all = r#"filesystem { deny "/srv" }"#;
    let plan = self::plan("all_denied", &two(runtime, all, ""));
    assert!(plan.workers[0].process_policy.fs.read_only.is_empty());
    assert!(
        plan.workers[0].origins.is_empty(),
        "{:?}",
        plan.workers[0].origins
    );
}

#[test]
fn a_deny_cannot_name_a_part_of_a_kernel_folder() {
    let text = |allow: &str, deny: &str| {
        format!(
            "policy version=4\nserver \"s\" {{\n runtime {{ filesystem {{ allow \"{allow}\"\n\
             deny \"{deny}\" }} }}\n tool \"a\" {{}} }}\n"
        )
    };
    let to = target(TargetOs::Linux);
    for (allow, deny) in [
        ("/proc", "/proc/*/environ"),
        ("/**", "/proc/1/**"),
        ("/sys/kernel", "/sys/kernel/security/x"),
    ] {
        let err = load("kernel", &text(allow, deny), &to).unwrap_err();
        assert!(err.contains("cannot be left out"), "{allow} {deny}: {err}");
    }
    for (allow, deny) in [
        ("/**", "/proc/**"),
        ("/proc/cpuinfo", "/proc/1/environ"),
        ("/srv", "/proc/1/environ"),
        ("/procs", "/procs/x"),
    ] {
        load("kernel_ok", &text(allow, deny), &to).unwrap();
    }
    // Only Linux has them.
    load(
        "kernel_mac",
        &text("/proc", "/proc/x"),
        &target(TargetOs::MacOs),
    )
    .unwrap();
}

#[test]
fn a_deny_wildcard_may_stand_for_a_part_of_a_name() {
    let text = |block: &str, pattern: &str, name: &str| {
        format!(
            "policy version=4\nserver \"s\" {{ {block} {{ filesystem {{ \
             deny \"{pattern}\"{name} }} }} }}\n"
        )
    };
    let blocks = [
        ("runtime", ""),
        ("tool \"a\"", ""),
        ("tool \"a\"", " argument=\"path\""),
    ];
    for (block, name) in blocks {
        for pattern in ["/srv/*.pem", "/**/key?", "/srv/**/id_*/x"] {
            load("partial_ok", &text(block, pattern, name), &other_os())
                .unwrap_or_else(|e| panic!("{pattern}: {e}"));
        }
        for (pattern, reason) in [
            ("/srv/a**", "a name of its own"),
            ("/srv/**.pem", "a name of its own"),
            ("/srv/id_*/../x", "cannot follow a wildcard"),
        ] {
            let err = refused("partial_bad", &text(block, pattern, name));
            assert!(err.contains(reason), "{pattern}: {err}");
        }
    }
}

#[test]
fn a_deny_by_extension_is_kept_like_any_other() {
    // It leaves out a part of the range.
    let to = target(TargetOs::Linux);
    let runtime = |allow: &str, deny: &str| {
        format!("runtime {{ filesystem {{ allow \"{allow}\"; deny \"{deny}\" }} }}")
    };
    for (allow, deny, not_kept_in) in [
        ("/srv/**", "/srv/*.pem", &[][..]),
        ("/srv/**", "/**/*.pem", &[]),
        ("/**", "/**/*.pem", &["/proc", "/sys"]),
    ] {
        let (policy, _) = load("ext", &two(&runtime(allow, deny), "", ""), &to).unwrap();
        let worker = &plan_policy(&policy, &to).unwrap().workers[0];
        assert_eq!(worker.process_policy.fs.read_only, [allow], "{deny}");
        assert_eq!(worker.path_denials.len(), 1, "{deny}");
        assert_eq!(worker.path_denials[0].not_kept_in, not_kept_in, "{deny}");
    }
    // Out of reach of what is allowed.
    let far = plan("ext_far", &two(&runtime("/srv/**", "/srv?/*.pem"), "", ""));
    assert!(far.workers[0].path_denials.is_empty());
    // The kernel's folders take no part of a name either.
    let err = load(
        "ext_kernel",
        &two(&runtime("/proc/**", "/proc/key*"), "", ""),
        &to,
    )
    .unwrap_err();
    assert!(err.contains("cannot be left out"), "{err}");

    // One tool's deny separates it, unless the other has one as wide.
    let shared = r#"runtime { filesystem { allow "/srv/**" } }"#;
    let deny = |pattern: &str| format!("filesystem {{ deny \"{pattern}\" }}");
    let err = refused("ext_shared", &two(shared, &deny("/srv/*.pem"), ""));
    assert!(err.contains("/srv/*.pem"), "{err}");
    let split = format!("workers \"split\"; {shared}");
    for (other, workers) in [("/srv/*.pem", 1), ("/srv/*.key", 2)] {
        let named = split.replace("\"split\"", "\"split\" control=\"a\"");
        let text = two(&named, &deny("/srv/*.pem"), &deny(other));
        assert_eq!(tools(&plan("ext_split", &text)).len(), workers, "{other}");
    }

    // `*` is one folder, `**` also none: the denies differ on `/srv/key`.
    let one = format!("workers \"shared\"; {shared}");
    let text = two(&one, &deny("/srv/**/key"), &deny("/srv/*/key"));
    let err = refused("ext_depth", &text);
    assert!(err.contains("denies '/srv/**/key'"), "{err}");

    // A deny that covers the other makes the smaller worker.
    let text = two(&split, &deny("/srv/k*.pem"), &deny("/srv/*.pem"));
    let plan = plan("ext_wider", &text);
    let control: Vec<_> = plan.workers.iter().filter(|w| w.control).collect();
    assert_eq!(control[0].tools, ["b"]);
}

#[test]
fn a_deny_by_extension_takes_an_allowed_file_away() {
    let text = "policy version=4\nserver \"s\" {\n\
                runtime { filesystem { allow \"/etc/app.pem\"; deny \"/etc/*.pem\" } }\n\
                tool \"a\" { filesystem {\n\
                allow \"/srv/a.pem\"\nallow \"/srv/b.pem\" argument=\"p\"\nallow \"/srv/c\"\n\
                deny \"/srv/?.pem\"\n} }\n}\n";
    let (policy, found) = load("ext_file", text, &other_os()).unwrap();
    assert_eq!(messages(&found, LoadWarningKind::CancelledAllow).len(), 3);
    let fs = policy.tools[0].fs.as_ref().unwrap();
    assert_eq!(fs.allowed_paths, ["/srv/c"]);
    // The allow of `p` stays known, or `p` could name what the others may.
    assert!(fs.scoped.iter().any(|s| s.is_allow()));
    assert_eq!(fs.process_reads().collect::<Vec<_>>(), ["/srv/c"]);
    let plan = plan_policy(&policy, &other_os()).unwrap();
    assert_eq!(plan.workers[0].process_policy.fs.read_only, ["/srv/c"]);
}

/// Before version 4 such a deny is compared as it is written, which the load
/// points out without changing what is allowed.
#[test]
fn older_versions_say_that_a_partial_wildcard_is_a_name() {
    for version in 1..=4 {
        let text = format!(
            "policy version={version}\ndefaults {{ {} }}\n\
             server \"s\" {{ tool \"a\" {{ filesystem {{\n\
             allow \"/data/a.pem\"\ndeny \"/data/*.pem\"\ndeny \"/data/**/.env\"\n\
             deny \"/data/key?/**\"\n}} }} }}\n",
            if version < 4 {
                "filesystem { allow \"/usr/lib/**\" }"
            } else {
                ""
            }
        );
        let (policy, found) = load("literal", &text, &other_os()).unwrap();
        let found: Vec<_> = found
            .warnings
            .iter()
            .filter(|w| w.kind == LoadWarningKind::LiteralWildcard)
            .collect();
        let allowed = &policy.tools[0].fs.as_ref().unwrap().allowed_paths;
        let kept = allowed.iter().any(|p| p == "/data/a.pem");
        assert_eq!(kept, version < 4, "version {version}");
        if version == 4 {
            assert!(found.is_empty(), "{found:?}");
            continue;
        }
        let lines: Vec<_> = found.iter().map(|w| w.line).collect();
        assert_eq!(lines, [Some(5), Some(7)], "version {version}: {found:?}");
        assert!(found[0].message.contains("'*.pem' is one file"));
        assert!(found[1].message.contains("'key?' is one file"));
    }
}

#[test]
fn export_round_trips() {
    let full = r#"
policy version=4
runtime {
    filesystem { allow "/usr/**" mode="exec"; deny "/etc/secret" }
    network { deny host="*" }
    process { deny-all #true }
}
defaults { environment { allow "PATH" } }
server "s" {
    workers "split" control="a"
    runtime {
        filesystem { allow "/opt/**" mode="exec" }
        network { allow host="boot.test" port=443; deny host="*"; system-certificate-check allow=#false }
        process { allow }
    }
    tool "a" worker="w" {
        filesystem {
            allow "/a/**" argument="x"
            allow "/a/log" mode="write" argument=#false
            deny "/a/k" argument="x"
        }
        network {
            allow host="api.test" port=443 argument="url"
            deny host="10.0.0.1" argument="url"
            inbound allow=#true
            system-certificate-check allow=#true
        }
    }
    tool "b" { network { allow host="*" } }
    tool "c" { network { allow host="*" proto="tcp" } }
    tool "d" {}
}
server "idle" { runtime { process { allow } } }
"#;
    for (label, text) in [("example", EXAMPLE), ("full", full)] {
        let (policy, _) = load(&format!("emit_{label}"), text, &other_os()).unwrap();
        let kdl = crate::policy::kdl_emit::to_kdl(&policy);
        let (again, _) = load(&format!("emit_{label}_2"), &kdl, &other_os())
            .unwrap_or_else(|e| panic!("{e}\n{kdl}"));
        assert!(
            crate::policy::kdl_emit::policies_equivalent_for_export(&policy, &again),
            "{kdl}"
        );
    }
}

#[test]
fn target_limits_apply_to_each_worker() {
    let text = "policy version=4\nserver \"s\" { workers \"split\" control=\"b\"\n\
                tool \"a\" { network { allow host=\"192.0.2.1\" port=443 } }\ntool \"b\" {}\n}\n";
    let windows = target(TargetOs::Windows);
    for to in [&windows, &target(TargetOs::MacOs)] {
        load("limits", text, to).unwrap();
    }
    let psec = windows
        .clone()
        .with_native_windows_mechanism(WindowsNativeMechanism::Psec);
    let err = load("limits_psec", text, &psec).unwrap_err();
    assert!(err.contains("port/protocol qualifiers"), "{err}");
    // Older versions have no proxy.
    let older = "policy version=3\ndefaults { network { allow host=\"192.0.2.1\" port=443 } }\n\
                 server \"s\" { tool \"a\" {} }\n";
    let err = load("limits_v3", older, &windows).unwrap_err();
    assert!(err.contains("per-destination"), "{err}");
}

#[test]
fn older_versions_name_what_tools_share() {
    let text = r#"
policy version=3
defaults { filesystem { allow "/data/**" mode="write" } }
server "s" {
    tool "a" { filesystem { allow "/a/**"; } }
    tool "b" { filesystem { allow "/data/in/**" } }
}
server "other" { tool "c" { filesystem { allow "/c/**" } } }
"#;
    let (_, diagnostics) = load("legacy", text, &target(TargetOs::Linux)).unwrap();
    let found = messages(&diagnostics, LoadWarningKind::ToolUnion);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].contains("tool 'a' allows read on '/a/**'"));
    assert!(found[0].contains("'b'") && !found[0].contains("'c'"));
    assert!(
        found[1].contains("tool 'b' declares '/data/in/**'"),
        "{found:?}"
    );
    // Elsewhere a tool's paths never reach the OS, only `defaults` does.
    let (_, elsewhere) = load("legacy_mac", text, &target(TargetOs::MacOs)).unwrap();
    assert_eq!(messages(&elsewhere, LoadWarningKind::ToolUnion), found[1..]);
    assert!(
        messages(
            &load("legacy_v4", EXAMPLE, &other_os()).unwrap().1,
            LoadWarningKind::ToolUnion
        )
        .is_empty()
    );
}

#[test]
fn a_server_can_drop_the_shared_startup_grants() {
    let text = r#"
policy version=4
runtime {
    filesystem { allow "/usr/**"; allow "/etc/**"; deny "/etc/secret" }
    network { allow host="*"; inbound allow=#true }
}
server "s" {
    runtime {
        filesystem replace=#true { allow "/usr/lib/**" }
        network replace=#true { allow host="boot.test" }
    }
    tool "a" {}
}
server "empty" {
    runtime {
        filesystem replace=#true {}
        network replace=#true {}
    }
    tool "b" {}
}
server "other" { tool "c" {} }
"#;
    // A deny under a shared allow is refused; keep it off to one side.
    let text = &text.replace("; deny \"/etc/secret\"", "; deny \"/srv/secret\"");
    let to = other_os();
    let (policy, _) = load("alone", text, &to).unwrap();
    let kdl = crate::policy::kdl_emit::to_kdl(&policy);
    let (again, _) = load("alone_again", &kdl, &to).unwrap_or_else(|e| panic!("{e}\n{kdl}"));
    assert!(
        crate::policy::kdl_emit::policies_equivalent_for_export(&policy, &again),
        "{kdl}"
    );
    for policy in [policy, again] {
        let s = policy.effective_runtime(Some("s"));
        assert_eq!(s.fs.read_only, ["/usr/lib/**"]);
        assert_eq!(s.fs.denied_paths, ["/srv/secret"], "denies stay");
        assert!(s.network.outbound.deny_all_others);
        assert!(!s.network.inbound.allow_listen);
        assert_eq!(s.network.outbound.allowed, ["boot.test"]);
        let empty = policy.effective_runtime(Some("empty"));
        assert!(empty.fs.read_only.is_empty());
        assert!(empty.network.outbound.deny_all_others);
        let other = policy.effective_runtime(Some("other"));
        assert_eq!(other.fs.read_only, ["/usr/**", "/etc/**"]);
        assert!(other.network.inbound.allow_listen);
    }
}

/// The setting reaches the processes it is written for, and no others.
#[test]
fn a_certificate_check_goes_where_it_is_declared() {
    const CHECK: &str = "system-certificate-check allow=#true";
    let to = target(TargetOs::MacOs);
    let workers = |label: &str, text: &str| -> Vec<(String, bool)> {
        let (policy, _) = load(label, text, &to).unwrap();
        // What a container or the approval of a policy gets to see.
        let kdl = crate::policy::kdl_emit::to_kdl(&policy);
        let (again, _) = load(&format!("{label}_2"), &kdl, &to).unwrap();
        let of = |policy: &Policy| -> Vec<(String, bool)> {
            launch::processes(policy, &to)
                .unwrap()
                .into_iter()
                .map(|p| (p.tools.join("+"), p.policy.network.system_certificate_check))
                .collect()
        };
        assert_eq!(of(&policy), of(&again), "{kdl}");
        of(&policy)
    };
    let found = |expected: &[(&str, bool)]| -> Vec<(String, bool)> {
        let owned = |(tools, check): &(&str, bool)| (tools.to_string(), *check);
        expected.iter().map(owned).collect()
    };
    let net = |rules: &str| format!("network {{ allow host=\"a.test\" port=443; {rules} }}");
    let server =
        |body: &str| format!("server \"s\" {{ workers \"split\" control=\"a\"\n{body} }}\n");
    let tools = |b: &str| format!("tool \"a\" {{ {} }}\ntool \"b\" {{ {} }}", net(""), net(b));

    // One tool with it and one without never share a process.
    let text = format!("policy version=4\n{}", server(&tools(CHECK)));
    assert_eq!(
        workers("check_tool", &text),
        found(&[("a", false), ("b", true)])
    );
    // A program that starts with it has it for every tool, unless the
    // server's own block says otherwise.
    let all = format!("policy version=4\nruntime {{ network {{ {CHECK} }} }}\n");
    let text = format!("{all}{}", server(&tools("")));
    assert_eq!(workers("check_all", &text), found(&[("a+b", true)]));
    let off = "runtime { network { system-certificate-check allow=#false } }\n";
    let text = format!("{all}{}", server(&format!("{off}{}", tools(""))));
    assert_eq!(workers("check_off", &text), found(&[("a+b", false)]));
    let alone = "runtime { network replace=#true { allow host=\"b.test\" port=443 } }\n";
    let text = format!("{all}{}", server(&format!("{alone}{}", tools(""))));
    assert_eq!(workers("check_alone", &text), found(&[("a+b", false)]));
    // Later layers move it only if they name it.
    for (label, later, b) in [
        ("check_when", "system-certificate-check allow=#false", false),
        ("check_when_other", "allow host=\"c.test\" port=443", true),
    ] {
        let text = format!(
            "policy version=4\n{}when environment=\"default\" {{ server \"s\" {{ tool \"b\" \
             {{ network {{ {later} }} }} }} }}\n",
            server(&tools(CHECK))
        );
        let found = workers(label, &text);
        assert_eq!(
            found.iter().any(|(_, check)| *check),
            b,
            "{label}: {found:?}"
        );
    }
    // A process that reaches everything has certificates checked in any case:
    // the setting neither sets it apart nor keeps it from covering another.
    let open = "allow host=\"*\"";
    for (label, a, b, expected) in [
        (
            "check_open",
            open.to_string(),
            format!("{open}; {CHECK}"),
            &[("a+b", false)][..],
        ),
        (
            "check_covered",
            open.to_string(),
            format!("allow host=\"a.test\" port=443; {CHECK}"),
            &[("b", true), ("a", false)],
        ),
        (
            "check_except",
            format!("{open}; deny host=\"c.test\""),
            format!("{open}; deny host=\"c.test\"; {CHECK}"),
            &[("a", false), ("b", true)],
        ),
    ] {
        let text = format!(
            "policy version=4\nserver \"s\" {{ workers \"split\"\ntool \"a\" {{ network {{ {a} }} \
             }}\ntool \"b\" {{ network {{ {b} }} }} }}\n"
        );
        assert_eq!(workers(label, &text), found(expected), "{label}");
    }
    // Version 3, which `macos-proxy-run` serves, has it in `defaults`.
    let root = dir("check_layers");
    let base = format!("policy version=3\ndefaults {{ network {{ {CHECK} }} }}\n");
    std::fs::write(root.join("base.kdl"), base).unwrap();
    for (rules, expected) in [
        ("deny host=\"*\"", true),
        ("system-certificate-check allow=#false", false),
    ] {
        let child = format!(
            "extends \"base.kdl\"\npolicy version=3\ndefaults {{ network {{ {rules} }} }}\n"
        );
        std::fs::write(root.join("child.kdl"), child).unwrap();
        let (policy, _) = load_file(&root.join("child.kdl"), &to).unwrap();
        assert_eq!(policy.network.system_certificate_check, expected, "{rules}");
    }
}

#[test]
fn a_replacement_outlives_later_layers() {
    let root = dir("alone_layers");
    std::fs::write(
        root.join("base.kdl"),
        "policy version=4\nruntime { filesystem { allow \"/usr/**\" } }\n\
         server \"s\" { runtime { filesystem replace=#true { allow \"/a/**\" } }; tool \"t\" {} }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("child.kdl"),
        "extends \"base.kdl\"\npolicy version=4\n\
         server \"s\" { runtime { filesystem { allow \"/b/**\" } } }\n",
    )
    .unwrap();
    let (policy, diagnostics) = load_file(&root.join("child.kdl"), &other_os()).unwrap();
    let runtime = policy.effective_runtime(Some("s"));
    assert_eq!(runtime.fs.read_only, ["/a/**", "/b/**"]);
    assert_eq!(diagnostics.replace_warnings().count(), 0);
}

#[test]
fn replaced_grants_are_reported() {
    let root = dir("replaced");
    std::fs::write(
        root.join("base.kdl"),
        r#"
policy version=4
server "s" {
    runtime {
        filesystem { allow "/usr/**" }
        network { allow host="boot.test" }
    }
    tool "t" {
        filesystem { allow "/in/**" argument="source"; deny "/in/k" argument="source" }
        network { allow host="api.test" argument="url" }
    }
}
"#,
    )
    .unwrap();
    let body = |replace: &str| {
        format!(
            r#"
server "s" {{
    runtime {{
        filesystem {replace} {{ allow "/etc/**" }}
        network {replace} {{ allow host="other.test" }}
    }}
    tool "t" {{
        filesystem {replace} {{ allow "/out/**" argument="source" }}
        network {replace} {{ allow host="new.test" argument="url" }}
    }}
}}
"#
        )
    };
    let fields = [
        "server \"s\".runtime.filesystem.allow",
        "server \"s\".runtime.network.allow",
        "server \"s\".tool \"t\".filesystem.argument",
        "server \"s\".tool \"t\".network.argument",
    ];
    for (replace, when) in [
        ("", false),
        ("replace=#true", false),
        ("replace=#true", true),
    ] {
        let body = body(replace);
        let body = if when {
            format!("when environment=\"default\" {{\n{body}\n}}\n")
        } else {
            body
        };
        let child = format!("extends \"base.kdl\"\npolicy version=4\n{body}");
        std::fs::write(root.join("child.kdl"), child).unwrap();
        let (policy, diagnostics) = load_file(&root.join("child.kdl"), &other_os()).unwrap();
        let found: Vec<&String> = diagnostics.replace_warnings().map(|w| &w.message).collect();
        if replace.is_empty() {
            assert!(found.is_empty(), "{found:?}");
            continue;
        }
        assert_eq!(found.len(), fields.len(), "{found:?}");
        for field in fields {
            assert!(
                found
                    .iter()
                    .any(|m| m.contains(field) && m.contains("replaced 1 ")),
                "{field}: {found:?}"
            );
        }
        let tool = &policy.tools[0];
        assert_eq!(tool.fs.as_ref().unwrap().scoped.len(), 2, "the deny stays");
    }
}

#[test]
fn openings_of_a_server_or_a_tool_are_a_weaker_posture() {
    let root = dir("posture");
    let base = "policy version=4\nserver \"s\" { workers \"shared\"\n tool \"t\" {} }\n";
    let open = r#"
server "s" {
    runtime { network { allow host="*"; inbound allow=#true; system-certificate-check allow=#true }; process { allow } }
    tool "t" { network { inbound allow=#true; system-certificate-check allow=#true }; process { allow } }
}
runtime { process { allow } }
"#;
    let load_child = |base: &str, child: &str| {
        std::fs::write(root.join("base.kdl"), base).unwrap();
        let child = format!("extends \"base.kdl\"\npolicy version=4\n{child}");
        std::fs::write(root.join("child.kdl"), child).unwrap();
        let (_, found) = load_file(&root.join("child.kdl"), &other_os()).unwrap();
        messages(&found, LoadWarningKind::Posture)
    };
    let mut found = load_child(base, open);
    found.sort();
    assert_eq!(
        found,
        [
            "lets every worker of server 's' accept connections",
            "lets every worker of server 's' connect to any destination",
            "lets every worker of server 's' have macOS check certificates",
            "lets every worker of server 's' start child processes",
            "lets every worker start child processes",
            "lets tool 't' accept connections",
            "lets tool 't' have macOS check certificates",
            "lets tool 't' start child processes",
        ]
    );
    // Restating what the base already opened weakens nothing.
    let already = format!("policy version=4\n{open}");
    assert!(load_child(&already, open).is_empty());
    // A later block that closes it again leaves no warning behind.
    let restored = "server \"s\" { runtime { network { allow host=\"*\" } } }\n\
                    when environment=\"default\" { server \"s\" { runtime { network { deny host=\"*\" } } } }\n";
    assert!(load_child(base, restored).is_empty());
}

#[test]
fn a_wildcard_deny_that_removes_argument_allows_warns() {
    let load_tool = |rules: &str| {
        let text = format!(
            "policy version=4\nserver \"s\" {{ tool \"t\" {{ network {{ {rules} }} }} }}\n"
        );
        let (_, found) = load("shadowed", &text, &other_os()).unwrap();
        messages(&found, LoadWarningKind::ShadowedAllow).len()
    };
    let allow = r#"allow host="api.test" argument="url""#;
    assert_eq!(load_tool(&format!("deny host=\"*\"; {allow}")), 1);
    // A deny for one argument leaves the others alone.
    let scoped = r#"deny host="*" argument="other"; allow host="api.test""#;
    assert_eq!(load_tool(scoped), 0);
}

#[test]
fn a_servers_unix_socket_is_checked_per_worker() {
    let text = "policy version=4\nserver \"s\" {\n\
                runtime { network { allow unix=\"/run/x.sock\" } }\ntool \"a\" {}\n}\n";
    load("unix_linux", text, &target(TargetOs::Linux)).unwrap();
    let err = load("unix_mac", text, &target(TargetOs::MacOs)).unwrap_err();
    assert!(err.contains("Linux-only"), "{err}");
    let psec =
        target(TargetOs::Windows).with_native_windows_mechanism(WindowsNativeMechanism::Psec);
    let err = load("unix_psec", text, &psec).unwrap_err();
    assert!(err.contains("Linux-only"), "{err}");
}

#[test]
fn only_a_deny_of_the_whole_place_silences_the_overlap() {
    let root = dir("partial");
    std::fs::create_dir_all(root.join("work/out")).unwrap();
    let root = crate::pathutil::to_match_string(&root.canonicalize().unwrap());
    let drive = root.split('/').next().unwrap();
    let here = format!("{root}/work");
    for to in [ExecutionTarget::native(), other_os()] {
        let overlaps = |extra: &str| {
            let text = format!(
                "policy version=4\nserver \"s\" {{ tool \"copy\" {{ filesystem {{\n\
                 allow \"{here}/**\" argument=\"source\"\n\
                 allow \"{here}/out/**\" mode=\"write\" argument=\"destination\"\n{extra}\n}} }} }}\n"
            );
            let (_, found) = load("partial_policy", &text, &to).unwrap();
            messages(&found, LoadWarningKind::WriteOverlap).len()
        };
        let deny = |pattern: &str| format!("deny \"{pattern}\" argument=\"source\"");
        assert_eq!(overlaps(&deny(&format!("{here}/out/*/*"))), 1);
        assert_eq!(overlaps(&deny(&format!("{here}/out/sub/**"))), 1);
        assert_eq!(overlaps(&deny(&format!("{here}/out"))), 0);
        assert_eq!(overlaps(&deny(&format!("{here}/out/**"))), 0);
        assert_eq!(overlaps(&deny(&format!("{here}/*"))), 0);
        assert_eq!(overlaps(&deny(&format!("{drive}/**/out/**"))), 0);
        assert_eq!(overlaps(&deny(&format!("{here}/o?t"))), 0);
        assert_eq!(overlaps(&deny(&format!("{here}/out/*.csv"))), 1);
        // Writing to the null device is no reason to write elsewhere.
        let null = "allow \"/dev/null\" mode=\"write\" argument=\"source\"";
        assert_eq!(overlaps(null), 1);
    }
}

#[test]
fn denies_are_listed_where_something_is_allowed() {
    let runtime = r#"runtime { network { allow host="*"; deny host="evil.test" } }"#;
    let listed = |plan: &IsolationPlan| -> Vec<(String, Vec<String>)> {
        let denials = plan.workers[0].denials.iter();
        denials.map(|d| (d.grant.clone(), d.from.clone())).collect()
    };
    let open = plan("denies", &two(runtime, "", ""));
    let evil = "never connect to evil.test".to_string();
    assert_eq!(listed(&open), [(evil, vec!["runtime".to_string()])]);

    let rules =
        r#"network { allow cidr="10.0.0.0/8"; deny host="10.0.0.1"; deny host="far.test" }"#;
    let tools = plan("denies_tools", &two("", rules, rules));
    let from = vec!["tool 'a'".to_string(), "tool 'b'".to_string()];
    assert_eq!(
        listed(&tools),
        [("never connect to 10.0.0.1".to_string(), from)]
    );
}

#[test]
fn tools_may_share_a_deny() {
    for rules in [
        r#"network { allow host="*"; deny host="evil.test" }"#,
        r#"filesystem { allow "/work/in/**"; deny "/work/**/.env" }"#,
    ] {
        let shared = plan("same_deny", &two("", rules, rules));
        assert_eq!(tools(&shared), [["a", "b"]]);
        let defaults = two(&format!("server-defaults {{ {rules} }}"), "", "");
        assert_eq!(tools(&plan("defaults_deny", &defaults)), [["a", "b"]]);
        // One tool without it still brings the grant to the whole process.
        let bare = rules.split_once("; ").unwrap().0.to_string() + " }";
        let err = refused("one_deny", &two("workers \"shared\"", rules, &bare));
        assert!(err.contains("tool 'a' denies"), "{err}");
    }
    let range = r#"network { allow host="*"; deny cidr="10.0.0.0/8" }"#;
    let part = r#"network { allow host="*"; deny cidr="10.1.0.0/16" }"#;
    let err = refused("wider_deny", &two("workers \"shared\"", range, part));
    assert!(err.contains("tool 'a' denies"), "{err}");
}

#[test]
fn a_limit_that_would_be_ignored_is_refused() {
    for process in [
        "allow #false",
        "allow { bash }",
        "deny-all #true 1",
        "alow",
        "allow when=\"x\"",
    ] {
        let block = format!("process {{ {process} }}");
        let err = refused(
            "process_extra",
            &two(&format!("runtime {{ {block} }}"), "", ""),
        );
        assert!(err.contains("unexpected"), "{process}: {err}");
        let err = refused("process_tool", &two("", &block, &block));
        assert!(err.contains("unexpected"), "{process}: {err}");
        let when = format!(
            "policy version=4\nserver \"s\" {{ tool \"a\" {{}} }}\n\
             when environment=\"default\" {{ server \"s\" {{ tool \"a\" {{ {block} }} }} }}\n"
        );
        let err = refused("process_when", &when);
        assert!(err.contains("unexpected"), "{process}: {err}");
    }
    for inbound in [
        "inbound allow=#true port=8080",
        "inbound 8080 allow=#true",
        "inbound allow=#true { port 8080 }",
    ] {
        let block = format!("network {{ {inbound} }}");
        let err = refused("inbound_tool", &two("", &block, &block));
        assert!(err.contains("unexpected"), "{inbound}: {err}");
        let err = refused(
            "inbound_run",
            &two(&format!("runtime {{ {block} }}"), "", ""),
        );
        assert!(err.contains("unexpected"), "{inbound}: {err}");
    }
    for (check, reason) in [
        ("system-certificate-check", "must have allow="),
        ("system-certificate-check allow=\"yes\"", "must have allow="),
        ("system-certificate-check allow=#true port=1", "unexpected"),
        (
            "system-certificate-check allow=#true; system-certificate-check allow=#false",
            "duplicate",
        ),
    ] {
        let block = format!("network {{ {check} }}");
        let err = refused("check_tool", &two("", &block, &block));
        assert!(err.contains(reason), "{check}: {err}");
        let runtime = format!("runtime {{ {block} }}");
        let err = refused("check_run", &two(&runtime, "", ""));
        assert!(err.contains(reason), "{check}: {err}");
    }
    for allowed in ["{ allow }", "{ deny-all #true }", "deny-all=#true"] {
        let block = format!("process {allowed}");
        load("process_ok", &two("", &block, &block), &other_os()).unwrap();
    }
    // Older versions keep what they accepted.
    let old = "policy version=3\nserver \"s\" { tool \"a\" { process { allow #false } } }\n";
    load("process_v3", old, &other_os()).unwrap();
}

#[cfg(unix)]
#[test]
fn a_denied_part_is_found_behind_a_link() {
    let root = dir("deny_link");
    std::fs::create_dir_all(root.join("srv/secret")).unwrap();
    std::os::unix::fs::symlink(root.join("srv"), root.join("alias")).unwrap();
    let root = root.display();
    let deny = format!("filesystem {{ deny \"{root}/srv/secret\" }}");
    let allow = format!("allow \"{root}/alias\" argument=\"path\"");
    let from_runtime = format!(
        "policy version=4\nserver \"s\" {{\nruntime {{ {deny} }}\n\
         tool \"a\" {{ filesystem {{ {allow} }} }}\n}}\n"
    );
    let own = format!(
        "policy version=4\nserver \"s\" {{ tool \"a\" {{ filesystem {{\n\
         {allow}\ndeny \"{root}/srv/secret\"\n}} }} }}\n"
    );
    let to = ExecutionTarget::native();
    for text in [from_runtime, own] {
        let (policy, _) = load("deny_link_policy", &text, &to).unwrap();
        let plan = plan_policy(&policy, &to).unwrap();
        assert_eq!(plan.workers[0].path_denials.len(), 1);
    }
}

#[test]
fn a_wider_deny_makes_the_smaller_worker() {
    let tool = |deny: &str| format!("network {{ allow host=\"*\"; deny {deny} }}");
    for (wide, narrow) in [
        (r#"host="*.example.com""#, r#"host="evil.example.com""#),
        (r#"cidr="10.0.0.0/8""#, r#"cidr="10.1.0.0/16""#),
        (r#"cidr="10.0.0.0/8""#, r#"host="10.1.2.3""#),
    ] {
        let text = two("workers \"split\"", &tool(narrow), &tool(wide));
        let plan = plan("wider", &text);
        let control: Vec<_> = plan.workers.iter().filter(|w| w.control).collect();
        assert_eq!(control.len(), 1);
        assert_eq!(control[0].tools, ["b"], "{wide}");
    }
}

#[test]
fn an_export_without_its_last_allow_still_matches() {
    let root = dir("emit_denied");
    let server = |rule: &str| {
        format!(
            "server \"s\" {{ runtime {{ filesystem {{ {rule} \"/a\" }} }}; tool \"t\" {{}} }}\n"
        )
    };
    let base = format!("policy version=4\n{}", server("allow"));
    std::fs::write(root.join("base.kdl"), base).unwrap();
    let child = format!("extends \"base.kdl\"\npolicy version=4\n{}", server("deny"));
    std::fs::write(root.join("child.kdl"), child).unwrap();
    let (policy, _) = load_file(&root.join("child.kdl"), &other_os()).unwrap();
    let kdl = crate::policy::kdl_emit::to_kdl(&policy);
    let (again, _) = load("emit_denied_again", &kdl, &other_os()).unwrap();
    assert!(
        crate::policy::kdl_emit::policies_equivalent_for_export(&policy, &again),
        "{kdl}"
    );
}

#[test]
fn a_drive_root_stays_absolute_for_psec() {
    let psec =
        target(TargetOs::Windows).with_native_windows_mechanism(WindowsNativeMechanism::Psec);
    for root in ["C:/**", "C:\\\\**", "C:/work/**"] {
        let text = two(
            &format!("runtime {{ filesystem {{ allow \"{root}\" }} }}"),
            "",
            "",
        );
        load("drive_root", &text, &psec).unwrap_or_else(|e| panic!("{root}: {e}"));
    }
}

#[test]
fn psec_takes_wildcard_denies_below_an_absolute_path() {
    let psec =
        target(TargetOs::Windows).with_native_windows_mechanism(WindowsNativeMechanism::Psec);
    let load = |deny: &str| {
        let text = two(
            &format!("runtime {{ filesystem {{ allow \"C:/work\"; deny \"{deny}\" }} }}"),
            "",
            "",
        );
        load("psec_deny", &text, &psec)
    };
    for deny in [
        "C:/**/.env",
        "C:/work/*/key",
        "C:/work/*.pem",
        "C:/**/id_?/key",
        "C:\\\\work\\\\**\\\\.env",
        "C:/work/key",
        "/**/.env",
    ] {
        load(deny).unwrap_or_else(|e| panic!("{deny}: {e}"));
    }
    let err = load("work/**/.env").unwrap_err().to_string();
    assert!(err.contains("absolute"), "{err}");
}

#[test]
fn a_restated_default_is_the_tools_own_read() {
    let warned = |tool: &str| {
        let text = format!(
            "policy version=2\ndefaults {{ filesystem {{\nallow \"/data/in/**\"\n\
             allow \"/data/**\" mode=\"write\"\n}} }}\n\
             server \"s\" {{ tool \"a\" {{ filesystem {{ {tool} }} }} }}\n"
        );
        let (_, found) = load("restated", &text, &other_os()).unwrap();
        messages(&found, LoadWarningKind::ToolUnion).len()
    };
    assert_eq!(warned(r#"allow "/data/in/**""#), 1);
    // Only a deny: the reads are the inherited ones.
    assert_eq!(warned(r#"deny "/elsewhere/**""#), 0);
}

#[test]
fn an_allow_without_effect_is_named_with_the_deny_and_both_lines() {
    let folder = dir("cancelled");
    let base = folder.join("base.kdl");
    let child = folder.join("policy.kdl");
    std::fs::write(
        &base,
        "policy version=4\nruntime {\n process { allow }\n filesystem {\n  allow \"/srv/cache/**\"\n\
         \x20 allow \"/usr/lib\"\n }\n}\n",
    )
    .unwrap();
    std::fs::write(
        &child,
        "policy version=4\nextends \"base.kdl\"\nruntime { filesystem {\n deny \"/srv/**\"\n} }\n\
         server \"s\" { tool \"a\" { filesystem {\n  allow \"/data/x\"\n  allow \"/data/z\"\n\
         \x20 deny \"/data/x/**\"\n  deny \"/data/z\" argument=\"p\"\n} } }\n",
    )
    .unwrap();
    let (_, found) = load_file(&child, &other_os()).unwrap();
    let mut found: Vec<_> = found
        .warnings
        .into_iter()
        .filter(|w| w.kind == LoadWarningKind::CancelledAllow)
        .collect();
    found.sort_by_key(|w| w.line);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!((&found[0].file, found[0].line), (&base, Some(5)));
    let wanted = format!("deny \"/srv/**\" at {}:4 covers it", child.display());
    assert!(found[0].message.contains(&wanted), "{}", found[0].message);
    assert_eq!((&found[1].file, found[1].line), (&child, Some(7)));
    assert!(found[1].message.contains("\"/data/x/**\""));
}

#[test]
fn an_inherited_allow_a_tool_denies_is_named_for_that_tool() {
    let cancelled = |version: u32, tool: &str| {
        let text = format!(
            "policy version={version}\ndefaults {{ filesystem {{ allow \"/srv/a\"; \
             allow \"/other/b\"; }} }}\nserver \"s\" {{ tool \"a\" {{ filesystem {{ {tool} }} }}\n\
             tool \"b\" }}\n"
        );
        let (_, found) = load("cancelled_tool", &text, &other_os()).unwrap();
        messages(&found, LoadWarningKind::CancelledAllow)
            .iter()
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
    };
    let found = cancelled(3, r#"deny "/srv/**""#);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("\"/srv/a\" has no effect for tool 'a'"),
        "{found:?}"
    );
    // The tool's own list replaced the inherited one, so nothing is lost.
    assert!(cancelled(2, r#"allow "/data"; deny "/srv/**""#).is_empty());
}
