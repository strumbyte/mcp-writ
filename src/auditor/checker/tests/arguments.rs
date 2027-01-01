//! Version 4: rules that name one call argument.

use super::super::check_request;
use crate::execution::{ExecutionTarget, TargetOs};
use crate::policy::Policy;

struct Case {
    root: std::path::PathBuf,
    _dir: crate::fspriv::ScratchDir,
    policy: Policy,
}

impl Case {
    /// `%` stands for the root folder, and `~` for its drive on Windows.
    fn new(runtime: &str, tool: &str) -> Self {
        Self::on(&ExecutionTarget::native(), runtime, tool)
    }

    fn on(target: &ExecutionTarget, runtime: &str, tool: &str) -> Self {
        let dir = crate::fspriv::ScratchDir::create("arguments").unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for folder in ["in/sub", "out", "common", "private"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        let root_text = crate::pathutil::to_match_string(&root);
        let text = format!(
            "policy version=4\nruntime {{\n{runtime}\n}}\nserver \"s\" {{\ntool \"t\" input_responses=\"allow\" {{\n{tool}\n}}\n}}\n"
        )
        .replace('%', &root_text)
        .replace('~', root_text.split('/').next().unwrap());
        let file = root.join("policy.kdl");
        std::fs::write(&file, &text).unwrap();
        let (policy, _) =
            crate::policy::kdl_loader::load_kdl_policy_for_target_scanned(&file, "default", target)
                .unwrap_or_else(|e| panic!("{e}\n{text}"));
        Self {
            root,
            _dir: dir,
            policy,
        }
    }

    fn params(&self, params: &str) -> Result<(), String> {
        let root = crate::pathutil::to_match_string(&self.root);
        let line = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"t",{}}}}}"#,
            params.replace('%', &root)
        );
        check_request(&line, &self.policy)
            .map(|_| ())
            .map_err(|e| e.reason)
    }

    fn call(&self, arguments: &str) -> Result<(), String> {
        self.params(&format!(r#""arguments":{{{arguments}}}"#))
    }

    #[track_caller]
    fn passes(&self, arguments: &str) {
        if let Err(e) = self.call(arguments) {
            panic!("{arguments}: {e}");
        }
    }

    #[track_caller]
    fn refuses(&self, arguments: &str, reason: &str) {
        let e = self.call(arguments).expect_err(arguments);
        assert!(e.contains(reason), "{arguments}: {e}");
    }
}

/// One that can allow single destinations.
fn linux() -> ExecutionTarget {
    ExecutionTarget {
        host_os: TargetOs::Linux,
        substrate_os: TargetOs::Linux,
        workload_os: TargetOs::Linux,
        ..ExecutionTarget::native()
    }
}

const NOT_ALLOWED: &str = "not in tool fs allowed paths";
const DENIED: &str = "denied by tool fs sub-policy";

#[test]
fn a_named_allow_is_for_that_argument_only() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_named_allow_is_for_that_argument_only",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/common/**"
            allow "%/in/**" argument="source"
            allow "%/out/**" mode="write" argument="destination"
        }"#,
    );
    case.passes(r#""source":"%/in/a","destination":"%/out/b""#);
    case.refuses(r#""source":"%/out/b""#, NOT_ALLOWED);
    case.refuses(r#""destination":"%/in/a""#, NOT_ALLOWED);
    // A named allow replaces the unnamed ones for its argument.
    case.refuses(r#""source":"%/common/a""#, NOT_ALLOWED);
    case.passes(r#""path":"%/common/a""#);
    case.refuses(r#""path":"%/in/a""#, NOT_ALLOWED);
    // Nested values and arrays belong to the member they are in.
    case.passes(r#""source":[{"path":"%/in/a"},{"path":"%/in/sub/b"}]"#);
    case.refuses(
        r#""source":[{"path":"%/in/a"},{"path":"%/out/b"}]"#,
        NOT_ALLOWED,
    );
    case.refuses(r#""options":{"source":"%/in/a"}"#, NOT_ALLOWED);
    // Some argument may name a path, so a call without one is refused.
    case.refuses(r#""source":7,"note":"x""#, "missing a path target");
}

/// A deny may take the only allow of an argument away. The argument must not
/// fall back to what the others may name.
#[test]
fn a_cancelled_named_allow_still_restricts_its_argument() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_cancelled_named_allow_still_restricts_its_argument",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/common/**"
            allow "%/in/key.pem" argument="source"
            deny "%/in/*.pem"
        }"#,
    );
    case.passes(r#""path":"%/common/a""#);
    case.refuses(r#""source":"%/common/a""#, NOT_ALLOWED);
    case.refuses(r#""source":"%/in/key.pem""#, DENIED);

    let case = Case::on(
        &linux(),
        "",
        r#"network {
            allow host="open.example.com"
            allow host="api.example.org" argument="url"
            deny host="*.example.org"
        }"#,
    );
    case.passes(r#""other":"https://open.example.com/""#);
    for host in ["open.example.com", "api.example.org"] {
        let call = format!(r#""url":"https://{host}/""#);
        assert!(case.call(&call).is_err(), "{host}");
    }
}

#[test]
fn a_deny_without_a_folder_is_for_the_working_directory() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_deny_without_a_folder_is_for_the_working_directory",
    ) {
        return;
    }
    let here = std::env::current_dir().unwrap().canonicalize().unwrap();
    let here = crate::pathutil::to_match_string(&here);
    let case = Case::new(
        "",
        &format!(
            r#"filesystem {{
                allow "{here}/**"
                allow "%/**"
                deny "*.blocked"
                deny "**/.env"
            }}"#
        ),
    );
    case.passes(&format!(r#""path":"{here}/a""#));
    case.refuses(&format!(r#""path":"{here}/a.blocked""#), DENIED);
    case.refuses(r#""path":"a.blocked""#, DENIED);
    case.refuses(&format!(r#""path":"{here}/sub/.env""#), DENIED);
    case.passes(r#""path":"%/a.blocked""#);
    // `**` in front is refused as an argument wherever the file is.
    case.refuses(r#""path":"%/.env""#, DENIED);
}

#[cfg(unix)]
#[test]
fn a_link_is_denied_by_its_own_name_too() {
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/in/**"
            deny "%/in/*.blocked"
        }"#,
    );
    std::fs::write(case.root.join("in/public"), "").unwrap();
    for (link, to) in [
        ("in/a.blocked", "public"),
        ("in/b", "public"),
        ("way", "in"),
    ] {
        std::os::unix::fs::symlink(to, case.root.join(link)).unwrap();
    }
    case.passes(r#""path":"%/in/public""#);
    case.passes(r#""path":"%/in/b""#);
    case.refuses(r#""path":"%/in/a.blocked""#, DENIED);
    // Reached through another link, the folder still has the denied name.
    case.passes(r#""path":"%/way/b""#);
    case.refuses(r#""path":"%/way/a.blocked""#, DENIED);
}

#[cfg(unix)]
#[test]
fn a_link_on_the_way_is_denied_by_its_own_name() {
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/in/**" argument="source"
            deny "%/in/data/*secret" argument="source"
        }"#,
    );
    let at = |name: &str| case.root.join("in").join(name);
    std::fs::create_dir_all(at("data")).unwrap();
    std::fs::create_dir(at("real")).unwrap();
    std::fs::write(at("real/file"), "").unwrap();
    for (link, to) in [
        ("data/mysecret", "../real"),
        ("alias", "data"),
        ("second", "./alias/../data"),
        ("third", "./data"),
        ("loop", "loop"),
    ] {
        std::os::unix::fs::symlink(to, at(link)).unwrap();
    }
    case.passes(r#""source":"%/in/real/file""#);
    for way in ["data", "alias", "second", "third"] {
        for name in ["file", "new"] {
            case.refuses(&format!(r#""source":"%/in/{way}/mysecret/{name}""#), DENIED);
        }
    }
    case.passes(r#""source":"%/in/alias/other""#);
    case.refuses(r#""source":"%/in/loop/file""#, "could not be resolved");
}

#[test]
fn a_named_deny_narrows_its_argument() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_named_deny_narrows_its_argument",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/common/**"
            allow "%/in/**" argument="source"
            deny "%/in/sub/**" argument="source"
            deny "%/common/keep" argument="other"
        }"#,
    );
    case.passes(r#""source":"%/in/a""#);
    case.refuses(r#""source":"%/in/sub/a""#, DENIED);
    // With a deny alone, the unnamed allows still apply.
    case.passes(r#""other":"%/common/a""#);
    case.refuses(r#""other":"%/common/keep""#, DENIED);
    case.passes(r#""path":"%/common/keep""#);
}

#[test]
fn names_that_only_look_like_a_ruled_one_are_refused() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::names_that_only_look_like_a_ruled_one_are_refused",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/common/**"
            allow "%/in/**" argument="source_path"
        }"#,
    );
    for name in ["Source_Path", "sourcePath", "source-path", "SOURCE PATH"] {
        case.refuses(
            &format!(r#""{name}":"%/common/a""#),
            "differs from 'source_path'",
        );
        // Whatever the value is.
        case.refuses(
            &format!(r#""path":"%/common/a","{name}":1"#),
            "differs from 'source_path'",
        );
    }
    case.passes(r#""source_paths":"%/common/a""#);
}

#[test]
fn both_spellings_may_have_rules() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::both_spellings_may_have_rules",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/in/**" argument="file"
            allow "%/out/**" argument="File"
        }"#,
    );
    case.passes(r#""file":"%/in/a","File":"%/out/a""#);
    case.refuses(r#""file":"%/out/a""#, NOT_ALLOWED);
}

#[test]
fn startup_grants_are_not_argument_permission() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::startup_grants_are_not_argument_permission",
    ) {
        return;
    }
    let case = Case::new(
        r#"filesystem { allow "%/in/**" }"#,
        r#"filesystem { allow "%/private/**" argument=#false }"#,
    );
    case.refuses(r#""path":"%/in/a""#, NOT_ALLOWED);
    case.refuses(r#""path":"%/private/a""#, NOT_ALLOWED);
    // No argument may name a path, so a call without one is complete.
    case.passes(r#""text":"hello""#);
    case.passes("");
    let strict = Case::new("", "filesystem { require-path #true }");
    strict.refuses(r#""text":"hello""#, "missing a path target");
    let bare = Case::new("", "");
    bare.refuses(r#""path":"%/in/a""#, NOT_ALLOWED);
    bare.passes(r#""text":"hello""#);
}

#[test]
fn input_responses_use_the_unnamed_rules() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::input_responses_use_the_unnamed_rules",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/common/**"
            allow "%/in/**" argument="source"
        }"#,
    );
    let call = |path: &str| {
        case.params(&format!(
            r#""arguments":{{"source":"%/in/a"}},"inputResponses":{{"source":{{"action":"accept","content":{{"path":"%/{path}"}}}}}}"#
        ))
    };
    call("common/a").unwrap();
    assert!(call("in/a").unwrap_err().contains(NOT_ALLOWED));
}

#[test]
fn a_deny_with_a_folder_wildcard_holds_for_arguments() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_deny_with_a_folder_wildcard_holds_for_arguments",
    ) {
        return;
    }
    let case = Case::new(
        r#"filesystem { deny "~/**/keys/**"; deny "~/**/cert.pem"; }"#,
        r#"filesystem { allow "%/in/**" }"#,
    );
    case.passes(r#""path":"%/in/a""#);
    case.refuses(r#""path":"%/in/keys""#, DENIED);
    case.refuses(r#""path":"%/in/later/keys/a/b""#, DENIED);
    case.refuses(r#""path":"%/in/later/cert.pem""#, DENIED);
}

#[test]
fn destinations_follow_the_same_rules() {
    // Not every mechanism can keep a server to destinations.
    let case = Case::on(
        &linux(),
        r#"network { allow host="runtime.example"; }"#,
        r#"network {
            allow host="open.example"
            allow host="api.example" port=443 argument="endpoint"
            deny host="old.open.example" argument="mirror"
            deny host="gone.example"
        }"#,
    );
    let denied = "destination";
    case.passes(r#""endpoint":"https://api.example/v1""#);
    case.refuses(r#""endpoint":"http://api.example/v1""#, denied);
    case.refuses(r#""endpoint":"https://open.example""#, denied);
    case.refuses(r#""url":"https://api.example""#, denied);
    case.passes(r#""url":"https://open.example""#);
    case.passes(r#""mirror":"https://open.example""#);
    case.refuses(r#""mirror":"https://old.open.example""#, "denied");
    case.refuses(r#""url":"https://gone.example""#, "denied");
    // A startup grant is not a permission for arguments.
    case.refuses(r#""url":"https://runtime.example""#, denied);
    case.refuses(
        r#""Endpoint":"https://open.example""#,
        "differs from 'endpoint'",
    );
}

#[test]
fn a_tool_without_destinations_needs_none() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_tool_without_destinations_needs_none",
    ) {
        return;
    }
    let case = Case::new(
        r#"network { deny host="gone.example"; }"#,
        r#"filesystem { allow "%/in/**" }"#,
    );
    case.passes(r#""path":"%/in/a""#);
    assert!(
        case.call(r#""path":"%/in/a","url":"https://x.example""#)
            .is_err()
    );
}

#[test]
fn a_startup_deny_holds_for_arguments_too() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_startup_deny_holds_for_arguments_too",
    ) {
        return;
    }
    let case = Case::new(
        r#"filesystem { deny "/**/.env"; deny "%/in/private" }"#,
        r#"filesystem { allow "%/in/**" }"#,
    );
    case.passes(r#""path":"%/in/a""#);
    // Also for what appears after the launch.
    for path in ["%/in/.env", "%/in/later/.env", "%/in/private/key"] {
        assert!(case.call(&format!(r#""path":"{path}""#)).is_err(), "{path}");
    }
}

/// Beside a file that is really called `*.pem`, which must not narrow it.
#[test]
fn a_deny_by_extension_refuses_each_file_that_fits() {
    if crate::testutil::accept_replaceable_paths_on_windows(
        "auditor::checker::tests::arguments::a_deny_by_extension_refuses_each_file_that_fits",
    ) {
        return;
    }
    let case = Case::new(
        "",
        r#"filesystem {
            allow "%/in/**"
            deny "%/in/**/*.pem"
            deny "%/in/id_?" argument="other"
        }"#,
    );
    case.passes(r#""path":"%/in/key.pem.txt""#);
    case.passes(r#""path":"%/in/id_1""#);
    for path in ["%/in/key.pem", "%/in/sub/new.pem", "%/in/x.pem/inside"] {
        case.refuses(&format!(r#""path":"{path}""#), DENIED);
        case.refuses(&format!(r#""other":"{path}""#), DENIED);
    }
    case.refuses(r#""other":"%/in/id_1""#, DENIED);
    case.passes(r#""other":"%/in/id_12""#);
}
