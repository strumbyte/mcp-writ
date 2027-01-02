use super::*;
use crate::policy::default_policy;

fn unescape_sbpl(escaped: &str) -> String {
    let mut out = String::new();
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Whether the `subpath` and `literal` selectors of one rule choose `path`.
fn rule_selects_path(line: &str, path: &str) -> bool {
    let target = std::path::Path::new(path);
    let mut positive = false;
    let mut excluded = false;
    for (start, _) in line.match_indices("(subpath \"") {
        let escaped = &line[start + "(subpath \"".len()..];
        let Some(end) = escaped.find("\")") else {
            continue;
        };
        let selector = unescape_sbpl(&escaped[..end]);
        if !target.starts_with(std::path::Path::new(&selector)) {
            continue;
        }
        // `(require-not (subpath ...))` narrows only the rule containing
        // it. Independent `(allow ...)` lines are separate grants, so
        // their positive selectors are evaluated on their own line.
        if line[..start].trim_end().ends_with("(require-not") {
            excluded = true;
        } else {
            positive = true;
        }
    }
    for (start, _) in line.match_indices("(literal \"") {
        let escaped = &line[start + "(literal \"".len()..];
        let Some(end) = escaped.find("\")") else {
            continue;
        };
        let selector = unescape_sbpl(&escaped[..end]);
        if target != std::path::Path::new(&selector) {
            continue;
        }
        if line[..start].trim_end().ends_with("(require-not") {
            excluded = true;
        } else {
            positive = true;
        }
    }
    positive && !excluded
}

fn rule_grants_op_on_path(sbpl: &str, op: &str, path: &str) -> bool {
    sbpl.lines().any(|line| {
        let Some(rest) = line.strip_prefix("(allow ") else {
            return false;
        };
        let filter_start = rest.find('(').unwrap_or(rest.len());
        let op_matches = rest[..filter_start].split_whitespace().any(|candidate| {
            if let Some(prefix) = op.strip_suffix('*') {
                candidate.starts_with(prefix)
            } else {
                candidate == op
            }
        });
        op_matches && rule_selects_path(line, path)
    })
}

#[test]
fn test_rule_grants_op_on_path_includes_ancestor_selectors() {
    let sbpl = "(allow file-map-executable (subpath \"/opt/scanned\"))\n";
    assert!(rule_grants_op_on_path(
        sbpl,
        "file-map-executable",
        "/opt/scanned/bin/tool"
    ));
    assert!(!rule_grants_op_on_path(
        sbpl,
        "file-map-executable",
        "/opt/scanned-other/tool"
    ));
    let carved = "(allow file-read* file-map-executable (require-all (subpath \"/opt\") (require-not (subpath \"/opt/denied\"))))\n";
    assert!(rule_grants_op_on_path(
        carved,
        "file-map-executable",
        "/opt/allowed/tool"
    ));
    assert!(!rule_grants_op_on_path(
        carved,
        "file-map-executable",
        "/opt/denied/tool"
    ));
    let independent =
        format!("{carved}(allow file-map-executable (subpath \"/opt/denied/tool\"))\n");
    assert!(rule_grants_op_on_path(
        &independent,
        "file-map-executable",
        "/opt/denied/tool"
    ));
}

// ---------------------------------------------------------------
// extract_port
// ---------------------------------------------------------------

#[test]
fn test_extract_port_host_colon_port() {
    assert_eq!(extract_local_port("localhost:8080").unwrap(), Some(8080));
    assert_eq!(extract_local_port("*:443").unwrap(), Some(443));
}

#[test]
fn test_extract_port_colon_port() {
    assert_eq!(extract_local_port(":80").unwrap(), Some(80));
}

#[test]
fn test_extract_port_plain_number() {
    assert_eq!(extract_local_port("80").unwrap(), Some(80));
}

#[test]
fn test_extract_port_invalid() {
    assert!(extract_local_port("not-a-port").is_err());
    assert_eq!(extract_local_port("").unwrap(), None);
}

#[test]
fn test_extract_port_rejects_remote_host() {
    assert!(extract_local_port("api.example.com:443").is_err());
    assert!(extract_local_port("https://evil.example").is_err());
}

#[test]
fn test_extract_port_bare_ipv6_loopback() {
    assert_eq!(extract_local_port("::1").unwrap(), None);
    assert_eq!(extract_local_port("[::1]").unwrap(), None);
    assert_eq!(extract_local_port("[::1]:8080").unwrap(), Some(8080));
}

#[test]
fn test_extract_port_bare_ipv6_is_never_host_port() {
    // A bare multi-colon string is a v6 literal, not host:port —
    // `::1:8080` is the v6 address `::1:8080`, not `::1` port
    // 8080. Any non-loopback literal is a remote host and must
    // refuse, exactly like a remote name.
    assert!(extract_local_port("::1:8080").is_err());
    assert!(extract_local_port("::1:443").is_err());
    assert!(extract_local_port("2001:db8::1").is_err());
    // The loopback literal itself stays port-less.
    assert_eq!(extract_local_port("::1").unwrap(), None);
}

#[test]
fn test_is_explicit_loopback_host_classifies_stored_forms() {
    // The host identity the parser stores: `host="::1"` is the
    // loopback literal; `host="::1:8080"` is the *non-loopback*
    // v6 address `::1:8080` — never `::1` with a port.
    assert!(is_explicit_loopback_host("::1"));
    assert!(is_explicit_loopback_host("[::1]"));
    assert!(is_explicit_loopback_host("[::1]:8080"));
    assert!(is_explicit_loopback_host("localhost"));
    assert!(is_explicit_loopback_host("localhost:8080"));
    assert!(is_explicit_loopback_host("127.0.0.1"));
    assert!(is_explicit_loopback_host("127.0.0.1:80"));
    assert!(!is_explicit_loopback_host("::1:8080"));
    assert!(!is_explicit_loopback_host("::1:443"));
    assert!(!is_explicit_loopback_host("2001:db8::1"));
    assert!(!is_explicit_loopback_host("*:443"));
    assert!(!is_explicit_loopback_host("443"));
    assert!(!is_explicit_loopback_host("api.example.com:443"));
}

// ---------------------------------------------------------------
// escape_sbpl_path
// ---------------------------------------------------------------

#[test]
fn test_escape_no_special_chars() {
    assert_eq!(
        escape_sbpl_path("/usr/local/bin")
            .expect("failed to escape sbpl path for no special chars"),
        "/usr/local/bin"
    );
}

#[test]
fn test_escape_quotes() {
    assert_eq!(
        escape_sbpl_path("/path/with\"quotes\"").expect("failed to escape sbpl path for quotes"),
        "/path/with\\\"quotes\\\""
    );
}

#[test]
fn test_escape_backslash() {
    assert_eq!(
        escape_sbpl_path("/path\\back").expect("failed to escape sbpl path for backslash"),
        "/path\\\\back"
    );
}

#[test]
fn test_escape_supported_control_chars() {
    assert_eq!(
        escape_sbpl_path("/path\nwith\nnewlines").unwrap(),
        "/path\\nwith\\nnewlines"
    );
    assert_eq!(
        escape_sbpl_path("/path\twith\ttabs").unwrap(),
        "/path\\twith\\ttabs"
    );
    assert_eq!(
        escape_sbpl_path("/path\rwith\rreturns").unwrap(),
        "/path\\rwith\\rreturns"
    );
}

#[test]
fn test_escape_rejects_nul() {
    let result = escape_sbpl_path("/path\0with_nul");
    assert!(result.is_err());
    let msg = format!("{}", result.unwrap_err());
    assert!(
        msg.contains("U+0000"),
        "error should mention the codepoint: {msg}"
    );
}

#[test]
fn test_escape_rejects_other_control_chars() {
    // BEL (U+0007)
    let result = escape_sbpl_path("/path\x07bel");
    assert!(result.is_err());
    let msg = format!("{}", result.unwrap_err());
    assert!(
        msg.contains("U+0007"),
        "error should mention the codepoint: {msg}"
    );

    // ESC (U+001B)
    let result = escape_sbpl_path("/path\x1besc");
    assert!(result.is_err());
    let msg = format!("{}", result.unwrap_err());
    assert!(
        msg.contains("U+001B"),
        "error should mention the codepoint: {msg}"
    );

    // DEL (U+007F)
    let result = escape_sbpl_path("/path\x7Fdel");
    assert!(result.is_err());
    let msg = format!("{}", result.unwrap_err());
    assert!(
        msg.contains("U+007F"),
        "error should mention the codepoint: {msg}"
    );
}

// ---------------------------------------------------------------
// generate_sbpl — structure
// ---------------------------------------------------------------

#[test]
fn test_sbpl_starts_with_version_and_deny_default() {
    let policy = default_policy();
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
}

#[test]
fn test_sbpl_contains_essential_operations() {
    let policy = default_policy();
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow process-fork)"));
    assert!(sbpl.contains("(allow process-exec)"));
    assert!(sbpl.contains("(allow signal (target self))"));
}

#[test]
fn test_sbpl_contains_system_library_reads() {
    let policy = default_policy();
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow file-read* (subpath \"/usr/lib\"))"));
    assert!(sbpl.contains("(allow file-read* (subpath \"/System/Library\"))"));
    assert!(sbpl.contains("(allow file-read* (subpath \"/usr/share\"))"));
    // Dynamic library mapping
    assert!(sbpl.contains("(allow file-map-executable (subpath \"/usr/lib\"))"));
    assert!(sbpl.contains("(allow file-map-executable (subpath \"/System/Library\"))"));
    // Executable binary paths
    assert!(sbpl.contains("(subpath \"/bin\")"));
    assert!(sbpl.contains("(subpath \"/usr/bin\")"));
}

#[test]
fn test_sbpl_contains_dev_nodes() {
    let policy = default_policy();
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow file-read* (literal \"/dev/null\"))"));
    assert!(sbpl.contains("(allow file-read* (literal \"/dev/urandom\"))"));
}

#[test]
fn test_sbpl_contains_tmp_paths() {
    let policy = default_policy();
    let sbpl = generate_sbpl_with_tmpdir(&policy, "/private/tmp/mcp-writ-test-tmp").unwrap();
    assert!(
        sbpl.contains(
            "(allow file-read* file-write* (subpath \"/private/tmp/mcp-writ-test-tmp\"))"
        )
    );
    assert!(!sbpl.contains("(allow file-read* file-write* (subpath \"/private/tmp\"))"));
    assert!(!sbpl.contains("(allow file-read* file-write* (subpath \"/tmp\"))"));
    assert!(!sbpl.contains("(subpath \"/etc\")"));
    assert!(sbpl.contains("(literal \"/etc/hosts\")"));
}

#[test]
fn test_sbpl_contains_mach_services() {
    let mut policy = default_policy();
    // The resolver and trustd connect for whoever asks them, so they belong
    // to a posture that may; the base services are posture-independent.
    policy.network.outbound.deny_all_others = false;
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("com.apple.system.logger"));
    assert!(sbpl.contains("com.apple.mDNSResponder"));
    assert!(sbpl.contains("com.apple.trustd"));
    assert!(sbpl.contains("com.apple.secinitd"));
    assert!(sbpl.contains("com.apple.system.opendirectoryd.libinfo"));
}

// ---------------------------------------------------------------
// generate_sbpl — filesystem policy
// ---------------------------------------------------------------

#[test]
fn test_sbpl_read_only_paths() {
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/opt/data".to_string(), "/usr/local/share".to_string()];
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow file-read* (subpath \"/opt/data\"))"));
    assert!(sbpl.contains("(allow file-read* (subpath \"/usr/local/share\"))"));
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn test_sbpl_read_write_paths() {
    let mut policy = default_policy();
    // "/var/data" canonicalizes to "/private/var/data" on macOS —
    // the kernel matches resolved vnode paths, so the profile must
    // carry the resolved form.
    policy.fs.read_write = vec!["/var/data".to_string()];
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/private/var/data\"))"));
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn test_grant_overlapping_denied_path_rejected() {
    // `/etc` canonicalizes to `/private/etc` on macOS, so a spelled
    // grant that cleared the load-time conflict check can still reach
    // a denied subtree — the emitted `(allow …)` line would reopen it.
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/etc".to_string()];
    policy.fs.denied_paths = vec!["/private/etc/mcp-writ-denied".to_string()];
    let err = generate_sbpl(&policy).expect_err("grant covering a denied path must fail");
    assert!(
        err.to_string().contains("overlaps denied path"),
        "got: {err}"
    );

    let mut policy = default_policy();
    policy.fs.read_write = vec!["/private/etc/mcp-writ-denied/sub".to_string()];
    policy.fs.denied_paths = vec!["/etc/mcp-writ-denied".to_string()];
    let err = generate_sbpl(&policy).expect_err("grant inside a denied path must fail");
    assert!(
        err.to_string().contains("overlaps denied path"),
        "got: {err}"
    );

    // Distinct spellings that canonicalize to the same path — the
    // grant re-allows the denial verbatim. `is_strict_subpath_or_
    // descendant_for` already catches equality (case-insensitively
    // under the macOS component rules), and a case-only difference
    // between canonicalized spellings must reject identically.
    assert!(
        reject_denied_grant(
            "/private/etc/mcp-writ-denied",
            "/private/etc/mcp-writ-denied",
            &["/private/etc/mcp-writ-denied".to_string()],
            true,
        )
        .is_err(),
        "canonical-equal grant must be rejected"
    );
    assert!(
        reject_denied_grant(
            "/private/etc/MCP-WRIT-DENIED",
            "/private/etc/MCP-WRIT-DENIED",
            &["/private/etc/mcp-writ-denied".to_string()],
            true,
        )
        .is_err(),
        "case-variant canonical-equal grant must be rejected"
    );
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/etc/mcp-writ-denied".to_string()];
    policy.fs.denied_paths = vec!["/private/etc/mcp-writ-denied".to_string()];
    let err = generate_sbpl(&policy)
        .expect_err("grant canonicalizing to the denied path itself must fail");
    assert!(
        err.to_string().contains("overlaps denied path"),
        "got: {err}"
    );
}

#[test]
fn test_recursive_deny_intersects_subtree_grant_suffix_sensitively() {
    let denied = ["/work/**/private".to_string()];
    assert!(
        reject_denied_grant("/work/pkg", "/work/pkg", &denied, true).is_err(),
        "a recursive deny can match private beneath the subtree grant"
    );
    assert!(
        reject_denied_grant("/other", "/other", &denied, true).is_ok(),
        "the same deny must not block a disjoint subtree"
    );
}

#[test]
fn test_exact_file_grant_uses_deny_coverage_not_subtree_intersection() {
    let denied = ["/work/**/private".to_string()];
    assert!(
        reject_denied_grant("/work/readme", "/work/readme", &denied, false).is_ok(),
        "an unrelated exact file remains grantable"
    );
    assert!(
        reject_denied_grant("/work/pkg/private", "/work/pkg/private", &denied, false).is_err(),
        "an exact file matched by the deny remains rejected"
    );
}

#[test]
fn test_exact_file_grant_uses_terminal_wildcard_deny_coverage() {
    let denied = ["/work/*".to_string()];
    assert!(
        reject_denied_grant("/work/pkg/main.js", "/work/pkg/main.js", &denied, false).is_err(),
        "a terminal wildcard deny covers the matching exact file"
    );
    assert!(
        reject_denied_grant("/other/main.js", "/other/main.js", &denied, false).is_ok(),
        "the same deny does not cover a disjoint exact file"
    );
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn test_sbpl_canonicalizes_symlinked_grant_prefix() {
    // A policy path under /tmp (a symlink to /private/tmp) must emit
    // the resolved subpath, including ancestors for traversal —
    // otherwise the grant silently matches nothing.
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/tmp/mcp-writ-nonexistent-dir".to_string()];
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(
        sbpl.contains("(allow file-read* (subpath \"/private/tmp/mcp-writ-nonexistent-dir\"))")
    );
    assert!(sbpl.contains("(allow file-read-metadata (literal \"/private/tmp\"))"));
    // /tmp is a symlink to private/tmp — following it requires
    // file-read-data on the link vnode itself, not just metadata.
    assert!(sbpl.contains("(allow file-read* (literal \"/tmp\"))"));
}

#[test]
fn approved_sbpl_uses_the_reviewed_target_and_rejects_a_link_swap() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let data = root.join("data");
    let other = root.join("other");
    let link = root.join("link");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&data, &link).unwrap();
    let mut policy = default_policy();
    policy
        .fs
        .read_write
        .push(link.to_string_lossy().into_owned());
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();

    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains(&sbpl_read_write_subpath_rule(data.to_str().unwrap())));
    assert!(!sbpl.contains(&sbpl_read_write_subpath_rule(link.to_str().unwrap())));
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&other, &link).unwrap();
    let err = generate_sbpl(&policy).expect_err("redirected approval must stop profile generation");
    assert!(err.to_string().contains("changed after approval"), "{err}");
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn approved_sbpl_keeps_missing_tails_system_aliases_and_inner_globs() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let spelled = dir.path().display();
    let root = dir.path().canonicalize().unwrap();
    let resolved = root.display();
    let mut policy = default_policy();
    policy.fs.read_only.push(format!("{spelled}/output"));
    policy.fs.read_write.push(format!("{spelled}/tree/**"));
    policy.fs.read_write.push(format!("{spelled}/pattern/*/x"));
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains(&sbpl_read_subpath_rule(&format!("{resolved}/output"))));
    assert!(sbpl.contains(&sbpl_read_literal_rule("/tmp")));
    assert!(sbpl.contains(&sbpl_read_write_subpath_rule(&format!("{resolved}/tree"))));
    assert!(sbpl.contains(&sbpl_read_write_subpath_rule(&format!(
        "{resolved}/pattern/*/x"
    ))));
    assert!(!sbpl.contains(&sbpl_read_write_subpath_rule(&format!(
        "{resolved}/pattern"
    ))));
    assert!(!sbpl.contains(&sbpl_read_write_subpath_rule(root.to_str().unwrap())));
}

fn worker(read: &[String], write: &[String], denied: &[String]) -> Policy {
    let mut policy = default_policy();
    policy.version = 4;
    policy.fs.read_only = read.to_vec();
    policy.fs.read_write = write.to_vec();
    policy.fs.denied_paths = denied.to_vec();
    policy
}

#[test]
fn child_processes_are_allowed_only_by_declaration() {
    let mut policy = worker(&[], &[], &[]);
    for (declared, expected) in [(None, false), (Some(false), false), (Some(true), true)] {
        policy.runtime_process = declared;
        let sbpl = generate_sbpl(&policy).unwrap();
        assert_eq!(sbpl.contains("process-fork"), expected, "{declared:?}");
        // The launch itself needs this one.
        assert!(sbpl.contains("(allow process-exec)"), "{sbpl}");
    }
}

/// `(deny default)` alone leaves the information about other processes open,
/// and a clone of a folder asks for the folder alone.
#[test]
fn no_version_sees_other_processes_or_clones_folders() {
    for policy in [default_policy(), worker(&[], &[], &[])] {
        let sbpl = generate_sbpl(&policy).unwrap();
        for rule in [
            "(deny process-info*)\n",
            "(allow process-info* (target same-sandbox))",
            "(allow sysctl-read (require-not (sysctl-name-prefix \"kern.procargs\")))",
            "(deny file-clone (vnode-type DIRECTORY))",
        ] {
            assert!(sbpl.contains(rule), "{rule}\n{sbpl}");
        }
        assert!(!sbpl.contains("(allow sysctl-read)"));
        let at = |rule: &str| sbpl.find(rule).unwrap();
        assert!(at("(deny process-info*)") < at("(allow process-info*"));
        assert!(sbpl.rfind("(allow file").unwrap() < at("(deny file-clone"));
    }
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn a_worker_may_be_denied_a_part_of_what_it_is_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("private")).unwrap();
    let text = root.display().to_string();
    let policy = worker(
        &[],
        std::slice::from_ref(&text),
        &[format!("{text}/private"), "/**/.env".to_string()],
    );
    let sbpl = generate_sbpl(&policy).unwrap();
    let allow = sbpl.find(&sbpl_read_write_subpath_rule(&text)).unwrap();
    let deny = sbpl.find(&format!("(subpath \"{text}/private\")")).unwrap();
    assert!(allow < deny, "the last matching rule wins:\n{sbpl}");
    assert!(sbpl[allow..].contains("\\\\.[eE][nN][vV]"), "{sbpl}");
    // Nothing may be allowed again after the denies.
    let after = &sbpl[deny..];
    assert!(!after.contains("(allow file"), "{after}");
}

/// The filters [`allowed`] can judge: selectors of which one is enough, or
/// one selector with exclusions. Anything else would be a guess.
fn is_judged(filters: &str) -> bool {
    // Every second piece is a quoted path.
    let shape: String = filters.split('"').step_by(2).collect();
    let shape = shape
        .replace("(subpath )", "P")
        .replace("(literal )", "P")
        .replace("(regex )", "R")
        .replace("(require-not P)", "N")
        .replace(' ', "");
    let narrowed = shape
        .strip_prefix("(require-allP")
        .and_then(|rest| rest.strip_suffix(')'));
    match narrowed {
        Some(exclusions) => exclusions.chars().all(|c| c == 'N'),
        None => shape.chars().all(|c| matches!(c, 'P' | 'R')),
    }
}

/// What the last rule for `op` on `path` says.
fn allowed(sbpl: &str, op: &str, path: &str) -> bool {
    let mut out = false;
    for line in sbpl.lines() {
        let Some((verdict, rest)) = line.trim_start_matches('(').split_once(' ') else {
            continue;
        };
        let ops = rest.split(['(', ')']).next().unwrap();
        let named = ops.split(' ').any(|name| match name.strip_suffix('*') {
            Some(start) if !start.is_empty() => op.starts_with(start),
            _ => name == op,
        });
        if !named {
            continue;
        }
        let filters = rest[ops.len()..].strip_suffix(')').unwrap();
        assert!(
            is_judged(filters),
            "a filter this test cannot judge: {line}"
        );
        let by_regex = filters.split("(regex \"").skip(1).any(|rest| {
            let pattern = unescape_sbpl(rest.split('"').next().unwrap());
            regex_lite::Regex::new(&pattern).unwrap().is_match(path)
        });
        if filters.is_empty() || by_regex || rule_selects_path(line, path) {
            out = verdict == "allow";
        }
    }
    out
}

#[test]
fn an_excluded_path_is_not_allowed() {
    let rule = |filter: &str| format!("(allow file-read* {filter})\n");
    let read = |text: &str, path: &str| allowed(text, "file-read-data", path);
    let narrowed = rule(
        "(require-all (subpath \"/p\") (require-not (subpath \"/p/b\")) (require-not (literal \"/p/c\")))",
    );
    for (path, expected) in [
        ("/p/a", true),
        ("/p/b/x", false),
        ("/p/c", false),
        ("/q", false),
    ] {
        assert_eq!(read(&narrowed, path), expected, "{path}");
    }
    // An exclusion takes nothing from another rule.
    let both = rule("(subpath \"/p/b\")") + &narrowed;
    assert!(read(&both, "/p/b/x"));
    let denied = rule("(subpath \"/p\")") + "(deny file-read* (regex \"^/p/[bB](/.*)?$\"))\n";
    assert!(read(&denied, "/p/a") && !read(&denied, "/p/B/x"));
}

#[test]
fn a_filter_that_cannot_be_judged_is_not_guessed() {
    for filter in [
        "(require-any (subpath \"/p\") (subpath \"/q\"))",
        "(require-all (subpath \"/p\") (literal \"/p/a\"))",
        "(require-all (subpath \"/p\") (vnode-type DIRECTORY))",
        "(require-not (subpath \"/p\"))",
        "(require-all (subpath \"/p\") (require-not (require-any (subpath \"/p/a\"))))",
    ] {
        assert!(!is_judged(filter), "{filter}");
    }
}

/// The processes of a server whose code and data lie in one folder, on macOS.
fn processes_in(root: &Path, tools: &str) -> Vec<Policy> {
    use crate::policy::isolation::launch::processes;
    let root = root.display().to_string();
    let text = format!(
        "policy version=4\nserver \"s\" {{\nworkers \"split\" control=\"a\"\n{}\n}}\n",
        tools.replace("DIR", &root)
    );
    let file = Path::new(&root).join("policy.kdl");
    std::fs::write(&file, text).unwrap();
    let target = crate::execution::ExecutionTarget {
        host_os: TargetOs::MacOs,
        substrate_os: TargetOs::MacOs,
        workload_os: TargetOs::MacOs,
        ..crate::execution::ExecutionTarget::native()
    };
    let mut policy =
        crate::policy::kdl_loader::load_kdl_policy_for_target(&file, "default", &target).unwrap();
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    let processes = processes(&policy, &target).unwrap();
    processes
        .into_iter()
        .map(|process| process.policy)
        .collect()
}

fn project() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for name in ["dist", "a", "b/both", "b/tools"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    std::fs::write(root.join("dist/index.js"), "").unwrap();
    (dir, root)
}

#[test]
fn the_folder_of_the_code_does_not_open_the_places_of_other_tools() {
    let (_dir, root) = project();
    let processes = processes_in(
        &root,
        r#"tool "a" { filesystem { allow "DIR/a" argument=#false; allow "DIR/b/both" argument=#false } }
           tool "b" { filesystem { allow "DIR/b" mode="write" argument=#false } }"#,
    );
    let place = |name: &str| root.join(name).display().to_string();
    let maps = [root.clone()];
    let server = [root.join("dist/index.js"), root.clone()];
    let profile = |policy: &Policy| {
        let tmpdir = "/private/tmp/mcp-writ-unused";
        let egress = EgressProfile::Native;
        sbpl_profile_for_spawn(policy, tmpdir, egress, &maps, &server, None).unwrap()
    };
    let (a, grants) = profile(&processes[0]);
    for (path, expected) in [
        ("dist/index.js", true),
        ("a/x", true),
        ("b/both/x", true),
        ("b/x", false),
        ("b", false),
        ("c", true),
    ] {
        assert_eq!(
            allowed(&a, "file-read-data", &place(path)),
            expected,
            "{path}\n{a}"
        );
    }
    assert!(!allowed(&a, "process-exec", &place("b/x")), "{a}");
    assert!(!allowed(&a, "file-map-executable", &place("b/x")), "{a}");
    assert!(!allowed(&a, "file-write-data", &place("b/both/x")), "{a}");
    let named = grants.iter().find(|grant| {
        matches!(&grant.subject, GrantSubject::Rule { kind: "fs_other_worker", name }
            if *name == place("b"))
    });
    assert!(named.unwrap().reason.is_some());

    let (b, _) = profile(&processes[1]);
    assert!(allowed(&b, "file-write-data", &place("b/x")), "{b}");
    assert!(allowed(&b, "file-read-data", &place("b/both/x")), "{b}");
    assert!(!allowed(&b, "file-read-data", &place("a/x")), "{b}");
}

/// A file of another tool can be read by any name that stays open.
#[test]
fn a_second_name_of_a_closed_file_stops_the_launch() {
    let (_dir, root) = project();
    let outside = tempfile::tempdir().unwrap();
    let processes = processes_in(
        &root,
        r#"tool "a" { filesystem { allow "DIR/a" argument=#false; allow "DIR/b/both" argument=#false } }
           tool "b" { filesystem { allow "DIR/b" argument=#false } }"#,
    );
    let secret = root.join("b/secret");
    std::fs::write(&secret, "x").unwrap();
    let maps = [root.clone()];
    let code = [root.join("dist/index.js"), root.clone()];
    let profile = |policy: &Policy| {
        let tmpdir = "/private/tmp/mcp-writ-unused";
        let egress = EgressProfile::Native;
        sbpl_profile_for_spawn(policy, tmpdir, egress, &maps, &code, None).map(drop)
    };
    for (alias, open) in [
        // In the folder of the code, and in what the tool itself is allowed.
        (root.join("alias"), true),
        (root.join("a/alias"), true),
        (root.join("b/both/alias"), true),
        // Closed under both names, or in no range of the process.
        (root.join("b/alias"), false),
        (outside.path().join("alias"), false),
    ] {
        std::fs::hard_link(&secret, &alias).unwrap();
        let result = profile(&processes[0]);
        let other = profile(&processes[1]);
        std::fs::remove_file(&alias).unwrap();
        // What lies in 'a' is closed to the other tool, which reads `secret`.
        assert_eq!(other.is_err(), alias.starts_with(root.join("a")));
        match result {
            Ok(()) => assert!(!open, "{} stays readable", alias.display()),
            Err(e) => {
                let e = e.to_string();
                assert!(open, "{}: {e}", alias.display());
                assert!(e.contains("a hard link that this process reaches"), "{e}");
                assert!(e.contains(&alias.display().to_string()), "{e}");
            }
        }
    }
    // Both names in a place that both tools share.
    std::fs::write(root.join("b/both/x"), "x").unwrap();
    std::fs::hard_link(root.join("b/both/x"), root.join("b/both/y")).unwrap();
    profile(&processes[0]).unwrap();
}

#[test]
fn a_private_temporary_folder_and_shared_code_stay_usable_in_a_closed_place() {
    let (_dir, root) = project();
    let processes = processes_in(
        &root,
        r#"runtime { filesystem { allow "DIR/b/tools" mode="exec" } }
           tool "a" { filesystem { allow "DIR/a" argument=#false } }
           tool "b" { filesystem { allow "DIR/b" argument=#false } }"#,
    );
    let place = |name: &str| root.join(name).display().to_string();
    let (a, _) = sbpl_profile_for_spawn(
        &processes[0],
        &place("b/tmp"),
        EgressProfile::Native,
        std::slice::from_ref(&root),
        &[root.join("b/tools/run"), root.join("b/tools")],
        None,
    )
    .unwrap();
    assert!(!allowed(&a, "file-read-data", &place("b/x")), "{a}");
    assert!(allowed(&a, "file-write-data", &place("b/tmp/x")), "{a}");
    for op in ["file-read-data", "file-map-executable", "process-exec"] {
        assert!(allowed(&a, op, &place("b/tools/run")), "{op}\n{a}");
    }
}

#[test]
fn a_tool_that_alone_has_the_code_of_the_server_stops_the_launch() {
    let (_dir, root) = project();
    let tools = r#"tool "a" { filesystem { allow "DIR/a" argument=#false } }
        tool "b" { filesystem { allow "DIR/**" argument=#false } }"#;
    let code = [root.join("dist/index.js"), root.clone()];
    let processes = processes_in(&root, tools);
    let err = places_of_others(&processes[0], &[], &code).unwrap_err();
    assert!(err.to_string().contains("mode=\"exec\""), "{err}");
    places_of_others(&processes[1], &[], &code).unwrap();
}

/// With the folders a launch derives: the project around `dist` is not needed,
/// and stays closed where it belongs to another tool.
#[test]
fn shared_code_is_enough_in_a_project_of_another_tool() {
    let (_dir, root) = project();
    std::fs::create_dir_all(root.join("app/dist")).unwrap();
    std::fs::write(root.join("app/dist/index.js"), "").unwrap();
    let exe = root.join("venv/bin/python3");
    write_fake_macho(&exe, &[], &[]);
    let tools = r#"tool "a" { filesystem { allow "DIR/a" argument=#false } }
        tool "b" { filesystem { allow "DIR/**" argument=#false } }"#;
    let place = |name: &str| root.join(name).display().to_string();
    // The project is all that the other tool has, or a part of it.
    for (project, dist) in [(root.clone(), "dist"), (root.join("app"), "app/dist")] {
        let script = place(&format!("{dist}/index.js"));
        let argv = [place("venv/bin/python3"), script.clone()];
        let maps = code_map_dirs(&exe, &argv);
        assert!(maps.contains(&project), "{maps:?}");
        let code = server_code(&exe, &argv, &maps);
        places_of_others(&processes_in(&root, tools)[0], &[], &code).unwrap_err();

        let runtime = format!(
            r#"runtime {{ filesystem {{ allow "DIR/{dist}" mode="exec"; allow "DIR/venv" mode="exec" }} }}"#
        );
        let processes = processes_in(&root, &format!("{runtime}\n{tools}"));
        for (policy, others) in processes.iter().zip([false, true]) {
            let tmpdir = "/private/tmp/mcp-writ-unused";
            let egress = EgressProfile::Native;
            let (text, _) =
                sbpl_profile_for_spawn(policy, tmpdir, egress, &maps, &code, None).unwrap();
            for (path, expected) in [
                (script.clone(), true),
                (place("venv/bin/python3"), true),
                (place("a/x"), true),
                (place("b/x"), others),
                (place("app/x"), others),
            ] {
                let read = allowed(&text, "file-read-data", &path);
                assert_eq!(read, expected, "{path}\n{text}");
            }
            assert!(allowed(&text, "file-map-executable", &script), "{text}");
        }
    }
}

/// A process that may read the project itself keeps loading code from it.
#[test]
fn a_tool_with_the_project_keeps_its_code() {
    let (_dir, root) = project();
    let exe = root.join("venv/bin/python3");
    write_fake_macho(&exe, &[], &[]);
    let script = root.join("app/dist/index.js");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, "").unwrap();
    let argv = [&exe, &script].map(|path| path.display().to_string());
    let maps = code_map_dirs(&exe, &argv);
    let code = server_code(&exe, &argv, &maps);
    let processes = processes_in(
        &root,
        r#"runtime { filesystem { allow "DIR/venv" mode="exec" } }
           tool "a" { filesystem { allow "DIR/app" argument=#false } }
           tool "b" { filesystem { allow "DIR/**" argument=#false } }"#,
    );
    let tmpdir = "/private/tmp/mcp-writ-unused";
    let egress = EgressProfile::Native;
    let (text, _) =
        sbpl_profile_for_spawn(&processes[0], tmpdir, egress, &maps, &code, None).unwrap();
    let addon = root.join("app/addon.node").display().to_string();
    assert!(allowed(&text, "file-map-executable", &addon), "{text}");
}

/// The program's own folder stays whole, also where the script is below it.
#[test]
fn only_the_project_around_the_script_is_narrowed() {
    let (_dir, root) = project();
    let exe = root.join("bin/python3");
    write_fake_macho(&exe, &[], &[]);
    let argv = [exe.clone(), root.join("dist/index.js")].map(|path| path.display().to_string());
    let code = server_code(&exe, &argv, &code_map_dirs(&exe, &argv));
    assert!(code.contains(&root), "{code:?}");
}

/// A library of the project that the program links is needed like the script.
#[test]
fn a_linked_library_of_the_project_is_code_of_the_server() {
    let (_dir, root) = project();
    let exe = root.join("venv/bin/python3");
    let library = root.join("app/lib/libfoo.dylib");
    write_fake_macho(&library, &[], &[]);
    write_fake_macho(&exe, &[&library.display().to_string()], &[]);
    let script = root.join("app/dist/index.js");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, "").unwrap();
    let argv = [&exe, &script].map(|path| path.display().to_string());
    let maps = code_map_dirs(&exe, &argv);
    let code = server_code(&exe, &argv, &maps);
    assert!(code.contains(&library), "{code:?}");
    assert!(!code.contains(&root.join("app")), "{code:?}");
    let profile = |shared: &str| {
        let policy = format!(
            r#"runtime {{ filesystem {{ allow "DIR/venv" mode="exec"; allow "DIR/app/dist" mode="exec"{shared} }} }}
               tool "a" {{ filesystem {{ allow "DIR/a" argument=#false }} }}
               tool "b" {{ filesystem {{ allow "DIR/app" argument=#false }} }}"#
        );
        let tmpdir = "/private/tmp/mcp-writ-unused";
        let egress = EgressProfile::Native;
        let process = &processes_in(&root, &policy)[0];
        sbpl_profile_for_spawn(process, tmpdir, egress, &maps, &code, None)
    };
    let err = profile("").unwrap_err().to_string();
    assert!(err.contains("libfoo.dylib"), "{err}");
    let (text, _) = profile(r#"; allow "DIR/app/lib" mode="exec""#).unwrap();
    let library = library.display().to_string();
    assert!(allowed(&text, "file-map-executable", &library), "{text}");
    let data = root.join("app/x").display().to_string();
    assert!(!allowed(&text, "file-read-data", &data), "{text}");
}

/// The shell that starts the server is needed by every process.
#[cfg(unix)]
#[test]
fn a_tool_that_alone_has_the_shell_of_the_launch_stops_it() {
    assert!(launched_by_shell(Path::new("/opt/x/bin/node"), "node"));
    assert!(!launched_by_shell(
        Path::new("/opt/x/bin/node"),
        "/opt/x/bin/node"
    ));
    let (_dir, root) = project();
    let tools = r#"tool "a" { filesystem { allow "DIR/a" argument=#false } }
        tool "b" { filesystem { allow "/bin/bash" argument=#false } }"#;
    let shell = [PathBuf::from(LAUNCH_SHELL)];
    let processes = processes_in(&root, tools);
    let err = places_of_others(&processes[0], &[], &shell).unwrap_err();
    assert!(err.to_string().contains(LAUNCH_SHELL), "{err}");
    places_of_others(&processes[1], &[], &shell).unwrap();
    // Not needed where the program runs under its own name.
    places_of_others(&processes[0], &[], &[]).unwrap();
    let shared = r#"runtime { filesystem { allow "/bin/bash" mode="exec" } }"#;
    let processes = processes_in(&root, &format!("{shared}\n{tools}"));
    places_of_others(&processes[0], &[], &shell).unwrap();
}

#[test]
fn a_worker_gets_no_rule_for_a_path_that_is_denied_or_missing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("closed")).unwrap();
    let closed = format!("{}/closed", root.display());
    let absent = format!("{}/absent", root.display());
    let policy = worker(
        &[closed.clone(), absent.clone()],
        &[],
        std::slice::from_ref(&closed),
    );
    let sbpl = generate_sbpl(&policy).unwrap();
    for path in [closed, absent] {
        assert!(!sbpl.contains(&sbpl_read_subpath_rule(&path)), "{sbpl}");
    }
}

#[test]
fn a_file_with_a_second_name_in_the_range_stops_a_worker() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("secret"), "x").unwrap();
    std::fs::hard_link(root.join("secret"), root.join("other")).unwrap();
    let text = root.display().to_string();
    let policy = worker(
        std::slice::from_ref(&text),
        &[],
        &[format!("{text}/secret")],
    );
    let err = generate_sbpl(&policy).expect_err("the other name would stay readable");
    assert!(err.to_string().contains("hard link"), "{err}");
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn test_grant_records_canonical_path_with_spelled_reason() {
    // The recorded grant must name the path the SBPL line actually
    // grants (the canonical form); when canonicalization rewrote it,
    // the spelled policy path stays in the reason.
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/tmp/mcp-writ-nonexistent-dir".to_string()];
    let (sbpl, grants) = sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &[]).unwrap();
    assert!(
        sbpl.contains("(allow file-read* (subpath \"/private/tmp/mcp-writ-nonexistent-dir\"))")
    );
    let grant = grants
        .iter()
        .find(|g| {
            matches!(
                &g.subject,
                GrantSubject::FsPath { path, .. }
                    if path == "/private/tmp/mcp-writ-nonexistent-dir"
            )
        })
        .expect("grant must carry the canonical path");
    assert_eq!(grant.origin, GrantOrigin::Policy);
    assert_eq!(
        grant.reason.as_deref(),
        Some("canonicalized from /tmp/mcp-writ-nonexistent-dir")
    );
}

#[test]
fn test_sbpl_path_escaping_in_policy() {
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/path/with\"quotes".to_string()];
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow file-read* (subpath \"/path/with\\\"quotes\"))"));
}

#[test]
fn test_sbpl_rejects_control_char_in_policy_path() {
    let mut policy = default_policy();
    policy.fs.read_only = vec!["/path/\x07evil".to_string()];
    assert!(generate_sbpl(&policy).is_err());

    let mut policy = default_policy();
    policy.fs.read_write = vec!["/path/\0nul".to_string()];
    assert!(generate_sbpl(&policy).is_err());
}

// ---------------------------------------------------------------
// generate_sbpl — executable-map grants
// ---------------------------------------------------------------

#[test]
fn test_sbpl_exec_policy_paths_map_executable() {
    let mut policy = default_policy();
    policy.fs.executable = vec!["/opt/homebrew".to_string()];
    let (sbpl, grants) = sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &[]).unwrap();
    assert!(
        sbpl.contains("(allow file-read* file-map-executable (subpath \"/opt/homebrew\"))"),
        "got: {sbpl}"
    );
    let grant = grants
        .iter()
        .find(|g| {
            matches!(
                &g.subject,
                GrantSubject::FsPath { path, access: FsAccess::Execute }
                    if path == "/opt/homebrew"
            )
        })
        .expect("exec grant must be recorded");
    assert_eq!(grant.origin, GrantOrigin::Policy);
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn test_sbpl_exec_policy_path_denied_overlap_rejected() {
    let mut policy = default_policy();
    policy.fs.executable = vec!["/private/etc/mcp-writ-denied/bin".to_string()];
    policy.fs.denied_paths = vec!["/etc/mcp-writ-denied".to_string()];
    let err = generate_sbpl(&policy).expect_err("exec grant inside a denied path must fail");
    assert!(
        err.to_string().contains("overlaps denied path"),
        "got: {err}"
    );
}

#[test]
fn test_sbpl_exec_map_dirs_emit() {
    // Runtime-derived code roots land as read+map-executable
    // subpath grants with Runtime origin — never write.
    let dirs = [PathBuf::from("/opt/tools"), PathBuf::from("/opt/tools/lib")];
    let (sbpl, grants) =
        sbpl_profile(&default_policy(), "/private/tmp/mcp-writ-unused", &dirs).unwrap();
    assert!(
        sbpl.contains("(allow file-read* file-map-executable (subpath \"/opt/tools\"))"),
        "got: {sbpl}"
    );
    assert!(
        sbpl.contains("(allow file-read* file-map-executable (subpath \"/opt/tools/lib\"))"),
        "got: {sbpl}"
    );
    assert!(!sbpl.contains("file-write* (subpath \"/opt/tools"));
    for d in &dirs {
        let grant = grants
            .iter()
            .find(|g| {
                matches!(
                    &g.subject,
                    GrantSubject::FsPath { path, access: FsAccess::Execute }
                        if path == &d.to_string_lossy().into_owned()
                )
            })
            .unwrap_or_else(|| panic!("missing grant for {}", d.display()));
        assert_eq!(grant.origin, GrantOrigin::Runtime);
    }
}

#[test]
fn test_collapsed_tree_exec_maps_only_the_code_root_intersection() {
    // A collapsed scan tree overlapping a code root must not exec-map
    // the whole tree: only the intersection is a code source. A code
    // root inside the tree intersects as just that root; a tree inside
    // the code root intersects in full.
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only = vec!["/opt/scanned".to_string()];
    let mut discovery = super::super::DiscoveryGrants::default();
    discovery.collapsed.insert(PathBuf::from("/opt/scanned"));
    let maps = [PathBuf::from("/opt/scanned/lib")];
    let (sbpl, _) = sbpl_profile_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-unused",
        EgressProfile::Native,
        &maps,
        &[],
        Some(&discovery),
    )
    .unwrap();
    assert!(
        sbpl.contains(
            "(allow file-read* (require-all (subpath \"/opt/scanned\") (vnode-type REGULAR-FILE)))"
        ),
        "the collapsed tree keeps regular-file reads without naming other vnode types: {sbpl}"
    );
    assert!(
        sbpl.contains(
            "(allow file-read* (require-all (subpath \"/opt/scanned\") (vnode-type DIRECTORY)))"
        ),
        "the collapsed tree keeps directory listings: {sbpl}"
    );
    assert!(
        sbpl.contains("(allow file-read-metadata (literal \"/opt/scanned\"))"),
        "the mapped descendant keeps metadata on the collapsed root: {sbpl}"
    );
    let collapsed_read_rules: Vec<&str> = sbpl
        .lines()
        .filter(|line| rule_grants_op_on_path(line, "file-read*", "/opt/scanned/bin/tool"))
        .collect();
    assert_eq!(
        collapsed_read_rules.len(),
        3,
        "the collapsed tree must use exactly the three vnode-filtered recursive read rules: {sbpl}"
    );
    assert!(
        collapsed_read_rules.iter().all(|line| {
            line.contains("(require-all")
                && (line.contains("(vnode-type REGULAR-FILE)")
                    || line.contains("(vnode-type DIRECTORY)")
                    || line.contains("(vnode-type SYMLINK)"))
        }),
        "every recursive read allowance for the collapsed root must carry a vnode-type restriction: {sbpl}"
    );
    assert!(
        sbpl.contains("(allow file-map-executable (subpath \"/opt/scanned/lib\"))"),
        "the intersection is the exec-mapped scope: {sbpl}"
    );
    assert!(
        !rule_grants_op_on_path(&sbpl, "file-map-executable", "/opt/scanned/bin"),
        "a sibling of the mapped intersection must not become executable-mapped: {sbpl}"
    );

    // Full containment the other way: the collapsed tree inside the
    // code root maps as a whole — the intersection *is* the tree.
    let mut discovery = super::super::DiscoveryGrants::default();
    discovery
        .collapsed
        .insert(PathBuf::from("/opt/scanned/lib"));
    discovery.directories.insert(PathBuf::from("/opt/scanned"));
    discovery
        .directories
        .insert(PathBuf::from("/opt/scanned/lib"));
    policy.fs.read_only = vec!["/opt/scanned/lib".to_string()];
    let maps = [PathBuf::from("/opt/scanned")];
    let (sbpl, _) = sbpl_profile_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-unused",
        EgressProfile::Native,
        &maps,
        &[],
        Some(&discovery),
    )
    .unwrap();
    assert!(
        sbpl.contains("(allow file-map-executable (subpath \"/opt/scanned/lib\"))"),
        "a tree inside the code root keeps full-subtree mapping: {sbpl}"
    );
    assert!(
        !rule_grants_op_on_path(&sbpl, "file-map-executable", "/opt/scanned/bin"),
        "an unmapped sibling in the broader code root must not gain executable-map access by any rule shape: {sbpl}"
    );
    assert!(
        sbpl.contains(
            "(allow file-read* (require-all (literal \"/opt/scanned\") (vnode-type DIRECTORY)))"
        ),
        "the scanned root keeps its non-recursive directory listing: {sbpl}"
    );
    assert!(
        sbpl.contains("(allow file-read-metadata (literal \"/opt/scanned\"))"),
        "the nested scan keeps metadata on the broader root: {sbpl}"
    );
    assert!(
        !sbpl.lines().any(|line| {
            rule_grants_op_on_path(line, "file-read*", "/opt/scanned/bin/tool")
                && !line.contains("(vnode-type SYMLINK)")
        }),
        "the broader code root must not gain recursive read access to more than links: {sbpl}"
    );
}

#[test]
fn test_unscanned_discovery_evidence_narrows_derived_exec_roots() {
    // An unscanned path carries no discovery grant, but a broader runtime
    // code root must not reintroduce recursive reads over evidence the scan
    // never proved secret-free.
    let policy = crate::policy::Policy::default();
    let mut discovery = super::super::DiscoveryGrants::default();
    discovery
        .unscanned
        .insert(PathBuf::from("/opt/runtime/blocked"));
    let maps = [PathBuf::from("/opt/runtime")];
    let (sbpl, _) = sbpl_profile_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-unused",
        EgressProfile::Native,
        &maps,
        &[],
        Some(&discovery),
    )
    .unwrap();
    assert!(
        sbpl.contains(
            "(allow file-read* file-map-executable (require-all (subpath \"/opt/runtime\") (require-not (subpath \"/opt/runtime/blocked\"))))"
        ),
        "the derived code root must exclude the unscanned subtree: {sbpl}"
    );
    // No independent rule may re-grant what the exclusion carved out —
    // the narrowing is only as strong as the absence of every other
    // positive selector covering the unscanned descendants.
    for op in ["file-read*", "file-map-executable"] {
        assert!(
            !rule_grants_op_on_path(&sbpl, op, "/opt/runtime/blocked/nested/evil.dylib"),
            "{op} must not reach unscanned descendants by any rule: {sbpl}"
        );
        assert!(
            rule_grants_op_on_path(&sbpl, op, "/opt/runtime/scanned/tool.dylib"),
            "{op} must still reach scanned siblings through the narrowed root: {sbpl}"
        );
    }

    let mut discovery = super::super::DiscoveryGrants::default();
    discovery.unscanned.insert(PathBuf::from("/opt/runtime"));
    let (sbpl, _) = sbpl_profile_for_spawn(
        &policy,
        "/private/tmp/mcp-writ-unused",
        EgressProfile::Native,
        &maps,
        &[],
        Some(&discovery),
    )
    .unwrap();
    assert!(
        !rule_grants_op_on_path(&sbpl, "file-map-executable", "/opt/runtime"),
        "a code root entirely inside unscanned evidence must not be granted: {sbpl}"
    );
    for op in ["file-read*", "file-map-executable"] {
        assert!(
            !rule_grants_op_on_path(&sbpl, op, "/opt/runtime/lib/deep/x.dylib"),
            "{op} must not reach any descendant of the unscanned root: {sbpl}"
        );
    }
}

#[test]
fn test_exec_map_dir_denied_overlap_rejected() {
    // A derived/staged dir that canonicalizes into a denied subtree
    // must not reopen it — the same guard policy paths get.
    let mut policy = default_policy();
    policy.fs.denied_paths = vec!["/opt/secrets".to_string()];
    let dirs = [PathBuf::from("/opt/secrets/staged")];
    assert!(sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &dirs).is_err());
}

#[test]
fn test_exec_map_dir_writable_overlap() {
    // An exec dir inside a writable path — or a staged dir inside
    // the writable TMPDIR — means the code root itself is writable:
    // the drop-and-run channel no narrowing can close, so the
    // launch is refused. Runtime-derived roots skip load-time
    // validation, so the guard runs here on canonical spellings.
    let mut policy = default_policy();
    policy.fs.read_write = vec!["/opt/build".to_string()];
    for dirs in [
        vec![PathBuf::from("/opt/build/out")], // exec inside write
        vec![PathBuf::from("/opt/build")],     // exec == write
    ] {
        let err = sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &dirs).unwrap_err();
        assert!(err.to_string().contains("drop-and-run"), "got: {err}");
    }
    let dirs = [PathBuf::from("/private/tmp/mcp-writ-unused/staged")];
    assert!(sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &dirs).is_err());

    // A writable path strictly inside an exec dir is the mirror
    // case — the script's own dir blessed for code, holding a
    // writable scratch child. The writable subtree keeps its
    // declared coverage; exec-map is carved back out of it, so the
    // launch proceeds with the channel still closed.
    let dirs = [PathBuf::from("/opt")];
    let (sbpl, _grants) = sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &dirs).unwrap();
    assert!(
        sbpl.contains("(deny file-map-executable (subpath \"/opt/build\"))"),
        "writable subtree must be carved out of exec-map: {sbpl}"
    );
    assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/opt/build\"))"));
    assert!(sbpl.contains("(allow file-read* file-map-executable (subpath \"/opt\"))"));

    // Non-overlapping dirs still pass.
    let dirs = [PathBuf::from("/opt/toolchain")];
    assert!(sbpl_profile(&policy, "/private/tmp/mcp-writ-unused", &dirs).is_ok());
}

#[test]
fn test_private_tmpdir_never_map_executable() {
    // The writable TMPDIR must never carry file-map-executable —
    // that combination is the drop-and-run channel.
    let tmp = "/private/tmp/mcp-writ-test-tmp-noexec";
    let sbpl = generate_sbpl_with_tmpdir(&default_policy(), tmp).unwrap();
    assert!(sbpl.contains(&format!(
        "(allow file-read* file-write* (subpath \"{tmp}\"))"
    )));
    assert!(
        !sbpl.contains(&format!("file-map-executable (subpath \"{tmp}\")")),
        "TMPDIR must not be executable-mappable: {sbpl}"
    );
    assert!(
        !sbpl.contains("file-write* file-map-executable"),
        "no line may combine write with map-executable: {sbpl}"
    );
}

// ---------------------------------------------------------------
// code_map_dirs — workload code-map derivation
// ---------------------------------------------------------------

/// Minimal Mach-O bytes (arm64 MH_EXECUTE) carrying the given
/// LC_LOAD_DYLIB / LC_RPATH load commands — enough for goblin to
/// enumerate `libs`/`rpaths` without a real toolchain.
fn fake_macho(libs: &[&str], rpaths: &[&str]) -> Vec<u8> {
    let mut cmds = Vec::new();
    for lib in libs {
        let name = lib.as_bytes();
        let start = cmds.len();
        let size = 24 + ((name.len() + 1 + 7) & !7);
        cmds.extend_from_slice(&0xcu32.to_le_bytes()); // LC_LOAD_DYLIB
        cmds.extend_from_slice(&(size as u32).to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes()); // name offset
        cmds.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        cmds.extend_from_slice(&0u32.to_le_bytes()); // current_version
        cmds.extend_from_slice(&0u32.to_le_bytes()); // compat_version
        cmds.extend_from_slice(name);
        cmds.push(0);
        cmds.resize(start + size, 0);
    }
    for rp in rpaths {
        let name = rp.as_bytes();
        let start = cmds.len();
        // rpath_command = cmd + cmdsize + path-offset, then the path —
        // the string sits at offset 12 inside the command.
        let size = 12 + ((name.len() + 1 + 7) & !7);
        cmds.extend_from_slice(&0x8000_001cu32.to_le_bytes()); // LC_RPATH
        cmds.extend_from_slice(&(size as u32).to_le_bytes());
        cmds.extend_from_slice(&12u32.to_le_bytes()); // path offset
        cmds.extend_from_slice(name);
        cmds.push(0);
        cmds.resize(start + size, 0);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0xfeedfacfu32.to_le_bytes()); // MH_MAGIC_64
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    out.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out.extend_from_slice(&((libs.len() + rpaths.len()) as u32).to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&cmds);
    out
}

fn write_fake_macho(path: &Path, libs: &[&str], rpaths: &[&str]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, fake_macho(libs, rpaths)).unwrap();
}

fn fresh_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("mcp-writ-codemapt-{}-{}", tag, std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_expand_dyld_var_forms() {
    let loader = Path::new("/pkg/bin");
    let exe = Path::new("/app/bin");
    assert_eq!(
        expand_dyld_var("@loader_path/../lib/libx.dylib", loader, exe),
        PathBuf::from("/pkg/bin/../lib/libx.dylib")
    );
    assert_eq!(
        expand_dyld_var("@executable_path/../lib/libx.dylib", loader, exe),
        PathBuf::from("/app/bin/../lib/libx.dylib")
    );
    assert_eq!(
        expand_dyld_var("/usr/lib/libx.dylib", loader, exe),
        PathBuf::from("/usr/lib/libx.dylib")
    );
    // Bare "@rpath/…" is not expanded here — dep_candidates does it.
    assert_eq!(
        expand_dyld_var("@rpath/libx.dylib", loader, exe),
        PathBuf::from("@rpath/libx.dylib")
    );
}

#[test]
fn test_dep_candidates_rpath() {
    let rpaths = vec![PathBuf::from("/pkg/lib"), PathBuf::from("/pkg/deps")];
    let cands = dep_candidates(
        "@rpath/libbar.dylib",
        Path::new("/pkg/bin"),
        Path::new("/app/bin"),
        &rpaths,
    );
    assert!(cands.contains(&PathBuf::from("/pkg/lib/libbar.dylib")));
    assert!(cands.contains(&PathBuf::from("/pkg/deps/libbar.dylib")));
    // dyld's fallback roots ride along — /usr/local/lib carries
    // operator-installed libraries, /usr/lib the shared cache.
    assert!(cands.contains(&PathBuf::from("/usr/local/lib/libbar.dylib")));
    assert!(cands.contains(&PathBuf::from("/usr/lib/libbar.dylib")));
}

#[test]
fn test_code_root_for_layout_and_base() {
    let dir = fresh_dir("roots").canonicalize().unwrap();
    let pkg = dir.join("pkg");
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::create_dir_all(pkg.join("lib")).unwrap();
    let tool = pkg.join("bin").join("tool");
    std::fs::write(&tool, b"x").unwrap();

    // …/bin/tool climbs to the package root.
    assert_eq!(code_root_for(&tool, false), Some(pkg.clone()));
    // A file directly in the package dir grants its own parent.
    let misc = pkg.join("misc.dat");
    std::fs::write(&misc, b"x").unwrap();
    assert_eq!(code_root_for(&misc, false), Some(pkg.clone()));
    // Payload layout: dist/server.py climbs to the project root.
    let dist = pkg.join("proj").join("dist");
    std::fs::create_dir_all(&dist).unwrap();
    let script = dist.join("server.py");
    std::fs::write(&script, b"x").unwrap();
    assert_eq!(
        code_root_for(&script, true),
        Some(pkg.join("proj")),
        "payload under dist/ must bless the project root"
    );
    // Without the payload flag, only dist/ itself is granted.
    assert_eq!(code_root_for(&script, false), Some(dist));

    // Base-covered and shallow paths derive nothing.
    assert_eq!(code_root_for(Path::new("/usr/bin/true"), false), None);
    assert_eq!(code_root_for(Path::new("/usr/lib/libx.dylib"), false), None);
}

#[test]
fn test_code_map_dirs_derives_package_root() {
    let dir = fresh_dir("walk").canonicalize().unwrap();
    // tmp/pkg/bin/tool depends (absolute) on tmp/pkg/lib/libfoo.dylib
    let lib = dir.join("pkg").join("lib").join("libfoo.dylib");
    write_fake_macho(&lib, &[], &[]);
    let lib_spelled = lib.to_string_lossy().into_owned();
    let exe = dir.join("pkg").join("bin").join("tool");
    write_fake_macho(&exe, &[&lib_spelled], &[]);

    let roots = code_map_dirs(&exe, &[exe.to_string_lossy().into_owned()]);
    assert!(
        roots.contains(&dir.join("pkg")),
        "exe bin/ climb and dep lib/ climb must land the package root; got {roots:?}"
    );
}

#[test]
fn test_code_map_dirs_rpath_loader_path() {
    let dir = fresh_dir("rpath").canonicalize().unwrap();
    // exe: app/bin/tool, LC_RPATH=@loader_path/../lib, dep=@rpath/libbar.dylib
    let lib = dir.join("app").join("lib").join("libbar.dylib");
    write_fake_macho(&lib, &[], &[]);
    let exe = dir.join("app").join("bin").join("tool");
    write_fake_macho(&exe, &["@rpath/libbar.dylib"], &["@loader_path/../lib"]);

    let roots = code_map_dirs(&exe, &[exe.to_string_lossy().into_owned()]);
    assert!(
        roots.contains(&dir.join("app")),
        "@rpath via @loader_path LC_RPATH must resolve; got {roots:?}"
    );
}

#[test]
fn test_code_map_dirs_cycle_and_missing_terminate() {
    let dir = fresh_dir("cycle").canonicalize().unwrap();
    let a = dir.join("pkg").join("lib").join("a.dylib");
    let b = dir.join("pkg").join("lib").join("b.dylib");
    write_fake_macho(&a, &[&b.to_string_lossy()], &[]);
    write_fake_macho(&b, &[&a.to_string_lossy()], &[]);
    let exe = dir.join("pkg").join("bin").join("tool");
    write_fake_macho(
        &exe,
        &[&a.to_string_lossy(), "/nonexistent/libgone.dylib"],
        &[],
    );

    // Cycle: a→b→a must terminate via the seen-set; the missing
    // dep is skipped, not fatal — and the package root still lands.
    let roots = code_map_dirs(&exe, &[exe.to_string_lossy().into_owned()]);
    assert!(roots.contains(&dir.join("pkg")), "got {roots:?}");
}

#[test]
fn test_code_map_dirs_system_binary_needs_nothing() {
    // /usr/bin/true links only /usr/lib/libSystem.B.dylib — the base
    // profile already covers it, so derivation must stay empty.
    let roots = code_map_dirs(Path::new("/usr/bin/true"), &["/usr/bin/true".to_string()]);
    assert!(roots.is_empty(), "system-only closure: got {roots:?}");
}

#[test]
fn test_code_map_dirs_xcselect_shim_maps_clt() {
    // A /usr/bin-style shim linking libxcselect re-execs inside the
    // CommandLineTools tree at runtime — the dep walk cannot see it.
    let dir = fresh_dir("xcselect").canonicalize().unwrap();
    let exe = dir.join("pkg").join("bin").join("python3");
    write_fake_macho(&exe, &["/usr/lib/libxcselect.dylib"], &[]);

    let roots = code_map_dirs(&exe, &[exe.to_string_lossy().into_owned()]);
    if Path::new(CLT_ROOT).is_dir() {
        assert!(
            roots.contains(&PathBuf::from(CLT_ROOT)),
            "libxcselect dep must bless the CLT tree; got {roots:?}"
        );
    } else {
        assert!(!roots.contains(&PathBuf::from(CLT_ROOT)));
    }
}

#[test]
fn test_code_map_dirs_interpreter_payload_project_root() {
    // venv/bin/python3 + a payload under proj/dist → both the venv
    // root and the project root (vendored addons beside dist/) land.
    let dir = fresh_dir("payload").canonicalize().unwrap();
    let exe = dir.join("venv").join("bin").join("python3");
    write_fake_macho(&exe, &[], &[]);
    let script = dir.join("proj").join("dist").join("server.py");
    std::fs::create_dir_all(script.parent().unwrap()).unwrap();
    std::fs::write(&script, b"print('hi')").unwrap();

    let argv = vec![
        exe.to_string_lossy().into_owned(),
        script.to_string_lossy().into_owned(),
    ];
    let roots = code_map_dirs(&exe, &argv);
    assert!(
        roots.contains(&dir.join("venv")),
        "interpreter bin/ climb must land the venv root; got {roots:?}"
    );
    assert!(
        roots.contains(&dir.join("proj")),
        "payload dist/ climb must land the project root; got {roots:?}"
    );
}

#[test]
fn test_code_map_dirs_homebrew_binary_derives_prefix() {
    // Real-machine check: a Homebrew binary's dep closure pulls in
    // /opt/homebrew — the grant CI could never exercise without an
    // installed package tree. Skips on hosts without Homebrew.
    let py = Path::new("/opt/homebrew/bin/python3");
    if !py.exists() {
        return;
    }
    let roots = code_map_dirs(py, &["python3".to_string(), "-V".to_string()]);
    assert!(
        roots.contains(&PathBuf::from("/opt/homebrew")),
        "Homebrew dep closure must bless its prefix; got {roots:?}"
    );
}

// ---------------------------------------------------------------
// staged_exec_dyld_fallback_dirs — relocated-exe rpath recovery
// ---------------------------------------------------------------

#[test]
fn test_dyld_fallback_dirs_restore_executable_path_rpaths() {
    // Shared-build layout: real/bin/tool links @rpath/libnode.dylib with
    // LC_RPATH=@executable_path/../lib. Staged into an empty dir the
    // exe's rpaths would resolve against the staging dir; the fallback
    // list must name the real install's lib dir instead.
    let dir = fresh_dir("dyldfb").canonicalize().unwrap();
    let real_lib = dir.join("real").join("lib");
    std::fs::create_dir_all(&real_lib).unwrap();
    write_fake_macho(&real_lib.join("libnode.dylib"), &[], &[]);
    let real_exe = dir.join("real").join("bin").join("node");
    write_fake_macho(
        &real_exe,
        &["@rpath/libnode.dylib"],
        &["@executable_path/../lib"],
    );
    let stage = dir.join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    let staged = stage.join("object");
    std::fs::copy(&real_exe, &staged).unwrap();

    let dirs = staged_exec_dyld_fallback_dirs(&staged, &real_exe);
    assert_eq!(
        dirs,
        vec![real_lib.clone()],
        "@executable_path/../lib must expand against the real exe dir; got {dirs:?}"
    );
}

#[test]
fn test_dyld_fallback_dirs_skip_absolute_and_missing() {
    let dir = fresh_dir("dyldfb_skip").canonicalize().unwrap();
    let real_exe = dir.join("real").join("bin").join("tool");
    // Absolute rpath resolves unchanged (no restore needed); the
    // missing dir contributes nothing.
    write_fake_macho(
        &real_exe,
        &[],
        &["/usr/lib", "@executable_path/../no_such_lib"],
    );
    let staged = dir.join("stage").join("object");
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
    std::fs::copy(&real_exe, &staged).unwrap();

    let dirs = staged_exec_dyld_fallback_dirs(&staged, &real_exe);
    assert!(
        dirs.iter().all(|d| d.is_dir()),
        "only existing dirs belong in the fallback list; got {dirs:?}"
    );
    assert!(
        dirs.iter().all(|d| d != Path::new("/usr/lib")),
        "absolute rpaths are not relabeled; got {dirs:?}"
    );
}

#[test]
fn test_exec_a_command_plain_without_fallback() {
    assert_eq!(
        exec_a_command(&[], None),
        "builtin exec -a \"$0\" \"$@\"",
        "no fallback dirs must keep the historical wrapper string"
    );
}

#[test]
fn a_library_is_named_after_the_shell_has_started() {
    let library = Path::new("/private/x/lib.dylib");
    assert_eq!(
        exec_a_command(&["/opt/lib".into()], Some(library)),
        "export DYLD_FALLBACK_LIBRARY_PATH='/opt/lib'; \
         export DYLD_INSERT_LIBRARIES='/private/x/lib.dylib'; \
         builtin exec -a \"$0\" \"$@\""
    );
}

/// The process loads its library and cannot write to it, whatever else it may.
#[test]
fn a_library_is_closed_to_writing_after_every_allow() {
    let policy = Policy::default();
    let egress = EgressProfile::ConnectProxy {
        proxy_port: 18099,
        library: Some("/private/x/lib/a.dylib".into()),
    };
    let (profile, grants) = sbpl_profile_with_egress(&policy, "/private/x", egress, &[]).unwrap();
    let open = "(allow file-map-executable (literal \"/private/x/lib/a.dylib\"))";
    let closed = "(deny file-write* (subpath \"/private/x/lib\"))";
    assert!(profile.contains(open), "{profile}");
    let after = profile.split_once(closed).expect("closed").1;
    assert!(!after.contains("file-write"), "{after}");
    assert!(grants.iter().any(|grant| matches!(
        &grant.subject,
        GrantSubject::FsPath { path, access: FsAccess::Execute } if path.ends_with("a.dylib")
    )));
}

#[test]
fn test_exec_a_command_exports_fallback() {
    let dirs = vec![
        PathBuf::from("/opt/hostedtoolcache/node/22.23.3/arm64/lib"),
        PathBuf::from("/Users/o'brien/sdk/lib"),
    ];
    let cmd = exec_a_command(&dirs, None);
    assert!(
        cmd.starts_with("export DYLD_FALLBACK_LIBRARY_PATH='"),
        "fallback dirs must be re-exported inside the wrapper; got {cmd}"
    );
    assert!(
        cmd.contains("/opt/hostedtoolcache/node/22.23.3/arm64/lib"),
        "the real lib dir must appear; got {cmd}"
    );
    assert!(
        cmd.contains("o'\\''brien"),
        "embedded quotes must be shell-escaped; got {cmd}"
    );
    assert!(
        cmd.ends_with("builtin exec -a \"$0\" \"$@\""),
        "the exec-a tail must be preserved; got {cmd}"
    );
}

#[test]
fn test_dyld_fallback_dirs_unreadable_or_unparseable() {
    // A staged file that is not Mach-O (or unreadable) yields no dirs —
    // a monolithic exe needs no fallback, and the parse is best-effort.
    let dir = fresh_dir("dyldfb_plain").canonicalize().unwrap();
    let staged = dir.join("object");
    std::fs::write(&staged, b"not a mach-o").unwrap();
    let real_exe = dir.join("real").join("bin").join("tool");
    write_fake_macho(&real_exe, &[], &[]);
    assert!(staged_exec_dyld_fallback_dirs(&staged, &real_exe).is_empty());
    assert!(staged_exec_dyld_fallback_dirs(&dir.join("missing"), &real_exe).is_empty());
}

// ---------------------------------------------------------------
// generate_sbpl — network policy
// ---------------------------------------------------------------

#[test]
fn test_sbpl_network_deny_all_no_allowed() {
    let policy = default_policy();
    // deny_all_others = true, allowed = []
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(!sbpl.contains("(allow network-outbound)"));
    assert!(!sbpl.contains("(allow network-bind)"));
    assert!(
        !sbpl.contains("com.apple.mDNSResponder"),
        "deny-all egress must not leave an unmediated DNS channel open"
    );
    assert!(
        !sbpl.contains("trustd"),
        "nor have trustd fetch the URLs of a certificate"
    );
}

#[test]
fn a_process_with_limited_destinations_needs_the_setting_for_certificates() {
    let trustd = |policy: &Policy, proxied: bool| {
        let (sbpl, _) = if proxied {
            proxy_sbpl(policy)
        } else {
            sbpl_profile(policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap()
        };
        let services = ["com.apple.trustd\"", "com.apple.trustd.agent\""];
        let found = services.map(|name| sbpl.contains(name));
        assert_eq!(found[0], found[1], "{sbpl}");
        found[0]
    };
    let mut policy = default_policy();
    for (check, open, proxied, reached, told) in [
        // Ports of this machine at most, which can speak HTTPS too.
        (false, false, false, false, Some("verify no server")),
        (false, false, true, false, Some("verify no server")),
        // Every destination, so nothing is got around.
        (false, true, false, true, None),
        (true, true, false, true, None),
        // `allow host="*"` beside a deny.
        (false, true, true, false, Some("verify no server")),
        (true, true, true, true, Some("opens a way around")),
        (true, false, true, true, Some("opens a way around")),
        (true, false, false, true, Some("opens a way around")),
    ] {
        policy.network.system_certificate_check = check;
        policy.network.outbound.deny_all_others = !open;
        let case = format!("check {check}, open {open}, proxied {proxied}");
        assert_eq!(trustd(&policy, proxied), reached, "{case}");
        let limit = certificate_check_limit(&policy, proxied);
        assert_eq!(limit.is_some(), told.is_some(), "{case}: {limit:?}");
        assert!(limit.unwrap_or("").contains(told.unwrap_or("")), "{case}");
    }
}

#[test]
fn test_sbpl_network_deny_all_with_specific_ports() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = true;
    policy.network.outbound.allowed = vec!["localhost:443".to_string(), "*:80".to_string()];
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"));
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:80\"))"));
    // Must NOT have blanket allow
    assert!(!sbpl.contains("(allow network-outbound)\n"));
    assert!(!sbpl.contains("(allow network-bind)"));
}

#[test]
fn test_sbpl_network_allow_all() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow network-outbound)\n"));
    assert!(!sbpl.contains("(allow network-bind)"));
}

#[test]
fn test_sbpl_network_allow_all_with_inbound() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    policy.network.inbound.allow_listen = true;
    let sbpl = generate_sbpl(&policy).unwrap();
    assert!(sbpl.contains("(allow network-outbound)\n"));
    assert!(sbpl.contains("(allow network-bind)"));
}

#[test]
fn test_sbpl_network_rejects_remote_hostname() {
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["api.example.com:443".to_string()];
    assert!(generate_sbpl(&policy).is_err());
}

// ---------------------------------------------------------------
// Integration tests (macOS only)
// ---------------------------------------------------------------

#[cfg(target_os = "macos")]
#[test]
fn test_sandbox_blocks_write_outside_allowed() {
    let policy = default_policy();
    let test_file = std::env::current_dir()
        .unwrap()
        .join("_sandbox_write_deny_test");

    // Clean up from any previous failed run
    let _ = std::fs::remove_file(&test_file);

    let mut child = spawn_sandboxed(
        &policy,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!("echo denied > '{}' 2>/dev/null", test_file.display()),
        ],
    )
    .expect("sandbox-exec should spawn");

    let _ = child.wait();

    let blocked = !test_file.exists();
    let _ = std::fs::remove_file(&test_file);
    assert!(blocked, "sandbox should block writes outside allowed paths");
}

#[cfg(target_os = "macos")]
#[test]
fn test_sandbox_allows_tmp_write() {
    use std::io::Read;

    let policy = default_policy();

    let mut child = spawn_sandboxed(
            &policy,
            "/bin/sh",
            &[
                "-c".to_string(),
                "echo allowed > \"$TMPDIR/mcp_writ_sandbox_allow_test\" && cat \"$TMPDIR/mcp_writ_sandbox_allow_test\"".to_string(),
            ],
        )
        .expect("sandbox-exec should spawn");

    let tmpdir = child._tmpdir.path();
    assert_eq!(
        tmpdir,
        tmpdir.canonicalize().expect("resolve sandbox TMPDIR")
    );

    let mut output = String::new();
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_to_string(&mut output)
        .ok();
    let status = child.wait().expect("sandboxed shell should exit");
    assert!(status.success(), "sandboxed shell failed: {status}");

    assert!(
        output.trim().contains("allowed"),
        "sandbox should allow writes to private TMPDIR, got: {output}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_sandbox_blocks_network_when_denied() {
    use std::net::TcpListener;

    // Bind a local TCP listener so we know the port is reachable
    // outside the sandbox — this proves the sandbox is what blocks
    // the connection, not a missing listener.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind should succeed");
    let port = listener.local_addr().unwrap().port();

    // Default policy: deny_all_others=true, allowed=[]
    // → SBPL will NOT contain (allow network-outbound) for any TCP port
    let policy = default_policy();

    let mut child = spawn_sandboxed(
        &policy,
        "/bin/sh",
        &[
            "-c".to_string(),
            format!("nc -z -w 2 127.0.0.1 {} 2>/dev/null", port),
        ],
    )
    .expect("sandbox-exec should spawn");

    let status = child.wait().expect("should be able to wait");
    drop(listener);

    assert!(
        !status.success(),
        "sandbox should block TCP connection to 127.0.0.1:{port} when deny_all_others=true"
    );
}

// ---------------------------------------------------------------
// sbpl_profile_with_egress — CONNECT-proxy mode (PR-11)
// ---------------------------------------------------------------

fn proxy_sbpl(policy: &Policy) -> (String, Vec<ProcessGrant>) {
    sbpl_profile_with_egress(
        policy,
        "/private/tmp/mcp-writ-proxy-test",
        EgressProfile::ConnectProxy {
            proxy_port: 18099,
            library: None,
        },
        &[],
    )
    .expect("proxy-mode profile should build")
}

#[test]
fn test_proxy_mode_pins_outbound_to_proxy_port() {
    let policy = default_policy();
    let (sbpl, grants) = proxy_sbpl(&policy);
    // The only remote endpoint is the loopback CONNECT proxy.
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:18099\"))"));
    // No unrestricted outbound, no bind, no inbound, no resolver.
    assert!(!sbpl.contains("(allow network-outbound)\n"));
    assert!(!sbpl.contains("network-bind"));
    assert!(!sbpl.contains("network-inbound"));
    assert!(!sbpl.contains("mDNSResponder"));
    assert!(!sbpl.contains("trustd"));
    let proxy_grant = grants
        .iter()
        .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, .. } if *kind == "connect_proxy"))
        .expect("proxy pin must be recorded as a grant");
    assert_eq!(proxy_grant.origin, GrantOrigin::Runtime);
}

#[test]
fn only_a_process_with_limited_destinations_is_planned_with_a_proxy() {
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["api.example.com".to_string()];
    // Before version 4 the destination is refused.
    let planned = |policy: &Policy| {
        let egress = EgressProfile::planned(policy);
        sbpl_profile_with_egress(policy, "/private/tmp/mcp-writ-proxy-test", egress, &[])
    };
    assert!(planned(&policy).is_err());
    policy.version = crate::policy::isolation::ISOLATION_VERSION;
    let (_, grants) = planned(&policy).unwrap();
    let proxy = |grants: &[ProcessGrant]| {
        grants.iter().any(|g| {
            matches!(&g.subject, GrantSubject::Rule { kind: "connect_proxy", name }
                if name == "localhost (port chosen at launch)")
        })
    };
    assert!(proxy(&grants), "{grants:?}");
    policy.network.outbound.egress_rules = vec![crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Host("localhost".to_string()),
        proto: crate::policy::EgressProto::Tcp,
        port: Some(8080),
    }];
    let (sbpl, grants) = planned(&policy).unwrap();
    assert!(!proxy(&grants) && sbpl.contains("localhost:8080"), "{sbpl}");
}

#[test]
fn test_proxy_mode_never_widens_on_open_posture() {
    // deny_all_others=false must NOT relax the pin — the whole
    // point of the route is that the proxy decides egress.
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    let (sbpl, _) = proxy_sbpl(&policy);
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:18099\"))"));
    assert!(!sbpl.contains("(allow network-outbound)\n"));
}

#[test]
fn test_proxy_mode_remote_host_becomes_skipped_not_error() {
    // A remote hostname that the native path refuses to map is
    // not a build failure in proxy mode — the proxy enforces it.
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["api.example.com:443".to_string()];
    let (sbpl, grants) = proxy_sbpl(&policy);
    assert!(sbpl.contains("localhost:18099"));
    assert!(!sbpl.contains("api.example.com"));
    let entry = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { name, .. } if name.as_str() == "api.example.com:443"))
            .expect("remote host rule must be recorded");
    assert_eq!(entry.state, ControlState::Skipped);
    assert!(
        entry
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("CONNECT proxy")),
        "skip reason must name the enforcing mechanism: {entry:?}"
    );
    // The same policy still errors on the native path.
    assert!(sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).is_err());
}

#[test]
fn test_proxy_mode_keeps_localhost_rules_and_marks_cidrs() {
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["localhost:8080".to_string()];
    policy.network.outbound.allowed_cidrs = vec!["203.0.113.0/24".to_string()];
    let (sbpl, grants) = proxy_sbpl(&policy);
    // Both loopback endpoints allowed: the proxy + the declared rule.
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:18099\"))"));
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"));
    let cidr_grant = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, .. } if *kind == "net_destination_cidr"))
            .expect("cidr rule must be recorded");
    assert_eq!(cidr_grant.state, ControlState::Skipped);
    assert!(
        cidr_grant
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("CONNECT proxy"))
    );
}

#[test]
fn test_proxy_mode_only_explicit_loopback_gets_a_direct_rule() {
    // Bare-port and `*`-wildcard entries name a wider destination
    // set than loopback — proxy mode routes them to the CONNECT
    // proxy (Skipped), never to a direct `localhost:port` grant.
    // Grant names are the effective spelling — a bare `"443"` is
    // the wildcard-destination rule `*:443`.
    for (entry, grant_name) in [
        ("443", "*:443"),
        ("*:443", "*:443"),
        (":443", ":443"),
        ("example.com:443", "example.com:443"),
    ] {
        let mut policy = default_policy();
        policy.network.outbound.allowed = vec![entry.to_string()];
        let (sbpl, grants) = proxy_sbpl(&policy);
        assert!(
            !sbpl.contains("localhost:443"),
            "'{entry}' must not emit a direct loopback rule in proxy mode"
        );
        let skipped = grants
                .iter()
                .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "tcp_host" && name == grant_name))
                .unwrap_or_else(|| panic!("'{entry}' must be recorded as skipped"));
        assert_eq!(skipped.state, ControlState::Skipped);
        assert!(
            skipped
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("CONNECT proxy"))
        );
    }
    // Explicit loopback endpoints still map to direct rules.
    for (entry, port) in [
        ("localhost:8080", 8080),
        ("127.0.0.1:80", 80),
        ("[::1]:8080", 8080),
    ] {
        let mut policy = default_policy();
        policy.network.outbound.allowed = vec![entry.to_string()];
        let (sbpl, _) = proxy_sbpl(&policy);
        assert!(
            sbpl.contains(&format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            )),
            "'{entry}' must emit a direct loopback rule in proxy mode"
        );
    }
    // A bare `::1:8080` is the v6 literal `::1:8080`, never
    // `::1` port 8080 — proxy mode routes it to the CONNECT
    // proxy (which judges it as the v6 it is), not to a direct
    // loopback grant on the host's port 8080.
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["::1:8080".to_string()];
    let (sbpl, grants) = proxy_sbpl(&policy);
    assert!(
        !sbpl.contains("localhost:8080"),
        "'::1:8080' must not emit a direct loopback rule in proxy mode: {sbpl}"
    );
    let skipped = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "tcp_host" && name == "::1:8080"))
            .expect("'::1:8080' must be recorded as skipped");
    assert_eq!(skipped.state, ControlState::Skipped);
}

#[test]
fn test_proxy_mode_allow_listen_is_loopback_only() {
    let mut policy = default_policy();
    policy.network.inbound.allow_listen = true;
    let (sbpl, grants) = proxy_sbpl(&policy);
    assert!(sbpl.contains("(allow network-bind (local tcp \"localhost:*\"))"));
    assert!(sbpl.contains("(allow network-inbound (local tcp \"localhost:*\"))"));
    assert!(!sbpl.contains("(allow network-bind)\n"));
    let bind = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "network_bind" && name.contains("loopback-only")))
            .expect("loopback-only bind grant must be recorded");
    assert_eq!(bind.state, ControlState::Planned);
}

#[test]
fn test_native_mode_unchanged_under_egress_split() {
    // The native path keeps its direct loopback rules and remote-host
    // refusal; under deny-all egress it must not retain the resolver
    // loophole the proxy mode already omits.
    let mut policy = default_policy();
    policy.network.outbound.allowed = vec!["localhost:443".to_string()];
    let (sbpl, grants) = sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap();
    assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"));
    assert!(!sbpl.contains("localhost:18099"));
    assert!(!sbpl.contains("mDNSResponder"));
    assert!(!sbpl.contains("trustd"));
    assert!(grants.iter().all(
        |g| !matches!(&g.subject, GrantSubject::Rule { kind, .. } if *kind == "connect_proxy")
    ));
}

// ---------------------------------------------------------------
// Parsed-policy emit — `egress_rules` carries the qualifiers the
// folded `allowed` list cannot (a parsed `localhost:8080` loses
// its port in `allowed`; bare-port/scoped-wildcard rules exist
// only in `egress_rules`).
// ---------------------------------------------------------------

fn parsed_policy(net_rules: &str) -> Policy {
    crate::policy::kdl_loader::parse_kdl_policy(&format!(
        "policy version=1\ndefaults {{\n    network {{\n{net_rules}    }}\n}}\n"
    ))
    .expect("fixture policy parses")
}

#[test]
fn test_parsed_localhost_port_rule_emits_in_both_modes() {
    // A *parsed* `allow host="localhost:8080"` folds its port out
    // of `allowed` — the emit must still produce the documented
    // `(remote tcp "localhost:8080")` rule in both modes.
    let policy = parsed_policy("        allow host=\"localhost:8080\"\n        deny host=\"*\"\n");
    let (sbpl, _) = sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap();
    assert!(
        sbpl.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"),
        "native mode must emit the parsed localhost:port rule: {sbpl}"
    );
    let (sbpl, _) = proxy_sbpl(&policy);
    assert!(
        sbpl.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"),
        "proxy mode must emit the parsed localhost:port rule: {sbpl}"
    );
}

#[test]
fn test_parsed_bare_port_rule_emits_native_and_routes_in_proxy() {
    // `allow host="443"` exists only in `egress_rules` — the
    // native emit must produce `localhost:443`; proxy mode routes
    // it to the CONNECT proxy (not an explicit loopback endpoint).
    let policy = parsed_policy("        allow host=\"443\"\n        deny host=\"*\"\n");
    let (sbpl, _) = sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap();
    assert!(
        sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"),
        "native mode must emit the bare-port rule: {sbpl}"
    );
    let (sbpl, grants) = proxy_sbpl(&policy);
    assert!(
        !sbpl.contains("(remote tcp \"localhost:443\")"),
        "proxy mode must not emit a direct :443 rule: {sbpl}"
    );
    let skipped = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "tcp_host" && name == "*:443"))
            .expect("the bare-port rule must be recorded as skipped");
    assert_eq!(skipped.state, ControlState::Skipped);
}

#[test]
fn test_parsed_ipv6_loopback_rules_emit_and_nonloopback_v6_does_not() {
    // The parser stores `[::1]:8080` and `host="::1" port=8080`
    // as the bare literal `::1` plus a port qualifier — both must
    // emit the declared `localhost:8080` rule in both modes.
    for rule in ["allow host=\"[::1]:8080\"", "allow host=\"::1\" port=8080"] {
        let policy = parsed_policy(&format!("        {rule}\n        deny host=\"*\"\n"));
        for (label, (sbpl, _)) in [
            (
                "native",
                sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap(),
            ),
            ("proxy", proxy_sbpl(&policy)),
        ] {
            assert!(
                sbpl.contains("(allow network-outbound (remote tcp \"localhost:8080\"))"),
                "{label} mode must emit '{rule}' as localhost:8080: {sbpl}"
            );
        }
    }
    // `host="::1:8080"` is the non-loopback v6 literal
    // `::1:8080`, not `::1` port 8080 — proxy mode routes it to
    // the CONNECT proxy (which judges the v6 as written), and the
    // native path refuses it like any remote host.
    let policy = parsed_policy("        allow host=\"::1:8080\"\n        deny host=\"*\"\n");
    assert!(
        sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).is_err(),
        "native mode must refuse a remote v6 literal, not map it to localhost"
    );
    let (sbpl, grants) = proxy_sbpl(&policy);
    assert!(
        !sbpl.contains("localhost:8080"),
        "proxy mode must not grant host loopback for the v6 literal: {sbpl}"
    );
    let skipped = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "tcp_host" && name == "::1:8080"))
            .expect("the v6 rule must be recorded as skipped");
    assert_eq!(skipped.state, ControlState::Skipped);
}

#[test]
fn test_udp_only_localhost_rule_never_widens_to_tcp() {
    // `proto=udp` on a loopback endpoint must not emit `remote
    // tcp` — SBPL cannot carry the qualifier, so the rule stays
    // unemitted rather than granting a TCP reach it never
    // declared. Both modes.
    let policy = parsed_policy(
        "        allow host=\"localhost:5353\" proto=\"udp\"\n        deny host=\"*\"\n",
    );
    for (label, (sbpl, grants)) in [
        (
            "native",
            sbpl_profile(&policy, "/private/tmp/mcp-writ-proxy-test", &[]).unwrap(),
        ),
        ("proxy", proxy_sbpl(&policy)),
    ] {
        assert!(
            !sbpl.contains("localhost:5353"),
            "{label} mode must not widen proto=udp to remote tcp: {sbpl}"
        );
        let skipped = grants
                .iter()
                .find(|g| matches!(&g.subject, GrantSubject::Rule { kind, name } if *kind == "tcp_host" && name == "localhost:5353"))
                .unwrap_or_else(|| panic!("{label} mode must record the udp rule"));
        assert_eq!(skipped.state, ControlState::Skipped);
    }
}
#[test]
fn discovery_profile_remains_owner_readable_with_a_restrictive_umask() {
    use std::os::unix::fs::PermissionsExt;

    const CASE: &str = "MCP_WRIT_TEST_DISCOVERY_UMASK";
    if std::env::var_os(CASE).is_none() {
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", "umask 0777; exec \"$@\"", "sh"])
            .arg(crate::testutil::current_test_exe())
            .args(["--exact", "warden::macos_sandbox::tests::discovery_profile_remains_owner_readable_with_a_restrictive_umask", "--nocapture"])
            .env(CASE, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let temp = create_private_tmpdir().unwrap();
    let profile = "(version 1)\n(deny default)\n";
    let (flag, path) = temp.profile_argument(profile.into(), true).unwrap();
    assert_eq!(flag, "-f");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), profile);
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn discovery_lists_only_scanned_directories_and_transports_large_profiles_by_file() {
    use std::os::unix::fs::PermissionsExt;

    let temp = create_private_tmpdir().unwrap();
    let render_tmpdir = "/private/tmp/mcp-writ-profile-fixture";
    // Exact-file enforcement re-validates the scan's object-type proof at
    // profile build, so the fixture tree must exist for real. The canonical
    // base must stay short: 1,500 literal rules repeat it, and a long
    // per-user tempdir spelling would push the profile past the 640 KiB
    // seatbelt ceiling this test deliberately approaches.
    let fixture_temp = tempfile::Builder::new()
        .prefix("mwtp-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let fixture_base = fixture_temp.path();
    let root = fixture_base.join("m".repeat(180));
    std::fs::create_dir(&root).unwrap();
    let mut discovery = super::super::DiscoveryGrants::default();
    discovery.directories.insert(root.clone());
    // The file count keeps the generated profile inside the seatbelt
    // compiler ceiling the builder now enforces — anything past it is
    // not a transportable profile at all but a guaranteed hang.
    let mut policy = crate::policy::Policy::default();
    for i in 0..1_500 {
        let file = root.join(format!("module_{i:04}.py"));
        std::fs::write(&file, b"# fixture").unwrap();
        policy.fs.read_only.push(file.to_str().unwrap().to_owned());
        discovery.files.insert(file);
    }
    let maps = [root.clone(), root.parent().unwrap().to_owned()];
    let (old, _) =
        sbpl_profile_with_egress(&policy, render_tmpdir, EgressProfile::Native, &maps).unwrap();
    let (profile, _) = sbpl_profile_for_spawn(
        &policy,
        render_tmpdir,
        EgressProfile::Native,
        &maps,
        &[],
        Some(&discovery),
    )
    .unwrap();
    assert!(profile.contains(&format!(
        "(allow file-read* (require-all (literal \"{}\") (vnode-type DIRECTORY)))",
        root.display()
    )));
    assert!(profile.contains(&format!("(allow file-read* file-map-executable (require-all (literal \"{}/module_0000.py\") (vnode-type REGULAR-FILE)))", root.display())));
    assert!(!profile.contains(&format!(
        "(allow file-read* file-map-executable (subpath \"{}\"))",
        root.display()
    )));
    assert!(profile.contains(&format!(
        "(require-all (subpath \"{}\") (require-not (subpath \"{}\")))",
        root.parent().unwrap().display(),
        root.display()
    )));

    let argv_bytes = |flag: &str, arg: &std::ffi::OsStr| {
        let mut cmd = tokio::process::Command::new("/usr/bin/sandbox-exec");
        cmd.arg(flag).arg(arg).arg("--");
        apply_exec_a_wrapper(
            &mut cmd,
            Some(Path::new("/usr/bin/python3")),
            "python3",
            &[root.join("module_0000.py").to_str().unwrap().to_owned()],
            &SpawnOptions::default(),
        );
        let cmd = cmd.as_std();
        std::iter::once(cmd.get_program())
            .chain(cmd.get_args())
            .map(|arg| arg.as_encoded_bytes().len() + 1)
            .sum::<usize>()
    };
    let (inline_flag, inline) = temp.profile_argument(old, false).unwrap();
    let old_bytes = argv_bytes(inline_flag, &inline);
    let (file_flag, file) = temp.profile_argument(profile.clone(), true).unwrap();
    let new_bytes = argv_bytes(file_flag, &file);
    assert_eq!((inline_flag, file_flag), ("-p", "-f"));
    // Inline transport puts the entire profile text on the command
    // line — a quarter of a megabyte here — while the staged file keeps
    // the whole argv in the low single-digit KB no matter how large the
    // profile grows.
    assert!(old_bytes > 256 * 1024);
    assert!(new_bytes < 4096);
    eprintln!(
        "1500 files, complete argv including NUL: old={old_bytes}, staged={new_bytes}, staged profile={} bytes",
        profile.len()
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), profile);
    drop(temp);
    assert!(!Path::new(&file).exists());
}

#[cfg(target_os = "macos")] // the names of a Mac file system
#[test]
fn only_the_developer_tool_stubs_count_as_shims() {
    assert!(is_apple_developer_shim(Path::new("/usr/bin/git")));
    assert!(!is_apple_developer_shim(Path::new("/usr/bin/env")));
    assert!(!is_apple_developer_shim(Path::new("/bin/sh")));
}

#[test]
fn a_program_that_links_only_system_libraries_needs_none_granted() {
    assert_eq!(
        linked_libraries(Path::new("/bin/ls")),
        Vec::<PathBuf>::new()
    );
}

/// Asks the real sandbox: a configuration file may be read and may be seen to
/// be missing, but a directory in its place may not be listed.
#[cfg(target_os = "macos")]
#[test]
fn a_launch_link_rule_never_covers_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().canonicalize().unwrap().join("gitconfig");
    let escaped = escape_sbpl_path(config.to_str().unwrap()).unwrap();
    let profile = format!(
        "(version 1)\n(allow default)\n(deny file-read* (literal \"{escaped}\"))\n{}",
        sbpl_launch_link_rule(&escaped)
    );
    let run = |program: &str| {
        let output = std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, program])
            .arg(&config)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), stderr)
    };

    let (read, stderr) = run("/bin/cat");
    assert!(!read && stderr.contains("No such file"), "{stderr}");
    std::fs::write(&config, b"[core]\n").unwrap();
    let (read, stderr) = run("/bin/cat");
    assert!(read, "{stderr}");
    std::fs::remove_file(&config).unwrap();
    std::fs::create_dir(&config).unwrap();
    let (listed, stderr) = run("/bin/ls");
    assert!(
        !listed && stderr.contains("Operation not permitted"),
        "{stderr}"
    );
}

#[test]
fn only_a_trailing_recursive_wildcard_names_a_subtree() {
    for (pattern, path) in [
        ("/a/b", "/a/b"),
        ("/a/b/**", "/a/b"),
        ("/a/b/**/**", "/a/b"),
        ("/a/b*/**", "/a/b*"),
        ("/a/b/*", "/a/b/*"),
        ("/a/*/b/**", "/a/*/b/**"),
        ("/a/**/b", "/a/**/b"),
        ("/**", "/**"),
    ] {
        assert_eq!(grant_subtree(pattern.into()), path, "{pattern}");
    }
}

/// Asks the real sandbox what `allow "dir/**"` opens: the tree, in its mode,
/// and nothing beside it.
#[cfg(target_os = "macos")]
#[test]
fn a_recursive_grant_opens_its_tree_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let file = |name: &str| {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"text").unwrap();
        path
    };
    let read = file("read/deep/file");
    let write = file("write/deep/file");
    let beside = file("read-not/file");
    let child = file("children/file");
    let inner = file("inner/x/data/file");
    let mut policy = default_policy();
    policy.fs.read_only = vec![
        format!("{}/read/**", root.display()),
        format!("{}/children/*", root.display()),
        format!("{}/inner/*/data/**", root.display()),
    ];
    policy.fs.read_write = vec![format!("{}/write/**", root.display())];
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    let profile = generate_sbpl(&policy).unwrap();
    let run = |script: &str, path: &Path| {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/sh", "-c", script, "sh"])
            .arg(path)
            .current_dir("/")
            .output()
            .unwrap()
            .status
            .success()
    };
    let (reads, writes) = (
        "read -r _ < \"$1\"; [ $? -le 1 ] && : < \"$1\"",
        ": >> \"$1\"",
    );

    assert!(run(reads, &read), "a file below a read grant");
    assert!(!run(writes, &read), "a read grant must not allow writing");
    assert!(run(reads, &write), "a file below a write grant");
    assert!(run(writes, &write), "a write grant must allow writing");
    assert!(!run(reads, &beside), "a name that only starts the same");
    assert!(!run(reads, &child), "a single star is no recursive grant");
    assert!(!run(reads, &inner), "an inner wildcard is not expanded");
}

/// A writable tree inside a code directory stays unable to supply code when
/// both are spelled as patterns, and a deny still refuses its parent.
#[test]
fn a_recursive_grant_keeps_the_code_and_deny_checks() {
    let mut policy = default_policy();
    policy.fs.executable = vec!["/opt/code/**".into()];
    policy.fs.read_write = vec!["/opt/code/out/**".into()];
    let sbpl = generate_sbpl(&policy).unwrap();
    let allow = sbpl.find(&sbpl_exec_read_rule("/opt/code", &[])).unwrap();
    let carve = sbpl
        .find(&sbpl_deny_exec_map_rule("/opt/code/out"))
        .unwrap();
    assert!(allow < carve, "the last matching rule wins:\n{sbpl}");

    policy.fs.executable = vec!["/opt/code/out/bin/**".into()];
    assert!(
        generate_sbpl(&policy).is_err(),
        "code below a writable tree"
    );

    policy.fs.executable.clear();
    policy.fs.denied_paths = vec!["/opt/code/out/*/.ssh/**".into()];
    assert!(generate_sbpl(&policy).is_err(), "a deny below the grant");
    policy.fs.denied_paths = vec!["/opt/**".into()];
    assert!(generate_sbpl(&policy).is_err(), "a deny above the grant");
}

#[test]
fn links_are_followed_outside_closed_paths_only() {
    let paths = |names: &[&str]| names.iter().map(PathBuf::from).collect::<Vec<_>>();
    let scanned = paths(&["/a", "/a/b", "/a-b", "/shut/in", "/shut"]);
    let closed = [Path::new("/a/b/no"), Path::new("/shut")];
    assert_eq!(
        scanned_link_trees(scanned.iter(), &closed),
        [
            (Path::new("/a"), vec![Path::new("/a/b/no")]),
            (Path::new("/a-b"), vec![]),
        ]
    );
    assert_eq!(
        sbpl_scanned_links_rule("/a", &["/a/b/no".into()]),
        "(allow file-read* (require-all (subpath \"/a\") (vnode-type SYMLINK) \
         (require-not (subpath \"/a/b/no\"))))\n"
    );
}
