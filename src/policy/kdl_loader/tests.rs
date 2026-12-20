use super::*;
use crate::policy::{InputResponsesMode, TransportType};

#[test]
fn test_minimal_kdl_policy() {
    let kdl = r#"
        policy version=1
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.version, 1);
    assert!(policy.tools.is_empty());
    assert!(matches!(policy.transport.type_, TransportType::Stdio));
}

#[test]
fn test_missing_policy_node() {
    let kdl = "// empty document\n";
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("missing 'policy' node"));
}

#[test]
fn test_missing_version() {
    let kdl = r#"policy"#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("version"));
}

#[test]
fn test_invalid_kdl_syntax() {
    let kdl = "{{invalid";
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(matches!(err, PolicyError::KdlParse(_)));
}

#[test]
fn test_duplicate_deputy_on_tool_rejected() {
    let kdl = r#"
        policy version=2
        confused_deputy_protection #true
        server "svc" {
            tool "read_file" {
                deputy role="none"
                deputy role="none"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("duplicate 'deputy'"), "got: {err}");
}

#[test]
fn test_duplicate_environment_in_defaults_rejected() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
            }
            environment {
                allow "PATH"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("duplicate 'environment'"),
        "got: {err}"
    );
}

/// Same-named policy sub-blocks are unique per layer: a second block
/// must fail the load, not silently drop its rules.
#[test]
fn test_duplicate_sub_blocks_in_defaults_rejected() {
    for block in ["filesystem", "syscalls", "network"] {
        let kdl = format!("policy version=1\ndefaults {{\n    {block} {{}}\n    {block} {{}}\n}}");
        let err = parse_kdl_policy(&kdl).unwrap_err();
        assert!(
            err.to_string().contains(&format!("duplicate '{block}'")),
            "{block}: got {err}"
        );
    }
}

#[test]
fn test_duplicate_sub_blocks_in_profile_rejected() {
    let kdl = r#"
        policy version=1
        profile "p" {
            filesystem {
            }
            filesystem {
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("duplicate 'filesystem'"),
        "got: {err}"
    );
}

#[test]
fn test_duplicate_server_defaults_rejected() {
    let kdl = r#"
        policy version=1
        server "svc" {
            server-defaults {
            }
            server-defaults {
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("duplicate 'server-defaults'"),
        "got: {err}"
    );
}

#[test]
fn test_duplicate_sub_blocks_in_tool_rejected() {
    for block in [
        "filesystem",
        "syscalls",
        "network",
        "process",
        "environment",
    ] {
        let kdl = format!(
            "policy version=1\nserver \"svc\" {{\n    tool \"read_file\" {{\n        {block} {{}}\n        {block} {{}}\n    }}\n}}"
        );
        let err = parse_kdl_policy(&kdl).unwrap_err();
        assert!(
            err.to_string().contains(&format!("duplicate '{block}'")),
            "{block}: got {err}"
        );
    }
}

#[test]
fn test_duplicate_profile_children_in_tool_rejected() {
    for name in ["profile", "profiles"] {
        let kdl = format!(
            "policy version=1\nserver \"svc\" {{\n    tool \"read_file\" {{\n        {name} \"a\"\n        {name} \"b\"\n    }}\n}}"
        );
        let err = parse_kdl_policy(&kdl).unwrap_err();
        assert!(
            err.to_string().contains(&format!("duplicate '{name}'")),
            "{name}: got {err}"
        );
    }
}

#[test]
fn test_duplicate_process_deny_all_rejected() {
    let kdl = r#"
        policy version=1
        server "svc" {
            tool "read_file" {
                process {
                    deny-all #false
                    deny-all #true
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("duplicate 'deny-all'"),
        "got: {err}"
    );
}

#[test]
fn test_process_allow_and_deny_all_children_rejected() {
    let kdl = r#"
        policy version=1
        server "svc" {
            tool "read_file" {
                process {
                    allow "echo"
                    deny-all #true
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot combine 'allow' and 'deny-all'"),
        "got: {err}"
    );
}

#[test]
fn test_process_deny_all_property_with_children_rejected() {
    for decl in ["allow \"echo\"", "deny-all #true"] {
        let kdl = format!(
            "policy version=1\nserver \"svc\" {{\n    tool \"read_file\" {{\n        process deny-all=#false {{\n            {decl}\n        }}\n    }}\n}}"
        );
        let err = parse_kdl_policy(&kdl).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot combine a 'deny-all' property"),
            "{decl}: got {err}"
        );
    }
}

#[test]
fn test_duplicate_inbound_in_network_rejected() {
    let kdl = r#"
        policy version=1
        defaults {
            network {
                inbound allow=#true
                inbound allow=#false
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("duplicate 'inbound'"),
        "got: {err}"
    );
}

#[test]
fn test_defaults_section() {
    let kdl = r#"
        policy version=1

        defaults {
            filesystem {
                allow "/usr/lib/**" mode="read"
                allow "/workspace/**" mode="write"
            }
            syscalls {
                allow "read" "write" "openat" "close"
            }
            network {
                allow host="api.example.com"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.fs.read_only, vec!["/usr/lib/**"]);
    assert_eq!(policy.fs.read_write, vec!["/workspace/**"]);
    assert_eq!(
        policy.syscalls.allowed,
        vec!["read", "write", "openat", "close"]
    );
    assert_eq!(policy.network.outbound.allowed, vec!["api.example.com"]);
    assert!(policy.network.outbound.deny_all_others);
}

#[test]
fn test_defaults_filesystem_exec_mode() {
    let kdl = r#"
        policy version=1

        defaults {
            filesystem {
                allow "/opt/homebrew/**" mode="exec"
                allow "/workspace/**" mode="write"
            }
        }
        server "s" {}
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.fs.executable, vec!["/opt/homebrew/**"]);
    assert_eq!(policy.fs.read_write, vec!["/workspace/**"]);
    assert!(policy.fs.read_only.is_empty());
    // An exec allow is still an allow — it marks the fs layer specified.
    assert!(policy.fs.allow_specified);
}

#[test]
fn test_defaults_filesystem_exec_mode_roundtrip() {
    let kdl = r#"
        policy version=1

        defaults {
            filesystem {
                allow "/opt/homebrew/**" mode="exec"
                allow "/srv/data/**" mode="read"
            }
        }
        server "s" {}
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let emitted = policy.to_kdl();
    assert!(
        emitted.contains("allow \"/opt/homebrew/**\" mode=\"exec\""),
        "got: {emitted}"
    );
    let reparsed = parse_kdl_policy(&emitted).expect("to_kdl output re-parses");
    assert_eq!(reparsed.fs.executable, vec!["/opt/homebrew/**"]);
    assert_eq!(reparsed.fs.read_only, vec!["/srv/data/**"]);
}

#[test]
fn test_tool_filesystem_rejects_exec_mode() {
    // `mode="exec"` is a launch-surface grant — which directories dyld
    // may map code from — so it lives on `defaults.filesystem` only.
    // A per-tool filesystem scopes paths inside MCP calls; it has no
    // exec-map meaning and must refuse the spelling rather than
    // silently downgrade it to read.
    let err = parse_kdl_policy(
        r#"policy version=1
        server "s" {
            tool "t" {
                filesystem {
                    allow "/opt/homebrew/**" mode="exec"
                }
            }
        }"#,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("invalid mode 'exec'"),
        "got: {err}"
    );
}

#[test]
fn test_defaults_filesystem_exec_empty_path_rejected() {
    let policy = parse_kdl_policy(
        r#"policy version=1
        defaults {
            filesystem {
                allow "" mode="exec"
            }
        }
        server "s" {}"#,
    )
    .unwrap();
    let err = super::super::validator::validate_policy(&policy).unwrap_err();
    assert!(err.to_string().contains("fs.executable"), "got: {err}");
}

#[test]
fn test_defaults_filesystem_exec_denied_subpath_rejected() {
    // A deny carved out beneath an exec allow is inexpressible in the
    // additive sandbox models and fails at load — exactly like the
    // read/write variants. (The reverse direction — allow under deny —
    // is caught later at SBPL/Landlock emission, which re-checks
    // canonical forms against denied paths.)
    let policy = parse_kdl_policy(
        r#"policy version=1
        defaults {
            filesystem {
                allow "/opt/**" mode="exec"
                deny "/opt/homebrew/**"
            }
        }
        server "s" {}"#,
    )
    .unwrap();
    let err = super::super::validator::validate_policy(&policy).unwrap_err();
    assert!(err.to_string().contains("denied under"), "got: {err}");
}

#[test]
fn test_defaults_filesystem_exec_writable_overlap_rejected() {
    // A path that is both writable and executable lets the workload
    // drop a binary and run it — the channel the mode split exists to
    // prevent. Overlap in either direction must fail at load.
    for (exec, write) in [
        ("/opt/tools/**", "/opt/**"),
        ("/opt/**", "/opt/tools/**"),
        ("/opt/tools/**", "/opt/tools/**"),
    ] {
        let policy = parse_kdl_policy(&format!(
            r#"policy version=1
            defaults {{
                filesystem {{
                    allow "{exec}" mode="exec"
                    allow "{write}" mode="write"
                }}
            }}
            server "s" {{}}"#
        ))
        .unwrap();
        let err = super::super::validator::validate_policy(&policy).unwrap_err();
        assert!(
            err.to_string().contains("drop-and-run"),
            "exec={exec} write={write} got: {err}"
        );
    }
}

#[test]
fn test_tool_filesystem_write_overlapping_global_exec_rejected() {
    // Tool fs grants merge into the process-wide ruleset, so a tool's
    // write path overlapping a global exec path is the same channel.
    let policy = parse_kdl_policy(
        r#"policy version=1
        defaults {
            filesystem {
                allow "/opt/tools/**" mode="exec"
            }
        }
        server "s" {
            tool "t" {
                filesystem {
                    allow "/opt/**" mode="write"
                }
            }
        }"#,
    )
    .unwrap();
    let err = super::super::validator::validate_policy(&policy).unwrap_err();
    assert!(err.to_string().contains("drop-and-run"), "got: {err}");
}

#[test]
fn test_defaults_network_specific_denied_hosts() {
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow host="api.example.com"
                deny host="malicious.com"
                deny host="evil.org"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.network.outbound.allowed, vec!["api.example.com"]);
    assert_eq!(
        policy.network.outbound.denied_hosts,
        vec!["malicious.com", "evil.org"]
    );
    // Secure by default: deny_all_others is true even without explicit `deny host="*"`
    assert!(policy.network.outbound.deny_all_others);
}

#[test]
fn test_defaults_network_port_qualified_allow_is_recorded() {
    // A port qualifier folds into the stored host identity (the
    // auditor matches on host), but it is recorded verbatim so a
    // mechanism emitting real destination rules (PSEC) can refuse
    // the qualifier rather than widen the entry to every port.
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow host="10.0.0.1:443"
                allow host="[::1]:8080"
                allow host="https://example.com:8443/x"
                allow host="plain.example.com"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.allowed,
        vec!["10.0.0.1", "::1", "example.com", "plain.example.com"]
    );
    assert_eq!(
        policy.network.outbound.allowed_port_qualified,
        vec!["10.0.0.1:443", "[::1]:8080", "https://example.com:8443/x"]
    );
}

// ── CIDR rules (`allow cidr=` / `deny cidr=`) — the IP layer ────────

#[test]
fn test_defaults_network_cidr_rules() {
    // `cidr` entries normalize to a canonical `addr/prefix` (host bits
    // masked, IPv6 compressed) and deduplicate — stored separately
    // from the name-layer `host` rules.
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow host="api.example.com"
                allow cidr="10.0.0.9/24"
                allow cidr="10.0.0.0/24"
                allow cidr="2001:DB8::0/32"
                deny cidr="192.0.2.0/24"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.network.outbound.allowed, vec!["api.example.com"]);
    assert_eq!(
        policy.network.outbound.allowed_cidrs,
        vec!["10.0.0.0/24", "2001:db8::/32"]
    );
    assert_eq!(policy.network.outbound.denied_cidrs, vec!["192.0.2.0/24"]);
    assert!(policy.network.outbound.deny_all_others);
}

#[test]
fn test_network_cidr_rejects_invalid() {
    for rule in [
        r#"allow cidr="10.0.0.0/33""#,             // prefix past the v4 ceiling
        r#"allow cidr="[::1]/129""#,               // prefix past the v6 ceiling
        r#"allow cidr="10.0.0.0/x""#,              // non-numeric prefix
        r#"allow cidr="not-an-ip/8""#,             // non-IP address part
        r#"allow cidr="10.0.0.0""#,                // bare literal: belongs in host=
        r#"deny cidr="10.0.0.0/8:443""#,           // a deny cannot carry a port
        r#"allow cidr="10.0.0.0/8:port""#,         // invalid port spelling
        r#"allow host="a.com" cidr="10.0.0.0/8""#, // host and cidr are exclusive
        r#"allow cidr="10.0.0.0/8" extra=1"#,      // unknown property
        r#"allow "10.0.0.0/8""#,                   // positional arguments rejected
        r#"deny "10.0.0.0/8""#,
    ] {
        let kdl = format!(
            "policy version=1\n\n    defaults {{\n        network {{\n            {rule}\n        }}\n    }}\n"
        );
        let err = parse_kdl_policy(&kdl);
        assert!(err.is_err(), "rule '{rule}' should be rejected");
    }
}

#[test]
fn test_network_cidr_port_qualified_allow_is_recorded() {
    // Same contract as `host:port` — the folded rule stands in
    // `allowed_cidrs` while the source spelling is retained so a
    // mechanism that cannot express the port (PSEC) refuses rather
    // than widening to every port.
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow cidr="10.0.0.0/8:443"
                allow cidr="[2001:db8::/32]:53"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.allowed_cidrs,
        vec!["10.0.0.0/8", "2001:db8::/32"]
    );
    assert_eq!(
        policy.network.outbound.allowed_cidrs_port_qualified,
        vec!["10.0.0.0/8:443", "[2001:db8::/32]:53"]
    );
}

#[test]
fn test_network_deny_cidr_prunes_covered_allow() {
    // Deny precedence at the IP layer: a deny range that covers an
    // allowed range removes it; a partially overlapping deny keeps the
    // allow (the per-destination check decides at evaluation time).
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow cidr="10.0.0.0/16"
                allow cidr="192.168.0.0/16"
                deny cidr="10.0.0.0/8"
                deny cidr="192.168.0.10/32"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.allowed_cidrs,
        vec!["192.168.0.0/16"]
    );
    assert_eq!(
        policy.network.outbound.denied_cidrs,
        vec!["10.0.0.0/8", "192.168.0.10/32"]
    );
}

#[test]
fn test_deny_host_ip_literal_prunes_allow_cidr() {
    // `denied_hosts` evaluates at both layers: an IP literal deny is a
    // `/32` IP-layer rule that covers an identical `allow cidr`.
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow cidr="192.0.2.7/32"
                allow cidr="198.51.100.0/24"
                deny host="192.0.2.7"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.allowed_cidrs,
        vec!["198.51.100.0/24"]
    );
    assert_eq!(
        policy.network.outbound.ip_layer_denies(),
        vec!["192.0.2.7/32"]
    );
}

#[test]
fn test_ip_literal_allow_host_is_ip_layer_rule() {
    // An `allow host=` on an IP literal needs no resolution — it
    // stands as a static IP-layer `/32` (or `/128`) rule too, while
    // the name-layer entry stays in `allowed`.
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow host="api.example.com"
                allow host="192.0.2.10"
                allow host="[2001:db8::1]"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let out = &policy.network.outbound;
    assert_eq!(
        out.allowed,
        vec!["api.example.com", "192.0.2.10", "2001:db8::1"]
    );
    assert_eq!(
        out.ip_layer_allows(),
        vec!["192.0.2.10/32", "2001:db8::1/128"]
    );
}

#[test]
fn test_tool_network_cidr_rules() {
    let kdl = r#"
        policy version=1

        server "mcp-net" {
            tool "fetch" {
                network {
                    allow host="api.example.com"
                    allow cidr="10.1.0.0/16"
                    deny host="*.evil.com"
                    deny cidr="10.1.5.0/24"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let net = policy.tools[0].network.as_ref().unwrap();
    assert_eq!(net.allowed_hosts, vec!["api.example.com"]);
    assert_eq!(net.allowed_cidrs, vec!["10.1.0.0/16"]);
    assert_eq!(net.denied_hosts, vec!["*.evil.com"]);
    assert_eq!(net.denied_cidrs, vec!["10.1.5.0/24"]);
    assert!(net.allow_specified);
}

#[test]
fn test_tool_network_allow_none_rejects_attached_entries() {
    // `allow none=#true` is the whole declaration — a `host=`/`cidr=`
    // or a positional argument riding on it would be silently dropped,
    // so the load refuses it instead.
    for rule in [
        r#"allow none=#true host="a.com""#,
        r#"allow none=#true cidr="10.0.0.0/8""#,
        r#"allow none=#true "10.0.0.0/8""#,
        r#"allow none=#true { allow host="a.com" }"#,
        r#"allow none=#true {}"#,
    ] {
        let kdl = format!(
            "policy version=1\n\n    server \"s\" {{\n        tool \"t\" {{\n            network {{\n                {rule}\n            }}\n        }}\n    }}\n"
        );
        assert!(
            parse_kdl_policy(&kdl).is_err(),
            "rule '{rule}' should be rejected"
        );
    }
    // The bare marker stays the explicit empty allow-list.
    let kdl = "policy version=1\n\n    server \"s\" {\n        tool \"t\" {\n            network {\n                allow none=#true\n            }\n        }\n    }\n";
    let policy = parse_kdl_policy(kdl).unwrap();
    let net = policy.tools[0].network.as_ref().unwrap();
    assert!(net.allow_specified);
    assert!(net.allowed_hosts.is_empty());
    assert!(net.allowed_cidrs.is_empty());
}

#[test]
fn test_tool_fs_allow_none_rejects_attached_entries() {
    for rule in [
        r#"allow none=#true "/data/**""#,
        r#"allow none=#true mode="write""#,
        r#"allow none=#true { allow "/data/**" }"#,
        r#"allow none=#true {}"#,
    ] {
        let kdl = format!(
            "policy version=1\n\n    server \"s\" {{\n        tool \"t\" {{\n            filesystem {{\n                {rule}\n            }}\n        }}\n    }}\n"
        );
        assert!(
            parse_kdl_policy(&kdl).is_err(),
            "rule '{rule}' should be rejected"
        );
    }
}

#[test]
fn test_network_cidr_to_kdl_roundtrip() {
    let kdl = r#"
        policy version=1

        defaults {
            network {
                allow host="api.example.com"
                allow cidr="10.0.0.0/8"
                deny host="leaked.example.com"
                deny cidr="169.254.0.0/16"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let emitted = policy.to_kdl();
    assert!(
        emitted.contains("allow cidr=\"10.0.0.0/8\""),
        "got: {emitted}"
    );
    assert!(
        emitted.contains("deny cidr=\"169.254.0.0/16\""),
        "got: {emitted}"
    );
    let reparsed = parse_kdl_policy(&emitted).expect("to_kdl output re-parses");
    assert_eq!(policy.network, reparsed.network);
}

#[test]
fn test_network_nat64_to_kdl_roundtrip() {
    let kdl = r#"
        policy version=3

        defaults {
            network {
                nat64 "64:ff9c::1/96" "2001:db8:1234:5678::/64"
                allow host="api.example.com"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.nat64_prefixes,
        vec![
            "64:ff9c::/96".to_string(),
            "2001:db8:1234:5678::/64".to_string()
        ]
    );
    let emitted = policy.to_kdl();
    assert!(emitted.contains("nat64 \"64:ff9c::/96\""), "got: {emitted}");
    assert!(
        emitted.contains("nat64 \"2001:db8:1234:5678::/64\""),
        "got: {emitted}"
    );
    let reparsed = parse_kdl_policy(&emitted).expect("to_kdl output re-parses");
    assert_eq!(policy.network, reparsed.network);
}

#[test]
fn test_network_nat64_version_and_shape_validation() {
    // NAT64 trust is a v3 declaration.
    let v2 = r#"
        policy version=2
        defaults {
            network {
                nat64 "64:ff9c::/96"
            }
        }
    "#;
    let err = parse_kdl_policy(v2).unwrap_err().to_string();
    assert!(err.contains("requires 'policy version=3'"), "got: {err}");

    for (rule, expected) in [
        (
            r#"nat64 "64:ff9c::/95""#, // not an RFC 6052 length
            "RFC 6052 embedding requires",
        ),
        (
            r#"nat64 "64:ff9c::/96" extra=1"#, // no properties
            "unexpected property 'extra' on 'nat64' node",
        ),
        (
            r#"nat64 "64:ff9b::/64""#, // overlaps WKP embedding
            "overlaps the well-known 64:ff9b::/96 embedding",
        ),
        (
            r#"nat64 "2001:db8:0:0:100::/96""#, // nonzero u octet
            "nonzero bits 64-71",
        ),
    ] {
        let kdl = format!(
            "policy version=3\n\ndefaults {{\n    network {{\n        {rule}\n    }}\n}}\n"
        );
        let err = parse_kdl_policy(&kdl).unwrap_err().to_string();
        assert!(
            err.contains(expected),
            "rule '{rule}' should be rejected with '{expected}', got: {err}"
        );
    }
}

#[test]
fn test_network_nat64_literal_deny_projection_includes_embedded_endpoint() {
    let kdl = r#"
        policy version=3
        defaults {
            network {
                nat64 "64:ff9c::/96"
                deny host="64:ff9c::c000:207"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(
        policy.network.outbound.ip_layer_denies(),
        vec!["64:ff9c::c000:207/128", "192.0.2.7/32"]
    );
}

#[test]
fn test_network_nat64_empty_declaration_shape() {
    // The empty form is valid because inheritance needs an explicit
    // "no trusted translation prefixes" replacement. In a standalone
    // document it is the same empty set as an omitted declaration.
    let policy = parse_kdl_policy(
        r#"
        policy version=3
        defaults {
            network {
                nat64
            }
        }
    "#,
    )
    .unwrap();
    assert!(policy.network.outbound.nat64_prefixes.is_empty());

    for body in [
        "nat64\n        nat64",
        "nat64\n        nat64 \"64:ff9c::/96\"",
        "nat64 \"64:ff9c::/96\"\n        nat64",
    ] {
        let kdl = format!(
            "policy version=3\n\ndefaults {{\n    network {{\n        {body}\n    }}\n}}\n"
        );
        let err = parse_kdl_policy(&kdl).unwrap_err().to_string();
        assert!(
            err.contains("must be the only 'nat64' node"),
            "body '{body}' should be rejected, got: {err}"
        );
    }
}

#[test]
fn test_server_with_tools() {
    let kdl = r#"
        policy version=1

        server "mcp-filesystem" {
            tool "read_file" {
                filesystem {
                    allow "/workspace/**"
                    deny "/home/*/.ssh/**"
                }
            }
            tool "write_file" {
                filesystem {
                    allow "/workspace/output/**"
                }
            }
            tool "exec_shell" deny=#true
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 3);

    assert_eq!(policy.tools[0].name, "read_file");
    assert!(policy.tools[0].allowed);
    let fs = policy.tools[0].fs.as_ref().unwrap();
    assert_eq!(fs.allowed_paths, vec!["/workspace/**"]);
    assert_eq!(fs.denied_paths, vec!["/home/*/.ssh/**"]);

    assert_eq!(policy.tools[1].name, "write_file");
    assert!(policy.tools[1].allowed);

    assert_eq!(policy.tools[2].name, "exec_shell");
    assert!(!policy.tools[2].allowed);
}

#[test]
fn test_multiple_servers() {
    let kdl = r#"
        policy version=1

        server "mcp-filesystem" {
            tool "read_file" {
                filesystem {
                    allow "/workspace/**"
                }
            }
        }

        server "mcp-github" {
            tool "search_repositories"
            tool "create_issue"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 3);
    assert_eq!(policy.tools[0].name, "read_file");
    assert_eq!(policy.tools[1].name, "search_repositories");
    assert_eq!(policy.tools[2].name, "create_issue");
}

#[test]
fn test_version_out_of_range() {
    let kdl = "policy version=-1\n";
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("out of range"));
}

#[test]
fn test_tool_without_children_is_allowed() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "simple_tool"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    assert!(policy.tools[0].allowed);
    assert!(policy.tools[0].fs.is_none());
}

#[test]
fn test_no_defaults_gives_empty() {
    let kdl = "policy version=1\n";
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.fs.read_only.is_empty());
    assert!(policy.fs.read_write.is_empty());
    assert!(policy.syscalls.allowed.is_empty());
    assert!(policy.network.outbound.allowed.is_empty());
    assert!(policy.network.outbound.denied_hosts.is_empty());
}

#[test]
fn test_confused_deputy_protection() {
    let kdl = r#"
        policy version=1
        confused_deputy_protection #true
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.confused_deputy_protection);
}

#[test]
fn test_trajectory_omitted_defaults_off() {
    let kdl = r#"
        policy version=1
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(!policy.trajectory);
    assert!(policy.trajectory_rules.is_empty());
}

#[test]
fn test_trajectory_true_parses_after_rules() {
    let kdl = r#"
        policy version=1
        trajectory #true {
            after side_effect="read_only" deny-next="network"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.trajectory);
    assert_eq!(policy.trajectory_rules.len(), 1);
    assert_eq!(
        policy.trajectory_rules[0].after_side_effect,
        crate::policy::SideEffect::ReadOnly
    );
    assert_eq!(
        policy.trajectory_rules[0].deny_next,
        crate::policy::SideEffect::Network
    );
}

#[test]
fn test_trajectory_property_order_does_not_change_parsed_rules() {
    let a = r#"
        policy version=1
        trajectory #true {
            after side_effect="read_only" deny-next="network"
        }
    "#;
    let b = r#"
        policy version=1
        trajectory #true {
            after deny-next="network" side_effect="read_only"
        }
    "#;
    let pa = parse_kdl_policy(a).unwrap();
    let pb = parse_kdl_policy(b).unwrap();
    assert_eq!(pa.trajectory, pb.trajectory);
    assert_eq!(pa.trajectory_rules, pb.trajectory_rules);
}

#[test]
fn test_trajectory_unknown_child_is_load_error() {
    let kdl = r#"
        policy version=1
        trajectory #true {
            maybe side_effect="read_only" deny-next="network"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("unknown trajectory child"),
        "got: {err}"
    );
}

#[test]
fn test_trajectory_unknown_deny_next_is_load_error() {
    let kdl = r#"
        policy version=1
        trajectory #true {
            after side_effect="read_only" deny-next="exfiltrate"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("deny-next"), "got: {err}");
}

#[test]
fn test_tool_syscalls_subpolicy() {
    let kdl = r#"
        policy version=1
        server "test-server" {
            tool "read_file" side_effect="read_only" {
                syscalls {
                    allow "read" "openat" "fstat"
                    deny "execve" "fork"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    let sc = policy.tools[0].syscalls.as_ref().unwrap();
    assert_eq!(sc.allowed, vec!["read", "openat", "fstat"]);
    assert_eq!(sc.denied, vec!["execve", "fork"]);
}

#[test]
fn test_tool_network_subpolicy() {
    let kdl = r#"
        policy version=1
        server "test-server" {
            tool "fetch_url" {
                network {
                    allow host="api.example.com"
                    allow host="cdn.example.com"
                    deny host="*.internal.corp"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    let net = policy.tools[0].network.as_ref().unwrap();
    assert_eq!(
        net.allowed_hosts,
        vec!["api.example.com", "cdn.example.com"]
    );
    assert_eq!(net.denied_hosts, vec!["*.internal.corp"]);
}

#[test]
fn test_tool_all_subpolicies_combined() {
    let kdl = r##"
        policy version=1
        server "mcp-filesystem" {
            tool "read_file" side_effect="read_only" {
                filesystem {
                    allow "/workspace/**"
                    deny "/home/*/.ssh/**"
                }
                syscalls {
                    allow "read" "openat" "fstat"
                }
                network {
                    deny host="*"
                }
            }
        }
    "##;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    let tool = &policy.tools[0];

    // filesystem
    let fs = tool.fs.as_ref().unwrap();
    assert_eq!(fs.allowed_paths, vec!["/workspace/**"]);
    assert_eq!(fs.denied_paths, vec!["/home/*/.ssh/**"]);

    // syscalls
    let sc = tool.syscalls.as_ref().unwrap();
    assert_eq!(sc.allowed, vec!["read", "openat", "fstat"]);
    assert!(sc.denied.is_empty());

    // network
    let net = tool.network.as_ref().unwrap();
    assert!(net.allowed_hosts.is_empty());
    assert_eq!(net.denied_hosts, vec!["*"]);

    // side_effect
    assert_eq!(tool.side_effect.as_deref(), Some("read_only"));
}

#[test]
fn test_tool_input_responses_modes() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "auto_tool"
            tool "deny_tool" input_responses="deny"
            tool "allow_tool" input_responses="allow"
            tool "inspect_tool" input_responses="inspect"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 4);
    assert_eq!(policy.tools[0].input_responses, InputResponsesMode::Auto);
    assert_eq!(policy.tools[0].input_responses.as_str(), "auto");
    assert_eq!(policy.tools[1].input_responses, InputResponsesMode::Deny);
    assert_eq!(policy.tools[1].input_responses.as_str(), "deny");
    assert_eq!(policy.tools[2].input_responses, InputResponsesMode::Allow);
    assert_eq!(policy.tools[2].input_responses.as_str(), "allow");
    assert_eq!(policy.tools[3].input_responses, InputResponsesMode::Inspect);
    assert_eq!(policy.tools[3].input_responses.as_str(), "inspect");
}

#[test]
fn test_tool_input_responses_invalid_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "bad" input_responses="maybe"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("input_responses"), "got: {err}");
}

#[test]
fn test_tool_without_subpolicies_has_none() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "simple_tool"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    assert!(policy.tools[0].syscalls.is_none());
    let net = policy.tools[0].network.as_ref().unwrap();
    assert!(net.allow_specified);
    assert!(net.allowed_hosts.is_empty());
}

#[test]
fn test_empty_subpolicy_blocks() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "some_tool" {
                syscalls {}
                network {}
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let tool = &policy.tools[0];
    let sc = tool.syscalls.as_ref().unwrap();
    assert!(sc.allowed.is_empty());
    assert!(sc.denied.is_empty());
    let net = tool.network.as_ref().unwrap();
    assert!(net.allowed_hosts.is_empty());
    assert!(net.denied_hosts.is_empty());
}

#[test]
fn test_partial_subpolicy_only_syscalls() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "restricted_tool" {
                syscalls {
                    allow "read" "write"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let tool = &policy.tools[0];
    assert!(tool.syscalls.is_some());
    assert_eq!(
        tool.syscalls.as_ref().unwrap().allowed,
        vec!["read", "write"]
    );
    let net = tool.network.as_ref().unwrap();
    assert!(net.allow_specified);
    assert!(net.allowed_hosts.is_empty());
    assert!(tool.fs.is_none());
}

#[test]
fn test_load_kdl_via_generic_loader() {
    // Verify that load_policy() auto-detects .kdl extension
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy.example.kdl");
    let policy =
        crate::policy::loader::load_policy(&path).expect("generic loader should handle .kdl files");
    assert_eq!(policy.version, 2);
    assert_eq!(policy.tools.len(), 3);
}

#[test]
fn test_full_policy_roundtrip() {
    let kdl = r##"
        policy version=1

        defaults {
            filesystem {
                allow "/usr/lib/**" mode="read"
            }
            syscalls {
                allow "read" "write" "openat" "close" "fstat" "stat"
            }
            network {
                allow host="api.openai.com"
                deny host="*"
            }
            environment {
                allow "MEMORY_FILE_PATH" "API_KEY"
            }
        }

        server "mcp-filesystem" {
            tool "read_file" {
                filesystem {
                    allow "/workspace/**"
                    deny "/home/*/.ssh/**"
                }
            }
            tool "write_file" {
                filesystem {
                    allow "/workspace/output/**"
                }
            }
            tool "exec_shell" deny=#true
        }
    "##;
    let policy = parse_kdl_policy(kdl).unwrap();

    // Version
    assert_eq!(policy.version, 1);

    // Defaults
    assert_eq!(policy.fs.read_only, vec!["/usr/lib/**"]);
    assert_eq!(policy.syscalls.allowed.len(), 6);
    assert!(policy.network.outbound.deny_all_others);
    assert!(policy.environment.restrict);
    assert_eq!(
        policy.environment.allowed,
        vec!["MEMORY_FILE_PATH", "API_KEY"]
    );

    // Tools
    assert_eq!(policy.tools.len(), 3);
    assert!(policy.tools[0].allowed);
    assert!(!policy.tools[2].allowed);

    // Emit → re-parse must preserve the environment restriction.
    let reparsed = parse_kdl_policy(&policy.to_kdl()).expect("to_kdl output re-parses");
    assert_eq!(reparsed.environment, policy.environment);
}

// ── defaults.environment ──

#[test]
fn test_environment_node_enables_restriction() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                allow "MEMORY_FILE_PATH" "MY_FLAG"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.environment.restrict);
    assert_eq!(
        policy.environment.allowed,
        vec!["MEMORY_FILE_PATH", "MY_FLAG"]
    );
}

#[test]
fn test_environment_absent_defaults_to_restricted() {
    let kdl = "policy version=1";
    let policy = parse_kdl_policy(kdl).unwrap();
    // Ambient inheritance is now an explicit `inherit-parent #true`
    // opt-in — an absent node gives the restricted base environment.
    assert!(policy.environment.restrict);
    assert!(!policy.environment.inherit_parent);
    assert!(policy.environment.allowed.is_empty());
}

#[test]
fn test_environment_empty_block_still_restricts() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.environment.restrict);
    assert!(policy.environment.allowed.is_empty());
}

#[test]
fn test_environment_inherit_parent_opts_into_ambient_env() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                inherit-parent #true
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(!policy.environment.restrict);
    assert!(policy.environment.inherit_parent);
    assert!(policy.environment.declared);
    assert!(policy.environment.allowed.is_empty());
}

#[test]
fn test_environment_inherit_parent_false_keeps_restriction() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                inherit-parent #false
                allow "API_KEY"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.environment.restrict);
    assert!(!policy.environment.inherit_parent);
    assert_eq!(policy.environment.allowed, vec!["API_KEY"]);
}

#[test]
fn test_environment_inherit_parent_rejects_allow_entries() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                inherit-parent #true
                allow "API_KEY"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("inherit-parent"), "got: {err}");
}

#[test]
fn test_environment_inherit_parent_rejects_non_boolean() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                inherit-parent "yes"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("inherit-parent"), "got: {err}");
}

#[test]
fn test_environment_rejects_non_allow_children() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                deny "SECRET"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("environment"), "got: {err}");
}

#[test]
fn test_environment_rejects_named_property() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                allow name="FOO"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("property"), "got: {err}");
}

#[test]
fn test_environment_rejects_allow_children() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                allow "FOO" {
                    nested "x"
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("children"), "got: {err}");
}

#[test]
fn test_environment_rejects_empty_allow_children() {
    let kdl = r#"
        policy version=1
        defaults {
            environment {
                allow "FOO" {}
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("children"), "got: {err}");
}

#[test]
fn test_server_level_environment_is_rejected() {
    let kdl = r#"
        policy version=1
        server "s" {
            environment {
                allow "SECRET"
            }
            tool "fetch"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("environment") && err.to_string().contains("defaults"),
        "got: {err}"
    );
}

// ── Problem 1 tests: deny_all_others secure default ──

#[test]
fn test_empty_network_block_denies_all() {
    let kdl = r#"
        policy version=1
        defaults {
            network {}
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    // Empty network block must still deny all (secure by default)
    assert!(policy.network.outbound.deny_all_others);
    assert!(policy.network.outbound.allowed.is_empty());
    assert!(policy.network.outbound.denied_hosts.is_empty());
}

#[test]
fn test_explicit_deny_wildcard_still_denies_all() {
    let kdl = r#"
        policy version=1
        defaults {
            network {
                allow host="api.example.com"
                deny host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    // Explicit deny host="*" is redundant but keeps deny_all_others: true
    assert!(policy.network.outbound.deny_all_others);
    assert_eq!(policy.network.outbound.allowed, vec!["api.example.com"]);
}

#[test]
fn test_allow_wildcard_opens_network() {
    let kdl = r#"
        policy version=1
        defaults {
            network {
                allow host="*"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    // allow host="*" explicitly opens network access
    assert!(!policy.network.outbound.deny_all_others);
    // Wildcard is not added to the allowed list (it controls deny_all flag)
    assert!(policy.network.outbound.allowed.is_empty());
}

// ── Problem 2 tests: server name preservation ──

#[test]
fn test_server_name_preserved_on_tools() {
    let kdl = r#"
        policy version=1
        server "mcp-filesystem" {
            tool "read_file"
            tool "write_file"
        }
        server "mcp-github" {
            tool "search_repos"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 3);

    assert_eq!(policy.tools[0].server.as_deref(), Some("mcp-filesystem"));
    assert_eq!(policy.tools[1].server.as_deref(), Some("mcp-filesystem"));
    assert_eq!(policy.tools[2].server.as_deref(), Some("mcp-github"));
}

#[test]
fn test_same_tool_name_different_servers_are_distinct() {
    let kdl = r#"
        policy version=1
        server "server-a" {
            tool "read_file" {
                filesystem {
                    allow "/a/**"
                }
            }
        }
        server "server-b" {
            tool "read_file" {
                filesystem {
                    allow "/b/**"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 2);
    super::super::validator::validate_policy(&policy).expect("distinct (server, name) identities");
    assert_eq!(policy.tools[0].server.as_deref(), Some("server-a"));
    assert_eq!(policy.tools[1].server.as_deref(), Some("server-b"));
}

// ── Problem 3 tests: logging level from KDL ──

#[test]
fn test_logging_level_from_kdl() {
    let kdl = r#"
        policy version=1
        logging level="debug"
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.logging.level, "debug");
}

#[test]
fn test_logging_level_default_when_absent() {
    let kdl = r#"
        policy version=1
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.logging.level, "info");
}

#[test]
fn test_logging_fail_closed_only() {
    let kdl = r#"
        policy version=1
        logging fail_closed=#false
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.logging.level, "info");
    assert!(!policy.logging.fail_closed);
}

#[test]
fn test_tool_fs_allow_replaces_defaults() {
    let kdl = r#"
        policy version=1
        defaults {
            filesystem {
                allow "/tmp/**" mode="write"
            }
        }
        server "svc" {
            tool "write" {
                filesystem {
                    allow "/workspace/**" mode="write"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let fs = policy.tools[0].fs.as_ref().unwrap();
    assert_eq!(fs.read_write_paths, vec!["/workspace/**"]);
    assert!(!fs.allowed_paths.iter().any(|p| p.contains("/tmp")));
}

#[test]
fn test_wildcard_deny_removes_matching_allow() {
    let kdl = r#"
        policy version=1
        defaults {
            network {
                allow host="api.example.com"
                deny host="*.example.com"
                deny host="*"
            }
        }
        server "svc" {
            tool "fetch"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let net = policy.tools[0].network.as_ref().unwrap();
    assert!(
        !net.allowed_hosts.iter().any(|h| h == "api.example.com"),
        "wildcard deny must drop api.example.com, got {:?}",
        net.allowed_hosts
    );
}

// ════════════════════════════════════════════════════════════
// hash entry parsing tests
// ════════════════════════════════════════════════════════════

const H64A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn test_binary_hash_parsed() {
    let kdl = format!(
        r#"
        policy version=1
        server "my-server" {{
            tool "read_file"
            binary-hash "{H64A}" {{
                target "/usr/local/bin/mcp-server"
                approved "2026-02-20"
            }}
        }}
    "#
    );
    let policy = parse_kdl_policy(&kdl).unwrap();
    assert_eq!(policy.hash_entries.len(), 1);
    let entry = &policy.hash_entries[0];
    assert_eq!(entry.server_name, "my-server");
    assert_eq!(entry.hash_type, super::super::HashType::Binary);
    assert_eq!(entry.hash_value, H64A);
    assert_eq!(entry.target, "/usr/local/bin/mcp-server");
    assert_eq!(entry.approved.as_deref(), Some("2026-02-20"));
}

#[test]
fn test_lockfile_and_entrypoint_hash_parsed() {
    let kdl = r#"
        policy version=1
        server "node-server" {
            tool "run"
            lockfile-hash "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" {
                target "package-lock.json"
            }
            entrypoint-hash "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" {
                target "dist/index.js"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.hash_entries.len(), 2);

    let lf = policy
        .hash_entries
        .iter()
        .find(|e| e.hash_type == super::super::HashType::Lockfile)
        .unwrap();
    assert_eq!(
        lf.hash_value,
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    );
    assert_eq!(lf.target, "package-lock.json");
    assert!(lf.approved.is_none());

    let ep = policy
        .hash_entries
        .iter()
        .find(|e| e.hash_type == super::super::HashType::Entrypoint)
        .unwrap();
    assert_eq!(
        ep.hash_value,
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    );
    assert_eq!(ep.target, "dist/index.js");
}

#[test]
fn test_no_hash_entries_when_absent() {
    let kdl = r#"
        policy version=1
        server "simple" {
            tool "read_file"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.hash_entries.is_empty());
}

#[test]
fn test_multiple_servers_with_hashes() {
    let kdl = r#"
        policy version=1
        server "server-a" {
            tool "tool_a"
            binary-hash "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
                target "/bin/a"
            }
        }
        server "server-b" {
            tool "tool_b"
            binary-hash "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
                target "/bin/b"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.hash_entries.len(), 2);
    assert_eq!(policy.hash_entries[0].server_name, "server-a");
    assert_eq!(policy.hash_entries[1].server_name, "server-b");
}

#[test]
fn test_hash_entry_without_target_children() {
    let kdl = r#"
        policy version=1
        server "compact" {
            tool "run"
            binary-hash "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("requires a non-empty target"),
        "got {err}"
    );
}

#[test]
fn test_unknown_hash_node_is_rejected() {
    let kdl = r#"
        policy version=1
        server "s" {
            tool "run"
            binry-hash "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
                target "/bin/s"
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("unknown hash node 'binry-hash'"),
        "got {err}"
    );
}

#[test]
fn test_hash_entries_default_empty() {
    let kdl = "policy version=1\n";
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.hash_entries.is_empty());
}

// ─── tools-list-hash tests ──────────────────────────────────────────────

#[test]
fn test_tools_list_hash_parsed() {
    let kdl = r#"
        policy version=1
        server "my-server" {
            tool "read_file"
            tools-list-hash "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" approved="2026-02-20T10:30:00Z"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools_list_hashes.len(), 1);
    let entry = &policy.tools_list_hashes[0];
    assert_eq!(entry.server_name, "my-server");
    assert_eq!(
        entry.hash_value,
        "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    );
}

#[test]
fn test_tools_list_hash_without_approved() {
    let kdl = r#"
        policy version=1
        server "my-server" {
            tool "read_file"
            tools-list-hash "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools_list_hashes.len(), 1);
    let entry = &policy.tools_list_hashes[0];
    assert_eq!(
        entry.hash_value,
        "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
    );
    assert!(entry.approved.is_none());
}

#[test]
fn test_tools_list_hash_multiple_servers() {
    let kdl = r#"
        policy version=1
        server "server-a" {
            tool "tool_a"
            tools-list-hash "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
        server "server-b" {
            tool "tool_b"
            tools-list-hash "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools_list_hashes.len(), 2);
    assert_eq!(policy.tools_list_hashes[0].server_name, "server-a");
    assert_eq!(policy.tools_list_hashes[1].server_name, "server-b");
}

#[test]
fn test_tools_list_hash_default_empty() {
    let kdl = "policy version=1\n";
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.tools_list_hashes.is_empty());
}

#[test]
fn test_tools_list_hash_absent_in_server() {
    let kdl = r#"
        policy version=1
        server "simple" {
            tool "read_file"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.tools_list_hashes.is_empty());
}

// ─── 4-stage merge & profile resolution tests ───────────────────────

#[test]
fn test_f02_four_stage_merge_via_loader() {
    let kdl = r#"
        policy version=1

        defaults {
            filesystem {
                allow "/usr/lib/**" mode="read"
            }
            syscalls {
                allow "read" "write" "openat"
            }
        }

        profile "restricted" {
            filesystem {
                allow "/workspace/**" mode="write"
                deny "/secret/**"
            }
        }

        server "test-server" {
            server-defaults {
                network {
                    allow host="api.example.com"
                    deny host="evil.com"
                }
            }

            tool "read_file" profile="restricted" {
                filesystem {
                    allow "/workspace/docs/**" mode="read"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools.len(), 1);
    let tool = &policy.tools[0];
    assert_eq!(tool.name, "read_file");
    assert!(tool.allowed);

    let fs = tool
        .fs
        .as_ref()
        .expect("fs sub-policy must be populated from 4-stage merge");
    // Tool overrode allowed_paths with "/workspace/docs/**"
    assert_eq!(fs.allowed_paths, vec!["/workspace/docs/**"]);
    // Denied accumulated from profile: "/secret/**"
    assert_eq!(fs.denied_paths, vec!["/secret/**"]);

    let sc = tool
        .syscalls
        .as_ref()
        .expect("syscalls must inherit from defaults");
    assert_eq!(sc.allowed, vec!["read", "write", "openat"]);

    let net = tool
        .network
        .as_ref()
        .expect("network must inherit from server-defaults");
    assert_eq!(net.allowed_hosts, vec!["api.example.com"]);
    assert_eq!(net.denied_hosts, vec!["evil.com"]);
}

#[test]
fn test_f02_unknown_profile_rejected() {
    let kdl = r#"
        policy version=1
        server "test-server" {
            tool "read_file" profile="nonexistent"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("unknown profile 'nonexistent'"));
}

// ─── Strict type validation tests ───────────────────────────────────

#[test]
fn test_f16_deny_string_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "exec" deny="true"
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string()
            .contains("'deny' property on tool 'exec' must be a boolean")
    );
}

#[test]
fn test_f16_args_schema_non_string_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "exec" args_schema=123
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string()
            .contains("'args_schema' property on tool 'exec' must be a string")
    );
}

#[test]
fn test_r14_fs_allow_non_string_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "read_file" {
                filesystem {
                    allow 123
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("must be a string"));
}

#[test]
fn test_r14_fs_allow_invalid_mode_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "read_file" {
                filesystem {
                    allow "/workspace/**" mode="execute"
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("invalid mode 'execute'"));
}

#[test]
fn test_r14_network_host_non_string_rejected() {
    let kdl = r#"
        policy version=1
        server "test" {
            tool "fetch" {
                network {
                    allow host=123
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("must be a string"));
}

#[test]
fn test_r11_property_style_hashes_parsed() {
    let kdl = r#"
        policy version=1
        server "test" {
            binary-hash "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" target="/app/binary" approved="security-lead"
            tools-list-hash "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" approved="audit-team"
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.hash_entries.len(), 1);
    assert_eq!(
        policy.hash_entries[0].hash_value,
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(policy.hash_entries[0].target, "/app/binary");
    assert_eq!(
        policy.hash_entries[0].approved.as_deref(),
        Some("security-lead")
    );

    assert_eq!(policy.tools_list_hashes.len(), 1);
    assert_eq!(
        policy.tools_list_hashes[0].hash_value,
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(
        policy.tools_list_hashes[0].approved.as_deref(),
        Some("audit-team")
    );
}

#[test]
fn test_secret_overlay_defaults_on() {
    let kdl = r#"
        policy version=1
        defaults {
            filesystem {
                allow "/workspace/**" mode="write"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(policy.fs.secret_overlay);
}

#[test]
fn test_secret_overlay_can_be_disabled() {
    let kdl = r#"
        policy version=1
        defaults {
            filesystem {
                secret-overlay #false
                allow "/workspace/**" mode="write"
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert!(!policy.fs.secret_overlay);
}

// --- arguments { opaque } (PR-04) ---

#[test]
fn test_arguments_opaque_rejected_under_v1() {
    let kdl = r#"
        policy version=1
        server "svc" {
            tool "memory_add" {
                arguments {
                    opaque "name"
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(
        err.to_string().contains("requires 'policy version=2'"),
        "got: {err}"
    );
}

#[test]
fn test_arguments_opaque_parses_under_v2() {
    let kdl = r#"
        policy version=2
        server "svc" {
            tool "memory_add" {
                arguments {
                    opaque "name" "observations"
                    opaque "/params/arguments/entities/name"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    let tool = &policy.tools[0];
    let segments: Vec<&[String]> = tool.opaque_fields.iter().map(|f| f.segments()).collect();
    assert_eq!(
        segments,
        vec![
            &["name".to_string()][..],
            &["observations".to_string()][..],
            &["entities".to_string(), "name".to_string()][..],
        ]
    );
}

#[test]
fn test_arguments_opaque_under_v3_accepted() {
    let kdl = r#"
        policy version=3
        server "svc" {
            tool "memory_add" {
                arguments {
                    opaque "name"
                }
            }
        }
    "#;
    let policy = parse_kdl_policy(kdl).unwrap();
    assert_eq!(policy.tools[0].opaque_fields.len(), 1);
}

#[test]
fn test_arguments_opaque_non_string_entry_rejected() {
    let kdl = r#"
        policy version=2
        server "svc" {
            tool "memory_add" {
                arguments {
                    opaque 42
                }
            }
        }
    "#;
    let err = parse_kdl_policy(kdl).unwrap_err();
    assert!(err.to_string().contains("must be a string"), "got: {err}");
}

fn write_schema(schema: &std::path::Path) {
    std::fs::write(schema, "{\"type\":\"object\"}\n").unwrap();
}

fn write_policy_with_schema_ref(root: &std::path::Path, schema_ref: &str) -> std::path::PathBuf {
    let policy_path = root.join("policy.kdl");
    std::fs::write(
        &policy_path,
        format!(
            "policy version=2\nserver \"svc\" {{\n    tool \"read\" args_schema=\"{schema_ref}\"\n}}\n"
        ),
    )
    .unwrap();
    policy_path
}

fn load_document_with_schema_access(
    path: &std::path::Path,
    access: crate::policy::SchemaFileAccess,
) -> Result<(crate::policy::Policy, LoadDiagnostics), PolicyError> {
    load_kdl_policy_document_scanned_rules_with_schema_access(path, "", None, access)
}

#[test]
fn confined_schema_load_accepts_a_schema_inside_the_root_policy_directory() {
    let dir = crate::testutil::real_tempdir().unwrap();
    write_schema(&dir.path().join("schema.json"));
    let policy_path = write_policy_with_schema_ref(dir.path(), "@schema.json");
    let (policy, _diagnostics) =
        load_document_with_schema_access(&policy_path, crate::policy::SchemaFileAccess::Confined)
            .unwrap();
    assert_eq!(
        policy.tools[0].args_schema.as_deref(),
        Some("{\"type\":\"object\"}\n")
    );
}

#[test]
fn confined_schema_load_rejects_parent_traversal() {
    let base = crate::testutil::real_tempdir().unwrap();
    let root = base.path().join("policy-root");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    write_schema(&outside.join("schema.json"));
    let policy_path = write_policy_with_schema_ref(&root, "@../outside/schema.json");
    let err =
        load_document_with_schema_access(&policy_path, crate::policy::SchemaFileAccess::Confined)
            .unwrap_err();
    assert!(err.to_string().contains("uses '..'"), "{err}");
}

#[test]
fn confined_schema_load_rejects_an_absolute_reference() {
    let base = crate::testutil::real_tempdir().unwrap();
    let root = base.path().join("policy-root");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let schema = outside.join("schema.json");
    write_schema(&schema);
    let escaped = schema.display().to_string().replace('\\', "\\\\");
    let policy_path = write_policy_with_schema_ref(&root, &format!("@{escaped}"));
    let err =
        load_document_with_schema_access(&policy_path, crate::policy::SchemaFileAccess::Confined)
            .unwrap_err();
    assert!(
        err.to_string().contains("absolute schema file reference"),
        "{err}"
    );
}

/// External references remain available, but only when the caller makes
/// the inspection-time opt-in explicit.
#[test]
fn external_schema_access_still_loads_outside_the_root_policy_directory() {
    let base = crate::testutil::real_tempdir().unwrap();
    let root = base.path().join("policy-root");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    write_schema(&outside.join("schema.json"));
    let policy_path = write_policy_with_schema_ref(&root, "@../outside/schema.json");
    let (policy, _diagnostics) = load_document_with_schema_access(
        &policy_path,
        crate::policy::SchemaFileAccess::AllowExternal,
    )
    .unwrap();
    assert_eq!(
        policy.tools[0].args_schema.as_deref(),
        Some("{\"type\":\"object\"}\n")
    );
}

/// An included file outside the root does not become a fresh schema
/// trust root: confinement is anchored at the root policy document.
#[test]
fn confined_schema_load_applies_the_root_boundary_through_include() {
    let base = crate::testutil::real_tempdir().unwrap();
    let root = base.path().join("policy-root");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    write_schema(&outside.join("schema.json"));
    std::fs::write(
        outside.join("child.kdl"),
        "policy version=2\nserver \"svc\" {\n    tool \"read\" args_schema=\"@schema.json\"\n}\n",
    )
    .unwrap();
    let policy_path = root.join("policy.kdl");
    std::fs::write(
        &policy_path,
        "policy version=2\ninclude \"../outside/child.kdl\"\n",
    )
    .unwrap();
    let err =
        load_document_with_schema_access(&policy_path, crate::policy::SchemaFileAccess::Confined)
            .unwrap_err();
    assert!(
        err.to_string()
            .contains("outside the root policy directory"),
        "{err}"
    );
}

/// A symlink spelled inside the root but canonicalizing outside it is
/// an escape even though its lexical reference contains no `..`.
#[cfg(unix)]
#[test]
fn confined_schema_load_rejects_a_symlink_escaping_the_root() {
    let base = crate::testutil::real_tempdir().unwrap();
    let root = base.path().join("policy-root");
    let outside = base.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let target = outside.join("schema.json");
    write_schema(&target);
    std::os::unix::fs::symlink(&target, root.join("link.json")).unwrap();
    let policy_path = write_policy_with_schema_ref(&root, "@link.json");
    let err =
        load_document_with_schema_access(&policy_path, crate::policy::SchemaFileAccess::Confined)
            .unwrap_err();
    assert!(
        err.to_string()
            .contains("outside the root policy directory"),
        "{err}"
    );
}
