//! Unit tests for the cgroup-eBPF route — rule-table projection,
//! program generation shape, grant-map encoding, and the startup
//! capability refusal. Kernel-side behavior (actual deny/allow,
//! ring-buffer delivery) is exercised by the privileged e2e path —
//! these tests need no privileges.

use std::net::IpAddr;
use std::path::Path;

use crate::policy::{EgressDest, EgressProto, EgressRule, GrantQual, OutboundPolicy};

use super::prog::{ProgKind, ProgMaps};
use super::rules::{self, ACTION_ALLOW, ACTION_DENY, Family};

fn outbound(
    allowed: &[&str],
    denied: &[&str],
    cidrs: &[&str],
    denied_cidrs: &[&str],
    deny_all: bool,
) -> OutboundPolicy {
    OutboundPolicy {
        allowed: allowed.iter().map(|s| s.to_string()).collect(),
        allowed_port_qualified: Vec::new(),
        allowed_cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        allowed_cidrs_port_qualified: Vec::new(),
        denied_hosts: denied.iter().map(|s| s.to_string()).collect(),
        denied_cidrs: denied_cidrs.iter().map(|s| s.to_string()).collect(),
        deny_all_others: deny_all,
        egress_rules: Vec::new(),
        nat64_prefixes: Vec::new(),
    }
}

// --- rules::compile ------------------------------------------------------

#[test]
fn compile_denies_precede_allows() {
    let p = outbound(
        &["10.0.0.0/8"],
        &["10.9.0.0/16"],
        &["10.0.0.0/8"],
        &["10.9.0.0/16"],
        true,
    );
    let t = rules::compile(&p).unwrap();
    // deny entry first, allow second — same order the evaluator gives.
    assert_eq!(t.v4.len(), 2);
    assert_eq!(t.v4[0].action, ACTION_DENY);
    assert_eq!(t.v4[1].action, ACTION_ALLOW);
    assert!(!t.default_allow);
    assert_eq!(t.meta_v4[0].rule, "10.9.0.0/16");
    assert_eq!(t.meta_v4[0].decision, "deny-cidr");
}

#[test]
fn compile_deny_star_is_leading_wildcard_deny() {
    let p = outbound(&[], &["*"], &[], &[], true);
    let t = rules::compile(&p).unwrap();
    // A leading mask=0 entry in both families — every destination
    // matches it before any other rule scans.
    assert_eq!(t.v4[0].mask, [0; 4]);
    assert_eq!(t.v4[0].action, ACTION_DENY);
    assert_eq!(t.v6[0].mask, [0; 4]);
    assert_eq!(t.v6[0].action, ACTION_DENY);
    assert_eq!(t.meta_v4[0].rule, "*");
    assert_eq!(t.meta_v4[0].decision, "deny-host");
}

/// A `denied_hosts` IP literal is a `deny-host` verdict — never
/// `deny-cidr` just because its compiled form is a `/32`.
#[test]
fn compile_deny_literal_is_deny_host() {
    let p = outbound(&[], &["192.0.2.7"], &[], &[], true);
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4.len(), 1);
    assert_eq!(t.v4[0].action, ACTION_DENY);
    assert_eq!(t.v4[0].mask, [u32::MAX, 0, 0, 0]);
    assert_eq!(t.meta_v4[0].decision, "deny-host");
    assert_eq!(t.meta_v4[0].rule, "192.0.2.7");
    // The v6 mapped twin carries the same metadata.
    assert_eq!(t.v6.len(), 1);
    assert_eq!(t.meta_v6[0].decision, "deny-host");
}

/// A `/32` spelled as a `denied_cidrs` entry still reports
/// `deny-cidr` — the vocabulary names the declaration source, not
/// the compiled prefix width.
#[test]
fn compile_deny_cidr_host_length_stays_deny_cidr() {
    let p = outbound(&[], &[], &[], &["192.0.2.7/32"], true);
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.meta_v4[0].decision, "deny-cidr");
    assert_eq!(t.meta_v4[0].rule, "192.0.2.7/32");
}

/// A sloppy CIDR's host bits are masked at compile — `10.9.8.7/16`
/// must not compile to a dead entry matching nothing.
#[test]
fn compile_sloppy_cidr_is_masked_to_network() {
    let p = outbound(&[], &[], &[], &["10.9.8.7/16"], true);
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4[0].addr[0].to_ne_bytes(), [10, 9, 0, 0]);
    assert_eq!(t.v4[0].mask[0].to_ne_bytes(), [255, 255, 0, 0]);
}

/// A host literal denied by `denied_hosts` that is also spelled in
/// `denied_cidrs` collapses to one entry — the literal is emitted
/// first because `unotify`'s evaluator checks literals before CIDRs,
/// so an overlapping declaration reports `deny-host` on both IP
/// routes.
#[test]
fn compile_deny_literal_dedups_against_cidr() {
    let p = outbound(&[], &["192.0.2.7"], &[], &["192.0.2.7/32"], true);
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4.len(), 1);
    assert_eq!(t.meta_v4[0].decision, "deny-host");
    assert_eq!(t.meta_v4[0].rule, "192.0.2.7");
}

/// `unotify`'s evaluator checks deny-host literals before deny-cidrs —
/// the map keeps the same order so a destination covered by both
/// sources reports the same `deny-host`/`rule=` label on both routes.
#[test]
fn compile_deny_literal_precedes_cidr() {
    let p = outbound(&[], &["192.0.2.7"], &[], &["192.0.2.0/24"], true);
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4.len(), 2);
    assert_eq!(t.meta_v4[0].decision, "deny-host");
    assert_eq!(t.meta_v4[0].rule, "192.0.2.7");
    assert_eq!(t.meta_v4[1].decision, "deny-cidr");
    assert_eq!(t.meta_v4[1].rule, "192.0.2.0/24");
}

#[test]
fn compile_ip_literal_allow_is_static_v4() {
    let p = outbound(&["192.0.2.9"], &[], &[], &[], true);
    let t = rules::compile(&p).unwrap();
    // full mask, deny-all default → one allow entry
    assert_eq!(t.v4.len(), 1);
    assert_eq!(t.v4[0].action, ACTION_ALLOW);
    assert_eq!(t.v4[0].mask, [u32::MAX, 0, 0, 0]);
    // addr words carry the address bytes verbatim (ctx order).
    assert_eq!(t.v4[0].addr[0].to_ne_bytes(), [192, 0, 2, 9]);
    // tcp/any-port derived defaults
    assert_eq!(t.v4[0].proto, libc::IPPROTO_TCP as u32);
    assert_eq!(t.v4[0].port_raw, 0);
}

#[test]
fn compile_v6_cidr_goes_to_v6_table() {
    let mut p = outbound(&[], &[], &[], &[], true);
    p.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("2001:db8::/32".into()),
        proto: EgressProto::Udp,
        port: Some(53),
    }];
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v6.len(), 1);
    assert_eq!(t.v6[0].proto, libc::IPPROTO_UDP as u32);
    assert_eq!(t.v6[0].port_raw, 53u16.to_be() as u32);
    // /32 → the first mask word all-ones, the rest zero.
    assert_eq!(t.v6[0].mask, [u32::MAX, 0, 0, 0]);
}

#[test]
fn compile_nat64_orders_raw_v6_denies_before_translation_scan() {
    let mut p = outbound(&[], &[], &[], &[], true);
    p.denied_cidrs = vec![
        "2001:db8:aaaa::/48".to_string(),
        "203.0.113.0/24".to_string(),
    ];
    p.nat64_prefixes = vec![
        "2001:db8::/32".to_string(),
        "2001:db8:1234:5678:bc:def0::/96".to_string(),
    ];
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v6_raw_deny_len, 1);
    assert_eq!(t.meta_v6[0].rule, "2001:db8:aaaa::/48");
    assert_eq!(t.meta_v6[1].rule, "203.0.113.0/24");
    assert_eq!(
        t.nat64_prefixes
            .iter()
            .map(|p| p.prefix_len())
            .collect::<Vec<_>>(),
        vec![96, 32],
        "kernel rewrites must try the longest nested prefix first"
    );
}

#[test]
fn compile_nat64_longest_prefix_selection_matches_host_helper() {
    // Nested prefixes where the broad /32 and narrow /96 extract
    // different IPv4 endpoints. Declaration order must not decide the
    // rewrite: both the model helper and the compiled kernel table use
    // the longest match.
    let spelling = "2001:db8:1234:5678:bc:def0:c633:6407"
        .parse::<std::net::Ipv6Addr>()
        .unwrap();
    let endpoint = std::net::Ipv4Addr::new(198, 51, 100, 7);
    for order in [
        [
            "2001:db8::/32".to_string(),
            "2001:db8:1234:5678:bc:def0::/96".to_string(),
        ],
        [
            "2001:db8:1234:5678:bc:def0::/96".to_string(),
            "2001:db8::/32".to_string(),
        ],
    ] {
        let parsed = crate::policy::host::parse_nat64_prefixes(&order).unwrap();
        assert_eq!(
            crate::policy::host::trusted_nat64_embedded_v4(&spelling, &parsed),
            Some(endpoint)
        );
        let mut p = outbound(&[], &[], &[], &[], true);
        p.nat64_prefixes = order.to_vec();
        let t = rules::compile(&p).unwrap();
        assert_eq!(
            crate::policy::host::trusted_nat64_embedded_v4(&spelling, &t.nat64_prefixes),
            Some(endpoint)
        );
        assert_eq!(t.nat64_prefixes[0].prefix_len(), 96);
    }
}

#[test]
fn compile_nat64_partitions_untranslated_and_endpoint_scan_phases() {
    // `allow host="*"` is endpoint-family agnostic and stays valid after
    // canonicalization; a genuine IPv6 CIDR — even `::/0` — does not.
    // The v6 projection orders those phases so the generated program can
    // jump past genuine-v6 allows for a translated/mapped endpoint.
    let mut p = outbound(
        &["*"],
        &[],
        &["::/0", "8.8.8.0/24"],
        &["2001:db8:aaaa::/48", "203.0.113.0/24"],
        true,
    );
    p.nat64_prefixes = vec!["2001:db8:ffff::/96".to_string()];
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v6_raw_deny_len, 1);
    assert_eq!(t.v6_translated_scan_start, 2);
    assert_eq!(t.meta_v6[0].rule, "2001:db8:aaaa::/48");
    assert_eq!(t.meta_v6[1].rule, "cidr=::/0");
    assert_eq!(t.meta_v6[2].rule, "203.0.113.0/24");
    assert_eq!(t.meta_v6[3].rule, "host=*");
    assert_eq!(t.meta_v6[4].rule, "cidr=8.8.8.0/24");
    assert!(
        t.v6.iter().all(|e| e.pad == 0),
        "the compile-time phase classification must not leak into the kernel map image"
    );
}

#[test]
fn compile_nat64_literal_deny_expands_to_the_embedded_endpoint() {
    // A literal deny on a configured translation spelling *names* the
    // embedded endpoint — suffix bits carry no identity — so the table
    // binds the endpoint in every form: the exact v6 row in the raw
    // phase, the plain v4 row in the v4 hook, and the v4 row's mapped
    // twin in the translated-endpoint phase (which is what suffix
    // variants and the canonical spelling hit after the rewrite).
    let mut p = outbound(&[], &["2001:db8:808:808::"], &[], &[], true);
    p.nat64_prefixes = vec!["2001:db8::/32".to_string()];
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4.len(), 1);
    assert_eq!(t.v4[0].action, ACTION_DENY);
    assert_eq!(t.v4[0].addr[0].to_ne_bytes(), [8, 8, 8, 8]);
    assert_eq!(t.v4[0].mask, [u32::MAX, 0, 0, 0]);
    assert_eq!(
        t.meta_v4[0].rule, "2001:db8:808:808::",
        "the audit attribution is the declared spelling, not the endpoint it compiled to"
    );
    assert_eq!(t.v6.len(), 2);
    assert_eq!(t.v6_raw_deny_len, 1);
    assert_eq!(t.v6_translated_scan_start, 1);
    // Phase 1: the exact written spelling, full mask.
    assert_eq!(t.meta_v6[0].rule, "2001:db8:808:808::");
    assert_eq!(t.v6[0].mask, [u32::MAX; 4]);
    assert_eq!(t.v6[0].addr[0].to_ne_bytes(), [0x20, 0x01, 0x0d, 0xb8]);
    // Phase 3: the endpoint's v4-mapped twin, valid post-canonicalization.
    assert_eq!(t.meta_v6[1].rule, "2001:db8:808:808::");
    assert_eq!(t.v6[1].addr[2], u32::from_ne_bytes([0, 0, 0xff, 0xff]));
    assert_eq!(t.v6[1].addr[3].to_ne_bytes(), [8, 8, 8, 8]);
    assert!(
        t.v6.iter().all(|e| e.pad == 0),
        "the phase classification bit must not leak into the kernel image"
    );
}

#[test]
fn compile_nat64_literal_deny_expansion_yields_to_a_direct_endpoint_declaration() {
    // When the operator denies both the spelling and the endpoint
    // outright, the endpoint's own row keeps the attribution — same
    // first-match outcome the evaluator's two-pass load produces.
    let mut p = outbound(&[], &["2001:db8:808:808::", "8.8.8.8"], &[], &[], true);
    p.nat64_prefixes = vec!["2001:db8::/32".to_string()];
    let t = rules::compile(&p).unwrap();
    assert_eq!(t.v4.len(), 1);
    assert_eq!(t.meta_v4[0].rule, "8.8.8.8");
    // And a spelling whose extraction refuses (nonzero `u` octet)
    // compiles no expansion at all — the exact v6 row stands alone.
    let mut p = outbound(&[], &["2001:db8:808:808:100::"], &[], &[], true);
    p.nat64_prefixes = vec!["2001:db8::/32".to_string()];
    let t = rules::compile(&p).unwrap();
    assert!(t.v4.is_empty());
    assert_eq!(t.v6.len(), 1);
    assert_eq!(t.v6_raw_deny_len, 1);
}

#[test]
fn compile_name_only_allow_is_not_a_static_rule() {
    let p = outbound(&["example.com"], &[], &[], &[], true);
    let t = rules::compile(&p).unwrap();
    assert!(t.v4.is_empty() && t.v6.is_empty());
    assert!(!t.default_allow);
}

#[test]
fn compile_over_limit_refuses() {
    let mut p = outbound(&[], &[], &[], &[], true);
    p.allowed_cidrs = (0..(rules::MAX_RULES_PER_MAP + 1))
        .map(|i| format!("10.{}.0.0/16", i % 250))
        .collect();
    let e = rules::compile(&p).unwrap_err();
    assert!(e.contains("too many"));
}

#[test]
fn compile_nat64_reserves_v6_instruction_budget() {
    let mut p = outbound(&[], &[], &[], &[], true);
    p.nat64_prefixes = vec!["2001:db8:1234:5678:bc:def0::/96".to_string()];
    // These are v4 CIDRs, so every declaration occupies one static slot
    // in both families. The v4 table still accepts the full count, but
    // the v6 program reserves slots for endpoint detection plus its
    // rewrite instructions.
    p.allowed_cidrs = (0..(rules::MAX_RULES_PER_MAP
        - rules::V6_ENDPOINT_SCAN_SLOTS_RESERVED
        - rules::NAT64_STATIC_SLOTS_RESERVED_PER_PREFIX))
        .map(|i| format!("10.{}.0.0/16", i % 250))
        .collect();
    assert!(rules::compile(&p).is_ok());
    p.allowed_cidrs.push("10.250.0.0/16".to_string());
    let e = rules::compile(&p).unwrap_err();
    assert!(e.contains("too many"), "got: {e}");
}

#[test]
fn compile_bad_cidr_refuses() {
    let mut p = outbound(&[], &[], &[], &[], true);
    p.allowed_cidrs = vec!["10.0.0.0/33".to_string()];
    assert!(rules::compile(&p).is_err());
}

// --- grant entries -------------------------------------------------------

#[test]
fn grant_entries_one_per_qual() {
    let quals = [
        GrantQual {
            proto: EgressProto::Tcp,
            port: Some(443),
        },
        GrantQual {
            proto: EgressProto::Udp,
            port: Some(53),
        },
    ];
    let entries = rules::grant_entries(
        "192.0.2.10".parse::<IpAddr>().unwrap(),
        &quals,
        1_700_000_000,
        &[],
    );
    // Each v4 grant produces a per-qual pair: the v4 entry plus the
    // IPv4-mapped v6 twin (INET6_CONNECT sees ::ffff:* destinations).
    assert_eq!(entries.len(), 4);
    for (fam, e) in &entries {
        assert_eq!(e.action, ACTION_ALLOW);
        // expiry is unix ns — same clock domain as the program's
        // ktime_get_boot_ns + boot-epoch estimate.
        assert_eq!(e.expires_at_ns, 1_700_000_000u64 * 1_000_000_000);
        match fam {
            Family::V4 => assert_eq!(e.addr[0] & 0xff, 192),
            Family::V6 => {
                assert_eq!(e.addr[0], 0);
                assert_eq!(e.addr[1], 0);
                assert_eq!(e.addr[2], u32::from_ne_bytes([0, 0, 0xff, 0xff]));
            }
        }
    }
    assert_eq!(entries[0].0, Family::V4);
    assert_eq!(entries[0].1.proto, libc::IPPROTO_TCP as u32);
    assert_eq!(entries[0].1.port_raw, 443u16.to_be() as u32);
    assert_eq!(entries[1].0, Family::V6);
    assert_eq!(entries[1].1.proto, libc::IPPROTO_TCP as u32);
    assert_eq!(entries[2].1.proto, libc::IPPROTO_UDP as u32);
    // A v6 grant stays single-family.
    let v6 = rules::grant_entries("2001:db8::1".parse::<IpAddr>().unwrap(), &quals, 1, &[]);
    assert!(v6.iter().all(|(f, _)| *f == Family::V6));
}

#[test]
fn grant_entries_configured_nat64_flatten_to_embedded_endpoint() {
    let quals = [GrantQual {
        proto: EgressProto::Tcp,
        port: Some(443),
    }];
    let prefixes = [crate::policy::host::Nat64Prefix::parse("2001:db8:ffff::/96").unwrap()];
    let entries = rules::grant_entries(
        "2001:db8:ffff::c000:201".parse::<IpAddr>().unwrap(),
        &quals,
        1,
        &prefixes,
    );
    // The program scans the post-rewrite endpoint. A NAT64-spelled
    // grant therefore mints the embedded v4 entry plus its mapped-v6
    // twin; the written global-v6 spelling is not a separate authority.
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, Family::V4);
    assert_eq!(entries[0].1.addr[0], u32::from_ne_bytes([192, 0, 2, 1]));
    assert_eq!(entries[1].0, Family::V6);
    assert_eq!(entries[1].1.addr[2], u32::from_ne_bytes([0, 0, 0xff, 0xff]));
    assert_eq!(entries[1].1.addr[3], u32::from_ne_bytes([192, 0, 2, 1]));
}

#[test]
fn grant_sentinel_is_always_past() {
    let s = rules::grant_sentinel();
    assert_eq!(s.expires_at_ns, 1);
    // Matches nothing: mask=0 would match 0.0.0.0, but the program
    // checks expiry *before* the address — a past timestamp skips it.
}

/// Grant flattening is bounded per family by `GRANT_SLOTS` — the
/// overflow is counted (fail-closed: a dropped grant stays denied),
/// never silently truncated.
#[test]
fn flatten_grants_counts_dropped_over_slots() {
    use crate::warden::unotify::SnapshotGrant;
    let qual = GrantQual {
        proto: EgressProto::Tcp,
        port: Some(443),
    };
    // GRANT_SLOTS + 10 single-qual v4 grants — each also yields the
    // mapped-v6 twin, so both families overflow identically.
    let grants: Vec<SnapshotGrant> = (0..(rules::GRANT_SLOTS + 10))
        .map(|i| SnapshotGrant {
            addr: IpAddr::V4(std::net::Ipv4Addr::new(
                192,
                0,
                (i / 256) as u8,
                (i % 256) as u8,
            )),
            name: format!("g{i}"),
            expires_at_unix_secs: 1_700_000_000,
            quals: vec![qual],
        })
        .collect();
    let (e4, e6, dropped) = super::supervisor::flatten_grants(&grants, &[]);
    assert_eq!(e4.len(), rules::GRANT_SLOTS);
    assert_eq!(e6.len(), rules::GRANT_SLOTS);
    assert_eq!(dropped, 20);
}

/// Snapshot filtering shares the launch's configured translation
/// topology: a forged or stale grant spelled inside a site-specific
/// NAT64 prefix is classified by the IPv4 endpoint it would reach,
/// not by the visible global-v6 spelling.
#[test]
fn load_grants_filtered_applies_configured_nat64_protection() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grants.json");
    std::fs::write(
        &path,
        r#"{"schema_version":"1.1","generated_at_unix_secs":0,"entries":[
            {"name":"metadata.example","addr":"2001:db8:ffff::a9fe:a9fe","expires_at_unix_secs":9999999999,"quals":[{"proto":"tcp","port":443}]},
            {"name":"public.example","addr":"2001:db8:ffff::c000:201","expires_at_unix_secs":9999999999,"quals":[{"proto":"tcp","port":443}]}
        ]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let prefixes = [crate::policy::host::Nat64Prefix::parse("2001:db8:ffff::/96").unwrap()];
    let kept = super::supervisor::load_grants_filtered(&path, &prefixes);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].name, "public.example");
    assert_eq!(
        kept[0].addr,
        "2001:db8:ffff::c000:201".parse::<IpAddr>().unwrap()
    );
    let (e4, e6, dropped) = super::supervisor::flatten_grants(&kept, &prefixes);
    assert_eq!(dropped, 0);
    assert_eq!(e4.len(), 1);
    assert_eq!(e4[0].addr[0], u32::from_ne_bytes([192, 0, 2, 1]));
    assert_eq!(e6.len(), 1);
    assert_eq!(e6[0].addr[2], u32::from_ne_bytes([0, 0, 0xff, 0xff]));
    assert_eq!(e6[0].addr[3], u32::from_ne_bytes([192, 0, 2, 1]));
}

/// A trusted NAT64 prefix may itself sit in ULA space. Once the
/// spelling is a translation spelling, protection follows the embedded
/// endpoint rather than the written prefix's ULA class.
#[test]
fn load_grants_filtered_ula_nat64_uses_embedded_endpoint() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grants.json");
    std::fs::write(
        &path,
        r#"{"schema_version":"1.1","generated_at_unix_secs":0,"entries":[
            {"name":"metadata.example","addr":"fd00:0:a9fe:a9fe::","expires_at_unix_secs":9999999999,"quals":[{"proto":"tcp","port":443}]},
            {"name":"public.example","addr":"fd00:0:0808:0808::","expires_at_unix_secs":9999999999,"quals":[{"proto":"tcp","port":443}]}
        ]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let prefixes = [crate::policy::host::Nat64Prefix::parse("fd00::/32").unwrap()];
    let kept = super::supervisor::load_grants_filtered(&path, &prefixes);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].name, "public.example");
    let (e4, _, dropped) = super::supervisor::flatten_grants(&kept, &prefixes);
    assert_eq!(dropped, 0);
    assert_eq!(e4.len(), 1);
    assert_eq!(e4[0].addr[0], u32::from_ne_bytes([8, 8, 8, 8]));
}

// --- prog::build ---------------------------------------------------------

const BPF_EXIT: u8 = 0x95;
const BPF_JA: u8 = 0x05;

fn insn_code(w: u64) -> u8 {
    w as u8
}

#[test]
fn build_terminates_and_resolves() {
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    // One deny + one allow — each verdict comes from the entry's own
    // `action` field.
    let deny = rules::RuleEntry {
        addr: [0; 4],
        mask: [0; 4],
        proto: 0,
        port_raw: 0,
        action: ACTION_DENY,
        pad: 0,
        expires_at_ns: 0,
    };
    let allow = rules::RuleEntry {
        action: ACTION_ALLOW,
        ..deny
    };
    let entries = [deny, allow];
    for kind in [ProgKind::V4Connect, ProgKind::V6Connect] {
        let insns = super::prog::build(
            kind,
            maps,
            &entries,
            4,
            false,
            super::prog::ScanConfig::NONE,
        );
        // Ends with exit; a deny path + allow tail both present —
        // count exits (allow tail + deny tail + drop tail).
        assert_eq!(insn_code(*insns.last().unwrap()), BPF_EXIT);
        let exits = insns.iter().filter(|i| insn_code(**i) == BPF_EXIT).count();
        assert_eq!(exits, 3, "expected allow/deny/drop tails ({kind:?})");
        // Every JA resolves inside the program. Offset 0 is valid: it
        // continues at the next instruction, which happens when two
        // scan-phase labels are adjacent.
        for (i, w) in insns.iter().enumerate() {
            if insn_code(*w) == BPF_JA {
                let off = ((*w >> 16) & 0xffff) as i16;
                let target = i as i64 + 1 + off as i64;
                assert!(
                    (0..insns.len() as i64).contains(&target),
                    "JA at {i} jumps out of range"
                );
            }
        }
    }
}

#[test]
fn build_binds_all_entry_count() {
    // An empty rule table still builds: rule scan is empty,
    // fall-through runs.
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    let insns = super::prog::build(
        ProgKind::V4Connect,
        maps,
        &[],
        2,
        true,
        super::prog::ScanConfig::NONE,
    );
    assert_eq!(insn_code(*insns.last().unwrap()), BPF_EXIT);
}

/// Even the largest table-shaped program must fit the legacy
/// 4096-insn bound (pre-5.2 kernels refuse `E2BIG` above it). The
/// worst static slot is both v6 pairs masked-compare plus proto and
/// port qualifiers — constant-folding on entry contents keeps the
/// maximum table below the bound.
#[test]
fn build_max_table_fits_legacy_insn_bound() {
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    // v6: partial masks on *both* word pairs + proto + port qualifiers.
    let worst6 = rules::RuleEntry {
        addr: [1, 2, 3, 4],
        mask: [u32::MAX, 0x8000_0000, u32::MAX, 0x8000_0000],
        proto: libc::IPPROTO_TCP as u32,
        port_raw: 443u16.to_be() as u32,
        action: ACTION_ALLOW,
        pad: 0,
        expires_at_ns: 0,
    };
    let entries6 = vec![worst6; rules::MAX_RULES_PER_MAP - rules::V6_ENDPOINT_SCAN_SLOTS_RESERVED];
    let ins6 = super::prog::build(
        ProgKind::V6Connect,
        maps,
        &entries6,
        rules::GRANT_SLOTS,
        false,
        super::prog::ScanConfig::NONE,
    );
    assert!(
        ins6.len() <= 4096,
        "worst-case v6 program is {} insns (> 4096 legacy bound)",
        ins6.len()
    );
    // /56 is the worst rewrite shape: its seven prefix bytes need three
    // narrow compare chunks in addition to the `u` check and extraction.
    let nat64 = crate::policy::host::Nat64Prefix::parse("2001:db8:1234::/56").unwrap();
    let nat64_entries6 = &entries6[..rules::MAX_RULES_PER_MAP
        - rules::V6_ENDPOINT_SCAN_SLOTS_RESERVED
        - rules::NAT64_STATIC_SLOTS_RESERVED_PER_PREFIX];
    let ins6_nat64 = super::prog::build(
        ProgKind::V6Connect,
        maps,
        nat64_entries6,
        rules::GRANT_SLOTS,
        false,
        super::prog::ScanConfig {
            raw_v6_deny_len: 0,
            translated_scan_start: nat64_entries6.len(),
            nat64_prefixes: std::slice::from_ref(&nat64),
        },
    );
    assert!(
        ins6_nat64.len() <= 4096,
        "worst-case v6 NAT64 program is {} insns (> 4096 legacy bound)",
        ins6_nat64.len()
    );
    // v4: a partial mask + both qualifiers.
    let worst4 = rules::RuleEntry {
        addr: [1, 0, 0, 0],
        mask: [0xffff_0000, 0, 0, 0],
        ..worst6
    };
    let entries4 = vec![worst4; rules::MAX_RULES_PER_MAP];
    let ins4 = super::prog::build(
        ProgKind::V4Connect,
        maps,
        &entries4,
        rules::GRANT_SLOTS,
        false,
        super::prog::ScanConfig::NONE,
    );
    assert!(
        ins4.len() <= 4096,
        "worst-case v4 program is {} insns (> 4096 legacy bound)",
        ins4.len()
    );
}

/// NAT64 canonicalization reads only bytes inside `user_ip6` and at
/// the RFC 6052 positions for each prefix shape. The `/96` case is a
/// regression guard: its embedded v4 is bytes 12-15 with no `u`-octet
/// skip — reading byte 16 would leave the context field.
#[test]
fn build_nat64_rewrite_uses_rfc6052_byte_positions() {
    const BPF_LDX_MEM_B: u8 = 0x71;
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    for (prefix, want) in [
        // USER_IP6 starts at ctx offset 8. Offsets below include the
        // zero `u` check where the shape has one, then the four v4
        // bytes (sorted here for comparison).
        ("2001:db8::/32", vec![12, 13, 14, 15, 16]),
        // /40 and /56 also use one narrow load for the prefix bits
        // that remain after their aligned u32/u16 compare chunks.
        ("2001:db8:1000::/40", vec![12, 13, 14, 15, 16, 17]),
        ("2001:db8:1200::/48", vec![14, 15, 16, 17, 18]),
        ("2001:db8:1234::/56", vec![14, 15, 16, 17, 18, 19]),
        ("2001:db8:1234:5678::/64", vec![16, 17, 18, 19, 20]),
        ("2001:db8:1234:5678:bc:def0::/96", vec![20, 21, 22, 23]),
    ] {
        let prefix = crate::policy::host::Nat64Prefix::parse(prefix).unwrap();
        let scan = super::prog::ScanConfig {
            raw_v6_deny_len: 0,
            translated_scan_start: 0,
            nat64_prefixes: std::slice::from_ref(&prefix),
        };
        let insns = super::prog::build(ProgKind::V6Connect, maps, &[], 0, false, scan);
        let mut offsets: Vec<i16> = insns
            .iter()
            .filter(|w| insn_code(**w) == BPF_LDX_MEM_B)
            .map(|w| ((*w >> 16) as u16) as i16)
            .collect();
        offsets.sort_unstable();
        assert_eq!(offsets, want, "prefix len {}", prefix.prefix_len());

        // The embedded bytes are copied into memory-order positions
        // 4-7 of the scan address' high-u64 stack slot (base -48), so
        // the later u64 compare needs no host-endian bit surgery.
        const BPF_STX_MEM_B: u8 = 0x73;
        let mut writes: Vec<i16> = insns
            .iter()
            .filter(|w| {
                insn_code(**w) == BPF_STX_MEM_B
                    && ((**w >> 8) as u8 & 0xf) == 10
                    && ((**w >> 12) as u8 & 0xf) == 2
            })
            .map(|w| ((*w >> 16) as u16) as i16)
            .collect();
        writes.sort_unstable();
        assert_eq!(writes, vec![-44, -43, -42, -41]);
        assert!(
            insns
                .iter()
                .any(|w| { insn_code(*w) == 0x7a && (((*w >> 16) as u16) as i16) == -48 })
        );
    }
}

/// The grant-scan seqlock is emitted only under a deny default — a
/// default-allow posture cannot be weakened by a torn grant read (the
/// verdict allows either way), so the program skips the snapshot
/// prologue and the re-verify tail entirely.
#[test]
fn build_emits_grant_seqlock_only_for_deny_default() {
    const BPF_LDDW: u8 = 0x18;
    const BPF_JSET_K: u8 = 0x45;
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    // `lddw rN, <map-fd>` — code 0x18, src=PSEUDO_MAP_FD(1), imm=fd.
    let map_loads = |insns: &[u64], fd: i32| {
        insns
            .iter()
            .filter(|w| {
                insn_code(**w) == BPF_LDDW
                    && ((**w >> 12) as u8 & 0xf) == 1
                    && (**w >> 32) as u32 as i32 == fd
            })
            .count()
    };
    let deny = super::prog::build(
        ProgKind::V4Connect,
        maps,
        &[],
        4,
        false,
        super::prog::ScanConfig::NONE,
    );
    let allow = super::prog::build(
        ProgKind::V4Connect,
        maps,
        &[],
        4,
        true,
        super::prog::ScanConfig::NONE,
    );
    // Deny default: seq map is loaded twice — the pre-scan snapshot
    // and the grant-match re-verify.
    assert_eq!(
        map_loads(&deny, 8),
        2,
        "deny-default must read the seq map twice"
    );
    assert_eq!(map_loads(&allow, 8), 0, "default-allow skips the seqlock");
    assert!(
        deny.iter().any(|w| insn_code(*w) == BPF_JSET_K),
        "deny-default must parity-test the snapshot"
    );
    assert!(
        !allow.iter().any(|w| insn_code(*w) == BPF_JSET_K),
        "default-allow has no seqlock parity test"
    );
    // Both forms still terminate normally.
    assert_eq!(insn_code(*deny.last().unwrap()), BPF_EXIT);
    assert_eq!(insn_code(*allow.last().unwrap()), BPF_EXIT);
}

/// The UDP sendmsg variants carry one extra prologue branch: a
/// `user_port == 0` (destination-less send — a connected socket's
/// `send`, or a nameless `sendmsg` the kernel fails itself) jumps
/// straight to the allow verdict without consulting the rule tables.
/// The connect variants must not have it — a connect to port 0 is a
/// real policy question, not an absent destination.
#[test]
fn build_sendmsg_allows_destinationless_send() {
    const BPF_JEQ_K: u8 = 0x15;
    let maps = ProgMaps {
        rules: 3,
        grants: 4,
        events: 5,
        stats: 6,
        seq: 8,
        clock: 7,
    };
    for (kind, want) in [
        (ProgKind::V4Connect, false),
        (ProgKind::V6Connect, false),
        (ProgKind::V4Sendmsg, true),
        (ProgKind::V6Sendmsg, true),
    ] {
        let insns = super::prog::build(kind, maps, &[], 0, false, super::prog::ScanConfig::NONE);
        // The early test is `jeq r8, 0 → Allow`, emitted immediately
        // after the `ldx r8, [ctx + USER_PORT]` load — the only JEQ on
        // r8 comparing against immediate 0 in the prologue.
        let has_port0_allow = insns.iter().any(|w| {
            insn_code(*w) == BPF_JEQ_K && ((*w >> 8) as u8 & 0xf) == 8 && ((*w >> 32) as u32) == 0
        });
        assert_eq!(
            has_port0_allow, want,
            "{kind:?}: port-0 early allow present = {want}"
        );
        assert_eq!(insn_code(*insns.last().unwrap()), BPF_EXIT);
    }
    // The sendmsg programs attach to their own attach types.
    assert_eq!(
        ProgKind::V4Sendmsg.attach_type(),
        super::sys::BPF_CGROUP_UDP4_SENDMSG
    );
    assert_eq!(
        ProgKind::V6Sendmsg.attach_type(),
        super::sys::BPF_CGROUP_UDP6_SENDMSG
    );
}

/// `/proc/<pid>/cgroup` names cgroups by their path from the v2
/// root (`0::/mcp-writ-ebpf-…`, note the leading `/`) — the
/// membership check must compare against the *rooted* path, not
/// the cgroup dir's filesystem spelling under `/sys/fs/cgroup`. A
/// sibling whose name shares a prefix (`…-1-2` vs `…-1-20`) must
/// not match either.
#[test]
fn cgroup_body_covers_rooted_and_subtree() {
    let root = "/sys/fs/cgroup";
    let dir = Path::new(root).join("mcp-writ-ebpf-1-2");
    let member = "2:memory:/docker/x\n0::/mcp-writ-ebpf-1-2\n1:cpu:/docker/x\n";
    assert!(super::runtime::cgroup_body_covers(&dir, root, member));
    let subtree = "0::/mcp-writ-ebpf-1-2/work\n";
    assert!(super::runtime::cgroup_body_covers(&dir, root, subtree));
    let prefix_sibling = "0::/mcp-writ-ebpf-1-20\n";
    assert!(!super::runtime::cgroup_body_covers(
        &dir,
        root,
        prefix_sibling
    ));
    let elsewhere = "0::/user.slice\n";
    assert!(!super::runtime::cgroup_body_covers(&dir, root, elsewhere));
    // v1-style or foreign-namespace lines never claim membership.
    let foreign = "5:cpu,cpuacct:/mcp-writ-ebpf-1-2\n";
    assert!(!super::runtime::cgroup_body_covers(&dir, root, foreign));
}

// --- capability probe refusal --------------------------------------------

#[test]
fn check_support_names_missing_capability() {
    // Only meaningful where the caller lacks the caps — under a
    // privileged test environment the probe legitimately passes.
    let eff = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|b| {
            b.lines()
                .find(|l| l.starts_with("CapEff:"))
                .and_then(|l| u64::from_str_radix(l[7..].trim(), 16).ok())
        })
        .unwrap_or(0);
    let privileged = eff & (1 << 21) != 0; // CAP_SYS_ADMIN
    match super::probe::check_support() {
        Ok(()) => {
            assert!(privileged, "unprivileged env must refuse the probe");
        }
        Err(msg) => {
            assert!(
                msg.detail.contains("cgroup")
                    || msg.detail.contains("CAP_")
                    || msg.detail.contains("bpf"),
                "diagnostic must name the missing piece: {msg}"
            );
        }
    }
}

// --- workload credential plan (privilege split) --------------------------

/// A root launch demotes to the validated invoking-user pair — the
/// workload must never keep the setup credentials.
#[test]
fn root_launch_demotes_to_sudo_pair() {
    let plan = super::spawn::plan_root_demote(Some(1000), Some(1000), |_| {
        panic!("SUDO_GID present — no passwd lookup")
    })
    .unwrap();
    assert_eq!(
        plan,
        Some(super::spawn::CredDrop {
            uid: 1000,
            gid: 1000,
            full: true
        })
    );
}

/// `PKEXEC_UID` alone supplies the uid; the primary gid falls back to
/// the passwd lookup.
#[test]
fn root_launch_uid_only_uses_passwd_gid() {
    let plan = super::spawn::plan_root_demote(Some(1000), None, |uid| {
        assert_eq!(uid, 1000);
        Ok(100)
    })
    .unwrap();
    assert_eq!(
        plan,
        Some(super::spawn::CredDrop {
            uid: 1000,
            gid: 100,
            full: true
        })
    );
}

/// No identifiable invoking user under a root launch refuses — never
/// a privileged workload by accident.
#[test]
fn root_launch_without_identity_refuses() {
    let err = super::spawn::plan_root_demote(None, Some(100), |_| Ok(100)).unwrap_err();
    assert!(err.contains("--privileged-workload"), "{err}");
    let err = super::spawn::plan_root_demote(None, None, |_| Ok(100)).unwrap_err();
    assert!(err.contains("--privileged-workload"), "{err}");
}

/// `--privileged-workload` is honored by the caller *before* this
/// planner runs — the planner itself only sees the no-opt-in shape; a
/// passwd-fallback failure refuses rather than guessing gid 0.
#[test]
fn root_launch_unresolvable_gid_refuses() {
    let err =
        super::spawn::plan_root_demote(Some(1000), None, |_| Err("no passwd".into())).unwrap_err();
    assert!(err.contains("no passwd"), "{err}");
}

/// A non-root launcher keeps its own ids with `full: false` — only
/// ambient capabilities are stripped.
#[test]
fn nonroot_launcher_self_demotes() {
    // `resolve_workload_cred` reads the real euid — under a non-root
    // test process it must return the light plan.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::geteuid() } == 0 {
        return; // root test envs exercise the demote path instead
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let euid = unsafe { libc::geteuid() };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let egid = unsafe { libc::getegid() };
    let plan = super::spawn::resolve_workload_cred(false).unwrap();
    assert_eq!(
        plan,
        Some(super::spawn::CredDrop {
            uid: euid,
            gid: egid,
            full: false
        })
    );
}
