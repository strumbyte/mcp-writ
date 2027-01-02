use super::*;
use crate::policy::{EgressProto, EgressRule};

fn probe(all_ok: bool) -> Result<ProbeReport, String> {
    Ok(ProbeReport {
        userns: all_ok,
        netns: all_ok,
        mountns: all_ok,
        pidns: all_ok,
        pidfd_open: all_ok,
        id_map: all_ok,
        proc_mount: all_ok,
        tun: all_ok,
        loopback_up: all_ok,
        route: all_ok,
        ipv6_stack: all_ok,
        ipv6: all_ok,
        failed_stage: None,
        detail: None,
    })
}

fn input<'a>(
    policy: &'a Policy,
    probe: &'a Result<ProbeReport, String>,
    upstream: Option<SocketAddr>,
    abi: u8,
) -> SelectionInput<'a> {
    input_v6(policy, probe, upstream, abi, true)
}

/// `v6_ok` drives the host-side v6 facts the gather step would have
/// measured: `false` simulates a host with no v6 route at all.
fn input_v6<'a>(
    policy: &'a Policy,
    probe: &'a Result<ProbeReport, String>,
    upstream: Option<SocketAddr>,
    abi: u8,
    v6_ok: bool,
) -> SelectionInput<'a> {
    SelectionInput {
        policy,
        probe: Some(probe),
        dns_upstream: upstream,
        landlock_abi: abi,
        native_build_err: None,
        namespaced_build_err: None,
        host_v6_reach: if v6_ok { |_| true } else { |_| false },
        host_v6_range: if v6_ok { |_, _| true } else { |_, _| false },
        host_v6_any: v6_ok,
        workload_masked: Vec::new(),
    }
}

fn upstream() -> Option<SocketAddr> {
    "10.0.0.1:53".parse().ok()
}

fn deny_all_policy() -> Policy {
    Policy::default()
}

fn bare_port_policy() -> Policy {
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("*".to_string()),
        proto: EgressProto::Tcp,
        port: Some(443),
    }];
    p
}

/// A port that is open to every destination takes no exception on native.
#[test]
fn a_deny_beside_an_open_port_needs_namespaced() {
    let mut p = bare_port_policy();
    let deny = |dest| EgressRule {
        allow: false,
        dest,
        proto: EgressProto::Any,
        port: None,
    };
    let rules = &mut p.network.outbound.egress_rules;
    rules.push(deny(EgressDest::Cidr("192.0.2.0/24".to_string())));
    let (yes, no) = (probe(true), probe(false));
    let select = |p: &Policy, pr, request| decide(request, &input(p, pr, upstream(), 8));
    let older = select(&p, &yes, LinuxMechanismRequest::Native);
    assert_eq!(older.selected, Some(LinuxNativeMechanism::Native));

    p.version = 4;
    let native = select(&p, &yes, LinuxMechanismRequest::Native);
    assert_eq!(native.selected, None);
    let found = &native.violations;
    assert!(
        found.iter().any(|v| v.contains("192.0.2.0/24")),
        "{found:?}"
    );
    let auto = select(&p, &yes, LinuxMechanismRequest::Auto);
    assert_eq!(auto.selected, Some(LinuxNativeMechanism::Namespaced));
    assert_eq!(select(&p, &no, LinuxMechanismRequest::Auto).selected, None);

    // Without the open port nothing is reachable, and the deny holds.
    p.network.outbound.egress_rules.remove(0);
    let native = select(&p, &yes, LinuxMechanismRequest::Native);
    assert_eq!(native.selected, Some(LinuxNativeMechanism::Native));
}

fn name_allow_policy() -> Policy {
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("api.example.com".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    p
}

fn udp_allow_policy() -> Policy {
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("*".to_string()),
        proto: EgressProto::Udp,
        port: Some(53),
    }];
    p
}

// --- selection table rows -------------------------------------

#[test]
fn auto_prefers_namespaced_when_capable_and_satisfiable() {
    let p = name_allow_policy();
    let pr = probe(true);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
    assert!(sel.violations.is_empty());
}

#[test]
fn unavailable_pidfd_prevents_namespaced_selection() {
    let mut report = probe(true).unwrap();
    report.pidfd_open = false;
    let probe = Ok(report);
    let policy = bare_port_policy();
    let input = input(&policy, &probe, upstream(), 8);
    let auto = decide(LinuxMechanismRequest::Auto, &input);
    assert_eq!(auto.selected, Some(LinuxNativeMechanism::Native));
    assert_eq!(auto.missing, ["pidfd_open"]);
    let explicit = decide(LinuxMechanismRequest::Namespaced, &input);
    assert_eq!(explicit.selected, None);
    assert_eq!(explicit.missing, ["pidfd_open"]);
}

/// PR-35 / D-10: a masked-/proc environment (container, nested userns)
/// fails the probe's `proc_mount` stage even when every namespace
/// feature works — `auto` must still fall back to a satisfiable
/// native, and an explicit `namespaced` request must refuse, both
/// naming `proc_mount` as the missing requirement.
#[test]
fn proc_mount_missing_selects_native_under_auto_and_refuses_explicit() {
    let p = bare_port_policy();
    let mut r = probe(true).unwrap();
    r.proc_mount = false;
    let pr = Ok(r);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert_eq!(sel.missing, vec!["proc_mount".to_string()]);
    assert!(
        sel.reason.contains("proc_mount"),
        "the auto→native reason must name the missing stage: {}",
        sel.reason
    );

    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(
        sel.selected, None,
        "explicit namespaced must refuse on the missing stage"
    );
    assert_eq!(sel.missing, vec!["proc_mount".to_string()]);
    assert!(
        sel.reason.contains("proc_mount"),
        "the refusal reason must name the missing stage: {}",
        sel.reason
    );
}

#[test]
fn auto_native_when_namespaced_missing_and_native_satisfies() {
    let p = bare_port_policy();
    let mut r = probe(true).unwrap();
    r.tun = false;
    let pr = Ok(r);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert_eq!(sel.missing, vec!["tun".to_string()]);
}

#[test]
fn auto_refuses_when_neither_satisfies() {
    // A dest-scoped allow: namespaced could satisfy it, but the
    // host lacks tun; native can never bind a destination.
    let p = name_allow_policy();
    let mut r = probe(true).unwrap();
    r.tun = false;
    let pr = Ok(r);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, None);
    assert!(!sel.violations.is_empty());
}

#[test]
fn explicit_namespaced_refuses_when_probe_missing() {
    let p = deny_all_policy();
    let mut r = probe(true).unwrap();
    r.userns = false;
    let pr = Ok(r);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert_eq!(sel.missing, vec!["userns".to_string()]);
}

#[test]
fn explicit_namespaced_refuses_probe_spawn_failure() {
    let p = deny_all_policy();
    let pr: Result<ProbeReport, String> = Err("probe spawn failed".to_string());
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert_eq!(sel.probe_err.as_deref(), Some("probe spawn failed"));
}

#[test]
fn namespaced_accepts_ipv6_policy_when_host_can_route_it() {
    // PR-26a: the route is dual-stack — an explicit v6 destination is
    // satisfiable wherever the host can route it.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("2001:db8::/32".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn namespaced_refuses_ipv6_policy_when_host_cannot_route_it() {
    // A v6 allow on a v6-less host is dead policy: the flow fails at
    // dial every time — declaring it cannot silently mean "dropped".
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("2001:db8::/32".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input_v6(&p, &pr, upstream(), 8, false),
    );
    assert_eq!(sel.selected, None);
    assert!(sel.violations.iter().any(|s| s.contains("IPv6")));
}

#[test]
fn cidr_allow_reachability_asks_the_range_not_the_network_address() {
    // A host that routes *part* of the spelled range satisfies the
    // allow — the range probe decides, not the single-address probe
    // (which fails when the range's own network address is unrouted).
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("fd12:3456::/48".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let inp = SelectionInput {
        policy: &p,
        probe: Some(&pr),
        dns_upstream: upstream(),
        landlock_abi: 8,
        native_build_err: None,
        namespaced_build_err: None,
        // The network address itself does not route; the range does.
        host_v6_reach: |_| false,
        host_v6_range: |_, _| true,
        host_v6_any: true,
        workload_masked: Vec::new(),
    };
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
    // …and the inverse still refuses: the range probe says nothing
    // inside overlaps a host route even though some address probes fine.
    let inp = SelectionInput {
        host_v6_reach: |_| true,
        host_v6_range: |_, _| false,
        ..inp
    };
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, None);
    assert!(sel.violations.iter().any(|s| s.contains("IPv6")));
}

#[test]
fn cidr_masking_to_unspecified_still_needs_a_route() {
    // `::/64` masks to `::` at load time but is not the wildcard —
    // it must pass the route-overlap probe like any other range, so
    // it stays satisfiable on a host whose only overlapping route is
    // `::1/128` even when `host_v6_any` is false.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("::/64".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let inp = SelectionInput {
        policy: &p,
        probe: Some(&pr),
        dns_upstream: upstream(),
        landlock_abi: 8,
        native_build_err: None,
        namespaced_build_err: None,
        host_v6_reach: |_| true,
        host_v6_range: |_, _| true,
        host_v6_any: false,
        workload_masked: Vec::new(),
    };
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
    // …and `::/128` — `::` alone, a range no route can cover — is
    // dead policy even on a host that carries v6 (it must not reach
    // the `host_v6_any` arm).
    let mut p128 = Policy::default();
    p128.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("::/128".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let inp = SelectionInput {
        policy: &p128,
        host_v6_range: |_, _| false,
        host_v6_any: true,
        ..inp
    };
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, None);
    assert!(sel.violations.iter().any(|s| s.contains("IPv6")));
}

#[test]
fn wildcard_cidr_still_asks_host_v6_any() {
    // `::/0` is the one range that asks "does the host carry v6 at
    // all" — every address is covered, so the range-overlap probe is
    // not consulted.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("::/0".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let inp = SelectionInput {
        policy: &p,
        probe: Some(&pr),
        dns_upstream: upstream(),
        landlock_abi: 8,
        native_build_err: None,
        namespaced_build_err: None,
        host_v6_reach: |_| false,
        host_v6_range: |_, _| false,
        host_v6_any: true,
        workload_masked: Vec::new(),
    };
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn unspecified_destinations_are_not_route_evidence() {
    // The connect path folds unspecified spellings to loopback —
    // they must never prove a destination or range reachable (the
    // data plane refuses that dial).
    for a in ["::", "0.0.0.0", "::ffff:0.0.0.0"] {
        assert!(!udp_route_probe(a.parse().unwrap()), "{a}");
    }
}

// --- v6 route-table reachability helpers -------------------------

fn v6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn v6_route_dump_line_parses_dest_and_prefix() {
    // Real fib6-dump shape: dest(32 hex) plen(2 hex) src(32) splen
    // nexthop metric refcnt use flags dev.
    assert_eq!(
        parse_v6_route(
            "fd123456000000000000000000000000 40 \
             00000000000000000000000000000000 00 \
             00000000000000000000000000000000 00000100 00000000 00000000 \
             00000001 eth0"
        ),
        Some((v6("fd12:3456::"), 0x40))
    );
    assert_eq!(
        parse_v6_route(
            "00000000000000000000000000000000 00 \
             00000000000000000000000000000000 00 \
             fe800000000000000000000000000000 00000200 00000001 00000000 \
             00000001 eth0"
        ),
        Some((Ipv6Addr::UNSPECIFIED, 0))
    );
    assert!(parse_v6_route("not a route").is_none());
    assert!(parse_v6_route("").is_none());
}

#[test]
fn v6_prefix_contains_masks_both_sides() {
    assert!(v6_prefix_contains(
        v6("fd12:3456::"),
        48,
        v6("fd12:3456:0:1::")
    ));
    assert!(!v6_prefix_contains(
        v6("fd12:3456::"),
        48,
        v6("fd12:3457::")
    ));
    // /0 contains everything; /128 is an exact match.
    assert!(v6_prefix_contains(
        Ipv6Addr::UNSPECIFIED,
        0,
        v6("2001:db8::1")
    ));
    assert!(v6_prefix_contains(v6("::1"), 128, v6("::1")));
    assert!(!v6_prefix_contains(v6("::1"), 128, v6("::2")));
}

#[test]
fn v6_range_probe_addrs_pick_the_overlap() {
    let routes = [
        (v6("fe80::"), 64),          // link-local — never evidence
        (Ipv6Addr::LOCALHOST, 128),  // real, but disjoint from the allow
        (v6("ff00::"), 8),           // multicast — never evidence
        (v6("fd12:3456:0:1::"), 64), // a /64 carved inside the allow
        (v6("2001:db8::"), 32),      // disjoint
    ];
    // `allow fd12:3456::/48`: only the carved /64 overlaps — probe
    // its network address.
    assert_eq!(
        v6_range_probe_addrs((v6("fd12:3456::"), 48), routes.into_iter()),
        vec![v6("fd12:3456:0:1::")]
    );
    // A covering route probes the range's own network address.
    assert_eq!(
        v6_range_probe_addrs((v6("fd12:3456::"), 48), [(v6("fd12::"), 16)].into_iter()),
        vec![v6("fd12:3456::")]
    );
    // A default route covers every range.
    assert_eq!(
        v6_range_probe_addrs(
            (v6("fd12:3456::"), 48),
            [(Ipv6Addr::UNSPECIFIED, 0)].into_iter()
        ),
        vec![v6("fd12:3456::")]
    );
    // A loopback route is real evidence — the proxy can dial `::1`,
    // so a range containing it is reachable just like `allow host="::1"`.
    assert_eq!(
        v6_range_probe_addrs((v6("::"), 64), [(Ipv6Addr::LOCALHOST, 128)].into_iter()),
        vec![Ipv6Addr::LOCALHOST]
    );
    // Link-local/multicast-only routes never evidence reachability.
    assert!(
        v6_range_probe_addrs(
            (v6("fd00::"), 8),
            [(v6("fe80::"), 64), (v6("ff00::"), 8)].into_iter()
        )
        .is_empty()
    );
}

#[test]
fn deny_all_still_covers_ipv6() {
    // `deny host="*"` under deny-all covers every family — v6 needs no
    // separate deny spelling to stay fail-closed.
    let p = deny_all_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input_v6(&p, &pr, upstream(), 8, false),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn explicit_native_refuses_dest_scoped_allow() {
    // proto=tcp isolates the destination-binding refusal — an
    // `any` rule would already refuse on its UDP coverage.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("api.example.com".to_string()),
        proto: EgressProto::Tcp,
        port: Some(443),
    }];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations
            .iter()
            .any(|s| s.contains("binds a destination"))
    );
}

#[test]
fn explicit_native_accepts_bare_port_tcp() {
    let p = bare_port_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
}

#[test]
fn native_refuses_udp_allow_as_dead_policy() {
    let p = udp_allow_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(sel.violations.iter().any(|s| s.contains("grants UDP")));
}

#[test]
fn native_refuses_open_posture() {
    let mut p = Policy::default();
    p.network.outbound.deny_all_others = false;
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
}

#[test]
fn namespaced_needs_upstream_for_name_allows() {
    let p = name_allow_policy();
    let pr = probe(true);
    let sel = decide(LinuxMechanismRequest::Namespaced, &input(&p, &pr, None, 8));
    assert_eq!(sel.selected, None);
    assert!(sel.violations.iter().any(|s| s.contains("host name")));
}

#[test]
fn namespaced_satisfies_name_allow_with_upstream() {
    let p = name_allow_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn auto_namespaced_capable_but_policy_unsatisfiable_falls_to_native_check() {
    // A v6 rule on a v6-less host: namespaced cannot satisfy it (the
    // allow is dead policy); the policy's dest scope means native
    // cannot either → refuse (row 3).
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("2001:db8::/32".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Auto,
        &input_v6(&p, &pr, upstream(), 8, false),
    );
    assert_eq!(sel.selected, None);
}

#[test]
fn old_kernel_landlock_blocks_native_tcp_allows() {
    let p = bare_port_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 3),
    );
    assert_eq!(sel.selected, None);
    // `allow_degraded` tolerates a *partial* ruleset, but on ABI<4
    // the TCP allow surface is not partially enforced — it is
    // silently absent. A declared control the kernel cannot apply
    // is mandatory (PR-16) and the flag must not skip it.
    let mut p2 = bare_port_policy();
    p2.sandbox.allow_degraded = true;
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p2, &pr, upstream(), 3),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations.iter().any(|v| v.contains("allow_degraded")),
        "the refusal must name the tolerated-degradation limit: {:?}",
        sel.violations
    );
    // The flag does rescue a launch with no declared net/fs
    // surface — nothing mandatory is dropped.
    let mut p3 = Policy::default();
    p3.sandbox.allow_degraded = true;
    p3.fs.read_only = vec!["/usr".to_string()];
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p3, &pr, upstream(), 3),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
}

#[test]
fn namespaced_ignores_low_abi_for_egress() {
    // Landlock <4 cannot express netport rules, but the TUN proxy
    // is the egress authority on this route — only abi==0 fs-rule
    // loss matters.
    let p = bare_port_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 3),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn inbound_listen_is_unsatisfiable_on_both() {
    let mut p = Policy::default();
    p.network.inbound.allow_listen = true;
    let pr = probe(true);
    for req in [
        LinuxMechanismRequest::Namespaced,
        LinuxMechanismRequest::Native,
    ] {
        let sel = decide(req, &input(&p, &pr, upstream(), 8));
        assert_eq!(sel.selected, None, "{req:?} must refuse inbound listen");
    }
}

#[test]
fn port53_allow_is_dead_policy_when_the_gate_is_armed() {
    // With an upstream configured the embedded gate answers every
    // :53 flow — the destination-scoped allow never evaluates.
    let p = udp_allow_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations.iter().any(|s| s.contains("port 53")),
        "expected a port-53 intercept violation, got {:?}",
        sel.violations
    );
    // With no upstream there is no gate — :53 falls to the
    // ordinary evaluator and the rule is satisfiable.
    let sel = decide(LinuxMechanismRequest::Namespaced, &input(&p, &pr, None, 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
}

#[test]
fn fs_allow_under_masked_run_is_a_violation() {
    let mut p = Policy::default();
    p.fs.read_only = vec!["/run/docker.sock".to_string()];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations.iter().any(|s| s.contains("/run")),
        "expected a masked-fs violation, got {:?}",
        sel.violations
    );
    // The same policy is expressible on the native route.
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
}

#[test]
fn fs_allow_under_replaced_proc_is_a_violation() {
    // `/proc` is not tmpfs-masked but *replaced*: init mounts a fresh
    // procfs whose objects can never be the approved ones, so the
    // grant is dead exactly like a masked-tree spelling — and the
    // screen must say so at selection instead of letting init's
    // commitment check surface it as an opaque refusal.
    let mut p = Policy::default();
    p.fs.read_only = vec!["/proc".to_string()];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations
            .iter()
            .any(|s| s.contains("/proc") && s.contains("procfs")),
        "expected a replaced-procfs violation, got {:?}",
        sel.violations
    );
    // `auto` treats the route as unsatisfiable and falls back to
    // native, which can express the grant.
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    // The same policy is expressible on the explicit native route.
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
}

#[test]
fn fs_allow_spelled_through_proc_but_resolved_outside_is_not_a_violation() {
    // `/proc/self/root` is spelled inside procfs but its approved
    // object is the filesystem root outside it. The fresh procfs does
    // not replace that object, so the grant remains expressible on the
    // namespaced route.
    let mut p = Policy::default();
    p.fs.read_only = vec!["/proc/self/root".to_string()];
    p.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&p).unwrap();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(
        sel.selected,
        Some(LinuxNativeMechanism::Namespaced),
        "a /proc spelling whose approved object resolves outside /proc must not be refused: {} — {:?}",
        sel.reason,
        sel.violations
    );
}

#[test]
fn proc_screen_uses_the_approved_resolved_base() {
    // Move the link after approval in both directions. Selection must
    // still judge the object the approval bound; the later verify /
    // commitment gates own the drift refusal.
    let scratch = tempfile::tempdir_in("/var/tmp").expect("create a non-masked fixture");
    let outside = scratch.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let link = scratch.path().join("grant-link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let spelling = link.to_str().unwrap().to_owned();
    let mut p = Policy::default();
    p.fs.read_only = vec![spelling.clone()];

    p.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&p).unwrap();
    let approved = p.grant_bindings.as_ref().unwrap();
    assert!(
        !approved
            .get(&spelling)
            .unwrap()
            .resolved
            .starts_with("/proc")
    );
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/proc", &link).unwrap();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(
        sel.selected,
        Some(LinuxNativeMechanism::Namespaced),
        "the approved outside-proc object must not be condemned by the link's later target: {} — {:?}",
        sel.reason,
        sel.violations
    );

    p.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&p).unwrap();
    let approved = p.grant_bindings.as_ref().unwrap();
    assert!(
        approved
            .get(&spelling)
            .unwrap()
            .resolved
            .starts_with("/proc")
    );
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert!(
        sel.violations
            .iter()
            .any(|s| s.contains(&spelling) && s.contains("procfs")),
        "the approved inside-proc object must stay dead even when the link later points out: {:?}",
        sel.violations
    );
}

#[test]
fn tool_fs_allow_under_masked_run_is_a_violation() {
    // Per-tool fs paths are screened the same way as policy-level
    // ones. (`/var/run` spellings are host-dependent — they flag
    // only where the symlink to /run actually exists — so the test
    // uses a literal `/run` path.)
    let mut p = Policy::default();
    let mut tool = crate::policy::ToolPolicy::named("t", true);
    tool.fs = Some(crate::policy::FsToolPolicy {
        allowed_paths: vec!["/run/app.sock".to_string()],
        ..Default::default()
    });
    p.tools = vec![tool];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations
            .iter()
            .any(|s| s.contains("tool 't'") && s.contains("/run")),
        "expected a masked-fs violation, got {:?}",
        sel.violations
    );
}

#[test]
fn disabled_tool_fs_allow_under_masked_run_is_not_a_violation() {
    // A disabled tool's fs lists never reach the ruleset — its
    // /run-rooted grant is absent policy, not dead policy, and the
    // masked-root scan must not flag it.
    let mut p = Policy::default();
    let mut tool = crate::policy::ToolPolicy::named("t", false);
    tool.fs = Some(crate::policy::FsToolPolicy {
        allowed_paths: vec!["/run/app.sock".to_string()],
        ..Default::default()
    });
    p.tools = vec![tool];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    assert!(
        sel.violations.iter().all(|s| !s.contains("tool 't'")),
        "a disabled tool's grant must not be flagged: {:?}",
        sel.violations
    );
}

#[test]
fn global_fs_listed_in_both_ro_and_rw_reports_once() {
    // The same path under `read_only` and `read_write` is one dead
    // grant, not two — the report dedupes by path.
    let mut p = Policy::default();
    p.fs.read_only = vec!["/run/app.sock".to_string()];
    p.fs.read_write = vec!["/run/app.sock".to_string()];
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p, &pr, upstream(), 8),
    );
    let hits = sel
        .violations
        .iter()
        .filter(|s| s.contains("/run/app.sock"))
        .count();
    assert_eq!(
        hits, 1,
        "deduped report expected, got: {:?}",
        sel.violations
    );
}

/// A scratch directory on a writable 9p/v9fs mount, if one exists.
/// WSL2 exposes Windows drives this way; ordinary Linux CI usually has
/// no positive case, so the test below is a no-op there.
fn unmediatable_scratch_dir() -> Option<tempfile::TempDir> {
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

/// The unmediatable-fs scan is shared verbatim by both route scans —
/// the same string lands in `namespaced_violations` and
/// `native_violations`. When `auto` refuses because *both* routes are
/// out, the merged report must carry the shared finding once, not twice.
#[test]
fn auto_refusal_reports_a_shared_dead_grant_once() {
    let Some(scratch) = unmediatable_scratch_dir() else {
        return;
    };
    let dir = scratch
        .path()
        .canonicalize()
        .unwrap_or_else(|_| scratch.path().to_path_buf());
    let mut p = Policy::default();
    p.fs.read_only = vec![dir.to_str().unwrap().to_owned()];
    let pr = probe(true);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(
        sel.selected, None,
        "a grant neither route can mediate must refuse auto: {}",
        sel.reason
    );
    let hits = sel
        .violations
        .iter()
        .filter(|s| s.contains("cannot mediate"))
        .count();
    assert_eq!(
        hits, 1,
        "the shared finding must report once, got: {:?}",
        sel.violations
    );
}

/// Both builds failing to the *identical* error is one piece of
/// evidence — the route prefixes differ, so exact-string dedup alone
/// would report the same long body twice. The merged report must carry
/// it once, as a both-routes line.
#[test]
fn auto_refusal_collapses_identical_build_errors() {
    let p = Policy::default();
    let pr = probe(true);
    let mut inp = input(&p, &pr, upstream(), 8);
    inp.namespaced_build_err = Some("a shared build failure".to_string());
    inp.native_build_err = Some("a shared build failure".to_string());
    let sel = decide(LinuxMechanismRequest::Auto, &inp);
    assert_eq!(sel.selected, None);
    assert_eq!(
        sel.violations,
        vec!["namespaced and native sandbox rule builds failed: a shared build failure"],
    );
}

/// Build errors that differ are unrelated evidence — each route's line
/// must survive the merge verbatim.
#[test]
fn auto_refusal_preserves_differing_build_errors() {
    let p = Policy::default();
    let pr = probe(true);
    let mut inp = input(&p, &pr, upstream(), 8);
    inp.namespaced_build_err = Some("namespaced-specific failure".to_string());
    inp.native_build_err = Some("native-specific failure".to_string());
    let sel = decide(LinuxMechanismRequest::Auto, &inp);
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations
            .iter()
            .any(|s| s == "namespaced sandbox rule build failed: namespaced-specific failure"),
        "the namespaced build error must survive: {:?}",
        sel.violations
    );
    assert!(
        sel.violations
            .iter()
            .any(|s| s == "native sandbox rule build failed: native-specific failure"),
        "the native build error must survive: {:?}",
        sel.violations
    );
}

/// End-to-end on a real 9p grant: both route builds genuinely fail to
/// the same unmediatable-fs error, so the merged auto refusal carries
/// the scan finding once *and* the build failure once — not the scan
/// finding once plus the build failure twice.
#[test]
fn auto_refusal_reports_shared_build_error_once_for_existing_9p_grant() {
    let Some(scratch) = unmediatable_scratch_dir() else {
        return;
    };
    let dir = scratch
        .path()
        .canonicalize()
        .unwrap_or_else(|_| scratch.path().to_path_buf());
    let mut p = Policy::default();
    p.fs.read_only = vec![dir.to_str().unwrap().to_owned()];
    // Capture the errors both route builds actually produce for this
    // grant. If either build unexpectedly succeeds here (a host whose
    // 9p mount mediates after all), there is no shared failure to
    // dedupe and the test has nothing to say.
    let Some(native_err) = super::super::linux_spawn::prepare_linux_child_sandbox(&p).err() else {
        return;
    };
    let Some(ns_err) = super::super::linux_spawn::prepare_linux_child_sandbox_namespaced(&p).err()
    else {
        return;
    };
    let pr = probe(true);
    let mut inp = input(&p, &pr, upstream(), 8);
    inp.native_build_err = Some(native_err.to_string());
    inp.namespaced_build_err = Some(ns_err.to_string());
    let sel = decide(LinuxMechanismRequest::Auto, &inp);
    assert_eq!(
        sel.selected, None,
        "a grant neither route can mediate must refuse auto: {}",
        sel.reason
    );
    let build_lines = sel
        .violations
        .iter()
        .filter(|s| s.contains("sandbox rule build"))
        .count();
    // Diagnosable with --nocapture: whether this host's two builds
    // failed to the identical error decides which shape the merged
    // report must take below.
    eprintln!(
        "9p grant build errors identical: {}",
        native_err.to_string() == ns_err.to_string()
    );
    if native_err.to_string() == ns_err.to_string() {
        assert_eq!(
            build_lines, 1,
            "the shared build failure must report once across both routes, got: {:?}",
            sel.violations
        );
        assert!(
            sel.violations
                .iter()
                .any(|s| s.starts_with("namespaced and native sandbox rule builds failed:")),
            "identical build errors must collapse to the both-routes line: {:?}",
            sel.violations
        );
    } else {
        assert_eq!(
            build_lines, 2,
            "differing build errors are unrelated evidence and must both survive: {:?}",
            sel.violations
        );
    }
}

#[test]
fn masked_fs_root_matches_only_rooted_spellings() {
    assert!(masked_fs_root("/run/x", false).is_some());
    assert!(masked_fs_root("/run/**", false).is_some());
    assert!(masked_fs_root("/run", false).is_some());
    // `.`/`..` normalization — resolves outside, stays reachable.
    assert!(masked_fs_root("/run/../etc/x", false).is_none());
    assert!(masked_fs_root("/etc/run/x", false).is_none());
    assert!(masked_fs_root("/runtime/x", false).is_none());
    // The base-path grammar treats an intra-component star as a
    // literal filename character: `/r*` is a directory spelled `r*`,
    // never the masked `/run`.
    assert!(masked_fs_root("/r*/x", false).is_none());
    // Whole-component terminal wildcards reduce to the base tree.
    assert!(masked_fs_root("/run/*", false).is_some());
    assert!(masked_fs_root("/run/*/*", false).is_some());
    // A wildcard in the root-prefix position cannot be judged
    // lexically — left to init's commitment backstop, like the wide
    // ancestors — but one *below* the matched root still names only
    // objects inside the masked tree.
    assert!(masked_fs_root("/*/x", false).is_none());
    assert!(masked_fs_root("/run/*/x", false).is_some());
    // Wide ancestors are the documented carve-out, not per-rule
    // dead policy.
    assert!(masked_fs_root("/*", false).is_none());
    assert!(masked_fs_root("/**", false).is_none());
    assert!(masked_fs_root("/", false).is_none());
    // /tmp only flags while the bind-mount path is planned.
    assert!(masked_fs_root("/tmp/x", false).is_none());
    assert!(masked_fs_root("/tmp/x", true).is_some());
    // A relative spelling is judged where the launcher's cwd lands
    // it — the test harness cwd is never inside `/run`, so an
    // app-local `run/` directory is not condemned by name alone.
    assert!(masked_fs_root("run/x", false).is_none());
}

#[test]
fn masked_grant_root_judges_proc_by_resolved_base() {
    let rooted = |spelling: &str, base: &str| {
        masked_grant_root(spelling, false, Some(std::path::Path::new(base)))
    };
    // An approved object inside the host procfs is dead however the
    // grant was spelled — including an outside alias that resolves in.
    assert!(rooted("/proc", "/proc").is_some());
    assert!(rooted("/proc/sys/**", "/proc/sys").is_some());
    assert!(rooted("/hostproc", "/proc").is_some());
    // A `/proc` spelling whose approved object escapes procfs is not
    // condemned by its lexical prefix.
    assert!(rooted("/proc/self/root", "/").is_none());
    assert!(rooted("/proc/self/root/etc", "/etc").is_none());
    assert!(rooted("/proc/../etc/x", "/etc/x").is_none());
    assert!(rooted("/procfs/x", "/procfs/x").is_none());
}

// --- PR-05: masked-workload screen ----------------------------------

/// A `workload_masked` entry as the gather step would report it —
/// `what`/`path`/`root` are fabricated directly so the decision table
/// stays host-independent.
fn masked(what: &'static str, path: &str, root: &'static str) -> MaskedWorkloadPath {
    MaskedWorkloadPath {
        what,
        path: std::path::PathBuf::from(path),
        masked: MaskedRoot {
            root,
            why: "test masked root",
        },
    }
}

fn masked_input<'a>(
    policy: &'a Policy,
    probe: &'a Result<ProbeReport, String>,
    workload_masked: Vec<MaskedWorkloadPath>,
) -> SelectionInput<'a> {
    SelectionInput {
        workload_masked,
        ..input(policy, probe, upstream(), 8)
    }
}

/// `auto`, probe-capable, native satisfiable: a workload path under a
/// masked tree makes namespaced unavailable *for this workload* — the
/// selection falls back to native and the `missing` list carries the
/// `workload_masked:<root>` token.
#[test]
fn auto_falls_back_to_native_for_masked_workload() {
    let p = bare_port_policy();
    let pr = probe(true);
    let inp = masked_input(
        &p,
        &pr,
        vec![masked("resolved executable", "/run/srv/bin", "/run")],
    );
    let sel = decide(LinuxMechanismRequest::Auto, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert_eq!(sel.missing, vec!["workload_masked:/run".to_string()]);
    assert!(
        sel.reason.contains("/run/srv/bin") && sel.reason.contains("workload_masked:/run"),
        "the auto→native reason names the masked object and token: {}",
        sel.reason
    );
}

/// An explicit `namespaced` request refuses a masked workload with
/// the object named — it never falls back to native.
#[test]
fn explicit_namespaced_refuses_masked_workload() {
    let p = bare_port_policy();
    let pr = probe(true);
    let inp = masked_input(
        &p,
        &pr,
        vec![masked("payload argument", "/tmp/srv.py", "/tmp")],
    );
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, None);
    assert_eq!(sel.missing, vec!["workload_masked:/tmp".to_string()]);
    assert!(
        sel.reason.contains("/tmp/srv.py"),
        "the refusal names the masked path: {}",
        sel.reason
    );
    assert!(
        sel.reason.contains("never falls back"),
        "the refusal keeps the no-fallback contract: {}",
        sel.reason
    );
}

/// A masked workload plus a policy native cannot satisfy refuses
/// `auto` outright — the masked screen knocks out namespaced and the
/// policy knocks out native.
#[test]
fn auto_refuses_when_masked_and_native_unsatisfiable() {
    let p = name_allow_policy(); // dest-scoped allow: native cannot bind
    let pr = probe(true);
    let inp = masked_input(
        &p,
        &pr,
        vec![masked("resolved executable", "/run/srv", "/run")],
    );
    let sel = decide(LinuxMechanismRequest::Auto, &inp);
    assert_eq!(sel.selected, None);
    assert_eq!(sel.missing, vec!["workload_masked:/run".to_string()]);
    assert!(
        sel.reason.contains("/run/srv"),
        "the reason still names the workload blocker: {}",
        sel.reason
    );
    assert!(
        !sel.violations.is_empty(),
        "the native violations record why the fallback failed"
    );
}

/// The masked screen is route-specific evidence: an explicit `native`
/// request selects native — the workload resolves there without a
/// mount namespace — while `missing` still records the token as the
/// launch's namespaced-unavailability evidence.
#[test]
fn explicit_native_ignores_masked_workload() {
    let p = bare_port_policy();
    let pr = probe(true);
    let inp = masked_input(
        &p,
        &pr,
        vec![masked("resolved executable", "/run/srv", "/run")],
    );
    let sel = decide(LinuxMechanismRequest::Native, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert_eq!(sel.missing, vec!["workload_masked:/run".to_string()]);
}

/// Two candidates under the same masked root dedupe to one
/// `workload_masked:<root>` token.
#[test]
fn masked_tokens_dedupe_by_root() {
    let p = bare_port_policy();
    let pr = probe(true);
    let inp = masked_input(
        &p,
        &pr,
        vec![
            masked("resolved executable", "/tmp/bin/srv", "/tmp"),
            masked("payload argument", "/tmp/bin/srv.py", "/tmp"),
        ],
    );
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, None);
    assert_eq!(sel.missing, vec!["workload_masked:/tmp".to_string()]);
    assert!(
        sel.reason.contains("/tmp/bin/srv"),
        "the refusal names the first masked candidate: {}",
        sel.reason
    );
}

/// Probe-missing and workload-masked coexist in `missing` — an
/// explicit namespaced refusal keeps both kinds of evidence, while
/// the reason attributes only the probe's own stages to the probe.
#[test]
fn masked_workload_coexists_with_probe_missing() {
    let p = bare_port_policy();
    let mut r = probe(true).unwrap();
    r.tun = false;
    let pr = Ok(r);
    let inp = masked_input(
        &p,
        &pr,
        vec![masked("resolved executable", "/run/srv", "/run")],
    );
    let sel = decide(LinuxMechanismRequest::Namespaced, &inp);
    assert_eq!(sel.selected, None);
    assert_eq!(
        sel.missing,
        vec!["tun".to_string(), "workload_masked:/run".to_string()]
    );
    assert!(
        sel.reason.contains("tun") && !sel.reason.contains("workload_masked"),
        "the probe attribution names only evidence the probe produced: {}",
        sel.reason
    );
}

/// `masked_namespace_root` walks the spelled path the way the
/// in-namespace lookup would — a symlink *living under* a masked
/// root hides whatever it names (the dentry never reaches the
/// workload), and a link pointing *into* one hides whatever lies
/// beneath, while a `..` pop escapes the mask legitimately. `/tmp`
/// stands in as the masked root so the fixture needs no env.
#[test]
fn masked_namespace_root_walks_spelled_traversal() {
    let tag = std::process::id();
    // Living under the masked root, pointing out: `/bin` is unmasked
    // yet the link's own dentry is hidden inside the namespace.
    let link = std::path::PathBuf::from(format!("/tmp/mcp-writ-pr05-link-{tag}"));
    std::os::unix::fs::symlink("/bin", &link).unwrap();
    assert_eq!(
        masked_namespace_root_under(&link, true).map(|m| m.root),
        Some("/tmp"),
        "a symlink under the masked root is hidden whatever it names"
    );
    assert_eq!(
        masked_namespace_root_under(&link.join("sh"), true).map(|m| m.root),
        Some("/tmp"),
        "traversal through a hidden symlink fails inside"
    );
    std::fs::remove_file(&link).unwrap();
    // `..` pops out of the covered tree — the escaped spelling
    // resolves outside the mask and is not flagged.
    assert_eq!(
        masked_namespace_root_under(std::path::Path::new("/tmp/../bin/sh"), true).map(|m| m.root),
        None,
        "`..` escapes the masked root before the hidden lookup"
    );
    // The mount root itself resolves inside (it is the tmpfs root) —
    // the flag still stands as the verdict for the object it names.
    assert_eq!(
        masked_namespace_root_under(std::path::Path::new("/tmp"), true).map(|m| m.root),
        Some("/tmp")
    );
    assert_eq!(
        masked_namespace_root_under(std::path::Path::new("/bin/sh"), true).map(|m| m.root),
        None,
        "an unmasked object is never flagged"
    );
    assert_eq!(
        masked_namespace_root_under(std::path::Path::new("/tmp"), false).map(|m| m.root),
        None,
        "the /tmp arm follows the mask decision it is given"
    );

    // Pointing into the masked root: the link lives outside but its
    // resolution steps into the covered tree.
    for outside in ["/dev/shm", "/var/tmp"] {
        let in_link = std::path::PathBuf::from(format!("{outside}/mcp-writ-pr05-in-{tag}"));
        if std::os::unix::fs::symlink("/tmp", &in_link).is_err() {
            continue; // not writable on this host — try the next spot
        }
        assert_eq!(
            masked_namespace_root_under(&in_link, true).map(|m| m.root),
            Some("/tmp"),
            "a symlink into the masked root lands on the mask"
        );
        std::fs::remove_file(&in_link).unwrap();
        // Landing *below* the mount root fails the crossing lookup
        // outright — only the mount root's own dentry exists inside.
        let sub = std::path::PathBuf::from(format!("/tmp/mcp-writ-pr05-sub-{tag}"));
        std::fs::create_dir(&sub).unwrap();
        let deep = std::path::PathBuf::from(format!("{outside}/mcp-writ-pr05-deep-{tag}"));
        std::os::unix::fs::symlink(&sub, &deep).unwrap();
        assert_eq!(
            masked_namespace_root_under(&deep.join("x"), true).map(|m| m.root),
            Some("/tmp"),
            "a component landing below the masked root is hidden"
        );
        std::fs::remove_file(&deep).unwrap();
        std::fs::remove_dir(&sub).unwrap();
        return;
    }
}

/// An exe that execs through its fd pin (`/proc/self/fd/N` inside the
/// namespace) is not a hidden object — the masked screen skips it.
/// The same path unpinned is the B-08 refusal. `/run` exists on every
/// Linux host, so no fixture file is needed.
#[test]
fn fd_exec_exe_is_not_masked_screened() {
    let unpinned = WorkloadVisibility {
        resolved_exe: Some(std::path::PathBuf::from("/run")),
        ..WorkloadVisibility::default()
    };
    assert!(
        unpinned.first_masked().is_some(),
        "an unpinned exe under /run is the masked-workload blocker"
    );
    let pinned = WorkloadVisibility {
        resolved_exe: Some(std::path::PathBuf::from("/run")),
        exe_fd_exec: true,
        ..WorkloadVisibility::default()
    };
    assert!(
        pinned.first_masked().is_none(),
        "an fd-spelled exe resolves regardless of masked trees"
    );
}

/// `exe_pin_fd_exec` mirrors `bind_launched_workload`'s outcome gate:
/// `true` exactly when a binary/entrypoint entry names the resolved
/// exe — other entries, other paths, and empty lists all leave the
/// exe on the screen.
#[test]
fn exe_pin_fd_exec_matches_identity_entries_at_the_exe() {
    use crate::policy::{HashEntry, HashType};
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("srv");
    let other = dir.path().join("other");
    std::fs::write(&exe, b"x").unwrap();
    std::fs::write(&other, b"x").unwrap();
    let entry = |hash_type: HashType, target: &std::path::Path| HashEntry {
        server_name: "s".into(),
        hash_type,
        hash_value: "sha256:0".into(),
        target: target.display().to_string(),
        approved: None,
    };
    assert!(exe_pin_fd_exec(&[entry(HashType::Binary, &exe)], &exe));
    assert!(exe_pin_fd_exec(&[entry(HashType::Entrypoint, &exe)], &exe));
    // A payload-bound entrypoint names the payload, not the exe.
    assert!(!exe_pin_fd_exec(
        &[entry(HashType::Entrypoint, &other)],
        &exe
    ));
    // Non-identity entries never bind the exe.
    assert!(!exe_pin_fd_exec(&[entry(HashType::Lockfile, &exe)], &exe));
    assert!(!exe_pin_fd_exec(&[], &exe));
}

#[test]
fn native_record_drops_dns_upstream() {
    // dns_upstream is namespaced-route evidence — a native-bound
    // record must not carry it.
    let p = bare_port_policy();
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Native,
        &input(&p, &pr, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert!(sel.to_record().dns_upstream.is_none());
    // auto→native likewise: force the native arm with a missing
    // probe stage.
    let mut r = probe(true).unwrap();
    r.tun = false;
    let pr = Ok(r);
    let sel = decide(LinuxMechanismRequest::Auto, &input(&p, &pr, upstream(), 8));
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert!(sel.to_record().dns_upstream.is_none());
    // …while a namespaced record keeps it.
    let p2 = name_allow_policy();
    let pr2 = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input(&p2, &pr2, upstream(), 8),
    );
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Namespaced));
    assert_eq!(sel.to_record().dns_upstream.as_deref(), Some("10.0.0.1:53"));
}

#[test]
fn skipped_probe_fabricates_no_evidence() {
    // An explicit `native` request never runs the namespaced
    // probe — the selection must not carry invented missing or
    // error evidence for a probe that never happened.
    let p = bare_port_policy();
    let inp = SelectionInput {
        policy: &p,
        probe: None,
        dns_upstream: upstream(),
        landlock_abi: 8,
        native_build_err: None,
        namespaced_build_err: None,
        host_v6_reach: |_| true,
        host_v6_range: |_, _| true,
        host_v6_any: true,
        workload_masked: Vec::new(),
    };
    let sel = decide(LinuxMechanismRequest::Native, &inp);
    assert_eq!(sel.selected, Some(LinuxNativeMechanism::Native));
    assert!(sel.probe.is_none() && sel.probe_err.is_none() && sel.missing.is_empty());
}

#[test]
fn refused_reasons_carry_the_real_violations() {
    // F6 — an explicit namespaced refusal must not drop the policy
    // violations just because the probe also failed.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Cidr("2001:db8::/32".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    let mut r = probe(true).unwrap();
    r.tun = false;
    let pr = Ok(r);
    let sel = decide(
        LinuxMechanismRequest::Namespaced,
        &input_v6(&p, &pr, upstream(), 8, false),
    );
    assert_eq!(sel.selected, None);
    assert!(
        sel.violations.iter().any(|s| s.contains("IPv6")),
        "probe-missing refusal must keep the policy violations"
    );
    // …and an `auto` refusal with a *capable* probe names the
    // actual namespaced violation in its reason rather than the
    // "requirement inexpressible" placeholder.
    let pr = probe(true);
    let sel = decide(
        LinuxMechanismRequest::Auto,
        &input_v6(&p, &pr, upstream(), 8, false),
    );
    assert_eq!(sel.selected, None);
    assert!(sel.reason.contains("IPv6"), "reason: {}", sel.reason);
}

// --- PR-26: legacy-dispatch dead-UDP gate -----------------------------

/// The no-selection dispatch (the in-guest runner's `linux_mechanism:
/// None` contract) must flag exactly the allows the native route can
/// never honor — UDP-covered rules under deny-all.
#[test]
fn dead_udp_allows_flags_udp_covering_rules_under_deny_all() {
    let dead = dead_udp_allows_without_selection(&udp_allow_policy());
    assert_eq!(dead.len(), 1);
    assert!(dead[0].contains("grants UDP"), "{dead:?}");
    assert!(dead[0].contains("dead policy"), "{dead:?}");

    // `proto="any"` covers UDP → dead too.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("203.0.113.5".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    assert_eq!(dead_udp_allows_without_selection(&p).len(), 1);
}

/// TCP-only allows and deny rules are not dead on the native route;
/// an open posture applies no socket pin, so a UDP allow there is
/// redundant rather than violated.
#[test]
fn dead_udp_allows_ignores_tcp_denies_and_open_posture() {
    assert!(dead_udp_allows_without_selection(&bare_port_policy()).is_empty());
    // A destination-scoped TCP-only allow is widened on the legacy
    // native route (Landlock binds the port, not the host) but is not
    // *dead* — out of this gate's scope.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: true,
        dest: EgressDest::Host("api.example.com".to_string()),
        proto: EgressProto::Tcp,
        port: Some(443),
    }];
    assert!(dead_udp_allows_without_selection(&p).is_empty());
    // A deny rule is not an allow — never flagged.
    let mut p = Policy::default();
    p.network.outbound.egress_rules = vec![EgressRule {
        allow: false,
        dest: EgressDest::Host("203.0.113.5".to_string()),
        proto: EgressProto::Any,
        port: None,
    }];
    assert!(dead_udp_allows_without_selection(&p).is_empty());
    // Open posture: the native socket pin is not applied — the UDP
    // grant is redundant, not dead.
    let mut p = udp_allow_policy();
    p.network.outbound.deny_all_others = false;
    assert!(dead_udp_allows_without_selection(&p).is_empty());
}

// --- Landlock-unmediatable filesystems ----------------------------

/// `/proc` is procfs — always Landlock-mediatable. Nonexistent and
/// mid-glob spellings are indeterminate and must not verdict.
#[test]
fn unmediatable_grant_fs_ignores_mediated_and_unknown() {
    assert_eq!(unmediatable_grant_fs("/proc"), None);
    assert_eq!(unmediatable_grant_fs("/proc/**"), None);
    assert_eq!(unmediatable_grant_fs("/definitely/not/here"), None);
    assert_eq!(unmediatable_grant_fs("/proc/*/status"), None);
}

/// The first 9p/v9fs mount on this host the test process can probe —
/// the filesystem Landlock's inode-object walk cannot match (WSL2
/// mounts Windows drives this way). Mounts whose path `statfs` cannot
/// reach (e.g. EACCES on a mount point the process cannot traverse)
/// are skipped: `unmediatable_grant_fs` could never verdict them.
fn first_pseudo_fs_mount() -> Option<String> {
    std::fs::read_to_string("/proc/mounts").ok().and_then(|m| {
        m.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let _dev = f.next()?;
            let dir = f.next()?;
            let fstype = f.next()?;
            (fstype == "9p" || fstype == "v9fs")
                .then(|| dir.replace(r"\040", " "))
                .filter(|dir| unmediatable_grant_fs(dir).is_some())
        })
    })
}

/// On a host with a real 9p mount the probe must flag it — and the
/// collector must report the declared grant as dead policy. Hosts
/// without such a mount (ordinary Linux CI) skip the positive half.
#[test]
fn unmediatable_fs_violations_flags_pseudo_fs_grants() {
    // With no Landlock at all the no-support violation already covers
    // every fs grant — this check stays silent under ABI 0.
    let mut p = Policy::default();
    p.fs.read_only.push("/proc".to_string());
    assert!(unmediatable_fs_violations(&p, 0).is_empty());
    assert!(unmediatable_fs_violations(&p, 6).is_empty());

    let Some(mnt) = first_pseudo_fs_mount() else {
        return;
    };
    assert!(unmediatable_grant_fs(&mnt).is_some());
    assert!(unmediatable_grant_fs(&format!("{mnt}/**")).is_some());
    let mut p = Policy::default();
    p.fs.read_only.push(mnt.clone());
    let v = unmediatable_fs_violations(&p, 6);
    assert_eq!(v.len(), 1);
    assert!(v[0].contains("Landlock cannot mediate"), "got: {}", v[0]);

    // An allowed tool's grant flags the same way; a disabled tool's
    // never reaches the ruleset — the builders skip it, so the
    // selection must not refuse on its behalf.
    let mut p = Policy::default();
    let mut tool = crate::policy::ToolPolicy::named("t", true);
    tool.fs = Some(crate::policy::FsToolPolicy {
        allowed_paths: vec![mnt.clone()],
        ..Default::default()
    });
    p.tools = vec![tool];
    let v = unmediatable_fs_violations(&p, 6);
    assert_eq!(v.len(), 1);
    let mut tool = crate::policy::ToolPolicy::named("t", false);
    tool.fs = Some(crate::policy::FsToolPolicy {
        allowed_paths: vec![mnt],
        ..Default::default()
    });
    p.tools = vec![tool];
    assert!(unmediatable_fs_violations(&p, 6).is_empty());
}

// --- shared Landlock ABI mandatory-control gate -----------------------
//
// `landlock_abi_violations` is the pure half of both the native
// selection's ABI check and the legacy `linux_mechanism: None`
// preflight: `allow_degraded` tolerates a weaker ruleset, never a
// declared fs grant or TCP allow the kernel cannot apply at all.

fn fs_grant_policy() -> Policy {
    let mut p = Policy::default();
    p.fs.read_only.push("/usr/**".to_string());
    p
}

#[test]
fn abi_zero_drops_declared_fs_even_when_degraded() {
    let mut p = fs_grant_policy();
    p.sandbox.allow_degraded = true;
    let v = landlock_abi_violations(&p, 0);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("mandatory controls"), "got: {}", v[0]);
}

#[test]
fn abi_zero_drops_declared_tcp_even_when_degraded() {
    let mut p = bare_port_policy();
    p.sandbox.allow_degraded = true;
    let v = landlock_abi_violations(&p, 0);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("mandatory controls"), "got: {}", v[0]);
}

#[test]
fn abi_zero_without_degraded_refuses_regardless() {
    // Even a pure deny-all policy refuses without the flag — the
    // ruleset is simply absent.
    let v = landlock_abi_violations(&deny_all_policy(), 0);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("no Landlock support"), "got: {}", v[0]);
}

#[test]
fn abi_zero_tolerates_empty_surface_under_degraded() {
    // Nothing declared → nothing dropped; degradation is tolerated.
    let mut p = deny_all_policy();
    p.sandbox.allow_degraded = true;
    assert!(landlock_abi_violations(&p, 0).is_empty());
}

#[test]
fn abi_v1_to_v3_drops_tcp_under_degraded() {
    for abi in 1..=3 {
        let mut p = bare_port_policy();
        p.sandbox.allow_degraded = true;
        let v = landlock_abi_violations(&p, abi);
        assert_eq!(v.len(), 1, "abi {abi}: {v:?}");
        assert!(v[0].contains("predates network rules"), "got: {}", v[0]);
    }
}

/// A supervisor has them then.
#[test]
fn abi_v1_to_v3_drops_no_tcp_rules_that_landlock_does_not_have() {
    let mut p = bare_port_policy();
    p.sandbox.allow_degraded = true;
    assert!(abi_violations(&p, 1, false).is_empty());
    p.sandbox.allow_degraded = false;
    assert_eq!(abi_violations(&p, 1, false).len(), 1);
}

#[test]
fn abi_v1_to_v3_keeps_fs_under_degraded() {
    // fs rights exist since ABI v1 — a declared fs grant alone is
    // still enforceable, so degradation has nothing to complain about.
    for abi in 1..=3 {
        let mut p = fs_grant_policy();
        p.sandbox.allow_degraded = true;
        assert!(landlock_abi_violations(&p, abi).is_empty(), "abi {abi}");
    }
}

#[test]
fn abi_v4_plus_declares_nothing_dropped() {
    let mut p = bare_port_policy();
    p.fs.read_only.push("/usr/**".to_string());
    p.sandbox.allow_degraded = true;
    assert!(landlock_abi_violations(&p, 4).is_empty());
    assert!(landlock_abi_violations(&p, 7).is_empty());
}
