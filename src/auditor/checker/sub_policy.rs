//! Per-tool sub-policy enforcement: fs path and network host allow/deny
//! lists, the `read_only` side-effect guard, and the secret-path overlay
//! applied to extracted argument targets.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::policy::grant_binding::GrantBindings;
use crate::policy::host::extract_host_from_url;
use crate::policy::opaque::OpaqueMatcher;
use crate::policy::prepared::ToolHit;
use crate::policy::{EgressDest, EgressProto, Policy, ToolNetworkPolicy, ToolPolicy};

use super::targets::{ExtractedTargets, collect_argument_groups, collect_argument_targets_opaque};
use super::{DenialKind, PolicyViolation};
use argument_rules::PathRules;

mod argument_rules;

/// A request-side network destination: the canonical host plus the
/// `port=`/`proto=` qualifiers the argument spelling pinned. Bare host
/// and unknown-scheme values inherit the pre-schema convention — an
/// `allow` rule only ever described TCP reachability — so they carry
/// `proto=Tcp` with no port.
struct NetTarget {
    host: String,
    port: Option<u16>,
    proto: EgressProto,
}

/// The endpoint a normal connect to one literal target reaches once the
/// deployment's configured NAT64 translation is taken into account.
fn translated_target_ip(
    host: &str,
    prefixes: &[crate::policy::host::Nat64Prefix],
) -> Option<std::net::IpAddr> {
    crate::policy::host::translated_ip_literal(host, prefixes)
}

/// URL scheme → transport. Everything not recognizably datagram-based
/// is TCP — the pre-schema `allow` contract described TCP reachability.
fn scheme_proto(scheme: &str) -> EgressProto {
    match scheme.to_ascii_lowercase().as_str() {
        "udp" | "dns" | "ntp" | "quic" | "stun" | "stuns" | "dtls" | "sip" | "sips" | "mdns"
        | "tftp" | "snmp" => EgressProto::Udp,
        _ => EgressProto::Tcp,
    }
}

/// Default destination port for a known URL scheme — the port an
/// unqualified `https://host` call actually dials, so a `port=443`
/// qualifier can be verified without an explicit `:443`.
fn scheme_default_port(scheme: &str) -> Option<u16> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "dns" => Some(53),
        "pop3" => Some(110),
        "pop3s" => Some(995),
        "ntp" => Some(123),
        "imap" => Some(143),
        "imaps" => Some(993),
        "ldap" => Some(389),
        "ldaps" => Some(636),
        "smtps" => Some(465),
        _ => None,
    }
}

fn egress_dest_matches(
    dest: &EgressDest,
    target: &NetTarget,
    prefixes: &[crate::policy::host::Nat64Prefix],
) -> bool {
    match dest {
        EgressDest::Host(h) => {
            crate::policy::host::allow_host_matches_endpoint(&target.host, h, prefixes)
        }
        EgressDest::Cidr(c) => translated_target_ip(&target.host, prefixes)
            .is_some_and(|ip| crate::policy::host::cidr_contains(c, &ip)),
        // An AF_UNIX opt-in never matches a host/IP egress target — it
        // binds a socket path, not a network flow.
        EgressDest::Unix(_) => false,
    }
}

/// Deny-side structured destination match: a deny written on either
/// the argument spelling or its translated endpoint binds the flow.
fn egress_dest_matches_written_or_endpoint(
    dest: &EgressDest,
    target: &NetTarget,
    prefixes: &[crate::policy::host::Nat64Prefix],
) -> bool {
    match dest {
        EgressDest::Host(h) => {
            crate::policy::host::deny_host_matches_written_or_endpoint(&target.host, h, prefixes)
        }
        EgressDest::Cidr(c) => {
            crate::policy::host::cidr_matches_written_or_endpoint(c, &target.host, prefixes)
        }
        EgressDest::Unix(_) => false,
    }
}

fn reject_if_secret_overlay(tool: &ToolPolicy, path: &str) -> Result<(), PolicyViolation> {
    match crate::secret_paths::overlay_denies(path) {
        Ok(()) => Ok(()),
        Err(denial) => {
            let kind = match &denial {
                crate::secret_paths::OverlayDenial::ReservedMatch(_) => DenialKind::SecretOverlay {
                    reserved_match: true,
                },
                crate::secret_paths::OverlayDenial::Rejected(_) => DenialKind::SecretOverlay {
                    reserved_match: false,
                },
                // The generic empty/NUL path refusal shares its message
                // with non-overlay producers — no overlay attribution.
                crate::secret_paths::OverlayDenial::EmptyOrNul(_) => DenialKind::Other,
            };
            Err(PolicyViolation::new(
                tool.name.clone(),
                kind,
                denial.into_reason(),
            ))
        }
    }
}

fn apply_secret_overlay(
    tool: &ToolPolicy,
    extracted: &ExtractedTargets,
) -> Result<(), PolicyViolation> {
    for path in &extracted.paths {
        reject_if_secret_overlay(tool, path)?;
    }
    for url in &extracted.urls {
        if secret_overlay_applies_to_url(url) {
            reject_if_secret_overlay(tool, url)?;
        }
    }
    Ok(())
}

/// Overlay is for filesystem arguments (`file:`, opaque `file:`, dirty
/// schemes, non-network strings). Ordinary `http(s):` URLs stay on the
/// network policy path.
fn secret_overlay_applies_to_url(url: &str) -> bool {
    crate::pathutil::starts_with_file_scheme(url)
        || crate::pathutil::is_opaque_file_uri(url)
        || crate::pathutil::uri_scheme_slot_is_dirty(url)
        || !crate::pathutil::looks_like_network_target(url)
}

/// The destinations a request names.
fn net_targets(
    tool: &ToolPolicy,
    policy: &Policy,
    extracted: &ExtractedTargets,
) -> Result<Vec<NetTarget>, PolicyViolation> {
    // Build qualified destinations: bare host/socket arguments carry the
    // pre-schema `tcp` convention with whatever `:port` they spelled;
    // URLs add their scheme's transport and default port so a `port=443`
    // qualifier verifies `https://` even without an explicit `:443`.
    let mut targets: Vec<NetTarget> = Vec::new();
    for raw in &extracted.hosts {
        let (host, port, _) = crate::policy::host::analyze_policy_host(raw);
        targets.push(NetTarget {
            host,
            port,
            proto: EgressProto::Tcp,
        });
    }
    for url in &extracted.urls {
        match extract_host_from_url(url) {
            Some(h) => {
                let (_, port, _) = crate::policy::host::analyze_policy_host(url);
                let scheme = url.split("://").next().unwrap_or_default();
                targets.push(NetTarget {
                    host: h,
                    port: port.or_else(|| scheme_default_port(scheme)),
                    proto: scheme_proto(scheme),
                });
            }
            None => {
                if tool.network.is_some()
                    || !policy.network.outbound.denied_hosts.is_empty()
                    || !policy.network.outbound.denied_cidrs.is_empty()
                    || policy.network.outbound.deny_all_others
                    || !policy.network.outbound.allowed.is_empty()
                    || !policy.network.outbound.allowed_cidrs.is_empty()
                {
                    return Err(PolicyViolation::new(
                        tool.name.clone(),
                        DenialKind::Other,
                        format!("invalid or unparseable URL '{url}' in network-restricted tool"),
                    ));
                }
            }
        }
    }
    Ok(targets)
}

/// The pieces of a `check_tool_sub_policy` pass the caller reports on:
/// `sub_policy` is the "any sub-policy ran" bit; `opaque_fields` counts
/// the tool's `arguments { opaque }` declared fields that exempted at
/// least one argument leaf from the unrecognized-argument refusal —
/// the audit detail that shows the declaration actually carried a
/// value.
pub(super) struct SubPolicyOutcome {
    pub(super) sub_policy: bool,
    pub(super) opaque_fields: usize,
}

/// Check tool-specific sub-policies (fs paths, network hosts) against request arguments,
/// and enforce global network denials.
/// Returns `true` if any sub-policy was evaluated.
pub(super) fn check_tool_sub_policy(
    json: &nojson::RawJson<'_>,
    hit: ToolHit<'_>,
    policy: &Policy,
) -> Result<SubPolicyOutcome, PolicyViolation> {
    let tool = hit.tool;
    let nat64_prefixes = match policy.network.outbound.trusted_nat64_prefixes() {
        Ok(prefixes) => prefixes,
        Err(e) => {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                format!("invalid trusted NAT64 prefix configuration: {e}"),
            ));
        }
    };
    let mut has_sub = false;
    // The tool's `arguments { opaque }` declarations: leaves under the
    // named members stay out of the unrecognized-argument refusal —
    // every other classification (path, URL, host, secret path) still
    // applies to the same values. The session's prepared index hands
    // over the matcher it built once; the standalone `&Policy` path
    // builds it here per call exactly as it always did.
    let built;
    let opaque = match hit.prepared {
        Some(p) => p.opaque.as_ref(),
        None => {
            built = OpaqueMatcher::build(&tool.opaque_fields);
            built.as_ref()
        }
    };
    let extracted = collect_argument_targets_opaque(json, opaque);
    let isolated = policy.uses_isolation();
    // Version 4 rules can name an argument. Such a tool's targets are
    // sorted by argument; the checks that do not depend on the argument
    // keep using the whole set.
    let names = if isolated {
        argument_rules::ruled_names(tool)
    } else {
        Vec::new()
    };
    let grouped;
    let whole;
    let by_argument: Vec<(Option<&str>, &ExtractedTargets)>;
    let groups: &[(Option<&str>, &ExtractedTargets)] = if names.is_empty() {
        whole = [(None, &extracted)];
        &whole
    } else {
        argument_rules::refuse_lookalikes(tool, json, &names)?;
        let sorted = collect_argument_groups(json, opaque, &names);
        if sorted.iter().any(|(_, targets)| targets.truncated) {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                "argument target extraction exceeded the work budget",
            ));
        }
        grouped = sorted;
        by_argument = grouped.iter().map(|(name, t)| (*name, t)).collect();
        &by_argument
    };
    let fs_restricted = tool.fs.as_ref().is_some_and(|fs_policy| {
        fs_policy.allow_specified
            || fs_policy.require_path.is_some()
            || !fs_policy.allowed_paths.is_empty()
            || !fs_policy.denied_paths.is_empty()
    });

    let read_only = hit.side_effect() == Some(crate::policy::SideEffect::ReadOnly);
    if read_only && (!extracted.hosts.is_empty() || !extracted.urls.is_empty()) {
        return Err(PolicyViolation::new(
            tool.name.clone(),
            DenialKind::Other,
            "side_effect=\"read_only\" forbids host/URL arguments",
        ));
    }

    // The decoy-argument hole (F66/F11/F12): a string under a key
    // outside both the selector vocabularies and the declared payload
    // fields cannot be proven a non-selector. Under any restricted
    // contract — an fs allow/deny/require rule, a tool network block,
    // `read_only`, or a global outbound rule — such a string is
    // refused rather than forwarded unchecked next to an allowed decoy.
    let net_contract = tool.network.as_ref().is_some_and(|net| {
        net.allow_specified
            || !net.allowed_hosts.is_empty()
            || !net.allowed_cidrs.is_empty()
            || !net.denied_hosts.is_empty()
            || !net.denied_cidrs.is_empty()
            || !net.egress_rules.is_empty()
    }) || read_only
        || !policy.network.outbound.denied_hosts.is_empty()
        || !policy.network.outbound.denied_cidrs.is_empty()
        || policy.network.outbound.deny_all_others
        || !policy.network.outbound.allowed.is_empty()
        || !policy.network.outbound.allowed_cidrs.is_empty();
    // An over-budget walk is unknowable the same way an unrecognized
    // selector is: the retained targets are a strict prefix, so a
    // restricted contract denies rather than authorize a partial set.
    if (fs_restricted || net_contract) && extracted.truncated {
        return Err(PolicyViolation::new(
            tool.name.clone(),
            DenialKind::Other,
            "argument target extraction exceeded the work budget",
        ));
    }
    if (fs_restricted || net_contract)
        && let Some(bad) = extracted
            .unclassified
            .iter()
            .find(|v| crate::pathutil::selector_plausible(v))
    {
        return Err(PolicyViolation::new(
            tool.name.clone(),
            DenialKind::Other,
            format!(
                "unrecognized argument '{bad}' may carry an undeclared resource \
                 selector — restricted tools accept only declared fields"
            ),
        ));
    }

    if let Some(ref fs_policy) = tool.fs {
        has_sub = true;
        if fs_restricted {
            let pathless = if isolated {
                fs_policy.require_path != Some(true) && !argument_rules::has_path_allow(fs_policy)
            } else {
                fs_policy.allows_pathless_call()
            };
            if extracted.paths.is_empty() && !pathless {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::Other,
                    super::REASON_MISSING_PATH,
                ));
            }
            for (argument, targets) in groups {
                if targets.paths.is_empty() {
                    continue;
                }
                // The policy side is fixed for the whole request — resolve
                // its patterns once instead of canonicalizing per target.
                let rules = PathRules::of(fs_policy, *argument);
                let patterns =
                    resolve_fs_patterns(tool, &rules, policy.grant_bindings.as_deref(), isolated)?;
                for path in &targets.paths {
                    authorize_one_path_prepared(tool, fs_policy, &patterns, path, isolated)?;
                }
            }
        }
    }
    // Overlay beats explicit allow. Also inspect URL-classified values:
    // percent-encoded `file:` (`%66ile://…`) must not skip path extraction.
    if policy.fs.secret_overlay {
        apply_secret_overlay(tool, &extracted)?;
        if !extracted.paths.is_empty() || !extracted.urls.is_empty() {
            has_sub = true;
        }
    }

    // Authorization ran on the normalized spelling, but the forwarded
    // request carries the raw one. When they differ (NFKC-equivalent
    // names, percent-encoded bytes, `file:` spellings) the checked path
    // and the opened path are different filesystem objects — on a
    // byte-preserving filesystem they are distinct directory entries.
    // The rule applies where an allow decision was just spent (the
    // overlay is a deny-list on the normalized form, which spelling
    // tricks cannot slip past); a restricted call must carry the
    // canonical spelling itself.
    if !extracted.noncanonical.is_empty() && fs_restricted {
        let nc = &extracted.noncanonical[0];
        return Err(PolicyViolation::new(
            tool.name.clone(),
            DenialKind::Other,
            format!(
                "path argument '{}' is not in canonical form; resend the canonical spelling '{}'",
                nc.raw, nc.normalized
            ),
        ));
    }

    let targets = net_targets(tool, policy, &extracted)?;
    let hosts: Vec<String> = targets.iter().map(|t| t.host.clone()).collect();

    for target in &targets {
        let host = &target.host;
        for denied in &policy.network.outbound.denied_hosts {
            if crate::policy::host::deny_host_matches_written_or_endpoint(
                host,
                denied,
                &nat64_prefixes,
            ) {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' denied by global network policy"),
                ));
            }
        }
        // IP layer: a literal-IP argument is also evaluated against the
        // `cidr` rules. Denies bind both the written spelling and the
        // endpoint configured NAT64 translation reaches.
        let endpoint = translated_target_ip(host, &nat64_prefixes);
        for denied in &policy.network.outbound.denied_cidrs {
            if crate::policy::host::cidr_matches_written_or_endpoint(denied, host, &nat64_prefixes)
            {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' denied by global network cidr rule '{denied}'"),
                ));
            }
        }
        // `deny_all_others` is a closed posture, not an allow-list gate:
        // with no allow rules at all it still denies every extracted
        // host — an empty allow-list is the default deny, not the
        // absence of one. In version 4 the block is a startup grant, and a
        // tool's own rules alone decide what an argument may name.
        if policy.network.outbound.deny_all_others && !isolated {
            let allowed = policy.network.outbound.allowed.iter().any(|a| {
                crate::policy::host::allow_host_matches_endpoint(host, a, &nat64_prefixes)
            }) || endpoint.is_some_and(|ip| {
                policy
                    .network
                    .outbound
                    .allowed_cidrs
                    .iter()
                    .any(|c| crate::policy::host::cidr_contains(c, &ip))
            });
            if !allowed {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' not in global outbound allow list"),
                ));
            }
        }
    }

    if let Some(ref net_policy) = tool.network {
        has_sub = true;
        // A closed inherited allow-list (deny_all_others, empty allowed) must
        // reject hosts that appear, but must not demand a host on FS-only
        // calls. `allow none` is not listed here on purpose: it governs
        // destinations that appear, it does not require the call to name
        // one — the unclassified-argument deny above is what refuses a
        // hidden selector under it.
        let requires_host_target = if isolated {
            argument_rules::has_destination_allow(net_policy)
        } else {
            !net_policy.allowed_hosts.is_empty()
                || !net_policy.denied_hosts.is_empty()
                || !net_policy.allowed_cidrs.is_empty()
                || !net_policy.denied_cidrs.is_empty()
                || !net_policy.egress_rules.is_empty()
        };
        if requires_host_target && targets.is_empty() {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                "network-restricted tool is missing a url/host target \
                 (checked url/host/uri and nested string fields)",
            ));
        }
        if names.is_empty() {
            authorize_destinations(tool, net_policy, &targets, &nat64_prefixes)?;
        } else {
            for (argument, extracted) in groups {
                let rules = argument_rules::network_rules(net_policy, *argument);
                let targets = net_targets(tool, policy, extracted)?;
                authorize_destinations(tool, &rules, &targets, &nat64_prefixes)?;
            }
        }
    } else if !hosts.is_empty()
        && (!policy.network.outbound.denied_hosts.is_empty()
            || !policy.network.outbound.denied_cidrs.is_empty())
    {
        has_sub = true;
    }

    if tool.syscalls.is_some() {
        has_sub = true;
    }

    Ok(SubPolicyOutcome {
        sub_policy: has_sub,
        opaque_fields: extracted.opaque_fields(),
    })
}

/// Check each destination against one set of tool rules.
fn authorize_destinations(
    tool: &ToolPolicy,
    net_policy: &ToolNetworkPolicy,
    targets: &[NetTarget],
    nat64_prefixes: &[crate::policy::host::Nat64Prefix],
) -> Result<(), PolicyViolation> {
    // Declared `proto=`/`port=` qualifiers are part of the contract:
    // when the block carried structured egress rules, destination
    // authorization runs against the qualified rule set, deny-first —
    // a `port=443` allow must not authorize `host:444`, and a target
    // whose qualifiers cannot be determined is not covered. The
    // borrowed rule set is `egress_rule_set()` verbatim under
    // `has_qualified` (the empty-rules projection was computed and
    // discarded here per request before).
    let qualified = &net_policy.egress_rules;
    let has_qualified = !net_policy.egress_rules.is_empty();
    for target in targets {
        let host = &target.host;
        for denied in &net_policy.denied_hosts {
            if crate::policy::host::deny_host_matches_written_or_endpoint(
                host,
                denied,
                nat64_prefixes,
            ) {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' denied by tool network sub-policy"),
                ));
            }
        }
        let endpoint = translated_target_ip(host, nat64_prefixes);
        for denied in &net_policy.denied_cidrs {
            if crate::policy::host::cidr_matches_written_or_endpoint(denied, host, nat64_prefixes) {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' denied by tool network cidr rule '{denied}'"),
                ));
            }
        }
        if has_qualified {
            // Deny rules overlap a flow whose qualifiers are unknown —
            // an unpinned port cannot prove it is not the denied one.
            let denied_qualified = qualified.iter().filter(|r| !r.allow).any(|rule| {
                egress_dest_matches_written_or_endpoint(&rule.dest, target, nat64_prefixes)
                    && rule.proto.covers(target.proto)
                    && (rule.port.is_none() || target.port.is_none() || rule.port == target.port)
            });
            if denied_qualified {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("destination '{host}' denied by qualified tool egress rule"),
                ));
            }
            let allowed_qualified = qualified.iter().filter(|r| r.allow).any(|rule| {
                egress_dest_matches(&rule.dest, target, nat64_prefixes)
                    && rule.proto.covers(target.proto)
                    && rule.port.is_none_or(|p| target.port == Some(p))
            });
            if !allowed_qualified {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!(
                        "destination '{host}' not covered by tool egress rules \
                         (proto/port qualifiers apply)"
                    ),
                ));
            }
        } else if net_policy.allow_specified
            || !net_policy.allowed_hosts.is_empty()
            || !net_policy.allowed_cidrs.is_empty()
        {
            let allowed =
                net_policy.allowed_hosts.iter().any(|a| {
                    crate::policy::host::allow_host_matches_endpoint(host, a, nat64_prefixes)
                }) || endpoint.is_some_and(|ip| {
                    net_policy
                        .allowed_cidrs
                        .iter()
                        .any(|c| crate::policy::host::cidr_contains(c, &ip))
                });
            if !allowed {
                return Err(PolicyViolation::new(
                    tool.name.clone(),
                    DenialKind::DeniedTarget,
                    format!("host '{host}' not in tool network allowed hosts"),
                ));
            }
        }
    }
    Ok(())
}

/// Tool fs allow/deny patterns resolved once per request — the policy
/// side is fixed, so canonicalizing it inside the per-target loop would
/// multiply filesystem work by the extracted target count.
pub(super) struct ResolvedFsPatterns {
    denied: Vec<String>,
    allowed: Vec<String>,
}

fn resolve_fs_patterns(
    tool: &ToolPolicy,
    rules: &PathRules<'_>,
    bindings: Option<&GrantBindings>,
    isolated: bool,
) -> Result<ResolvedFsPatterns, PolicyViolation> {
    if let Some(bindings) = bindings {
        bindings
            .verify_cwd()
            .map_err(|reason| PolicyViolation::new(tool.name.clone(), DenialKind::Other, reason))?;
    }
    let or_refuse = |pattern: &str, result: Result<String, String>| {
        result.map_err(|e| {
            PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                format!("policy path '{pattern}' could not be resolved: {e}"),
            )
        })
    };
    let unrooted =
        |pattern: &str| or_refuse(pattern, crate::pathutil::resolve_policy_pattern(pattern));
    let resolve = |pattern: &str| match bindings {
        Some(snapshot) => or_refuse(pattern, snapshot.approved_pattern(pattern)),
        // An allow of version 4 has no wildcard that differs.
        None if isolated => or_refuse(pattern, crate::pathutil::resolve_deny_names(pattern)),
        None => unrooted(pattern),
    };
    let mut denied = Vec::new();
    for pattern in &rules.denied {
        denied.push(resolve(pattern)?);
        // resolve_policy_pattern leaves any first component containing
        // '*' unrooted. Preserve its absolute-path denial as well, even
        // for a literal Unix name such as "reports*". In version 4 that is
        // a pattern in the working directory.
        if (bindings.is_some() || isolated)
            && pattern
                .split(std::path::is_separator)
                .next()
                .is_some_and(|name| matches!(name, "*" | "**") || (!isolated && name.contains('*')))
        {
            denied.push(unrooted(pattern)?);
        }
    }
    Ok(ResolvedFsPatterns {
        denied,
        allowed: rules
            .allowed
            .iter()
            .map(|pattern| resolve(pattern))
            .collect::<Result<_, _>>()?,
    })
}

/// The names `path` goes by until every link in it is followed: as written,
/// and at each link the link's own name with what is still to come. Those
/// equal to `resolved` are left out.
fn link_spellings(path: &str, resolved: &str) -> Vec<String> {
    let Ok(written) = std::path::absolute(path) else {
        return Vec::new();
    };
    let written = crate::pathutil::lexical_normalize_str(&written.to_string_lossy());
    // The next name last. `place` holds no link.
    let mut ahead = names_reversed(Path::new(&written));
    let mut place = PathBuf::new();
    let mut names = vec![written];
    while let Some(name) = ahead.pop() {
        if name == ".." {
            place.pop();
            continue;
        }
        if name == "." {
            continue;
        }
        let next = place.join(&name);
        // A drive or the root.
        if next.file_name().is_none() {
            place = next;
            continue;
        }
        match std::fs::read_link(&next) {
            // More than any system follows.
            Ok(_) if names.len() > MAX_LINKS => break,
            Ok(target) => {
                // Windows may know the folder by a short name too.
                let mut spelled = place.canonicalize().unwrap_or_else(|_| place.clone());
                spelled.push(&name);
                spelled.extend(ahead.iter().rev());
                names.push(crate::pathutil::to_match_string(&spelled));
                ahead.extend(names_reversed(&target));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => place = next,
        }
    }
    names.retain(|name| name != resolved);
    names
}

const MAX_LINKS: usize = 64;

fn names_reversed(path: &Path) -> Vec<OsString> {
    let names = path.components().rev();
    names.map(|name| name.as_os_str().to_owned()).collect()
}

fn authorize_one_path_prepared(
    tool: &ToolPolicy,
    fs_policy: &crate::policy::FsToolPolicy,
    patterns: &ResolvedFsPatterns,
    path: &str,
    isolated: bool,
) -> Result<(), PolicyViolation> {
    let effective = match crate::pathutil::normalize_fs_argument(path) {
        Ok(normalized) => normalized,
        Err(e) => {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                format!("path '{path}' could not be normalized: {e}"),
            ));
        }
    };
    let resolved = crate::pathutil::resolve_for_authorization(&effective).map_err(|e| {
        PolicyViolation::new(
            tool.name.clone(),
            DenialKind::Other,
            format!("path '{path}' could not be resolved: {e}"),
        )
    })?;

    let matches_pattern = |pattern: &str| crate::pathutil::path_matches_lexical(&resolved, pattern);
    // Version 4 denies a link by its own name too, as the OS rules do.
    let names = if isolated {
        link_spellings(&effective, &resolved)
    } else {
        Vec::new()
    };

    for denied in &patterns.denied {
        // Version 4 reads `**` as any number of folders wherever it stands,
        // and `*.pem` as a pattern, like the OS rules made from the same
        // deny. The older versions know `**` only at the end.
        let covers = |path: &str| {
            crate::policy::validator::deny_covers(
                denied,
                path,
                crate::execution::TargetOs::host(),
                crate::policy::validator::DenyNames::Partial,
            )
        };
        let covered = isolated && (covers(&resolved) || names.iter().any(|name| covers(name)));
        if covered || matches_pattern(denied) {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::DeniedTarget,
                format!("path '{path}' (resolved '{resolved}') denied by tool fs sub-policy"),
            ));
        }
    }
    if fs_policy.allow_specified || !fs_policy.allowed_paths.is_empty() {
        let mut allowed = false;
        for pattern in &patterns.allowed {
            if matches_pattern(pattern) {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::DeniedTarget,
                format!("path '{path}' (resolved '{resolved}') not in tool fs allowed paths"),
            ));
        }
    }
    Ok(())
}

/// Test-only convenience — the sole caller is a unix-only symlink
/// regression test.
#[cfg(all(test, unix))]
pub(super) fn authorize_one_path(
    tool: &ToolPolicy,
    fs_policy: &crate::policy::FsToolPolicy,
    path: &str,
) -> Result<(), PolicyViolation> {
    let patterns = resolve_fs_patterns(tool, &PathRules::of(fs_policy, None), None, false)?;
    authorize_one_path_prepared(tool, fs_policy, &patterns, path, false)
}

/// Normalize a path string by resolving `.` and `..` segments.
#[cfg(test)]
pub(super) fn normalize_path(path: &str) -> String {
    crate::pathutil::lexical_normalize_str(path)
}

/// Check if a file path matches a policy path pattern.
#[cfg(test)]
pub(super) fn path_matches(path: &str, pattern: &str) -> bool {
    crate::pathutil::path_matches(path, pattern)
}
