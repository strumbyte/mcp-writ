//! IP-layer evaluator — the policy's static CIDR/literal rules, in the
//! same order `dnsgate::name_policy` decides the name layer.
//!
//! Every IP-layer enforcement point evaluates the same verdict function:
//! `unotify`'s supervisor sees the full flow tuple from a `connect(2)`
//! notification (`sockaddr` destination + `SO_PROTOCOL` transport), the PR-09
//! namespaced proxy sees it from intercepted packets, and the PR-11 macOS
//! CONNECT proxy sees it from the `CONNECT` authority. The evaluator
//! therefore enforces the structured egress rules *with* their
//! `proto=`/`port=` qualifiers — a `proto=udp` allow never covers a TCP
//! connect, and a `port=443` rule covers only 443. What a given consumer
//! still cannot see is caller context: unconnected `sendto`/`sendmsg`
//! datagrams are invisible to the `connect(2)` supervisor, DNS names
//! never reach this layer — they arrive through the TTL-scoped grant
//! path instead.

use std::net::IpAddr;

use crate::policy::OutboundPolicy;
use crate::policy::host;
use crate::policy::{EgressDest, EgressProto};

/// One connect verdict — `rule` is the matching policy text when one
/// exists, `decision` the `sandbox.network_denied` vocabulary
/// (`deny-host`/`deny-cidr`/`not-allowed`, mirroring
/// `dnsgate::name_policy::DenyReason::decision`).
#[derive(Debug, PartialEq, Eq)]
pub enum IpVerdict {
    Allow {
        basis: &'static str,
        rule: Option<String>,
    },
    Deny {
        decision: &'static str,
        rule: Option<String>,
    },
}

/// What an allow rule's destination binds at the IP layer.
enum AllowDest {
    /// `Host("*")` — every destination (a scoped wildcard rule or a
    /// bare-port `allow host="443"`).
    Any,
    /// `Host(<ip-literal>)` — an exact address.
    Literal(IpAddr),
    /// `Cidr(<addr/prefix>)`.
    Cidr(String),
    /// `Host(<name>)` — inert here: a connect arrives as an address,
    /// never a name. DNS-derived grants carry the name rule's scope.
    Name,
}

impl AllowDest {
    fn matches(&self, dest: &IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(ip) => ip == dest,
            Self::Cidr(cidr) => host::cidr_contains(cidr, dest),
            Self::Name => false,
        }
    }

    fn basis(&self) -> &'static str {
        match self {
            Self::Cidr(_) => "allow-cidr",
            _ => "allow-host",
        }
    }
}

/// Which consumer built the evaluator — only controls which
/// capability warnings are emitted, never the verdicts.
/// `#[allow(dead_code)]`: each variant is constructed only on the OS
/// whose consumer exists (Linux unotify/namespaced, macOS proxy).
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
enum Context {
    Unotify,
    Namespaced,
    /// The loopback CONNECT proxy: every outbound TCP flow in the sandbox
    /// is pinned to the proxy by SBPL or an AppContainer, so *all* TCP egress
    /// is evaluated — but UDP has no CONNECT equivalent and is fully
    /// kernel-denied, so UDP-capable allow rules stay unenforced.
    ConnectProxy,
}

/// One allow rule projected for flow checks — destination matcher plus
/// the `proto`/`port` qualifiers.
struct AllowRule {
    dest: AllowDest,
    proto: EgressProto,
    port: Option<u16>,
    /// The rule text as audit spells it (`describe()`).
    text: String,
}

/// The IP-layer half of `OutboundPolicy`, pre-projected for the
/// supervisor: denies stay protocol/port-blind (the grammar rejects
/// qualifiers on `deny`), allows keep their qualifiers so the verdict
/// enforces exactly what was declared.
pub struct IpLayerEvaluator {
    ctx: Context,
    deny_all_others: bool,
    denied_any: bool,
    /// `(match address, audit rule text)` — one row per declared literal
    /// plus one per endpoint a translation-space literal names
    /// (`host::deny_literal_endpoint`): the suffix bits of a NAT64
    /// spelling carry no endpoint identity, so the deny binds the
    /// embedded endpoint in every spelling the flow can arrive.
    denied_literals: Vec<(IpAddr, String)>,
    denied_cidrs: Vec<String>,
    allows: Vec<AllowRule>,
    nat64_prefixes: Vec<host::Nat64Prefix>,
    /// Whether the CONNECT proxy keeps to addresses outside protected space
    /// unless a rule names them.
    only_public: bool,
}

impl IpLayerEvaluator {
    /// Build the evaluator from the structured rule set
    /// ([`OutboundPolicy::egress_rules`] — stored or derived). Deny
    /// rules are protocol/port-blind by grammar; allow rules keep
    /// `proto`/`port` so a qualifier narrows rather than widens.
    #[cfg(target_os = "linux")]
    pub fn new(outbound: &OutboundPolicy) -> Result<Self, String> {
        Self::build(outbound, Context::Unotify)
    }

    /// PR-09 variant for the namespaced TUN proxy: the datagram
    /// warning does not apply — the proxy *does* see every datagram,
    /// which is exactly why it exists.
    #[cfg(target_os = "linux")]
    pub fn new_namespaced(outbound: &OutboundPolicy) -> Result<Self, String> {
        Self::build(outbound, Context::Namespaced)
    }

    /// PR-11 variant for the loopback CONNECT proxy: the sandbox
    /// pins all outbound TCP to the proxy, so every TCP connect is
    /// evaluated — but UDP has no proxy path at all (the sandbox
    /// denies it outright), so a UDP-capable allow rule is dead policy
    /// rather than a visibility gap and the warning says so.
    #[cfg(any(target_os = "macos", windows, test))]
    pub fn new_connect_proxy(outbound: &OutboundPolicy) -> Result<Self, String> {
        Self::build(outbound, Context::ConnectProxy)
    }

    /// For a policy that opens every destination, private addresses too,
    /// where only the proxy stands between it and the process.
    #[cfg(any(target_os = "macos", windows, test))]
    pub fn with_private_addresses(self) -> Self {
        Self {
            only_public: false,
            ..self
        }
    }

    fn build(outbound: &OutboundPolicy, ctx: Context) -> Result<Self, String> {
        let nat64_prefixes = outbound.trusted_nat64_prefixes()?;
        // A `deny host=` on a name (or wildcard suffix) is inert at this
        // layer — a connect arrives as an address, never a hostname, and
        // grants only ever *allow*. Say so instead of leaving the rule
        // looking enforced.
        let name_only_denies: Vec<&str> = outbound
            .denied_hosts
            .iter()
            .map(String::as_str)
            .filter(|h| *h != "*" && !host::host_is_ip_literal(h))
            .collect();
        if !name_only_denies.is_empty() {
            match ctx {
                Context::ConnectProxy => tracing::warn!(
                    rules = ?name_only_denies,
                    "deny host rules on names are name-layer only — the IP \
                     layer never sees a hostname, so they are not in this \
                     table; the CONNECT proxy's name layer evaluates them \
                     per CONNECT authority"
                ),
                _ => tracing::warn!(
                    rules = ?name_only_denies,
                    "deny host rules on names are name-layer only — the IP layer \
                     never sees a hostname, so they stay unenforced here; dns-gate \
                     is the name-layer enforcement point"
                ),
            }
        }
        let mut allows = Vec::new();
        let mut udp_capable = false;
        for rule in outbound.egress_rules() {
            if !rule.allow {
                continue;
            }
            let dest = match &rule.dest {
                EgressDest::Host(h) if h == "*" => AllowDest::Any,
                EgressDest::Host(h) => match h.parse::<IpAddr>() {
                    Ok(ip) => AllowDest::Literal(ip),
                    Err(_) => AllowDest::Name,
                },
                EgressDest::Cidr(c) => AllowDest::Cidr(c.clone()),
                // AF_UNIX opt-ins bind socket paths — they never mint
                // an IP-layer allow rule.
                EgressDest::Unix(_) => continue,
            };
            if rule.proto.covers(EgressProto::Udp) {
                udp_capable = true;
            }
            allows.push(AllowRule {
                dest,
                proto: rule.proto,
                port: rule.port,
                text: rule.describe(),
            });
        }
        // A `allow host=<name>` is minted into an *address* grant at
        // DNS resolution — connect(2) and the packet path see only the
        // IP, so every service co-hosted on a resolved address is
        // authorized with it (SNI/Host is not verified). Say so once
        // per evaluator instead of representing name authorization as
        // exact; only the CONNECT proxy binds authority to the name.
        if allows.iter().any(|r| matches!(r.dest, AllowDest::Name)) {
            match ctx {
                Context::ConnectProxy => {}
                _ => tracing::warn!(
                    "allow host=<name> rules authorize the resolved *addresses* — \
                     co-hosted services on those IPs share the grant (the \
                     sockaddr layer cannot verify SNI/authority); name-exact \
                     enforcement needs the CONNECT proxy"
                ),
            }
        }
        if udp_capable {
            match ctx {
                Context::Unotify => tracing::warn!(
                    "a UDP-capable allow rule exists (proto=udp/any or a \
                     UDP-scoped grant) — connect(2) is supervised per flow, \
                     but unconnected sendto/sendmsg datagrams are not \
                     visible to this layer (documented unotify limitation)"
                ),
                Context::ConnectProxy => tracing::warn!(
                    "a UDP-capable allow rule exists (proto=udp/any) — the \
                     CONNECT proxy terminates TCP only and the sandbox \
                     denies all UDP egress, so this rule's UDP coverage is \
                     unenforced on this path"
                ),
                Context::Namespaced => {}
            }
        }
        // An `allow` on a NAT64/v4-mapped *spelling* can never match at
        // all: allows judge only the endpoint the flow reaches, and a
        // flow to the spelling reaches the embedded endpoint — never
        // the written spelling — while spellings extraction refuses
        // (a nonzero `u` octet) are different bit patterns the exact
        // literal does not cover either. Say so: the operator almost
        // certainly meant the endpoint.
        let spelling_allows: Vec<IpAddr> = allows
            .iter()
            .filter_map(|r| match r.dest {
                AllowDest::Literal(ip) if host::translated_endpoint(ip, &nat64_prefixes) != ip => {
                    Some(ip)
                }
                _ => None,
            })
            .collect();
        if !spelling_allows.is_empty() {
            tracing::warn!(
                rules = ?spelling_allows,
                "allow host rules on translation spellings can never match — \
                 allows judge only the endpoint the flow reaches, and a flow \
                 to the spelling reaches the embedded endpoint, never the \
                 written spelling; write the embedded IPv4 endpoint as the \
                 literal/CIDR allow instead"
            );
        }
        // A literal deny on a translation spelling binds the embedded
        // endpoint the spelling *names*, not just the bit-exact written
        // form — a suffix variant or the plain v4 endpoint is the same
        // destination (RFC 6052 suffix bits carry no identity). Exact
        // literals load first so a directly declared endpoint wins audit
        // attribution over a spelling's expansion row; a literal whose
        // nonzero `u` octet refuses extraction gets no expansion row at
        // all, so the exact row remains its only binding.
        let literals: Vec<IpAddr> = outbound
            .denied_hosts
            .iter()
            .filter_map(|h| h.parse::<IpAddr>().ok())
            .collect();
        let mut denied_literals: Vec<(IpAddr, String)> = Vec::new();
        for ip in literals.iter().copied() {
            if !denied_literals.iter().any(|(a, _)| *a == ip) {
                denied_literals.push((ip, ip.to_string()));
            }
        }
        for ip in literals {
            if let Some(ep) = host::deny_literal_endpoint(ip, &nat64_prefixes)
                && !denied_literals.iter().any(|(a, _)| *a == ep)
            {
                denied_literals.push((ep, ip.to_string()));
            }
        }
        Ok(Self {
            ctx,
            deny_all_others: outbound.deny_all_others,
            denied_any: outbound.denied_hosts.iter().any(|d| d == "*"),
            denied_literals,
            denied_cidrs: outbound.denied_cidrs.clone(),
            allows,
            nat64_prefixes,
            only_public: matches!(ctx, Context::ConnectProxy),
        })
    }

    /// Trusted site-specific NAT64 prefixes this evaluator canonicalizes.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the dns-gate launch wiring is Linux-only
    pub(crate) fn nat64_prefixes(&self) -> &[host::Nat64Prefix] {
        &self.nat64_prefixes
    }

    /// The endpoint this consumer's verdict binds `dest` to. A
    /// supervised `connect(2)` (and the namespaced packet path)
    /// connects to the `sockaddr` as written — the judged address is
    /// the kernel's fold plus every operator-declared NAT64 translation
    /// ([`host::translated_endpoint`]). The CONNECT proxy *dials* the
    /// destination itself, so its judged address additionally unwraps
    /// the well-known NAT64 prefix ([`host::dialed_endpoint_with_prefixes`]).
    /// Grants key on this same form, so a synthesized answer mints a
    /// grant on the endpoint every downstream lookup uses.
    pub(crate) fn judged_endpoint(&self, dest: IpAddr) -> IpAddr {
        match self.ctx {
            Context::ConnectProxy => {
                host::dialed_endpoint_with_prefixes(dest, &self.nat64_prefixes)
            }
            _ => host::translated_endpoint(dest, &self.nat64_prefixes),
        }
    }

    /// Decide one connect. `proto`/`port` are the socket's transport
    /// and the `sockaddr` destination port; `grant_names` are the live
    /// dynamic-grant names covering the judged endpoint for audit,
    /// `grant_covered` whether any of those grants' qualifiers
    /// authorize this (proto, port) flow. Deny always precedes allow
    /// — a denied rule wins over every allow source, grants included.
    ///
    /// `dest` is judged as the endpoint its flow actually reaches
    /// (`Self::judged_endpoint`). Deny rules bind on *every*
    /// spelling of the destination — a `deny` on the written spelling
    /// and a `deny` on the endpoint it unwraps to both win, and a
    /// `deny` written on a translation spelling additionally binds the
    /// embedded endpoint that spelling *names* (`host::deny_literal_endpoint`),
    /// so neither a suffix variant nor the plain v4 endpoint form steps
    /// around it. Allow rules, grants, and the posture judge only the
    /// endpoint the flow reaches — an `allow` never covers a spelling
    /// whose reached endpoint the rule did not declare.
    ///
    /// A DNS-derived grant never authorizes a *protected* endpoint
    /// (`host::endpoint_is_protected`: loopback, link-local metadata,
    /// RFC1918, CGNAT, ULA, multicast, ...): name authority converts to
    /// address authority only for destinations the operator could have
    /// meant. An explicit literal/CIDR `allow` covering the endpoint —
    /// matched above the grant branch — is the sole opt-in.
    pub fn evaluate(
        &self,
        dest: &IpAddr,
        proto: EgressProto,
        port: u16,
        grant_names: &[String],
        grant_covered: bool,
    ) -> IpVerdict {
        let endpoint = self.judged_endpoint(*dest);
        if self.denied_any {
            return IpVerdict::Deny {
                decision: "deny-host",
                rule: Some("*".to_string()),
            };
        }
        for spelled in std::iter::once(dest).chain((endpoint != *dest).then_some(&endpoint)) {
            if let Some((_, text)) = self.denied_literals.iter().find(|(a, _)| a == spelled) {
                return IpVerdict::Deny {
                    decision: "deny-host",
                    rule: Some(text.clone()),
                };
            }
            if let Some(rule) = self
                .denied_cidrs
                .iter()
                .find(|c| host::cidr_contains(c, spelled))
            {
                return IpVerdict::Deny {
                    decision: "deny-cidr",
                    rule: Some(rule.clone()),
                };
            }
        }
        let protected = host::endpoint_is_protected_with_prefixes(&endpoint, &self.nat64_prefixes);
        // A CONNECT-proxy flow into protected space (RFC1918, ULA,
        // CGNAT, link-local, ...) needs an *enumerated* address opt-in —
        // a literal or CIDR `allow`. A bare `allow host="*"` does not name
        // the LAN, so the wildcard cannot carry a name-allowed flow into
        // private space (an allowed name must never resolve into the LAN
        // unless the operator spelled the range). It is passed over rather
        // than refused here, so that it hides no rule that names the
        // address; without one, the flow is refused below.
        let names_too_little =
            |r: &AllowRule| self.only_public && protected && matches!(r.dest, AllowDest::Any);
        if let Some(rule) = self.allows.iter().find(|r| {
            r.dest.matches(&endpoint)
                && r.proto.covers(proto)
                && r.port.is_none_or(|p| p == port)
                && !names_too_little(r)
        }) {
            return IpVerdict::Allow {
                basis: rule.dest.basis(),
                rule: Some(rule.text.clone()),
            };
        }
        if grant_covered && protected {
            // A DNS-derived grant converts *name* authority into
            // address authority the operator never enumerated — it
            // must never reach protected space (loopback, link-local
            // cloud metadata, RFC1918, CGNAT, ULA, ...). Only an
            // explicit literal/CIDR `allow` — evaluated above — opts
            // such an endpoint in. Under the open posture the flow is
            // authorized anyway, so the honest basis is `open`; under
            // default-deny the grant gives no authority and the flow
            // refuses as `protected-endpoint`. The CONNECT proxy
            // refuses unconditionally — it is the *only* TCP path for
            // a name-allowed workload, so a resolvable-to-LAN name
            // there is the SSRF hole itself, whatever the posture.
            return if self.deny_all_others || self.only_public {
                IpVerdict::Deny {
                    decision: "protected-endpoint",
                    rule: None,
                }
            } else {
                IpVerdict::Allow {
                    basis: "open",
                    rule: None,
                }
            };
        }
        if grant_covered {
            return IpVerdict::Allow {
                basis: "allowlist-grant",
                rule: Some(grant_names.join(",")),
            };
        }
        // The CONNECT proxy never dials protected space on `open`
        // posture either — the same SSRF hole, no grant needed.
        if self.only_public && protected {
            return IpVerdict::Deny {
                decision: "protected-endpoint",
                rule: None,
            };
        }
        if self.deny_all_others {
            return IpVerdict::Deny {
                decision: "not-allowed",
                rule: None,
            };
        }
        IpVerdict::Allow {
            basis: "open",
            rule: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::EgressRule;
    use crate::policy::host::{dialed_endpoint, socket_endpoint};

    #[test]
    fn socket_endpoint_folds_only_what_the_kernel_folds() {
        // v4-mapped v6 collapses to the v4 socket destination — the
        // kernel's own fold (`to_canonical`, the same one the
        // `sockaddr` inspection applies).
        for (spelled, endpoint) in [
            ("::ffff:8.8.8.8", "8.8.8.8"),
            ("::ffff:7f00:1", "127.0.0.1"),
        ] {
            assert_eq!(
                socket_endpoint(spelled.parse().unwrap()),
                endpoint.parse::<IpAddr>().unwrap(),
                "{spelled} must fold to {endpoint}"
            );
        }
        // NAT64/6to4/Teredo spellings connect as the v6 they are
        // written — translation happens downstream of the socket, so
        // the supervised destination is the v6 itself.
        for ip in [
            "64:ff9b::808:808",
            "2002:0808:0808::",
            "2001:0000::f7f7:f7f7",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "fd00::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert_eq!(socket_endpoint(parsed), parsed, "{ip} must not fold");
        }
    }

    #[test]
    fn dialed_endpoint_unwraps_only_the_nat64_well_known_prefix() {
        // The proxy is the translator for a WKP spelling — the last
        // 32 bits really are the endpoint its dial reaches.
        for (spelled, endpoint) in [
            ("64:ff9b::8.8.8.8", "8.8.8.8"),
            ("64:ff9b::cb00:7105", "203.0.113.5"),
            ("::ffff:8.8.8.8", "8.8.8.8"),
        ] {
            assert_eq!(
                dialed_endpoint(spelled.parse().unwrap()),
                endpoint.parse::<IpAddr>().unwrap(),
                "{spelled} must unwrap to {endpoint}"
            );
        }
        // 6to4/Teredo embed a router's or client's v4 — never the TCP
        // endpoint — so the dial (and the verdict) sees the v6 as
        // written.
        for ip in [
            "2002:0808:0808::",
            "2002:cb00:7105::",
            "2001:0000::f7f7:f7f7",
            "2001:0000::",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert_eq!(dialed_endpoint(parsed), parsed, "{ip} must not unwrap");
        }
    }

    #[test]
    fn evaluate_denies_the_embedded_v4_endpoint() {
        // The proxy dials the NAT64-embedded v4 — a deny on that
        // endpoint must win on the spelling, exactly as it does for
        // v4-mapped and v4 forms.
        let outbound = OutboundPolicy {
            denied_cidrs: vec!["203.0.113.0/24".to_string()],
            denied_hosts: vec!["192.0.2.7".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        for dest in [
            "64:ff9b::cb00:7105", // NAT64 of 203.0.113.5
            "::ffff:203.0.113.5",
            "203.0.113.5",
        ] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-cidr",
                        ..
                    }
                ),
                "{dest} must hit the embedded v4's deny-cidr"
            );
        }
        let verdict = ev.evaluate(
            &"64:ff9b::c000:207".parse().unwrap(), // NAT64 of 192.0.2.7
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-host",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_binds_denies_on_every_spelling() {
        // A deny written on the *translation spelling* still fires
        // when the judged endpoint unwraps past it — `deny
        // cidr="64:ff9b::/96"` forbids the translated path itself.
        let outbound = OutboundPolicy {
            denied_cidrs: vec!["64:ff9b::/96".to_string(), "2002::/16".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        for dest in ["64:ff9b::808:808", "2002:0808:0808::"] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-cidr",
                        ..
                    }
                ),
                "{dest} must hit the deny written on its own spelling"
            );
        }
    }

    #[test]
    fn evaluate_literal_deny_on_translation_spelling_binds_the_named_endpoint() {
        // A `deny host=` on a NAT64 spelling names the embedded
        // endpoint — RFC 6052 suffix bits carry no identity — so the
        // exact spelling, every suffix variant, and the plain v4
        // endpoint all bind. Without this a workload on a NAT64-only
        // network steps around the deny merely by varying the suffix.
        let outbound = OutboundPolicy {
            denied_hosts: vec!["2001:db8:808:808::".to_string()], // embeds 8.8.8.8
            deny_all_others: false,
            nat64_prefixes: vec!["2001:db8::/32".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        for dest in [
            "2001:db8:808:808::",     // the exact written spelling
            "2001:db8:808:808::1",    // suffix variant — same endpoint
            "2001:db8:808:808::ffff", // suffix variant — same endpoint
            "8.8.8.8",                // the plain v4 endpoint it names
        ] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-host",
                        ..
                    }
                ),
                "{dest} must hit the endpoint-binding deny, got {verdict:?}"
            );
        }
        // The audit attribution is the declared spelling even when the
        // match came through the endpoint expansion.
        let verdict = ev.evaluate(
            &"8.8.8.8".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert_eq!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-host",
                rule: Some("2001:db8:808:808::".to_string()),
            }
        );
        // Different endpoints and extraction-refusing spellings do not bind.
        for dest in [
            "2001:db8:808:809::",     // embeds 8.8.8.9 — not the named endpoint
            "2001:db8:808:808:100::", // nonzero `u` octet — extraction refuses
            "8.8.4.4",
        ] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(verdict, IpVerdict::Allow { .. }),
                "{dest} must not be denied by the 8.8.8.8-binding rule, got {verdict:?}"
            );
        }
    }

    #[test]
    fn evaluate_literal_deny_on_mapped_spelling_binds_the_folded_endpoint() {
        // `::ffff:a.b.c.d` is the kernel's own fold — the spelling never
        // has an identity separate from the v4 endpoint on any path.
        let outbound = OutboundPolicy {
            denied_hosts: vec!["::ffff:8.8.8.8".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        for dest in ["::ffff:8.8.8.8", "8.8.8.8"] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-host",
                        ..
                    }
                ),
                "{dest} must hit the mapped-spelling deny, got {verdict:?}"
            );
        }
    }

    #[test]
    fn literal_deny_matrix_agrees_between_helper_and_evaluator() {
        // The two deny-matching implementations — `host::deny_host_matches_written_or_endpoint`
        // (Auditor / DNS gate) and this evaluator's literal rows — must
        // decide the same binding for the same inputs, or a flow the
        // argument filter passed could be refused at the socket (and
        // vice versa).
        let prefixes =
            crate::policy::host::parse_nat64_prefixes(&["2001:db8::/32".to_string()]).unwrap();
        let rules = [
            "2001:db8:808:808::", // NAT64 spelling embedding 8.8.8.8
            "203.0.113.5",
            "64:ff9b::808:808",     // undeclared WKP spelling — no expansion
            "2001:4860:4860::8888", // genuine v6 — no expansion
        ];
        let hosts = [
            "2001:db8:808:808::",
            "2001:db8:808:808::1",
            "2001:db8:808:808:100::", // nonzero `u` octet — extraction refuses
            "8.8.8.8",
            "203.0.113.5",
            "2001:db8:cb00:7105::", // embeds 203.0.113.5
            "64:ff9b::808:808",
            "64:ff9c::808:808",
            "2001:4860:4860::8888",
            "8.8.4.4",
        ];
        for rule in rules {
            let outbound = OutboundPolicy {
                denied_hosts: vec![rule.to_string()],
                deny_all_others: false,
                nat64_prefixes: vec!["2001:db8::/32".to_string()],
                ..OutboundPolicy::default()
            };
            let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
            for host in hosts {
                let helper = crate::policy::host::deny_host_matches_written_or_endpoint(
                    host, rule, &prefixes,
                );
                let verdict =
                    ev.evaluate(&host.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
                let evaluator = matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-host",
                        ..
                    }
                );
                assert_eq!(
                    helper, evaluator,
                    "rule={rule} host={host}: helper={helper} evaluator={evaluator} ({verdict:?})"
                );
            }
        }
    }

    #[test]
    fn evaluate_configured_nat64_applies_v4_rules_and_protection() {
        // A site-specific NAT64 spelling is judged as the embedded v4
        // endpoint on syscall/packet paths once the operator declares
        // the prefix: v4 denies bind it, v4 allows cover it, and a
        // DNS-derived grant still cannot reach protected space.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["8.8.8.0/24".to_string()],
            denied_cidrs: vec!["203.0.113.0/24".to_string()],
            deny_all_others: true,
            nat64_prefixes: vec!["64:ff9c::/96".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let denied = ev.evaluate(
            &"64:ff9c::cb00:7105".parse().unwrap(), // 203.0.113.5
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            denied,
            IpVerdict::Deny {
                decision: "deny-cidr",
                ..
            }
        ));
        let allowed = ev.evaluate(
            &"64:ff9c::808:808".parse().unwrap(), // 8.8.8.8
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            allowed,
            IpVerdict::Allow {
                basis: "allow-cidr",
                ..
            }
        ));

        // The pre-translation v6 spelling is not endpoint authority:
        // even an allow for the whole configured translation prefix
        // cannot carry the embedded v4 endpoint.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["64:ff9c::/96".to_string()],
            deny_all_others: true,
            nat64_prefixes: vec!["64:ff9c::/96".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        assert!(matches!(
            ev.evaluate(
                &"64:ff9c::808:808".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &[],
                false,
            ),
            IpVerdict::Deny {
                decision: "not-allowed",
                ..
            }
        ));

        let outbound = OutboundPolicy {
            deny_all_others: true,
            nat64_prefixes: vec!["64:ff9c::/96".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let metadata = "64:ff9c::a9fe:a9fe".parse().unwrap(); // 169.254.169.254
        let verdict = ev.evaluate(
            &metadata,
            EgressProto::Tcp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(
            matches!(
                verdict,
                IpVerdict::Deny {
                    decision: "protected-endpoint",
                    ..
                }
            ),
            "a configured NAT64 spelling of metadata must not use a name-derived grant"
        );

        // The declaration is what makes syscall/packet paths unwrap:
        // without it the same bits remain the visible v6 spelling.
        let outbound = OutboundPolicy {
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        assert_eq!(ev.judged_endpoint(metadata), metadata);
    }

    #[test]
    fn connect_proxy_configured_nat64_judges_the_embedded_endpoint() {
        // The CONNECT-proxy evaluator must use the same configured
        // translation topology as the supervised-connect paths:
        // `64:ff9c::/96` makes the written AAAA spelling judge (and
        // register grants) as the embedded IPv4 endpoint.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["8.8.8.0/24".to_string()],
            deny_all_others: true,
            nat64_prefixes: vec!["64:ff9c::/96".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        let written: IpAddr = "64:ff9c::808:808".parse().unwrap();
        assert_eq!(
            ev.judged_endpoint(written),
            IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))
        );
        assert!(matches!(
            ev.evaluate(&written, EgressProto::Tcp, 443, &[], false),
            IpVerdict::Allow {
                basis: "allow-cidr",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_configured_nat64_still_binds_denies_on_the_written_spelling() {
        // Canonicalization never erases an operator's deny on the
        // translation-space spelling itself.
        let outbound = OutboundPolicy {
            denied_cidrs: vec!["64:ff9c::/96".to_string()],
            deny_all_others: false,
            nat64_prefixes: vec!["64:ff9c::/96".to_string()],
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"64:ff9c::808:808".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-cidr",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_allows_the_embedded_v4_endpoint() {
        // An allow for the endpoint legitimately covers its NAT64
        // spelling — the proxy dials that v4. v4-mapped folds the
        // same way on every path.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["8.8.8.0/24".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        for dest in ["64:ff9b::808:808", "::ffff:8.8.8.8", "8.8.8.8"] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Allow {
                        basis: "allow-cidr",
                        ..
                    }
                ),
                "{dest} must hit the embedded v4's allow-cidr"
            );
        }
        // An address outside the rule still falls to the posture.
        let verdict = ev.evaluate(
            &"64:ff9b::909:909".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "not-allowed",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_judges_transition_spellings_as_the_v6_they_connect_to() {
        // On the supervised-connect path the kernel connects to the
        // v6 sockaddr — never to the embedded router/client v4 or a
        // translator's endpoint — so a v4 `allow` must not carry any
        // transition spelling and a v6 `deny` on the spelling must.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["1.2.3.0/24".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Unotify).unwrap();
        for dest in [
            "2002:0102:0304::5",    // 6to4 — embedded v4 is the site router
            "2001:0000::fefd:fcfb", // Teredo — XOR → 1.2.3.4 client map
            "64:ff9b::1.2.3.4",     // NAT64 — the socket connects v6
        ] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "not-allowed",
                        ..
                    }
                ),
                "{dest} must not match the v4 allow on the supervised path — \
                 the syscall connects to the v6 as written"
            );
        }
        // The proxy dials the NAT64-embedded v4 itself, so there the
        // same spelling legitimately matches the v4 allow — but
        // 6to4/Teredo still connect to the v6 they spell.
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        let verdict = ev.evaluate(
            &"64:ff9b::1.2.3.4".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(
            matches!(
                verdict,
                IpVerdict::Allow {
                    basis: "allow-cidr",
                    ..
                }
            ),
            "the proxy dials — and judges — the NAT64 endpoint"
        );
        for dest in ["2002:0102:0304::5", "2001:0000::fefd:fcfb"] {
            let verdict = ev.evaluate(&dest.parse().unwrap(), EgressProto::Tcp, 443, &[], false);
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "not-allowed",
                        ..
                    }
                ),
                "{dest} dials the v6 it spells — the v4 allow must not cover it"
            );
        }
        // A v6 `deny` written on the spelling's own prefix binds on
        // both paths.
        let outbound = OutboundPolicy {
            denied_cidrs: vec!["2002::/16".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        for ctx in [Context::Unotify, Context::ConnectProxy] {
            let ev = IpLayerEvaluator::build(&outbound, ctx).unwrap();
            let verdict = ev.evaluate(
                &"2002:0808:0808::".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &[],
                false,
            );
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "deny-cidr",
                        ..
                    }
                ),
                "ctx {ctx:?}: a v6 deny on the spelling must still fire"
            );
        }
    }

    #[test]
    fn evaluate_grant_never_authorizes_protected_endpoints() {
        // Under default-deny a DNS-derived grant is the only authority
        // — it must not convert a name allow into reachability for
        // loopback, link-local metadata, RFC1918, CGNAT, or ULA space.
        let outbound = OutboundPolicy {
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        for ctx in [Context::Unotify, Context::Namespaced] {
            let ev = IpLayerEvaluator::build(&outbound, ctx).unwrap();
            for dest in [
                "127.0.0.1",
                "169.254.169.254",
                "10.1.2.3",
                "192.168.10.1",
                "100.100.100.200",
                "0.0.0.0",
                "224.0.0.1",
                "255.255.255.255",
                "fd00:ec2::254",
                "fe80::1",
                "::1",
                "ff02::1",
            ] {
                let verdict = ev.evaluate(
                    &dest.parse().unwrap(),
                    EgressProto::Tcp,
                    443,
                    &["svc.example".to_string()],
                    true,
                );
                assert!(
                    matches!(
                        verdict,
                        IpVerdict::Deny {
                            decision: "protected-endpoint",
                            ..
                        }
                    ),
                    "ctx {ctx:?}: grant must not authorize {dest}"
                );
            }
        }
        // The CONNECT proxy is *not* exempt — it is the only TCP path
        // a name-allowed workload has, so a name resolving into
        // protected space is the SSRF hole itself: the minted grant
        // refuses even under open posture.
        for deny_all in [true, false] {
            let outbound = OutboundPolicy {
                deny_all_others: deny_all,
                ..outbound.clone()
            };
            let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
            let verdict = ev.evaluate(
                &"10.1.2.3".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &["svc.example".to_string()],
                true,
            );
            assert!(
                matches!(
                    verdict,
                    IpVerdict::Deny {
                        decision: "protected-endpoint",
                        ..
                    }
                ),
                "CONNECT proxy must refuse grant-derived private dials (deny_all={deny_all})"
            );
        }
        // An explicit CIDR allow is the opt-in; a wildcard allow is not.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["10.1.0.0/16".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        assert!(matches!(
            ev.evaluate(
                &"10.1.2.3".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &["svc.example".to_string()],
                true,
            ),
            IpVerdict::Allow {
                basis: "allow-cidr",
                ..
            }
        ));
        let outbound = OutboundPolicy {
            allowed: vec!["*".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
        assert!(matches!(
            ev.evaluate(
                &"10.1.2.3".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &["svc.example".to_string()],
                true,
            ),
            IpVerdict::Deny {
                decision: "protected-endpoint",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_explicit_addr_allow_opts_protected_in() {
        // A narrowly scoped literal/CIDR allow is the opt-in — the
        // operator enumerated that destination by address, so a grant
        // for it is no longer authority they never declared.
        let outbound = OutboundPolicy {
            allowed: vec!["169.254.169.254".to_string()],
            allowed_cidrs: vec!["10.9.0.0/16".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Unotify).unwrap();
        let verdict = ev.evaluate(
            &"169.254.169.254".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Allow {
                basis: "allow-host",
                ..
            }
        ));
        let verdict = ev.evaluate(
            &"10.9.9.9".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Allow {
                basis: "allow-cidr",
                ..
            }
        ));
        // An explicit deny still precedes every allow source — the
        // opt-in cannot carry a destination policy forbids.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["10.0.0.0/8".to_string()],
            denied_cidrs: vec!["10.9.0.0/16".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Unotify).unwrap();
        let verdict = ev.evaluate(
            &"10.9.9.9".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-cidr",
                ..
            }
        ));
    }

    /// What a rule names by address stays reachable through the CONNECT
    /// proxy beside a `*`, which does not name it, in either order. Another
    /// port, or another address of the same network, does not.
    #[test]
    fn a_wildcard_does_not_hide_an_address_that_a_rule_names() {
        let allow = |dest, port| EgressRule {
            allow: true,
            dest,
            proto: EgressProto::Tcp,
            port,
        };
        let any = || allow(EgressDest::Host("*".to_string()), Some(443));
        let named = [
            EgressDest::Cidr("10.9.0.0/16".to_string()),
            EgressDest::Host("10.9.9.9".to_string()),
        ];
        for named in named.map(|dest| allow(dest, Some(443))) {
            for egress_rules in [vec![any(), named.clone()], vec![named.clone(), any()]] {
                for deny_all_others in [true, false] {
                    let outbound = OutboundPolicy {
                        deny_all_others,
                        egress_rules: egress_rules.clone(),
                        ..OutboundPolicy::default()
                    };
                    let ev = IpLayerEvaluator::build(&outbound, Context::ConnectProxy).unwrap();
                    let verdict = |ip: &str, port, granted| {
                        let names = ["svc.example".to_string()];
                        let names = if granted { &names[..] } else { &[] };
                        ev.evaluate(&ip.parse().unwrap(), EgressProto::Tcp, port, names, granted)
                    };
                    for granted in [false, true] {
                        assert!(
                            matches!(
                                verdict("10.9.9.9", 443, granted),
                                IpVerdict::Allow { rule: Some(rule), .. } if rule.contains("10.9.")
                            ),
                            "{egress_rules:?}"
                        );
                        for (ip, port) in [("10.9.9.9", 80), ("10.8.0.1", 443)] {
                            assert!(
                                matches!(
                                    verdict(ip, port, granted),
                                    IpVerdict::Deny {
                                        decision: "protected-endpoint",
                                        ..
                                    }
                                ),
                                "{egress_rules:?}: {ip} {port}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn evaluate_open_posture_keeps_grant_protected_consistent() {
        // Open posture authorizes every destination already — the
        // grant adds nothing, so the verdict stays `open` rather than
        // inventing a protected-endpoint denial a literal connect
        // would not get.
        let outbound = OutboundPolicy {
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Unotify).unwrap();
        for covered in [true, false] {
            let verdict = ev.evaluate(
                &"169.254.169.254".parse().unwrap(),
                EgressProto::Tcp,
                443,
                &[],
                covered,
            );
            assert!(
                matches!(verdict, IpVerdict::Allow { basis: "open", .. }),
                "open posture outcome must not depend on a grant existing"
            );
        }
        // Non-protected space still reports the grant basis.
        let verdict = ev.evaluate(
            &"203.0.113.5".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Allow {
                basis: "allowlist-grant",
                ..
            }
        ));
    }

    #[test]
    fn evaluate_namespaced_judges_v6_like_v4() {
        // PR-26a: the namespaced packet path is dual-stack — the
        // evaluator itself was always `IpAddr`-generic, so the verdicts
        // below must read identically to the v4 forms.
        // A v6 CIDR allow covers its range — and its proto/port
        // qualifiers still bind (the packet path enforces the rule's
        // own narrowing, never a wider family-wide allow): the derived
        // rule is TCP-only, so a UDP datagram to the same range is
        // refused.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["2001:db8:1::/48".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"2001:db8:1::5".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(
            matches!(
                verdict,
                IpVerdict::Allow {
                    basis: "allow-cidr",
                    ..
                }
            ),
            "v6 cidr allow must cover the tcp flow"
        );
        let verdict = ev.evaluate(
            &"2001:db8:1::5".parse().unwrap(),
            EgressProto::Udp,
            853,
            &[],
            false,
        );
        assert!(
            matches!(
                verdict,
                IpVerdict::Deny {
                    decision: "not-allowed",
                    ..
                }
            ),
            "the tcp-scoped v6 allow must not widen to udp"
        );
        let verdict = ev.evaluate(
            &"2001:db8:2::5".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "not-allowed",
                ..
            }
        ));
        // A v6 deny beats a v6 allow — deny-first is family-blind.
        let outbound = OutboundPolicy {
            allowed_cidrs: vec!["2001:db8::/32".to_string()],
            denied_cidrs: vec!["2001:db8:bad::/48".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"2001:db8:bad::5".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-cidr",
                ..
            }
        ));
        // `deny host="*"` covers v6 destinations too — no separate v6
        // deny spelling exists or needs one.
        let outbound = OutboundPolicy {
            denied_hosts: vec!["*".to_string()],
            deny_all_others: false,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"2606:4700:4700::1111".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Deny {
                decision: "deny-host",
                ..
            }
        ));
        // A DNS-minted grant authorizes a global v6 flow through the
        // same grant path as v4 (protected-space exclusion is
        // covered by `evaluate_grant_never_authorizes_protected_endpoints`,
        // which runs this context too).
        let outbound = OutboundPolicy {
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"2606:4700:4700::1111".parse().unwrap(),
            EgressProto::Udp,
            443,
            &["svc.example".to_string()],
            true,
        );
        assert!(matches!(
            verdict,
            IpVerdict::Allow {
                basis: "allowlist-grant",
                ..
            }
        ));
        // v4-mapped v6 folds to the v4 endpoint on the socket path —
        // a v4 allow covers `::ffff:<v4>` flows, a v6 allow does not.
        let outbound = OutboundPolicy {
            allowed: vec!["203.0.113.5".to_string()],
            deny_all_others: true,
            ..OutboundPolicy::default()
        };
        let ev = IpLayerEvaluator::build(&outbound, Context::Namespaced).unwrap();
        let verdict = ev.evaluate(
            &"::ffff:203.0.113.5".parse().unwrap(),
            EgressProto::Tcp,
            443,
            &[],
            false,
        );
        assert!(
            matches!(
                verdict,
                IpVerdict::Allow {
                    basis: "allow-host",
                    ..
                }
            ),
            "mapped-v4 folds to the v4 endpoint the flow reaches"
        );
    }
}
