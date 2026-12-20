//! Policy → BPF rule-table projection.
//!
//! The connect program cannot hold policy strings — every matchable
//! rule is compiled into a fixed [`RuleEntry`] map slot, and the deny
//! verdict's `rule=` audit text comes back through the parallel
//! [`RuleMeta`] list (entry index → source rule).
//!
//! Ordering contract (mirrors [`IpLayerEvaluator`](crate::warden::unotify::IpLayerEvaluator)):
//! every deny entry precedes every allow entry in the map, and deny
//! matching is address-only — so a scanned first match is the same
//! verdict the evaluator computes (deny wins over every allow source).
//! Within the deny run, host literals precede CIDRs — the evaluator's
//! check order — so an overlapping deny set reports the same
//! `decision=`/`rule=` labels on both IP routes.
//! Dynamic grants live in their own map so userspace can resync them
//! without touching the static program.

use std::net::IpAddr;

use crate::policy::{EgressDest, EgressProto, OutboundPolicy, host};

/// One rule/grant map slot — 56 bytes, shared by the IPv4 and IPv6
/// tables and by the static-rule and dynamic-grant maps.
///
/// Layout (all fields host-endian — the program reads them as scalars):
/// ```text
///   0  u32 addr[4]        destination words in ctx byte order
///                         (v4 uses [0]; v6 all four)
///  16  u32 mask[4]        per-word network masks (same encoding)
///  32  u32 proto          0 = any transport, else IPPROTO_* (6/17)
///  36  u32 port_raw       0 = any port, else the raw ctx->user_port value
///  40  u32 action         0 = deny, 1 = allow
///  44  u32 pad            alignment (zero in the kernel map image;
///                         bit 0 is used only transiently while the
///                         compile partition below orders v6 scan phases)
///  48  u64 expires_at_ns  unix *nanoseconds* (the program compares
///                         against ktime_get_boot_ns + boot-epoch —
///                         same clock domain); 0 = never expires;
///                         the grant-map empty sentinel uses 1
///                         (always past)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RuleEntry {
    pub addr: [u32; 4],
    pub mask: [u32; 4],
    pub proto: u32,
    pub port_raw: u32,
    pub action: u32,
    pub pad: u32,
    /// Unix-epoch nanoseconds (`expires_at_unix_secs * 1e9`), 0 = never.
    pub expires_at_ns: u64,
}

pub const RULE_ENTRY_SIZE: usize = size_of::<RuleEntry>();
const _: () = assert!(RULE_ENTRY_SIZE == 56);

/// `action` values the program reads back.
pub const ACTION_DENY: u32 = 0;
pub const ACTION_ALLOW: u32 = 1;

/// `pad` bit marking a static v6 entry that remains valid after the
/// scanned destination canonicalizes to its IPv4 endpoint. The generated
/// program consumes the bit only while ordering blocks at build time;
/// it never reads the field at runtime. Two entry shapes carry it:
/// the mapped-v6 projection of an IPv4 rule, and `allow host="*"`,
/// whose authority is endpoint-family agnostic. A genuine IPv6 CIDR —
/// even `::/0` — does not: it names IPv6 space, not the translated v4
/// endpoint.
const RULE_FLAG_TRANSLATED_ENDPOINT: u32 = 1;

/// Rule index the kernel writes when the default action fired (no rule
/// or grant matched). `usize::MAX`-safe: never indexes the meta table.
pub const RULE_IDX_NONE: u32 = u32::MAX;
/// Or-ed into `rule_idx` when a *grant* entry matched — the audit text
/// distinguishes grants from static rules. Never emitted in practice:
/// a grant hit jumps to the allow verdict without writing a deny
/// record, so the drain decodes it only as defensive input.
pub const RULE_IDX_GRANT: u32 = 0x8000_0000;

/// Hard cap per family on the static-rule maps. The program is
/// generated with one lookup per slot, so this bound keeps generated
/// code under the verifier's instruction limit.
pub const MAX_RULES_PER_MAP: usize = 96;
/// Static v6 slots reserved for the mapped-v4 endpoint detection every
/// generated v6 program performs before its rule scan.
pub(crate) const V6_ENDPOINT_SCAN_SLOTS_RESERVED: usize = 1;
/// Static v6 slots reserved per configured NAT64 prefix for the
/// straight-line translation rewrite in the legacy instruction budget.
pub(crate) const NAT64_STATIC_SLOTS_RESERVED_PER_PREFIX: usize = 2;
/// Slots reserved in each grant map for dynamic allowlist entries
/// (one entry per `(addr, qual)` pair).
pub const GRANT_SLOTS: usize = 64;

/// Compiled projection of one `OutboundPolicy` for the connect hooks.
#[derive(Debug)]
pub struct RuleTable {
    /// Static rules (denies first, then allows), v4 map order.
    pub v4: Vec<RuleEntry>,
    /// Same for v6. Genuine IPv6 deny entries are ordered first: the
    /// generated program evaluates exactly this leading run against the
    /// pre-translation spelling before canonicalizing configured NAT64.
    pub v6: Vec<RuleEntry>,
    /// Number of leading genuine-v6 deny entries in `v6`.
    pub v6_raw_deny_len: usize,
    /// Index in `v6` where entries valid for a translated/mapped IPv4
    /// endpoint begin. Entries between `v6_raw_deny_len` and this index
    /// are genuine-v6 allows scanned only when no canonicalization fired.
    pub v6_translated_scan_start: usize,
    /// Default verdict when nothing matched (`!deny_all_others`).
    pub default_allow: bool,
    /// Per-entry audit metadata parallel to `v4`/`v6`
    /// (`v4[i]` ↔ `meta_v4[i]`).
    pub meta_v4: Vec<RuleMeta>,
    pub meta_v6: Vec<RuleMeta>,
    /// Validated deployment NAT64 prefixes the generated v6 programs
    /// canonicalize before the post-translation scan.
    pub(crate) nat64_prefixes: Vec<host::Nat64Prefix>,
}

/// Audit text for one map entry — what a deny event's `rule=` and
/// `decision=` fields spell.
#[derive(Clone, Debug)]
pub struct RuleMeta {
    pub decision: &'static str,
    pub rule: String,
}

/// `EgressProto` → the `IPPROTO_*` value `ctx->protocol` carries (0 =
/// any transport).
fn proto_num(p: EgressProto) -> u32 {
    match p {
        EgressProto::Tcp => libc::IPPROTO_TCP as u32,
        EgressProto::Udp => libc::IPPROTO_UDP as u32,
        EgressProto::Any => 0,
    }
}

/// Address family of a parsed CIDR/literal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    V4,
    V6,
}

/// Parse `addr/prefix` into ctx-order addr+mask words plus the family.
///
/// `ip_layer_*` projections are already canonical; a sloppy CIDR with
/// host bits set (e.g. `10.0.0.1/24`) is masked to its network here —
/// the kernel compare ANDs the mask against both sides, so an
/// unmasked host bit would compile to a dead entry that matches
/// nothing. Masking is plain CIDR semantics, not a widening.
fn parse_cidr_words(cidr: &str) -> Result<(Family, [u32; 4], [u32; 4]), String> {
    let (addr_s, prefix_s) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{cidr}' (missing prefix)"))?;
    let addr: IpAddr = addr_s
        .parse()
        .map_err(|_| format!("invalid CIDR '{cidr}' (bad address)"))?;
    let prefix: u32 = prefix_s
        .parse()
        .map_err(|_| format!("invalid CIDR '{cidr}' (bad prefix)"))?;
    let (fam, mut octets, max_prefix): (Family, Vec<u8>, u32) = match addr {
        IpAddr::V4(v4) => (Family::V4, v4.octets().to_vec(), 32),
        IpAddr::V6(v6) => (Family::V6, v6.octets().to_vec(), 128),
    };
    if prefix > max_prefix {
        return Err(format!(
            "invalid CIDR '{cidr}' (prefix exceeds address length)"
        ));
    }
    let mut mask_bytes = vec![0u8; octets.len()];
    for (i, b) in mask_bytes.iter_mut().enumerate() {
        let bits = prefix.saturating_sub(i as u32 * 8).min(8);
        *b = (0xffu32 << (8 - bits)) as u8;
    }
    // Host bits carry no meaning in a CIDR — mask them off so a sloppy
    // spelling cannot compile to an entry that matches nothing.
    for (i, b) in octets.iter_mut().enumerate() {
        *b &= mask_bytes[i];
    }
    let to_words = |bytes: &[u8]| -> [u32; 4] {
        let mut w = [0u32; 4];
        for (i, c) in bytes.chunks(4).enumerate() {
            // ctx carries the address bytes verbatim; a native-endian
            // u32 read of four address bytes is exactly this pattern.
            w[i] = u32::from_ne_bytes([c[0], c[1], c[2], c[3]]);
        }
        w
    };
    Ok((fam, to_words(&octets), to_words(&mask_bytes)))
}

/// All-ones mask of `fam` — exact-address matching (literals, grants).
fn full_mask(fam: Family) -> [u32; 4] {
    match fam {
        Family::V4 => [u32::MAX, 0, 0, 0],
        Family::V6 => [u32::MAX; 4],
    }
}

fn family_of_ip(ip: IpAddr) -> Family {
    match ip {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    }
}

/// The v6 twin of a v4 rule — `::ffff:a.b.c.d` with the v4 mask moved
/// past the mapped /96. A `connect` to an IPv4-mapped IPv6 destination
/// runs the AF_INET6 socket through `INET6_CONNECT`, not the v4 hook,
/// so every v4 entry needs this projection or the rule never sees it.
fn v4_mapped(addr: [u32; 4], mask: [u32; 4]) -> ([u32; 4], [u32; 4]) {
    const MAPPED: u32 = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
    (
        [0, 0, MAPPED, addr[0]],
        [u32::MAX, u32::MAX, u32::MAX, mask[0]],
    )
}

/// The v6-hook twin of a v4 static entry, tagged as valid for the
/// endpoint after NAT64/mapped-v4 canonicalization.
fn v4_mapped_entry(entry: &RuleEntry) -> RuleEntry {
    let (addr, mask) = v4_mapped(entry.addr, entry.mask);
    RuleEntry {
        addr,
        mask,
        pad: entry.pad | RULE_FLAG_TRANSLATED_ENDPOINT,
        ..*entry
    }
}

/// Compile the policy's IP-layer projection into rule tables.
///
/// Semantics preserved from `IpLayerEvaluator::evaluate`:
/// - `deny host="*"` → a leading mask=0 deny entry in both families —
///   every destination matches it before any other rule scans
/// - deny rules are protocol/port-blind and precede all allow entries
/// - allow rules keep their `proto=`/`port=` qualifiers — the checks
///   are in the program, enforcing the same narrowing `unotify`'s
///   evaluator applies. The protocol read differs by route: this one
///   compares the socket's real `ctx->protocol` (`IPPROTO_*`), while
///   unotify derives the flow protocol from `SO_TYPE`
///   (`SOCK_STREAM`→tcp). A non-TCP stream socket (e.g. SCTP) is `tcp`
///   under unotify but its real protocol here, so a `proto=tcp` allow
///   matches it there and not here — the strict side is the safe side.
/// - `deny_all_others` becomes the program's default verdict
///
/// Fails closed: an over-limit rule set or an unparseable CIDR refuses
/// the launch instead of silently dropping rules.
pub fn compile(outbound: &OutboundPolicy) -> Result<RuleTable, String> {
    let mut nat64_prefixes = outbound.trusted_nat64_prefixes()?;
    // Longest match first — the same tie-break the evaluator's RFC 6052
    // extraction applies when configured prefixes nest.
    nat64_prefixes.sort_by_key(|p| std::cmp::Reverse(p.prefix_len()));
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut meta_v4 = Vec::new();
    let mut meta_v6 = Vec::new();

    // Every v6 program emits the kernel-mapped-endpoint detection; each
    // configured NAT64 prefix then emits a straight-line rewrite in the
    // legacy 4096-instruction form. Reserve roughly worst-case static
    // slots for both; the v4 programs have no scan rewrite and keep the
    // full capacity.
    let v4_limit = MAX_RULES_PER_MAP;
    let v6_limit = MAX_RULES_PER_MAP.saturating_sub(
        V6_ENDPOINT_SCAN_SLOTS_RESERVED
            + nat64_prefixes.len() * NAT64_STATIC_SLOTS_RESERVED_PER_PREFIX,
    );

    fn push(
        table: &mut Vec<RuleEntry>,
        meta: &mut Vec<RuleMeta>,
        entry: RuleEntry,
        m: RuleMeta,
        limit: usize,
    ) -> Result<(), String> {
        if table.len() >= limit {
            return Err(format!(
                "too many IP-layer rules for the cgroup-eBPF route (>{limit} \
                 for this family) — reduce the rule set"
            ));
        }
        table.push(entry);
        meta.push(m);
        Ok(())
    }

    // Deny side first — every deny entry precedes every allow so the
    // program's first-match scan equals the evaluator's deny-precedence.
    // `deny host="*"` compiles to a leading mask=0 deny entry in both
    // families — the program needs no separate posture flag.
    if outbound.denied_hosts.iter().any(|h| h == "*") {
        let entry = RuleEntry {
            addr: [0; 4],
            mask: [0; 4],
            proto: 0,
            port_raw: 0,
            action: ACTION_DENY,
            pad: 0,
            expires_at_ns: 0,
        };
        for (t, m, limit) in [
            (&mut v4, &mut meta_v4, v4_limit),
            (&mut v6, &mut meta_v6, v6_limit),
        ] {
            push(
                t,
                m,
                entry,
                RuleMeta {
                    decision: "deny-host",
                    rule: "*".to_string(),
                },
                limit,
            )?;
        }
    }
    // `denied_hosts` IP literals then `denied_cidrs` — the order
    // `unotify`'s evaluator checks them (`denied_literals` before
    // `denied_cidrs`), so a destination covered by both sources gets
    // the same `deny-host`/`rule=` audit label on both IP routes
    // (`ip_layer_denies`' flat CIDR-first list orders for coverage,
    // not for verdict labeling). `decision=` names the declaring
    // source (the vocabulary `unotify`'s evaluator reports):
    // `deny-cidr` for a CIDR rule, `deny-host` for a host literal —
    // including a `/32`/`/128` CIDR, which `deny-cidr` reports because
    // the *declaration* was a CIDR. Name-only `deny host=` rules are
    // name-layer entries (dns-gate/grants) — a connect arrives as an
    // address. Denies are read from the flat lists deliberately — the
    // evaluator sources them the same way, so a deny stored only in
    // `egress_rules` (a programmatic policy) is inert on *both* IP
    // routes, never just this one. Dedup is on the compiled
    // `(family, addr, mask)` form: two declarations that compile to
    // the same match set keep only the first emitted — the same entry
    // the evaluator's first-match would report.
    // One staged deny row: family + compiled words + `decision=` + `rule=`.
    type DenyRow = (Family, [u32; 4], [u32; 4], &'static str, String);
    let mut seen: Vec<(Family, [u32; 4], [u32; 4])> = Vec::new();
    let mut denies: Vec<DenyRow> = Vec::new();
    for h in &outbound.denied_hosts {
        if h == "*" {
            continue; // the leading wildcard deny above
        }
        if let Ok(addr) = h.parse::<IpAddr>() {
            let (fam, a, m) = parse_cidr_words(&host::ip_literal_cidr(addr))?;
            if !seen.contains(&(fam, a, m)) {
                seen.push((fam, a, m));
                // `rule=` is the literal's canonical spelling — the
                // form the evaluator's stored attribution reports too.
                denies.push((fam, a, m, "deny-host", addr.to_string()));
            }
        }
    }
    // Endpoint expansion pass — after every exact literal so a
    // directly declared endpoint wins the dedup (and the audit
    // attribution) over a spelling's expansion, matching the
    // evaluator's two-pass load. A literal on a translation spelling
    // (v4-mapped or configured NAT64) *names* its embedded endpoint —
    // RFC 6052 suffix bits carry no identity — so the deny compiles to
    // the endpoint too: the v4 hook binds the plain-v4 form, the
    // mapped twin in scan phase 3 binds every rewritten spelling
    // (suffix variants included), and the exact v6 row above keeps
    // binding the written spelling in the pre-translation scan — a
    // literal whose nonzero `u` octet refuses extraction gets no
    // expansion row at all, so the exact row remains its only binding.
    for h in &outbound.denied_hosts {
        if h == "*" {
            continue;
        }
        if let Ok(addr) = h.parse::<IpAddr>()
            && let Some(ep) = host::deny_literal_endpoint(addr, &nat64_prefixes)
        {
            let (fam, a, m) = parse_cidr_words(&host::ip_literal_cidr(ep))?;
            if !seen.contains(&(fam, a, m)) {
                seen.push((fam, a, m));
                // The audit attribution is the declared spelling — the
                // rule the operator wrote — not the endpoint it
                // compiled to; the evaluator reports the same text.
                denies.push((fam, a, m, "deny-host", addr.to_string()));
            }
        }
    }
    for cidr in &outbound.denied_cidrs {
        let (fam, a, m) = parse_cidr_words(cidr)?;
        if !seen.contains(&(fam, a, m)) {
            seen.push((fam, a, m));
            denies.push((fam, a, m, "deny-cidr", cidr.clone()));
        }
    }
    for (fam, addr, mask, decision, rule) in denies {
        let entry = RuleEntry {
            addr,
            mask,
            proto: 0,
            port_raw: 0,
            action: ACTION_DENY,
            pad: 0,
            expires_at_ns: 0,
        };
        let m = RuleMeta { decision, rule };
        match fam {
            Family::V4 => {
                // IPv4-mapped v6 destinations reach the v6 hook — the
                // same deny must live there too, in the same order.
                push(&mut v4, &mut meta_v4, entry, m.clone(), v4_limit)?;
                push(&mut v6, &mut meta_v6, v4_mapped_entry(&entry), m, v6_limit)?;
            }
            Family::V6 => push(&mut v6, &mut meta_v6, entry, m, v6_limit)?,
        }
    }

    // Allow side — qualifiers preserved. `allow host=` names are
    // name-layer only (a connect arrives as an address); they reach
    // this layer through the dynamic grant map, not the static table.
    for rule in outbound.egress_rules() {
        if !rule.allow {
            continue;
        }
        // AF_UNIX opt-ins bind socket paths — the eBPF tables carry
        // IP destinations only; the native Landlock/seccomp layer
        // owns the unix semantics.
        if matches!(rule.dest, EgressDest::Unix(_)) {
            continue;
        }
        let proto = proto_num(rule.proto);
        let port_raw = rule.port.map(super::sys::raw_port).unwrap_or(0);
        let decision = if matches!(rule.dest, EgressDest::Cidr(_)) {
            "allow-cidr"
        } else {
            "allow-host"
        };
        let m = RuleMeta {
            decision,
            rule: rule.describe(),
        };
        match &rule.dest {
            EgressDest::Cidr(c) => {
                let (fam, addr, mask) = parse_cidr_words(c)?;
                let entry = RuleEntry {
                    addr,
                    mask,
                    proto,
                    port_raw,
                    action: ACTION_ALLOW,
                    pad: 0,
                    expires_at_ns: 0,
                };
                match fam {
                    Family::V4 => {
                        push(&mut v4, &mut meta_v4, entry, m.clone(), v4_limit)?;
                        push(&mut v6, &mut meta_v6, v4_mapped_entry(&entry), m, v6_limit)?;
                    }
                    Family::V6 => push(&mut v6, &mut meta_v6, entry, m, v6_limit)?,
                }
            }
            EgressDest::Host(h) if h == "*" => {
                // `allow host="*"` (or a port/proto-scoped wildcard)
                // covers every destination — a /0 in both families.
                for (fam, (addr, mask)) in [
                    (Family::V4, ([0, 0, 0, 0], [0, 0, 0, 0])),
                    (Family::V6, ([0, 0, 0, 0], [0, 0, 0, 0])),
                ] {
                    let entry = RuleEntry {
                        addr,
                        mask,
                        proto,
                        port_raw,
                        action: ACTION_ALLOW,
                        pad: if fam == Family::V6 {
                            RULE_FLAG_TRANSLATED_ENDPOINT
                        } else {
                            0
                        },
                        expires_at_ns: 0,
                    };
                    match fam {
                        Family::V4 => push(&mut v4, &mut meta_v4, entry, m.clone(), v4_limit)?,
                        Family::V6 => push(&mut v6, &mut meta_v6, entry, m.clone(), v6_limit)?,
                    }
                }
            }
            EgressDest::Host(h) => {
                // Name-layer only when it fails to parse — grants
                // handle it at runtime.
                if let Ok(ip) = h.parse::<IpAddr>() {
                    let fam = family_of_ip(ip);
                    let (_, addr, _) = parse_cidr_words(&host::ip_literal_cidr(ip))?;
                    let mask = full_mask(fam);
                    let entry = RuleEntry {
                        addr,
                        mask,
                        proto,
                        port_raw,
                        action: ACTION_ALLOW,
                        pad: 0,
                        expires_at_ns: 0,
                    };
                    match fam {
                        Family::V4 => {
                            push(&mut v4, &mut meta_v4, entry, m.clone(), v4_limit)?;
                            push(&mut v6, &mut meta_v6, v4_mapped_entry(&entry), m, v6_limit)?;
                        }
                        Family::V6 => push(&mut v6, &mut meta_v6, entry, m, v6_limit)?,
                    }
                }
            }
            EgressDest::Unix(_) => unreachable!("filtered above"),
        }
    }

    // Lay the v6 table out in the three scan phases the generated
    // program needs:
    //
    //   1. genuine-v6 denies, evaluated against the spelling as written
    //      before any canonicalization;
    //   2. genuine-v6 allows, valid only when the destination was not
    //      canonicalized (a genuine IPv6 flow);
    //   3. entries that bind the post-canonicalization IPv4 endpoint —
    //      mapped projections of v4 rules plus endpoint-agnostic
    //      wildcard allows.
    //
    // A rewritten configured-NAT64 destination and the kernel's own
    // v4-mapped form both enter the program at phase 3. An untranslated
    // v6 destination enters at phase 2 and falls through into phase 3;
    // the phase-3 mapped projections cannot match a genuine v6 spelling,
    // so moving them after the genuine-v6 allows does not weaken deny
    // precedence. Stable partitioning preserves the compile order inside
    // every phase (in particular all translated denies precede its
    // allows).
    let mut raw_v6_denies = Vec::new();
    let mut untranslated_v6_entries = Vec::new();
    let mut translated_endpoint_entries = Vec::new();
    for pair in v6.into_iter().zip(meta_v6) {
        let translated_valid = pair.0.pad & RULE_FLAG_TRANSLATED_ENDPOINT != 0;
        if pair.0.action == ACTION_DENY && !translated_valid {
            raw_v6_denies.push(pair);
        } else if translated_valid {
            // The bit only carries the entry through this partitioning
            // step. Clear it before the table becomes the kernel map
            // image — the generated program consumes scan phases, never
            // the padding word.
            let (mut entry, meta) = pair;
            entry.pad &= !RULE_FLAG_TRANSLATED_ENDPOINT;
            translated_endpoint_entries.push((entry, meta));
        } else {
            untranslated_v6_entries.push(pair);
        }
    }
    let v6_raw_deny_len = raw_v6_denies.len();
    let v6_translated_scan_start = v6_raw_deny_len + untranslated_v6_entries.len();
    let entry_count = v6_translated_scan_start + translated_endpoint_entries.len();
    let mut ordered_v6 = Vec::with_capacity(entry_count);
    let mut ordered_meta_v6 = Vec::with_capacity(entry_count);
    for (entry, meta) in raw_v6_denies
        .into_iter()
        .chain(untranslated_v6_entries)
        .chain(translated_endpoint_entries)
    {
        ordered_v6.push(entry);
        ordered_meta_v6.push(meta);
    }
    let v6 = ordered_v6;
    let meta_v6 = ordered_meta_v6;

    Ok(RuleTable {
        v4,
        v6,
        v6_raw_deny_len,
        v6_translated_scan_start,
        default_allow: !outbound.deny_all_others,
        meta_v4,
        meta_v6,
        nat64_prefixes,
    })
}

/// One dynamic grant flattened to map entries — one per (addr, qual)
/// pair so the program's compare stays a straight line. `expires_at`
/// is unix secs; the program enforces it against boot-time-adjusted
/// `ktime_get_boot_ns`.
///
/// A grant written in a configured trusted-NAT64 spelling is flattened
/// as the embedded endpoint: the program applies the same rewrite before
/// the translated-endpoint scan, so the written IPv6 key is not the
/// authority the data path asks for.
pub(crate) fn grant_entries(
    addr: IpAddr,
    quals: &[crate::policy::GrantQual],
    expires_at: u64,
    nat64_prefixes: &[host::Nat64Prefix],
) -> Vec<(Family, RuleEntry)> {
    let endpoint = match addr {
        IpAddr::V6(v6) => {
            host::trusted_nat64_embedded_v4(&v6, nat64_prefixes).map_or(addr, IpAddr::V4)
        }
        IpAddr::V4(_) => addr,
    };
    let fam = family_of_ip(endpoint);
    let (_, a, _) = parse_cidr_words(&host::ip_literal_cidr(endpoint))
        .unwrap_or_else(|_| unreachable!("literal CIDR always parses"));
    let mask = full_mask(fam);
    let expires_ns = expires_at.saturating_mul(1_000_000_000);
    let mut out = Vec::with_capacity(quals.len() * 2);
    for q in quals {
        let proto = proto_num(q.proto);
        let port_raw = q.port.map(super::sys::raw_port).unwrap_or(0);
        let entry = RuleEntry {
            addr: a,
            mask,
            proto,
            port_raw,
            action: ACTION_ALLOW,
            pad: 0,
            expires_at_ns: expires_ns,
        };
        out.push((fam, entry));
        if fam == Family::V4 {
            // A granted workload may still connect through an AF_INET6
            // socket to the mapped form — the v6 grant map needs the
            // twin or the grant reads as absent there.
            let (maddr, mmask) = v4_mapped(a, mask);
            out.push((
                Family::V6,
                RuleEntry {
                    addr: maddr,
                    mask: mmask,
                    ..entry
                },
            ));
        }
    }
    out
}

/// The never-live grant-map sentinel — `expires_at = 1` is always in
/// the past, so the program's expiry check skips the slot.
pub fn grant_sentinel() -> RuleEntry {
    RuleEntry {
        addr: [0; 4],
        mask: [0; 4],
        proto: 0,
        port_raw: 0,
        action: ACTION_ALLOW,
        pad: 0,
        expires_at_ns: 1,
    }
}
