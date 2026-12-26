//! Upstream-answer side of the wire codec: walk every section of the
//! answer — the answer section's CNAME/DNAME aliases, A/AAAA records,
//! and SVCB/HTTPS target names with address hints feed the chain and
//! grant minting; authority/additional records decode under the same
//! rules and surface their destinations for deny judgment — and
//! answer the relay's freshness/correlation questions.
//!
//! Query decode and answer construction live in the parent module.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::super::canonical_name;
use super::{
    HEADER_LEN, RRTYPE_A, RRTYPE_AAAA, RRTYPE_AFSDB, RRTYPE_AMTRELAY, RRTYPE_CNAME, RRTYPE_DNAME,
    RRTYPE_HIP, RRTYPE_HTTPS, RRTYPE_IPSECKEY, RRTYPE_KX, RRTYPE_LP, RRTYPE_MB, RRTYPE_MD,
    RRTYPE_MF, RRTYPE_MG, RRTYPE_MR, RRTYPE_MX, RRTYPE_NAPTR, RRTYPE_NS, RRTYPE_NSAP_PTR,
    RRTYPE_NSEC, RRTYPE_OPT, RRTYPE_PTR, RRTYPE_PX, RRTYPE_RT, RRTYPE_SOA, RRTYPE_SRV, RRTYPE_SVCB,
    RRTYPE_TALINK, RRTYPE_URI, RRTYPE_WKS, Rr, decode_name, read_rr,
};

/// What the upstream answer looked like — the observational digest
/// that drives the audit record and the dynamic allow list.
pub(crate) struct ParsedResponse {
    /// RCODE from the upstream answer.
    pub rcode: u8,
    /// The alias chain followed from the forwarded query name, in
    /// order, each entry canonicalized: CNAME targets plus DNAME-
    /// synthesized names. Empty when the answer named no alias — the
    /// query name itself is not repeated here.
    pub chain: Vec<Arc<str>>,
    /// The chain walk stopped at the depth cap — the recorded chain is
    /// a prefix, not the whole alias sequence.
    pub chain_truncated: bool,
    /// `(addr, ttl)` pairs from answer-section A/AAAA records owned by
    /// the query name or a chain member.
    pub addrs: Vec<(std::net::IpAddr, u32)>,
    /// Minimum TTL across the followed CNAMEs and the collected
    /// address records — the lifetime of any grant this answer mints.
    /// `None` when nothing TTL-scoped was observed.
    pub min_ttl: Option<u32>,
    /// Names outside the query/chain that the answer's destination-
    /// bearing records and the authority/additional sections reveal:
    /// owner names of destination-carrying records plus CNAME/DNAME/SVCB
    /// targets and the NS/PTR/MX/KX/SRV/NAPTR/PX/TALINK/IPSECKEY/HIP/
    /// URI/AMTRELAY RDATA names. The relay ships their bytes to the
    /// workload, so the full name policy judges them — but they never
    /// mint grants. Names already represented by the query or `chain`
    /// are omitted so policy work is not duplicated. Deduplicated in
    /// first-wire order: policy truth does not depend on how many times
    /// a compressed record repeated the same name.
    pub extra_names: Vec<Arc<str>>,
    /// Addresses the authority/additional sections reveal — A/AAAA
    /// records and SVCB/HTTPS hints outside the answer chain. Checked
    /// against the explicit address denies; they never mint grants.
    /// Deduplicated for the same reason as `extra_names`.
    pub extra_addrs: Vec<std::net::IpAddr>,
    /// `false` when the answer's wire form could not be fully walked —
    /// any section, including a malformed authority/additional record,
    /// OPT violation, or trailing bytes — so the record says the parse
    /// was partial instead of implying an empty observation.
    pub decoded: bool,
}

/// Maximum CNAME hops followed in one answer — a bound against
/// malformed or malicious chains, not a policy limit.
pub(super) const MAX_CHAIN_DEPTH: usize = 16;

/// Resource-record walk budget across answer, authority, and additional
/// sections. A maximum-size message can otherwise carry thousands of
/// minimum-length records even though every one costs decode and
/// canonicalization work.
pub(crate) const MAX_RESPONSE_RECORDS: usize = 256;
/// Cumulative budget for names expanded out of the compressed wire form
/// plus their canonical retained spellings. One compression pointer can
/// repeat a 253-byte name at two-bytes-per-copy wire cost; this budget
/// makes that amplification deterministic instead of proportional to
/// the attacker's message filling.
pub(crate) const MAX_EXPANDED_NAME_BYTES: usize = 16 * 1024;
/// Cumulative budget for policy-relevant observations and small decode
/// containers — aliases, target names, addresses, section destinations,
/// and retained address-hint parameters. Duplicates spend the budget
/// too: deduplication bounds retained memory, but the repeated
/// observation is still attacker-supplied work.
pub(crate) const MAX_RESPONSE_OBSERVATIONS: usize = 256;
/// Identical duplicate observations tolerated before fail-close. A small
/// allowance covers upstreams that emit a repeated RRset member without
/// letting compressed duplicates dominate the decode state.
pub(crate) const MAX_DUPLICATE_OBSERVATIONS: usize = 8;

/// A cumulative decode ledger ran out during work that must be
/// distinguished from "no such record" — notably DNAME chain matching.
struct DecodeBudgetExhausted;

/// Per-response decode-work ledger. Every spender is monotone — a
/// budget is never refunded — so malformed ordering tricks cannot
/// reclaim work by being deduplicated or later proving irrelevant.
struct DecodeBudget {
    records: usize,
    expanded_name_bytes: usize,
    observations: usize,
    duplicates: usize,
}

impl DecodeBudget {
    fn new() -> Self {
        Self {
            records: MAX_RESPONSE_RECORDS,
            expanded_name_bytes: MAX_EXPANDED_NAME_BYTES,
            observations: MAX_RESPONSE_OBSERVATIONS,
            duplicates: MAX_DUPLICATE_OBSERVATIONS,
        }
    }

    fn spend_record(&mut self) -> bool {
        if self.records == 0 {
            return false;
        }
        self.records -= 1;
        true
    }

    fn charge_expanded_name(&mut self, bytes: usize) -> bool {
        if bytes > self.expanded_name_bytes {
            return false;
        }
        self.expanded_name_bytes -= bytes;
        true
    }

    fn spend_observation(&mut self) -> bool {
        if self.observations == 0 {
            return false;
        }
        self.observations -= 1;
        true
    }

    fn spend_duplicate(&mut self) -> bool {
        if self.duplicates == 0 {
            return false;
        }
        self.duplicates -= 1;
        true
    }
}

/// Canonical response names interned for the lifetime of one parse.
/// Compression makes repetition cheap on the wire; interning makes the
/// first expanded spelling the only retained allocation and every later
/// use an `Arc` clone. Duplicates are still counted by `DecodeBudget`.
struct NameInterner {
    names: HashSet<Arc<str>>,
}

impl NameInterner {
    fn intern(&mut self, name: String) -> Arc<str> {
        if let Some(existing) = self.names.get(name.as_str()) {
            return existing.clone();
        }
        let name: Arc<str> = Arc::from(name);
        self.names.insert(name.clone());
        name
    }
}

type AliasTuple = (Arc<str>, Arc<str>, u32);

/// Mutable decoded state for one upstream response. Vectors hold the
/// deduplicated first occurrence in wire order; the `seen` maps share
/// the same `Arc` allocations rather than retaining parallel strings.
struct DecodeState {
    budget: DecodeBudget,
    interner: NameInterner,
    cnames: Vec<AliasTuple>,
    dnames: Vec<AliasTuple>,
    svc_targets: Vec<AliasTuple>,
    addrs: Vec<(Arc<str>, std::net::IpAddr, u32)>,
    extra_names: Vec<Arc<str>>,
    extra_addrs: Vec<std::net::IpAddr>,
    alias_seen: HashSet<(u16, Arc<str>, Arc<str>)>,
    answer_addr_indexes: HashMap<(Arc<str>, std::net::IpAddr), usize>,
    extra_name_seen: HashSet<Arc<str>>,
    extra_target_seen: HashSet<(u16, Arc<str>, Arc<str>)>,
    extra_addr_seen: HashSet<std::net::IpAddr>,
    extra_addr_fact_seen: HashSet<(u16, Arc<str>, std::net::IpAddr)>,
}

impl DecodeState {
    fn new() -> Self {
        Self {
            budget: DecodeBudget::new(),
            interner: NameInterner {
                names: HashSet::new(),
            },
            cnames: Vec::new(),
            dnames: Vec::new(),
            svc_targets: Vec::new(),
            addrs: Vec::new(),
            extra_names: Vec::new(),
            extra_addrs: Vec::new(),
            alias_seen: HashSet::new(),
            answer_addr_indexes: HashMap::new(),
            extra_name_seen: HashSet::new(),
            extra_target_seen: HashSet::new(),
            extra_addr_seen: HashSet::new(),
            extra_addr_fact_seen: HashSet::new(),
        }
    }

    /// Charge one decoded wire name. The `+ 1` is the root terminator:
    /// even the empty root name is not free work.
    fn charge_wire_name(&mut self, name: &str) -> bool {
        self.budget.charge_expanded_name(name.len() + 1)
    }

    /// Charge the canonical spelling retained or judged after decoding.
    /// Wire and canonical bytes are charged separately: both expansions
    /// exist transiently, and canonicalization is attacker-influenced
    /// work just like decompression.
    fn charge_canonical_name(&mut self, name: &str) -> bool {
        self.budget.charge_expanded_name(name.len() + 1)
    }

    /// Account for one RR header read. The record budget is cumulative
    /// across all three sections, and the owner expansion is charged
    /// even for a class/type the rest of the walk ignores.
    fn begin_record(&mut self, rr: &Rr<'_>) -> bool {
        self.budget.spend_record() && self.charge_wire_name(&rr.name)
    }

    /// Canonicalize and intern a record owner. `begin_record` has
    /// already charged the compressed wire expansion; this charges the
    /// canonical spelling and returns the single retained copy.
    fn canonical_owner(&mut self, raw: &str) -> Option<Arc<str>> {
        let canonical = canonical_name(raw);
        if !self.charge_canonical_name(&canonical) {
            return None;
        }
        Some(self.interner.intern(canonical))
    }

    /// Intern a destination name decoded and charged by an RDATA
    /// helper. Interning itself has no semantic budget outcome — the
    /// expanded-byte and observation budgets are the accounting.
    fn intern_name(&mut self, name: String) -> Arc<str> {
        self.interner.intern(name)
    }

    /// Retain a section name at most once in first-wire order. The
    /// policy result does not depend on multiplicity, and ordinary
    /// responses legitimately repeat owners across an RRset — repetition
    /// is not duplicate evidence unless the whole destination fact
    /// repeats (see `observe_extra_target`/`observe_extra_addr_for`).
    fn retain_extra_name(&mut self, name: Arc<str>) {
        if self.extra_name_seen.insert(name.clone()) {
            self.extra_names.push(name);
        }
    }

    /// Account for one owner-only section-name observation.
    fn observe_extra_name(&mut self, name: Arc<str>) -> bool {
        if !self.budget.spend_observation() {
            return false;
        }
        self.retain_extra_name(name);
        true
    }

    /// Account for one target-carrying destination fact. Reusing the
    /// same target under a different owner is ordinary DNS data; only
    /// the exact `(type, owner, target)` fact repeating is compressed-
    /// duplicate evidence and spends the small duplicate allowance.
    fn observe_extra_target(&mut self, rtype: u16, owner: Arc<str>, target: Arc<str>) -> bool {
        if !self.budget.spend_observation() {
            return false;
        }
        if !self
            .extra_target_seen
            .insert((rtype, owner, target.clone()))
        {
            return self.budget.spend_duplicate();
        }
        self.retain_extra_name(target);
        true
    }

    /// Account for one address-carrying destination fact. The output
    /// address set is deduplicated for policy evaluation, while the
    /// duplicate budget keys the complete `(type, owner, address)` fact
    /// so co-located legitimate destinations are not mistaken for a
    /// repeated record.
    fn observe_extra_addr_for(
        &mut self,
        rtype: u16,
        owner: Arc<str>,
        addr: std::net::IpAddr,
    ) -> bool {
        if !self.budget.spend_observation() {
            return false;
        }
        if !self.extra_addr_fact_seen.insert((rtype, owner, addr)) {
            return self.budget.spend_duplicate();
        }
        if self.extra_addr_seen.insert(addr) {
            self.extra_addrs.push(addr);
        }
        true
    }

    /// Retain one alias/service target, dropping exact duplicates before
    /// they clone into the chain-walk vectors. CNAME and DNAME tuples are
    /// distinct semantics; SVCB and HTTPS stay distinct as wire types.
    fn observe_alias(&mut self, rtype: u16, owner: Arc<str>, target: Arc<str>, ttl: u32) -> bool {
        if !self.budget.spend_observation() {
            return false;
        }
        if self
            .alias_seen
            .insert((rtype, owner.clone(), target.clone()))
        {
            match rtype {
                RRTYPE_CNAME => self.cnames.push((owner, target, ttl)),
                RRTYPE_DNAME => self.dnames.push((owner, target, ttl)),
                RRTYPE_SVCB | RRTYPE_HTTPS => self.svc_targets.push((owner, target, ttl)),
                _ => {}
            }
            true
        } else {
            // The duplicate may carry a lower TTL. Merge downward even
            // though the fact itself is dropped: deduplication must
            // never extend the lifetime a response can mint.
            let aliases = match rtype {
                RRTYPE_CNAME => Some(&mut self.cnames),
                RRTYPE_DNAME => Some(&mut self.dnames),
                RRTYPE_SVCB | RRTYPE_HTTPS => Some(&mut self.svc_targets),
                _ => None,
            };
            if let Some(aliases) = aliases
                && let Some((_, _, retained_ttl)) =
                    aliases.iter_mut().find(|(seen_owner, seen_target, _)| {
                        seen_owner.as_ref() == owner.as_ref()
                            && seen_target.as_ref() == target.as_ref()
                    })
            {
                *retained_ttl = (*retained_ttl).min(ttl);
            }
            self.budget.spend_duplicate()
        }
    }

    /// Retain an answer-section address keyed by its owner. Repeats are
    /// deduplicated at the minimum TTL seen: merging must never extend
    /// the lifetime of the grant the answer can mint.
    fn observe_answer_addr(&mut self, owner: Arc<str>, addr: std::net::IpAddr, ttl: u32) -> bool {
        if !self.budget.spend_observation() {
            return false;
        }
        let key = (owner.clone(), addr);
        if let Some(&index) = self.answer_addr_indexes.get(&key) {
            self.addrs[index].2 = self.addrs[index].2.min(ttl);
            self.budget.spend_duplicate()
        } else {
            self.answer_addr_indexes.insert(key, self.addrs.len());
            self.addrs.push((owner, addr, ttl));
            true
        }
    }

    /// Collect one answer-section SVCB/HTTPS payload: its target joins
    /// the alias/service walk and its address hints join the owner's
    /// candidate address set. Every retained fact is budgeted; malformed
    /// hint lengths fail the whole response rather than partially parse.
    fn observe_answer_svcb(
        &mut self,
        rtype: u16,
        owner: Arc<str>,
        target: String,
        params: Vec<(u16, Vec<u8>)>,
        ttl: u32,
    ) -> bool {
        if !target.is_empty() {
            let target = self.intern_name(target);
            if !self.observe_alias(rtype, owner.clone(), target, ttl) {
                return false;
            }
        }
        for (key, value) in params {
            match key {
                SVC_PARAM_IPV4HINT => {
                    if value.len() % 4 != 0 {
                        return false;
                    }
                    for b in value.as_chunks::<4>().0 {
                        let addr =
                            std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                        if !self.observe_answer_addr(owner.clone(), addr, ttl) {
                            return false;
                        }
                    }
                }
                SVC_PARAM_IPV6HINT => {
                    if value.len() % 16 != 0 {
                        return false;
                    }
                    for b in value.as_chunks::<16>().0 {
                        let addr = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*b));
                        if !self.observe_answer_addr(owner.clone(), addr, ttl) {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }

    /// Collect the destinations of one name-bearing RDATA into the
    /// deny-judged extra sets, interning each decoded name before it is
    /// retained and stopping at the first exhausted budget.
    fn collect_extra_dest(&mut self, rtype: u16, owner: Arc<str>, dest: RdataDest) -> bool {
        if !self.observe_extra_name(owner.clone()) {
            return false;
        }
        for name in dest.names.into_iter().filter(|n| !n.is_empty()) {
            let name = self.intern_name(name);
            if !self.observe_extra_target(rtype, owner.clone(), name) {
                return false;
            }
        }
        for addr in dest.addrs {
            if !self.observe_extra_addr_for(rtype, owner.clone(), addr) {
                return false;
            }
        }
        true
    }
}

/// Decode one uncompressed-or-compressed wire name under the response's
/// cumulative expansion budget. Charging after the bounded single-name
/// decode is sufficient: `decode_name` itself caps one expansion at 255
/// bytes, while this ledger is what stops thousands of repetitions.
fn decode_response_name(
    buf: &[u8],
    off: usize,
    budget: &mut DecodeBudget,
) -> Option<(String, usize)> {
    let (name, end) = decode_name(buf, off, true)?;
    if !budget.charge_expanded_name(name.len() + 1) {
        return None;
    }
    Some((name, end))
}

/// Canonicalize a decoded/embedded host under the same expansion budget.
fn canonical_response_name(raw: &str, budget: &mut DecodeBudget) -> Option<String> {
    let canonical = canonical_name(raw);
    if !budget.charge_expanded_name(canonical.len() + 1) {
        return None;
    }
    Some(canonical)
}

/// Decode and canonicalize a domain name in RDATA.
fn decode_canonical_response_name(
    buf: &[u8],
    off: usize,
    budget: &mut DecodeBudget,
) -> Option<(String, usize)> {
    let (raw, end) = decode_response_name(buf, off, budget)?;
    let canonical = canonical_response_name(&raw, budget)?;
    Some((canonical, end))
}

/// SVCB/HTTPS `SvcParam` keys carrying destination material the name
/// layer must judge: `ipv4hint`/`ipv6hint` hold addresses a client may
/// dial without further lookups. Other params (alpn, port, ech,
/// dohpath…) shape the connection, not its destination name/address,
/// and stay uninterpreted.
pub(super) const SVC_PARAM_IPV4HINT: u16 = 4;
pub(super) const SVC_PARAM_IPV6HINT: u16 = 6;

/// Decoded SVCB/HTTPS RDATA: `SvcPriority`, `TargetName`, and the
/// destination-carrying `key/value` SvcParams in wire order. Opaque
/// params are structurally validated but never copied into decoded
/// state — they do not name or number a destination.
type SvcbRdata = (u16, String, Vec<(u16, Vec<u8>)>);

/// Decode an SVCB/HTTPS RDATA: `SvcPriority` + `TargetName` + the
/// `key/len/value` SvcParam list. `None` on a truncated name, a
/// param that overruns RDATA, or trailing bytes — an unparseable
/// record is undecoded evidence, not a partially-trusted one.
fn decode_svcb_rdata(
    buf: &[u8],
    off: usize,
    len: usize,
    budget: &mut DecodeBudget,
) -> Option<SvcbRdata> {
    let end = off.checked_add(len)?;
    let &hi = buf.get(off)?;
    let &lo = buf.get(off + 1)?;
    let priority = u16::from_be_bytes([hi, lo]);
    let (target, mut pos) = decode_canonical_response_name(buf, off + 2, budget)?;
    if pos > end {
        return None;
    }
    let mut params = Vec::new();
    while pos < end {
        let fixed = buf.get(pos..pos + 4)?;
        let key = u16::from_be_bytes([fixed[0], fixed[1]]);
        let plen = u16::from_be_bytes([fixed[2], fixed[3]]) as usize;
        pos += 4;
        if pos + plen > end {
            return None;
        }
        if matches!(key, SVC_PARAM_IPV4HINT | SVC_PARAM_IPV6HINT) {
            // One retained container per hint param as well as one
            // observation per address inside it: thousands of tiny
            // Vec allocations cannot ride under the address count.
            if !budget.spend_observation() {
                return None;
            }
            params.push((key, buf[pos..pos + plen].to_vec()));
        }
        pos += plen;
    }
    Some((priority, target, params))
}

/// The hop a DNAME synthesizes for `head`: a DNAME rewrites only
/// proper descendants of its owner (RFC 6672 — the owner itself is
/// not rewritten), replacing the owner suffix with the target. The
/// longest covering owner wins. `Ok(None)` means no DNAME applies;
/// budget exhaustion is an error because it must not masquerade as a
/// negative match and truncate the chain silently.
fn dname_target(
    dnames: &[AliasTuple],
    head: &str,
    budget: &mut DecodeBudget,
) -> Result<Option<(String, u32)>, DecodeBudgetExhausted> {
    let Some((owner, target, ttl)) = dnames
        .iter()
        .filter(|(owner, _, _)| {
            head.len() > owner.len()
                && head.ends_with(&**owner)
                && head.as_bytes()[head.len() - owner.len() - 1] == b'.'
        })
        .max_by_key(|(owner, _, _)| owner.len())
    else {
        return Ok(None);
    };
    let prefix = &head[..head.len() - owner.len() - 1];
    let synthesized = format!("{prefix}.{}", &**target);
    let Some(canonical) = canonical_response_name(&synthesized, budget) else {
        return Err(DecodeBudgetExhausted);
    };
    Ok(Some((canonical, *ttl)))
}

/// Decode the domain name inside `rr`'s RDATA after `prefix` bytes of
/// fixed fields (NS/PTR = 0, MX/KX = preference, SRV = priority+weight+
/// port), canonicalized. `None` when the name does not decode or would
/// read past the record — undecoded evidence, not a partial read.
fn decode_named_rdata(
    buf: &[u8],
    rr: &Rr<'_>,
    prefix: usize,
    budget: &mut DecodeBudget,
) -> Option<String> {
    let end = rr.rdata_off.checked_add(rr.rdata_len)?;
    let start = rr.rdata_off.checked_add(prefix)?;
    if start > end {
        return None;
    }
    let (name, stop) = decode_canonical_response_name(buf, start, budget)?;
    if stop > end {
        return None;
    }
    Some(name)
}

/// Decode a NAPTR replacement name: ORDER + PREFERENCE + three
/// length-prefixed character-strings + a domain name. `None` on any
/// truncation or overrun — the whole record is judged or nothing is.
fn decode_naptr_rdata(buf: &[u8], rr: &Rr<'_>, budget: &mut DecodeBudget) -> Option<String> {
    let end = rr.rdata_off.checked_add(rr.rdata_len)?;
    let mut pos = rr.rdata_off.checked_add(4)?;
    for _ in 0..3 {
        let len = *buf.get(pos)? as usize;
        pos = pos.checked_add(1 + len)?;
        if pos > end {
            return None;
        }
    }
    let (name, stop) = decode_canonical_response_name(buf, pos, budget)?;
    if stop > end {
        return None;
    }
    Some(name)
}

/// Whether `rtype`'s RDATA can carry a destination — the complete set
/// of destination-bearing record types this gate judges. Types left
/// out are genuinely opaque for destination policy: DNSSEC material
/// whose names are chain metadata, not dial targets (RRSIG signer
/// name, NXT next-name, NSEC3/DS/DNSKEY/DSO, TSIG/TKEY algorithm
/// names), crypto/identity blobs (TXT/CAA/TLSA/SSHFP/HINFO/KEY/CERT),
/// mailbox-agent names the workload never dials (MINFO/RP), locator
/// and prefix identifiers rather than socket destinations (APL, NID,
/// L32, L64), and X.25/ISDN numbering records. Whatever a still-opaque
/// type's bytes may embed, they mint nothing — and a name a workload
/// derives from them resolves only through this gate, where it is
/// judged on its own query.
fn rdata_names_target(rtype: u16) -> bool {
    matches!(
        rtype,
        // Name at RDATA offset 0: nameserver, alias targets, agent and
        // mailbox hosts, NSAP pointers.
        RRTYPE_NS | RRTYPE_PTR | RRTYPE_MD | RRTYPE_MF | RRTYPE_MB | RRTYPE_MG | RRTYPE_MR
        | RRTYPE_NSAP_PTR
        // Name after one u16 (preference/subtype/priority).
        | RRTYPE_MX | RRTYPE_KX | RRTYPE_AFSDB | RRTYPE_RT | RRTYPE_LP
        // SRV's three u16s precede its target; NAPTR's walks strings;
        // PX and TALINK pack two names; IPSECKEY/AMTRELAY gateways are
        // an address or a name; HIP lists rendezvous servers; URI's
        // authority host is a dial destination.
        | RRTYPE_SRV | RRTYPE_NAPTR | RRTYPE_PX | RRTYPE_TALINK | RRTYPE_IPSECKEY
        | RRTYPE_HIP | RRTYPE_URI | RRTYPE_AMTRELAY
    )
}

/// The destinations a record's RDATA reveals — names judged by the
/// name policy, addresses by the address deny rules. The record owner
/// is collected by the caller, not here.
#[derive(Default)]
struct RdataDest {
    names: Vec<String>,
    addrs: Vec<std::net::IpAddr>,
}

impl RdataDest {
    fn one_name(name: String) -> Self {
        Self {
            names: vec![name],
            addrs: Vec::new(),
        }
    }
}

/// `n` domain names packed back-to-back inside `rr`'s RDATA after
/// `prefix` bytes of fixed fields, filling the record exactly (PX has
/// preference + two names; TALINK has two). `None` on any undecodable
/// or overrunning name — undecoded evidence, not a partial read.
fn decode_name_seq(
    buf: &[u8],
    rr: &Rr<'_>,
    prefix: usize,
    n: usize,
    budget: &mut DecodeBudget,
) -> Option<Vec<String>> {
    let end = rr.rdata_off.checked_add(rr.rdata_len)?;
    let mut pos = rr.rdata_off.checked_add(prefix)?;
    let mut names = Vec::with_capacity(n);
    for _ in 0..n {
        let (name, stop) = decode_canonical_response_name(buf, pos, budget)?;
        if stop > end {
            return None;
        }
        names.push(name);
        pos = stop;
    }
    (pos == end).then_some(names)
}

/// A fixed-length address field at `off` — IPv4 (4 bytes) or IPv6
/// (16) per `v6`. `None` when it would read past the record.
fn decode_addr_field(buf: &[u8], off: usize, end: usize, v6: bool) -> Option<std::net::IpAddr> {
    let len = if v6 { 16 } else { 4 };
    let b = buf.get(off..off.checked_add(len)?)?;
    if off + len > end {
        return None;
    }
    Some(if v6 {
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?))
    } else {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    })
}

/// Whether `name` is a DNS name the wire could legitimately carry —
/// non-empty labels of at most 63 ASCII alphanumeric/hyphen/underscore
/// bytes joined by dots, at most 253 bytes total. Anything else is not
/// a name the name layer can judge.
fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The hosts a URI RR target dials, read under RFC 3986 authority
/// rules — usually one, but SIP carries the routing override `maddr`
/// alongside the base host. An empty vec covers URIs provably
/// carrying no dial target — opaque forms whose embedded names
/// resolve back through this gate (`mailto:`, `xmpp:`, …) or carry
/// none at all (`urn:`, `data:`).
/// `Err` marks spellings a client could read with a host the gate
/// never judged — unjudgeable, so the record must fail closed rather
/// than relay a guessed host: `\` anywhere in a special-scheme target
/// (WHATWG folds it to `/` and can redraw the authority boundary), a
/// `\` inside the authority itself, an empty authority (`scheme:///x`
/// — special schemes read the next segment as host), `//`-less
/// targets of WHATWG special schemes (`http:host`, `file:/path`),
/// and `//`-less targets of unknown schemes — URI RRs resolve under
/// scheme-specific rules (RFC 7553), so only schemes whose grammar
/// this parser knows are opaque-passed.
fn uri_host(target: &str) -> Result<Vec<&str>, ()> {
    let (scheme, rest) = target.split_once(':').ok_or(())?;
    if scheme.is_empty()
        || !scheme.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
            }
        })
    {
        return Err(());
    }
    if matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "ws" | "wss" | "ftp" | "file"
    ) && (rest.contains('\\') || !rest.starts_with("//"))
    {
        return Err(());
    }
    let Some(auth) = rest.strip_prefix("//") else {
        return opaque_scheme_hosts(&scheme.to_ascii_lowercase(), rest);
    };
    let authority = auth.split(['/', '?', '#']).next().unwrap_or(auth);
    if authority.is_empty() || authority.contains('\\') {
        return Err(());
    }
    let host = authority_host(authority)?;
    Ok(vec![host])
}

/// `user@host[:port]` / `[v6]:port` authority's host part.
fn authority_host(authority: &str) -> Result<&str, ()> {
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = match hostport.strip_prefix('[') {
        Some(b) => b.split(']').next().unwrap_or_default(),
        None => hostport.split(':').next().unwrap_or_default(),
    };
    if host.is_empty() || host.contains('%') {
        return Err(());
    }
    Ok(host)
}

/// The dial targets of a `//`-less URI RR, for the schemes whose
/// grammar puts them there. An empty vec only for schemes proven to
/// carry no direct destination — opaque identifiers and mailbox/IM
/// addresses whose embedded domain resolves through this gate on its
/// own query; every other scheme's grammar is unknown territory and
/// fails closed rather than guess.
fn opaque_scheme_hosts<'a>(scheme: &str, rest: &'a str) -> Result<Vec<&'a str>, ()> {
    match scheme {
        // RFC 3261 (SIP): `user@host[:port];params` — the `maddr`
        // parameter overrides the host as the actual dial target, so
        // every `maddr` value is judged alongside the host. `?`
        // headers and `;` inside userinfo make the boundary
        // unrecoverable — fail closed.
        "sip" | "sips" => {
            if rest.contains('?') || rest.contains('\\') {
                return Err(());
            }
            let authority = rest.split(';').next().unwrap_or(rest);
            if !authority.contains('@') && rest[authority.len()..].contains('@') {
                // A `;` inside userinfo would split the authority
                // wrong — the real host sits past it, unjudged.
                return Err(());
            }
            let mut hosts = vec![authority_host(authority)?];
            for param in rest[authority.len()..].split(';').skip(1) {
                if let Some(v) = param
                    .split_once('=')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("maddr"))
                    .map(|(_, v)| v)
                {
                    // The borrowed-host list is decoded state too: cap
                    // it before thousands of `maddr` parameters turn one
                    // URI string into a large transient vector.
                    if hosts.len() >= MAX_RESPONSE_OBSERVATIONS {
                        return Err(());
                    }
                    hosts.push(authority_host(v)?);
                }
            }
            Ok(hosts)
        }
        // RFC 7064 (STUN/TURN): `host[:port][?transport=]` sits
        // directly after the colon; an IP literal there is dialed
        // without DNS, so it must reach the address rules. `;` is
        // not part of the grammar — unjudgeable params, fail closed.
        "stun" | "stuns" | "turn" | "turns" => {
            if rest.contains(';') || rest.contains('\\') {
                return Err(());
            }
            let authority = rest.split('?').next().unwrap_or(rest);
            Ok(vec![authority_host(authority)?])
        }
        // Mailbox/IM/acct addresses embed a domain the client resolves
        // via DNS — this gate judges that query. E.164 numbers, URNs,
        // inline data, message IDs, geo coordinates, and browser-local
        // references name no host at all.
        "mailto" | "tel" | "sms" | "urn" | "data" | "mid" | "cid" | "acct" | "im" | "pres"
        | "xmpp" | "news" | "nntp" | "geo" | "about" | "javascript" | "blob" | "dns" | "tag" => {
            Ok(Vec::new())
        }
        _ => Err(()),
    }
}

/// Every destination an RDATA reveals — the nameserver of NS/AFSDB,
/// the exchange of MX/KX/RT/LP, the target of SRV, the replacement of
/// NAPTR, the pointed-to name of PTR/MD/MF/MB/MG/MR/NSAP-PTR, PX and
/// TALINK's name pairs, IPSECKEY/AMTRELAY's gateway or relay (address
/// or name), HIP's rendezvous servers, URI's authority host. `None`
/// when the RDATA does not decode; callers treat that as malformed,
/// never as "no destination". Caller only consults this for
/// `rdata_names_target` types.
fn decode_rdata_dest(buf: &[u8], rr: &Rr<'_>, budget: &mut DecodeBudget) -> Option<RdataDest> {
    let end = rr.rdata_off.checked_add(rr.rdata_len)?;
    let dest = match rr.rtype {
        RRTYPE_MX | RRTYPE_KX | RRTYPE_AFSDB | RRTYPE_RT | RRTYPE_LP => {
            RdataDest::one_name(decode_named_rdata(buf, rr, 2, budget)?)
        }
        RRTYPE_SRV => RdataDest::one_name(decode_named_rdata(buf, rr, 6, budget)?),
        RRTYPE_NAPTR => RdataDest::one_name(decode_naptr_rdata(buf, rr, budget)?),
        RRTYPE_PX => RdataDest {
            names: decode_name_seq(buf, rr, 2, 2, budget)?,
            addrs: Vec::new(),
        },
        RRTYPE_TALINK => RdataDest {
            names: decode_name_seq(buf, rr, 0, 2, budget)?,
            addrs: Vec::new(),
        },
        RRTYPE_IPSECKEY => {
            // precedence, gateway type, algorithm, then a gateway
            // (none / IPv4 / IPv6 / name) and an opaque public key.
            if rr.rdata_len < 3 {
                return None;
            }
            let gw_off = rr.rdata_off + 3;
            let mut dest = RdataDest::default();
            match buf[rr.rdata_off + 1] {
                0 => {}
                1 => dest.addrs.push(decode_addr_field(buf, gw_off, end, false)?),
                2 => dest.addrs.push(decode_addr_field(buf, gw_off, end, true)?),
                3 => dest.names.push(decode_named_rdata(buf, rr, 3, budget)?),
                _ => return None,
            }
            dest
        }
        RRTYPE_AMTRELAY => {
            // precedence + discovery/relay-type byte, then the relay —
            // none / IPv4 / IPv6 / name — filling the record.
            if rr.rdata_len < 2 {
                return None;
            }
            let relay_off = rr.rdata_off + 2;
            let mut dest = RdataDest::default();
            match buf[rr.rdata_off + 1] & 0x7F {
                0 if relay_off == end => {}
                1 => dest
                    .addrs
                    .push(decode_addr_field(buf, relay_off, end, false)?),
                2 => dest
                    .addrs
                    .push(decode_addr_field(buf, relay_off, end, true)?),
                3 => {
                    let (name, stop) = decode_canonical_response_name(buf, relay_off, budget)?;
                    if stop != end {
                        return None;
                    }
                    dest.names.push(name);
                }
                _ => return None,
            }
            dest
        }
        RRTYPE_HIP => {
            // HIT length, PK algorithm, PK length, public key, HIT —
            // then rendezvous server names packed to the record end.
            if rr.rdata_len < 4 {
                return None;
            }
            let hit_len = buf[rr.rdata_off] as usize;
            let pk_len =
                u16::from_be_bytes([buf[rr.rdata_off + 2], buf[rr.rdata_off + 3]]) as usize;
            let mut pos = rr
                .rdata_off
                .checked_add(4)?
                .checked_add(pk_len)?
                .checked_add(hit_len)?;
            if pos > end {
                return None;
            }
            let mut dest = RdataDest::default();
            while pos < end {
                // Rendezvous names are collected before the caller can
                // deduplicate them, so cap this transient vector too —
                // compression makes each additional name cheap on the
                // wire even when its expansion is small.
                if dest.names.len() >= MAX_RESPONSE_OBSERVATIONS {
                    return None;
                }
                let (name, stop) = decode_canonical_response_name(buf, pos, budget)?;
                if stop > end {
                    return None;
                }
                dest.names.push(name);
                pos = stop;
            }
            dest
        }
        RRTYPE_URI => {
            // priority, weight, then a URI target — its authority host
            // is the connect destination, folded to canonical form and
            // judged as an address or a name. Encoded spellings and
            // non-name hosts are unjudgeable — malformed, not skipped.
            if rr.rdata_len < 4 {
                return None;
            }
            let target = std::str::from_utf8(&buf[rr.rdata_off + 4..end]).ok()?;
            let mut dest = RdataDest::default();
            for host in uri_host(target).ok()? {
                let canonical = canonical_response_name(host, budget)?;
                match canonical.parse::<std::net::IpAddr>() {
                    // The WHATWG fold already flattened every numeric
                    // IPv4 spelling — hex, octal, decimal, short —
                    // into the dotted form the deny rules judge.
                    Ok(ip) => dest.addrs.push(ip),
                    Err(_) if is_dns_name(&canonical) => dest.names.push(canonical),
                    Err(_) => return None,
                }
            }
            dest
        }
        _ => RdataDest::one_name(decode_named_rdata(buf, rr, 0, budget)?),
    };
    Some(dest)
}

/// Validate an SOA/NSEC RDATA structurally — names must decode inside
/// the record and trailing fields must be well-formed. Their names are
/// zone metadata (the zone's primary server and responsible mailbox;
/// the NSEC proof boundary), never destinations the workload dials, so
/// nothing is collected or returned: `Some(())` is well-formed,
/// `None` marks the record — and response — undecodable.
fn validate_metadata_rdata(buf: &[u8], rr: &Rr<'_>, budget: &mut DecodeBudget) -> Option<()> {
    let end = rr.rdata_off.checked_add(rr.rdata_len)?;
    match rr.rtype {
        RRTYPE_SOA => {
            let (_, mid) = decode_response_name(buf, rr.rdata_off, budget)?;
            if mid > end {
                return None;
            }
            let (_, tail) = decode_response_name(buf, mid, budget)?;
            // SERIAL/REFRESH/RETRY/EXPIRE/MINIMUM — five u32s exactly.
            (tail.checked_add(20)? == end).then_some(())
        }
        RRTYPE_NSEC => {
            let (_, mut pos) = decode_response_name(buf, rr.rdata_off, budget)?;
            // Type bitmaps (RFC 4034 §4.1.2): at least one
            // (window, length 1..=32, bitmap) block, window
            // numbers strictly increasing, blocks tiled to `end`.
            let mut prev_window: Option<u8> = None;
            while pos < end {
                if end - pos < 2 {
                    return None;
                }
                let window = buf[pos];
                let len = buf[pos + 1] as usize;
                if !(1..=32).contains(&len)
                    || pos + 2 + len > end
                    || prev_window.is_some_and(|w| window <= w)
                {
                    return None;
                }
                prev_window = Some(window);
                pos += 2 + len;
            }
            prev_window.is_some().then_some(())
        }
        _ => None,
    }
}

/// Judge one authority/additional record. `read_rr` already bounded
/// the record on the wire; here the OPT placement rules hold (RFC
/// 6891 — additional section only, root owner, at most one per
/// message) and destination-carrying RDATA decode under the same
/// rules the answer section applies. Returns `false` to mark the
/// whole response undecoded — an unparseable record in any section
/// means the relay would ship bytes the checks never walked.
fn read_extra_rr(
    buf: &[u8],
    rr: &Rr<'_>,
    in_additional: bool,
    opt_seen: &mut bool,
    state: &mut DecodeState,
) -> bool {
    if !state.begin_record(rr) {
        return false;
    }
    if rr.rtype == RRTYPE_OPT {
        return in_additional && rr.name.is_empty() && !std::mem::replace(opt_seen, true);
    }
    if rr.class != 1 {
        // IN is the only class this resolver serves; foreign-class
        // records are not destinations for the allow list.
        return true;
    }
    match rr.rtype {
        RRTYPE_CNAME | RRTYPE_DNAME => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_canonical_response_name(buf, rr.rdata_off, &mut state.budget) {
                Some((target, end)) if end <= rr.rdata_off + rr.rdata_len => {
                    let target = state.intern_name(target);
                    state.observe_extra_name(owner.clone())
                        && state.observe_extra_target(rr.rtype, owner, target)
                }
                _ => false,
            }
        }
        RRTYPE_A if rr.rdata_len == 4 => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b = &buf[rr.rdata_off..rr.rdata_off + 4];
            let addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            state.observe_extra_name(owner.clone())
                && state.observe_extra_addr_for(rr.rtype, owner, addr)
        }
        RRTYPE_AAAA if rr.rdata_len == 16 => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b: [u8; 16] = buf[rr.rdata_off..rr.rdata_off + 16].try_into().unwrap();
            let addr = std::net::IpAddr::V6(std::net::Ipv6Addr::from(b));
            state.observe_extra_name(owner.clone())
                && state.observe_extra_addr_for(rr.rtype, owner, addr)
        }
        RRTYPE_SVCB | RRTYPE_HTTPS if rr.rdata_len >= 3 => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_svcb_rdata(buf, rr.rdata_off, rr.rdata_len, &mut state.budget) {
                Some((_priority, target, params)) => {
                    if !state.observe_extra_name(owner.clone()) {
                        return false;
                    }
                    if !target.is_empty() {
                        let target = state.intern_name(target);
                        if !state.observe_extra_target(rr.rtype, owner.clone(), target) {
                            return false;
                        }
                    }
                    for (key, value) in params {
                        match key {
                            SVC_PARAM_IPV4HINT => {
                                if value.len() % 4 != 0 {
                                    return false;
                                }
                                for b in value.as_chunks::<4>().0 {
                                    if !state.observe_extra_addr_for(
                                        rr.rtype,
                                        owner.clone(),
                                        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                                            b[0], b[1], b[2], b[3],
                                        )),
                                    ) {
                                        return false;
                                    }
                                }
                            }
                            SVC_PARAM_IPV6HINT => {
                                if value.len() % 16 != 0 {
                                    return false;
                                }
                                for b in value.as_chunks::<16>().0 {
                                    if !state.observe_extra_addr_for(
                                        rr.rtype,
                                        owner.clone(),
                                        std::net::IpAddr::V6(std::net::Ipv6Addr::from(*b)),
                                    ) {
                                        return false;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    true
                }
                None => false,
            }
        }
        RRTYPE_WKS if rr.rdata_len >= 5 => {
            // Ancient but address-bearing: the first four RDATA bytes
            // name an IPv4 destination.
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b = &buf[rr.rdata_off..rr.rdata_off + 4];
            let addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            state.observe_extra_name(owner.clone())
                && state.observe_extra_addr_for(rr.rtype, owner, addr)
        }
        rtype if rdata_names_target(rtype) => {
            // These RDATA carry destinations the relay ships — they
            // decode completely or the answer is undecodable.
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_rdata_dest(buf, rr, &mut state.budget) {
                Some(dest) => state.collect_extra_dest(rr.rtype, owner, dest),
                None => false,
            }
        }
        RRTYPE_SOA | RRTYPE_NSEC => {
            // Zone metadata, not a destination: validated so malformed
            // bytes still fail closed, but none of its names — owner
            // included — is a policy name. The names still spend the
            // expansion budget because compression decoding is real work.
            validate_metadata_rdata(buf, rr, &mut state.budget).is_some()
        }
        _ => true,
    }
}

/// Judge one answer-section record and collect its bounded decoded
/// state. `false` marks the whole response undecoded: malformed wire,
/// an exhausted decode budget, or destination material that cannot be
/// retained within the response's deterministic limits.
fn read_answer_rr(buf: &[u8], rr: &Rr<'_>, state: &mut DecodeState) -> bool {
    if !state.begin_record(rr) {
        return false;
    }
    if rr.rtype == RRTYPE_OPT {
        // OPT belongs only to the additional section (RFC 6891) —
        // a pseudo-RR in the answer section is malformed, and its
        // CLASS field is a payload size, not IN, so it must be
        // refused before the class check would silently skip it.
        return false;
    }
    if rr.class != 1 {
        // IN is the only class this resolver serves; foreign-class
        // records are not destinations for the allow list.
        return true;
    }
    match rr.rtype {
        // Deliberate hardening (not a verbatim move of the pre-split
        // parser): the alias target must decode *and* end within its
        // own RDATA. A target that silently read into the next
        // record's bytes used to be relayed as a chain hop; a name
        // that failed to decode at all was dropped while the rest of
        // the answer shipped. Both now mark the answer undecoded —
        // the caller SERVFAILs rather than relay a partial read.
        RRTYPE_CNAME => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_canonical_response_name(buf, rr.rdata_off, &mut state.budget) {
                Some((target, end)) if end <= rr.rdata_off + rr.rdata_len => {
                    let target = state.intern_name(target);
                    // The relay ships this record whether or not the
                    // chain walk reaches its owner — an unrelated
                    // owner's alias still names a destination the name
                    // policy never sees. Feed both ends through the
                    // deny sets so it cannot smuggle a denied target.
                    state.observe_extra_name(owner.clone())
                        && state.observe_extra_name(target.clone())
                        && state.observe_alias(RRTYPE_CNAME, owner, target, rr.ttl)
                }
                _ => false,
            }
        }
        RRTYPE_DNAME => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_canonical_response_name(buf, rr.rdata_off, &mut state.budget) {
                Some((target, end)) if end <= rr.rdata_off + rr.rdata_len => {
                    let target = state.intern_name(target);
                    state.observe_extra_name(owner.clone())
                        && state.observe_extra_name(target.clone())
                        && state.observe_alias(RRTYPE_DNAME, owner, target, rr.ttl)
                }
                _ => false,
            }
        }
        RRTYPE_A if rr.rdata_len == 4 => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b = &buf[rr.rdata_off..rr.rdata_off + 4];
            state.observe_answer_addr(
                owner,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                rr.ttl,
            )
        }
        RRTYPE_AAAA if rr.rdata_len == 16 => {
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b: [u8; 16] = buf[rr.rdata_off..rr.rdata_off + 16].try_into().unwrap();
            state.observe_answer_addr(
                owner,
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(b)),
                rr.ttl,
            )
        }
        RRTYPE_SVCB | RRTYPE_HTTPS if rr.rdata_len >= 3 => {
            // The record carries a destination name (TargetName —
            // an alias in AliasMode, the service endpoint name in
            // ServiceMode) and may embed dialable addresses in
            // ipv4hint/ipv6hint. Relaying it unjudged would let an
            // allowed query name smuggle a denied destination past
            // the name layer, so an undecodable payload fails the
            // whole answer rather than passing a partial read.
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_svcb_rdata(buf, rr.rdata_off, rr.rdata_len, &mut state.budget) {
                Some((_priority, target, params)) => {
                    state.observe_answer_svcb(rr.rtype, owner, target, params, rr.ttl)
                }
                None => false,
            }
        }
        RRTYPE_WKS if rr.rdata_len >= 5 => {
            // Address-bearing ancient type — judged, never minted.
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            let b = &buf[rr.rdata_off..rr.rdata_off + 4];
            let addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            state.observe_extra_name(owner.clone())
                && state.observe_extra_addr_for(rr.rtype, owner, addr)
        }
        rtype if rdata_names_target(rtype) => {
            // Destination-bearing RDATA in the answer itself are
            // relayed verbatim — the revealed targets join the
            // extra sets for the same policy judgment (never the
            // chain: these records are data, not aliases).
            let Some(owner) = state.canonical_owner(&rr.name) else {
                return false;
            };
            match decode_rdata_dest(buf, rr, &mut state.budget) {
                Some(dest) => state.collect_extra_dest(rr.rtype, owner, dest),
                None => false,
            }
        }
        // Metadata, not destinations — structure validated, nothing
        // collected; an invalid record is undecodable.
        RRTYPE_SOA | RRTYPE_NSEC => validate_metadata_rdata(buf, rr, &mut state.budget).is_some(),
        _ => true,
    }
}

/// Walk an upstream answer's answer section. `forwarded_name` is the
/// canonical name the query asked for — the chain starts there, and
/// only records owned by the query name or a chain member count as
/// policy-relevant destinations.
pub(crate) fn parse_response(buf: &[u8], forwarded_name: &str) -> ParsedResponse {
    let mut out = ParsedResponse {
        rcode: 0,
        chain: Vec::new(),
        chain_truncated: false,
        addrs: Vec::new(),
        min_ttl: None,
        extra_names: Vec::new(),
        extra_addrs: Vec::new(),
        decoded: false,
    };
    if buf.len() < HEADER_LEN {
        return out;
    }
    out.rcode = buf[3] & 0x0F;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;

    let mut state = DecodeState::new();
    let mut pos = HEADER_LEN;
    for _ in 0..qd {
        let Some((_name, next)) = decode_response_name(buf, pos, &mut state.budget) else {
            return out;
        };
        let Some(next) = next.checked_add(4) else {
            return out;
        };
        if next > buf.len() {
            return out;
        }
        pos = next;
    }

    // Collect first, then walk: answer records are not guaranteed to be
    // ordered along the alias chain. Collection is where the cumulative
    // budgets apply — by the time the bounded chain walk starts, every
    // compressed expansion and duplicate has already been accounted.
    let mut decoded = true;
    for _ in 0..an {
        let Some((rr, next)) = read_rr(buf, pos) else {
            decoded = false;
            break;
        };
        pos = next;
        if !read_answer_rr(buf, &rr, &mut state) {
            decoded = false;
            break;
        }
    }

    // One owner carrying two *different* alias targets is malformed
    // wire data — an owner may hold exactly one CNAME and one
    // applicable DNAME — and following only the first would relay the
    // rest unjudged while a downstream resolver might pick either.
    // Fail closed like every other undecodable shape. Exact duplicates
    // were deduplicated under the duplicate budget during collection;
    // what remains here are distinct observations.
    if decoded {
        for aliases in [&state.cnames, &state.dnames] {
            let mut selected: HashMap<&str, &str> = HashMap::new();
            for (owner, target, _) in aliases {
                if selected
                    .insert(&**owner, &**target)
                    .is_some_and(|prev| prev != &**target)
                {
                    decoded = false;
                }
            }
        }
    }

    // Authority and additional sections are walked just as completely —
    // the relay ships their bytes verbatim, so a record this layer
    // could not parse would carry destinations the name/address checks
    // never saw. Destination-carrying records decode under the same
    // rules as the answer section; what they reveal is judged for
    // denies only, never minted into grants.
    if decoded {
        let mut opt_seen = false;
        for (count, in_additional) in [(ns, false), (ar, true)] {
            for _ in 0..count {
                let Some((rr, next)) = read_rr(buf, pos) else {
                    decoded = false;
                    break;
                };
                pos = next;
                if !read_extra_rr(buf, &rr, in_additional, &mut opt_seen, &mut state) {
                    decoded = false;
                    break;
                }
            }
            if !decoded {
                break;
            }
        }
        if decoded && pos != buf.len() {
            // Trailing bytes after the last record — the message is
            // malformed, not partially relayed.
            decoded = false;
        }
    }
    out.extra_names = std::mem::take(&mut state.extra_names);
    out.extra_addrs = std::mem::take(&mut state.extra_addrs);
    out.decoded = decoded;
    if !decoded {
        // The caller refuses this response without judging addresses or
        // minting grants. Do not spend chain-walk CPU on observations
        // that cannot become trusted output.
        return out;
    }

    // Follow every destination the answer reveals from the query name
    // — CNAME/DNAME alias hops and SVCB/HTTPS targets alike (an
    // AliasMode record redirects like a CNAME; a ServiceMode record
    // names the endpoint the workload connects to). Hop order is
    // resolved by name, not record position, expanding breadth-first
    // so every revealed name reaches the chain for policy re-judgment;
    // its visited set is also what authorizes A/AAAA/hint minting.
    // A DNAME whose owner is an ancestor of the current head
    // synthesizes the next hop by substituting its target for the
    // owner suffix (RFC 6672); the longest matching owner wins,
    // mirroring resolver behavior.
    let forwarded: Arc<str> = Arc::from(forwarded_name);
    let mut visited: HashSet<Arc<str>> = [forwarded.clone()].into_iter().collect();
    let mut heads: std::collections::VecDeque<Arc<str>> = [forwarded].into_iter().collect();
    let mut min_ttl: Option<u32> = None;
    let mut chain_decoded = true;
    while let Some(head) = heads.pop_front() {
        let mut candidates: Vec<(Arc<str>, u32)> = Vec::new();
        if let Some((target, ttl)) = state
            .cnames
            .iter()
            .find(|(owner, _, _)| **owner == *head)
            .map(|(_, target, ttl)| (target.clone(), *ttl))
        {
            candidates.push((target, ttl));
        }
        match dname_target(&state.dnames, &head, &mut state.budget) {
            Ok(Some((target, ttl))) => candidates.push((state.intern_name(target), ttl)),
            Ok(None) => {}
            Err(_) => {
                chain_decoded = false;
                break;
            }
        }
        candidates.extend(
            state
                .svc_targets
                .iter()
                .filter(|(owner, _, _)| **owner == *head)
                .map(|(_, target, ttl)| (target.clone(), *ttl)),
        );
        for (target, ttl) in candidates {
            if out.chain.len() >= MAX_CHAIN_DEPTH {
                out.chain_truncated = true;
                break;
            }
            out.chain.push(target.clone());
            min_ttl = Some(min_ttl.map_or(ttl, |m: u32| m.min(ttl)));
            if visited.insert(target.clone()) {
                heads.push_back(target);
            }
            // A previously visited target still records — the alias
            // loop is evidence — but is never expanded twice.
        }
        if out.chain_truncated {
            break;
        }
    }
    if !chain_decoded {
        // A DNAME hop could not be canonicalized inside the expansion
        // budget. Unlike "no DNAME matches", that means the chain was
        // not fully judged; fail closed rather than relay a prefix.
        out.decoded = false;
        out.chain.clear();
        out.chain_truncated = false;
        return out;
    }
    if !heads.is_empty() {
        // The walk stopped with unexpanded heads — the recorded chain
        // is a prefix, never the whole alias/target sequence.
        out.chain_truncated = true;
    }
    for (owner, addr, ttl) in state.addrs {
        if visited.contains(&owner) {
            min_ttl = Some(min_ttl.map_or(ttl, |m: u32| m.min(ttl)));
            out.addrs.push((addr, ttl));
        }
    }
    // `visited` is the query name plus every recorded chain hop. The
    // server judges those names through the query/chain path, so keep
    // only the additional destinations here rather than evaluating the
    // same canonical spelling twice.
    out.extra_names.retain(|name| !visited.contains(&**name));
    out.min_ttl = min_ttl;
    out
}

/// `true` when the response header carries the TC bit — the UDP answer
/// was cut and the full answer needs a TCP retry.
pub(crate) fn response_truncated(buf: &[u8]) -> bool {
    buf.len() >= HEADER_LEN && buf[2] & 0x02 != 0
}

/// Whether `resp` is plausibly the answer to our forwarded query: ID
/// match, QR set, and a first question echoing the canonical name
/// (case-insensitive — upstreams may apply 0x20 case randomization),
/// type, and class. A same-name answer under another type or class is
/// not the exchange we forwarded.
pub(crate) fn response_matches(
    resp: &[u8],
    id: u16,
    canonical: &str,
    qtype: u16,
    qclass: u16,
) -> bool {
    if resp.len() < HEADER_LEN
        || u16::from_be_bytes([resp[0], resp[1]]) != id
        || resp[2] & 0x80 == 0
    {
        return false;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    if qd < 1 {
        return false;
    }
    let Some((name, pos)) = decode_name(resp, HEADER_LEN, true) else {
        return false;
    };
    if !name.eq_ignore_ascii_case(canonical) {
        return false;
    }
    let Some(qf) = resp.get(pos..pos + 4) else {
        return false;
    };
    u16::from_be_bytes([qf[0], qf[1]]) == qtype && u16::from_be_bytes([qf[2], qf[3]]) == qclass
}
