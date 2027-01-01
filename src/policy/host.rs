use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Normalize a policy host pattern to the hostname form used by the auditor.
///
/// URL values are reduced to the hostname. `host:port` is reduced to the host
/// only when the host is not an IPv6 literal. Bracketed IPv6 is unwrapped to
/// the same form `extract_host_from_url` returns (for example `[::1]` → `::1`).
pub(crate) fn normalize_policy_host(pattern: &str) -> String {
    analyze_policy_host(pattern).0
}

/// The normalization above plus the qualifier a port-aware mechanism can
/// act on: `(normalized_host, port, port_qualified)`. `port` is the
/// concrete destination port the spelling carried (`host:443`,
/// `[v6]:8443`, a URL authority port); `port_qualified` records that a
/// `:port` qualifier existed at all — including the empty `host:`/`[v6]:`
/// /`…:65536` spellings where no concrete port is representable. The port
/// folds away from the stored identity because the auditor's identity is
/// the host alone, but a mechanism that emits real destination rules
/// (PSEC, the namespaced proxy) needs both facts: the concrete port it
/// can pin, or the qualifier it must refuse rather than widen to every
/// port.
pub(crate) fn analyze_policy_host(pattern: &str) -> (String, Option<u16>, bool) {
    if pattern == "*" || pattern.starts_with("*.") {
        return (pattern.to_string(), None, false);
    }
    if let Some((host, port, port_qualified)) = extract_host_and_port_from_url(pattern) {
        return (host, port, port_qualified);
    }
    if pattern.starts_with('[')
        && let Some(end) = pattern.find(']')
    {
        let inner = &pattern[1..end];
        if !inner.is_empty() {
            // `[v6]` carries no port; `[v6]:port` does. A non-port suffix
            // keeps the folded-inner quirk of the pre-refactor shape.
            let suffix = &pattern[end + 1..];
            return (
                canonicalize_url_host(inner).unwrap_or_else(|| inner.to_ascii_lowercase()),
                port_suffix_port(suffix),
                valid_port_suffix(suffix),
            );
        }
    }
    // A `host:port` pattern reduces to its canonicalized host — the port
    // is not part of the identity the auditor matches on.
    if let Some((host, port)) = pattern.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        return (
            canonicalize_url_host(host).unwrap_or_else(|| host.to_ascii_lowercase()),
            port.parse::<u16>().ok(),
            true,
        );
    }
    (
        canonicalize_url_host(pattern).unwrap_or_else(|| pattern.to_ascii_lowercase()),
        None,
        false,
    )
}

fn percent_decode_host(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let h1 = (bytes[i + 1] as char).to_digit(16)?;
            let h2 = (bytes[i + 2] as char).to_digit(16)?;
            decoded.push(((h1 << 4) | h2) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// Extract host from a URL string (e.g. "https://example.com/path" → "example.com").
///
/// Handles any scheme (`http`, `https`, `ftp`, `ws`, `wss`, etc.) by splitting on `://`,
/// as well as protocol-relative URLs (`//example.com/path`).
/// Handles userinfo (`user:pass@host`), IPv6 (`[::1]`), and port stripping.
/// Follows WHATWG URL Standard §4.1 (strips tab/newline) and §4.3 (percent-decodes host).
pub(crate) fn extract_host_from_url(url: &str) -> Option<String> {
    extract_host_and_port_from_url(url).map(|(host, _, _)| host)
}

/// `extract_host_from_url` plus the qualifier the authority carried:
/// `(host, port, port_qualified)` — `port` is `Some` only when the
/// authority spelled a representable `:port` (an empty `host:` suffix
/// still counts as qualified even though it defaults the port).
fn extract_host_and_port_from_url(url: &str) -> Option<(String, Option<u16>, bool)> {
    // WHATWG URL Standard §4.1: Remove ASCII tab or newline from input
    let stripped: String = url
        .chars()
        .filter(|&c| c != '\t' && c != '\r' && c != '\n')
        .collect();

    let after_scheme = if let Some((_scheme, rest)) = stripped.split_once("://") {
        rest
    } else {
        stripped.strip_prefix("//")?
    };

    // WHATWG URL Standard: for special schemes (http, https, ftp, ws, wss),
    // '\' is treated as a path delimiter like '/'. RFC-style parsers
    // (urllib, reqwest/uri, Go url.Parse) do NOT treat it as a delimiter:
    // for `http://allowed\@evil/` they see authority `allowed\@evil` and
    // connect to `evil` — exactly the host this layer did not authorize.
    // The checked policy runs against the spelling we forward, so an
    // authority span that would parse differently downstream is refused
    // rather than reconciled.
    let authority_span = after_scheme.split(['/', '?', '#']).next()?;
    if authority_span.contains('\\') {
        return None;
    }
    let authority = authority_span;
    if authority.is_empty() {
        return None;
    }

    // Userinfo: split at last '@'
    let host_port = if let Some((_userinfo, hp)) = authority.rsplit_once('@') {
        hp
    } else {
        authority
    };

    if host_port.is_empty() || host_port.contains('\\') {
        return None;
    }

    // IPv6 host: "[...]"; anything after ']' must be a valid :port.
    // A bare ']' — or a non-bracket host carrying a second ':' — has no
    // representable network identity and is rejected rather than
    // silently trimmed.
    let (host_str, port, port_qualified) = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        let rest = &host_port[end + 1..];
        if !rest.is_empty() && !valid_port_suffix(rest) {
            return None;
        }
        (&host_port[1..end], port_suffix_port(rest), !rest.is_empty())
    } else {
        match host_port.split_once(':') {
            Some((host, port)) => {
                if port.contains(':') || !valid_port(port) {
                    return None;
                }
                (host, port.parse::<u16>().ok(), true)
            }
            None => (host_port, None, false),
        }
    };

    if host_str.is_empty() {
        return None;
    }

    // WHATWG URL Standard §4.3: Percent-decode the host
    let decoded = percent_decode_host(host_str)?;

    // Reject control characters, whitespace, and WHATWG-forbidden host
    // characters. ':' is structural inside a bracketed IPv6 literal.
    if decoded.chars().any(|c| {
        c.is_ascii_control()
            || c.is_whitespace()
            || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']')
            || (c == ':' && !host_port.starts_with('['))
    }) {
        return None;
    }

    // The canonical network identity: IPv4 in any WHATWG spelling,
    // IPv6 folded to its compressed form, ASCII DNS names lowercased.
    // Anything the grammar cannot represent is rejected — never
    // silently treated as a DNS name.
    canonicalize_url_host(&decoded).map(|host| (host, port, port_qualified))
}

/// `:port` after a host: empty (`host:`), or ASCII digits ≤ 65535 —
/// WHATWG rejects larger ports for special schemes.
fn valid_port(port: &str) -> bool {
    port.is_empty()
        || (port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|p| p <= 65535))
}

/// Trailing `:port` after a bracketed IPv6 literal.
fn valid_port_suffix(rest: &str) -> bool {
    rest.strip_prefix(':').is_some_and(valid_port)
}

/// The concrete port a `:port` suffix spells, when one is representable.
/// `":443"` → `Some(443)`; `""`/`":"` → `None` (no qualifier / empty
/// qualifier).
fn port_suffix_port(rest: &str) -> Option<u16> {
    rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok())
}

/// WHATWG "ends in a number" precondition: the last non-empty
/// `.`-separated label is all ASCII digits or `0x`/`0X` hex. When it
/// holds, the host MUST parse as IPv4 — the URL spec never falls back
/// to DNS for those spellings — so a parse failure is a reject.
fn host_ends_in_number(host: &str) -> bool {
    let last = host
        .rsplit('.')
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    if last.is_empty() {
        return false;
    }
    last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            // A bare `0x` is the WHATWG number 0 — `parse_ipv4_number`
            // accepts it, so the empty suffix still counts as numeric.
            .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Canonical network identity of a URL/policy host, WHATWG-aligned:
/// bracketed IPv6 folded to its compressed form (`::ffff:`-mapped
/// literals become the dotted IPv4 they actually address), every
/// WHATWG IPv4 spelling folded to dotted decimal, ASCII DNS names
/// lowercased with the trailing root dot stripped.
///
/// `None` means the host cannot be represented — empty, non-ASCII
/// (IDNA without a UTS-46 mapping path), malformed IPv6, or an
/// ends-in-number name that is not a valid IPv4 — and callers must
/// reject rather than guess.
pub(crate) fn canonicalize_url_host(host: &str) -> Option<String> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return None;
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.contains(':') {
        // Anything with a ':' is IPv6 or nothing — never a DNS name.
        let v6 = inner.parse::<Ipv6Addr>().ok()?;
        return Some(
            v6.to_ipv4_mapped()
                .map(|v4| v4.to_string())
                .unwrap_or_else(|| v6.to_string()),
        );
    }
    if host_ends_in_number(inner) {
        // The WHATWG parser lives in `pathutil` so the layer-0 `file:`
        // authority check shares this spelling table.
        return crate::pathutil::parse_ipv4_whatwg(inner).map(|v4| v4.to_string());
    }
    Some(inner.to_ascii_lowercase())
}

/// A `host=` value that is a canonical bare-port spelling — `allow
/// host="443"` is the documented port-only rule form (a `ConnectTcp`
/// netport grant; `proto="udp"`/`"any"` on the same node scopes the
/// transport). Only the canonical decimal form counts: leading zeros,
/// `0`, and out-of-range values are not ports — an all-digit `host` that
/// is not a valid port is a load error, never a host fold (folding it
/// through the WHATWG IPv4-number grammar once produced nonsense rules
/// like `0.0.1.187` for `443`).
pub(crate) fn bare_port_spelling(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) || value.starts_with('0') {
        return None;
    }
    value.parse::<u16>().ok()
}

/// An all-ASCII-digit `host=` value — used to refuse the non-port forms
/// (`"0"`, `"0443"`, `"99999"`) with a load error rather than fold them
/// through the WHATWG IPv4-number grammar.
pub(crate) fn all_digits_host(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// CIDR rules (`allow cidr=` / `deny cidr=`) — the IP layer of the two-layer
// egress model.
// ---------------------------------------------------------------------------

/// Parse a policy `cidr=` attribute value into its canonical
/// `addr/prefix` rule plus whether the spelling carried a `:port`
/// qualifier.
///
/// Grammar: `v4/prefix`, `v4/prefix:port`, `v6/prefix`, or
/// `[v6/prefix]` optionally followed by `:port`. An unbracketed
/// `v6/prefix:port` is rejected — the port must be written
/// `[v6/prefix]:port`, matching the URL authority convention.
///
/// The stored form is canonical: IPv6 compresses to its `Display`
/// spelling, host bits are masked off, so `10.0.0.9/24` and
/// `10.0.0.0/24` normalize to the same rule and deduplicate, and an
/// IPv4-mapped IPv6 rule (`::ffff:a.b.c.d/p`, `p >= 96`) folds into
/// the IPv4 rule `a.b.c.d/(p-96)` it names — the IP layer compares
/// within one family, so a mapped spelling left unfolded would never
/// match. A mapped prefix below /96 also covers non-mapped space and
/// is rejected.
///
/// A bare IP literal (no `/`) is rejected: `host=` already covers
/// single addresses — a literal there stands as a static IP-layer rule
/// too — so `cidr` keeps its "address range" meaning unambiguous.
///
/// The qualifier the spelling carried rides in the middle of the return
/// tuple: `(canonical_rule, port, port_qualified)` — `port` is `Some`
/// only for a representable `:port` (`10.0.0.0/8:53`); `port_qualified`
/// records that any qualifier existed, including the empty `:` form a
/// port-aware mechanism must refuse rather than widen.
///
/// `Err(reason)` says why the spelling is not a CIDR rule; callers
/// wrap it in a `KdlParse` error.
pub(crate) fn analyze_policy_cidr(value: &str) -> Result<(String, Option<u16>, bool), String> {
    let v = value.trim();
    let (inner, mut port, mut port_qualified) = if let Some(rest) = v.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "unterminated '['".to_string())?;
        let suffix = &rest[end + 1..];
        if !suffix.is_empty() && !valid_port_suffix(suffix) {
            return Err(format!("invalid suffix after ']' in '{v}'"));
        }
        (&rest[..end], port_suffix_port(suffix), !suffix.is_empty())
    } else {
        (v, None, false)
    };
    let (addr_str, tail) = inner.split_once('/').ok_or_else(|| {
        "expected '<addr>/<prefix>' (a single address belongs in 'host=')".to_string()
    })?;
    let prefix_str = match tail.split_once(':') {
        Some((prefix, port_str)) => {
            if addr_str.contains(':') {
                return Err(
                    "an IPv6 port qualifier must be bracketed: '[addr/prefix]:port'".to_string(),
                );
            }
            if !valid_port(port_str) {
                return Err(format!("invalid port qualifier in '{v}'"));
            }
            port = port_str.parse::<u16>().ok();
            port_qualified = true;
            prefix
        }
        None => tail,
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid prefix length in '{v}'"));
    }
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|_| format!("invalid prefix length in '{v}'"))?;
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|_| format!("invalid IP address in '{v}'"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("prefix length {prefix} exceeds {max} in '{v}'"));
    }
    // An IPv4-mapped IPv6 rule (`::ffff:a.b.c.d/p`) names IPv4 space —
    // fold it into an IPv4 rule so it matches the IPv4 destinations it
    // actually covers (the IP layer compares within one family). A
    // mapped spelling with a prefix below /96 also covers non-mapped
    // space and cannot fold — reject it rather than narrow silently.
    let (addr, prefix) = match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) if prefix >= 96 => (IpAddr::V4(v4), prefix - 96),
            Some(_) => {
                return Err(format!(
                    "IPv4-mapped prefix length {prefix} below 96 in '{v}' also \
                     covers non-mapped space — write the IPv4 CIDR directly"
                ));
            }
            None => (addr, prefix),
        },
        _ => (addr, prefix),
    };
    Ok((
        format!("{}/{prefix}", mask_cidr_addr(addr, prefix)),
        port,
        port_qualified,
    ))
}

/// Destinations the proxy never dials, whatever the policy allows:
/// on the host network these names address the *host's* services, not
/// anything inside the sandbox. A CONNECT to them would turn the
/// proxy into an SSRF relay. The input is judged as the endpoint the
/// dial reaches — [`dialed_endpoint`] unwraps v4-mapped and NAT64
/// well-known spellings, so `64:ff9b::127.0.0.1` cannot slip past
/// the guard as an IPv6 destination. 6to4/Teredo spellings embed a
/// router or client-mapped v4 — never the dialed endpoint — so they
/// are guarded as the v6 they are.
pub(crate) fn is_protected_dest(ip: &IpAddr) -> bool {
    let endpoint = dialed_endpoint(*ip);
    PROTECTED_RANGES
        .iter()
        .any(|range| cidr_contains(range, &endpoint))
}

/// What [`is_protected_dest`] refuses. No two of them make up a larger range.
const PROTECTED_RANGES: [&str; 8] = [
    "127.0.0.0/8",
    // "This host on this network" (RFC 1122); some stacks route it to local
    // services.
    "0.0.0.0/8",
    // Link-local.
    "169.254.0.0/16",
    "fe80::/10",
    // Multicast, and broadcast.
    "224.0.0.0/4",
    "ff00::/8",
    "255.255.255.255/32",
    // Unspecified and loopback.
    "::/127",
];

/// Whether [`is_protected_dest`] holds for every address of the canonical
/// rule `range`.
pub(crate) fn cidr_is_protected(range: &str) -> bool {
    let Some((first, prefix)) = parse_policy_cidr(range) else {
        return false;
    };
    // A range within the well-known NAT64 prefix is dialed as the IPv4 range
    // that it embeds.
    let dialed = match dialed_endpoint(first) {
        IpAddr::V4(v4) if first.is_ipv6() && prefix >= 96 => format!("{v4}/{}", prefix - 96),
        _ => range.to_string(),
    };
    PROTECTED_RANGES
        .iter()
        .any(|protected| cidr_covers(protected, &dialed))
}

/// Whether [`endpoint_is_protected`] can hold for an address of the canonical
/// rule `range`. An IPv6 range that embeds IPv4 addresses always counts.
pub(crate) fn cidr_touches_protected(range: &str) -> bool {
    const MORE_RANGES: [&str; 8] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "fc00::/7",
        // IPv4-mapped, NAT64 and 6to4.
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "2002::/16",
    ];
    PROTECTED_RANGES
        .iter()
        .chain(&MORE_RANGES)
        .any(|protected| cidr_intersects(protected, range))
}

/// Mask `addr` to `prefix` bits — the canonical network address of a
/// CIDR rule.
fn mask_cidr_addr(addr: IpAddr, prefix: u32) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let keep = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & keep))
        }
        IpAddr::V6(v6) => {
            let keep = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & keep))
        }
    }
}

/// Parse a stored (canonical) `addr/prefix` rule back into
/// (address, prefix length). `None` for any other spelling — callers
/// treat `None` as "not an IP-layer rule", never as an error.
pub(crate) fn parse_policy_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = cidr.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (u32::from(prefix) <= max).then_some((addr, prefix))
}

fn v4_masked_eq(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let keep = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    u32::from(a) & keep == u32::from(b) & keep
}

fn v6_masked_eq(a: Ipv6Addr, b: Ipv6Addr, prefix: u8) -> bool {
    let keep = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    u128::from(a) & keep == u128::from(b) & keep
}

/// Whether `addr` falls inside the canonical `cidr` rule.
pub(crate) fn cidr_contains(cidr: &str, addr: &IpAddr) -> bool {
    let Some((net, prefix)) = parse_policy_cidr(cidr) else {
        return false;
    };
    match (net, *addr) {
        (IpAddr::V4(net), IpAddr::V4(a)) => v4_masked_eq(net, a, prefix),
        (IpAddr::V6(net), IpAddr::V6(a)) => v6_masked_eq(net, a, prefix),
        _ => false,
    }
}

/// Whether the canonical rule `outer` covers `inner` entirely — same
/// family, `outer`'s prefix no longer, shared prefix bits.
pub(crate) fn cidr_covers(outer: &str, inner: &str) -> bool {
    let (Some((o, op)), Some((i, ip))) = (parse_policy_cidr(outer), parse_policy_cidr(inner))
    else {
        return false;
    };
    if op > ip {
        return false;
    }
    match (o, i) {
        (IpAddr::V4(o), IpAddr::V4(i)) => v4_masked_eq(o, i, op),
        (IpAddr::V6(o), IpAddr::V6(i)) => v6_masked_eq(o, i, op),
        _ => false,
    }
}

/// Whether the canonical cidr ranges `a` and `b` overlap at all —
/// used to refuse a deny carved inside an allowed range on mechanisms
/// that cannot express exceptions.
pub(crate) fn cidr_intersects(a: &str, b: &str) -> bool {
    let (Some((a, pa)), Some((b, pb))) = (parse_policy_cidr(a), parse_policy_cidr(b)) else {
        return false;
    };
    let prefix = pa.min(pb);
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => v4_masked_eq(a, b, prefix),
        (IpAddr::V6(a), IpAddr::V6(b)) => v6_masked_eq(a, b, prefix),
        _ => false,
    }
}

/// `true` when a normalized host-list entry is an IP literal — an
/// `allow host=`/`deny host=` on a literal needs no resolution, so the
/// same entry also stands as an IP-layer rule (`/32` or `/128`).
pub(crate) fn host_is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}

/// A validated RFC 6052 IPv4-embedded IPv6 translation prefix the
/// operator has declared as trusted NAT64 space. Only the RFC's
/// embeddable lengths (`/32`, `/40`, `/48`, `/56`, `/64`, `/96`) are
/// representable: at any other length the IPv4 bits are not a whole
/// number of octets around the zero `u` octet, so extraction would be
/// guesswork rather than canonicalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Nat64Prefix {
    network: u128,
    len: u8,
}

impl Nat64Prefix {
    /// Parse and canonicalize one `v6/prefix` spelling. Host bits are
    /// masked off, matching CIDR-rule normalization; the canonical text
    /// form is what policy emit writes back.
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        let v = value.trim();
        let (addr_text, len_text) = v
            .split_once('/')
            .ok_or_else(|| format!("expected '<ipv6>/<prefix>' in NAT64 prefix '{v}'"))?;
        let addr: Ipv6Addr = addr_text
            .parse()
            .map_err(|_| format!("invalid IPv6 address in NAT64 prefix '{v}'"))?;
        if len_text.is_empty() || !len_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid prefix length in NAT64 prefix '{v}'"));
        }
        let len: u8 = len_text
            .parse()
            .map_err(|_| format!("invalid prefix length in NAT64 prefix '{v}'"))?;
        if !matches!(len, 32 | 40 | 48 | 56 | 64 | 96) {
            return Err(format!(
                "NAT64 prefix '{v}' has length /{len}; RFC 6052 embedding requires \
                 one of /32, /40, /48, /56, /64, or /96"
            ));
        }
        let keep = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
        let network = u128::from(addr) & keep;
        if len == 96 && ((network >> 56) & 0xff) != 0 {
            return Err(format!(
                "NAT64 prefix '{v}' has nonzero bits 64-71 — RFC 6052 requires \
                 the 'u' octet to be zero"
            ));
        }
        // Translation space must be space the network can actually
        // translate *to embedded endpoints* — reinterpreting special-use
        // IPv6 space would either do nothing (v4-mapped: the kernel fold
        // owns it) or reclassify traffic that is never NAT64-synthesized
        // (unspecified/loopback, multicast, link-local), silently
        // changing what those spellings mean to every consumer.
        if network == 0 {
            return Err(format!(
                "NAT64 prefix '{v}' spans the unspecified/loopback space — \
                 translation space must be routable unicast"
            ));
        }
        if (network >> 120) == 0xff {
            return Err(format!(
                "NAT64 prefix '{v}' is inside multicast space (ff00::/8) — \
                 translation space must be routable unicast"
            ));
        }
        if (network >> 118) == 0b11_1111_1010 {
            return Err(format!(
                "NAT64 prefix '{v}' is inside link-local space (fe80::/10) — \
                 translation space must be routable unicast"
            ));
        }
        // `::ffff:0.0.0.0/96` — v4-mapped space. Any shorter prefix
        // overlapping it is all-zero in its significant bits and was
        // rejected above, so an exact overlap check suffices.
        let v4_mapped = u128::from(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0));
        if len == 96 && network == v4_mapped {
            return Err(format!(
                "NAT64 prefix '{v}' is the v4-mapped space — the kernel's own \
                 fold already binds that spelling to its IPv4 endpoint"
            ));
        }
        Ok(Self { network, len })
    }

    /// Canonical `addr/prefix` spelling (host bits masked).
    pub(crate) fn canonical(&self) -> String {
        format!("{}/{}", Ipv6Addr::from(self.network), self.len)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // kernel-table generation is Linux-only
    pub(crate) fn network_bits(&self) -> u128 {
        self.network
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // kernel-table generation is Linux-only
    pub(crate) fn prefix_len(&self) -> u8 {
        self.len
    }

    fn contains(&self, v6: &Ipv6Addr) -> bool {
        let keep = u128::MAX
            .checked_shl(128 - u32::from(self.len))
            .unwrap_or(0);
        u128::from(*v6) & keep == self.network
    }

    fn overlaps(&self, other: &Self) -> bool {
        let len = self.len.min(other.len);
        let keep = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
        self.network & keep == other.network & keep
    }

    /// The IPv4 this spelling embeds under RFC 6052, or `None` when the
    /// address is outside the prefix or carries a nonzero `u` octet
    /// (bits 64–71). Bits after the embedded IPv4 are the RFC's suffix:
    /// they are ignored on receipt, never part of the endpoint identity.
    fn embedded_v4(&self, v6: &Ipv6Addr) -> Option<Ipv4Addr> {
        if !self.contains(v6) {
            return None;
        }
        let octets = v6.octets();
        if octets[8] != 0 {
            return None;
        }
        if self.len == 96 {
            return Some(Ipv4Addr::new(
                octets[12], octets[13], octets[14], octets[15],
            ));
        }
        let mut bits = 0u32;
        for i in 0..32usize {
            let mut pos = usize::from(self.len) + i;
            // For prefix lengths below /96 the zero `u` octet interrupts
            // the embedded v4: bit positions at or after 64 shift past it.
            if pos >= 64 {
                pos += 8;
            }
            let bit = u32::from((octets[pos / 8] >> (7 - (pos % 8))) & 1);
            bits = (bits << 1) | bit;
        }
        Some(Ipv4Addr::from(bits))
    }
}

/// Parse a policy's configured trusted NAT64 prefixes into their
/// validated canonical set, deduplicating semantic duplicates.
pub(crate) fn parse_nat64_prefixes(values: &[String]) -> Result<Vec<Nat64Prefix>, String> {
    // `64:ff9b::/96` is always understood as the well-known spelling.
    // A broader configured prefix overlapping it would assign the same
    // bits a different RFC 6052 embedding, making canonicalization
    // deployment-dependent in exactly the space every consumer already
    // agrees on; only the identical /96 declaration is accepted.
    let well_known = Nat64Prefix {
        network: u128::from(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0)),
        len: 96,
    };
    let mut out = Vec::new();
    for value in values {
        let prefix = Nat64Prefix::parse(value)?;
        if prefix != well_known && prefix.overlaps(&well_known) {
            return Err(format!(
                "NAT64 prefix '{}' overlaps the well-known 64:ff9b::/96 embedding \
                 with a different prefix length",
                prefix.canonical()
            ));
        }
        if !out.contains(&prefix) {
            out.push(prefix);
        }
    }
    Ok(out)
}

/// The embedded IPv4 endpoint of a spelling under the configured
/// (site-specific) trusted NAT64 prefixes only — longest prefix wins.
/// The well-known prefix is deliberately absent here: supervised
/// syscall/packet paths cannot assume every `64:ff9b::/96` spelling is
/// translated by their network, while an operator-declared prefix is
/// exactly that deployment fact.
pub(crate) fn trusted_nat64_embedded_v4(
    v6: &Ipv6Addr,
    prefixes: &[Nat64Prefix],
) -> Option<Ipv4Addr> {
    prefixes
        .iter()
        .filter_map(|p| p.embedded_v4(v6).map(|v4| (p.len, v4)))
        .max_by_key(|(len, _)| *len)
        .map(|(_, v4)| v4)
}

/// The endpoint a `connect(2)` to `ip` reaches as far as the socket
/// layer decides — only the kernel's own fold (`to_canonical`): a
/// v4-mapped v6 spelling (`::ffff:1.2.3.4`) collapses to the v4
/// socket destination the kernel really dials. Every other spelling
/// — NAT64, 6to4, Teredo — connects as the v6 it is written:
/// translation happens downstream on the wire. This is the same fold
/// `unotify`'s `inspect` applies to the `sockaddr` itself and the
/// policy layer applies to mapped literals at load time.
pub(crate) fn socket_endpoint(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// The endpoint a supervised connect or intercepted packet reaches once
/// the deployment's *configured* NAT64 translation is taken into
/// account. Unlike the well-known prefix, a site-specific prefix is a
/// routing fact only the operator can know, so syscall/packet paths
/// unwrap exactly the configured set and no more. The written spelling
/// still participates in deny matching beside this endpoint — an
/// operator may forbid either form explicitly.
pub(crate) fn translated_endpoint(ip: IpAddr, prefixes: &[Nat64Prefix]) -> IpAddr {
    match socket_endpoint(ip) {
        IpAddr::V6(v6) => {
            trusted_nat64_embedded_v4(&v6, prefixes).map_or(IpAddr::V6(v6), IpAddr::V4)
        }
        v => v,
    }
}

/// The endpoint a proxy *dial* of `ip` reaches — the proxy is itself
/// the translator on spellings whose embedded v4 *is* the endpoint: a
/// NAT64 well-known-prefix address (`64:ff9b::/96`, RFC 6052) carries
/// the destination v4 in its last 32 bits, and every configured trusted
/// prefix carries it at its RFC 6052 position. Without this a
/// `deny cidr=`/`deny host=` on an IPv4 endpoint is bypassed by
/// spelling it through translation space (DNS64/NAT64 networks, OS
/// CLAT).
///
/// 6to4 (`2002::/16`) and Teredo (`2001:0000::/32`) deliberately do
/// NOT unwrap: bits 16–48 of a 6to4 address name the site's *relay
/// router* and Teredo's last 32 bits name the *client's* mapped
/// address — neither is the TCP endpoint a connect reaches, so the
/// embedded v4 is a different host than the one addressed.
pub(crate) fn dialed_endpoint_with_prefixes(ip: IpAddr, prefixes: &[Nat64Prefix]) -> IpAddr {
    match socket_endpoint(ip) {
        IpAddr::V6(v6) => nat64_embedded_v4(&v6, prefixes).map_or(IpAddr::V6(v6), IpAddr::V4),
        v => v,
    }
}

/// `dialed_endpoint` with no site-specific translation configuration:
/// only the NAT64 well-known prefix unwraps.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // production callers are macOS-only
pub(crate) fn dialed_endpoint(ip: IpAddr) -> IpAddr {
    dialed_endpoint_with_prefixes(ip, &[])
}

/// The literal-IP form of a host spelling after policy-host
/// normalization (brackets, URL authority shape, and canonical IPv6/IPv4
/// folding), when the spelling is one.
pub(crate) fn normalized_ip_literal(host: &str) -> Option<IpAddr> {
    normalize_policy_host(host).parse::<IpAddr>().ok()
}

/// The endpoint a normal connect to a literal host spelling reaches
/// once configured NAT64 translation is taken into account.
pub(crate) fn translated_ip_literal(host: &str, prefixes: &[Nat64Prefix]) -> Option<IpAddr> {
    normalized_ip_literal(host).map(|ip| translated_endpoint(ip, prefixes))
}

/// Whether a CIDR **deny** binds either the spelling written in a host
/// argument/query or the endpoint that spelling translates to — the
/// deny-on-every-spelling rule shared by the Auditor, DNS gate, and IP
/// layer.
pub(crate) fn cidr_matches_written_or_endpoint(
    cidr: &str,
    host: &str,
    prefixes: &[Nat64Prefix],
) -> bool {
    let Some(written) = normalized_ip_literal(host) else {
        return false;
    };
    if cidr_contains(cidr, &written) {
        return true;
    }
    let endpoint = translated_endpoint(written, prefixes);
    endpoint != written && cidr_contains(cidr, &endpoint)
}

/// The endpoint a literal `deny host=` rule binds beyond its own exact
/// spelling, when the literal is itself a translated spelling — a
/// v4-mapped form (the kernel's own fold) or an operator-declared NAT64
/// spelling. RFC 6052's suffix bits carry no endpoint identity, so a
/// translation-space literal *names* its embedded endpoint rather than
/// one bit-exact spelling: the deny binds that endpoint in every form
/// the flow can arrive — the exact spelling, any suffix variant of it,
/// and the plain IPv4 endpoint itself. `None` when the literal is not
/// a translated spelling (a plain v4, a genuine v6, or a NAT64 spelling
/// whose nonzero `u` octet refuses extraction).
pub(crate) fn deny_literal_endpoint(rule_ip: IpAddr, prefixes: &[Nat64Prefix]) -> Option<IpAddr> {
    let endpoint = translated_endpoint(rule_ip, prefixes);
    (endpoint != rule_ip).then_some(endpoint)
}

/// Whether a `host=` **deny** binds a host argument/query. Name and
/// wildcard rules match the written host as before; an IP-literal deny
/// additionally binds the translated endpoint — and when the rule
/// literal is itself a translated spelling, the endpoint *it* names
/// ([`deny_literal_endpoint`]), so no suffix variant or address-family
/// shift of the same destination steps around it.
pub(crate) fn deny_host_matches_written_or_endpoint(
    host: &str,
    rule: &str,
    prefixes: &[Nat64Prefix],
) -> bool {
    if host_matches(host, rule) {
        return true;
    }
    let (Some(rule_ip), Some(host_endpoint)) = (
        normalized_ip_literal(rule),
        translated_ip_literal(host, prefixes),
    ) else {
        return false;
    };
    host_endpoint == rule_ip
        || deny_literal_endpoint(rule_ip, prefixes).is_some_and(|ep| ep == host_endpoint)
}

/// Whether a `host=` **allow** covers a host argument/query. Name and
/// wildcard rules match the written host as before, but an IP-literal
/// rule is IP-layer authority and binds only the endpoint the flow
/// reaches — never the pre-translation NAT64 spelling.
pub(crate) fn allow_host_matches_endpoint(
    host: &str,
    rule: &str,
    prefixes: &[Nat64Prefix],
) -> bool {
    if let Some(rule_ip) = normalized_ip_literal(rule) {
        return translated_ip_literal(host, prefixes) == Some(rule_ip);
    }
    host_matches(host, rule)
}

/// `true` when `addr` sits in destination space a DNS-derived grant
/// must never authorize by default: loopback, unspecified (`0.0.0.0/8`,
/// `::`), multicast, broadcast, link-local (including cloud metadata
/// `169.254.169.254`), RFC1918 private, carrier-grade NAT
/// (`100.64.0.0/10` — which also covers metadata services like
/// Alibaba's `100.100.100.200`), IPv6 unique-local (`fc00::/7`) and
/// IPv6 link-local (`fe80::/10`).
///
/// A grant converts a *name* allow into address authority — the
/// operator enumerated a hostname, not the destinations it may
/// resolve to. A hostile or mis-aimed answer landing in protected
/// space would otherwise mint reachability to cloud metadata,
/// host-local services, or private network endpoints the name rule
/// never meant to cover. Only an explicit literal/CIDR `allow` rule —
/// a destination the operator wrote down by address — opts a
/// protected endpoint back in; name rules and dynamic grants never
/// do. (Explicit `deny` rules still bind every destination
/// independently of this classification.)
///
/// `addr` is judged as the endpoint its flow reaches: v4-mapped v6
/// folds to v4, NAT64 well-known and configured trusted prefixes unwrap
/// to the embedded v4 a translator delivers, and a 6to4 spelling
/// (`2002::/16`) is classified by the site gateway v4 its bits name —
/// so a protected destination cannot hide inside an allowed-looking v6
/// spelling.
pub(crate) fn endpoint_is_protected_with_prefixes(addr: &IpAddr, prefixes: &[Nat64Prefix]) -> bool {
    match addr.to_canonical() {
        IpAddr::V4(v4) => v4_is_protected(&v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = nat64_embedded_v4(&v6, prefixes) {
                v4_is_protected(&v4)
            } else {
                v6_is_protected(&v6)
                    || sixto4_embedded_v4(&v6).is_some_and(|v4| v4_is_protected(&v4))
            }
        }
    }
}

/// `endpoint_is_protected` with no site-specific translation
/// configuration: only the NAT64 well-known prefix unwraps.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // production callers are macOS-only
pub(crate) fn endpoint_is_protected(addr: &IpAddr) -> bool {
    endpoint_is_protected_with_prefixes(addr, &[])
}

/// The v4 a NAT64 spelling embeds under the longest matching trusted
/// prefix, with the well-known prefix (`64:ff9b::/96`) always present.
fn nat64_embedded_v4(v6: &Ipv6Addr, prefixes: &[Nat64Prefix]) -> Option<Ipv4Addr> {
    let well_known = if v6.segments()[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let o = v6.octets();
        Some((96u8, Ipv4Addr::new(o[12], o[13], o[14], o[15])))
    } else {
        None
    };
    prefixes
        .iter()
        .filter_map(|p| p.embedded_v4(v6).map(|v4| (p.len, v4)))
        .chain(well_known)
        .max_by_key(|(len, _)| *len)
        .map(|(_, v4)| v4)
}

/// The v4 a 6to4 spelling (`2002::/16`) embeds — bits 16–48 name the
/// site's relay gateway, the v4 its traffic transits.
fn sixto4_embedded_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    if v6.segments()[0] == 0x2002 {
        let o = v6.octets();
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

fn v4_is_protected(v4: &Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
}

fn v6_is_protected(v6: &Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
}

/// The `addr/prefix` host-route form of an IP literal — the shape IP
/// layer rules carry (`/32` for IPv4, `/128` for IPv6).
pub(crate) fn ip_literal_cidr(addr: IpAddr) -> String {
    let prefix = if addr.is_ipv4() { 32 } else { 128 };
    format!("{addr}/{prefix}")
}

/// Check if a hostname matches a policy host pattern.
///
/// This is the single name-layer matching rule shared by the Auditor's
/// RPC argument checks and the DNS gate's query-name evaluation —
/// supports exact match, wildcard suffix (`*.example.com` matches
/// `sub.example.com` but not bare `example.com`), `*` match-all, and
/// normalizes URL/port-formatted spellings (e.g. `https://api.example.com`
/// or `api.example.com:443`) before comparing.
pub(crate) fn host_matches(host: &str, pattern: &str) -> bool {
    let host_lower = super::canonicalize_policy_host(&normalize_policy_host(host));
    let pat_lower = super::canonicalize_policy_host(pattern);

    if pat_lower == "*" {
        return true;
    }

    let pat_host = super::canonicalize_policy_host(&normalize_policy_host(&pat_lower));

    if host_lower == pat_host {
        return true;
    }
    if let Some(suffix) = pat_host.strip_prefix("*.") {
        let with_dot = format!(".{suffix}");
        return host_lower.ends_with(&with_dot);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_host_from_url_https() {
        assert_eq!(
            extract_host_from_url("https://example.com/path"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_extract_host_from_url_http() {
        assert_eq!(
            extract_host_from_url("http://example.com:8080/path"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_extract_host_from_url_no_scheme() {
        assert_eq!(extract_host_from_url("example.com/path"), None);
    }

    #[test]
    fn test_extract_host_from_url_rejects_forbidden_decoded_chars() {
        assert_eq!(
            extract_host_from_url("https://example.com%2fevil.test/"),
            None
        );
        assert_eq!(extract_host_from_url("https://exa%5bmple.com/"), None);
        assert_eq!(extract_host_from_url("https://%3a%3a1.evil.test/"), None);
        assert_eq!(extract_host_from_url("https://user%40name.com/path"), None);
        // ':' stays valid inside a bracketed IPv6 literal.
        assert_eq!(
            extract_host_from_url("https://[::1]:8443/"),
            Some("::1".to_string())
        );
    }

    /// RFC-style parsers do not treat `\` as an authority delimiter, so
    /// `http://allowed\@evil/` reaches `evil` there while a WHATWG split
    /// authorizes `allowed` — the ambiguous authority is refused rather
    /// than reconciled.
    #[test]
    fn test_extract_host_from_url_rejects_backslash_authority() {
        assert_eq!(
            extract_host_from_url("http://allowed.example\\@127.0.0.1/"),
            None
        );
        assert_eq!(
            extract_host_from_url("http://allowed.example\\@evil.test/x"),
            None
        );
        assert_eq!(extract_host_from_url("http://a\\b/"), None);
        assert_eq!(extract_host_from_url("https://\\evil.test/"), None);
        assert_eq!(extract_host_from_url("//allowed\\@evil/"), None);
        // A backslash *after* the authority (inside the path the RFC
        // parser sees too) does not change the host on either grammar —
        // it stays accepted.
        assert_eq!(
            extract_host_from_url("https://example.com/pa\\th"),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_analyze_policy_cidr_basic() {
        assert_eq!(
            analyze_policy_cidr("10.0.0.0/8"),
            Ok(("10.0.0.0/8".to_string(), None, false))
        );
        assert_eq!(
            analyze_policy_cidr("192.0.2.0/24"),
            Ok(("192.0.2.0/24".to_string(), None, false))
        );
        assert_eq!(
            analyze_policy_cidr("2001:db8::/32"),
            Ok(("2001:db8::/32".to_string(), None, false))
        );
    }

    #[test]
    fn test_analyze_policy_cidr_masks_host_bits() {
        assert_eq!(
            analyze_policy_cidr("10.0.0.9/24"),
            Ok(("10.0.0.0/24".to_string(), None, false))
        );
        assert_eq!(
            analyze_policy_cidr("0.0.0.0/0"),
            Ok(("0.0.0.0/0".to_string(), None, false))
        );
        // An IPv4-mapped IPv6 spelling folds into the IPv4 rule it
        // names — prefix 104-96=8 after the mapping.
        assert_eq!(
            analyze_policy_cidr("::ffff:0a00:1/104"),
            Ok(("10.0.0.0/8".to_string(), None, false))
        );
        // A mapped prefix below /96 covers non-mapped space too and
        // refuses rather than narrowing into an IPv4 rule.
        assert!(analyze_policy_cidr("::ffff:0a00:1/95").is_err());
        assert_eq!(
            analyze_policy_cidr("::ffff:0a00:1/128"),
            Ok(("10.0.0.1/32".to_string(), None, false))
        );
    }

    #[test]
    fn test_analyze_policy_cidr_port_qualified() {
        assert_eq!(
            analyze_policy_cidr("10.0.0.0/8:443"),
            Ok(("10.0.0.0/8".to_string(), Some(443), true))
        );
        assert_eq!(
            analyze_policy_cidr("[2001:db8::/32]:443"),
            Ok(("2001:db8::/32".to_string(), Some(443), true))
        );
        assert_eq!(
            analyze_policy_cidr("[2001:db8::/32]"),
            Ok(("2001:db8::/32".to_string(), None, false))
        );
        // Unbracketed IPv6 port qualifier is rejected.
        assert!(analyze_policy_cidr("2001:db8::/32:443").is_err());
        // Malformed ports are rejected.
        assert!(analyze_policy_cidr("10.0.0.0/8:abc").is_err());
        assert!(analyze_policy_cidr("10.0.0.0/8:99999").is_err());
    }

    #[test]
    fn test_analyze_policy_cidr_rejects_invalid() {
        assert!(analyze_policy_cidr("").is_err());
        assert!(analyze_policy_cidr("10.0.0.1").is_err()); // bare literal → host=
        assert!(analyze_policy_cidr("example.com/24").is_err());
        assert!(analyze_policy_cidr("10.0.0.0/33").is_err());
        assert!(analyze_policy_cidr("2001:db8::/129").is_err());
        assert!(analyze_policy_cidr("10.0.0.0/-1").is_err());
        assert!(analyze_policy_cidr("10.0.0.0/x").is_err());
        assert!(analyze_policy_cidr("*.example.com/24").is_err());
    }

    #[test]
    fn test_cidr_contains() {
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        assert!(cidr_contains("10.0.0.0/8", &ip));
        assert!(!cidr_contains("10.0.0.0/8", &"11.0.0.9".parse().unwrap()));
        assert!(cidr_contains("0.0.0.0/0", &ip));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(cidr_contains("2001:db8::/32", &v6));
        assert!(!cidr_contains("2001:db8::/32", &ip)); // family mismatch
        assert!(!cidr_contains("10.0.0.0/8", &v6));
        assert!(!cidr_contains("not-a-cidr", &ip));
    }

    #[test]
    fn a_range_is_protected_only_as_a_whole() {
        for (range, protected) in [
            ("127.0.0.0/8", true),
            ("169.254.0.0/16", true),
            ("169.254.169.254/32", true),
            ("224.0.0.0/8", true),
            ("224.0.0.0/4", true),
            ("255.255.255.255/32", true),
            ("::1/128", true),
            ("::/127", true),
            ("fe80::/10", true),
            ("ff00::/8", true),
            // Dialed as the IPv4 range inside.
            ("64:ff9b::7f00:0/104", true),
            ("64:ff9b::e000:0/100", true),
            // Both ends are protected, 8.8.8.8 between them is not.
            ("64:ff9b::/96", false),
            ("64:ff9b::/97", false),
            ("64:ff9b::/95", false),
            ("169.254.0.0/15", false),
            ("224.0.0.0/3", false),
            ("0.0.0.0/0", false),
            ("::/0", false),
            ("10.0.0.0/8", false),
            ("2001:db8::/32", false),
        ] {
            assert_eq!(cidr_is_protected(range), protected, "{range}");
        }
    }

    #[test]
    fn a_range_touches_protected_space_if_one_address_is_protected() {
        for (range, touches) in [
            ("10.9.9.9/32", true),
            ("172.31.0.0/16", true),
            ("192.168.1.0/24", true),
            ("100.127.0.0/16", true),
            ("169.254.169.254/32", true),
            ("fd00::/8", true),
            ("64:ff9b::a00:1/128", true),
            ("2002:a00:1::/48", true),
            ("0.0.0.0/0", true),
            ("::/0", true),
            ("8.0.0.0/6", true),
            ("1.1.1.1/32", false),
            ("8.8.8.0/24", false),
            ("172.32.0.0/16", false),
            ("100.128.0.0/16", false),
            ("2606:4700::/32", false),
        ] {
            assert_eq!(cidr_touches_protected(range), touches, "{range}");
        }
        // No address that the proxy holds to be protected is missed.
        let sample = |first: u8, second: u8| IpAddr::from([first, second, 1, 1]);
        for address in (0..=255).flat_map(|a| (0..=255).map(move |b| sample(a, b))) {
            assert_eq!(
                cidr_touches_protected(&ip_literal_cidr(address)),
                endpoint_is_protected(&address),
                "{address}"
            );
        }
    }

    #[test]
    fn test_cidr_covers() {
        assert!(cidr_covers("10.0.0.0/8", "10.0.0.0/24"));
        assert!(cidr_covers("10.0.0.0/24", "10.0.0.0/24"));
        assert!(!cidr_covers("10.0.0.0/24", "10.0.0.0/8"));
        assert!(!cidr_covers("10.0.0.0/24", "10.0.1.0/24"));
        assert!(cidr_covers("0.0.0.0/0", "10.0.0.0/8"));
        assert!(cidr_covers("::/0", "2001:db8::/32"));
        assert!(!cidr_covers("0.0.0.0/0", "2001:db8::/32")); // family mismatch
    }

    #[test]
    fn test_cidr_intersects() {
        assert!(cidr_intersects("10.0.0.0/8", "10.0.0.0/24"));
        assert!(cidr_intersects("10.0.0.0/24", "10.0.0.0/8"));
        assert!(!cidr_intersects("10.0.0.0/24", "10.0.1.0/24"));
        assert!(!cidr_intersects("10.0.0.0/8", "2001:db8::/32"));
        assert!(cidr_intersects("10.0.0.0/8", "10.0.0.9/32"));
    }

    #[test]
    fn test_host_is_ip_literal() {
        assert!(host_is_ip_literal("10.0.0.1"));
        assert!(host_is_ip_literal("::1"));
        assert!(!host_is_ip_literal("example.com"));
        assert!(!host_is_ip_literal("*.example.com"));
        assert!(!host_is_ip_literal("443")); // bare port entry
    }

    #[test]
    fn test_endpoint_is_protected_v4_ranges() {
        for protected in [
            "0.0.0.0",         // unspecified
            "0.1.2.3",         // 0/8 "this network"
            "10.0.0.1",        // RFC1918
            "172.16.5.4",      // RFC1918
            "192.168.1.1",     // RFC1918
            "100.64.0.1",      // CGNAT
            "100.100.100.200", // CGNAT (Alibaba metadata)
            "127.0.0.1",       // loopback
            "127.53.0.1",      // loopback
            "169.254.169.254", // link-local / cloud metadata
            "169.254.0.1",     // link-local
            "224.0.0.1",       // multicast
            "239.255.255.250", // multicast
            "255.255.255.255", // broadcast
        ] {
            assert!(
                endpoint_is_protected(&protected.parse().unwrap()),
                "{protected} must classify protected"
            );
        }
        for open in [
            "8.8.8.8",
            "93.184.216.34",
            "192.0.2.55",    // documentation range is *not* protected
            "203.0.113.5",   // (TEST-NET placeholders stay reachable
            "198.51.100.10", //  for tests and examples)
            "100.128.0.1",   // just outside CGNAT
        ] {
            assert!(
                !endpoint_is_protected(&open.parse().unwrap()),
                "{open} must not classify protected"
            );
        }
    }

    #[test]
    fn test_endpoint_is_protected_v6_ranges() {
        for protected in [
            "::",
            "::1",
            "fc00::1",       // ULA
            "fd12:3456::1",  // ULA
            "fe80::1",       // link-local
            "febf::ffff",    // link-local (fe80::/10)
            "ff02::1",       // multicast
            "fd00:ec2::254", // ULA (AWS v6 metadata)
        ] {
            assert!(
                endpoint_is_protected(&protected.parse().unwrap()),
                "{protected} must classify protected"
            );
        }
        for open in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2001:db8::1", // documentation, not protected
        ] {
            assert!(
                !endpoint_is_protected(&open.parse().unwrap()),
                "{open} must not classify protected"
            );
        }
    }

    #[test]
    fn test_endpoint_is_protected_translation_spellings() {
        // v4-mapped v6 folds to the v4 it dials.
        assert!(endpoint_is_protected(
            &"::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(endpoint_is_protected(&"::ffff:10.0.0.1".parse().unwrap()));
        assert!(!endpoint_is_protected(&"::ffff:8.8.8.8".parse().unwrap()));
        // NAT64 well-known prefix — the embedded v4 is the endpoint.
        assert!(endpoint_is_protected(
            &"64:ff9b::a9fe:a9fe".parse().unwrap() // 169.254.169.254
        ));
        assert!(!endpoint_is_protected(
            &"64:ff9b::808:808".parse().unwrap() // 8.8.8.8
        ));
        // 6to4 — the embedded site-gateway v4 is protected space.
        assert!(endpoint_is_protected(
            &"2002:a9fe:a9fe::".parse().unwrap() // 169.254.169.254 gateway
        ));
        assert!(endpoint_is_protected(&"2002:0a00:1::".parse().unwrap())); // 10.0.0.1
        assert!(!endpoint_is_protected(
            &"2002:0808:0808::".parse().unwrap() // 8.8.8.8 gateway
        ));
    }

    fn rfc6052_spelling(prefix: &str, v4: Ipv4Addr, suffix_tail: u8) -> Ipv6Addr {
        let p = Nat64Prefix::parse(prefix).unwrap();
        let mut octets = p.network_bits().to_be_bytes();
        let start = usize::from(p.prefix_len() / 8);
        for (i, byte) in v4.octets().into_iter().enumerate() {
            let mut pos = start + i;
            if p.prefix_len() != 96 && pos >= 8 {
                pos += 1;
            }
            octets[pos] = byte;
        }
        if p.prefix_len() != 96 {
            octets[15] = suffix_tail;
        }
        Ipv6Addr::from(octets)
    }

    #[test]
    fn test_nat64_prefix_parse_and_extract_all_rfc6052_lengths() {
        // RFC 6052 §2.4 Table 1 — fixed spelling/extraction pairs, so
        // a mistake in the test fixture generator cannot mask the same
        // mistake in the implementation.
        let v4 = Ipv4Addr::new(192, 0, 2, 33);
        for (prefix, embedded) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"),
        ] {
            let p = Nat64Prefix::parse(prefix).unwrap();
            let spelled: Ipv6Addr = embedded.parse().unwrap();
            assert_eq!(
                p.embedded_v4(&spelled),
                Some(v4),
                "{prefix} must extract {v4} from {spelled}"
            );
            assert_eq!(
                trusted_nat64_embedded_v4(&spelled, &[p]),
                Some(v4),
                "{prefix} must be trusted extraction input"
            );
        }
    }

    #[test]
    fn test_nat64_prefix_validation_and_canonicalization() {
        assert_eq!(
            Nat64Prefix::parse("2001:db8:ffff::/32")
                .unwrap()
                .canonical(),
            "2001:db8::/32"
        );
        for bad in [
            "2001:db8::/33",
            "2001:db8::/128",
            "2001:db8::",
            "10.0.0.0/32",
        ] {
            assert!(Nat64Prefix::parse(bad).is_err(), "{bad} must reject");
        }
        // A /96 network whose bits 64-71 are nonzero can never spell a
        // valid IPv4-embedded address: RFC 6052 requires that octet zero.
        assert!(Nat64Prefix::parse("2001:db8:0:0:100::/96").is_err());
        // Only the identical well-known /96 may overlap the well-known
        // embedding; broader site prefixes would reinterpret that space.
        assert!(parse_nat64_prefixes(&["64:ff9b::/64".to_string()]).is_err());
        assert!(parse_nat64_prefixes(&["64:ff9b::/96".to_string()]).is_ok());
    }

    #[test]
    fn test_nat64_suffix_bits_do_not_change_extraction() {
        // RFC 6052 suffix bits are not part of the embedded IPv4. An
        // attacker must not evade an endpoint deny merely by varying
        // them; extraction canonicalizes every suffix form to the same
        // IPv4 endpoint.
        let v4 = Ipv4Addr::new(203, 0, 113, 5);
        for prefix in ["2001:db8::/32", "2001:db8:1234:5678::/64"] {
            let p = Nat64Prefix::parse(prefix).unwrap();
            for tail in [0x00, 0x5a, 0xff] {
                let spelled = rfc6052_spelling(prefix, v4, tail);
                assert_eq!(
                    p.embedded_v4(&spelled),
                    Some(v4),
                    "{prefix} suffix byte {tail:#04x} must still extract {v4}"
                );
            }
        }
    }

    #[test]
    fn test_nat64_nonzero_u_octet_is_not_translation() {
        let prefix = "2001:db8::/32";
        let p = Nat64Prefix::parse(prefix).unwrap();
        let v4 = Ipv4Addr::new(203, 0, 113, 5);
        let mut octets = rfc6052_spelling(prefix, v4, 0).octets();
        octets[8] = 1;
        let spelled = Ipv6Addr::from(octets);
        assert_eq!(p.embedded_v4(&spelled), None);
        assert_eq!(trusted_nat64_embedded_v4(&spelled, &[p]), None);
    }

    #[test]
    fn test_configured_nat64_endpoint_and_protected_classification() {
        let prefixes = parse_nat64_prefixes(&["64:ff9c::/96".to_string()]).unwrap();
        let metadata: IpAddr = "64:ff9c::a9fe:a9fe".parse().unwrap();
        assert_eq!(
            translated_endpoint(metadata, &prefixes),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(translated_endpoint(metadata, &[]), metadata);
        assert!(endpoint_is_protected_with_prefixes(&metadata, &prefixes));
        assert!(!endpoint_is_protected_with_prefixes(&metadata, &[]));
    }

    #[test]
    fn test_ula_nat64_spelling_classifies_embedded_endpoint() {
        // A ULA network-specific prefix is translation configuration,
        // not the destination identity: once the spelling embeds an
        // endpoint, the embedded IPv4 alone decides protectedness.
        let prefixes = parse_nat64_prefixes(&["fd00::/32".to_string()]).unwrap();
        let public = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0x0808, 0x0808, 0, 0, 0, 0));
        assert_eq!(
            translated_endpoint(public, &prefixes),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
        );
        assert!(!endpoint_is_protected_with_prefixes(&public, &prefixes));
        let metadata = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0xa9fe, 0xa9fe, 0, 0, 0, 0));
        assert_eq!(
            translated_endpoint(metadata, &prefixes),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert!(endpoint_is_protected_with_prefixes(&metadata, &prefixes));
    }

    #[test]
    fn test_ip_literal_cidr() {
        assert_eq!(ip_literal_cidr("10.0.0.1".parse().unwrap()), "10.0.0.1/32");
        assert_eq!(ip_literal_cidr("::1".parse().unwrap()), "::1/128");
    }

    #[test]
    fn test_nat64_prefix_rejects_special_use_space() {
        for (bad, why) in [
            ("::/96", "unspecified/loopback space"),
            ("::/32", "all-zero space"),
            ("ff00::/32", "multicast space"),
            ("ff02::/48", "multicast space"),
            ("fe80::/32", "link-local space"),
            ("fe80::/64", "link-local space"),
            ("::ffff:0.0.0.0/96", "v4-mapped space"),
        ] {
            assert!(
                Nat64Prefix::parse(bad).is_err(),
                "{bad} ({why}) must reject as translation space"
            );
        }
        // Legitimate translation space stays declarable: global unicast,
        // documentation space (the tests' stand-in), ULA (RFC 8215
        // local-use prefixes are typically ULA /48s), and the well-known
        // prefix itself.
        for good in ["64:ff9b::/96", "64:ff9c::/96", "2001:db8::/32", "fd00::/32"] {
            assert!(
                Nat64Prefix::parse(good).is_ok(),
                "{good} must stay declarable"
            );
        }
    }

    #[test]
    fn test_deny_literal_endpoint_binds_translation_spellings() {
        let prefixes = parse_nat64_prefixes(&["2001:db8::/32".to_string()]).unwrap();
        let spelling: IpAddr = "2001:db8:808:808::".parse().unwrap(); // embeds 8.8.8.8
        assert_eq!(
            deny_literal_endpoint(spelling, &prefixes),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        // v4-mapped literals name their kernel-folded v4 endpoint even
        // with no configured translation at all.
        let mapped: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        assert_eq!(
            deny_literal_endpoint(mapped, &[]),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        // No extraction — no endpoint binding: a plain v4, a genuine v6
        // outside translation space, an undeclared WKP spelling, and a
        // spelling extraction refuses (nonzero `u` octet).
        let v4: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(deny_literal_endpoint(v4, &prefixes), None);
        let genuine: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        assert_eq!(deny_literal_endpoint(genuine, &prefixes), None);
        let wkp: IpAddr = "64:ff9b::808:808".parse().unwrap();
        assert_eq!(deny_literal_endpoint(wkp, &prefixes), None);
        // Segment 4 carries bytes 8-9 — the `u` octet is its high byte.
        let nonzero_u: IpAddr = "2001:db8:808:808:100::".parse().unwrap();
        assert_eq!(deny_literal_endpoint(nonzero_u, &prefixes), None);
    }

    #[test]
    fn test_deny_host_matches_binds_every_form_of_the_named_endpoint() {
        let prefixes = parse_nat64_prefixes(&["2001:db8::/32".to_string()]).unwrap();
        let rule = "2001:db8:808:808::"; // embeds 8.8.8.8
        // The exact spelling binds (written-form matching).
        assert!(deny_host_matches_written_or_endpoint(
            "2001:db8:808:808::",
            rule,
            &prefixes
        ));
        // A suffix variant of the same embedded endpoint binds — RFC
        // 6052 suffix bits carry no identity.
        assert!(deny_host_matches_written_or_endpoint(
            "2001:db8:808:808::1",
            rule,
            &prefixes
        ));
        assert!(deny_host_matches_written_or_endpoint(
            "2001:db8:808:808::ffff",
            rule,
            &prefixes
        ));
        // The plain IPv4 endpoint binds — the spelling names it.
        assert!(deny_host_matches_written_or_endpoint(
            "8.8.8.8", rule, &prefixes
        ));
        // An extraction-refusing spelling (nonzero `u` octet — the high
        // byte of segment 4) is not the endpoint — it does not bind.
        assert!(!deny_host_matches_written_or_endpoint(
            "2001:db8:808:808:100::",
            rule,
            &prefixes
        ));
        // A different endpoint does not bind.
        assert!(!deny_host_matches_written_or_endpoint(
            "2001:db8:808:809::",
            rule,
            &prefixes
        ));
        assert!(!deny_host_matches_written_or_endpoint(
            "8.8.4.4", rule, &prefixes
        ));
        // The reverse direction is unchanged: a v4 rule binds the
        // translated spelling through the host-side endpoint check.
        assert!(deny_host_matches_written_or_endpoint(
            "2001:db8:808:808::1",
            "8.8.8.8",
            &prefixes
        ));
    }
}
