use super::*;
use crate::policy::TransportType;
use crate::warden::SpawnOptions;

// -- a flatbuffer reader just wide enough to verify the wire layout --

fn u16at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
/// Absolute position of table field `slot` (0 when the field is absent).
fn field_at(b: &[u8], table: usize, slot: usize) -> usize {
    let vtable = table - u32at(b, table) as usize;
    let vlen = u16at(b, vtable) as usize;
    let entry = vtable + 4 + 2 * slot;
    if entry + 2 > vtable + vlen {
        return 0;
    }
    let off = u16at(b, entry) as usize;
    if off == 0 { 0 } else { table + off }
}
/// Follow a uoffset field to its target table/string/vector position.
fn follow(b: &[u8], at: usize) -> usize {
    at + u32at(b, at) as usize
}
fn string_at(b: &[u8], at: usize) -> String {
    let len = u32at(b, at) as usize;
    String::from_utf8(b[at + 4..at + 4 + len].to_vec()).unwrap()
}
/// `[string]` vector → owned strings.
fn strvec_at(b: &[u8], at: usize) -> Vec<String> {
    let n = u32at(b, at) as usize;
    (0..n)
        .map(|i| string_at(b, follow(b, at + 4 + 4 * i)))
        .collect()
}

fn ro_list(spec: &[u8]) -> Vec<String> {
    let root = u32at(spec, 0) as usize;
    let field = field_at(spec, root, 5);
    if field == 0 {
        Vec::new()
    } else {
        strvec_at(spec, follow(spec, field))
    }
}

#[test]
fn encode_spec_wire_layout() {
    let ro = vec!["C:\\ro".to_string()];
    let rw = vec!["C:\\rw".to_string(), "C:\\rw2".to_string()];
    let deny = vec!["C:\\deny".to_string()];
    let allow = vec!["10.0.0.1".to_string()];
    let b = encode_spec(&ro, &rw, &deny, &allow);

    // file_identifier + root offset.
    assert_eq!(&b[4..8], b"PSEC");
    let root = u32at(&b, 0) as usize;

    // version = {1,0} inline at slot 0.
    let v = field_at(&b, root, 0);
    assert_eq!((u16at(&b, v), u16at(&b, v + 2)), (1, 0));

    // fs vectors at slots 4/5/6.
    assert_eq!(strvec_at(&b, follow(&b, field_at(&b, root, 4))), rw);
    assert_eq!(strvec_at(&b, follow(&b, field_at(&b, root, 5))), ro);
    assert_eq!(strvec_at(&b, follow(&b, field_at(&b, root, 6))), deny);

    // network_policy → egress (slot 1) → default_action 0 + allow rules.
    let net = follow(&b, field_at(&b, root, 7));
    let egress = follow(&b, field_at(&b, net, 1));
    assert_eq!(b[field_at(&b, egress, 0)], 0, "egress default_action=deny");
    let rules = follow(&b, field_at(&b, egress, 1));
    assert_eq!(u32at(&b, rules), 1, "one allow rule");
    let rule = follow(&b, rules + 4);
    let dests = follow(&b, field_at(&b, rule, 0));
    assert_eq!(u32at(&b, dests), 1);
    let dest = follow(&b, dests + 4);
    let subnet = follow(&b, field_at(&b, dest, 0));
    let addr = string_at(&b, follow(&b, field_at(&b, subnet, 0)));
    assert_eq!(addr, "10.0.0.1");
    assert_eq!(b[field_at(&b, subnet, 1)], 32, "prefix_length");

    // EndpointRule.ports (slot 1) — PortRule{ protocol: tcp(1),
    // port: 1, end_port: 65535 }: the grant must pin TCP only; an
    // absent ports clause is transport-blind and widens to UDP.
    let ports = follow(&b, field_at(&b, rule, 1));
    assert_eq!(u32at(&b, ports), 1, "one port rule");
    let port_rule = follow(&b, ports + 4);
    assert_eq!(b[field_at(&b, port_rule, 0)], 1, "protocol = tcp");
    assert_eq!(u16at(&b, field_at(&b, port_rule, 1)), 1, "port = 1");
    assert_eq!(u16at(&b, field_at(&b, port_rule, 2)), u16::MAX, "end_port");
}

/// The audit surface reports `SPEC_VERSION` as
/// `enforcement.psec.schema_version` — the two spellings must name
/// the same pair or the JSONL record would misreport the wire.
#[test]
fn spec_version_matches_audit_constant() {
    assert_eq!(
        format!("{}.{}", SPEC_VERSION.0, SPEC_VERSION.1),
        crate::enforcement::PSEC_SPEC_SCHEMA_VERSION
    );
}

#[test]
fn encode_spec_empty_lists_omit_fields_but_keep_deny_default() {
    let b = encode_spec(&[], &[], &[], &[]);
    let root = u32at(&b, 0) as usize;
    for slot in [4usize, 5, 6] {
        assert_eq!(field_at(&b, root, slot), 0, "slot {slot} absent");
    }
    let net = follow(&b, field_at(&b, root, 7));
    let egress = follow(&b, field_at(&b, net, 1));
    assert_eq!(b[field_at(&b, egress, 0)], 0);
    assert_eq!(field_at(&b, egress, 1), 0, "no allow rules");
}

fn base_policy() -> Policy {
    Policy::default() // deny_all_others = true
}

/// A minimal but structurally valid PE32+ image. Keeping the import
/// descriptors goblin-compatible (including the zero-terminated thunk
/// array) lets the fixture exercise the same bounded scanner real images
/// use, rather than a shape only the test harness accepts.
fn scanner_pe(machine: u16, import_dlls: &[&str]) -> Vec<u8> {
    let e_lfanew: u32 = 0x80;
    let num_sections: u16 = if import_dlls.is_empty() { 0 } else { 1 };
    let opt_size: u16 = 0xF0; // PE32+ optional header size
    let dll_names: Vec<u8> = import_dlls
        .iter()
        .flat_map(|n| n.bytes().chain(std::iter::once(0)))
        .collect();
    let descs = (import_dlls.len() + 1) * 20;
    let thunk_len = 8; // one zeroed u64 entry terminates the array
    let section_data = descs + dll_names.len() + thunk_len;
    let section_raw_off =
        (e_lfanew as usize + 4 + 20 + opt_size as usize + 40 * num_sections as usize)
            .div_ceil(0x200)
            * 0x200;
    let section_rva = 0x1000u32;
    let mut b = vec![0u8; section_raw_off + section_data.max(1)];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    let coff = e_lfanew as usize + 4;
    b[e_lfanew as usize..coff].copy_from_slice(b"PE\0\0");
    b[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
    b[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    if num_sections == 1 {
        let dir1 = opt + 120; // data directory[1]
        b[dir1..dir1 + 4].copy_from_slice(&section_rva.to_le_bytes());
        b[dir1 + 4..dir1 + 8].copy_from_slice(&(descs as u32).to_le_bytes());
        let sh = opt + opt_size as usize;
        b[sh..sh + 8].copy_from_slice(b".rdata\0\0");
        b[sh + 8..sh + 12].copy_from_slice(&(section_data as u32).to_le_bytes());
        b[sh + 12..sh + 16].copy_from_slice(&section_rva.to_le_bytes());
        b[sh + 16..sh + 20].copy_from_slice(&(section_data as u32).to_le_bytes());
        b[sh + 20..sh + 24].copy_from_slice(&(section_raw_off as u32).to_le_bytes());
        let thunk_rva = section_rva + (section_data - thunk_len) as u32;
        let mut name_off = section_raw_off + descs;
        for (i, dll) in import_dlls.iter().enumerate() {
            let desc = section_raw_off + i * 20;
            let name_rva = section_rva + (name_off - section_raw_off) as u32;
            b[desc..desc + 4].copy_from_slice(&thunk_rva.to_le_bytes());
            b[desc + 12..desc + 16].copy_from_slice(&name_rva.to_le_bytes());
            b[desc + 16..desc + 20].copy_from_slice(&thunk_rva.to_le_bytes());
            b[name_off..name_off + dll.len()].copy_from_slice(dll.as_bytes());
            name_off += dll.len() + 1;
        }
    }
    b
}

/// A minimal PE32+ image whose export table consists only of forwarder
/// strings. The fixture is shaped for the bounded scanner; unlike the
/// import fixture above it is not intended to be loadable by Windows.
fn scanner_forwarding_pe(machine: u16, forwarders: &[&str]) -> Vec<u8> {
    if forwarders.is_empty() {
        return scanner_pe(machine, &[]);
    }
    let e_lfanew: u32 = 0x80;
    let num_sections: u16 = 1;
    let opt_size: u16 = 0xF0;
    let function_table = 4 * forwarders.len();
    let strings_len: usize = forwarders.iter().map(|s| s.len() + 1).sum();
    let section_data = 40 + function_table + strings_len;
    let section_raw_off =
        (e_lfanew as usize + 4 + 20 + opt_size as usize + 40 * num_sections as usize)
            .div_ceil(0x200)
            * 0x200;
    let section_rva = 0x1000u32;
    let mut b = vec![0u8; section_raw_off + section_data];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    let coff = e_lfanew as usize + 4;
    b[e_lfanew as usize..coff].copy_from_slice(b"PE\0\0");
    b[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&num_sections.to_le_bytes());
    b[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    b[opt + 112..opt + 116].copy_from_slice(&section_rva.to_le_bytes());
    b[opt + 116..opt + 120].copy_from_slice(&(section_data as u32).to_le_bytes());
    let sh = opt + opt_size as usize;
    b[sh..sh + 8].copy_from_slice(b".edata\0\0");
    b[sh + 8..sh + 12].copy_from_slice(&(section_data as u32).to_le_bytes());
    b[sh + 12..sh + 16].copy_from_slice(&section_rva.to_le_bytes());
    b[sh + 16..sh + 20].copy_from_slice(&(section_data as u32).to_le_bytes());
    b[sh + 20..sh + 24].copy_from_slice(&(section_raw_off as u32).to_le_bytes());

    let export_dir = section_raw_off;
    let functions = export_dir + 40;
    let mut string_cursor = functions + function_table;
    b[export_dir + 20..export_dir + 24].copy_from_slice(&(forwarders.len() as u32).to_le_bytes());
    b[export_dir + 28..export_dir + 32].copy_from_slice(&(section_rva + 40).to_le_bytes());
    for (i, forwarder) in forwarders.iter().enumerate() {
        let string_rva = section_rva + (string_cursor - section_raw_off) as u32;
        let entry = functions + i * 4;
        b[entry..entry + 4].copy_from_slice(&string_rva.to_le_bytes());
        b[string_cursor..string_cursor + forwarder.len()].copy_from_slice(forwarder.as_bytes());
        string_cursor += forwarder.len() + 1;
    }
    b
}

fn dependency_paths(deps: Vec<RuntimePeDependency>) -> Vec<std::path::PathBuf> {
    deps.into_iter().map(|dep| dep.path).collect()
}

fn spec_string(path: &std::path::Path) -> String {
    spec_fs_spelling(path.to_string_lossy().as_ref())
}

fn refusal(policy: &Policy, opts: &SpawnOptions) -> Vec<String> {
    match build_launch_spec(policy, None, "child", opts) {
        Ok(_) => panic!("expected refusal"),
        Err(r) => r.problems,
    }
}

#[test]
fn refuses_environment_allow_list_and_tmpdir() {
    let policy = base_policy();
    let opts = SpawnOptions {
        restrict_environment: true,
        allowed_names: vec!["FOO".to_string()],
        tmpdir: Some(std::path::PathBuf::from("C:\\tmp")),
        ..Default::default()
    };
    let r = match build_launch_spec(&policy, None, "child", &opts) {
        Ok(_) => panic!("expected refusal"),
        Err(r) => r,
    };
    // Refusal grants stay attached — the report records what the
    // spec would have carried.
    let _ = &r.grants;
    assert!(
        r.problems.iter().any(|p| p.contains("'FOO'")),
        "{:?}",
        r.problems
    );
    assert!(
        r.problems.iter().any(|p| p.contains("tmpdir")),
        "{:?}",
        r.problems
    );
}

#[test]
fn bare_restrict_environment_is_expressible() {
    let policy = base_policy();
    let opts = SpawnOptions {
        restrict_environment: true,
        allowed_names: vec![],
        tmpdir: None,
        ..Default::default()
    };
    // A bare restriction holds by construction — no refusal, and the
    // spec encodes.
    assert!(build_launch_spec(&policy, None, "child", &opts).is_ok());
}

#[test]
fn refuses_unrestricted_egress_and_inbound_and_http() {
    let mut policy = base_policy();
    policy.network.outbound.deny_all_others = false;
    policy.network.inbound.allow_listen = true;
    policy.transport.type_ = TransportType::Http;
    let problems = refusal(&policy, &SpawnOptions::default());
    assert!(
        problems.iter().any(|p| p.contains("unrestricted outbound")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("allow_listen")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("loopback")),
        "{problems:?}"
    );
}

#[test]
fn refuses_non_ipv4_and_port_qualified_allow_entries() {
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec![
        "api.example.com".to_string(),
        "10.0.0.1:443".to_string(),
        "::1".to_string(),
    ];
    let problems = refusal(&policy, &SpawnOptions::default());
    for needle in ["api.example.com", "10.0.0.1:443", "::1"] {
        assert!(
            problems.iter().any(|p| p.contains(needle)),
            "{needle}: {problems:?}"
        );
    }
}

#[test]
fn refuses_glob_and_relative_fs_paths() {
    let mut policy = base_policy();
    policy.fs.read_only = vec!["C:\\data\\**".to_string(), "rel\\path".to_string()];
    let problems = refusal(&policy, &SpawnOptions::default());
    assert!(problems.iter().any(|p| p.contains("glob")), "{problems:?}");
    assert!(
        problems.iter().any(|p| p.contains("absolute")),
        "{problems:?}"
    );
}

#[cfg(windows)]
#[test]
fn approved_psec_junction_targets_match_the_launch_pins_in_all_buckets() {
    use crate::policy::grant_binding::{GrantBindings, windows::LaunchPins};
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let data = root.join("data");
    std::fs::create_dir(&data).unwrap();
    let result = std::process::Command::new("cmd.exe")
        .current_dir(root)
        .args(["/d", "/c", "mklink", "/J", "alias", "data"])
        .output()
        .unwrap();
    if !result.status.success() {
        crate::testutil::skip_unless_required("junction fixture unavailable");
        return;
    }
    let mut policy = base_policy();
    for (bucket, name) in [
        (&mut policy.fs.read_only, "read"),
        (&mut policy.fs.read_write, "write"),
        (&mut policy.fs.executable, "exec"),
        (&mut policy.fs.denied_paths, "deny"),
    ] {
        std::fs::create_dir(data.join(name)).unwrap();
        bucket.push(root.join("alias").join(name).to_str().unwrap().into());
    }
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let pins = LaunchPins::acquire(&policy).unwrap();
    let build = build_launch_spec(&policy, None, "", &SpawnOptions::default()).unwrap();
    let bytes = &build.spec;
    let table = u32at(bytes, 0) as usize;
    let list = |field| strvec_at(bytes, follow(bytes, field_at(bytes, table, field)));
    let target = |name| {
        let canonical = data.join(name).canonicalize().unwrap();
        assert!(pins.contains(&canonical));
        canonical.to_str().unwrap().to_owned()
    };
    assert_eq!(list(4), [target("write")]);
    assert_eq!(list(5), [target("read"), target("exec")]);
    assert_eq!(list(6), [target("deny")]);
}

#[cfg(windows)]
#[test]
fn approved_psec_grants_use_canonical_names_without_expanding_globs() {
    let fixture = tempfile::tempdir().unwrap();
    let literal = fixture.path().to_str().unwrap().to_owned();
    let canonical = fixture
        .path()
        .canonicalize()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let mut policy = base_policy();
    policy.fs.read_write.push(literal.clone());
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    let build = build_launch_spec(&policy, None, "", &SpawnOptions::default()).unwrap();
    let root = u32at(&build.spec, 0) as usize;
    assert_eq!(
        strvec_at(
            &build.spec,
            follow(&build.spec, field_at(&build.spec, root, 4))
        ),
        vec![canonical]
    );

    policy.fs.read_only.push(format!(r"{literal}\**"));
    policy.grant_bindings = crate::policy::grant_binding::GrantBindings::capture(&policy).unwrap();
    assert!(
        refusal(&policy, &SpawnOptions::default())
            .iter()
            .any(|reason| reason.contains("glob"))
    );
}

#[test]
fn refuses_allow_entries_recorded_as_port_qualified() {
    // Parse folds `host:port` to the host and records the source
    // spelling; the spec build must refuse the same way load-time
    // validation does — a programmatically built policy skips the
    // validator.
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["10.0.0.1".to_string()];
    policy.network.outbound.allowed_port_qualified = vec!["10.0.0.1:443".to_string()];
    match build_launch_spec(&policy, None, "child", &SpawnOptions::default()) {
        Ok(_) => panic!("a port-qualified allow entry must refuse"),
        Err(r) => {
            assert!(
                r.problems
                    .iter()
                    .any(|p| p.contains("10.0.0.1:443") && p.contains("port")),
                "{:?}",
                r.problems
            );
            assert!(r.grants.iter().any(|g| matches!(
                &g.subject,
                GrantSubject::Rule { kind, name }
                    if *kind == "net_destination" && name == "10.0.0.1:443"
            ) && g.state == ControlState::NotApplied));
        }
    }

    // A port-qualified *hostname* additionally spells the
    // name-layer guidance — the same as the bare-name refusal.
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["api.example.com".to_string()];
    policy.network.outbound.allowed_port_qualified = vec!["api.example.com:443".to_string()];
    match build_launch_spec(&policy, None, "child", &SpawnOptions::default()) {
        Ok(_) => panic!("a port-qualified hostname must refuse"),
        Err(r) => assert!(
            r.problems.iter().any(|p| p.contains("api.example.com:443")
                && p.contains("port")
                && p.contains("no native-Windows enforcement")),
            "{:?}",
            r.problems
        ),
    }
}

#[test]
fn cidr_ipv4_32_entries_encode_as_destination_rules() {
    // An `allow cidr=` IPv4 /32 is the host-route spelling of a
    // literal destination — it encodes into the same subnet rule.
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["10.0.0.1".to_string()];
    policy.network.outbound.allowed_cidrs =
        vec!["10.0.0.1/32".to_string(), "10.0.0.2/32".to_string()];
    let build = build_launch_spec(&policy, None, "child", &SpawnOptions::default())
        .expect("IPv4 /32 cidr entries are expressible");
    // Both cidr entries record as planned destination rules; the
    // duplicate of the `allowed` literal deduplicates in the wire set.
    for name in ["10.0.0.1/32", "10.0.0.2/32"] {
        assert!(build.grants.iter().any(|g| matches!(
            &g.subject,
            GrantSubject::Rule { kind, name: n }
                if *kind == "net_destination_cidr" && n == name
        ) && g.state == ControlState::Planned));
    }
    assert!(!build.spec.is_empty());
}

#[test]
fn refuses_non_host_route_and_port_qualified_cidr_entries() {
    let mut policy = base_policy();
    policy.network.outbound.allowed_cidrs =
        vec!["10.0.0.0/8".to_string(), "2001:db8::/32".to_string()];
    policy.network.outbound.allowed_cidrs_port_qualified = vec!["10.0.0.1/32:443".to_string()];
    // The port-qualified record only counts while its folded rule
    // is present — include the folded rule so it refuses.
    policy
        .network
        .outbound
        .allowed_cidrs
        .push("10.0.0.1/32".to_string());
    let r = match build_launch_spec(&policy, None, "child", &SpawnOptions::default()) {
        Ok(_) => panic!("non-/32 and port-qualified cidr entries must refuse"),
        Err(r) => r,
    };
    for needle in ["10.0.0.0/8", "2001:db8::/32", "10.0.0.1/32:443"] {
        assert!(
            r.problems.iter().any(|p| p.contains(needle)),
            "{needle}: {:?}",
            r.problems
        );
    }
    // Refused entries record NotApplied grants — the report shows
    // what the spec would have carried.
    assert!(r.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::Rule { kind, name }
            if *kind == "net_destination_cidr" && name == "10.0.0.0/8"
    ) && g.state == ControlState::NotApplied));
}

#[test]
fn port_qualified_cidr_records_one_not_applied_grant() {
    // One rule, one record: the folded `/32` must not also encode
    // as a Planned grant beside the port-qualifier refusal.
    let mut policy = base_policy();
    policy.network.outbound.allowed_cidrs = vec!["10.0.0.1/32".to_string()];
    policy.network.outbound.allowed_cidrs_port_qualified = vec!["10.0.0.1/32:443".to_string()];
    let r = match build_launch_spec(&policy, None, "child", &SpawnOptions::default()) {
        Ok(_) => panic!("a port-qualified cidr entry must refuse"),
        Err(r) => r,
    };
    assert!(
        r.problems
            .iter()
            .any(|p| p.contains("10.0.0.1/32:443") && p.contains("port")),
        "{:?}",
        r.problems
    );
    let records: Vec<_> = r
        .grants
        .iter()
        .filter(|g| {
            matches!(
                &g.subject,
                GrantSubject::Rule { kind, name }
                    if *kind == "net_destination_cidr"
                        && (name == "10.0.0.1/32" || name == "10.0.0.1/32:443")
            )
        })
        .collect();
    assert_eq!(records.len(), 1, "{:?}", r.grants);
    assert_eq!(records[0].state, ControlState::NotApplied);
}

#[test]
fn refuses_allow_rules_with_structured_qualifiers() {
    // A parsed `proto=`/`port=` rule carries its qualifier in
    // `egress_rules` without spelling-level provenance — the spec
    // build refuses the qualifier rather than changing the rule's
    // declared port/transport scope.
    let rule = |proto: crate::policy::EgressProto, port: Option<u16>| crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Host("10.0.0.9".to_string()),
        proto,
        port,
    };
    for r in [
        rule(crate::policy::EgressProto::Udp, None),
        rule(crate::policy::EgressProto::Any, None),
        rule(crate::policy::EgressProto::Tcp, Some(53)),
    ] {
        let mut policy = base_policy();
        policy.network.outbound.egress_rules = vec![r.clone()];
        let problems = refusal(&policy, &SpawnOptions::default());
        assert!(
            problems
                .iter()
                .any(|p| p.contains("qualifier") && p.contains(&r.describe())),
            "{}: {problems:?}",
            r.describe()
        );
    }
    // An unqualified TCP rule to a bare IPv4 literal encodes.
    let mut policy = base_policy();
    policy
        .network
        .outbound
        .egress_rules
        .push(rule(crate::policy::EgressProto::Tcp, None));
    // `egress_rules` alone does not feed the destination list — a
    // parsed policy mirrors the rule into `allowed` too.
    policy.network.outbound.allowed = vec!["10.0.0.9".to_string()];
    build_launch_spec(&policy, None, "child", &SpawnOptions::default())
        .expect("an unqualified TCP allow rule to an IPv4 literal is expressible");
}

#[test]
fn refuses_deny_overlapping_a_declared_allow() {
    // PSEC cannot carve an exception out of an allowed destination —
    // a declared allow intersecting an IP-layer deny refuses rather
    // than silently swallowing the denied share.
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["10.0.0.1".to_string()];
    policy.network.outbound.denied_cidrs = vec!["10.0.0.0/24".to_string()];
    let problems = refusal(&policy, &SpawnOptions::default());
    assert!(
        problems.iter().any(|p| p.contains("overlap")),
        "{problems:?}"
    );
    // A disjoint deny is covered by the default-deny — Skipped, not
    // a refusal.
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["10.0.0.1".to_string()];
    policy.network.outbound.denied_cidrs = vec!["192.0.2.0/24".to_string()];
    let build = build_launch_spec(&policy, None, "child", &SpawnOptions::default())
        .expect("a disjoint deny is covered by default-deny");
    assert!(build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::Rule { kind, name }
            if *kind == "net_destination_deny" && name == "192.0.2.0/24"
    ) && g.state == ControlState::Skipped));
}

#[test]
fn verbatim_prefixed_fs_paths_are_expressible() {
    // `\\?\…` is the spelling the runtime itself emits for resolved
    // image paths — a policy entry in that form must be expressible
    // too (a '?' elsewhere still refuses as a glob).
    let mut policy = base_policy();
    policy.fs.read_only = vec!["\\\\?\\C:\\missing\\mcp-writ".to_string()];
    let build = build_launch_spec(&policy, None, "child", &SpawnOptions::default())
        .expect("a verbatim path is expressible (skipped while missing)");
    assert!(build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::FsPath { path, access }
            if path == "\\\\?\\C:\\missing\\mcp-writ" && *access == FsAccess::Read
    ) && g.state == ControlState::Skipped));
}

#[test]
fn fs_deny_entries_record_as_deny_rules_not_traverse_grants() {
    // A `denied_paths` entry becomes a spec fs_deny rule — it must
    // never surface in a report as if access were granted.
    let mut policy = base_policy();
    policy.fs.denied_paths = vec!["C:\\missing\\mcp-writ-deny".to_string()];
    let build = build_launch_spec(&policy, None, "child", &SpawnOptions::default())
        .expect("a missing deny path skips, never refuses");
    assert!(build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::Rule { kind, name }
            if *kind == "fs_deny" && name == "C:\\missing\\mcp-writ-deny"
    ) && g.state == ControlState::Skipped));
    assert!(!build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::FsPath { path, access }
            if path == "C:\\missing\\mcp-writ-deny" && *access == FsAccess::Traverse
    )));
}

#[test]
fn launch_image_parent_and_siblings_are_never_encoded() {
    let fixture = tempfile::tempdir().expect("launch image fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &[])).unwrap();
    std::fs::write(root.join("secret.txt"), b"secret").unwrap();

    let build = build_launch_spec(
        &base_policy(),
        Some(&exe),
        "server.exe",
        &SpawnOptions::default(),
    )
    .expect("a simple image beside a secret is expressible");
    let exe_spec_s = spec_string(&exe);
    let exe_host_s = exe.to_string_lossy().into_owned();
    assert_eq!(ro_list(&build.spec), vec![exe_spec_s]);
    assert!(!build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::FsPath { path, .. } if path == &root.to_string_lossy()
    )));
    assert!(build.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::FsPath { path, access }
            if path == &exe_host_s && *access == FsAccess::Read
    ) && g.state == ControlState::Planned));
}

#[test]
fn app_local_pe_dependencies_encode_as_exact_files_only() {
    let fixture = tempfile::tempdir().expect("dependency fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(
        &exe,
        scanner_pe(
            0x8664,
            &[
                "one.dll",
                "KERNEL32.dll",
                "secret.dll",
                "arm.dll",
                "plugins\\path-qualified.dll",
            ],
        ),
    )
    .unwrap();
    let one = root.join("one.dll");
    std::fs::write(&one, scanner_pe(0x8664, &["two.dll"])).unwrap();
    let two = root.join("two.dll");
    std::fs::write(&two, scanner_pe(0x8664, &[])).unwrap();
    // Not dependencies: a system DLL absent from the app directory, a
    // data file merely named `.dll`, a foreign-architecture image, a
    // path-qualified import target, and an ordinary secret beside the
    // executable.
    std::fs::write(root.join("secret.dll"), b"not a pe").unwrap();
    std::fs::write(root.join("arm.dll"), scanner_pe(0xAA64, &[])).unwrap();
    std::fs::create_dir(root.join("plugins")).unwrap();
    std::fs::write(
        root.join("plugins").join("path-qualified.dll"),
        scanner_pe(0x8664, &[]),
    )
    .unwrap();
    std::fs::write(root.join("secret.txt"), b"secret").unwrap();

    assert_eq!(
        crate::pe_magic::imported_library_names_path(&exe),
        Some(vec![
            "one.dll".to_string(),
            "KERNEL32.dll".to_string(),
            "secret.dll".to_string(),
            "arm.dll".to_string(),
            "plugins\\path-qualified.dll".to_string()
        ])
    );
    assert_eq!(
        dependency_paths(app_local_pe_dependencies(&exe).unwrap()),
        vec![one.clone(), two.clone()]
    );
    let build = build_launch_spec(
        &base_policy(),
        Some(&exe),
        "server.exe",
        &SpawnOptions::default(),
    )
    .expect("validated app-local PE dependencies are expressible");
    let expected: Vec<String> = [&exe, &one, &two]
        .into_iter()
        .map(|p| spec_string(p))
        .collect();
    let ro = ro_list(&build.spec);
    assert_eq!(ro, expected);
    for forbidden in [
        root.clone(),
        root.join("secret.dll"),
        root.join("arm.dll"),
        root.join("secret.txt"),
        root.join("plugins").join("path-qualified.dll"),
    ] {
        let forbidden = spec_string(&forbidden);
        assert!(
            !ro.contains(&forbidden),
            "forbidden entry encoded: {forbidden}"
        );
    }
    assert!(build.grants.iter().any(|g| {
        matches!(
            &g.subject,
            GrantSubject::FsPath { path, access }
                if path == &two.to_string_lossy() && *access == FsAccess::Read
        ) && g.state == ControlState::Planned
            && g.reason
                .as_deref()
                .is_some_and(|r| r.contains("exact file"))
    }));
}

#[cfg(windows)]
#[test]
fn host_known_dll_names_reads_the_loader_list() {
    let names = host_known_dll_names().expect("KnownDLLs registry key is readable");
    assert!(names.contains("kernel32.dll"), "{names:?}");
}

#[test]
fn policy_covered_dependency_remains_a_runtime_pin() {
    let fixture = tempfile::tempdir().expect("covered dependency fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &["one.dll"])).unwrap();
    let one = root.join("one.dll");
    std::fs::write(&one, scanner_pe(0x8664, &[])).unwrap();
    let mut policy = base_policy();
    policy.fs.read_only = vec![one.to_string_lossy().into_owned()];

    let build = build_launch_spec(&policy, Some(&exe), "server.exe", &SpawnOptions::default())
        .expect("a policy-covered dependency is expressible");
    let one_spec_s = spec_string(&one);
    assert_eq!(
        ro_list(&build.spec)
            .iter()
            .filter(|path| **path == one_spec_s)
            .count(),
        1,
        "the exact file must not be duplicated"
    );
    assert_eq!(build.runtime_pe_dependencies.len(), 1);
    assert_eq!(build.runtime_pe_dependencies[0].path, one);
}

#[test]
fn loader_redirected_siblings_are_not_granted_but_app_local_imports_are() {
    let fixture = tempfile::tempdir().expect("loader redirect fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(
        &exe,
        scanner_pe(
            0x8664,
            &[
                "kernel32.dll",
                "ntdll.dll",
                "kernelbase.dll",
                "api-ms-win-review-l1-1-0.dll",
                "ext-ms-win-review-l1-1-0.dll",
                "one.dll",
            ],
        ),
    )
    .unwrap();
    // Same-architecture siblings exist, but resident-module, KnownDLL and
    // API-set routing means the loader would never select these app-local
    // copies.
    for name in [
        "kernel32.dll",
        "ntdll.dll",
        "kernelbase.dll",
        "api-ms-win-review-l1-1-0.dll",
        "ext-ms-win-review-l1-1-0.dll",
    ] {
        std::fs::write(root.join(name), scanner_pe(0x8664, &[])).unwrap();
    }
    let one = root.join("one.dll");
    std::fs::write(&one, scanner_pe(0x8664, &[])).unwrap();
    let known: std::collections::HashSet<String> =
        ["kernel32.dll".to_string()].into_iter().collect();

    assert_eq!(
        dependency_paths(app_local_pe_dependencies_with_known(&exe, &known).unwrap()),
        vec![one]
    );
}

#[test]
fn forwarded_exports_close_to_exact_backend_files() {
    let fixture = tempfile::tempdir().expect("forwarded dependency fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &["facade.dll"])).unwrap();
    let facade = root.join("facade.dll");
    std::fs::write(
        &facade,
        scanner_forwarding_pe(0x8664, &["backend.Foo", "backend.dll.Other"]),
    )
    .unwrap();
    let backend = root.join("backend.dll");
    std::fs::write(&backend, scanner_pe(0x8664, &[])).unwrap();

    assert_eq!(
        dependency_paths(app_local_pe_dependencies(&exe).unwrap()),
        vec![backend.clone(), facade.clone()]
    );
    let build = build_launch_spec(
        &base_policy(),
        Some(&exe),
        "server.exe",
        &SpawnOptions::default(),
    )
    .expect("forwarded dependencies are expressible");
    assert_eq!(build.runtime_pe_dependencies.len(), 2);
    for dep in &build.runtime_pe_dependencies {
        let file = std::fs::File::open(&dep.path).expect("dependency remains readable");
        assert_eq!(
            dep.identity,
            crate::fspriv::file_identity(&file).expect("dependency identity")
        );
    }
    assert!(
        ro_list(&build.spec).contains(&spec_string(&backend)),
        "backend exact file missing"
    );
}

#[cfg(any(windows, unix))]
#[test]
fn linked_dependencies_are_not_granted_automatically() {
    let fixture = tempfile::tempdir().expect("linked dependency fixture");
    let root = fixture.path();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &["linked.dll"])).unwrap();
    // The target is inside the image directory deliberately: if the
    // reparse check regressed, canonicalization would make this look like
    // an ordinary app-local dependency rather than a linked name.
    std::fs::write(root.join("target.dll"), scanner_pe(0x8664, &[])).unwrap();
    #[cfg(windows)]
    let created =
        std::os::windows::fs::symlink_file(root.join("target.dll"), root.join("linked.dll"));
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(root.join("target.dll"), root.join("linked.dll"));
    if !crate::testutil::symlink_fixture_available(created) {
        return;
    }

    assert!(app_local_pe_dependencies(&exe).unwrap().is_empty());
    let build = build_launch_spec(
        &base_policy(),
        Some(&exe),
        "server.exe",
        &SpawnOptions::default(),
    )
    .expect("a linked dependency is omitted, not a refusal");
    assert!(
        !ro_list(&build.spec)
            .iter()
            .any(|p| p.ends_with("target.dll") || p.ends_with("linked.dll"))
    );
}

#[test]
fn cyclic_and_duplicate_dependencies_close_once() {
    let fixture = tempfile::tempdir().expect("cyclic dependency fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &["one.dll", "one.dll"])).unwrap();
    let one = root.join("one.dll");
    std::fs::write(&one, scanner_pe(0x8664, &["two.dll", "one.dll"])).unwrap();
    let two = root.join("two.dll");
    std::fs::write(&two, scanner_pe(0x8664, &["one.dll"])).unwrap();

    assert_eq!(
        dependency_paths(app_local_pe_dependencies(&exe).unwrap()),
        vec![one.clone(), two.clone()]
    );
}

#[test]
fn explicit_deny_blocks_automatic_dependency_grants() {
    let fixture = tempfile::tempdir().expect("deny dependency fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &["blocked.dll"])).unwrap();
    let blocked = root.join("blocked.dll");
    std::fs::write(&blocked, scanner_pe(0x8664, &[])).unwrap();
    let mut policy = base_policy();
    policy.fs.denied_paths = vec![blocked.to_string_lossy().into_owned()];

    let build = build_launch_spec(&policy, Some(&exe), "server.exe", &SpawnOptions::default())
        .expect("an explicit deny is honored without refusing the launch");
    let blocked_spec_s = spec_string(&blocked);
    let blocked_host_s = blocked.to_string_lossy().into_owned();
    assert!(!ro_list(&build.spec).contains(&blocked_spec_s));
    assert!(build.grants.iter().any(|g| {
        matches!(
            &g.subject,
            GrantSubject::FsPath { path, access }
                if path == &blocked_host_s && *access == FsAccess::Read
        ) && g.state == ControlState::NotApplied
            && g.reason
                .as_deref()
                .is_some_and(|r| r.contains("explicit fs deny"))
    }));
}

#[test]
fn explicit_deny_of_launch_image_refuses_instead_of_encoding_a_conflict() {
    let fixture = tempfile::tempdir().expect("denied image fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &[])).unwrap();
    let mut policy = base_policy();
    policy.fs.denied_paths = vec![exe.to_string_lossy().into_owned()];

    let refusal =
        match build_launch_spec(&policy, Some(&exe), "server.exe", &SpawnOptions::default()) {
            Ok(_) => panic!("a denied launch image must refuse"),
            Err(r) => r,
        };
    assert!(
        refusal
            .problems
            .iter()
            .any(|p| p.contains("launch image") && p.contains("explicit fs deny")),
        "{:?}",
        refusal.problems
    );
    assert!(refusal.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::FsPath { path, access }
            if path == &exe.to_string_lossy() && *access == FsAccess::Read
    ) && g.state == ControlState::NotApplied));
}

#[test]
fn explicit_deny_of_launch_image_parent_refuses_instead_of_encoding_a_conflict() {
    let fixture = tempfile::tempdir().expect("denied image parent fixture");
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &[])).unwrap();
    let mut policy = base_policy();
    policy.fs.denied_paths = vec![root.to_string_lossy().into_owned()];

    let refusal =
        match build_launch_spec(&policy, Some(&exe), "server.exe", &SpawnOptions::default()) {
            Ok(_) => panic!("a launch image under a denied parent must refuse"),
            Err(r) => r,
        };
    assert!(
        refusal
            .problems
            .iter()
            .any(|p| p.contains("launch image") && p.contains("explicit fs deny")),
        "{:?}",
        refusal.problems
    );
}

#[test]
fn dependency_closure_cap_refuses_instead_of_encoding_unbounded_grants() {
    let fixture = tempfile::tempdir().expect("dependency cap fixture");
    let root = fixture.path().canonicalize().unwrap();
    let names: Vec<String> = (0..=MAX_APP_LOCAL_PE_DEPENDENCIES)
        .map(|i| format!("dep{i:03}.dll"))
        .collect();
    for name in &names {
        std::fs::write(root.join(name), scanner_pe(0x8664, &[])).unwrap();
    }
    let import_names: Vec<&str> = names.iter().map(String::as_str).collect();
    let exe = root.join("server.exe");
    std::fs::write(&exe, scanner_pe(0x8664, &import_names)).unwrap();

    let refusal = match build_launch_spec(
        &base_policy(),
        Some(&exe),
        "server.exe",
        &SpawnOptions::default(),
    ) {
        Ok(_) => panic!("an unbounded dependency closure must refuse"),
        Err(r) => r,
    };
    assert!(
        refusal
            .problems
            .iter()
            .any(|p| p.contains("dependency closure exceeds")),
        "{:?}",
        refusal.problems
    );
    assert!(refusal.grants.iter().any(|g| matches!(
        &g.subject,
        GrantSubject::Rule { kind, .. } if *kind == "runtime_pe_dependencies"
    ) && g.state == ControlState::NotApplied));
}

#[test]
fn expressible_policy_encodes_ipv4_allow_rules() {
    let mut policy = base_policy();
    policy.network.outbound.allowed = vec!["10.0.0.1".to_string()];
    let build =
        build_launch_spec(&policy, None, "child", &SpawnOptions::default()).expect("expressible");
    // The rule has no effect without the capability, and what may connect
    // nowhere must not have it.
    let capabilities = |spec: &[u8]| field_at(spec, u32at(spec, 0) as usize, 1);
    let at = capabilities(&build.spec);
    assert_ne!(at, 0);
    assert_eq!(
        string_at(&build.spec, follow(&build.spec, at)),
        "internetClient"
    );
    let closed = build_launch_spec(&base_policy(), None, "child", &SpawnOptions::default())
        .expect("expressible");
    assert_eq!(capabilities(&closed.spec), 0);
    // fs_paths is the create-time warm list — read it so the field
    // is exercised even when every fs entry was skipped.
    let _ = &build.fs_paths;
    assert!(
        build
            .grants
            .iter()
            .any(|g| matches!(&g.subject, GrantSubject::Rule { kind, name }
                    if *kind == "net_destination" && name == "10.0.0.1")
                && g.state == ControlState::Planned)
    );
}

#[test]
fn a_worker_is_denied_the_places_its_denies_match_now() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    for dir in ["work/deep", "work/private", "read"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    for file in ["work/deep/.env", "work/private/key", "read/.env", "read/a"] {
        std::fs::write(root.join(file), b"x").unwrap();
    }
    let at = |name: &str| root.join(name).to_str().unwrap().to_string();
    let mut policy = base_policy();
    policy.version = 4;
    policy.fs.read_only = vec![format!("{}/**", at("read")), at("missing")];
    policy.fs.read_write = vec![at("work")];
    policy.fs.denied_paths = vec![
        format!("{}/**/.env", at("")),
        at("work/private"),
        at("work/later"),
    ];
    let build = build_launch_spec(&policy, None, "", &SpawnOptions::default())
        .unwrap_or_else(|e| panic!("{:?}", e.problems));
    let table = u32at(&build.spec, 0) as usize;
    let list = |field| {
        strvec_at(
            &build.spec,
            follow(&build.spec, field_at(&build.spec, table, field)),
        )
    };
    let spec = |name: &str| spec_string(&root.join(name));
    assert_eq!(list(4), [spec("work")]);
    assert_eq!(list(5), [spec("read")]);
    assert_eq!(
        list(6),
        [
            spec("read/.env"),
            spec("work/deep/.env"),
            spec("work/private")
        ]
    );
    // The worker cannot rename what it may only read.
    assert_eq!(
        build.guarded_folders,
        [root.join("work"), root.join("work/deep")]
    );
    let state = |wanted: &str| {
        let grant = build.grants.iter().find(|g| match &g.subject {
            GrantSubject::FsPath { path, .. } => path == wanted,
            GrantSubject::Rule { name, .. } => name == wanted,
            _ => false,
        });
        grant.unwrap_or_else(|| panic!("{wanted}")).state
    };
    assert_eq!(state(&at("missing")), ControlState::Skipped);
    assert_eq!(state(&at("work/private")), ControlState::Planned);
    assert_eq!(state(&at("work/later")), ControlState::Skipped);
}

#[test]
fn a_worker_whose_program_is_denied_is_refused() {
    let fixture = crate::testutil::real_tempdir().unwrap();
    let root = fixture.path().canonicalize().unwrap();
    let exe = root.join("server.exe");
    std::fs::write(&exe, b"x").unwrap();
    let second = root.join("private.exe");
    std::fs::hard_link(&exe, &second).unwrap();
    for denied in [
        format!("{}/**/server.exe", root.display()),
        second.to_str().unwrap().to_string(),
    ] {
        let mut policy = base_policy();
        policy.version = 4;
        policy.fs.denied_paths = vec![denied.clone()];
        let refused = build_launch_spec(&policy, Some(&exe), "", &SpawnOptions::default());
        let Err(refused) = refused else {
            panic!("no range reaches the file, but '{denied}' covers it");
        };
        assert!(
            refused.problems.iter().any(|p| p.contains("launch image")),
            "{:?}",
            refused.problems
        );
    }
}
