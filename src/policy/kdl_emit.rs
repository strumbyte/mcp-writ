use super::deputy::DeputyRule;
use super::kdl_inherit::{tool_fs_base, tool_network_base};
use crate::policy::isolation::PathAccess;
use crate::policy::mcp::{McpRule, RuleEffect};
use crate::policy::{InputResponsesMode, Policy, ToolPolicy, TransportType};

/// Render one egress rule as a `network` child line (with trailing
/// newline). Ports ride the `port=` attribute — the one exception is a
/// wildcard `*` + port allow, which is spelled as the bare-port node
/// (`allow host="443"`) so the port reads as a qualifier, not a
/// hostname. A non-`tcp` protocol always emits `proto=` since it
/// cannot ride inside the spelling. At the `defaults` level a bare
/// `host="*"` is the open-posture node, so wildcard rules always carry
/// an explicit `proto=`; at tool level `allow host="*"` is a normal
/// host entry and needs none. `tool_level` selects between the two
/// spellings.
fn emit_network_rule(rule: &crate::policy::EgressRule, indent: &str, tool_level: bool) -> String {
    fn escape_kdl(s: &str) -> String {
        crate::termutil::escape_kdl_string(s)
    }
    use crate::policy::{EgressDest, EgressProto};
    let effect = if rule.allow { "allow" } else { "deny" };
    let (kind, dest) = match &rule.dest {
        EgressDest::Host(h) => ("host", h.as_str()),
        EgressDest::Cidr(c) => ("cidr", c.as_str()),
        EgressDest::Unix(u) => ("unix", u.as_str()),
    };
    // Choose the destination spelling.
    let bare_port = matches!(
        (kind, dest, rule.allow, rule.port),
        ("host", "*", true, Some(_))
    );
    let value = if bare_port {
        // A `*` + port allow is spelled as the bare-port node so the
        // port reads as a qualifier, not a hostname — adding `port=`
        // alongside would be a parse error, so it never reaches the
        // attribute append below.
        rule.port.unwrap().to_string()
    } else {
        dest.to_string()
    };
    let mut line = format!("{indent}{effect} {kind}=\"{}\"", escape_kdl(&value));
    if rule.allow {
        let needs_proto = rule.proto != EgressProto::Tcp
            || (!tool_level && matches!(&rule.dest, EgressDest::Host(h) if h == "*"));
        if needs_proto {
            line.push_str(&format!(" proto=\"{}\"", rule.proto.as_str()));
        }
        if let Some(port) = rule.port.filter(|_| !bare_port) {
            line.push_str(&format!(" port={port}"));
        }
    }
    line.push('\n');
    line
}

/// The `filesystem` block of `defaults`/`runtime`. `top_level` is false
/// for a server's own `runtime`, which has no launch-wide settings;
/// `replace` is its `replace=#true`.
fn emit_startup_filesystem(
    out: &mut String,
    fs: &crate::policy::FsPolicy,
    top_level: bool,
    replace: bool,
    indent: &str,
) {
    let escape_kdl = crate::termutil::escape_kdl_string;
    let has_fs = !fs.read_only.is_empty()
        || !fs.read_write.is_empty()
        || !fs.executable.is_empty()
        || !fs.denied_paths.is_empty();
    if has_fs || replace || (top_level && !fs.secret_overlay) {
        let replace = if replace { " replace=#true" } else { "" };
        out.push_str(&format!("{indent}filesystem{replace} {{\n"));
        // Overlay beats explicit allow. TOCTOU after this check is Warden's job.
        if !top_level {
            // Only the whole launch has this setting.
        } else if fs.secret_overlay {
            out.push_str(&format!("{indent}    secret-overlay #true\n"));
        } else {
            out.push_str(&format!("{indent}    secret-overlay #false\n"));
        }
        for p in &fs.read_only {
            out.push_str(&format!(
                "{indent}    allow \"{}\" mode=\"read\"\n",
                escape_kdl(p)
            ));
        }
        for p in &fs.read_write {
            out.push_str(&format!(
                "{indent}    allow \"{}\" mode=\"write\"\n",
                escape_kdl(p)
            ));
        }
        for p in &fs.executable {
            out.push_str(&format!(
                "{indent}    allow \"{}\" mode=\"exec\"\n",
                escape_kdl(p)
            ));
        }
        for p in &fs.denied_paths {
            out.push_str(&format!("{indent}    deny \"{}\"\n", escape_kdl(p)));
        }
        out.push_str(&format!("{indent}}}\n"));
    }
}

fn emit_startup_network(out: &mut String, network: &crate::policy::NetworkPolicy, indent: &str) {
    let escape_kdl = crate::termutil::escape_kdl_string;
    let has_net = !network.outbound.allowed.is_empty()
        || !network.outbound.allowed_cidrs.is_empty()
        || !network.outbound.denied_hosts.is_empty()
        || !network.outbound.denied_cidrs.is_empty()
        || !network.outbound.deny_all_others
        || !network.outbound.egress_rules.is_empty()
        || !network.outbound.nat64_prefixes.is_empty()
        || network.inbound.allow_listen
        || network.system_certificate_check;
    if has_net {
        out.push_str(&format!("{indent}network {{\n"));
        for prefix in &network.outbound.nat64_prefixes {
            // Parsed policies already carry the canonical spelling;
            // canonicalize here too so a programmatically assembled
            // policy emits the same enforcement-visible form it means.
            let canonical = crate::policy::host::Nat64Prefix::parse(prefix)
                .map(|p| p.canonical())
                .unwrap_or_else(|_| prefix.clone());
            out.push_str(&format!(
                "{indent}    nat64 \"{}\"\n",
                escape_kdl(&canonical)
            ));
        }
        // Every declared rule with its proto/port qualifiers — ports
        // ride the `port=` attribute (the wildcard bare-port spelling
        // is the one exception; see `emit_network_rule`).
        let mut rules = network.outbound.egress_rules();
        crate::policy::sort_egress_rules(&mut rules);
        for r in &rules {
            out.push_str(&emit_network_rule(r, &format!("{indent}    "), false));
        }
        if network.outbound.deny_all_others {
            out.push_str(&format!("{indent}    deny host=\"*\"\n"));
        } else {
            out.push_str(&format!("{indent}    allow host=\"*\"\n"));
        }
        if network.inbound.allow_listen {
            out.push_str(&format!("{indent}    inbound allow=#true\n"));
        }
        if network.system_certificate_check {
            out.push_str(&format!(
                "{indent}    system-certificate-check allow=#true\n"
            ));
        }
        out.push_str(&format!("{indent}}}\n"));
    }
}

fn emit_startup_process(out: &mut String, process: Option<bool>, indent: &str) {
    if let Some(allowed) = process {
        out.push_str(&format!(
            "{indent}process {{\n{indent}    deny-all #{}\n{indent}}}\n",
            !allowed
        ));
    }
}

/// A server's `workers` and `runtime` declarations.
fn emit_server_isolation(out: &mut String, entry: &crate::policy::isolation::ServerIsolation) {
    if let Some(mode) = entry.mode {
        out.push_str(&format!("    workers \"{}\"", mode.as_str()));
        if let Some(control) = &entry.control {
            out.push_str(&format!(
                " control=\"{}\"",
                crate::termutil::escape_kdl_string(control)
            ));
        }
        out.push('\n');
    }
    let Some(runtime) = &entry.runtime else {
        return;
    };
    out.push_str("    runtime {\n");
    emit_startup_filesystem(out, &runtime.fs, false, runtime.fs_alone, "        ");
    let mut rules = runtime.outbound.egress_rules();
    if !rules.is_empty()
        || runtime.network_alone
        || runtime.open_egress.is_some()
        || runtime.inbound.is_some()
        || runtime.system_certificate_check.is_some()
    {
        crate::policy::sort_egress_rules(&mut rules);
        let replace = if runtime.network_alone {
            " replace=#true"
        } else {
            ""
        };
        out.push_str(&format!("        network{replace} {{\n"));
        for rule in &rules {
            out.push_str(&emit_network_rule(rule, "            ", false));
        }
        if let Some(open) = runtime.open_egress {
            let effect = if open { "allow" } else { "deny" };
            out.push_str(&format!("            {effect} host=\"*\"\n"));
        }
        if let Some(listen) = runtime.inbound {
            out.push_str(&format!("            inbound allow=#{listen}\n"));
        }
        if let Some(check) = runtime.system_certificate_check {
            out.push_str(&format!(
                "            system-certificate-check allow=#{check}\n"
            ));
        }
        out.push_str("        }\n");
    }
    emit_startup_process(out, runtime.process, "        ");
    out.push_str("    }\n");
}

/// Serialize the effective policy into a self-contained KDL string.
///
/// The resulting KDL has all inheritance (extends), includes, profiles,
/// and server-defaults already merged into concrete rules, suitable for
/// embedding into container images or environments without external files.
pub(crate) fn to_kdl(policy: &Policy) -> String {
    fn escape_kdl(s: &str) -> String {
        crate::termutil::escape_kdl_string(s)
    }

    fn sorted_kdl_properties(mut props: Vec<(&str, String)>) -> String {
        props.sort_by(|a, b| a.0.cmp(b.0));
        props
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    let mut out = String::new();
    out.push_str(&format!("policy version={}\n\n", policy.version));

    // Transport
    match policy.transport.type_ {
        TransportType::Stdio => {
            out.push_str("transport type=\"stdio\"\n\n");
        }
        TransportType::Http => {
            if let Some(ref addr) = policy.transport.listen_addr {
                out.push_str(&format!(
                    "transport type=\"http\" listen_addr=\"{}\"\n\n",
                    escape_kdl(addr)
                ));
            } else {
                out.push_str("transport type=\"http\"\n\n");
            }
        }
    }

    // Version 4 keeps the process-wide grants in `runtime`; before that
    // they are part of `defaults`.
    if policy.uses_isolation() {
        out.push_str("runtime {\n");
        emit_startup_filesystem(&mut out, &policy.fs, true, false, "    ");
        emit_startup_network(&mut out, &policy.network, "    ");
        emit_startup_process(&mut out, policy.runtime_process, "    ");
        out.push_str("}\n\n");
    }

    // Defaults
    out.push_str("defaults {\n");
    if !policy.uses_isolation() {
        emit_startup_filesystem(&mut out, &policy.fs, true, false, "    ");
    }

    if !policy.syscalls.allowed.is_empty() || !policy.syscalls.denied.is_empty() {
        out.push_str("    syscalls {\n");
        if !policy.syscalls.allowed.is_empty() {
            out.push_str("        allow");
            for sc in &policy.syscalls.allowed {
                out.push_str(&format!(" \"{}\"", escape_kdl(sc)));
            }
            out.push('\n');
        }
        // `deny` is a `policy version=3` declaration — only a v3
        // effective policy can carry it, and the emitted header keeps
        // that version, so the document re-parses.
        if !policy.syscalls.denied.is_empty() {
            out.push_str("        deny");
            for sc in &policy.syscalls.denied {
                out.push_str(&format!(" \"{}\"", escape_kdl(sc)));
            }
            out.push('\n');
        }
        out.push_str("    }\n");
    }

    if !policy.uses_isolation() {
        emit_startup_network(&mut out, &policy.network, "    ");
    }

    // `environment` is emitted only when declared; an empty block still
    // emits so the declaration (and any `inherit-parent` opt-in)
    // round-trips. Restriction is the default, so an undeclared
    // environment adds nothing.
    if policy.environment.declared {
        out.push_str("    environment {\n");
        if policy.environment.inherit_parent {
            out.push_str("        inherit-parent #true\n");
        }
        if !policy.environment.allowed.is_empty() {
            out.push_str("        allow");
            for name in &policy.environment.allowed {
                out.push_str(&format!(" \"{}\"", escape_kdl(name)));
            }
            out.push('\n');
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n\n");

    // Confused deputy
    if policy.confused_deputy_protection {
        out.push_str("confused_deputy_protection #true\n\n");
    } else {
        out.push_str("confused_deputy_protection #false\n\n");
    }

    if policy.trajectory || !policy.trajectory_rules.is_empty() {
        if policy.trajectory_rules.is_empty() {
            out.push_str(&format!(
                "trajectory #{}\n\n",
                if policy.trajectory { "true" } else { "false" }
            ));
        } else {
            out.push_str(&format!(
                "trajectory #{} {{\n",
                if policy.trajectory { "true" } else { "false" }
            ));
            for rule in &policy.trajectory_rules {
                let props = sorted_kdl_properties(vec![
                    ("deny-next", format!("\"{}\"", rule.deny_next.as_str())),
                    (
                        "side_effect",
                        format!("\"{}\"", rule.after_side_effect.as_str()),
                    ),
                ]);
                out.push_str(&format!("    after {props}\n"));
            }
            out.push_str("}\n\n");
        }
    }

    // Logging — the level is a free-form string in the parsed model, so
    // it takes the same escaping every other string property does: a
    // quote or newline in it must not reshape the exported document.
    out.push_str(&format!(
        "logging level=\"{}\" fail_closed=#{}\n\n",
        escape_kdl(&policy.logging.level),
        if policy.logging.fail_closed {
            "true"
        } else {
            "false"
        }
    ));

    if policy.sandbox.allow_degraded || !policy.sandbox.require_lifetime_boundary {
        out.push_str("sandbox");
        if policy.sandbox.allow_degraded {
            out.push_str(" allow_degraded=#true");
        }
        // `require_lifetime_boundary` defaults on; the emitted value is
        // the waiver (`#false`) — emitting `#true` would be the default
        // anyway, while dropping `#false` would silently re-arm the
        // requirement on re-parse.
        if !policy.sandbox.require_lifetime_boundary {
            out.push_str(" require_lifetime_boundary=#false");
        }
        out.push_str("\n\n");
    }

    // Tools grouped by server
    let mut server_tools: std::collections::BTreeMap<String, Vec<&ToolPolicy>> =
        std::collections::BTreeMap::new();
    for tool in &policy.tools {
        let server = tool.server.clone().unwrap_or_else(|| "default".into());
        server_tools.entry(server).or_default().push(tool);
    }

    // If no tools but there are hashes, make sure servers are written
    for h in &policy.hash_entries {
        server_tools.entry(h.server_name.clone()).or_default();
    }
    for th in &policy.tools_list_hashes {
        server_tools.entry(th.server_name.clone()).or_default();
    }
    // Servers carrying only `mcp` rules must still emit their block.
    for rules in &policy.mcp_rules {
        server_tools
            .entry(
                rules
                    .server_name
                    .clone()
                    .unwrap_or_else(|| "default".into()),
            )
            .or_default();
    }

    for entry in &policy.isolation {
        let server = entry.server.clone().unwrap_or_else(|| "default".into());
        server_tools.entry(server).or_default();
    }

    for (sname, tools) in server_tools {
        out.push_str(&format!("server \"{}\" {{\n", escape_kdl(&sname)));
        let isolation = policy
            .isolation
            .iter()
            .find(|e| e.server.as_deref().unwrap_or("default") == sname);
        if let Some(entry) = isolation {
            emit_server_isolation(&mut out, entry);
        }

        // Inheritance baselines for the per-tool emit decisions below: the
        // values a tool would re-derive if it declared no
        // filesystem/network block of its own.
        let server = match (isolation, tools.first()) {
            (Some(entry), _) => entry.server.as_deref(),
            (None, Some(tool)) => tool.server.as_deref(),
            (None, None) => None,
        };
        let (base_fs, base_net) = policy.tool_baseline(server);
        let inherited_fs = tool_fs_base(&base_fs, None);
        let mut inherited_net = tool_network_base(&base_net, None);
        inherited_net.allow_specified |= base_net.outbound.deny_all_others;

        // Hashes for this server
        for h in &policy.hash_entries {
            if h.server_name == sname {
                let mut line = format!(
                    "    {} \"{}\" target=\"{}\"",
                    h.hash_type.as_str(),
                    escape_kdl(&h.hash_value),
                    escape_kdl(&h.target)
                );
                if let Some(ref app) = h.approved {
                    line.push_str(&format!(" approved=\"{}\"", escape_kdl(app)));
                }
                line.push('\n');
                out.push_str(&line);
            }
        }
        for th in &policy.tools_list_hashes {
            if th.server_name == sname {
                let mut line = format!("    tools-list-hash \"{}\"", escape_kdl(&th.hash_value));
                if let Some(ref app) = th.approved {
                    line.push_str(&format!(" approved=\"{}\"", escape_kdl(app)));
                }
                line.push('\n');
                out.push_str(&line);
            }
        }

        for tool in tools {
            let mut tool_line = format!("    tool \"{}\"", escape_kdl(&tool.name));
            if !tool.allowed {
                tool_line.push_str(" deny=#true");
            }
            if let Some(ref se) = tool.side_effect {
                tool_line.push_str(&format!(" side_effect=\"{}\"", escape_kdl(se)));
            }
            if let Some(ref schema) = tool.args_schema {
                tool_line.push_str(&format!(" args_schema=\"{}\"", escape_kdl(schema)));
            }
            if tool.input_responses_specified || tool.input_responses != InputResponsesMode::Auto {
                tool_line.push_str(&format!(
                    " input_responses=\"{}\"",
                    tool.input_responses.as_str()
                ));
            }

            if let Some(ref worker) = tool.worker {
                tool_line.push_str(&format!(" worker=\"{}\"", escape_kdl(worker)));
            }

            // Per-tool syscalls are emitted only when the tool declared its
            // own block (syscalls_explicit). Values inherited from global
            // defaults are re-materialized on load and must not be written
            // back per-tool.
            let emit_syscalls = tool.syscalls_explicit
                && tool
                    .syscalls
                    .as_ref()
                    .is_some_and(|sc| !sc.allowed.is_empty() || !sc.denied.is_empty());
            // `filesystem`/`network` follow the same rule, plus one case: the
            // block is also written when the merged value differs from what
            // re-inheriting the defaults would produce (deny entries an
            // earlier layer accumulated on the tool), so no control node is
            // dropped. An explicitly declared empty block still emits — e.g.
            // `allow none=#true` is part of the contract; dropping it would
            // silently re-enable default inheritance on reload. But a value
            // equal to the inheritance baseline must not be written: it
            // re-materializes identically anyway, and writing it would flip
            // the tool to `*_explicit` on reload, which validation rejects
            // (side_effect="read_only" forbids a network sub-policy).
            let emit_fs = tool
                .fs
                .as_ref()
                .is_some_and(|fs| tool.fs_explicit || *fs != inherited_fs);
            let emit_net = tool
                .network
                .as_ref()
                .is_some_and(|net| tool.network_explicit || *net != inherited_net);
            let has_children = emit_fs
                || emit_syscalls
                || emit_net
                || tool.process_explicit
                || tool.deputy.is_some()
                || !tool.opaque_fields.is_empty();
            if has_children {
                tool_line.push_str(" {\n");
                if emit_fs && let Some(ref fs) = tool.fs {
                    // Under v3 `allow none=#true` parses only beside
                    // `replace=#true` (`check_none_needs_replace`) — the
                    // marker must ride the block or the export cannot
                    // be reloaded.
                    let fs_allow_none = fs.allow_specified
                        && fs.read_only_paths.is_empty()
                        && fs.read_write_paths.is_empty()
                        && !fs.scoped.iter().any(|s| s.is_allow());
                    if fs_allow_none && policy.version >= 3 {
                        tool_line.push_str("        filesystem replace=#true {\n");
                    } else {
                        tool_line.push_str("        filesystem {\n");
                    }
                    if let Some(required) = fs.require_path {
                        tool_line.push_str(&format!("            require-path #{required}\n"));
                    }
                    if fs_allow_none {
                        tool_line.push_str("            allow none=#true\n");
                    }
                    for p in &fs.read_only_paths {
                        tool_line.push_str(&format!(
                            "            allow \"{}\" mode=\"read\"\n",
                            escape_kdl(p)
                        ));
                    }
                    for p in &fs.read_write_paths {
                        tool_line.push_str(&format!(
                            "            allow \"{}\" mode=\"write\"\n",
                            escape_kdl(p)
                        ));
                    }
                    for p in &fs.denied_paths {
                        tool_line.push_str(&format!("            deny \"{}\"\n", escape_kdl(p)));
                    }
                    for rule in &fs.scoped {
                        let (effect, mode) = match rule.access {
                            PathAccess::Read => ("allow", " mode=\"read\""),
                            PathAccess::Write => ("allow", " mode=\"write\""),
                            PathAccess::Deny => ("deny", ""),
                        };
                        tool_line.push_str(&format!(
                            "            {effect} \"{}\"{mode} {}\n",
                            escape_kdl(&rule.path),
                            rule.scope.to_kdl()
                        ));
                    }
                    tool_line.push_str("        }\n");
                }
                if emit_syscalls && let Some(ref sc) = tool.syscalls {
                    tool_line.push_str("        syscalls {\n");
                    if !sc.allowed.is_empty() {
                        tool_line.push_str("            allow");
                        for s in &sc.allowed {
                            tool_line.push_str(&format!(" \"{}\"", escape_kdl(s)));
                        }
                        tool_line.push('\n');
                    }
                    if !sc.denied.is_empty() {
                        tool_line.push_str("            deny");
                        for s in &sc.denied {
                            tool_line.push_str(&format!(" \"{}\"", escape_kdl(s)));
                        }
                        tool_line.push('\n');
                    }
                    tool_line.push_str("        }\n");
                }
                if emit_net && let Some(ref net) = tool.network {
                    // Same v3 rule as `filesystem`: `allow none=#true`
                    // requires `replace=#true` on the block to reload.
                    let net_allow_none = net.allow_specified
                        && net.allowed_hosts.is_empty()
                        && net.allowed_cidrs.is_empty()
                        && !net.egress_rule_set().iter().any(|r| r.allow)
                        && !net.has_scoped_allow();
                    if net_allow_none && policy.version >= 3 {
                        tool_line.push_str("        network replace=#true {\n");
                    } else {
                        tool_line.push_str("        network {\n");
                    }
                    if net_allow_none {
                        tool_line.push_str("            allow none=#true\n");
                    }
                    let mut rules = net.egress_rule_set();
                    crate::policy::sort_egress_rules(&mut rules);
                    // In version 4 a bare `allow host="*"` opens every
                    // protocol here too, so wildcards spell theirs out.
                    let bare_wildcard = !policy.uses_isolation();
                    for r in &rules {
                        tool_line.push_str(&emit_network_rule(r, "            ", bare_wildcard));
                    }
                    for scoped in &net.scoped {
                        let line = emit_network_rule(&scoped.rule, "            ", false);
                        tool_line.push_str(&format!(
                            "{} {}\n",
                            line.trim_end(),
                            scoped.scope.to_kdl()
                        ));
                    }
                    if let Some(listen) = net.inbound {
                        tool_line.push_str(&format!("            inbound allow=#{listen}\n"));
                    }
                    if let Some(check) = net.system_certificate_check {
                        tool_line.push_str(&format!(
                            "            system-certificate-check allow=#{check}\n"
                        ));
                    }
                    tool_line.push_str("        }\n");
                }
                if tool.process_explicit {
                    tool_line.push_str("        process {\n");
                    if tool.process_exec_allowed {
                        tool_line.push_str("            deny-all #false\n");
                    } else {
                        tool_line.push_str("            deny-all #true\n");
                    }
                    tool_line.push_str("        }\n");
                }
                if let Some(ref dep) = tool.deputy {
                    if dep.rules.is_empty() {
                        tool_line
                            .push_str(&format!("        deputy role=\"{}\"\n", dep.role.as_str()));
                    } else {
                        tool_line.push_str(&format!(
                            "        deputy role=\"{}\" {{\n",
                            dep.role.as_str()
                        ));
                        for rule in &dep.rules {
                            match rule {
                                DeputyRule::Shape(shape) => {
                                    tool_line.push_str(&format!(
                                        "            shape \"{}\"\n",
                                        shape.as_str()
                                    ));
                                }
                                DeputyRule::Pointer(p) => {
                                    tool_line.push_str(&format!(
                                        "            extract \"{}\"{}\n",
                                        escape_kdl(&p.source),
                                        if p.split_lines {
                                            " split=\"lines\""
                                        } else {
                                            ""
                                        }
                                    ));
                                }
                            }
                        }
                        tool_line.push_str("        }\n");
                    }
                }
                if !tool.opaque_fields.is_empty() {
                    // One `opaque` node per declared field — the parse
                    // accepts several names on a node, but one per line
                    // keeps the exported diff readable.
                    tool_line.push_str("        arguments {\n");
                    for field in &tool.opaque_fields {
                        tool_line.push_str(&format!(
                            "            opaque \"{}\"\n",
                            escape_kdl(&field.source)
                        ));
                    }
                    tool_line.push_str("        }\n");
                }
                tool_line.push_str("    }\n");
            } else {
                tool_line.push('\n');
            }
            out.push_str(&tool_line);
        }

        // `mcp` passage rules, emitted in canonical atom form — one node
        // per (method, revision, direction) key with explicit protocol=
        // and direction= so the block re-parses to the same atoms.
        if let Some(server_rules) = policy
            .mcp_rules
            .iter()
            .find(|r| r.server_name.as_deref().unwrap_or("default") == sname)
        {
            let atoms = server_rules.resolved();
            if !atoms.is_empty() {
                out.push_str("    mcp {\n");
                for (key, rule) in atoms {
                    let effect = match rule.effect {
                        RuleEffect::Allow => "allow",
                        RuleEffect::Deny => "deny",
                    };
                    let mut line = format!(
                        "        {effect} \"{}\" direction=\"{}\" protocol=\"{}\"",
                        escape_kdl(key.method),
                        key.direction.as_str(),
                        key.version.as_str()
                    );
                    if rule.effect == RuleEffect::Allow
                        && (!rule.filters.is_empty() || !rule.uris.is_empty())
                    {
                        line.push_str(" {\n");
                        for f in &rule.filters {
                            line.push_str(&format!("            filter \"{}\"\n", f.as_str()));
                        }
                        for u in &rule.uris {
                            line.push_str(&format!("            uri \"{}\"\n", escape_kdl(u)));
                        }
                        line.push_str("        }");
                    }
                    line.push('\n');
                    out.push_str(&line);
                }
                out.push_str("    }\n");
            }
        }

        out.push_str("}\n\n");
    }
    out
}

/// True when `reparsed` carries the same enforcement contract as `source`.
///
/// Used to prove a `to_kdl` export round-trips. Serialization deliberately
/// does not reproduce declaration-site bookkeeping, so these are normalized
/// before comparison:
/// - `tool.server`: unnamed tools emit under `server "default"`;
/// - `*_explicit` / `input_responses_specified` flags record *which layer*
///   declared a rule — only the merged state is serialized;
/// - `Option<fs|network|syscalls>` collapses to `None` when it holds no
///   rules (an empty `Some` and `None` enforce identically);
/// - `*_policy.allow_specified` reduces to its effective bit — it only
///   changes semantics on an empty allow list.
///
/// Everything enforcement-visible (every path, host, hash, mode, and flag
/// with runtime meaning) must match exactly; a difference means a control
/// node was lost in serialization and the export must be rejected.
pub(crate) fn policies_equivalent_for_export(source: &Policy, reparsed: &Policy) -> bool {
    normalized_for_export(source) == normalized_for_export(reparsed)
}

fn normalized_for_export(policy: &Policy) -> Policy {
    fn fs_vacuous(fs: &super::FsToolPolicy) -> bool {
        fs.allowed_paths.is_empty()
            && fs.read_only_paths.is_empty()
            && fs.read_write_paths.is_empty()
            && fs.denied_paths.is_empty()
            && !fs.allow_specified
            && fs.require_path.is_none()
            && fs.scoped.is_empty()
    }
    fn normalize_net_lists(
        allowed: &mut Vec<String>,
        allowed_cidrs: &mut Vec<String>,
        denied_hosts: &mut Vec<String>,
        denied_cidrs: &mut Vec<String>,
        provenance: Option<(&mut Vec<String>, &mut Vec<String>)>,
        rules: &mut [crate::policy::EgressRule],
    ) {
        // A bare-port spelling in `allowed` serializes as the
        // bare-port node (`allow host="443"`) — a rule, not a host
        // entry — so drop it from the host list before comparing.
        allowed.retain(|h| crate::policy::host::bare_port_spelling(h).is_none());
        for list in [allowed, allowed_cidrs, denied_hosts, denied_cidrs] {
            list.sort();
            list.dedup();
        }
        if let Some((pq, cq)) = provenance {
            // `*_port_qualified` lists are declaration-site spellings —
            // the structured rules already carry each concrete port,
            // and emit writes `port=` attributes that re-parse with no
            // provenance at all. Comparing the spellings would flag a
            // faithful `host:443` → `host + port=443` round-trip as a
            // difference, so they are cleared here and the rule set is
            // what carries the port comparison.
            pq.clear();
            cq.clear();
        }
        crate::policy::sort_egress_rules(rules);
    }

    let mut p = policy.clone();
    // The load path attaches provenance while a direct parse carries
    // none — it is metadata about *how* the policy was composed, never
    // part of the effective policy being compared.
    p.provenance = None;
    p.grant_bindings = None;
    {
        let out = &mut p.network.outbound;
        out.nat64_prefixes = out
            .nat64_prefixes
            .iter()
            .map(|prefix| {
                crate::policy::host::Nat64Prefix::parse(prefix)
                    .map(|p| p.canonical())
                    .unwrap_or_else(|_| prefix.clone())
            })
            .collect();
        out.nat64_prefixes.sort();
        out.nat64_prefixes.dedup();
        let mut rules = out.egress_rules();
        crate::policy::sort_egress_rules(&mut rules);
        out.egress_rules = rules;
        normalize_net_lists(
            &mut out.allowed,
            &mut out.allowed_cidrs,
            &mut out.denied_hosts,
            &mut out.denied_cidrs,
            Some((
                &mut out.allowed_port_qualified,
                &mut out.allowed_cidrs_port_qualified,
            )),
            &mut out.egress_rules,
        );
    }
    for entry in &mut p.isolation {
        if entry.server.as_deref() == Some("default") {
            entry.server = None;
        }
        if let Some(runtime) = &mut entry.runtime {
            // Spent once the policy is composed; `*_alone` carries on.
            runtime.fs_replace = false;
            runtime.network_replace = false;
            // A deny may have taken the last allow; the text cannot tell.
            let fs = &mut runtime.fs;
            fs.allow_specified =
                !(fs.read_only.is_empty() && fs.read_write.is_empty() && fs.executable.is_empty());
            let out = &mut runtime.outbound;
            out.egress_rules = out.egress_rules();
            normalize_net_lists(
                &mut out.allowed,
                &mut out.allowed_cidrs,
                &mut out.denied_hosts,
                &mut out.denied_cidrs,
                Some((
                    &mut out.allowed_port_qualified,
                    &mut out.allowed_cidrs_port_qualified,
                )),
                &mut out.egress_rules,
            );
        }
    }
    p.isolation.sort_by(|a, b| a.server.cmp(&b.server));
    for tool in &mut p.tools {
        if let Some(fs) = &mut tool.fs {
            fs.scoped.sort();
        }
        if let Some(net) = &mut tool.network {
            net.scoped.sort_by_key(|s| s.describe());
        }
        if tool.server.as_deref() == Some("default") {
            tool.server = None;
        }
        tool.input_responses_specified = false;
        tool.fs_explicit = false;
        tool.network_explicit = false;
        tool.syscalls_explicit = false;
        tool.environment_explicit = false;
        tool.process_explicit = false;
        // `*_replace` records the v3 declaration-site merge mode — the
        // serialized effective policy has no layers left to replace, so
        // the flags do not round-trip and are normalized out.
        tool.fs_replace = false;
        tool.network_replace = false;
        tool.syscalls_replace = false;
        if let Some(ref mut fs) = tool.fs {
            // `to_kdl` emits read allows before write allows, so the
            // source's mixed-mode declaration order survives only per
            // mode list — rebuild `allowed_paths` in emitted order before
            // comparing.
            fs.allowed_paths = fs
                .read_only_paths
                .iter()
                .chain(fs.read_write_paths.iter())
                .cloned()
                .collect();
            fs.allow_specified |= !fs.allowed_paths.is_empty();
            if fs_vacuous(fs) {
                tool.fs = None;
            }
        }
        if let Some(ref mut net) = tool.network {
            let mut rules = net.egress_rule_set();
            crate::policy::sort_egress_rules(&mut rules);
            net.egress_rules = rules;
            net.allow_specified |= !net.allowed_hosts.is_empty() || !net.allowed_cidrs.is_empty();
            normalize_net_lists(
                &mut net.allowed_hosts,
                &mut net.allowed_cidrs,
                &mut net.denied_hosts,
                &mut net.denied_cidrs,
                None,
                &mut net.egress_rules,
            );
            if net.allowed_hosts.is_empty()
                && net.allowed_cidrs.is_empty()
                && net.denied_hosts.is_empty()
                && net.denied_cidrs.is_empty()
                && net.egress_rules.is_empty()
                && !net.allow_specified
                && net.scoped.is_empty()
                && net.inbound.is_none()
                && net.system_certificate_check.is_none()
            {
                tool.network = None;
            }
        }
        if tool
            .syscalls
            .as_ref()
            .is_some_and(|sc| sc.allowed.is_empty() && sc.denied.is_empty())
        {
            tool.syscalls = None;
        }
        // The declaration order of `opaque` fields carries no semantic
        // weight — the field set is the contract.
        tool.opaque_fields
            .sort_by(|a, b| a.segments().cmp(b.segments()));
    }
    // `to_kdl` groups tools and hash entries by server, so declaration
    // order is not preserved; compare them as sets.
    p.tools.sort_by(|a, b| {
        (a.server.as_deref().unwrap_or(""), a.name.as_str())
            .cmp(&(b.server.as_deref().unwrap_or(""), b.name.as_str()))
    });
    p.hash_entries.sort_by(|a, b| {
        (
            a.server_name.as_str(),
            a.hash_type.as_str(),
            a.target.as_str(),
            a.hash_value.as_str(),
            a.approved.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.server_name.as_str(),
                b.hash_type.as_str(),
                b.target.as_str(),
                b.hash_value.as_str(),
                b.approved.as_deref().unwrap_or(""),
            ))
    });
    p.tools_list_hashes.sort_by(|a, b| {
        (
            a.server_name.as_str(),
            a.hash_value.as_str(),
            a.approved.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.server_name.as_str(),
                b.hash_value.as_str(),
                b.approved.as_deref().unwrap_or(""),
            ))
    });
    // `mcp` rules serialize in canonical atom form — one `allow`/`deny`
    // per (method, revision, direction) — so source rules are normalised
    // to the same shape before comparing. Declaration order, multi-slot
    // rules, and atom overlaps all collapse here.
    for rules in &mut p.mcp_rules {
        if rules.server_name.as_deref() == Some("default") {
            rules.server_name = None;
        }
        rules.set_rules(canonical_mcp_rules(rules.rules()));
    }
    p.mcp_rules
        .sort_by(|a, b| a.server_name.cmp(&b.server_name));
    p
}

/// Rebuild a rule list in canonical atom form — one [`McpRule`] per
/// resolved rule key, explicit `versions`/`direction`, sorted for a
/// deterministic comparison.
fn canonical_mcp_rules(rules: &[McpRule]) -> Vec<McpRule> {
    let mut out: Vec<McpRule> = super::mcp::resolve_atoms(rules)
        .into_iter()
        .map(|(key, resolved)| McpRule {
            effect: resolved.effect,
            method: key.method.to_string(),
            versions: vec![key.version],
            direction: Some(key.direction),
            uris: resolved.uris,
            filters: resolved.filters,
        })
        .collect();
    out.sort_by(|a, b| {
        (
            a.method.as_str(),
            a.versions[0],
            a.direction,
            matches!(a.effect, RuleEffect::Deny),
        )
            .cmp(&(
                b.method.as_str(),
                b.versions[0],
                b.direction,
                matches!(b.effect, RuleEffect::Deny),
            ))
    });
    out
}

#[cfg(test)]
mod to_kdl_tests {
    use super::*;
    use crate::policy::{SideEffect, TrajectoryRule, default_policy};

    #[test]
    fn inbound_listen_emits_network_block() {
        let mut policy = default_policy();
        policy.network.inbound.allow_listen = true;
        let kdl = policy.to_kdl();
        assert!(kdl.contains("inbound allow=#true"), "got:\n{kdl}");
    }

    #[test]
    fn omitted_trajectory_is_not_emitted() {
        let policy = default_policy();
        let kdl = policy.to_kdl();
        assert!(!kdl.contains("trajectory"), "got:\n{kdl}");
    }

    #[test]
    fn enabled_trajectory_emits_after_children() {
        let mut policy = default_policy();
        policy.trajectory = true;
        policy.trajectory_rules.push(TrajectoryRule {
            after_side_effect: SideEffect::ReadOnly,
            deny_next: SideEffect::Network,
        });
        let kdl = policy.to_kdl();
        assert!(kdl.contains("trajectory #true"), "got:\n{kdl}");
        assert!(
            kdl.contains("after deny-next=\"network\" side_effect=\"read_only\""),
            "got:\n{kdl}"
        );
    }

    #[test]
    fn process_deny_all_emits_positional_child_and_round_trips() {
        let mut policy = default_policy();
        let mut denied = ToolPolicy::named("denied_exec", true);
        denied.process_explicit = true;
        denied.process_exec_allowed = false;
        let mut allowed = ToolPolicy::named("allowed_exec", true);
        allowed.process_explicit = true;
        allowed.process_exec_allowed = true;
        policy.tools.push(denied);
        policy.tools.push(allowed);

        let kdl = policy.to_kdl();
        assert!(kdl.contains("deny-all #true"), "got:\n{kdl}");
        assert!(kdl.contains("deny-all #false"), "got:\n{kdl}");
        assert!(
            !kdl.contains("deny-all=#true") && !kdl.contains("deny-all=#false"),
            "assignment syntax must not be used, got:\n{kdl}"
        );

        let parsed = crate::policy::kdl_loader::parse_kdl_policy(&kdl).expect("to_kdl round-trip");
        let denied = parsed
            .tools
            .iter()
            .find(|t| t.name == "denied_exec")
            .expect("denied_exec");
        assert!(denied.process_explicit);
        assert!(!denied.process_exec_allowed);
        let allowed = parsed
            .tools
            .iter()
            .find(|t| t.name == "allowed_exec")
            .expect("allowed_exec");
        assert!(allowed.process_explicit);
        assert!(allowed.process_exec_allowed);
    }

    #[test]
    fn opaque_fields_emit_and_round_trip() {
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
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let emitted = policy.to_kdl();
        assert!(emitted.contains("arguments {"), "got:\n{emitted}");
        assert!(emitted.contains("opaque \"name\""), "got:\n{emitted}");
        assert!(
            emitted.contains("opaque \"/params/arguments/entities/name\""),
            "got:\n{emitted}"
        );
        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(
            policies_equivalent_for_export(&policy, &reparsed),
            "opaque declarations must survive the export round-trip"
        );
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
    }

    #[test]
    fn inherited_syscalls_are_not_emitted_and_output_validates() {
        let kdl = r#"
            policy version=1
            defaults {
                syscalls {
                    allow "read" "write"
                }
            }
            server "svc" {
                tool "read_file"
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let tool = &policy.tools[0];
        // The tool inherits global syscall defaults without declaring its own.
        assert!(tool.syscalls.is_some());
        assert!(!tool.syscalls_explicit);

        let emitted = policy.to_kdl();
        // Only the defaults-level syscalls block may appear; a per-tool
        // syscalls block would fail validation on reload.
        assert_eq!(emitted.matches("syscalls").count(), 1, "got:\n{emitted}");

        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(!reparsed.tools[0].syscalls_explicit);
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
    }

    #[test]
    fn inherited_network_is_not_emitted_and_output_validates() {
        // A tool under the default deny-all network inherits
        // `allow_specified` on load (deny_all_others folds in). Emitting it
        // back as a per-tool `network` block would mark the tool
        // `network_explicit` on reload — which side_effect="read_only"
        // rejects — so the inherited value must stay implicit.
        let kdl = r#"
            policy version=1
            defaults {
                network {
                    deny host="*"
                }
            }
            server "svc" {
                tool "read_file" side_effect="read_only"
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let tool = &policy.tools[0];
        assert!(tool.network.is_some());
        assert!(!tool.network_explicit);

        let emitted = policy.to_kdl();
        // `deny host="*"` is the parse-time default too, so no network
        // block is needed at all — the tool must not gain one.
        assert!(!emitted.contains("network"), "got:\n{emitted}");

        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(!reparsed.tools[0].network_explicit);
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
    }

    #[test]
    fn explicit_tool_network_block_is_emitted_and_round_trips() {
        let kdl = r#"
            policy version=1
            server "svc" {
                tool "fetch_url" side_effect="network" {
                    network {
                        allow host="api.example.com"
                    }
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        assert!(policy.tools[0].network_explicit);

        let emitted = policy.to_kdl();
        // The only network block is the tool's own (defaults stay at the
        // implicit deny-all, which needs no node).
        assert_eq!(emitted.matches("network {").count(), 1, "got:\n{emitted}");

        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(reparsed.tools[0].network_explicit);
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
    }

    #[test]
    fn v3_allow_none_emits_replace_marker_and_round_trips() {
        // Under v3 `allow none=#true` parses only beside
        // `replace=#true` (`check_none_needs_replace`) — the marker
        // must ride the emitted block or the export cannot be
        // reloaded.
        let kdl = r#"
            policy version=3
            server "svc" {
                tool "locked_down" {
                    filesystem replace=#true {
                        allow none=#true
                    }
                    network replace=#true {
                        allow none=#true
                    }
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let emitted = policy.to_kdl();
        assert!(
            emitted.contains("filesystem replace=#true {"),
            "v3 fs none emission must carry the replace marker: {emitted}"
        );
        assert!(
            emitted.contains("network replace=#true {"),
            "v3 network none emission must carry the replace marker: {emitted}"
        );
        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
    }

    #[test]
    fn v2_allow_none_emits_no_replace_marker() {
        // `replace` is a v3-only property — a v2 export must keep the
        // bare `none` spelling it parsed.
        let kdl = r#"
            policy version=2
            server "svc" {
                tool "locked_down" {
                    filesystem {
                        allow none=#true
                    }
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let emitted = policy.to_kdl();
        assert!(emitted.contains("allow none=#true"), "got: {emitted}");
        assert!(
            !emitted.contains("replace=#true"),
            "v2 output must not emit a v3 marker: {emitted}"
        );
        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
    }

    #[test]
    fn inherited_filesystem_is_not_emitted_per_tool() {
        let kdl = r#"
            policy version=1
            defaults {
                filesystem {
                    allow "/usr/lib/**" mode="read"
                }
            }
            server "svc" {
                tool "read_file" side_effect="read_only"
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        assert!(!policy.tools[0].fs_explicit);

        let emitted = policy.to_kdl();
        // Only the defaults-level filesystem block may appear; a per-tool
        // copy would re-parse identically but adds noise.
        assert_eq!(
            emitted.matches("filesystem {").count(),
            1,
            "got:\n{emitted}"
        );

        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
    }

    #[test]
    fn mixed_mode_fs_declaration_order_round_trips() {
        // Declared write-first: `to_kdl` groups read allows before write
        // allows, so the reparsed `allowed_paths` order cannot match the
        // source's declaration order — only the canonicalized order.
        let kdl = r#"
            policy version=1
            server "svc" {
                tool "edit_file" {
                    filesystem {
                        allow "/data/write" mode="write"
                        allow "/data/read" mode="read"
                    }
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let emitted = policy.to_kdl();
        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        // Sanity: the reparsed list really is in emitted (read-first) order.
        assert_eq!(
            reparsed.tools[0].fs.as_ref().unwrap().allowed_paths,
            vec!["/data/read", "/data/write"]
        );
        crate::policy::validator::validate_policy(&reparsed).expect("to_kdl output validates");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
        policy
            .to_kdl_verified(&crate::execution::ExecutionTarget::native())
            .expect("mixed-mode grant order must not fail verified export");
    }

    #[test]
    fn mcp_block_emits_canonical_atoms_and_round_trips() {
        use crate::policy::mcp::{RuleEffect, RuleKind};
        use crate::protocol::{MessageDirection, SupportedProtocolVersion};

        let kdl = r#"
            policy version=2
            server "s1" {
                tool "t"
                mcp {
                    allow "resources/read" {
                        uri "file:///docs/a.txt"
                    }
                    allow "subscriptions/listen" {
                        filter "toolsListChanged"
                        filter "resourceSubscriptions"
                        uri "file:///sub/**"
                    }
                    deny "sampling/createMessage"
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let emitted = policy.to_kdl();
        assert!(emitted.contains("policy version=2"), "got:\n{emitted}");
        assert!(emitted.contains("mcp {"), "got:\n{emitted}");
        // Atoms serialize fully qualified — direction= and protocol= on
        // every rule node.
        assert!(
            emitted.contains(
                "deny \"sampling/createMessage\" direction=\"s2c\" protocol=\"2025-11-25\""
            ),
            "got:\n{emitted}"
        );
        assert!(
            emitted.contains(
                "deny \"sampling/createMessage\" direction=\"s2c\" protocol=\"2026-07-28\""
            ),
            "got:\n{emitted}"
        );

        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        assert!(policies_equivalent_for_export(&policy, &reparsed));

        // The additional-request atom survives the round trip: the emitted
        // deny re-expands over exactly the same slots.
        let atoms = reparsed.mcp_rules[0].resolved();
        let key = crate::policy::mcp::RuleKey {
            version: SupportedProtocolVersion::Mcp2026July28,
            direction: MessageDirection::ServerToClient,
            kind: RuleKind::AdditionalRequest,
            method: "sampling/createMessage",
        };
        assert_eq!(atoms.get(&key).unwrap().effect, RuleEffect::Deny);
    }

    #[test]
    fn unix_optin_is_not_inherited_into_tool_network_blocks() {
        // D-2 regression: `unix=` is a process-wide opt-in the tool
        // grammar cannot spell. A tool that declares its own `network`
        // block merges the defaults' rules — the Unix rule must not be
        // inherited, or the emit writes a node the parser rejects and
        // verified export fails.
        let kdl = r#"
            policy version=2
            defaults {
                network {
                    allow unix="/run/docker.sock"
                    deny host="*"
                }
            }
            server "svc" {
                tool "fetch_url" side_effect="network" {
                    network {
                        allow host="api.example.com"
                    }
                }
            }
        "#;
        let policy = crate::policy::kdl_loader::parse_kdl_policy(kdl).unwrap();
        let tool = &policy.tools[0];
        assert!(tool.network_explicit);
        assert!(
            !tool
                .network
                .as_ref()
                .unwrap()
                .egress_rules
                .iter()
                .any(|r| matches!(r.dest, crate::policy::EgressDest::Unix(_))),
            "the tool network must not carry the process-wide unix opt-in"
        );

        let emitted = policy.to_kdl();
        assert_eq!(
            emitted.matches("unix=").count(),
            1,
            "the only unix= node is the defaults-level one:\n{emitted}"
        );
        let reparsed =
            crate::policy::kdl_loader::parse_kdl_policy(&emitted).expect("to_kdl re-parse");
        // `unix=` is a Linux-only opt-in, so the round-trip validates
        // against a Linux workload target rather than the host's —
        // validation is target-relative, and the check runs on every
        // build host.
        let linux_target = crate::execution::ExecutionTarget {
            workload_os: crate::execution::TargetOs::Linux,
            ..crate::execution::ExecutionTarget::native()
        };
        crate::policy::validator::validate_policy_for_target(&reparsed, &linux_target)
            .expect("to_kdl output validates for a Linux workload target");
        assert!(policies_equivalent_for_export(&policy, &reparsed));
        policy
            .to_kdl_verified(&linux_target)
            .expect("unix= + per-tool network must not fail verified export");
    }
}
