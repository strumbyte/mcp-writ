use kdl::KdlDocument;

use super::unique_child;
use crate::error::PolicyError;
use crate::policy::isolation::{
    ArgumentScope, ISOLATION_VERSION, PathAccess, ScopedEgress, ScopedPath,
};
use crate::policy::opaque::{MAX_OPAQUE_FIELDS, OpaqueField};
use crate::policy::{
    FsPolicy, FsToolPolicy, NetworkPolicy, OutboundPolicy, SyscallPolicy, ToolNetworkPolicy,
    ToolSyscallPolicy,
};

/// The `argument` property of a version 4 tool rule: a string names one
/// call argument, `#false` (allow only) keeps the rule for the process.
fn parse_argument_scope(
    node: &kdl::KdlNode,
    is_allow: bool,
    version: u32,
) -> Result<Option<ArgumentScope>, PolicyError> {
    if version < ISOLATION_VERSION {
        return Ok(None);
    }
    let Some(value) = node.get("argument") else {
        return Ok(None);
    };
    match (value.as_string(), value.as_bool()) {
        (Some(name), _) if !name.is_empty() => Ok(Some(ArgumentScope::Named(name.to_string()))),
        (_, Some(false)) if is_allow => Ok(Some(ArgumentScope::ProcessOnly)),
        (_, Some(false)) => Err(PolicyError::KdlParse(
            "'argument=#false' is only valid on 'allow'; a 'deny' without 'argument' already \
             applies to the process and to every argument"
                .into(),
        )),
        _ => Err(PolicyError::KdlParse(format!(
            "'argument' on '{}' must be a non-empty argument name{}",
            node.name().value(),
            if is_allow { " or #false" } else { "" }
        ))),
    }
}

/// `inbound allow=#bool`, the only spelling of a listener grant.
fn parse_inbound_node(node: &kdl::KdlNode, version: u32) -> Result<bool, PolicyError> {
    if version >= ISOLATION_VERSION {
        refuse_extras(node, &["allow"], 0, "'inbound'")?;
    }
    allow_flag(node)
}

/// The name of the node for [`crate::policy::NetworkPolicy::system_certificate_check`].
pub(crate) const CERTIFICATE_CHECK: &str = "system-certificate-check";

fn parse_certificate_check_node(node: &kdl::KdlNode, seen: &mut bool) -> Result<bool, PolicyError> {
    if std::mem::replace(seen, true) {
        return Err(PolicyError::KdlParse(format!(
            "duplicate '{CERTIFICATE_CHECK}' in network block"
        )));
    }
    refuse_extras(node, &["allow"], 0, &format!("'{CERTIFICATE_CHECK}'"))?;
    allow_flag(node)
}

/// The `allow=` of a node in a network block that is no more than a switch.
fn allow_flag(node: &kdl::KdlNode) -> Result<bool, PolicyError> {
    node.get("allow").and_then(|v| v.as_bool()).ok_or_else(|| {
        PolicyError::KdlParse(format!(
            "'{}' node in network must have allow=#true or allow=#false",
            node.name().value()
        ))
    })
}

/// Version 4: a property, argument or child that would be ignored reads
/// like a limit that is not there. `args` arguments are accepted.
fn refuse_extras(
    node: &kdl::KdlNode,
    props: &[&str],
    args: usize,
    context: &str,
) -> Result<(), PolicyError> {
    let unexpected = |what: String| {
        Err(PolicyError::KdlParse(format!(
            "unexpected {what} on {context}"
        )))
    };
    for entry in node.entries() {
        if let Some(name) = entry.name()
            && !props.contains(&name.value())
        {
            return unexpected(format!("property '{}'", name.value()));
        }
    }
    let given = node.entries().iter().filter(|e| e.name().is_none()).count();
    if given > args {
        return unexpected("argument".into());
    }
    if node.children().is_some() {
        return unexpected("children".into());
    }
    Ok(())
}

/// The version 4 form of a `process` block, checked before it is read.
fn check_process_node(node: &kdl::KdlNode) -> Result<(), PolicyError> {
    let mut entries = node.clone();
    entries.clear_children();
    refuse_extras(&entries, &["deny-all"], 0, "'process'")?;
    for child in node.children().into_iter().flat_map(|c| c.nodes()) {
        match child.name().value() {
            "allow" => refuse_extras(child, &[], 0, "'allow' in 'process'; write a bare 'allow'")?,
            "deny-all" => refuse_extras(child, &[], 1, "'deny-all' in 'process'")?,
            name => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in 'process'; expected 'allow' or 'deny-all'"
                )));
            }
        }
    }
    Ok(())
}

/// `process deny-all=#true` means no exec grant. `#false` or `allow` grants exec.
pub(crate) fn parse_process_exec_allowed(
    node: &kdl::KdlNode,
    version: u32,
) -> Result<bool, PolicyError> {
    if version >= ISOLATION_VERSION {
        check_process_node(node)?;
    }
    let deny_all_prop = node.get("deny-all");
    let mut allow_child = false;
    let mut deny_all_child = None;
    if let Some(children) = node.children() {
        allow_child = children.get("allow").is_some();
        deny_all_child = unique_child(children, "deny-all", "'process'")?;
    }
    if deny_all_prop.is_some() && (allow_child || deny_all_child.is_some()) {
        return Err(PolicyError::KdlParse(
            "'process' cannot combine a 'deny-all' property with 'allow' or 'deny-all' child nodes"
                .into(),
        ));
    }
    if allow_child && deny_all_child.is_some() {
        return Err(PolicyError::KdlParse(
            "'process' cannot combine 'allow' and 'deny-all' child nodes".into(),
        ));
    }
    if let Some(val) = deny_all_prop {
        let deny_all = val
            .as_bool()
            .ok_or_else(|| PolicyError::KdlParse("'process.deny-all' must be a boolean".into()))?;
        return Ok(!deny_all);
    }
    if allow_child {
        return Ok(true);
    }
    if let Some(deny_all_node) = deny_all_child {
        let deny_all = deny_all_node
            .get(0)
            .and_then(|v| v.as_bool())
            .ok_or_else(|| PolicyError::KdlParse("'process.deny-all' must be a boolean".into()))?;
        return Ok(!deny_all);
    }
    Ok(false)
}

/// Parse filesystem allow/deny nodes into FsPolicy (for defaults).
pub(crate) fn parse_fs_allows(doc: &KdlDocument) -> Result<FsPolicy, PolicyError> {
    let mut read_only = Vec::new();
    let mut read_write = Vec::new();
    let mut executable = Vec::new();
    let mut denied_paths = Vec::new();
    let mut secret_overlay = true;
    let mut secret_overlay_seen = false;

    for node in doc.nodes() {
        let name = node.name().to_string();
        match name.as_str() {
            "secret-overlay" => {
                if secret_overlay_seen {
                    return Err(PolicyError::KdlParse(
                        "duplicate 'secret-overlay' in filesystem".into(),
                    ));
                }
                let val = node.get(0).ok_or_else(|| {
                    PolicyError::KdlParse("'secret-overlay' must be a boolean (e.g. #true)".into())
                })?;
                secret_overlay = val.as_bool().ok_or_else(|| {
                    PolicyError::KdlParse("'secret-overlay' must be a boolean (e.g. #true)".into())
                })?;
                secret_overlay_seen = true;
            }
            "allow" => {
                let entry0 = node.get(0).ok_or_else(|| {
                    PolicyError::KdlParse(
                        "missing path argument on 'allow' node in filesystem".into(),
                    )
                })?;
                let path = entry0.as_string().ok_or_else(|| {
                    PolicyError::KdlParse(format!(
                        "path argument on 'allow' node in filesystem must be a string, got {:?}",
                        entry0
                    ))
                })?;
                if node.entries().iter().filter(|e| e.name().is_none()).count() > 1 {
                    return Err(PolicyError::KdlParse(
                        "unexpected extra arguments on 'allow' node in filesystem".into(),
                    ));
                }
                for entry in node.entries() {
                    if let Some(prop_name) = entry.name()
                        && prop_name.value() != "mode"
                    {
                        return Err(PolicyError::KdlParse(format!(
                            "unknown property '{}' on 'allow' node in filesystem",
                            prop_name.value()
                        )));
                    }
                }
                let mode = if let Some(m_val) = node.get("mode") {
                    let m_str = m_val.as_string().ok_or_else(|| {
                        PolicyError::KdlParse(
                            "'mode' property on 'allow' node in filesystem must be a string".into(),
                        )
                    })?;
                    match m_str {
                        "read" | "write" | "exec" => m_str,
                        _ => {
                            return Err(PolicyError::KdlParse(format!(
                                "invalid mode '{m_str}' on 'allow' node in filesystem; must be 'read', 'write', or 'exec'"
                            )));
                        }
                    }
                } else {
                    "read"
                };

                match mode {
                    "write" => read_write.push(path.to_string()),
                    "exec" => executable.push(path.to_string()),
                    _ => read_only.push(path.to_string()),
                }
            }
            "deny" => {
                let entry0 = node.get(0).ok_or_else(|| {
                    PolicyError::KdlParse(
                        "missing path argument on 'deny' node in filesystem".into(),
                    )
                })?;
                let path = entry0.as_string().ok_or_else(|| {
                    PolicyError::KdlParse(format!(
                        "path argument on 'deny' node in filesystem must be a string, got {:?}",
                        entry0
                    ))
                })?;
                if node.entries().iter().filter(|e| e.name().is_none()).count() > 1 {
                    return Err(PolicyError::KdlParse(
                        "unexpected extra arguments on 'deny' node in filesystem".into(),
                    ));
                }
                for entry in node.entries() {
                    if let Some(prop_name) = entry.name() {
                        return Err(PolicyError::KdlParse(format!(
                            "unexpected property '{}' on 'deny' node in filesystem",
                            prop_name.value()
                        )));
                    }
                }
                denied_paths.push(path.to_string());
            }
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in filesystem block; expected 'allow', 'deny', or 'secret-overlay'"
                )));
            }
        }
    }

    let allow_specified = !read_only.is_empty() || !read_write.is_empty() || !executable.is_empty();
    Ok(FsPolicy {
        read_only,
        read_write,
        executable,
        denied_paths,
        allow_specified,
        secret_overlay,
    })
}

/// Parse filesystem allow/deny nodes into FsToolPolicy (for tools).
///
/// `version` gates the `argument` property: a scoped rule goes to
/// `scoped` instead of the plain lists.
pub(crate) fn parse_tool_fs(doc: &KdlDocument, version: u32) -> Result<FsToolPolicy, PolicyError> {
    let mut scoped = Vec::new();
    let mut allowed_paths = Vec::new();
    let mut read_only_paths = Vec::new();
    let mut read_write_paths = Vec::new();
    let mut denied_paths = Vec::new();
    let mut allow_specified = false;
    let mut require_path = None;

    for node in doc.nodes() {
        let name = node.name().to_string();
        match name.as_str() {
            "require-path" => {
                if require_path.is_some()
                    || node.entries().len() != 1
                    || node.entries()[0].name().is_some()
                    || node.children().is_some()
                {
                    return Err(PolicyError::KdlParse(
                        "require-path must appear once with exactly one boolean argument".into(),
                    ));
                }
                require_path = Some(node.get(0).and_then(|v| v.as_bool()).ok_or_else(|| {
                    PolicyError::KdlParse("require-path must be a boolean (#true or #false)".into())
                })?);
            }
            "allow" => {
                allow_specified = true;
                if node.get("none").and_then(|v| v.as_bool()) == Some(true) {
                    // `none` is the whole declaration — a path, a
                    // `mode`, or a children block beside it would be
                    // silently dropped, so refuse anything but the
                    // marker itself.
                    if node.children().is_some() {
                        return Err(PolicyError::KdlParse(
                            "'allow none=#true' node in filesystem takes no children".into(),
                        ));
                    }
                    for entry in node.entries() {
                        match entry.name() {
                            Some(prop) if prop.value() == "none" => {}
                            Some(prop) => {
                                return Err(PolicyError::KdlParse(format!(
                                    "unexpected property '{}' on 'allow none=#true' node in filesystem",
                                    prop.value()
                                )));
                            }
                            None => {
                                return Err(PolicyError::KdlParse(
                                    "unexpected positional argument on 'allow none=#true' node in filesystem"
                                        .into(),
                                ));
                            }
                        }
                    }
                    continue;
                }
                let entry0 = node.get(0).ok_or_else(|| {
                    PolicyError::KdlParse(
                        "missing path argument on 'allow' node in filesystem".into(),
                    )
                })?;
                let path = entry0.as_string().ok_or_else(|| {
                    PolicyError::KdlParse(format!(
                        "path argument on 'allow' node in filesystem must be a string, got {:?}",
                        entry0
                    ))
                })?;
                if node.entries().iter().filter(|e| e.name().is_none()).count() > 1 {
                    return Err(PolicyError::KdlParse(
                        "unexpected extra arguments on 'allow' node in filesystem".into(),
                    ));
                }
                for entry in node.entries() {
                    if let Some(prop_name) = entry.name()
                        && prop_name.value() != "mode"
                        && !(prop_name.value() == "argument" && version >= ISOLATION_VERSION)
                    {
                        return Err(PolicyError::KdlParse(format!(
                            "unknown property '{}' on 'allow' node in filesystem",
                            prop_name.value()
                        )));
                    }
                }
                let mode = if let Some(m_val) = node.get("mode") {
                    let m_str = m_val.as_string().ok_or_else(|| {
                        PolicyError::KdlParse(
                            "'mode' property on 'allow' node in filesystem must be a string".into(),
                        )
                    })?;
                    match m_str {
                        "read" | "write" => m_str,
                        _ => {
                            return Err(PolicyError::KdlParse(format!(
                                "invalid mode '{m_str}' on 'allow' node in filesystem; must be 'read' or 'write'"
                            )));
                        }
                    }
                } else {
                    "read"
                };

                if let Some(scope) = parse_argument_scope(node, true, version)? {
                    scoped.push(ScopedPath {
                        path: path.to_string(),
                        access: if mode == "write" {
                            PathAccess::Write
                        } else {
                            PathAccess::Read
                        },
                        scope,
                    });
                    continue;
                }
                allowed_paths.push(path.to_string());
                if mode == "write" {
                    read_write_paths.push(path.to_string());
                } else {
                    read_only_paths.push(path.to_string());
                }
            }
            "deny" => {
                let entry0 = node.get(0).ok_or_else(|| {
                    PolicyError::KdlParse(
                        "missing path argument on 'deny' node in filesystem".into(),
                    )
                })?;
                let path = entry0.as_string().ok_or_else(|| {
                    PolicyError::KdlParse(format!(
                        "path argument on 'deny' node in filesystem must be a string, got {:?}",
                        entry0
                    ))
                })?;
                if node.entries().iter().filter(|e| e.name().is_none()).count() > 1 {
                    return Err(PolicyError::KdlParse(
                        "unexpected extra arguments on 'deny' node in filesystem".into(),
                    ));
                }
                for entry in node.entries() {
                    if let Some(prop_name) = entry.name()
                        && !(prop_name.value() == "argument" && version >= ISOLATION_VERSION)
                    {
                        return Err(PolicyError::KdlParse(format!(
                            "unexpected property '{}' on 'deny' node in filesystem",
                            prop_name.value()
                        )));
                    }
                }
                if let Some(scope) = parse_argument_scope(node, false, version)? {
                    scoped.push(ScopedPath {
                        path: path.to_string(),
                        access: PathAccess::Deny,
                        scope,
                    });
                    continue;
                }
                denied_paths.push(path.to_string());
            }
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in filesystem block; expected 'allow', 'deny', or 'require-path'"
                )));
            }
        }
    }

    Ok(FsToolPolicy {
        allowed_paths,
        read_only_paths,
        read_write_paths,
        denied_paths,
        allow_specified,
        require_path,
        scoped,
    })
}

/// Parse tool-level syscalls sub-policy (allow/deny).
pub(crate) fn parse_tool_syscalls(doc: &KdlDocument) -> Result<ToolSyscallPolicy, PolicyError> {
    let mut allowed = Vec::new();
    let mut denied = Vec::new();

    for node in doc.nodes() {
        let name = node.name().to_string();
        let target = match name.as_str() {
            "allow" => &mut allowed,
            "deny" => &mut denied,
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in syscalls block; expected 'allow' or 'deny'"
                )));
            }
        };
        for entry in node.entries() {
            if let Some(prop_name) = entry.name() {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected property '{}' on '{name}' node in syscalls",
                    prop_name.value()
                )));
            }
            let s = entry.value().as_string().ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "syscall entry in '{name}' must be a string, got {:?}",
                    entry.value()
                ))
            })?;
            target.push(s.to_string());
        }
    }

    Ok(ToolSyscallPolicy { allowed, denied })
}

/// One `allow`/`deny` network node after parsing — the flat-list
/// projections every existing consumer reads plus the structured rule
/// carrying `proto=`/`port=` qualifiers.
struct NetNodeParse {
    /// `Some(deny)` — a bare `host="*"` posture node. Only produced when
    /// the caller's level has postures (defaults); the tool level treats
    /// `host="*"` as an ordinary wildcard rule.
    posture: Option<bool>,
    /// Normalized host for the flat allow/deny list — `None` for
    /// bare-port rules and `*`-with-qualifiers rules (they carry no
    /// name-layer identity; the rule-aware evaluation still sees them).
    host: Option<String>,
    /// Canonical cidr for the flat allow/deny list.
    cidr: Option<String>,
    /// Source spelling for `*_port_qualified` provenance (allow side).
    port_qualified_spelling: Option<String>,
    /// The structured rule — `None` for posture nodes.
    rule: Option<crate::policy::EgressRule>,
}

/// Parse one `allow`/`deny` network node shared by the defaults-level
/// and tool-level parsers. `posture_aware` is `true` only at defaults
/// level, where a bare `host="*"` node flips the default action instead
/// of declaring a rule.
fn parse_network_rule_node(
    node: &kdl::KdlNode,
    is_allow: bool,
    posture_aware: bool,
    scopes_allowed: bool,
) -> Result<NetNodeParse, PolicyError> {
    let name = node.name().to_string();
    let host_prop = node.get("host");
    let cidr_prop = node.get("cidr");
    let unix_prop = node.get("unix");
    let dests = host_prop.is_some() as u8 + cidr_prop.is_some() as u8 + unix_prop.is_some() as u8;
    if dests != 1 {
        return Err(PolicyError::KdlParse(format!(
            "'{name}' node in network requires exactly one of 'host', 'cidr', or 'unix'"
        )));
    }
    for entry in node.entries() {
        if let Some(prop_name) = entry.name() {
            if !matches!(
                prop_name.value(),
                "host" | "cidr" | "unix" | "proto" | "port"
            ) && !(scopes_allowed && prop_name.value() == "argument")
            {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected property '{}' on '{name}' node in network",
                    prop_name.value()
                )));
            }
        } else {
            return Err(PolicyError::KdlParse(format!(
                "unexpected positional argument on '{name}' node in network"
            )));
        }
    }
    // `deny` takes no qualifiers — checked before any posture handling
    // so `deny host="*" proto=…` is a load error rather than a scoped
    // wildcard denial.
    let props_were_present = node.get("proto").is_some() || node.get("port").is_some();

    if let Some(unix_val) = unix_prop {
        // `allow unix=` is a schema-v2 AF_UNIX opt-in (D-2): `"*"`
        // opens the family unscoped, an absolute path scopes the
        // grant to the socket object at that path where the kernel can
        // express it (Landlock ABI v9 `ResolveUnix` — enforced at
        // launch, which owns the ABI).
        // It is an allow-only opt-in: AF_UNIX is deny-by-default on
        // the restricted native route, so a `deny unix=` spelling
        // would describe a state the sandbox already holds.
        if !is_allow {
            return Err(PolicyError::KdlParse(
                "a 'deny' node does not take 'unix' — AF_UNIX containment is \
                 deny-by-default on the restricted route"
                    .into(),
            ));
        }
        if !posture_aware {
            return Err(PolicyError::KdlParse(
                "'unix' rules grant a process-wide socket path — declare them \
                 under 'defaults.network', not a tool network block"
                    .into(),
            ));
        }
        if props_were_present {
            return Err(PolicyError::KdlParse(
                "an 'allow unix=' node does not take 'proto' or 'port' — the \
                 opt-in binds a socket path, not a transport flow"
                    .to_string(),
            ));
        }
        let unix = unix_val.as_string().ok_or_else(|| {
            PolicyError::KdlParse(format!(
                "'unix' property on '{name}' node in network must be a string, got {unix_val:?}"
            ))
        })?;
        if unix != "*" && !(unix.starts_with('/') && !unix.contains(['*', '?', '\0'])) {
            return Err(PolicyError::KdlParse(format!(
                "'unix' on '{name}' must be \"*\" or an absolute socket path, got '{unix}'"
            )));
        }
        return Ok(NetNodeParse {
            posture: None,
            host: None,
            cidr: None,
            port_qualified_spelling: None,
            rule: Some(crate::policy::EgressRule {
                allow: true,
                dest: crate::policy::EgressDest::Unix(unix.to_string()),
                proto: crate::policy::EgressProto::Tcp,
                port: None,
            }),
        });
    }

    if let Some(host_val) = host_prop {
        let host = host_val.as_string().ok_or_else(|| {
            PolicyError::KdlParse(format!(
                "'host' property on '{name}' node in network must be a string, got {:?}",
                host_val
            ))
        })?;
        if host == "*" && posture_aware && !props_were_present {
            // Bare `allow host="*"` / `deny host="*"` are postures, not
            // rules — they set the default action. A `*` carrying
            // `proto=`/`port=` is a scoped rule instead
            // (`allow host="*" proto="udp"` opens UDP without lifting
            // the deny-all posture on TCP).
            return Ok(NetNodeParse {
                posture: Some(!is_allow),
                host: None,
                cidr: None,
                port_qualified_spelling: None,
                rule: None,
            });
        }
        if host == "*" && posture_aware {
            // A scoped wildcard rule — it enters `egress_rules` only:
            // the name layer reads it through the rule-aware evaluation
            // (resolving names for a proto/port-scoped grant), never
            // through the flat `allowed` list the auditor reads.
            let (proto, port) = parse_rule_quals(node, &name, is_allow, None)?;
            return Ok(NetNodeParse {
                posture: None,
                host: None,
                cidr: None,
                port_qualified_spelling: None,
                rule: Some(crate::policy::EgressRule {
                    allow: is_allow,
                    dest: crate::policy::EgressDest::Host("*".to_string()),
                    proto,
                    port,
                }),
            });
        }
        if let Some(port) = crate::policy::host::bare_port_spelling(host) {
            if !is_allow {
                return Err(PolicyError::KdlParse(
                    "a 'deny' node does not take a bare-port 'host' — deny rules are \
                     protocol/port-blind"
                        .into(),
                ));
            }
            let (proto, port_prop) = parse_rule_quals(node, &name, true, None)?;
            if port_prop.is_some() {
                return Err(PolicyError::KdlParse(format!(
                    "'{name}' node is already a bare-port rule ('{host}') — drop the \
                     'port' property"
                )));
            }
            return Ok(NetNodeParse {
                posture: None,
                host: None,
                cidr: None,
                port_qualified_spelling: None,
                rule: Some(crate::policy::EgressRule {
                    allow: true,
                    dest: crate::policy::EgressDest::Host("*".to_string()),
                    proto,
                    port: Some(port),
                }),
            });
        }
        if crate::policy::host::all_digits_host(host) {
            return Err(PolicyError::KdlParse(format!(
                "numeric 'host' value '{host}' on '{name}' is not a valid bare-port \
                 rule (1-65535, no leading zeros) — write an IP literal like \
                 '192.0.2.1' or a valid port"
            )));
        }
        let (normalized, spelled_port, port_qualified) =
            crate::policy::host::analyze_policy_host(host);
        if !is_allow && port_qualified {
            return Err(PolicyError::KdlParse(
                "a 'deny' 'host' rule does not take a port qualifier — it would \
                 silently widen to every port"
                    .into(),
            ));
        }
        if port_qualified && spelled_port.is_none() {
            return Err(PolicyError::KdlParse(format!(
                "the port qualifier in 'host' value '{host}' on '{name}' is empty \
                 or out of range (1-65535) — it cannot be widened to every port"
            )));
        }
        let (proto, port) = parse_rule_quals(node, &name, is_allow, spelled_port)?;
        return Ok(NetNodeParse {
            posture: None,
            host: Some(normalized.clone()),
            cidr: None,
            port_qualified_spelling: (is_allow && port_qualified).then(|| host.to_string()),
            rule: Some(crate::policy::EgressRule {
                allow: is_allow,
                dest: crate::policy::EgressDest::Host(normalized),
                proto: if is_allow {
                    proto
                } else {
                    crate::policy::EgressProto::Any
                },
                port: if is_allow { port } else { None },
            }),
        });
    }

    let cidr_val = cidr_prop.unwrap();
    let cidr_str = cidr_val.as_string().ok_or_else(|| {
        PolicyError::KdlParse(format!(
            "'cidr' property on '{name}' node in network must be a string, got {:?}",
            cidr_val
        ))
    })?;
    let (normalized, spelled_port, port_qualified) =
        crate::policy::host::analyze_policy_cidr(cidr_str).map_err(|e| {
            PolicyError::KdlParse(format!("invalid 'cidr' on '{name}' node in network: {e}"))
        })?;
    if !is_allow && port_qualified {
        return Err(PolicyError::KdlParse(
            "a 'deny' 'cidr' rule does not take a port qualifier — it would \
             silently widen to every port"
                .into(),
        ));
    }
    if port_qualified && spelled_port.is_none() {
        return Err(PolicyError::KdlParse(format!(
            "the port qualifier in 'cidr' value '{cidr_str}' on '{name}' is empty \
             or out of range (1-65535) — it cannot be widened to every port"
        )));
    }
    let (proto, port) = parse_rule_quals(node, &name, is_allow, spelled_port)?;
    Ok(NetNodeParse {
        posture: None,
        host: None,
        cidr: Some(normalized.clone()),
        port_qualified_spelling: (is_allow && port_qualified).then(|| cidr_str.to_string()),
        rule: Some(crate::policy::EgressRule {
            allow: is_allow,
            dest: crate::policy::EgressDest::Cidr(normalized),
            proto: if is_allow {
                proto
            } else {
                crate::policy::EgressProto::Any
            },
            port: if is_allow { port } else { None },
        }),
    })
}

/// Parse tool-level network sub-policy (allow/deny with `host`/`cidr`
/// attributes). `host=` entries are name-layer rules; `cidr=` entries
/// are IP-layer rules — the two never fold into one another. The
/// `proto=`/`port=` grammar is the defaults-level one; qualifiers ride
/// in `egress_rules` so a tool block round-trips through emit intact.
///
/// Version 4 adds `inbound`, `system-certificate-check`, the `argument` property, and a bare
/// `allow host="*"` that means every destination, protocol and port.
pub(crate) fn parse_tool_network(
    doc: &KdlDocument,
    version: u32,
) -> Result<ToolNetworkPolicy, PolicyError> {
    let isolated = version >= ISOLATION_VERSION;
    let mut scoped = Vec::new();
    let mut inbound = None;
    let mut system_certificate_check = None;
    let mut certificate_check_seen = false;
    let mut allowed_hosts = Vec::new();
    let mut allowed_cidrs = Vec::new();
    let mut denied_hosts = Vec::new();
    let mut denied_cidrs = Vec::new();
    let mut egress_rules = Vec::new();
    let mut allow_specified = false;

    for node in doc.nodes() {
        let name = node.name().to_string();
        let is_allow = match name.as_str() {
            "allow" => {
                allow_specified = true;
                if node.get("none").and_then(|v| v.as_bool()) == Some(true) {
                    // `none` is the whole declaration — a `host=`/`cidr=`,
                    // an argument, or a children block beside it would be
                    // silently dropped, so refuse anything but the marker
                    // itself.
                    if node.children().is_some() {
                        return Err(PolicyError::KdlParse(
                            "'allow none=#true' node in network takes no children".into(),
                        ));
                    }
                    for entry in node.entries() {
                        match entry.name() {
                            Some(prop) if prop.value() == "none" => {}
                            Some(prop) => {
                                return Err(PolicyError::KdlParse(format!(
                                    "unexpected property '{}' on 'allow none=#true' node in network",
                                    prop.value()
                                )));
                            }
                            None => {
                                return Err(PolicyError::KdlParse(
                                    "unexpected positional argument on 'allow none=#true' node in network"
                                        .into(),
                                ));
                            }
                        }
                    }
                    continue;
                }
                true
            }
            "deny" => false,
            "inbound" if isolated => {
                if inbound.is_some() {
                    return Err(PolicyError::KdlParse(
                        "duplicate 'inbound' in network block".into(),
                    ));
                }
                inbound = Some(parse_inbound_node(node, version)?);
                continue;
            }
            CERTIFICATE_CHECK if isolated => {
                system_certificate_check = Some(parse_certificate_check_node(
                    node,
                    &mut certificate_check_seen,
                )?);
                continue;
            }
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in network block; expected 'allow' or 'deny'"
                )));
            }
        };

        let mut parsed = parse_network_rule_node(node, is_allow, false, isolated)?;
        if isolated
            && is_allow
            && node.get("proto").is_none()
            && node.get("host").and_then(|v| v.as_string()) == Some("*")
            && let Some(rule) = &mut parsed.rule
            && rule.port.is_none()
        {
            rule.proto = crate::policy::EgressProto::Any;
        }
        if let Some(scope) = parse_argument_scope(node, is_allow, version)? {
            if let Some(rule) = parsed.rule {
                let entry = ScopedEgress { rule, scope };
                if !scoped.contains(&entry) {
                    scoped.push(entry);
                }
            }
            continue;
        }
        // The tool level has no posture — `host="*"` is an ordinary
        // wildcard rule here (`parse_network_rule_node` with
        // `posture_aware=false` returns it through `host`/`rule`).
        debug_assert!(parsed.posture.is_none());
        let _ = parsed.posture;
        if let Some(h) = parsed.host {
            if is_allow {
                allowed_hosts.push(h);
            } else {
                denied_hosts.push(h);
            }
        }
        if let Some(c) = parsed.cidr {
            let target = if is_allow {
                &mut allowed_cidrs
            } else {
                &mut denied_cidrs
            };
            if !target.contains(&c) {
                target.push(c);
            }
        }
        if let Some(rule) = parsed.rule
            && !egress_rules.contains(&rule)
        {
            egress_rules.push(rule);
        }
    }

    crate::policy::sort_egress_rules(&mut egress_rules);
    Ok(ToolNetworkPolicy {
        allowed_hosts,
        allowed_cidrs,
        denied_hosts,
        denied_cidrs,
        egress_rules,
        allow_specified,
        scoped,
        inbound,
        system_certificate_check,
    })
}

/// Parse syscall allow/deny nodes into SyscallPolicy (defaults level).
/// `deny` is a `policy version=3` declaration — under union semantics it
/// is the only way a document narrows an inherited syscall grant, so
/// earlier versions reject it rather than silently drop the narrowing.
pub(crate) fn parse_syscall_allows(
    doc: &KdlDocument,
    version: u32,
) -> Result<SyscallPolicy, PolicyError> {
    let mut allowed = Vec::new();
    let mut denied = Vec::new();

    for node in doc.nodes() {
        let name = node.name().to_string();
        let target = match name.as_str() {
            "allow" => &mut allowed,
            "deny" => {
                if version < 3 {
                    return Err(PolicyError::KdlParse(
                        "'deny' in 'defaults.syscalls' requires 'policy version=3'".into(),
                    ));
                }
                &mut denied
            }
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in syscalls block; expected 'allow' or 'deny'"
                )));
            }
        };
        for entry in node.entries() {
            if let Some(prop_name) = entry.name() {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected property '{}' on '{name}' node in syscalls",
                    prop_name.value()
                )));
            }
            let s = entry.value().as_string().ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "syscall entry in '{name}' must be a string, got {:?}",
                    entry.value()
                ))
            })?;
            target.push(s.to_string());
        }
    }

    // Deny-wins inside a single document too: a name spelled on both
    // sides stays denied — the merge-time prune only repairs a list an
    // overlay *added*, so the parsed policy must never carry the same
    // name in both lists.
    allowed.retain(|s| !denied.contains(s));

    Ok(SyscallPolicy { allowed, denied })
}

/// The `proto=`/`port=` qualifiers on an `allow`/`deny` network node.
/// `deny` takes neither — deny rules are protocol/port-blind at every
/// layer (a `deny host=` is also a name-layer deny, where ports do not
/// exist), so an attribute would silently mis-scope the denial.
///
/// The port may come from the destination spelling (`host:443`,
/// `cidr:53`) or the `port=` property — never both differently.
fn parse_rule_quals(
    node: &kdl::KdlNode,
    node_name: &str,
    is_allow: bool,
    spelled_port: Option<u16>,
) -> Result<(crate::policy::EgressProto, Option<u16>), PolicyError> {
    let proto_prop = node.get("proto");
    let port_prop = node.get("port");
    if !is_allow && (proto_prop.is_some() || port_prop.is_some()) {
        return Err(PolicyError::KdlParse(format!(
            "a '{node_name}' node does not take 'proto' or 'port' — deny \
             rules are protocol/port-blind at every layer"
        )));
    }
    let proto = match proto_prop {
        Some(v) => {
            let s = v.as_string().ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "'proto' on '{node_name}' must be a string (tcp|udp|any), got {v:?}"
                ))
            })?;
            crate::policy::EgressProto::parse(s)
                .map_err(|e| PolicyError::KdlParse(format!("'proto' on '{node_name}': {e}")))?
        }
        None => crate::policy::EgressProto::Tcp,
    };
    let prop_port = match port_prop {
        Some(v) => {
            let n = v.as_integer().ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "'port' on '{node_name}' must be an integer (1-65535), got {v:?}"
                ))
            })?;
            Some(u16::try_from(n).ok().filter(|p| *p > 0).ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "'port' on '{node_name}' must be in 1-65535, got {n}"
                ))
            })?)
        }
        None => None,
    };
    let port = match (spelled_port, prop_port) {
        (Some(a), Some(b)) if a != b => {
            return Err(PolicyError::KdlParse(format!(
                "'{node_name}' spells port {a} in the destination but port={b} — \
                 write the port once"
            )));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };
    Ok((proto, port))
}

/// Parse one `nat64` child of `defaults.network`: positional string
/// prefixes, no properties or children. Each spelling must be an RFC 6052
/// embeddable prefix; the canonical spellings deduplicate. Zero positional
/// prefixes is the explicit empty set — meaningful when this layer replaces
/// an inherited translation-prefix set.
fn parse_nat64_node(node: &kdl::KdlNode) -> Result<Vec<String>, PolicyError> {
    if node.children().is_some() {
        return Err(PolicyError::KdlParse(
            "'nat64' node in network takes no children".into(),
        ));
    }
    let mut out = Vec::new();
    for entry in node.entries() {
        if let Some(prop) = entry.name() {
            return Err(PolicyError::KdlParse(format!(
                "unexpected property '{}' on 'nat64' node in network",
                prop.value()
            )));
        }
        let value = entry.value().as_string().ok_or_else(|| {
            PolicyError::KdlParse(format!(
                "'nat64' prefix must be a string, got {:?}",
                entry.value()
            ))
        })?;
        let prefix = crate::policy::host::Nat64Prefix::parse(value)
            .map_err(PolicyError::KdlParse)?
            .canonical();
        if !out.contains(&prefix) {
            out.push(prefix);
        }
    }
    Ok(out)
}

/// Parse network allow/deny nodes into NetworkPolicy.
///
/// `host=` entries are name-layer rules (evaluated on names — Auditor
/// argument checks, and a DNS-gate name policy where the execution
/// path provides one); `cidr=` entries are IP-layer rules (static
/// `addr/prefix` evaluated on connection destinations). The two are
/// stored in separate fields and never fold into one another. Every
/// declared rule also lands in `egress_rules` with its `proto=`/`port=`
/// qualifiers preserved for mechanisms that can express them.
pub(crate) fn parse_network_rules(
    doc: &KdlDocument,
    version: u32,
) -> Result<NetworkPolicy, PolicyError> {
    let mut allowed = Vec::new();
    let mut allowed_port_qualified = Vec::new();
    let mut allowed_cidrs = Vec::new();
    let mut allowed_cidrs_port_qualified = Vec::new();
    let mut denied_hosts = Vec::new();
    let mut denied_cidrs = Vec::new();
    let mut egress_rules = Vec::new();
    let mut nat64_prefixes = Vec::new();
    let mut nat64_empty_nodes = 0usize;
    let mut nat64_valued_nodes = 0usize;
    // Secure by default: deny all others unless explicitly opened with `allow host="*"`.
    let mut deny_all = true;
    let mut inbound = crate::policy::InboundPolicy::default();
    let mut inbound_seen = false;
    let mut system_certificate_check = false;
    let mut certificate_check_seen = false;

    for node in doc.nodes() {
        let name = node.name().to_string();
        match name.as_str() {
            "allow" | "deny" => {
                let is_allow = name == "allow";
                let parsed = parse_network_rule_node(node, is_allow, true, false)?;
                if let Some(deny) = parsed.posture {
                    deny_all = deny;
                    continue;
                }
                if let Some(spelling) = parsed.port_qualified_spelling {
                    // The port folds into the stored rule identity; the
                    // qualifier's source spelling is recorded so a
                    // mechanism that emits real destination rules
                    // (PSEC) can refuse it rather than widen the entry
                    // to every port.
                    let provenance = if parsed.cidr.is_some() {
                        &mut allowed_cidrs_port_qualified
                    } else {
                        &mut allowed_port_qualified
                    };
                    if !provenance.contains(&spelling) {
                        provenance.push(spelling);
                    }
                }
                if let Some(h) = parsed.host {
                    if is_allow {
                        allowed.push(h);
                    } else {
                        denied_hosts.push(h);
                    }
                }
                if let Some(c) = parsed.cidr {
                    let target = if is_allow {
                        &mut allowed_cidrs
                    } else {
                        &mut denied_cidrs
                    };
                    if !target.contains(&c) {
                        target.push(c);
                    }
                }
                if let Some(rule) = parsed.rule
                    && !egress_rules.contains(&rule)
                {
                    egress_rules.push(rule);
                }
            }
            "nat64" => {
                if version < 3 {
                    return Err(PolicyError::KdlParse(
                        "'nat64' in 'defaults.network' requires 'policy version=3'".into(),
                    ));
                }
                let parsed = parse_nat64_node(node)?;
                if parsed.is_empty() {
                    nat64_empty_nodes += 1;
                } else {
                    nat64_valued_nodes += 1;
                }
                for prefix in parsed {
                    if !nat64_prefixes.contains(&prefix) {
                        nat64_prefixes.push(prefix);
                    }
                }
            }
            "inbound" => {
                if inbound_seen {
                    return Err(PolicyError::KdlParse(
                        "duplicate 'inbound' in network".into(),
                    ));
                }
                inbound_seen = true;
                inbound.allow_listen = parse_inbound_node(node, version)?;
            }
            CERTIFICATE_CHECK => {
                if version < 3 {
                    return Err(PolicyError::KdlParse(format!(
                        "'{CERTIFICATE_CHECK}' in 'defaults.network' requires 'policy version=3'"
                    )));
                }
                system_certificate_check =
                    parse_certificate_check_node(node, &mut certificate_check_seen)?;
            }
            _ => {
                return Err(PolicyError::KdlParse(format!(
                    "unexpected node '{name}' in network block; expected 'allow', 'deny', 'nat64', 'inbound', or '{CERTIFICATE_CHECK}'"
                )));
            }
        }
    }

    if nat64_empty_nodes > 1 || (nat64_empty_nodes == 1 && nat64_valued_nodes > 0) {
        return Err(PolicyError::KdlParse(
            "an empty 'nat64' declaration clears the inherited prefix set and must be the only 'nat64' node in its network block".into(),
        ));
    }

    crate::policy::sort_egress_rules(&mut egress_rules);
    let outbound = OutboundPolicy {
        allowed,
        allowed_port_qualified,
        allowed_cidrs,
        allowed_cidrs_port_qualified,
        denied_hosts,
        denied_cidrs,
        deny_all_others: deny_all,
        egress_rules,
        nat64_prefixes,
    };
    // Individual spellings were canonicalized above, but the set-level
    // embedding constraints live behind the model accessor (notably the
    // well-known-prefix overlap rule). Validate them before this network
    // layer can be returned or composed away by a later replacement.
    outbound.trusted_nat64_prefixes().map_err(|e| {
        PolicyError::KdlParse(format!("invalid 'nat64' prefix in defaults.network: {e}"))
    })?;
    Ok(NetworkPolicy {
        outbound,
        inbound,
        system_certificate_check,
    })
}

/// Parse the `opaque` children of a tool's `arguments` block into the
/// declared free-form argument fields.
///
/// `opaque` takes one or more string positional arguments — bare member
/// names or `/params/arguments/…` pointers; properties and children on
/// it would be silently dropped, so they are load errors. Two
/// declarations resolving to the same member path are a duplicate, and
/// the block is bounded at [`MAX_OPAQUE_FIELDS`] entries — a wider
/// declaration belongs in `args_schema`/`deputy`, not here.
pub(crate) fn parse_tool_arguments(
    doc: &KdlDocument,
    tool_name: &str,
) -> Result<Vec<OpaqueField>, PolicyError> {
    fn err(msg: impl Into<String>) -> PolicyError {
        PolicyError::KdlParse(msg.into())
    }

    let mut fields: Vec<OpaqueField> = Vec::new();
    for node in doc.nodes() {
        let name = node.name().to_string();
        if name != "opaque" {
            return Err(err(format!(
                "unexpected node '{name}' in 'arguments' for tool '{tool_name}'; expected 'opaque'"
            )));
        }
        if node.children().is_some() {
            return Err(err(format!(
                "'opaque' in 'arguments' for tool '{tool_name}' takes no child nodes"
            )));
        }
        let mut declared_any = false;
        for entry in node.entries() {
            if let Some(prop) = entry.name() {
                return Err(err(format!(
                    "unexpected property '{}' on 'opaque' in 'arguments' for tool '{tool_name}'",
                    prop.value()
                )));
            }
            let source = entry.value().as_string().ok_or_else(|| {
                err(format!(
                    "'opaque' entry in 'arguments' for tool '{tool_name}' must be a string, got {:?}",
                    entry.value()
                ))
            })?;
            let field = OpaqueField::parse(source).map_err(|e| {
                err(format!(
                    "'opaque' in 'arguments' for tool '{tool_name}': {e}"
                ))
            })?;
            declared_any = true;
            if fields.iter().any(|f| f.segments() == field.segments()) {
                return Err(err(format!(
                    "duplicate opaque field '{source}' in 'arguments' for tool '{tool_name}'"
                )));
            }
            fields.push(field);
        }
        if !declared_any {
            return Err(err(format!(
                "'opaque' in 'arguments' for tool '{tool_name}' requires a field-name argument"
            )));
        }
        if fields.len() > MAX_OPAQUE_FIELDS {
            return Err(err(format!(
                "'arguments' on tool '{tool_name}' exceeds {MAX_OPAQUE_FIELDS} opaque fields"
            )));
        }
    }
    Ok(fields)
}

/// Validate and parse an `arguments { opaque ... }` node on a tool —
/// the version gate, the no-entries shape, and the nonempty-field
/// requirement shared by the inline `tool` block and `when` overrides.
/// Under v1 the block would be silently ignored by the permissive
/// grammar, so it is rejected outright like `deputy`.
pub(crate) fn parse_tool_arguments_node(
    node: &kdl::KdlNode,
    tool_name: &str,
    version: u32,
) -> Result<Vec<OpaqueField>, PolicyError> {
    fn err(msg: impl Into<String>) -> PolicyError {
        PolicyError::KdlParse(msg.into())
    }

    if version < 2 {
        return Err(err(format!(
            "'arguments' on tool '{tool_name}' requires 'policy version=2'"
        )));
    }
    if !node.entries().is_empty() {
        return Err(err(format!(
            "'arguments' on tool '{tool_name}' takes no arguments or properties; \
             it holds 'opaque' child nodes"
        )));
    }
    let fields = match node.children() {
        Some(c) => parse_tool_arguments(c, tool_name)?,
        None => Vec::new(),
    };
    if fields.is_empty() {
        return Err(err(format!(
            "'arguments' on tool '{tool_name}' declares no 'opaque' fields"
        )));
    }
    Ok(fields)
}
