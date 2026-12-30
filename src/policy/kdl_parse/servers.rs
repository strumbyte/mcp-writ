use std::collections::HashMap;
use std::path::Path;

use kdl::KdlDocument;

use super::{
    SchemaFileScope, check_none_needs_replace, parse_deputy_node, parse_layer_children,
    parse_process_exec_allowed, parse_replace_flag, parse_tool_arguments_node, parse_tool_fs,
    parse_tool_network, parse_tool_syscalls, parse_tool_worker, resolve_tool_args_schema,
    unique_child, validate_tool_shape_v2,
};
use crate::error::PolicyError;
use crate::policy::merge::{PolicyLayer, merge_policy, validate_merged};
use crate::policy::provenance::LoadedSource;
use crate::policy::{HashEntry, HashType, InputResponsesMode, ToolPolicy, ToolsListHashEntry};

/// `schema_sources` collects every `@file` document resolved here —
/// the load records them as policy sources a launch must protect from
/// workload write grants.
///
/// `version` is the document's declared `policy version=` — it gates
/// the *grammar* (closed tool shape, multi-profile references, the
/// `replace` property). `rules` is the composition-semantics version
/// the layer merge runs under — normally equal to `version`; the
/// `--version-diff` resolution path passes a simulated version so the
/// same declarations can be composed under v2 versus v3 rules.
// Arity is the parse pipeline's plumbing: the document, layer inputs,
// schema-resolution context, and both versions all flow through the
// one boundary every caller shares.
#[expect(clippy::too_many_arguments)]
pub(crate) fn parse_servers(
    doc: &KdlDocument,
    defaults_layer: &PolicyLayer,
    profiles: &HashMap<String, PolicyLayer>,
    base_dir: Option<&Path>,
    schema_scope: SchemaFileScope<'_>,
    version: u32,
    rules: u32,
    schema_sources: &mut Vec<LoadedSource>,
) -> Result<Vec<ToolPolicy>, PolicyError> {
    let mut tools = Vec::new();

    for node in doc.nodes() {
        if node.name().to_string() != "server" {
            continue;
        }

        let server_name = node.get(0).and_then(|v| v.as_string()).map(String::from);

        let children = match node.children() {
            Some(c) => c,
            None => continue,
        };

        // Parse server-defaults if present
        let server_ctx = format!("server '{}'", server_name.as_deref().unwrap_or("<unnamed>"));
        let server_defaults_layer =
            if let Some(sd_node) = unique_child(children, "server-defaults", &server_ctx)? {
                if let Some(sd_children) = sd_node.children() {
                    parse_layer_children(sd_children, &server_ctx, version)?
                } else {
                    PolicyLayer::default()
                }
            } else {
                PolicyLayer::default()
            };

        // `environment` is a launch-level contract (`defaults.environment`);
        // an `environment` node directly under `server` is rejected by
        // `parse_server_hashes` below, which scans every server child.
        for child in children.nodes() {
            if child.name().to_string() != "tool" {
                continue;
            }

            let tool_name = child
                .get(0)
                .and_then(|v| v.as_string())
                .ok_or_else(|| {
                    PolicyError::KdlParse("tool node must have a name as first argument".into())
                })?
                .to_string();

            if version >= 2 {
                validate_tool_shape_v2(child, &tool_name, version)?;
            }

            let tool_children = child.children();
            let tool_ctx = format!("tool '{tool_name}'");

            // Check if tool is explicitly denied (strict type check)
            let explicit_deny = if let Some(val) = child.get("deny") {
                match val.as_bool() {
                    Some(b) => Some(b),
                    None => {
                        return Err(PolicyError::KdlParse(format!(
                            "'deny' property on tool '{}' must be a boolean (e.g. deny=#true), got {:?}",
                            tool_name, val
                        )));
                    }
                }
            } else {
                None
            };

            // Parse args_schema if present (strict type check, resolve relative to base_dir)
            let args_schema = if let Some(val) = child.get("args_schema") {
                match val.as_string() {
                    Some(s) => {
                        let (content, source) =
                            resolve_tool_args_schema(s, base_dir, schema_scope)?;
                        if let Some(source) = source {
                            schema_sources.push(source);
                        }
                        Some(content)
                    }
                    None => {
                        return Err(PolicyError::KdlParse(format!(
                            "'args_schema' property on tool '{}' must be a string",
                            tool_name
                        )));
                    }
                }
            } else {
                None
            };

            // Parse side_effect if present (strict type check)
            let side_effect = if let Some(val) = child.get("side_effect") {
                match val.as_string() {
                    Some(s) => {
                        crate::policy::SideEffect::parse(s).map_err(PolicyError::KdlParse)?;
                        Some(s.to_string())
                    }
                    None => {
                        return Err(PolicyError::KdlParse(format!(
                            "'side_effect' property on tool '{}' must be a string",
                            tool_name
                        )));
                    }
                }
            } else {
                None
            };

            // Parse input_responses if present (strict type check)
            let (input_responses, input_responses_specified) =
                if let Some(val) = child.get("input_responses") {
                    match val.as_string() {
                        Some(raw) => (
                            InputResponsesMode::parse_kdl(raw).map_err(PolicyError::KdlParse)?,
                            true,
                        ),
                        None => {
                            return Err(PolicyError::KdlParse(format!(
                                "'input_responses' property on tool '{}' must be a string",
                                tool_name
                            )));
                        }
                    }
                } else {
                    (InputResponsesMode::Auto, false)
                };

            let profile_names =
                resolve_tool_profile_names(child, tool_children, &tool_ctx, version)?;

            // Multiple profiles are a `policy version=3` composition —
            // their layers stack in declaration order between defaults
            // and server-defaults, so under v3 semantics they union.
            let mut profile_layers: Vec<PolicyLayer> = Vec::new();
            for pname in &profile_names {
                profile_layers.push(
                    profiles
                        .get(pname)
                        .ok_or_else(|| {
                            PolicyError::Validation(format!(
                                "unknown profile '{pname}' referenced by tool '{tool_name}'"
                            ))
                        })?
                        .clone(),
                );
            }

            // Parse tool-level rules. Same-named policy blocks are
            // unique per tool — `get` would take the first and silently
            // drop the rest.
            let mut tool_fs_replace = false;
            let tool_fs = if let Some(tc) = tool_children {
                if let Some(fs_node) = unique_child(tc, "filesystem", &tool_ctx)? {
                    tool_fs_replace =
                        parse_replace_flag(fs_node, &format!("{tool_ctx}.filesystem"), version)?;
                    if let Some(c) = fs_node.children() {
                        let policy = parse_tool_fs(c, version)?;
                        check_none_needs_replace(
                            policy.allow_specified,
                            !policy.allowed_paths.is_empty()
                                || policy.scoped.iter().any(|s| s.is_allow()),
                            tool_fs_replace,
                            &format!("{tool_ctx}.filesystem"),
                            version,
                        )?;
                        Some(policy)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut tool_syscalls_replace = false;
            let tool_syscalls = if let Some(tc) = tool_children {
                if let Some(sc_node) = unique_child(tc, "syscalls", &tool_ctx)? {
                    tool_syscalls_replace =
                        parse_replace_flag(sc_node, &format!("{tool_ctx}.syscalls"), version)?;
                    if let Some(c) = sc_node.children() {
                        Some(parse_tool_syscalls(c)?)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut tool_network_replace = false;
            let tool_network = if let Some(tc) = tool_children {
                if let Some(net_node) = unique_child(tc, "network", &tool_ctx)? {
                    tool_network_replace =
                        parse_replace_flag(net_node, &format!("{tool_ctx}.network"), version)?;
                    if let Some(c) = net_node.children() {
                        let policy = parse_tool_network(c, version)?;
                        check_none_needs_replace(
                            policy.allow_specified,
                            !policy.allowed_hosts.is_empty()
                                || !policy.allowed_cidrs.is_empty()
                                || policy.egress_rules.iter().any(|r| r.allow)
                                || policy.has_scoped_allow(),
                            tool_network_replace,
                            &format!("{tool_ctx}.network"),
                            version,
                        )?;
                        Some(policy)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            // `deputy` declares a Confused Deputy role + extraction rules.
            // Under v1 it would be silently ignored (there is no closed
            // tool schema), so it is rejected outright rather than
            // dropped — the same reasoning as `mcp` rules.
            let deputy = match tool_children
                .map(|tc| unique_child(tc, "deputy", &format!("tool '{tool_name}'")))
                .transpose()?
                .flatten()
            {
                Some(node) => {
                    if version < 2 {
                        return Err(PolicyError::KdlParse(format!(
                            "'deputy' on tool '{tool_name}' requires 'policy version=2'"
                        )));
                    }
                    Some(parse_deputy_node(node, &tool_name)?)
                }
                None => None,
            };

            // `arguments { opaque ... }` declares the free-form argument
            // fields the unrecognized-argument refusal waives. Same
            // v1 reasoning as `deputy`: under the permissive grammar it
            // would be silently ignored, so it is rejected outright.
            let opaque_fields = match tool_children
                .map(|tc| unique_child(tc, "arguments", &tool_ctx))
                .transpose()?
                .flatten()
            {
                Some(node) => parse_tool_arguments_node(node, &tool_name, version)?,
                None => Vec::new(),
            };

            let has_tool_fs = tool_fs.is_some();
            let has_tool_syscalls = tool_syscalls.is_some();
            let has_tool_network = tool_network.is_some();
            let has_tool_environment = tool_children
                .map(|tc| unique_child(tc, "environment", &tool_ctx))
                .transpose()?
                .flatten()
                .is_some();

            let (process_exec_allowed, process_explicit) = if let Some(tc) = tool_children {
                if let Some(proc_node) = unique_child(tc, "process", &tool_ctx)? {
                    (parse_process_exec_allowed(proc_node, version)?, true)
                } else {
                    (false, false)
                }
            } else {
                (false, false)
            };

            let worker = parse_tool_worker(child, &tool_name, version)?;
            let tool_layer = PolicyLayer {
                allowed: explicit_deny.map(|d| !d),
                fs: tool_fs,
                syscalls: tool_syscalls,
                network: tool_network,
                environment_explicit: has_tool_environment,
                fs_replace: tool_fs_replace,
                syscalls_replace: tool_syscalls_replace,
                network_replace: tool_network_replace,
            };

            // Merge order: defaults → profile(s) → server-defaults → tool.
            // `rules` selects union-by-default (v3) vs replace-on-allow
            // (v1/v2) semantics; the grammar above already ran under the
            // document's declared `version`.
            let mut merge_layers: Vec<&PolicyLayer> = vec![defaults_layer];
            merge_layers.extend(profile_layers.iter());
            merge_layers.push(&server_defaults_layer);
            merge_layers.push(&tool_layer);
            let merged = merge_policy(&merge_layers, rules);

            validate_merged(&merged)?;

            let has_fs = has_tool_fs
                || profile_layers.iter().any(|l| l.fs.is_some())
                || server_defaults_layer.fs.is_some()
                || defaults_layer.fs.is_some()
                || !merged.fs.allowed_paths.is_empty()
                || !merged.fs.read_only_paths.is_empty()
                || !merged.fs.read_write_paths.is_empty()
                || !merged.fs.denied_paths.is_empty();

            let fs = if has_fs { Some(merged.fs) } else { None };

            let has_syscalls = has_tool_syscalls
                || profile_layers.iter().any(|l| l.syscalls.is_some())
                || server_defaults_layer.syscalls.is_some()
                || defaults_layer.syscalls.is_some()
                || !merged.syscalls.allowed.is_empty()
                || !merged.syscalls.denied.is_empty();

            let syscalls = if has_syscalls {
                Some(merged.syscalls)
            } else {
                None
            };

            let has_network = has_tool_network
                || profile_layers.iter().any(|l| l.network.is_some())
                || server_defaults_layer.network.is_some()
                || defaults_layer.network.is_some()
                || !merged.network.allowed_hosts.is_empty()
                || !merged.network.denied_hosts.is_empty();

            let network = if has_network {
                Some(merged.network)
            } else {
                None
            };

            tools.push(ToolPolicy {
                name: tool_name,
                allowed: merged.allowed,
                args_schema,
                side_effect,
                server: server_name.clone(),
                fs,
                syscalls,
                network,
                input_responses,
                input_responses_specified,
                fs_explicit: has_tool_fs
                    || profile_layers.iter().any(|l| l.fs.is_some())
                    || server_defaults_layer.fs.is_some(),
                network_explicit: has_tool_network
                    || profile_layers.iter().any(|l| l.network.is_some())
                    || server_defaults_layer.network.is_some(),
                syscalls_explicit: has_tool_syscalls
                    || profile_layers.iter().any(|l| l.syscalls.is_some())
                    || server_defaults_layer.syscalls.is_some(),
                fs_replace: tool_fs_replace,
                network_replace: tool_network_replace,
                syscalls_replace: tool_syscalls_replace,
                environment_explicit: has_tool_environment
                    || profile_layers.iter().any(|l| l.environment_explicit)
                    || server_defaults_layer.environment_explicit,
                process_exec_allowed,
                process_explicit,
                deputy,
                opaque_fields,
                worker,
            });
        }
    }

    Ok(tools)
}

/// The profiles a `tool` node names, in either spelling: the
/// `profile="name"` property or a `profile "name"` / `profiles "name"`
/// child node. The property and a child node together are ambiguous
/// about which applies — as are both child nodes — so either pairing is
/// a parse error rather than a silent pick. Under `policy version=3` a
/// `profile`/`profiles` child may carry several name arguments; their
/// layers compose in declaration order. Shared by the inline parse and
/// the `when`-override application on an existing tool so the two
/// resolve (and reject) identically.
pub(crate) fn resolve_tool_profile_names(
    child: &kdl::KdlNode,
    tool_children: Option<&KdlDocument>,
    tool_ctx: &str,
    version: u32,
) -> Result<Vec<String>, PolicyError> {
    if let Some(val) = child.get("profile") {
        let Some(s) = val.as_string() else {
            return Err(PolicyError::KdlParse(format!(
                "'profile' property on {tool_ctx} must be a string"
            )));
        };
        // The property and a child node together are ambiguous about
        // which profile applies.
        if let Some(tc) = tool_children {
            let prof = unique_child(tc, "profile", tool_ctx)?;
            let profs = unique_child(tc, "profiles", tool_ctx)?;
            if prof.is_some() || profs.is_some() {
                return Err(PolicyError::KdlParse(format!(
                    "{tool_ctx} sets 'profile' both as a property \
                     and as a profile/profiles child node"
                )));
            }
        }
        return Ok(vec![s.to_string()]);
    }
    let Some(tc) = tool_children else {
        return Ok(Vec::new());
    };
    let prof = unique_child(tc, "profile", tool_ctx)?;
    let profs = unique_child(tc, "profiles", tool_ctx)?;
    if prof.is_some() && profs.is_some() {
        // `profile "a"` and `profiles "b"` siblings pick one silently
        // otherwise — either could be meant.
        return Err(PolicyError::KdlParse(format!(
            "{tool_ctx} declares both 'profile' and 'profiles' child nodes"
        )));
    }
    let Some(node) = prof.or(profs) else {
        return Ok(Vec::new());
    };
    // A *present* `profile`/`profiles` child whose first argument is
    // missing or not a string must not collapse to `None` — the tool
    // would load without the profile restrictions the document declares.
    let mut names = Vec::new();
    for entry in node.entries() {
        match entry.name() {
            Some(prop) => {
                // v1's permissive grammar ignores the property — the
                // schema pass still warns. v2+ treats it as ambiguous.
                if version >= 2 {
                    return Err(PolicyError::KdlParse(format!(
                        "unexpected property '{}' on '{}' child node on {tool_ctx}; \
                         it takes profile-name arguments only",
                        prop.value(),
                        node.name().value(),
                    )));
                }
            }
            None => {
                let s = entry.value().as_string().ok_or_else(|| {
                    PolicyError::KdlParse(format!(
                        "'{}' child node on {tool_ctx} requires string profile-name arguments",
                        node.name().value(),
                    ))
                })?;
                names.push(s.to_string());
            }
        }
    }
    if names.is_empty() {
        return Err(PolicyError::KdlParse(format!(
            "'{}' child node on {tool_ctx} requires a profile-name argument",
            node.name().value(),
        )));
    }
    if names.len() > 1 {
        if version >= 3 {
            // Multiple profile composition — union in declaration order.
        } else if version == 2 {
            return Err(PolicyError::KdlParse(format!(
                "{tool_ctx} names several profiles — multiple profile composition \
                 requires 'policy version=3'"
            )));
        } else {
            // v1 reads the first name like the pre-v3 grammar did —
            // the schema pass already warned about the extras.
            names.truncate(1);
        }
    }
    Ok(names)
}

/// Parse hash entries (binary-hash, lockfile-hash, entrypoint-hash,
/// docker-manifest-hash) from server blocks.
pub(crate) fn parse_server_hashes(doc: &KdlDocument) -> Result<Vec<HashEntry>, PolicyError> {
    let mut entries = Vec::new();

    for node in doc.nodes() {
        if node.name().to_string() != "server" {
            continue;
        }

        let server_name = match node.get(0).and_then(|v| v.as_string()) {
            Some(name) => name.to_string(),
            None => {
                return Err(PolicyError::KdlParse(
                    "server node must have a name argument".into(),
                ));
            }
        };

        let children = match node.children() {
            Some(c) => c,
            None => continue,
        };

        for child in children.nodes() {
            let name = child.name().to_string();
            let hash_type = match name.as_str() {
                "binary-hash" => HashType::Binary,
                "lockfile-hash" => HashType::Lockfile,
                "entrypoint-hash" => HashType::Entrypoint,
                "docker-manifest-hash" => HashType::DockerManifest,
                "tools-list-hash" | "tool" | "server-defaults" | "defaults" | "filesystem"
                | "syscalls" | "network" | "profile" | "profiles" | "mcp" | "runtime"
                | "workers" => continue,
                "environment" => {
                    return Err(PolicyError::KdlParse(format!(
                        "'environment' in server '{server_name}' is not supported; \
                         environment is a launch-level contract — declare it under \
                         top-level 'defaults'"
                    )));
                }
                other if other.contains("hash") => {
                    return Err(PolicyError::KdlParse(format!(
                        "unknown hash node '{other}' in server '{server_name}'; \
                         expected binary-hash, lockfile-hash, entrypoint-hash, \
                         docker-manifest-hash, or tools-list-hash"
                    )));
                }
                other => {
                    return Err(PolicyError::KdlParse(format!(
                        "unknown node '{other}' in server '{server_name}'"
                    )));
                }
            };

            let hash_value = child.get(0).and_then(|v| v.as_string()).ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "{} in server '{server_name}' requires a string digest argument",
                    name
                ))
            })?;
            validate_sha256_digest(hash_value)?;

            let target = child
                .get("target")
                .and_then(|v| v.as_string())
                .map(String::from)
                .or_else(|| {
                    child.children().and_then(|c| {
                        c.get("target")
                            .and_then(|n| n.get(0))
                            .and_then(|v| v.as_string())
                            .map(String::from)
                    })
                })
                .unwrap_or_default();
            if target.trim().is_empty() {
                return Err(PolicyError::KdlParse(format!(
                    "{} in server '{server_name}' requires a non-empty target",
                    name
                )));
            }

            let approved = child
                .get("approved")
                .and_then(|v| v.as_string())
                .map(String::from)
                .or_else(|| {
                    child.children().and_then(|c| {
                        c.get("approved")
                            .and_then(|n| n.get(0))
                            .and_then(|v| v.as_string())
                            .map(String::from)
                    })
                });

            entries.push(HashEntry {
                server_name: server_name.clone(),
                hash_type,
                hash_value: hash_value.to_string(),
                target,
                approved,
            });
        }
    }

    Ok(entries)
}

fn validate_sha256_digest(digest: &str) -> Result<(), PolicyError> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        PolicyError::KdlParse(format!("digest '{digest}' must be sha256:<64 hex chars>"))
    })?;
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(PolicyError::KdlParse(format!(
            "digest '{digest}' must be sha256:<64 hex chars>"
        )));
    }
    Ok(())
}

/// Parse `tools-list-hash` entries from server blocks.
pub(crate) fn parse_tools_list_hashes(
    doc: &KdlDocument,
) -> Result<Vec<ToolsListHashEntry>, PolicyError> {
    let mut entries = Vec::new();

    for node in doc.nodes() {
        if node.name().to_string() != "server" {
            continue;
        }

        let server_name = match node.get(0).and_then(|v| v.as_string()) {
            Some(name) => name.to_string(),
            None => {
                return Err(PolicyError::KdlParse(
                    "server node must have a name argument".into(),
                ));
            }
        };

        let children = match node.children() {
            Some(c) => c,
            None => continue,
        };

        for child in children.nodes() {
            if child.name().to_string() != "tools-list-hash" {
                continue;
            }

            let hash_value = child.get(0).and_then(|v| v.as_string()).ok_or_else(|| {
                PolicyError::KdlParse(format!(
                    "tools-list-hash in server '{server_name}' requires a string digest argument"
                ))
            })?;
            validate_sha256_digest(hash_value)?;

            let approved = child
                .get("approved")
                .and_then(|v| v.as_string())
                .map(String::from)
                .or_else(|| {
                    child.children().and_then(|c| {
                        c.get("approved")
                            .and_then(|n| n.get(0))
                            .and_then(|v| v.as_string())
                            .map(String::from)
                    })
                });

            entries.push(ToolsListHashEntry {
                server_name: server_name.clone(),
                hash_value: hash_value.to_string(),
                approved,
            });
        }
    }

    Ok(entries)
}
