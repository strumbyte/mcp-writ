//! The version 4 `runtime` and `workers` grammar.

use kdl::{KdlDocument, KdlNode};

use super::{parse_fs_allows, parse_network_rules, parse_process_exec_allowed, unique_child};
use crate::error::PolicyError;
use crate::policy::isolation::{ISOLATION_VERSION, RuntimeGrants, ServerIsolation, WorkerMode};

/// The block that holds the process-wide filesystem and network grants:
/// `runtime` in version 4, `defaults` before. The name is what messages
/// and declaration origins call it.
pub(crate) fn startup_block(
    doc: &KdlDocument,
    version: u32,
) -> Result<(&'static str, Option<&KdlDocument>), PolicyError> {
    if version < ISOLATION_VERSION {
        let node = unique_child(doc, "defaults", "the policy document")?;
        return Ok(("defaults", node.and_then(|n| n.children())));
    }
    refuse_filesystem_and_network_defaults(doc)?;
    let node = unique_child(doc, "runtime", "the policy document")?;
    if let Some(node) = node {
        check_runtime_shape(node, "'runtime'")?;
    }
    Ok(("runtime", node.and_then(|n| n.children())))
}

/// In version 4 a process-wide grant and a tool default are different
/// things, so the block that used to mean both is refused.
fn refuse_filesystem_and_network_defaults(doc: &KdlDocument) -> Result<(), PolicyError> {
    let Some(children) =
        unique_child(doc, "defaults", "the policy document")?.and_then(|n| n.children())
    else {
        return Ok(());
    };
    for name in ["filesystem", "network"] {
        if children.get(name).is_some() {
            return Err(PolicyError::KdlParse(format!(
                "'defaults.{name}' is not part of policy version 4; put what the server needs to \
                 start in 'runtime {{ {name} }}' and what its tools share in the server's \
                 'server-defaults {{ {name} }}'"
            )));
        }
    }
    Ok(())
}

fn check_runtime_shape(node: &KdlNode, context: &str) -> Result<(), PolicyError> {
    if !node.entries().is_empty() {
        return Err(PolicyError::KdlParse(format!(
            "{context} takes no arguments or properties"
        )));
    }
    for child in node.children().into_iter().flat_map(|c| c.nodes()) {
        if !matches!(child.name().value(), "filesystem" | "network" | "process") {
            return Err(PolicyError::KdlParse(format!(
                "unexpected node '{}' in {context}; expected 'filesystem', 'network', or 'process'",
                child.name().value()
            )));
        }
    }
    Ok(())
}

/// `process` inside the document's own `runtime` block.
pub(crate) fn parse_runtime_process(
    doc: &KdlDocument,
    version: u32,
) -> Result<Option<bool>, PolicyError> {
    if version < ISOLATION_VERSION {
        return Ok(None);
    }
    let (_, block) = startup_block(doc, version)?;
    process_grant(block, "'runtime'")
}

fn process_grant(block: Option<&KdlDocument>, context: &str) -> Result<Option<bool>, PolicyError> {
    block
        .map(|c| unique_child(c, "process", context))
        .transpose()?
        .flatten()
        .map(|node| parse_process_exec_allowed(node, ISOLATION_VERSION))
        .transpose()
}

/// Every server's `workers` and `runtime` declarations.
pub(crate) fn parse_server_isolation(
    doc: &KdlDocument,
    version: u32,
) -> Result<Vec<ServerIsolation>, PolicyError> {
    let mut out: Vec<ServerIsolation> = Vec::new();
    if version < ISOLATION_VERSION {
        return Ok(out);
    }
    for node in doc.nodes().iter().filter(|n| n.name().value() == "server") {
        let server = node.get(0).and_then(|v| v.as_string()).map(String::from);
        let Some(children) = node.children() else {
            continue;
        };
        let context = format!("server '{}'", server.as_deref().unwrap_or("<unnamed>"));
        let workers = unique_child(children, "workers", &context)?;
        let runtime = unique_child(children, "runtime", &context)?;
        if workers.is_none() && runtime.is_none() {
            continue;
        }
        if out.iter().any(|e| e.server == server) {
            return Err(PolicyError::KdlParse(format!(
                "{context} declares 'workers' or 'runtime' in more than one block"
            )));
        }
        let (mode, control) = match workers {
            Some(node) => {
                let (mode, control) = parse_workers(node, &context)?;
                (Some(mode), control)
            }
            None => (None, None),
        };
        out.push(ServerIsolation {
            server,
            mode,
            control,
            runtime: runtime
                .map(|node| parse_server_runtime(node, &format!("'runtime' of {context}"), version))
                .transpose()?,
        });
    }
    Ok(out)
}

fn parse_workers(
    node: &KdlNode,
    context: &str,
) -> Result<(WorkerMode, Option<String>), PolicyError> {
    let shape = || {
        PolicyError::KdlParse(format!(
            "'workers' in {context} takes one argument, \"split\" or \"shared\", and an optional \
             'control' property"
        ))
    };
    if node.children().is_some() {
        return Err(shape());
    }
    let mut mode = None;
    let mut control = None;
    for entry in node.entries() {
        let value = entry.value().as_string().ok_or_else(shape)?;
        match entry.name().map(|n| n.value()) {
            None if mode.is_none() => {
                mode = Some(match value {
                    "split" => WorkerMode::Split,
                    "shared" => WorkerMode::Shared,
                    _ => return Err(shape()),
                });
            }
            Some("control") if control.is_none() && !value.is_empty() => {
                control = Some(value.to_string());
            }
            _ => return Err(shape()),
        }
    }
    let mode = mode.ok_or_else(shape)?;
    if mode == WorkerMode::Shared && control.is_some() {
        return Err(PolicyError::KdlParse(format!(
            "'control' in {context} needs workers \"split\"; \"shared\" has only one worker"
        )));
    }
    Ok((mode, control))
}

fn parse_server_runtime(
    node: &KdlNode,
    context: &str,
    version: u32,
) -> Result<RuntimeGrants, PolicyError> {
    check_runtime_shape(node, context)?;
    let mut grants = RuntimeGrants::default();
    let Some(children) = node.children() else {
        return Ok(grants);
    };
    if let Some(fs) = unique_child(children, "filesystem", context)? {
        grants.fs_replace = super::parse_replace_flag(fs, context, version)?;
        grants.fs_alone = grants.fs_replace;
        if let Some(rules) = fs.children() {
            only_top_level(rules, "secret-overlay", context)?;
            grants.fs = parse_fs_allows(rules)?;
        }
    }
    if let Some(net) = unique_child(children, "network", context)? {
        grants.network_replace = super::parse_replace_flag(net, context, version)?;
        grants.network_alone = grants.network_replace;
        if let Some(rules) = net.children() {
            only_top_level(rules, "nat64", context)?;
            let parsed = parse_network_rules(rules, version)?;
            if crate::policy::kdl_inherit::declares_network_posture(rules) {
                grants.open_egress = Some(!parsed.outbound.deny_all_others);
            }
            if rules.get("inbound").is_some() {
                grants.inbound = Some(parsed.inbound.allow_listen);
            }
            if rules.get(super::leaves::CERTIFICATE_CHECK).is_some() {
                grants.system_certificate_check = Some(parsed.system_certificate_check);
            }
            grants.outbound = parsed.outbound;
            // The posture travels in `open_egress`; the rule set itself
            // always starts closed.
            grants.outbound.deny_all_others = true;
        }
    }
    grants.process = process_grant(Some(children), context)?;
    Ok(grants)
}

/// Settings of the whole launch, which one server cannot change.
fn only_top_level(rules: &KdlDocument, name: &str, context: &str) -> Result<(), PolicyError> {
    if rules.get(name).is_some() {
        return Err(PolicyError::KdlParse(format!(
            "'{name}' in {context} applies to the whole launch; declare it in the top-level 'runtime'"
        )));
    }
    Ok(())
}

/// `worker="name"` on a tool.
pub(crate) fn parse_tool_worker(
    node: &KdlNode,
    tool_name: &str,
    version: u32,
) -> Result<Option<String>, PolicyError> {
    if version < ISOLATION_VERSION {
        return Ok(None);
    }
    let Some(value) = node.get("worker") else {
        return Ok(None);
    };
    match value.as_string() {
        Some(name) if !name.trim().is_empty() => Ok(Some(name.to_string())),
        _ => Err(PolicyError::KdlParse(format!(
            "'worker' on tool '{tool_name}' must be a non-empty string"
        ))),
    }
}
