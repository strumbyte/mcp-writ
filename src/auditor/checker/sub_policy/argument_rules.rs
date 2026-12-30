//! Rules that name one call argument (policy version 4).
//!
//! The direct members of `params.arguments` that some rule names are
//! checked each with its own rules. Everything else, the values of
//! `params.inputResponses` included, uses the rules without a name.

use std::borrow::Cow;

use crate::policy::isolation::{ArgumentScope, PathAccess};
use crate::policy::{EgressDest, FsToolPolicy, ToolNetworkPolicy, ToolPolicy};

use super::super::{DenialKind, PolicyViolation};

/// The arguments of `tool` that a filesystem or network rule names.
pub(super) fn ruled_names(tool: &ToolPolicy) -> Vec<&str> {
    let fs = tool.fs.iter().flat_map(|fs| &fs.scoped).map(|s| &s.scope);
    let network = tool.network.iter().flat_map(|n| &n.scoped);
    let mut names: Vec<&str> = fs
        .chain(network.map(|s| &s.scope))
        .filter_map(ArgumentScope::name)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The letters and digits of a name, without case. Two names that agree
/// here may be one name to a server that is lenient about spelling.
fn folded(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    name.nfkc()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Refuse an argument that differs from a ruled name only in case or
/// separators: the server might read it as that name.
pub(super) fn refuse_lookalikes(
    tool: &ToolPolicy,
    json: &nojson::RawJson<'_>,
    names: &[&str],
) -> Result<(), PolicyViolation> {
    let Some(Ok(members)) = super::super::params_member(json, "arguments").map(|a| a.to_object())
    else {
        return Ok(());
    };
    let known: Vec<(String, &str)> = names.iter().map(|name| (folded(name), *name)).collect();
    for (key, _) in members {
        let key = key.to_unquoted_string_str().unwrap_or_default();
        if names.contains(&key.as_ref()) {
            continue;
        }
        let form = folded(&key);
        if let Some((_, name)) = known.iter().find(|(known, _)| *known == form) {
            return Err(PolicyViolation::new(
                tool.name.clone(),
                DenialKind::Other,
                format!(
                    "argument '{key}' differs from '{name}', which has its own rules, only in \
                     case or separators"
                ),
            ));
        }
    }
    Ok(())
}

/// The path rules for one argument, or for every argument without rules of
/// its own.
pub(super) struct PathRules<'a> {
    pub(super) allowed: Vec<&'a str>,
    pub(super) denied: Vec<&'a str>,
}

impl<'a> PathRules<'a> {
    pub(super) fn of(fs: &'a FsToolPolicy, argument: Option<&str>) -> Self {
        let named = |deny: bool| {
            fs.scoped
                .iter()
                .filter(move |s| {
                    argument.is_some()
                        && s.scope.name() == argument
                        && (s.access == PathAccess::Deny) == deny
                })
                .map(|s| s.path.as_str())
        };
        let mut allowed: Vec<&str> = named(false).collect();
        if allowed.is_empty() {
            allowed = fs.allowed_paths.iter().map(String::as_str).collect();
        }
        Self {
            allowed,
            denied: fs
                .denied_paths
                .iter()
                .map(String::as_str)
                .chain(named(true))
                .collect(),
        }
    }
}

/// `network` as it applies to one argument.
pub(super) fn network_rules<'a>(
    network: &'a ToolNetworkPolicy,
    argument: Option<&str>,
) -> Cow<'a, ToolNetworkPolicy> {
    let named: Vec<_> = network
        .scoped
        .iter()
        .filter(|s| argument.is_some() && s.scope.name() == argument)
        .map(|s| &s.rule)
        .collect();
    if named.is_empty() {
        return Cow::Borrowed(network);
    }
    let mut out = network.clone();
    out.egress_rules = network.egress_rule_set();
    if named.iter().any(|rule| rule.allow) {
        out.allowed_hosts.clear();
        out.allowed_cidrs.clear();
        out.egress_rules.retain(|rule| !rule.allow);
    }
    for rule in named {
        if !rule.allow {
            match &rule.dest {
                EgressDest::Host(host) => out.denied_hosts.push(host.clone()),
                EgressDest::Cidr(cidr) => out.denied_cidrs.push(cidr.clone()),
                EgressDest::Unix(_) => {}
            }
        }
        out.egress_rules.push(rule.clone());
    }
    Cow::Owned(out)
}

/// Whether some argument may name a path at all.
pub(super) fn has_path_allow(fs: &FsToolPolicy) -> bool {
    !fs.allowed_paths.is_empty() || fs.has_named_allow()
}

/// Whether some argument may name a destination at all.
pub(super) fn has_destination_allow(network: &ToolNetworkPolicy) -> bool {
    !network.allowed_hosts.is_empty()
        || !network.allowed_cidrs.is_empty()
        || network.egress_rules.iter().any(|rule| rule.allow)
        || network
            .scoped
            .iter()
            .any(|s| s.rule.allow && s.scope.name().is_some())
}
