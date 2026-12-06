//! Reserved-secret coverage indexes and deny finalization.

use std::path::{Path, PathBuf};
use std::time::Instant;

use super::spellings::{
    exact_policy_path, glob_pattern_seals_candidate, has_whole_component_wildcard,
    overlap_components, resolved_path_covers, spelling_components,
};

/// True when `grant` covers `secret` — on the spelling and on the
/// resolved base, mirroring the Landlock overlap check exactly. The
/// secret side is a real enumerated path, so it canonicalizes
/// directly: `resolve_grant_spelling` would (correctly) refuse a
/// `\\?\` verbatim spelling as carrying a wildcard.
pub(in crate::legislator::tools_list) fn grant_covers_secret(grant: &str, secret: &Path) -> bool {
    let secret_str = secret.to_string_lossy();
    if crate::policy::validator::covers_or_same(grant, &secret_str) {
        return true;
    }
    let Some(g) = crate::fsoverlap::resolve_grant_spelling(grant) else {
        return false;
    };
    let s = secret
        .canonicalize()
        .unwrap_or_else(|_| secret.to_path_buf());
    resolved_path_covers(&g, &s)
}

#[derive(Default)]
pub(super) struct PrefixNode {
    terminal: bool,
    children: std::collections::HashMap<String, PrefixNode>,
}

/// Component-wise prefix index over policy grant bases. Grants are
/// resolved once while the index is built; each secret is then checked
/// by walking its own components instead of rescanning and re-resolving
/// every grant.
#[derive(Default)]
pub(super) struct PrefixIndex {
    root: PrefixNode,
}

impl PrefixIndex {
    fn insert(&mut self, components: &[String]) {
        let mut node = &mut self.root;
        for component in components {
            node = node.children.entry(component.clone()).or_default();
        }
        node.terminal = true;
    }

    fn covers(&self, components: &[String]) -> bool {
        let mut node = &self.root;
        if node.terminal {
            return true;
        }
        for component in components {
            let Some(next) = node.children.get(component) else {
                return false;
            };
            node = next;
            if node.terminal {
                return true;
            }
        }
        false
    }

    fn subtree_has_terminal(node: &PrefixNode) -> bool {
        node.terminal || node.children.values().any(Self::subtree_has_terminal)
    }

    /// Whether any indexed terminal lies at or beneath `components`.
    /// Used for the reverse-overlap direction without rescanning grants.
    fn has_descendant_terminal(&self, components: &[String]) -> bool {
        let mut node = &self.root;
        for component in components {
            let Some(next) = node.children.get(component) else {
                return false;
            };
            node = next;
        }
        Self::subtree_has_terminal(node)
    }
}

pub(super) struct SecretGrantIndex {
    spelled: PrefixIndex,
    resolved: PrefixIndex,
    /// Mid-path wildcard grants cannot be represented in a literal
    /// prefix trie. They are rare and remain on the exact legacy check.
    wildcard_grants: Vec<String>,
}

impl SecretGrantIndex {
    fn build<'a>(
        grants: impl Iterator<Item = &'a String>,
        deadline: Option<Instant>,
    ) -> Result<Self, String> {
        let mut index = Self {
            spelled: PrefixIndex::default(),
            resolved: PrefixIndex::default(),
            wildcard_grants: Vec::new(),
        };
        for grant in grants {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err("secret-coverage deadline expired".to_string());
            }
            let normalized = crate::policy::validator::normalize_fs_pattern(grant);
            if has_whole_component_wildcard(&normalized) {
                index.wildcard_grants.push(grant.clone());
            } else {
                index.spelled.insert(&spelling_components(&normalized));
            }
            if let Some(resolved) = crate::fsoverlap::resolve_grant_spelling(grant) {
                if let Some(spelling) = resolved.to_str() {
                    index.resolved.insert(&spelling_components(spelling));
                } else {
                    // A valid-UTF-8 grant can resolve through a link into
                    // a non-UTF-8 object name. Keep that grant on the
                    // legacy per-grant path rather than dropping coverage.
                    index.wildcard_grants.push(grant.clone());
                }
            }
        }
        Ok(index)
    }

    fn covers(&self, secret: &Path) -> bool {
        let secret_spelling = secret.to_string_lossy();
        if self.spelled.covers(&spelling_components(&secret_spelling)) {
            return true;
        }
        // Resolution happens exactly once for this secret. The grant
        // side was likewise resolved once when the index was built.
        let resolved = secret
            .canonicalize()
            .unwrap_or_else(|_| secret.to_path_buf());
        if resolved
            .to_str()
            .is_some_and(|spelling| self.resolved.covers(&spelling_components(spelling)))
        {
            return true;
        }
        self.wildcard_grants
            .iter()
            .any(|grant| grant_covers_secret(grant, secret))
    }

    fn has_grant_beneath(&self, secret: &Path) -> bool {
        let secret_spelling = secret.to_string_lossy();
        let components = spelling_components(&secret_spelling);
        if self.spelled.has_descendant_terminal(&components) {
            return true;
        }
        let resolved = secret
            .canonicalize()
            .unwrap_or_else(|_| secret.to_path_buf());
        if resolved.to_str().is_some_and(|spelling| {
            self.resolved
                .has_descendant_terminal(&spelling_components(spelling))
        }) {
            return true;
        }
        self.wildcard_grants
            .iter()
            .any(|grant| grant_beneath_secret(grant, secret))
    }
}

/// True when a grant lies beneath the reserved path. The one-directional
/// `grant_covers_secret` check is not sufficient for whole-directory
/// secrets: `/x/.ssh/config` does not cover `/x/.ssh`, but granting it
/// still exposes part of the reserved directory. Such overlap is recorded
/// as a deny so the backend's additive-overlap validation refuses launch.
pub(super) fn grant_beneath_secret(grant: &str, secret: &Path) -> bool {
    let normalized = crate::policy::validator::normalize_fs_pattern(grant);
    if has_whole_component_wildcard(&normalized) {
        // A mid-path wildcard has no single literal base, so the resolved-path
        // prefix check cannot represent it. Ask the structural question that
        // matters for a whole-directory secret instead: can any path matching
        // the grant pattern exist inside the reserved tree? `/x/.ssh/*/config`
        // does not cover `.ssh` itself, but every match is still inside it.
        let lexical_candidate = overlap_components(secret);
        let resolved_secret = secret
            .canonicalize()
            .unwrap_or_else(|_| secret.to_path_buf());
        let resolved_candidate = overlap_components(&resolved_secret);
        // Resolve only the literal prefix. The wildcard components themselves
        // are structural pattern syntax and must survive unchanged. Compare
        // both spellings on both sides: system link spellings such as /var
        // and /private/var must not erase a real overlap, while resolution is
        // still required for a user-supplied alias root.
        let lexical_pattern = overlap_components(Path::new(&normalized));
        let resolved_pattern_path = super::spellings::canonicalize_deepest(Path::new(&normalized));
        let resolved_pattern = overlap_components(&resolved_pattern_path);
        return [&lexical_candidate, &resolved_candidate]
            .into_iter()
            .any(|candidate| {
                glob_pattern_seals_candidate(candidate, &lexical_pattern)
                    || glob_pattern_seals_candidate(candidate, &resolved_pattern)
            });
    }
    let Some(g) = crate::fsoverlap::resolve_grant_spelling(grant) else {
        return false;
    };
    let s = secret
        .canonicalize()
        .unwrap_or_else(|_| secret.to_path_buf());
    resolved_path_covers(&s, &g)
}

/// Every reserved secret a surviving grant still covers becomes an
/// explicit `denied_paths` entry — each backend's own overlap check
/// refuses the launch rather than silently re-allowing the secret.
/// Entries already denied are not duplicated.
///
/// Coverage note: the secret-overlay contract is pathname-based. A hard
/// link alias whose path does not contain a reserved component is not
/// the same *pathname* as `.env` or `.aws/credentials`; neither this
/// check nor the overlay claims inode/content identity. Symlink
/// resolution is still honored because it changes which pathname the
/// filesystem actually resolves.
pub(in crate::legislator::tools_list) fn deny_covered_secrets(
    policy: &mut crate::policy::Policy,
    secrets: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), String> {
    if secrets.is_empty() {
        return Ok(());
    }
    let index = SecretGrantIndex::build(
        policy
            .fs
            .read_only
            .iter()
            .chain(policy.fs.read_write.iter())
            .chain(policy.fs.executable.iter()),
        deadline,
    )?;
    for secret in secrets {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("secret-coverage deadline expired".to_string());
        }
        if index.covers(secret) || index.has_grant_beneath(secret) {
            let s = exact_policy_path(secret)?;
            if !policy.fs.denied_paths.contains(&s) {
                policy.fs.denied_paths.push(s);
            }
        }
    }
    Ok(())
}
