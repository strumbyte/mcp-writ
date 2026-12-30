//! Secret-preserving filesystem grant carving for discovery launches.

use std::path::{Path, PathBuf};

use super::ToolsListError;
use crate::warden::DiscoveryGrants;

mod collapse;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod cpython_framework;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod helpers;
mod plan;
mod roots;
#[cfg(target_os = "macos")]
mod sbpl;
mod scan;
mod secrets;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod shared_dirs;
mod spellings;

use plan::carve_roots_with_exec_map;
#[cfg(target_os = "macos")]
use roots::discovery_exec_map_dirs;
#[cfg(not(any(windows, target_os = "linux")))]
use roots::{arg_roots, shared_exe_roots};
use roots::{command_discovery_root_sets, push_discovery_dir_grant};

#[cfg(any(target_os = "linux", test))]
pub(crate) use plan::carve_arg_grants;
#[cfg(all(test, windows))]
pub(super) use plan::carve_roots_with_payload_roots;
#[cfg(test)]
pub(super) use plan::{carve_roots, carve_roots_with_limit};
#[cfg(test)]
pub(super) use roots::command_parent_dirs;
#[cfg(all(test, unix))]
pub(super) use roots::interpreter_prefix_dirs_for_image;
pub(super) use roots::needs_inherited_cwd;
pub(crate) use roots::{arg_dirs, runtime_grant_dirs};
#[cfg(test)]
pub(super) use roots::{grant_names_dir, pyvenv_home};
#[cfg(test)]
pub(super) use scan::{
    CarvedTree, carve_dir, carved_grant_paths, carved_grant_paths_for_discovery,
};
#[cfg(test)]
pub(super) use secrets::{deny_covered_secrets, grant_covers_secret};
#[cfg(test)]
pub(super) use spellings::resolved_path_covers;
#[cfg(test)]
pub(super) use spellings::{glob_pattern_seals_candidate, overlap_components};

/// The deny-by-default policy a discovery server runs under: egress
/// stays fully denied (tools/list is stdio-only), the fs surface
/// covers the command's own tree plus the interpreter runtime, the
/// private TMPDIR is the only writable surface, and the secrets
/// overlay stays on — the server must not read credentials while
/// answering the protocol handshake.
///
/// Command-tree grants are carved around reserved secret names
/// (`.env`, `.env.*`, `.ssh`, `.gnupg`, `.aws/credentials`): the
/// overlay itself is an Auditor RPC check a discovery child never
/// passes through, and no supported backend can subtract a child from
/// a recursive parent grant — additive Landlock rules and DACL ACEs
/// only widen access. Even a clean tree gets exact file grants so later
/// additions cannot inherit access — unless the exact carve exceeds the
/// platform's grant budget or, on macOS, the seatbelt compiler's byte
/// ceiling, in which case secret-free subtrees collapse into recursive
/// grants (see [`DISCOVERY_EXACT_GRANT_BUDGET`]: the macOS seatbelt
/// compiler physically cannot fit a full interpreter tree's literal
/// rules, so exactness there is not a choice the platform offers). A
/// secret covered by a grant the carve does
/// not own — e.g. a command parent beneath a runtime directory —
/// becomes an explicit `denied_paths` entry, which every backend
/// refuses rather than silently re-allow.
pub(super) fn discovery_policy(
    command: &[String],
    tmpdir: &Path,
    allow_best_effort_lifetime: bool,
    resolved_image: Option<&Path>,
    selected_image: Option<&Path>,
    _helpers: &[String],
) -> Result<(crate::policy::Policy, DiscoveryGrants, Vec<PathBuf>), ToolsListError> {
    // `prepare_warden_probe_policy` resolves argv[0] internally. Use it
    // only for the command-independent skeleton: discovery's command
    // roots must come from the resolution the launch already retained,
    // never from a second PATH/shim lookup that can observe a swapped
    // filesystem. Emit the broad probe-shaped roots from that one vector
    // below, then carve the same vector — emission and replacement share
    // one source, so no stale-resolution grant can survive beside them.
    let mut policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        tmpdir,
        &[],
    );
    #[cfg(target_os = "macos")]
    let helpers = named_helper_grants(_helpers)?;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut discovery_roots = command_discovery_root_sets(command, resolved_image, selected_image);
    #[cfg(target_os = "macos")]
    {
        for root in &helpers.roots {
            // The probe's fixed directories already make these readable, and
            // carving one would scan it for nothing.
            if !roots::covered_by_probe_base(root) && !discovery_roots.parents.contains(root) {
                discovery_roots.parents.push(root.clone());
            }
        }
    }
    let parents = &discovery_roots.parents;
    for dir in parents {
        push_discovery_dir_grant(&mut policy.fs.read_only, &format!("{}/**", dir.display()));
    }
    #[cfg(target_os = "macos")]
    let exec_map_dirs = {
        let mut dirs = discovery_exec_map_dirs(resolved_image, selected_image, command);
        dirs.extend(helpers.roots);
        dirs
    };
    #[cfg(not(target_os = "macos"))]
    let exec_map_dirs: Vec<PathBuf> = Vec::new();
    #[cfg(not(any(windows, target_os = "linux")))]
    let preserve = shared_exe_roots(command, &arg_roots(command), resolved_image);
    // The AppContainer can grant execution on the exact image, even when
    // a payload lives alongside it. A parent ACE would admit future files.
    #[cfg(any(windows, target_os = "linux"))]
    let preserve = [];
    // Seatbelt must be allowed to read every symlink leaf in the launch
    // chain before the kernel can resolve it — a venv commonly uses
    // `python -> python3.9 -> /base/bin/python3.9`, so granting only the
    // selected leaf still leaves the intermediate link unreadable.
    // Canonicalize only each parent: canonicalizing a leaf would name its
    // target and leave the link itself unreadable. Computed BEFORE the
    // carve: the leaves occupy SBPL text in the rendered profile, so the
    // byte-driven collapse selection must charge them rather than accept
    // a plan the launch lines then push over the compile ceiling.
    #[cfg(target_os = "macos")]
    let launch_links = {
        let mut links = helpers.links;
        links.extend(helpers::directory_arg_links(command));
        if let (Some(selected), Some(resolved)) = (selected_image, resolved_image)
            && selected != resolved
        {
            let mut current = selected.to_path_buf();
            for _ in 0..40 {
                let Ok(meta) = std::fs::symlink_metadata(&current) else {
                    break;
                };
                if !meta.file_type().is_symlink() {
                    break;
                }
                if let (Some(parent), Some(leaf)) = (current.parent(), current.file_name()) {
                    let parent = parent.canonicalize().map_err(|e| {
                        ToolsListError::ProcessSpawn(std::io::Error::other(format!(
                            "canonicalize launch-link parent '{}': {e}",
                            parent.display()
                        )))
                    })?;
                    links.insert(parent.join(leaf));
                }
                let target = match std::fs::read_link(&current) {
                    Ok(target) => target,
                    Err(_) => break,
                };
                current = if target.is_absolute() {
                    target
                } else {
                    current
                        .parent()
                        .map(|parent| parent.join(&target))
                        .unwrap_or(target)
                };
            }
        }
        links
    };
    #[cfg(not(target_os = "macos"))]
    let launch_links = std::collections::BTreeSet::new();
    let scan_launch_image = resolved_image.or(selected_image);
    let scopes = carve_roots_with_exec_map(
        &mut policy,
        parents,
        &preserve,
        None,
        &exec_map_dirs,
        &launch_links,
        &discovery_roots.payload,
        scan_launch_image,
    )?;
    #[cfg(target_os = "macos")]
    let scopes = {
        let mut scopes = scopes;
        scopes.launch_links = launch_links;
        scopes
    };
    // `prepare_warden_probe_policy` waives the secrets overlay for the
    // self-test control file — a discovery server gets no such pass.
    policy.fs.secret_overlay = true;
    // The default-on lifetime boundary stays required unless the
    // caller explicitly armed the best-effort downgrade: a discovery
    // server is untrusted code and a kernel descendant boundary
    // (private cgroup on Linux, the Job Object on Windows) is what
    // guarantees no orphaned child outlives the probe.
    // `allow_best_effort_lifetime` is the documented
    // `--unsafe-discovery-best-effort-lifetime` opt-out — the spawn
    // then relies on `RunningChild`'s best-effort tree sweep, which a
    // `clone`/`setsid`/reparent sequence escapes. Unarmed, hosts that
    // cannot provide the boundary (macOS, or a Linux launch without a
    // writable cgroup v2) refuse rather than downgrade silently.
    policy.sandbox.require_lifetime_boundary = !allow_best_effort_lifetime;
    // The exec-map vector is empty off macOS; there it is the exact
    // surface the spawn installs in `SpawnOptions`, so byte planning and
    // profile rendering cannot diverge through a second dependency walk.
    Ok((policy, scopes, exec_map_dirs))
}

/// Find each named helper the way the server will, on the same `PATH`.
#[cfg(target_os = "macos")]
fn named_helper_grants(names: &[String]) -> Result<helpers::HelperGrants, ToolsListError> {
    use crate::warden::macos_sandbox::{is_apple_developer_shim, linked_libraries};
    let fail = |detail: String| ToolsListError::ProcessSpawn(std::io::Error::other(detail));
    let mut found = Vec::new();
    for name in names {
        let resolution = crate::workload::resolve_command_path_with_selection(name)
            .map_err(|e| fail(format!("discovery helper '{name}': {e}")))?;
        if is_apple_developer_shim(&resolution.executable) {
            return Err(fail(format!(
                "discovery helper '{name}': '{}' only starts the copy inside Xcode or the \
                 Command Line Tools, which discovery cannot grant; put another build of \
                 '{name}', such as Homebrew's, first on PATH",
                resolution.executable.display()
            )));
        }
        found.push((name.clone(), resolution.selected));
    }
    helpers::helper_grants(&found, linked_libraries).map_err(fail)
}

/// Directory entries the secret scan may touch across all command-tree
/// roots — a workload tree larger than this cannot be proven
/// secret-free, so the spawn refuses rather than grant an unproven
/// surface.
pub(super) const SECRET_SCAN_MAX_ENTRIES: usize = 262_144;

/// Grants one command-tree root containing reserved names may produce.
pub(super) const SECRET_CARVE_MAX_GRANTS: usize = 4_096;

/// Total new exact-file and directory-list grants across all roots. Windows
/// keeps an ACL restore handle per object and a second handle for every
/// collapsed recursive tree, so the Windows planner spends the backend's
/// retained-resource budget in the same units and leaves the shared setup
/// reserve to the runtime image pin and launch setup grants.
/// Scanning an already granted runtime tree does not consume this budget.
/// macOS keys its budget off the seatbelt profile-compiler ceiling instead
/// (see below), so this constant is meaningful only off-macOS.
// A full CPython installation with a server's virtual environment needs
// about 18,000 objects on Windows and 14,000 in the Linux tool-cache layout;
// Node.js with its `node_modules` needs about 11,000 there. Preserve those
// supported workloads while bounding pinned ACL restore handles.
#[cfg(all(not(target_os = "macos"), not(windows)))]
pub(super) const DISCOVERY_MAX_GRANTS: usize = 32_768;

#[cfg(windows)]
pub(super) const DISCOVERY_MAX_GRANTS: usize = crate::warden::MAX_RETAINED_GRANT_RESOURCES
    - crate::warden::WINDOWS_DISCOVERY_SETUP_GRANT_RESERVE;

/// The exact-grant budget above which the carve collapses secret-free
/// subtrees into recursive directory grants. Landlock rule tables and
/// Windows ACL restore handles absorb the full exact carve, so those
/// backends keep exact-file semantics — later additions inherit nothing —
/// up to their exact-grant ceiling. macOS cannot: the seatbelt
/// profile compiler stalls past roughly 700 KB of SBPL text (measured on
/// macOS 26: a ~716 KB profile compiles, a ~740 KB one hangs `sandbox-exec`
/// forever with no error and no exec), and one exact-file rule costs about
/// 215 bytes once its ancestor-metadata lines are counted. A Homebrew
/// CPython framework tree alone scans ~4,400 files — exact semantics is
/// physically inexpressible there, so budget pressure collapses clean
/// subtrees into one recursive grant each. Because path length and shared
/// ancestors decide the byte total, the count is only the first macOS
/// stage: a count-compliant plan is re-estimated as SBPL text and keeps
/// collapsing safe subtrees when it crosses the compile ceiling. Inside
/// the discovery threat model the weakening is marginal: the sandboxed
/// server cannot write outside its private tmpdir, so a later addition
/// beneath a collapsed tree can only come from a trusted external
/// process. Where a principal other than root and the caller could make that
/// addition the tree keeps exact grants, except the launched python.org
/// CPython (see `cpython_framework`) and Homebrew (see `shared_dirs`). The scan-time secret exclusion is never collapsed — a
/// subtree with a reserved name
/// anywhere beneath it keeps exact-file grants.
#[cfg_attr(
    not(target_os = "macos"),
    doc = "The non-macOS ceiling is [`DISCOVERY_MAX_GRANTS`]."
)]
#[cfg(target_os = "macos")]
pub(super) const DISCOVERY_EXACT_GRANT_BUDGET: usize = 2_048;

/// Non-macOS exact-grant budget — see the macOS sibling for the rationale.
#[cfg(not(target_os = "macos"))]
pub(super) const DISCOVERY_EXACT_GRANT_BUDGET: usize = DISCOVERY_MAX_GRANTS;

#[cfg(test)]
mod tests;
