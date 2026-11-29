//! Secret-preserving filesystem grant carving for discovery launches.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::ToolsListError;

/// answering the protocol handshake.
///
/// Command-tree grants are carved around reserved secret names
/// (`.env`, `.env.*`, `.ssh`, `.gnupg`, `.aws/credentials`): the
/// overlay itself is an Auditor RPC check a discovery child never
/// passes through, and no supported backend can subtract a child from
/// a recursive parent grant — additive Landlock rules and DACL ACEs
/// only widen access. A tree holding a reserved name therefore expands
/// to per-entry grants for everything except the reserved paths
/// (recursively, so deeper secrets carve too); a clean tree keeps its
/// single root grant. A secret still covered by a grant the carve does
/// not own — e.g. a command parent beneath a runtime directory —
/// becomes an explicit `denied_paths` entry, which every backend
/// refuses rather than silently re-allow.
pub(super) fn discovery_policy(
    command: &[String],
    tmpdir: &Path,
    allow_best_effort_lifetime: bool,
) -> Result<crate::policy::Policy, ToolsListError> {
    let mut policy = crate::legislator::self_test_warden::prepare_warden_probe_policy(
        &crate::policy::Policy::default(),
        tmpdir,
        command,
    );
    carve_command_grants(&mut policy, command)?;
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
    Ok(policy)
}

/// Directory entries the secret scan may touch across all command-tree
/// roots — a workload tree larger than this cannot be proven
/// secret-free, so the spawn refuses rather than grant an unproven
/// surface.
pub(super) const SECRET_SCAN_MAX_ENTRIES: usize = 262_144;

/// Grants one command-tree root may produce when it carves around
/// reserved names — a pathological sibling count beside a secret still
/// keeps the ruleset bounded, and over the cap the spawn refuses.
pub(super) const SECRET_CARVE_MAX_GRANTS: usize = 4_096;

/// A plain spelling for a policy-bound path: `canonicalize` returns
/// `\\?\`-verbatim paths on Windows, and every downstream comparison
/// is spelled — the LPAC/deny coverage checks compare literal strings,
/// while `resolve_grant_spelling` skips the prefix when scanning for
/// wildcards (the `?` there is namespace syntax, not a glob). The
/// carve emits only paths reachable beneath the parent, so stripping
/// the prefix keeps the object identity while restoring the form the
/// backends compare.
pub(super) fn plain_spelling(path: &Path) -> PathBuf {
    // Keep the filesystem/enforcement spelling verbatim. Windows `\?\`
    // prefixes are valid path spellings and removing them can shorten or
    // reparse a long/verbatim path; comparison code folds spelling forms
    // into separate keys instead of mutating the path used for policy or I/O.
    path.to_path_buf()
}

/// The directories the probe walk grants for a discovery command — the
/// executable's parent plus the parent of every path-valued argument
/// (the workload's own tree), and any interpreter install prefix the
/// base grants do not already cover. Canonicalized so the probe's
/// `dir/**` spellings and literal parents compare equal through links,
/// then stripped of verbatim prefixes so carved children stay in the
/// spelled form the backends compare.
pub(super) fn command_parent_dirs(command: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(argv0) = command.first()
        && let Ok(resolved) = crate::workload::resolve_command_path(argv0)
        && let Some(parent) = resolved.parent()
    {
        push(&mut dirs, parent);
    }
    for parent in arg_parent_dirs(command) {
        push(&mut dirs, &parent);
    }
    for dir in interpreter_prefix_dirs(command) {
        push(&mut dirs, &dir);
    }
    dirs
}

/// The interpreter install prefixes the discovery sandbox must reach:
/// a `bin`-adjacent executable's stdlib, `site-packages`, or
/// `lib/node_modules` lives in the *sibling* `lib/` tree, which a bare
/// executable-parent grant misses. Both spellings of argv0 contribute —
/// a venv `python` resolves into its base install while the payload
/// packages stay under the spelled venv tree — and a Windows `Scripts`
/// dir is the venv analogue of `bin`. A `bin` already beneath the
/// probe's base grants (`/usr/bin` → `/usr`) yields no prefix: the
/// fixed dirs cover that install tree and carving it would scan the
/// whole root.
/// Whether `path` already sits inside the probe's fixed base grants.
/// Resolution follows the same canonical-parent rule the callers apply,
/// so a `/bin -> /usr/bin` link and a venv `home = /usr/bin` both read
/// as covered rather than becoming scan roots for the whole install.
fn covered_by_probe_base(path: &Path) -> bool {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    crate::legislator::self_test_warden::PROBE_BASE_DIRS
        .iter()
        .any(|root| resolved.starts_with(*root))
}

pub(crate) fn interpreter_prefix_dirs(command: &[String]) -> Vec<PathBuf> {
    fn push_prefix(dirs: &mut Vec<PathBuf>, exe: &Path) {
        let Some(parent) = exe.parent() else {
            return;
        };
        let is_prefix_layout = parent
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("bin") || n == "sbin" || n == "Scripts")
            .unwrap_or(false);
        let Some(prefix) = parent.parent().filter(|_| is_prefix_layout) else {
            return;
        };
        // A `bin` already inside the probe's base grants — `/usr/bin`'s
        // prefix is `/usr` itself — needs no new grant: the fixed dirs
        // cover the whole install tree, and a carve root there would
        // scan it all. Compare the canonical parent so a
        // `/bin -> /usr/bin` link still reads as covered.
        if covered_by_probe_base(parent) {
            return;
        }
        // An empty or root prefix names no install tree — a `/`
        // carve root would scan the entire filesystem.
        if prefix.as_os_str().is_empty() || prefix.parent().is_none() {
            return;
        }
        push(dirs, prefix);
        // A venv names its base install in `pyvenv.cfg` — `home =` is
        // the base's executable dir, and the install prefix sits one
        // level up of a `bin`/`Scripts` spelling (or *is* `home` on
        // Windows, where python.exe lives at the install root). A
        // copied `python.exe` exposes the base nowhere else: without
        // this the child dies at interpreter init with no stdlib.
        if let Some(home) = pyvenv_home(prefix) {
            // `home` is derived metadata, not proof of an install root.
            // Empty and filesystem-root results name no valid prefix and
            // must not become carve roots for the whole filesystem.
            if home.as_os_str().is_empty() || home.parent().is_none() {
                return;
            }
            let home_is_bin = home
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case("bin") || n == "sbin" || n == "Scripts")
                .unwrap_or(false);
            let base = match (home_is_bin, home.parent()) {
                (true, Some(base)) => base,
                _ => home.as_path(),
            };
            // The base install often *is* one of the fixed probe grants
            // (`home = /usr/bin` means `/usr`); carving that prefix would
            // scan a system tree the base grant already covers.
            if !covered_by_probe_base(base) {
                push(dirs, base);
            }
        }
    }
    let mut dirs = Vec::new();
    if let Some(argv0) = command.first() {
        if let Ok(resolved) = crate::workload::resolve_command_path(argv0) {
            push_prefix(&mut dirs, &resolved);
        }
        let spelled = Path::new(argv0);
        if spelled.exists() {
            push_prefix(&mut dirs, spelled);
        }
    }
    dirs
}

/// The `home =` entry of a venv's `pyvenv.cfg` — the directory holding
/// the base install's interpreter. `None` when the file is absent or
/// carries no usable line.
pub(super) fn pyvenv_home(venv_root: &Path) -> Option<PathBuf> {
    const PYVENV_CFG_MAX_BYTES: u64 = 16 * 1024;
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO or device must never park prefix discovery inside open;
        // regular files ignore O_NONBLOCK.
        open.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = open.open(venv_root.join("pyvenv.cfg")).ok()?;
    // fstat the opened object itself — a path swapped after a separate
    // stat cannot substitute a non-regular file for this check.
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut cfg = String::new();
    (&mut file)
        .take(PYVENV_CFG_MAX_BYTES)
        .read_to_string(&mut cfg)
        .ok()?;
    for line in cfg.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "home" {
            let value = value.trim();
            if !value.is_empty() {
                return Some(PathBuf::from(value));
            }
        }
    }
    None
}

/// True when any argument is a relative path that exists — such an
/// arg resolves against the launcher's cwd, so the discovery child
/// must inherit it (and gains getcwd through that arg's `./` grant).
pub(super) fn needs_inherited_cwd(command: &[String]) -> bool {
    command.iter().skip(1).any(|arg| {
        if arg.starts_with('-') {
            return false;
        }
        let path = Path::new(arg);
        path.is_relative() && path.exists()
    })
}

/// The nearest `node_modules` ancestor of each existing path argument.
/// A server entry point under `node_modules/<pkg>/dist/` resolves its
/// dependencies by walking *up* to the shared `node_modules` root —
/// granting only the entry's own package directory leaves its sibling
/// packages (the SDK, transport libs) unreadable inside the sandbox.
pub(super) fn node_modules_roots(command: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for arg in command.iter().skip(1) {
        if arg.starts_with('-') {
            continue;
        }
        let path = Path::new(arg);
        if !path.exists() {
            continue;
        }
        for ancestor in path.ancestors() {
            if ancestor
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n == "node_modules")
                .unwrap_or(false)
            {
                if preserves_probe_deny(ancestor) {
                    push(&mut dirs, ancestor);
                }
                break;
            }
        }
    }
    dirs
}

/// One canonical, verbatim-stripped carve root into `dirs`, deduped.
pub(super) fn push(list: &mut Vec<PathBuf>, dir: &Path) {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let dir = plain_spelling(&dir);
    if !list.contains(&dir) {
        list.push(dir);
    }
}

/// True when a candidate root keeps the probe's deny evidence: a
/// resolved root covering the resolved WARDEN_PROBE_PATH would let the
/// child serve the probe path, so it is rejected from the lists that
/// feed both the policy grants and the discovery carve. Each side
/// falls back to its spelled form when it cannot be resolved — the
/// probe path is a Linux absolute path, so non-Linux hosts compare it
/// as spelled (which never matches their roots).
pub(super) fn preserves_probe_deny(dir: &Path) -> bool {
    let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let probe = Path::new(crate::legislator::self_test::WARDEN_PROBE_PATH);
    let probe = probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf());
    !probe.starts_with(&canonical)
}

/// The argument-parent carve roots alone — the self-test keeps its
/// executable-parent grant untouched but must still carve the argument
/// roots a bare argument's workspace falls under.
pub(crate) fn arg_parent_dirs(command: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for arg in command.iter().skip(1) {
        // Same option guard as the probe walk — a bare `--mode` never
        // names a path, so it earns no carve root.
        if arg.starts_with('-') {
            continue;
        }
        let path = Path::new(arg);
        // The same root rule `prepare_warden_probe_policy` grants —
        // canonical parent for an existing argument, plain parent for
        // a missing one. Any other root leaves its `dir/**` grant
        // outside the carve and back inside the policy.
        let parent = if path.exists() {
            path.canonicalize()
                .ok()
                .and_then(|c| c.parent().map(Path::to_path_buf))
                .or_else(|| path.parent().map(Path::to_path_buf))
        } else if !crate::pathutil::selector_plausible(arg) {
            // Parity with the probe walk: a bare literal such as
            // `stdio` is no path and contributes no carve root.
            None
        } else {
            // A bare argument names a file beside the process — the
            // probe grants the current directory for it, so an empty
            // `parent()` normalizes to `.` for the same carve root.
            path.parent().map(|p| {
                if p.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    p.to_path_buf()
                }
            })
        };
        // Keep parity with the probe walk: a grant covering
        // WARDEN_PROBE_PATH would erase OS-deny evidence.
        if let Some(parent) = parent
            && preserves_probe_deny(&parent)
        {
            push(&mut dirs, &parent);
        }
    }
    for dir in node_modules_roots(command) {
        push(&mut dirs, &dir);
    }
    dirs
}

/// Directories on PATH the child may exec helpers from — server
/// subprocess machinery resolves `git`, `sh`, and friends by PATH, so
/// the runtime surface needs them readable (and, under sandbox-exec,
/// mappable). Entries already beneath the probe's base grants are
/// skipped; a root covering the probe path keeps the deny evidence
/// and is skipped too.
pub(super) fn path_dir_roots() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Some(path) = std::env::var_os("PATH") else {
        return dirs;
    };
    for dir in std::env::split_paths(&path) {
        if !dir.is_dir() || !preserves_probe_deny(&dir) {
            continue;
        }
        if covered_by_probe_base(&dir) {
            continue;
        }
        push(&mut dirs, &dir);
        // Do not widen a PATH entry to its whole toolchain prefix here:
        // that recursive surface cannot be made safe merely because PATH
        // named the `bin` directory. The selected interpreter's own prefix
        // is still derived separately from argv[0], where it can be carved
        // explicitly; helper runtime dependencies outside the probe's base
        // grants are not assumed safe by association with PATH.
    }
    dirs
}

/// The runtime surface a real interpreter needs beyond the command's
/// own tree: [`interpreter_prefix_dirs`] plus [`node_modules_roots`]
/// plus the PATH dirs helper subprocesses resolve from. Shared by the
/// probe-policy grant emission and the carve-root computation so both
/// spell the same set.
pub(crate) fn runtime_grant_dirs(command: &[String]) -> Vec<PathBuf> {
    let mut dirs = interpreter_prefix_dirs(command);
    for dir in node_modules_roots(command) {
        push(&mut dirs, &dir);
    }
    for dir in path_dir_roots() {
        push(&mut dirs, &dir);
    }
    dirs
}

/// True when a `read_only` spelling grants exactly `dir` — `dir`,
/// `dir/**`, or `dir/*` all reduce to the same root the carve
/// replaces.
pub(super) fn grant_names_dir(entry: &str, dir: &Path) -> bool {
    let mut base = entry;
    while let Some(rest) = base.strip_suffix("/**") {
        base = rest;
    }
    while let Some(rest) = base.strip_suffix("/*") {
        base = rest;
    }
    let base_path = Path::new(base);
    if base_path == dir {
        return true;
    }
    match (base_path.canonicalize(), dir.canonicalize()) {
        (Ok(b), Ok(d)) => b == d,
        _ => false,
    }
}

/// Reserved basenames, mirroring the `secret_paths` overlay: `.ssh`
/// and `.gnupg` are reserved as whole directories, `.env` and
/// `.env.*` (minus the documented `.env.example` exclusion) as names,
/// and `credentials` only beneath a `.aws` directory. Names compare
/// ASCII-case-insensitively like the overlay.
pub(super) fn is_reserved_entry_name(name_lower: &str, inside_aws: bool) -> bool {
    name_lower == ".ssh"
        || name_lower == ".gnupg"
        || name_lower == ".env"
        || (name_lower.starts_with(".env.") && name_lower != ".env.example")
        || (inside_aws && name_lower == "credentials")
}

/// A symlink or reparse point: its target resolves outside the
/// spelling's own tree, so a grant on the node never covers it — such
/// entries are skipped entirely rather than granted.
pub(super) fn is_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// One directory's carve outcome. `Clean` records only that no reserved
/// name was found; callers must still not turn it into a recursive grant,
/// because a reserved file could be created after the scan. `Grants`
/// carries the exact-file replacement surface.
pub(super) enum Carve {
    Grants(Vec<PathBuf>),
}

/// Enumerate `dir` recursively and decide which of its entries may be
/// granted. Reserved names are never granted (skipped outright, like
/// symlinks and junctions found *inside* the tree — their targets were
/// never beneath the spelled grant anyway); everything else keeps a
/// literal grant. A reparse point *as the walked root* is an error:
/// the spelled grant would resolve to an unproven target. `secrets`
/// collects every reserved path seen so the caller can deny whatever
/// some other grant still covers.
struct ScanOutcome {
    clean: bool,
    /// Exact non-directory entries encountered by the scan. These are
    /// the only replacement grants a dirty tree may emit: a directory
    /// grant is recursive on every backend and would silently admit a
    /// file added after the scan.
    file_grants: Vec<PathBuf>,
}

/// Recursive scan implementation behind [`carve_dir`]. Even clean
/// subtrees are fully enumerated so that, if any sibling turns out to
/// be reserved, the replacement surface consists only of the exact
/// files present during the scan. Newly created files beneath formerly
/// clean directories then have no grant at all.
fn scan_dir(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    secrets: &mut Vec<PathBuf>,
    deadline: Option<Instant>,
) -> Result<ScanOutcome, String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let empty_or_expired = |expired: bool| {
        if expired {
            Err("carve deadline expired".to_string())
        } else {
            Ok(ScanOutcome {
                clean: true,
                file_grants: Vec::new(),
            })
        }
    };
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        // The root may have vanished between resolution and walk —
        // treat it as clean so the spelled grant does what the old
        // policy did (the backends skip unopenable paths anyway).
        Err(_) => return empty_or_expired(expired()),
    };
    if is_reparse(&meta) {
        return Err(format!(
            "'{}' is a symlink/reparse point — cannot prove the carved tree secret-free",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        return empty_or_expired(expired());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        // An unreadable directory means the scan is incomplete, never
        // proof that the subtree is secret-free. Refuse the carve
        // rather than converting missing evidence into a clean grant.
        Err(e) => return Err(format!("cannot enumerate '{}': {e}", dir.display())),
    };
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    let mut file_grants: Vec<PathBuf> = Vec::new();
    let mut clean = true;
    for entry in entries {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let entry = entry.map_err(|e| format!("cannot enumerate '{}': {e}", dir.display()))?;
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| "secret-path scan budget exhausted".to_string())?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if is_reserved_entry_name(&name, inside_aws) {
            clean = false;
            secrets.push(path);
            continue;
        }
        let meta = match entry.path().symlink_metadata() {
            Ok(m) => m,
            // Unstattable entries (a dangling link, an exotic reparse)
            // get no grant — they cannot be classified safely.
            Err(_) => continue,
        };
        if meta.is_dir() && !is_reparse(&meta) {
            let child = scan_dir(
                &path,
                inside_aws || name == ".aws",
                budget,
                secrets,
                deadline,
            )?;
            clean &= child.clean;
            file_grants.extend(child.file_grants);
        } else if !meta.is_dir() && !is_reparse(&meta) {
            file_grants.push(path);
        }
        // Reparse points and links fall through ungranted — their
        // targets never were beneath the parent grant.
    }
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    Ok(ScanOutcome { clean, file_grants })
}

/// Enumerate `dir` recursively and decide which of its entries may be
/// granted. Reserved names are never granted (skipped outright, like
/// symlinks and junctions found *inside* the tree — their targets were
/// never beneath the spelled grant anyway); everything else keeps a
/// literal grant. A reparse point *as the walked root* is an error:
/// the spelled grant would resolve to an unproven target. `secrets`
/// collects every reserved path seen so the caller can deny whatever
/// some other grant still covers.
pub(super) fn carve_dir(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    secrets: &mut Vec<PathBuf>,
    deadline: Option<Instant>,
) -> Result<Carve, String> {
    let scanned = scan_dir(dir, inside_aws, budget, secrets, deadline)?;
    // Non-recursive exact entries only — even when the scan was clean.
    // Granting a scanned-clean directory would be recursive under
    // Landlock/SBPL/DACLs and would admit files created after this scan
    // proved nothing about them.
    let _clean_evidence_only = scanned.clean;
    Ok(Carve::Grants(scanned.file_grants))
}

/// The nearest `.ssh`/`.gnupg` ancestor that reserves `path` as part
/// of a whole directory. Names compare ASCII-case-insensitively like
/// the secret overlay.
fn reserved_dir_ancestor(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|ancestor| {
            ancestor
                .file_name()
                .map(|n| {
                    let n = n.to_string_lossy().to_ascii_lowercase();
                    n == ".ssh" || n == ".gnupg"
                })
                .unwrap_or(false)
        })
        .map(Path::to_path_buf)
}

/// Whether `path` itself or one of its ancestors is inside a `.aws`
/// directory, the context in which a `credentials` entry is reserved.
fn inside_aws_context(path: &Path) -> bool {
    path.ancestors().any(|ancestor| {
        ancestor
            .file_name()
            .map(|n| n.to_string_lossy().eq_ignore_ascii_case(".aws"))
            .unwrap_or(false)
    })
}

/// Carve one command-tree root so no reserved secret name stays
/// reachable beneath it. Returns the literal grant paths plus every
/// reserved path found (for the coverage deny check).
pub(super) fn carved_grant_paths(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err("secret-scan deadline expired".to_string());
    }
    // A symlink or junction root resolves outside its own spelling —
    // granting `root` wholesale would grant the target's tree,
    // reserved secrets included. Carve must speak of the real tree the
    // backend reaches; a reparse that cannot be resolved fails closed
    // rather than guess (the link could also be re-pointed after this
    // walk). A root that vanished between listing and walk keeps the
    // spelled grant — nothing exists for it to hide.
    let root = match std::fs::symlink_metadata(root) {
        Ok(meta) if is_reparse(&meta) => {
            let resolved = root.canonicalize().map_err(|e| {
                format!(
                    "cannot resolve reparse-point grant root '{}': {e}",
                    root.display()
                )
            })?;
            plain_spelling(&resolved)
        }
        _ => root.to_path_buf(),
    };
    let root = root.as_path();
    // The root's own name is part of the grant too: a root named `.env`
    // (or another reserved entry) must not become a clean-root grant merely
    // because the scanner looked only at its children. Record the root for
    // the deny pass and emit no grant for it.
    if root.file_name().is_some_and(|name| {
        is_reserved_entry_name(
            &name.to_string_lossy().to_ascii_lowercase(),
            inside_aws_context(root.parent().unwrap_or(root)),
        )
    }) {
        return Ok((Vec::new(), vec![root.to_path_buf()]));
    }
    // A root already inside a directory reserved as a whole cannot be
    // carved back into shape: `.ssh/settings` is still part of `.ssh`.
    // Record the reserved ancestor itself so the deny pass can catch a
    // surviving policy grant that covers the whole directory.
    if let Some(reserved) = reserved_dir_ancestor(root) {
        return Ok((Vec::new(), vec![reserved]));
    }
    let mut secrets = Vec::new();
    let inside_aws = inside_aws_context(root);
    let grants = match carve_dir(root, inside_aws, budget, &mut secrets, deadline)? {
        Carve::Grants(g) => g,
    };
    if grants.len() > SECRET_CARVE_MAX_GRANTS {
        return Err(format!(
            "carving '{}' produces {} grants — the tree is too irregular to prove secret-free",
            root.display(),
            grants.len()
        ));
    }
    Ok((grants, secrets))
}

/// Component-wise coverage for resolved paths. `path_covers` compares
/// raw components, but secrets enumerated under a canonicalized parent
/// carry `\\?\` verbatim prefixes while spelled grants may not — fold
/// verbatim prefixes onto their plain spellings (and case-fold, the
/// same rule the filesystem applies) so the comparison never splits on
/// spelling alone.
#[cfg(target_os = "windows")]
pub(super) fn resolved_path_covers(grant: &Path, target: &Path) -> bool {
    use std::path::{Component, Prefix};
    fn fold(p: &Path) -> Vec<String> {
        p.components()
            .map(|c| match c {
                Component::Prefix(pr) => match pr.kind() {
                    Prefix::Disk(b) | Prefix::VerbatimDisk(b) => {
                        format!("\\{}", (b as char).to_ascii_lowercase())
                    }
                    Prefix::UNC(s, n) | Prefix::VerbatimUNC(s, n) => format!(
                        "\\\\{}\\{}",
                        s.to_string_lossy().to_lowercase(),
                        n.to_string_lossy().to_lowercase()
                    ),
                    Prefix::Verbatim(s) | Prefix::DeviceNS(s) => {
                        format!("\\\\.\\{}", s.to_string_lossy().to_lowercase())
                    }
                },
                other => other.as_os_str().to_string_lossy().to_lowercase(),
            })
            .collect()
    }
    let g = fold(grant);
    let t = fold(target);
    t.len() >= g.len() && t[..g.len()] == g[..]
}

#[cfg(not(target_os = "windows"))]
pub(super) fn resolved_path_covers(grant: &Path, target: &Path) -> bool {
    crate::fsoverlap::path_covers(grant, target)
}

/// True when `grant` covers `secret` — on the spelling and on the
/// resolved base, mirroring the Landlock overlap check exactly. The
/// secret side is a real enumerated path, so it canonicalizes
/// directly: `resolve_grant_spelling` would (correctly) refuse a
/// `\\?\` verbatim spelling as carrying a wildcard.
pub(super) fn grant_covers_secret(grant: &str, secret: &Path) -> bool {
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

/// Replace the broad command-parent grants the probe policy spelled —
/// its `dir/**` glob and the literal parent — with carved grants that
/// leave no reserved secret reachable, and deny whatever a surviving
/// grant still covers. A runtime-directory overlap (a command parent
/// beneath `/usr`, say) lands in `denied_paths`, where every backend's
/// own overlap checks refuse the launch rather than silently re-allow
/// the secret.
/// The resolved executable's parent, normalized the way `push`
/// normalizes carve roots — an argument root that lands here doubles
/// as the executable-parent grant and must be preserved, not carved.
pub(super) fn exe_parent_dir(command: &[String]) -> Option<PathBuf> {
    let resolved = crate::workload::resolve_command_path(command.first()?).ok()?;
    let parent = resolved.parent()?;
    let canonical = parent
        .canonicalize()
        .unwrap_or_else(|_| parent.to_path_buf());
    Some(plain_spelling(&canonical))
}

/// Argument roots that coincide with the executable's own parent —
/// preserving them keeps the `dir/**` grant the image needs while
/// their reserved names still feed `denied_paths`.
pub(super) fn shared_exe_roots(command: &[String], arg_roots: &[PathBuf]) -> Vec<PathBuf> {
    let Some(exe_parent) = exe_parent_dir(command) else {
        return Vec::new();
    };
    arg_roots
        .iter()
        .filter(|r| **r == exe_parent)
        .cloned()
        .collect()
}

pub(super) fn carve_command_grants(
    policy: &mut crate::policy::Policy,
    command: &[String],
) -> Result<(), ToolsListError> {
    let args = arg_parent_dirs(command);
    let preserve = shared_exe_roots(command, &args);
    let mut parents = command_parent_dirs(command);
    // `prepare_warden_probe_policy` emits these as recursive runtime
    // grants. They are part of the discovery child's attack surface just
    // like argument roots, so they must be carved by the same scan rather
    // than left broad merely because they came from PATH/interpreters.
    for dir in runtime_grant_dirs(command) {
        push(&mut parents, &dir);
    }
    carve_roots(policy, &parents, &preserve, None)
}

/// The self-test side of the carve: the probe's argument-parent
/// `dir/**` grants leave the same secrets reachable a discovery grant
/// would, so they are carved identically — while its
/// executable-parent grant (which Landlock needs to exec the probe
/// image at all) stays untouched. `deadline` bounds the walk itself:
/// a caller that times out an in-flight scan still stops.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn carve_arg_grants(
    policy: &mut crate::policy::Policy,
    command: &[String],
    deadline: Option<Instant>,
) -> Result<(), ToolsListError> {
    let args = arg_parent_dirs(command);
    let preserve = shared_exe_roots(command, &args);
    carve_roots(policy, &args, &preserve, deadline)
}

pub(super) fn carve_roots(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), ToolsListError> {
    // Transactional by construction: the scan may time out or fail after
    // several roots were processed, and a partially carved policy must
    // never be reusable by a retry. Build the complete replacement first;
    // `policy` is exchanged only after the final deny pass succeeds.
    let mut next = policy.clone();
    next.fs.read_only.retain(|entry| {
        !parents
            .iter()
            .any(|p| grant_names_dir(entry, p) && !preserve.contains(p))
    });
    let mut budget = SECRET_SCAN_MAX_ENTRIES;
    let mut secrets = Vec::new();
    let error = |parent: &Path, detail: String| {
        ToolsListError::ProcessSpawn(io::Error::other(format!(
            "cannot carve a secret-free discovery grant for '{}': {detail}",
            parent.display()
        )))
    };
    for parent in parents {
        let (grants, found) = carved_grant_paths(parent, &mut budget, deadline)
            .map_err(|detail| error(parent, detail))?;
        let keep_parent = preserve.contains(parent)
            && next.fs.read_only.iter().any(|g| grant_names_dir(g, parent));
        if !keep_parent {
            for grant in grants {
                let s = exact_policy_path(&grant).map_err(|detail| error(parent, detail))?;
                if !next.fs.read_only.contains(&s) {
                    next.fs.read_only.push(s);
                }
            }
        }
        secrets.extend(found);
    }
    deny_covered_secrets(&mut next, &secrets, deadline).map_err(|detail| {
        ToolsListError::ProcessSpawn(io::Error::other(format!(
            "cannot finalize secret-free discovery grants: {detail}"
        )))
    })?;
    *policy = next;
    Ok(())
}

/// Exact conversion of a carved native path into the UTF-8 string
/// policy. Lossy substitution is never acceptable for an enforcement
/// spelling: it can rename the object or collapse distinct names. The
/// string policy cannot represent non-Unicode Unix/Windows names, so
/// their presence fails the carve closed instead.
fn exact_policy_path(path: &Path) -> Result<String, String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        format!(
            "path '{}' is not representable exactly as UTF-8 policy text",
            path.display()
        )
    })
}

#[derive(Default)]
struct PrefixNode {
    terminal: bool,
    children: std::collections::HashMap<String, PrefixNode>,
}

/// Component-wise prefix index over policy grant bases. Grants are
/// resolved once while the index is built; each secret is then checked
/// by walking its own components instead of rescanning and re-resolving
/// every grant.
#[derive(Default)]
struct PrefixIndex {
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

fn fold_component(component: &str) -> String {
    if crate::execution::TargetOs::host().paths_case_insensitive() {
        component.to_ascii_lowercase()
    } else {
        component.to_string()
    }
}

/// Lexical components under the host's separator rules, with `.`/`..`
/// folded but no symlink or glob interpretation. This mirrors the
/// validator's component model for non-wildcard spellings.
fn spelling_components(spelling: &str) -> Vec<String> {
    let owned;
    let unified = if crate::execution::TargetOs::host().separates_backslash() {
        owned = spelling.replace('\\', "/");
        owned.as_str()
    } else {
        spelling
    };
    let mut out = Vec::new();
    for component in unified.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(fold_component(other)),
        }
    }
    out
}

fn has_whole_component_wildcard(spelling: &str) -> bool {
    let owned;
    let unified = if crate::execution::TargetOs::host().separates_backslash() {
        owned = spelling.replace('\\', "/");
        owned.as_str()
    } else {
        spelling
    };
    unified
        .split('/')
        .any(|component| component == "*" || component == "**")
}

struct SecretGrantIndex {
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
                let resolved = plain_spelling(&resolved);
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
        let resolved = plain_spelling(&resolved);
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
        let resolved = plain_spelling(&resolved);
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
fn grant_beneath_secret(grant: &str, secret: &Path) -> bool {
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
pub(super) fn deny_covered_secrets(
    policy: &mut crate::policy::Policy,
    secrets: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), String> {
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
