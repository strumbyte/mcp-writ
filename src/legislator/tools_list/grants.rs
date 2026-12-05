//! Secret-preserving filesystem grant carving for discovery launches.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::ToolsListError;
use crate::warden::DiscoveryGrants;

/// The exec-map surface the macOS discovery spawn will derive for this
/// command. The caller resolves the executable image exactly once and
/// threads it through (`resolved_image`), so this planning copy charges
/// byte-pressure estimation for precisely the code-map surface the
/// launch itself will install — a re-resolution observing a different
/// filesystem state cannot diverge the two. An unresolved argv[0]
/// contributes no command-derived roots here — that launch is refused
/// by the caller's own resolution failure before the policy can be
/// used — while the fixed helper/PATH surface still contributes.
#[cfg(target_os = "macos")]
fn discovery_exec_map_dirs(resolved_image: Option<&Path>, command: &[String]) -> Vec<PathBuf> {
    let mut dirs = resolved_image
        .map(|resolved| crate::warden::macos_sandbox::code_map_dirs(resolved, command))
        .unwrap_or_default();
    for dir in ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"] {
        dirs.push(PathBuf::from(dir));
    }
    for dir in path_dir_roots() {
        dirs.push(dir);
    }
    dirs
}

/// Build the filesystem policy for the discovery handshake.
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
    let parents = command_discovery_roots(command, resolved_image);
    for dir in &parents {
        push_discovery_dir_grant(&mut policy.fs.read_only, &format!("{}/**", dir.display()));
    }
    #[cfg(target_os = "macos")]
    let exec_map_dirs = discovery_exec_map_dirs(resolved_image, command);
    #[cfg(not(target_os = "macos"))]
    let exec_map_dirs: Vec<PathBuf> = Vec::new();
    #[cfg(not(any(windows, target_os = "linux")))]
    let preserve = shared_exe_roots(command, &arg_parent_dirs(command), resolved_image);
    // The AppContainer can grant execution on the exact image, even when
    // a payload lives alongside it. A parent ACE would admit future files.
    #[cfg(any(windows, target_os = "linux"))]
    let preserve = [];
    let scopes = carve_roots_with_exec_map(&mut policy, &parents, &preserve, None, &exec_map_dirs)?;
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
/// process. The scan-time secret exclusion is never collapsed — a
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

/// The executable resolution every command-derived root in one planning
/// pass uses. A retained launch resolution always wins; the fresh lookup
/// is only the compatibility path for callers (notably tests and the
/// diagnostic self-test) that never captured one.
fn resolved_command_image(command: &[String], retained: Option<&Path>) -> Option<PathBuf> {
    retained.map(Path::to_path_buf).or_else(|| {
        command
            .first()
            .and_then(|argv0| crate::workload::resolve_command_path(argv0).ok())
    })
}

/// The directories the probe walk grants for a discovery command — the
/// executable's parent plus the parent of every path-valued argument
/// (the workload's own tree), and any interpreter install prefix the
/// base grants do not already cover. Keep the canonical spelling so verbatim
/// components on Windows keep naming the same object during enforcement.
#[cfg(test)]
pub(super) fn command_parent_dirs(command: &[String]) -> Vec<PathBuf> {
    let resolved = resolved_command_image(command, None);
    command_parent_dirs_for_image(command, resolved.as_deref())
}

fn command_image_and_arg_parent_dirs(command: &[String], resolved: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = resolved.and_then(Path::parent) {
        push(&mut dirs, parent);
    }
    for parent in direct_arg_parent_dirs(command) {
        push(&mut dirs, &parent);
    }
    dirs
}

#[cfg(test)]
fn command_parent_dirs_for_image(command: &[String], resolved: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = command_image_and_arg_parent_dirs(command, resolved);
    for dir in interpreter_prefix_dirs_for_image(command, resolved) {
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

fn interpreter_prefix_dirs_for_image(command: &[String], resolved: Option<&Path>) -> Vec<PathBuf> {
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
    if let Some(resolved) = resolved {
        push_prefix(&mut dirs, resolved);
    }
    if let Some(argv0) = command.first() {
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

/// One canonical carve root into `dirs`, deduped.
pub(super) fn push(list: &mut Vec<PathBuf>, dir: &Path) {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if !list.contains(&dir) {
        list.push(dir);
    }
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|entry| entry == value) {
        list.push(value.to_string());
    }
}

/// Directory-glob emission in the same shape as the probe-policy
/// builder's private helper: literal wildcard characters cannot be
/// reduced safely, non-directories never become Landlock rules, and a
/// plain spelling receives its recursive `/**` form. Kept here because
/// discovery deliberately consumes only the probe builder's
/// command-independent skeleton; its command roots are emitted from the
/// retained-resolution vector and then carved away.
fn push_discovery_dir_grant(list: &mut Vec<String>, spec: &str) {
    let mut base = spec.trim();
    while let Some(rest) = base.strip_suffix("/**") {
        base = rest;
    }
    while let Some(rest) = base.strip_suffix("/*") {
        base = rest;
    }
    // A partial-component star is a literal character under the
    // Auditor's wildcard grammar — do not reduce `/a/foo*` to `/a/foo`.
    if base.contains(['*', '?']) {
        return;
    }
    base = base.trim_end_matches('/');
    if base.is_empty() {
        return;
    }
    if !Path::new(base).is_dir() {
        return;
    }
    let glob = if spec.contains('*') {
        spec.to_string()
    } else {
        format!("{base}/**")
    };
    push_unique(list, &glob);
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
fn direct_arg_parent_dirs(command: &[String]) -> Vec<PathBuf> {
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
    dirs
}

#[allow(dead_code)] // production callers are cfg-gated to Linux and the self-test
pub(crate) fn arg_parent_dirs(command: &[String]) -> Vec<PathBuf> {
    let mut dirs = direct_arg_parent_dirs(command);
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
#[cfg(not(windows))]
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
/// own tree: the interpreter install prefixes plus [`node_modules_roots`]
/// plus the PATH dirs helper subprocesses resolve from. Shared by the
/// probe-policy grant emission and the carve-root computation so both
/// spell the same set. An empty argv names no interpreter and no helper
/// resolution surface — probe skeletons built with one must not inherit
/// ambient PATH grants the discovery planner has not derived itself.
pub(crate) fn runtime_grant_dirs(command: &[String]) -> Vec<PathBuf> {
    let resolved = resolved_command_image(command, None);
    runtime_grant_dirs_for_image(command, resolved.as_deref())
}

fn runtime_grant_dirs_for_image(command: &[String], resolved: Option<&Path>) -> Vec<PathBuf> {
    if command.is_empty() {
        return Vec::new();
    }
    let mut dirs = interpreter_prefix_dirs_for_image(command, resolved);
    for dir in node_modules_roots(command) {
        push(&mut dirs, &dir);
    }
    // Windows PATH lookup uses the child token's existing access. Never add
    // DACLs to every installation or OS directory in the parent's PATH.
    // The selected executable, interpreter, and argument trees are granted above.
    #[cfg(not(windows))]
    for dir in path_dir_roots() {
        push(&mut dirs, &dir);
    }
    dirs
}

/// The complete command-derived read-root set discovery emits and then
/// carves. Compute it once with the launch's retained image: executable
/// parent, install prefixes, argument roots, `node_modules` roots, and
/// helper PATH dirs all describe the same launch snapshot.
fn command_discovery_roots(command: &[String], retained: Option<&Path>) -> Vec<PathBuf> {
    let resolved = resolved_command_image(command, retained);
    let mut parents = command_image_and_arg_parent_dirs(command, resolved.as_deref());
    // Interpreter prefixes and node_modules roots already belong to the
    // runtime surface. Taking them only from that single computation
    // prevents two independent filesystem observations of the same tree.
    for dir in runtime_grant_dirs_for_image(command, resolved.as_deref()) {
        push(&mut parents, &dir);
    }
    parents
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

/// Exact files, reserved names, and directories eligible for listing.
#[derive(Debug, Default)]
pub(super) struct CarvedTree {
    pub(super) files: Vec<PathBuf>,
    pub(super) secrets: Vec<PathBuf>,
    /// Entries whose metadata could not be read at all — the scan never
    /// proved them secret-free, so they grant nothing themselves and
    /// seal every ancestor against collapse: a recursive grant would
    /// cover the unproven entry where the exact carve never did.
    pub(super) unscanned: Vec<PathBuf>,
    directories: Vec<PathBuf>,
    directory_identities: Vec<(PathBuf, crate::fspriv::FileIdentity)>,
}

#[cfg(unix)]
fn cap_metadata_identity(meta: &cap_std::fs::Metadata) -> Option<crate::fspriv::FileIdentity> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        Some(crate::fspriv::FileIdentity {
            device: meta.dev(),
            index: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        // Win32 directory enumeration metadata does not expose a file
        // reference through stable Rust. The handle-relative walk below
        // still pins every opened directory; identity comparison is
        // available on unix.
        let _ = meta;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        None
    }
}

#[cfg(any(windows, unix))]
fn std_metadata_identity(meta: &std::fs::Metadata) -> Option<crate::fspriv::FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(crate::fspriv::FileIdentity {
            device: meta.dev(),
            index: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let _ = meta;
        None
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = meta;
        None
    }
}

#[cfg(unix)]
fn cap_is_reparse(meta: &cap_std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
fn cap_dir_identity(dir: &cap_std::fs::Dir) -> Option<crate::fspriv::FileIdentity> {
    let file = dir.try_clone().ok()?.into_std_file();
    crate::fspriv::file_identity(&file).ok()
}

/// Open a scan root as a directory object rather than as a name to be
/// re-resolved later. Windows shares delete with readers and writers,
/// matching the handle-relative child opens below.
#[cfg(any(windows, unix))]
fn open_scan_dir(path: &Path) -> io::Result<(std::fs::File, crate::fspriv::FileIdentity)> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is a reparse point, not a directory", path.display()),
            ));
        }
        let identity = crate::fspriv::file_identity(&file)?;
        Ok((file, identity))
    }
    #[cfg(not(windows))]
    {
        crate::fspriv::open_dir_pinned(path)
    }
}

#[allow(dead_code)] // direct low-level legacy mode is exercised by tests
pub(super) fn carve_dir(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
) -> Result<(), String> {
    carve_dir_missing(dir, inside_aws, budget, tree, deadline, true)
}

#[allow(clippy::too_many_arguments)]
fn carve_dir_missing(
    dir: &Path,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
    missing_is_clean: bool,
) -> Result<(), String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    let empty_or_expired = |expired: bool| {
        if expired {
            Err("carve deadline expired".to_string())
        } else {
            Ok(())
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
        Err(_) if missing_is_clean => return empty_or_expired(expired()),
        Err(_) => {
            tree.unscanned.push(dir.to_path_buf());
            return empty_or_expired(expired());
        }
    };
    if is_reparse(&meta) {
        return Err(format!(
            "'{}' is a symlink/reparse point — cannot prove the carved tree secret-free",
            dir.display()
        ));
    }
    if !meta.is_dir() {
        if !missing_is_clean {
            tree.unscanned.push(dir.to_path_buf());
        }
        return empty_or_expired(expired());
    }
    let expected_identity = std_metadata_identity(&meta);
    let (file, opened_identity) = match open_scan_dir(dir) {
        Ok(opened) => opened,
        Err(e) if missing_is_clean && e.kind() == io::ErrorKind::NotFound => {
            return empty_or_expired(expired());
        }
        Err(e)
            if !missing_is_clean
                && matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
        {
            tree.unscanned.push(dir.to_path_buf());
            return empty_or_expired(expired());
        }
        Err(e) => return Err(format!("cannot open '{}': {e}", dir.display())),
    };
    if let Some(expected_identity) = expected_identity
        && expected_identity != opened_identity
    {
        // The path changed between classification and the pinned open.
        // Scanning the opened object would silently switch trees.
        tree.unscanned.push(dir.to_path_buf());
        return empty_or_expired(expired());
    }
    #[cfg(windows)]
    {
        let mut scan_buffer = vec![0_u64; 8192];
        scan_open_dir_windows(
            file,
            dir.to_path_buf(),
            opened_identity,
            inside_aws,
            budget,
            tree,
            deadline,
            &mut scan_buffer,
        )
    }
    #[cfg(not(windows))]
    {
        let dir_handle = cap_std::fs::Dir::from_std_file(file);
        scan_open_dir(
            dir_handle,
            dir.to_path_buf(),
            opened_identity,
            inside_aws,
            budget,
            tree,
            deadline,
        )
    }
}

/// Enumerate and descend through the same open directory handle. Logical
/// paths are used only for reporting/emission; every filesystem operation
/// beneath the root is relative to the handle of its already opened parent.
#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn scan_open_dir(
    dir_handle: cap_std::fs::Dir,
    logical_dir: PathBuf,
    identity: crate::fspriv::FileIdentity,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
) -> Result<(), String> {
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    let entries = match dir_handle.entries() {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            tree.unscanned.push(logical_dir);
            return if expired() {
                Err("carve deadline expired".to_string())
            } else {
                Ok(())
            };
        }
        Err(e) => {
            return Err(format!("cannot enumerate '{}': {e}", logical_dir.display()));
        }
    };
    tree.directories.push(logical_dir.clone());
    tree.directory_identities
        .push((logical_dir.clone(), identity));
    for entry in entries {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let entry =
            entry.map_err(|e| format!("cannot enumerate '{}': {e}", logical_dir.display()))?;
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| "secret-path scan budget exhausted".to_string())?;
        let name_os = entry.file_name();
        let path = logical_dir.join(&name_os);
        let name = name_os.to_string_lossy().to_ascii_lowercase();
        if is_reserved_entry_name(&name, inside_aws) {
            tree.secrets.push(path);
            continue;
        }
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                tree.unscanned.push(path);
                continue;
            }
        };
        if meta.is_dir() && !cap_is_reparse(&meta) {
            let expected_identity = cap_metadata_identity(&meta);
            let child = match entry.open_dir() {
                Ok(child) => child,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    tree.unscanned.push(path);
                    continue;
                }
                Err(e) => {
                    return Err(format!("cannot open '{}': {e}", path.display()));
                }
            };
            let Some(child_identity) = cap_dir_identity(&child) else {
                tree.unscanned.push(path);
                continue;
            };
            if let Some(expected_identity) = expected_identity
                && expected_identity != child_identity
            {
                tree.unscanned.push(path);
                continue;
            }
            scan_open_dir(
                child,
                path,
                child_identity,
                inside_aws || name == ".aws",
                budget,
                tree,
                deadline,
            )?;
        } else if !meta.is_dir() && !cap_is_reparse(&meta) {
            tree.files.push(path);
        }
        // Reparse points and links fall through ungranted — their
        // targets never were beneath the parent grant.
    }
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn scan_entry_name(
    dir: &std::fs::File,
    buffer: &mut [u64],
) -> io::Result<Option<std::ffi::OsString>> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NAMES_INFORMATION, FileNamesInformation, NtQueryDirectoryFile,
    };
    use windows::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, STATUS_NO_MORE_FILES};
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    loop {
        let mut info = IO_STATUS_BLOCK::default();
        // SAFETY: this synchronous directory handle owns the enumeration
        // cursor. The aligned buffer outlives the call and the returned
        // name length is bounds-checked before it is read.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let status = NtQueryDirectoryFile(
                HANDLE(dir.as_raw_handle() as _),
                None,
                None,
                None,
                &mut info,
                buffer.as_mut_ptr().cast(),
                size_of_val(buffer) as u32,
                FileNamesInformation,
                true,
                None,
                false,
            );
            if status == STATUS_NO_MORE_FILES {
                return Ok(None);
            }
            if !status.is_ok() {
                return Err(io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(status) as i32
                ));
            }
            let offset = std::mem::offset_of!(FILE_NAMES_INFORMATION, FileName);
            if info.Information < offset || info.Information > size_of_val(buffer) {
                return Err(io::Error::other("incomplete Windows directory entry"));
            }
            let entry = buffer.as_ptr().cast::<FILE_NAMES_INFORMATION>();
            let bytes = (*entry).FileNameLength as usize;
            if bytes == 0 || !bytes.is_multiple_of(2) || bytes > info.Information - offset {
                return Err(io::Error::other("invalid Windows directory entry length"));
            }
            let units = std::slice::from_raw_parts(
                std::ptr::addr_of!((*entry).FileName).cast::<u16>(),
                bytes / 2,
            );
            let name = std::ffi::OsString::from_wide(units);
            if name == "." || name == ".." {
                continue;
            }
            if Path::new(&name).file_name() != Some(name.as_os_str()) {
                return Err(io::Error::other("invalid Windows directory entry name"));
            }
            return Ok(Some(name));
        }
    }
}

/// Open one scan child relative to its pinned parent. The final reparse
/// point is opened as an object rather than followed; callers classify the
/// opened handle, so a directory swapped for a junction cannot redirect
/// the walk into a different tree.
#[cfg(windows)]
fn open_scan_child(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    enumerate: bool,
) -> io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
    };
    use windows::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, READ_CONTROL, SYNCHRONIZE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    let mut units: Vec<u16> = name.encode_wide().collect();
    let len = u16::try_from(units.len() * 2).map_err(io::Error::other)?;
    let object_name = UNICODE_STRING {
        Length: len,
        MaximumLength: len,
        Buffer: windows::core::PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(dir.as_raw_handle() as _),
        ObjectName: &object_name,
        ..Default::default()
    };
    let mut opened = HANDLE::default();
    // SAFETY: the single relative name and parent handle outlive the
    // native open. FILE_OPEN_REPARSE_POINT makes a reparse object visible
    // to the classifier instead of traversing it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let status = NtOpenFile(
            &mut opened,
            READ_CONTROL.0
                | FILE_READ_ATTRIBUTES.0
                | SYNCHRONIZE.0
                | if enumerate { FILE_LIST_DIRECTORY.0 } else { 0 },
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
            FILE_OPEN_REPARSE_POINT.0 | FILE_SYNCHRONOUS_IO_NONALERT.0,
        );
        if !status.is_ok() {
            return Err(io::Error::from_raw_os_error(
                RtlNtStatusToDosError(status) as i32
            ));
        }
        Ok(std::fs::File::from_raw_handle(opened.0))
    }
}

/// Windows scan walker. Unlike the locked cap-std Windows `DirEntry`
/// implementation (which re-resolves entries through an ambient parent
/// path), enumeration and every child open stay relative to the pinned
/// parent handle. The first open classifies the object itself; a directory
/// is then reopened for enumeration and identity-checked before descent.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn scan_open_dir_windows(
    dir_handle: std::fs::File,
    logical_dir: PathBuf,
    identity: crate::fspriv::FileIdentity,
    inside_aws: bool,
    budget: &mut usize,
    tree: &mut CarvedTree,
    deadline: Option<Instant>,
    scan_buffer: &mut [u64],
) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let expired = || deadline.is_some_and(|d| Instant::now() >= d);
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    tree.directories.push(logical_dir.clone());
    tree.directory_identities
        .push((logical_dir.clone(), identity));
    let mut enumerated_any = false;
    loop {
        if expired() {
            return Err("carve deadline expired".to_string());
        }
        let name_os = match scan_entry_name(&dir_handle, scan_buffer) {
            Ok(Some(name)) => name,
            Ok(None) => break,
            Err(e) if !enumerated_any && e.kind() == io::ErrorKind::PermissionDenied => {
                tree.directories.pop();
                tree.directory_identities.pop();
                tree.unscanned.push(logical_dir);
                return if expired() {
                    Err("carve deadline expired".to_string())
                } else {
                    Ok(())
                };
            }
            Err(e) => {
                return Err(format!("cannot enumerate '{}': {e}", logical_dir.display()));
            }
        };
        enumerated_any = true;
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| "secret-path scan budget exhausted".to_string())?;
        let path = logical_dir.join(&name_os);
        let name = name_os.to_string_lossy().to_ascii_lowercase();
        if is_reserved_entry_name(&name, inside_aws) {
            tree.secrets.push(path);
            continue;
        }
        let file = match open_scan_child(&dir_handle, &name_os, false) {
            Ok(file) => file,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                tree.unscanned.push(path);
                continue;
            }
            Err(e) => return Err(format!("cannot open '{}': {e}", path.display())),
        };
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                tree.unscanned.push(path);
                continue;
            }
        };
        let attrs = meta.file_attributes();
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            continue;
        }
        if meta.is_dir() {
            let first_identity = match crate::fspriv::file_identity(&file) {
                Ok(identity) => identity,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            let child = match open_scan_child(&dir_handle, &name_os, true) {
                Ok(child) => child,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    tree.unscanned.push(path);
                    continue;
                }
                Err(e) => return Err(format!("cannot open '{}': {e}", path.display())),
            };
            let child_meta = match child.metadata() {
                Ok(meta) => meta,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            let child_identity = match crate::fspriv::file_identity(&child) {
                Ok(identity) => identity,
                Err(_) => {
                    tree.unscanned.push(path);
                    continue;
                }
            };
            if child_identity != first_identity
                || child_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                tree.unscanned.push(path);
                continue;
            }
            scan_open_dir_windows(
                child,
                path,
                child_identity,
                inside_aws || name == ".aws",
                budget,
                tree,
                deadline,
                scan_buffer,
            )?;
        } else {
            tree.files.push(path);
        }
    }
    if expired() {
        return Err("carve deadline expired".to_string());
    }
    Ok(())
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
#[allow(dead_code)] // direct callers keep the legacy irregular-carve refusal
pub(super) fn carved_grant_paths(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
) -> Result<CarvedTree, String> {
    carved_grant_paths_impl(root, budget, deadline, true, true)
}

/// Discovery-root scan mode. A root that cannot even be stat'ed is scan
/// evidence too: overlapping roots can otherwise make the disappearance
/// look clean after an earlier walk already contributed entries. The
/// irregular-exact-carve refusal stays with legacy direct callers; merged
/// planning must first get the opportunity to collapse clean subtrees
/// around a reserved secret.
pub(super) fn carved_grant_paths_for_discovery(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
) -> Result<CarvedTree, String> {
    carved_grant_paths_impl(root, budget, deadline, false, false)
}

fn carved_grant_paths_impl(
    root: &Path,
    budget: &mut usize,
    deadline: Option<Instant>,
    missing_is_clean: bool,
    enforce_irregular_limit: bool,
) -> Result<CarvedTree, String> {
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
        Ok(meta) if is_reparse(&meta) => root.canonicalize().map_err(|e| {
            format!(
                "cannot resolve reparse-point grant root '{}': {e}",
                root.display()
            )
        })?,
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
        return Ok(CarvedTree {
            secrets: vec![root.to_path_buf()],
            ..Default::default()
        });
    }
    // A root already inside a directory reserved as a whole cannot be
    // carved back into shape: `.ssh/settings` is still part of `.ssh`.
    // Record the reserved ancestor itself so the deny pass can catch a
    // surviving policy grant that covers the whole directory.
    if let Some(reserved) = reserved_dir_ancestor(root) {
        return Ok(CarvedTree {
            secrets: vec![reserved],
            ..Default::default()
        });
    }
    let mut tree = CarvedTree::default();
    let inside_aws = inside_aws_context(root);
    carve_dir_missing(
        root,
        inside_aws,
        budget,
        &mut tree,
        deadline,
        missing_is_clean,
    )?;
    if enforce_irregular_limit
        && !tree.secrets.is_empty()
        && tree.files.len() > SECRET_CARVE_MAX_GRANTS
    {
        return Err(format!(
            "carving '{}' produces {} grants — the tree is too irregular to prove secret-free",
            root.display(),
            tree.files.len()
        ));
    }
    Ok(tree)
}

/// Windows overlap comparisons fold components by *typed* prefix kind:
/// a verbatim `\\?\C:` and its plain `C:` spelling name the same object,
/// as do `\\?\UNC\srv\shr` and `\\srv\shr`, so the pair must fold onto
/// one component vector — comparing the raw prefix text would split on
/// spelling alone and miss containment whenever exactly one side is
/// verbatim (canonicalize's output is always verbatim; operator
/// spellings usually are not). Case folds the way the filesystem does.
#[cfg(target_os = "windows")]
fn fold_overlap_components(p: &Path) -> Vec<String> {
    use std::path::{Component, Prefix};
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

/// Component-wise coverage for resolved paths. `path_covers` compares
/// raw components, but secrets enumerated under a canonicalized parent
/// carry `\\?\` verbatim prefixes while spelled grants may not — fold
/// verbatim prefixes onto their plain spellings (and case-fold, the
/// same rule the filesystem applies) so the comparison never splits on
/// spelling alone.
#[cfg(target_os = "windows")]
pub(super) fn resolved_path_covers(grant: &Path, target: &Path) -> bool {
    let g = fold_overlap_components(grant);
    let t = fold_overlap_components(target);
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
#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn exe_parent_dir(command: &[String], retained: Option<&Path>) -> Option<PathBuf> {
    let resolved = resolved_command_image(command, retained)?;
    let parent = resolved.parent()?;
    let canonical = parent
        .canonicalize()
        .unwrap_or_else(|_| parent.to_path_buf());
    Some(canonical)
}

/// Argument roots that coincide with the executable's own parent —
/// preserving them keeps the `dir/**` grant the image needs while
/// their reserved names still feed `denied_paths`.
#[cfg(not(any(windows, target_os = "linux")))]
pub(super) fn shared_exe_roots(
    command: &[String],
    arg_roots: &[PathBuf],
    retained: Option<&Path>,
) -> Vec<PathBuf> {
    let Some(exe_parent) = exe_parent_dir(command, retained) else {
        return Vec::new();
    };
    arg_roots
        .iter()
        .filter(|r| **r == exe_parent)
        .cloned()
        .collect()
}

/// The self-test side of the carve: the probe's argument-parent
/// `dir/**` grants leave the same secrets reachable a discovery grant
/// would, so they are carved identically — while its
/// executable-parent grant is retained when it is a separate root.
/// A shared root supplies exact executable and argument files. `deadline` bounds the walk:
/// a caller that times out an in-flight scan still stops.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn carve_arg_grants(
    policy: &mut crate::policy::Policy,
    command: &[String],
    deadline: Option<Instant>,
) -> Result<DiscoveryGrants, ToolsListError> {
    let args = arg_parent_dirs(command);
    carve_roots(policy, &args, &[], deadline)
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn carve_roots(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_exec_map(policy, parents, preserve, deadline, &[])
}

fn carve_roots_with_exec_map(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    exec_map_dirs: &[PathBuf],
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_limit_and_exec_map(
        policy,
        parents,
        preserve,
        deadline,
        DISCOVERY_EXACT_GRANT_BUDGET,
        exec_map_dirs,
    )
}

/// The emission plan a merged scan produces before any grant is spelled:
/// exact files, directory listings, and the collapsed subtrees selected
/// under budget pressure. Keeping the plan explicit makes the cost model
/// (and its collapse) auditable without touching the policy.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Clone)]
struct CarvePlan {
    /// Exact scanned files — one literal grant each.
    files: std::collections::BTreeSet<PathBuf>,
    /// Scanned directories keeping a listing grant. Collapsed subtrees
    /// stay listed themselves; their strict descendants do not — the
    /// recursive grant already enumerates them.
    directories: std::collections::BTreeSet<PathBuf>,
    /// Secret-free subtrees granted recursively instead of exactly.
    collapsed: Vec<PathBuf>,
    /// Windows fallback input: the exact files first, then the directory
    /// listings each collapsed root replaced. Kept separate from the
    /// emission sets because those sets must carry only the winning form.
    #[cfg(windows)]
    collapsed_exact: std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn filter_unscanned_plan(
    plan: &mut CarvePlan,
    unscanned: &[PathBuf],
    deadline: Option<Instant>,
) -> Result<(), String> {
    if unscanned.is_empty() {
        return Ok(());
    }
    let mut index = std::collections::HashSet::with_capacity(unscanned.len());
    for path in unscanned {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err("carve deadline expired".to_string());
        }
        index.insert(path.clone());
    }
    let filter_set = |set: &mut std::collections::BTreeSet<PathBuf>| -> Result<(), String> {
        let expired = std::cell::Cell::new(false);
        {
            let mut extracting = set.extract_if(.., |path| {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    expired.set(true);
                    true
                } else {
                    path.ancestors().any(|ancestor| index.contains(ancestor))
                }
            });
            for _ in extracting.by_ref() {
                if expired.get() {
                    break;
                }
            }
        }
        if expired.get() {
            return Err("carve deadline expired".to_string());
        }
        Ok(())
    };
    filter_set(&mut plan.files)?;
    filter_set(&mut plan.directories)?;
    Ok(())
}

/// Path components in the shape overlap checks need: root/prefix syntax
/// stays distinct from ordinary components, and case folds exactly the
/// way the host filesystem does. Unlike string prefix matching this
/// never treats `/a/b` as a child of `/a`. Windows folds through the
/// typed-prefix normalization shared with `resolved_path_covers` — a
/// canonicalized scanned path is verbatim while a deny may be spelled
/// plain, and both sides of every comparison pass through this same
/// fold, so the shapes only need to be consistent, not literal.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn overlap_components(path: &Path) -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        fold_overlap_components(path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.components()
            .map(|component| match component {
                std::path::Component::RootDir => "/".to_string(),
                other => fold_component(&other.as_os_str().to_string_lossy()),
            })
            .collect()
    }
}

/// Whether a whole-component glob pattern can intersect `candidate`'s
/// recursive tree, component-wise. Exact paths (no `*`/`**` component)
/// are not answered here — the ancestor pass owns them.
///
/// The recursive grant covers every entry at-or-beneath the candidate,
/// including entries created after the scan, so the question is purely
/// structural: can some path matching the pattern exist at-or-beneath
/// the candidate, or match at-or-above it (the deny then covers the
/// whole collapsed subtree)? The match shapes are a small NFA over the
/// pattern components — `*` consumes exactly one arbitrary component,
/// `**` any number — simulated against the candidate's literal chain:
///
/// - A candidate component contradicting a literal pattern position
///   kills that path through the machine (`root/pkg/docs` against
///   `root/*/private`: the third component would have to be the literal
///   `private`, so nothing beneath `pkg/docs` can ever match — the
///   trees are genuinely disjoint).
/// - Surviving positions after the candidate is consumed always
///   complete: literal tail components can be created by name beneath
///   the candidate, `*` takes any single component, `**` needs none —
///   and the recursive grant covers those future entries.
/// - A position reaching the pattern end partway through the candidate
///   means the pattern matches an ancestor of the candidate — the deny
///   then covers the collapsed subtree itself.
///
/// Uncertainty still seals, never widens: filesystem existence is not
/// second-guessed, only component-shape impossibility unseals.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(super) fn glob_pattern_seals_candidate(candidate: &[String], pattern: &[String]) -> bool {
    if !pattern.iter().any(|c| c == "*" || c == "**") {
        return false;
    }
    // Epsilon closure: a `**` position may also be skipped entirely, so
    // every position following a live `**` is live as well. One forward
    // pass suffices — the closure only propagates toward the end.
    fn close(pattern: &[String], positions: &mut [bool]) {
        for i in 0..pattern.len() {
            if positions[i] && pattern[i] == "**" {
                positions[i + 1] = true;
            }
        }
    }
    let len = pattern.len();
    let mut positions = vec![false; len + 1];
    positions[0] = true;
    close(pattern, &mut positions);
    // A pattern of nothing but `**` matches every path — every candidate
    // intersects.
    if positions[len] {
        return true;
    }
    for component in candidate {
        let mut next = vec![false; len + 1];
        for i in 0..len {
            if !positions[i] {
                continue;
            }
            match pattern[i].as_str() {
                "*" => next[i + 1] = true,
                "**" => next[i] = true,
                literal => {
                    if literal == component {
                        next[i + 1] = true;
                    }
                }
            }
        }
        close(pattern, &mut next);
        if next[len] {
            return true;
        }
        positions = next;
        if !positions.iter().any(|live| *live) {
            return false;
        }
    }
    positions.iter().any(|live| *live)
}

#[cfg(windows)]
fn host_can_write_dac(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .is_ok()
}

/// Directories collapse must never widen over blocked evidence: exact
/// blocked paths seal every scanned ancestor, while glob denies seal
/// every candidate whose recursive tree can intersect the pattern.
/// The blocked set is split once — exact entries drive only the ancestor
/// pass (the candidate comparison never answers them), and preprocessed
/// glob component vectors drive only the intersection pass (their
/// spelling's literal prefix is not evidence: `root` in `root/*/private`
/// seals through the intersection machine exactly when a match can
/// exist, not merely because it is a path prefix of the spelling).
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn sealed_collapse_dirs(
    plan: &CarvePlan,
    blocked: &[PathBuf],
) -> std::collections::HashSet<PathBuf> {
    let mut sealed = std::collections::HashSet::new();
    let mut glob_patterns: Vec<Vec<String>> = Vec::new();
    for b in blocked {
        let components = overlap_components(b);
        if components.iter().any(|c| c == "*" || c == "**") {
            glob_patterns.push(components);
            continue;
        }
        // An exact blocked path seals every directory at or above it:
        // the recursive grant is component-wise indivisible, so even one
        // reserved name in the deepest corner keeps the whole ancestor
        // chain exact.
        for ancestor in b.ancestors() {
            if plan.directories.contains(ancestor) {
                sealed.insert(ancestor.to_path_buf());
            }
        }
        for dir in plan.directories.range(b.clone()..) {
            if !dir.starts_with(b) {
                break;
            }
            sealed.insert(dir.clone());
        }
    }
    #[cfg(windows)]
    for dir in &plan.directories {
        if !host_can_write_dac(dir) {
            for ancestor in dir.ancestors() {
                if plan.directories.contains(ancestor) {
                    sealed.insert(ancestor.to_path_buf());
                }
            }
        }
    }
    if glob_patterns.is_empty() {
        return sealed;
    }
    for dir in &plan.directories {
        let candidate = overlap_components(dir);
        if glob_patterns
            .iter()
            .any(|pattern| glob_pattern_seals_candidate(&candidate, pattern))
        {
            sealed.insert(dir.clone());
        }
    }
    sealed
}

/// Fixed SBPL prologue/epilog cost the discovery plan does not control:
/// deny-default process, system-library, mach, network, and fixed
/// ancestor rules. The renderer's invariant skeleton is about 3.4 KiB
/// when a shallow tmpdir spelling is included; the actual private tmpdir
/// line and its variable-depth ancestor/read chains are charged separately
/// below, so 4 KiB is deliberately conservative rather than a precise
/// base measurement. Discovery builds no network allow rules; every
/// filesystem, discovery, exec-map, and ancestor line that varies with
/// the carve is accounted separately.
#[cfg(target_os = "macos")]
const SBPL_FIXED_PROFILE_BYTES: usize = 4 * 1024;

/// The renderer's own SBPL escaping, leniently: paths carrying control
/// characters the strict form refuses are returned raw. Such a path
/// fails `escape_sbpl_path` at render time whatever the plan looks like,
/// so the estimate for a tree containing one never decides anything —
/// measuring it approximately cannot mislead a launch that will exist.
#[cfg(target_os = "macos")]
fn sbpl_escape_lenient(text: &str) -> String {
    crate::warden::macos_sandbox::escape_sbpl_path(text).unwrap_or_else(|_| text.to_string())
}

/// Byte measurement is `.len()` of the same rule constructors the
/// spawn-side renderer emits — see the constructor block in
/// `macos_sandbox`. The estimate therefore tracks the rendered shape
/// exactly for every line it charges; what remains approximate is only
/// *which* lines exist (the fixed-skeleton margin and the walk-input
/// analysis), never their shape.
#[cfg(target_os = "macos")]
fn sbpl_path_escaped(path: &Path) -> String {
    sbpl_escape_lenient(&path.to_string_lossy())
}

/// The renderer's own canonicalization rule (`canonical_grant_path`):
/// keep stripping on *any* failure, not only a missing component, and
/// fall back to the original spelling when nothing resolves. Shared
/// rather than mirrored so the estimate resolves exactly the paths the
/// renderer will. Keep this separate from the deny-sealing helper,
/// whose missing-only rule is a security comparison rather than an
/// estimate of the renderer's behavior.
#[cfg(target_os = "macos")]
fn canonicalize_sbpl_estimate(spelled: &Path) -> PathBuf {
    PathBuf::from(crate::warden::macos_sandbox::canonical_grant_path(
        &spelled.to_string_lossy(),
    ))
}

/// Canonicalization and symlink facts are stable for one carve-planning
/// pass and otherwise dominate byte re-estimation cost. Cache them across
/// the iterative collapse passes; the scan's proof itself is already a
/// snapshot of the same tree.
#[cfg(target_os = "macos")]
#[derive(Default)]
struct SbplEstimateCache {
    canonical: std::collections::HashMap<PathBuf, PathBuf>,
    symlinks: std::collections::HashMap<PathBuf, bool>,
}

#[cfg(target_os = "macos")]
impl SbplEstimateCache {
    fn canonical(&mut self, path: &Path) -> PathBuf {
        if let Some(cached) = self.canonical.get(path) {
            return cached.clone();
        }
        let resolved = canonicalize_sbpl_estimate(path);
        self.canonical.insert(path.to_path_buf(), resolved.clone());
        resolved
    }

    fn is_symlink(&mut self, path: &Path) -> bool {
        if let Some(cached) = self.symlinks.get(path) {
            return *cached;
        }
        let is_link = std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        self.symlinks.insert(path.to_path_buf(), is_link);
        is_link
    }
}

#[cfg(target_os = "macos")]
fn exact_file_sbpl_bytes(path: &Path, exec_mappable: bool) -> usize {
    crate::warden::macos_sandbox::sbpl_exact_file_rule(&sbpl_path_escaped(path), exec_mappable)
        .len()
}

#[cfg(target_os = "macos")]
fn read_subpath_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_read_subpath_rule(&sbpl_path_escaped(path)).len()
}

#[cfg(target_os = "macos")]
fn collapsed_read_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_collapsed_read_rules(&sbpl_path_escaped(path)).len()
}

#[cfg(target_os = "macos")]
fn directory_sbpl_bytes(path: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_directory_rule(&sbpl_path_escaped(path)).len()
}

/// Index exec-map dirs the way the renderer does: keyed by their spelled
/// (lossy) string, with the value resolved to the kernel-visible path.
#[cfg(target_os = "macos")]
fn sbpl_exec_map_index(
    exec_map_dirs: &[PathBuf],
    cache: &mut SbplEstimateCache,
) -> std::collections::BTreeMap<String, PathBuf> {
    exec_map_dirs
        .iter()
        .map(|dir| {
            let spelled = dir.to_string_lossy().into_owned();
            let canonical = cache.canonical(Path::new(&spelled));
            (spelled, canonical)
        })
        .collect()
}

/// The outermost scanned directories — the same carved-root shape the
/// renderer uses when it narrows derived exec-map grants around a carve.
#[cfg(target_os = "macos")]
fn carved_root_dirs(plan: &CarvePlan) -> Vec<PathBuf> {
    plan.directories
        .iter()
        .filter(|dir| {
            dir.parent()
                .is_none_or(|parent| !plan.directories.contains(parent))
        })
        .cloned()
        .collect()
}

/// Collapsed-tree/file-map intersections, mirroring the renderer: a tree
/// inside a code root intersects in full; a code root inside the tree
/// intersects as that root.
#[cfg(target_os = "macos")]
fn collapsed_exec_intersections(
    collapsed: &Path,
    map_dirs: &std::collections::BTreeMap<String, PathBuf>,
) -> std::collections::BTreeSet<PathBuf> {
    let mut intersections = std::collections::BTreeSet::new();
    for map_dir in map_dirs.values() {
        if collapsed.starts_with(map_dir) {
            intersections.insert(collapsed.to_path_buf());
        } else if map_dir.starts_with(collapsed) {
            intersections.insert(map_dir.clone());
        }
    }
    intersections
}

#[cfg(target_os = "macos")]
fn exec_map_line_bytes(canonical: &Path, exclusions: &[PathBuf]) -> usize {
    let exclusions: Vec<String> = exclusions
        .iter()
        .map(|root| sbpl_path_escaped(root))
        .collect();
    crate::warden::macos_sandbox::sbpl_exec_read_rule(&sbpl_path_escaped(canonical), &exclusions)
        .len()
}

/// One collapsed-tree/code-root intersection's `(allow file-map-executable …)`
/// line.
#[cfg(target_os = "macos")]
fn exec_map_sbpl_bytes(intersection: &Path) -> usize {
    crate::warden::macos_sandbox::sbpl_exec_map_rule(&sbpl_path_escaped(intersection)).len()
}

/// Canonical denied spellings in the renderer's shape. Glob components
/// survive the deepest-existing reattachment just as they do in
/// `canonical_grant_path`.
#[cfg(target_os = "macos")]
fn sbpl_denied_canonical_paths(
    policy: &crate::policy::Policy,
    cache: &mut SbplEstimateCache,
) -> Vec<String> {
    policy
        .fs
        .denied_paths
        .iter()
        .map(|denied| {
            cache
                .canonical(Path::new(denied))
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

/// Whether the renderer suppresses this directory-listing line because a
/// deny already covers the directory.
#[cfg(target_os = "macos")]
fn directory_listing_denied(directory: &Path, denied_canon: &[String]) -> bool {
    let spelled = directory.to_string_lossy();
    denied_canon.iter().any(|denied| {
        crate::policy::validator::covers_or_same_for(
            denied,
            &spelled,
            crate::execution::TargetOs::MacOs,
        )
    })
}

/// Ancestor/symlink metadata lines induced by variable walk inputs. This
/// follows the renderer's two walks: ancestors of the resolved spelling,
/// plus the spelled chain itself with symlink hops promoted to read
/// rules. Inputs outside the carve are few; their resolution is cached.
/// Overlap with fixed system ancestors is not subtracted, keeping this an
/// overestimate rather than ever promising too little text.
#[cfg(target_os = "macos")]
fn estimate_ancestor_sbpl_bytes(walk_inputs: &[String], cache: &mut SbplEstimateCache) -> usize {
    let mut ancestors = std::collections::BTreeSet::new();
    let mut links = std::collections::BTreeSet::new();
    for spelled in walk_inputs {
        let spelled_path = Path::new(spelled);
        let canonical = cache.canonical(spelled_path);
        for ancestor in canonical.ancestors().skip(1) {
            let s = ancestor.to_string_lossy().into_owned();
            if s != "/" {
                ancestors.insert(s);
            }
        }
        for ancestor in spelled_path.ancestors() {
            if ancestor.parent().is_none() {
                continue;
            }
            let s = ancestor.to_string_lossy().into_owned();
            if cache.is_symlink(ancestor) {
                links.insert(s);
            } else if ancestor != spelled_path {
                ancestors.insert(s);
            }
        }
    }
    links
        .iter()
        .map(|s| {
            crate::warden::macos_sandbox::sbpl_read_literal_rule(&sbpl_escape_lenient(s)).len()
        })
        .sum::<usize>()
        + ancestors
            .iter()
            .map(|s| {
                crate::warden::macos_sandbox::sbpl_metadata_literal_rule(&sbpl_escape_lenient(s))
                    .len()
            })
            .sum::<usize>()
}

/// Conservative upper bound of the SBPL text the current carve plan will
/// add to a discovery profile. The line shapes mirror
/// `macos_sandbox::sbpl_profile_for_spawn`; full-profile rendering cannot
/// be reused inside iterative planning because it is a spawn-side builder
/// (and re-stats every walk input for every candidate). Where an exact
/// interaction is launch-dependent, this estimate takes the larger shape:
/// each writable path is charged a possible exec-map carve-out deny.
#[cfg(target_os = "macos")]
fn estimate_discovery_sbpl_bytes(
    policy: &crate::policy::Policy,
    plan: &CarvePlan,
    map_dirs: &std::collections::BTreeMap<String, PathBuf>,
    denied_canon: &[String],
    cache: &mut SbplEstimateCache,
) -> Result<usize, String> {
    let mut len = SBPL_FIXED_PROFILE_BYTES;
    let mut walk_inputs: Vec<String> = Vec::new();
    let carved_roots = carved_root_dirs(plan);

    // The private tmpdir is variable-length and, through a host TMPDIR,
    // variable-depth: it cannot hide inside the fixed-skeleton margin.
    // Charge its own read+write line, feed the spelled chain to the
    // shared ancestor walk, and charge the additional literal directory
    // reads getcwd needs on its canonical ancestor chain.
    {
        // The warden creates its own canonicalized private tmpdir after
        // policy planning, so the exact random suffix is unknowable here.
        // Its shape is not: `mcp-writ-sbx-` plus pid, epoch nanos, and a
        // small counter. A 96-digit suffix is longer than even fixed-width
        // integer components could make the real name, while every
        // ancestor byte is exact for this host's TMPDIR. Charge that upper
        // shape rather than hiding a variable-depth chain in the fixed
        // skeleton margin.
        let host_tmpdir = std::env::temp_dir(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
        let tmpdir_upper =
            canonicalize_deepest(&host_tmpdir.join(format!("mcp-writ-sbx-{}", "9".repeat(96))));
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_read_write_subpath_rule(&sbpl_path_escaped(
                &tmpdir_upper,
            ))
            .len(),
        );
        // The renderer also treats this private dir as a writable member
        // of the exec-in-writable check. Whether an exec root contains it
        // is launch-shape dependent; charge the possible last-match deny.
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_deny_exec_map_rule(&sbpl_path_escaped(
                &tmpdir_upper,
            ))
            .len(),
        );
        for ancestor in tmpdir_upper.ancestors().skip(1) {
            let spelled = ancestor.to_string_lossy().into_owned();
            if spelled != "/" {
                len = len.saturating_add(
                    crate::warden::macos_sandbox::sbpl_read_literal_rule(&sbpl_escape_lenient(
                        &spelled,
                    ))
                    .len(),
                );
            }
        }
        walk_inputs.push(tmpdir_upper.to_string_lossy().into_owned());
    }

    // Derived code-map lines. A carved tree containing the map dir skips
    // that line entirely at render time; a carved root beneath it adds
    // `require-not` text, which must be charged here rather than treated
    // as part of the fixed skeleton.
    for (staged, canonical) in map_dirs {
        if carved_roots.iter().any(|root| canonical.starts_with(root)) {
            continue;
        }
        let exclusions: Vec<PathBuf> = carved_roots
            .iter()
            .filter(|root| root.starts_with(canonical))
            .cloned()
            .collect();
        len = len.saturating_add(exec_map_line_bytes(canonical, &exclusions));
        walk_inputs.push(staged.clone());
    }

    // The renderer iterates the policy vector itself — including any
    // duplicate spellings it already carried — while final emission adds
    // only plan entries absent from that vector. Reproduce that shape
    // exactly rather than charging a mathematical set.
    let mut read_only = policy.fs.read_only.clone();
    let mut read_only_seen: std::collections::HashSet<String> = read_only.iter().cloned().collect();
    for file in &plan.files {
        let spelled = exact_policy_path(file)?;
        if read_only_seen.insert(spelled.clone()) {
            read_only.push(spelled);
        }
    }
    for collapsed in &plan.collapsed {
        let spelled = exact_policy_path(collapsed)?;
        if read_only_seen.insert(spelled.clone()) {
            read_only.push(spelled);
        }
    }
    for spelled in &read_only {
        let path = Path::new(spelled);
        let exact = plan.files.contains(path);
        let collapsed = plan.collapsed.iter().any(|c| c.as_path() == path);
        let canonical = if exact || collapsed {
            spelled.clone()
        } else {
            cache.canonical(path).to_string_lossy().into_owned()
        };
        if exact {
            let exec_mappable = map_dirs
                .values()
                .any(|dir| Path::new(&canonical).starts_with(dir));
            len = len.saturating_add(exact_file_sbpl_bytes(Path::new(&canonical), exec_mappable));
        } else if collapsed {
            len = len.saturating_add(
                crate::warden::macos_sandbox::sbpl_collapsed_read_rules(&sbpl_escape_lenient(
                    &canonical,
                ))
                .len(),
            );
        } else {
            len = len.saturating_add(
                crate::warden::macos_sandbox::sbpl_read_subpath_rule(&sbpl_escape_lenient(
                    &canonical,
                ))
                .len(),
            );
        }
        if collapsed {
            for intersection in collapsed_exec_intersections(Path::new(&canonical), map_dirs) {
                len = len.saturating_add(exec_map_sbpl_bytes(&intersection));
            }
        }
        walk_inputs.push(spelled.clone());
    }

    // Discovery directory-listing lines. The renderer suppresses a
    // directory covered by a deny before emitting or walking it.
    for directory in &plan.directories {
        if directory_listing_denied(directory, denied_canon) {
            continue;
        }
        let spelled = exact_policy_path(directory)?;
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_directory_rule(&sbpl_escape_lenient(&spelled)).len(),
        );
        walk_inputs.push(spelled);
    }

    for spelled in &policy.fs.read_write {
        let canonical = cache
            .canonical(Path::new(spelled))
            .to_string_lossy()
            .into_owned();
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_read_write_subpath_rule(&sbpl_escape_lenient(
                &canonical,
            ))
            .len(),
        );
        // A writable path inside an exec-map scope adds a last-match
        // file-map carve-out. Whether this one does is launch-shape
        // dependent; charging one per writable is the small conservative
        // bound for discovery's fixed writable surface.
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_deny_exec_map_rule(&sbpl_escape_lenient(&canonical))
                .len(),
        );
        walk_inputs.push(spelled.clone());
    }
    for spelled in &policy.fs.executable {
        let canonical = cache
            .canonical(Path::new(spelled))
            .to_string_lossy()
            .into_owned();
        len = len.saturating_add(
            crate::warden::macos_sandbox::sbpl_exec_read_rule(
                &sbpl_escape_lenient(&canonical),
                &[],
            )
            .len(),
        );
        walk_inputs.push(spelled.clone());
    }

    len = len.saturating_add(estimate_ancestor_sbpl_bytes(&walk_inputs, cache));
    Ok(len)
}

/// The exact-estimation inputs a byte-collapse trial needs when the
/// cheap additive bound rejects every candidate. `current_bytes` is the
/// whole-plan estimate the selection loop already computed for the
/// unmodified plan — the same cost model the acceptance decision uses,
/// so a trial saving measured against it can never overestimate what
/// the loop itself will observe after accepting.
#[cfg(target_os = "macos")]
struct ByteReestimate<'a> {
    policy: &'a crate::policy::Policy,
    map_dirs: &'a std::collections::BTreeMap<String, PathBuf>,
    denied_canon: &'a [String],
    cache: &'a mut SbplEstimateCache,
    current_bytes: usize,
}

#[cfg(target_os = "macos")]
impl ByteReestimate<'_> {
    /// The whole-plan byte estimate with `collapse` tentatively applied —
    /// the exact saving the cheap additive bound cannot see (ancestor
    /// metadata lines whose sole walk inputs disappeared with the
    /// collapsed entries) falls out of the same estimator the acceptance
    /// loop re-runs, never from a speculative side calculation.
    fn trial_saving(&mut self, plan: &CarvePlan, collapse: &Path) -> Option<usize> {
        let mut trial = plan.clone();
        apply_collapses(&mut trial, &[collapse.to_path_buf()]);
        let bytes = estimate_discovery_sbpl_bytes(
            self.policy,
            &trial,
            self.map_dirs,
            self.denied_canon,
            self.cache,
        )
        // An unestimable trial proves nothing either way — treat it as
        // no saving rather than speculate; the acceptance loop's own
        // estimate surfaces genuine errors after any accepted collapse.
        .ok()?;
        self.current_bytes
            .checked_sub(bytes)
            .filter(|saving| *saving > 0)
    }
}

/// The lower-bound byte saving a collapse produces, excluding shared
/// ancestor-metadata savings (which depend on sibling paths and are
/// re-measured exactly after each accepted collapse). Exact-file rules,
/// strict-descendant directory listings, the added recursive rule, and
/// collapsed-tree exec intersections are all additive, so upward
/// attribution gives each candidate's bound in one pass. Count-neutral
/// collapses are still byte-positive here: an exact-file rule is 40
/// fixed bytes plus the filename longer than the recursive spelling.
///
/// When the additive bound rejects every candidate the selection is not
/// done: the metadata lines of intermediate chain components vanish with
/// the collapsed entries but never entered the additive saving, so a
/// genuinely positive collapse can hide behind a non-positive bound.
/// The most plausible candidates (largest additive net first, bounded to
/// the first few — deeper chains dominate the missing term) are then
/// re-estimated exactly against the current whole-plan bytes before any
/// rejection, and the first exact-positive one is selected. Candidates
/// beyond the bound stay unexamined — a miss only ever keeps the exact
/// plan for the backend's own oversize refusal, never widens a tree for
/// nothing.
#[cfg(target_os = "macos")]
fn select_byte_collapse(
    plan: &CarvePlan,
    blocked: &[PathBuf],
    preexisting: &dyn Fn(&Path) -> bool,
    count_total: usize,
    grant_limit: usize,
    reestimate: &mut ByteReestimate,
) -> Option<PathBuf> {
    use std::collections::HashMap;
    let map_dirs = reestimate.map_dirs;
    let denied_canon = reestimate.denied_canon;
    let sealed = sealed_collapse_dirs(plan, blocked);
    let mut savings_beneath: HashMap<PathBuf, usize> = HashMap::new();
    let mut count_savings_beneath: HashMap<PathBuf, usize> = HashMap::new();
    for file in &plan.files {
        let exec_mappable = map_dirs.values().any(|dir| file.starts_with(dir));
        let exact = exact_file_sbpl_bytes(file, exec_mappable);
        let saving = if preexisting(file) {
            // A pre-existing same-spelled entry remains as a plain
            // subpath rule after its exact classification collapses away.
            exact.saturating_sub(read_subpath_sbpl_bytes(file))
        } else {
            exact
        };
        let count_saving = usize::from(!preexisting(file));
        for ancestor in file.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(count_saving);
            }
        }
    }
    for directory in &plan.directories {
        let saving = if directory_listing_denied(directory, denied_canon) {
            0
        } else {
            directory_sbpl_bytes(directory)
        };
        for ancestor in directory.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(1);
            }
        }
    }
    // A containing collapse also subsumes nested recursive entries. Their
    // read rules and exec intersections vanish with them; charge both the
    // byte and count sides so the later estimate and the count budget
    // continue to describe the same plan.
    for collapsed in &plan.collapsed {
        let mut saving = collapsed_read_sbpl_bytes(collapsed);
        for intersection in collapsed_exec_intersections(collapsed, map_dirs) {
            saving = saving.saturating_add(exec_map_sbpl_bytes(&intersection));
        }
        let count_saving = usize::from(!preexisting(collapsed));
        for ancestor in collapsed.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                let entry = savings_beneath.entry(ancestor.to_path_buf()).or_default();
                *entry = entry.saturating_add(saving);
                let count_entry = count_savings_beneath
                    .entry(ancestor.to_path_buf())
                    .or_default();
                *count_entry = count_entry.saturating_add(count_saving);
            }
        }
    }
    // Every count-eligible candidate with its additive saving bound, as a
    // signed net against the recursive entry and exec intersections the
    // collapse would add. Non-positive nets are not rejected yet: the
    // bound excludes vanishing ancestor-metadata lines, so the exact
    // trial below gets the final word for the most plausible few.
    let mut candidates: Vec<(i128, PathBuf)> = plan
        .directories
        .iter()
        .filter(|dir| !sealed.contains(*dir) && !plan.collapsed.contains(*dir))
        .filter(|dir| !collapse_has_replaceable_ancestry(dir))
        .filter_map(|dir| {
            let added_count = usize::from(!preexisting(dir));
            let removed_count = count_savings_beneath.get(dir).copied().unwrap_or(0);
            let new_count_total = count_total as i128 + added_count as i128 - removed_count as i128;
            if new_count_total > grant_limit as i128 {
                return None;
            }
            let saved = savings_beneath.get(dir).copied().unwrap_or(0);
            let mut replacement = collapsed_read_sbpl_bytes(dir);
            for intersection in collapsed_exec_intersections(dir, map_dirs) {
                replacement = replacement.saturating_add(exec_map_sbpl_bytes(&intersection));
            }
            // A policy entry that already spells `dir` is reclassified
            // rather than duplicated: its old plain read rule disappears
            // while the two vnode-filtered collapse rules (plus any exec
            // intersection) appear. Charge the signed byte difference;
            // treating the replacement as free can accept a collapse that
            // actually grows the profile.
            let added = if preexisting(dir) {
                replacement as i128 - read_subpath_sbpl_bytes(dir) as i128
            } else {
                replacement as i128
            };
            Some((saved as i128 - added, dir.clone()))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    // The additive bound is exact for everything it charges: a positive
    // net needs no further evidence, and the largest one wins just as it
    // did when non-positive candidates were dropped outright.
    if let Some((net, dir)) = candidates.first()
        && *net > 0
    {
        return Some(dir.clone());
    }
    // The additive bound can hide a positive saving: ancestor-metadata
    // lines for the intermediate chain beneath the candidate vanish with
    // its entries but never entered `saved` (sharing with surviving walk
    // inputs decides each line, which one upward pass cannot attribute).
    // Re-estimate the whole plan with the collapse applied for the most
    // plausible candidates — largest additive net first — and take the
    // first exact-positive one. The trial is the acceptance loop's own
    // cost model measured against the bytes it already computed, so the
    // saving it reports can never exceed what accepting would observe.
    const EXACT_TRIAL_LIMIT: usize = 8;
    for (_, dir) in candidates.iter().take(EXACT_TRIAL_LIMIT) {
        if reestimate.trial_saving(plan, dir).is_some() {
            return Some(dir.clone());
        }
    }
    None
}

/// Fold one newly selected collapse into the emission plan. A later
/// containing collapse subsumes earlier nested selections; dropping those
/// redundant recursive entries is both the correct semantics and the byte
/// accounting the next estimate will use.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn apply_collapses(plan: &mut CarvePlan, collapses: &[PathBuf]) {
    if collapses.is_empty() {
        return;
    }
    for collapse in collapses {
        if plan.collapsed.iter().any(|c| c == collapse) {
            continue;
        }
        plan.collapsed
            .retain(|existing| existing == collapse || !existing.starts_with(collapse));
        plan.collapsed.push(collapse.clone());
    }
    let collapsed_set: std::collections::HashSet<PathBuf> =
        plan.collapsed.iter().cloned().collect();
    #[cfg(windows)]
    {
        let mut exact: std::collections::HashMap<PathBuf, (Vec<PathBuf>, Vec<PathBuf>)> = plan
            .collapsed
            .iter()
            .map(|collapse| (collapse.clone(), (Vec::new(), Vec::new())))
            .collect();
        // Collapse selection rejects nested overlaps, so each exact entry
        // has at most one selected ancestor. One ancestor walk per entry
        // assigns it directly instead of rescanning the whole plan once
        // per collapse.
        for file in &plan.files {
            if let Some(root) = file.ancestors().find(|a| collapsed_set.contains(*a))
                && let Some((files, _)) = exact.get_mut(root)
            {
                files.push(file.clone());
            }
        }
        for directory in &plan.directories {
            if let Some(root) = directory.ancestors().find(|a| collapsed_set.contains(*a))
                && let Some((_, directories)) = exact.get_mut(root)
            {
                directories.push(directory.clone());
            }
        }
        plan.collapsed_exact = exact;
    }
    plan.files
        .retain(|f| !f.ancestors().any(|a| collapsed_set.contains(a)));
    plan.directories.retain(|d| {
        collapsed_set.contains(d) || !d.ancestors().skip(1).any(|a| collapsed_set.contains(a))
    });
}

/// Select secret-free subtrees for hierarchical collapse, largest exact-
/// grant savings first, until `total` fits `grant_limit` or nothing
/// positive-saving remains. A directory is a candidate only when no
/// blocked path (a reserved secret the scan recorded, or a pre-existing
/// policy deny) sits at or beneath it — collapsing there would either
/// re-grant the secret or collide with the deny every backend enforces.
///
/// Savings are exact: collapsing `dir` removes its strict-descendant
/// listings and every exact file beneath it, and costs one recursive
/// grant, so a lone file in a flat directory never "collapses" — the
/// recursive spelling would cost the same resource while widening later
/// additions for nothing.
#[cfg(target_os = "macos")]
fn collapse_has_replaceable_ancestry(dir: &Path) -> bool {
    match crate::fspriv::require_unreplaceable_ancestry(dir) {
        Ok(()) => false,
        // Scanned production roots exist; a synthetic unit-test path may
        // not. Disappearance is already scan evidence, while a permission
        // or ownership failure is the replaceability this gate excludes.
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn collapse_has_replaceable_ancestry(_dir: &Path) -> bool {
    false
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn select_collapses(
    plan: &CarvePlan,
    blocked: &[PathBuf],
    mut total: usize,
    grant_limit: usize,
    costed: &dyn Fn(&Path) -> bool,
    recursive_cost: usize,
    preexisting_recursive_cost: usize,
) -> Vec<PathBuf> {
    use std::collections::{BTreeSet, HashMap, HashSet};
    // Upward attribution: every entry charges each of its ancestors in
    // the scanned set, so `savings` reads directly off the maps. Scan
    // paths share canonical prefix trees, so ancestor membership is
    // gapless — a dir either is or is not in the scanned forest. Only
    // entries that actually cost a grant count toward savings — a file
    // the policy already spells is free, and collapsing it away saves
    // nothing (the same accounting `cost` applies to the plan).
    let mut files_beneath: HashMap<PathBuf, usize> = HashMap::new();
    for file in plan.files.iter().filter(|f| costed(f)) {
        for ancestor in file.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                *files_beneath.entry(ancestor.to_path_buf()).or_default() += 1;
            }
        }
    }
    let mut dirs_beneath: HashMap<PathBuf, usize> = HashMap::new();
    for dir in &plan.directories {
        for ancestor in dir.ancestors().skip(1) {
            if plan.directories.contains(ancestor) {
                *dirs_beneath.entry(ancestor.to_path_buf()).or_default() += 1;
            }
        }
    }
    let sealed = sealed_collapse_dirs(plan, blocked);
    let mut candidates: Vec<(usize, PathBuf)> = plan
        .directories
        .iter()
        .filter(|dir| !sealed.contains(*dir))
        .filter(|dir| !collapse_has_replaceable_ancestry(dir))
        .filter_map(|dir| {
            let savings = files_beneath.get(dir).copied().unwrap_or(0)
                + dirs_beneath.get(dir).copied().unwrap_or(0);
            // The recursive entry replacing those listings + files costs
            // this platform's recursive replacement resources — nothing
            // when the policy already spells it — so net savings is their
            // sum minus that cost. A
            // collapse that cannot lower the real total is rejected:
            // widening later additions for nothing is never a trade.
            let entry_cost = if costed(dir) {
                recursive_cost
            } else {
                preexisting_recursive_cost
            };
            savings
                .checked_sub(entry_cost)
                .filter(|s| *s > 0)
                .map(|s| (s, dir.clone()))
        })
        .collect();
    // Largest-first: ties are broken by path for a deterministic plan.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut accepted: Vec<PathBuf> = Vec::new();
    let mut accepted_set: HashSet<PathBuf> = HashSet::new();
    // Path ordering is component-wise, so a directory's descendants are
    // contiguous in this set. That makes an already accepted collapse
    // inside a later containing candidate cheap to find.
    let mut accepted_order: BTreeSet<PathBuf> = BTreeSet::new();
    for (savings, dir) in candidates {
        if total <= grant_limit {
            break;
        }
        // Candidates beneath an accepted collapse are already covered.
        // A child can sort before its parent when their replacement costs
        // differ; the parent's initial savings then double-count entries
        // the child already removed. Reject that containing candidate
        // rather than widening the tree on overlapping savings. Disjoint
        // candidates remain independent and eligible.
        let contains_accepted = accepted_order
            .range(dir.clone()..)
            .next()
            .is_some_and(|accepted| accepted.starts_with(&dir));
        if contains_accepted || dir.ancestors().skip(1).any(|a| accepted_set.contains(a)) {
            continue;
        }
        accepted_set.insert(dir.clone());
        accepted_order.insert(dir.clone());
        accepted.push(dir);
        total = total.saturating_sub(savings);
    }
    accepted
}

/// Platform-flavored budget-refusal detail. Linux and Windows absorb
/// large exact carves, so crossing their budget is a genuine resource
/// bound; macOS crosses it because the seatbelt profile compiler cannot
/// physically compile the exact tree — naming the ceiling matters more
/// than naming the count, because the pre-collapse failure mode was a
/// `sandbox-exec` that hangs forever with no diagnostic at all.
#[cfg(target_os = "macos")]
fn grant_budget_detail(grant_limit: usize) -> String {
    format!(
        "discovery requires more than {grant_limit} filesystem grants even after \
         collapsing every secret-free directory tree — the exact-grant plan cannot \
         be safely collapsed further"
    )
}
/// See the macOS sibling.
#[cfg(not(target_os = "macos"))]
fn grant_budget_detail(grant_limit: usize) -> String {
    format!("discovery requires more than {grant_limit} filesystem grants")
}

/// Canonicalize as much of `spelled` as exists, reattaching the
/// unresolved suffix: `canonicalize` fails the whole path when any
/// component is missing, but a deny naming a not-yet-created leaf
/// still covers that leaf once it exists — collapsing a scanned
/// ancestor would grant it. Only absence components are stripped;
/// any other resolution failure (a permission error mid-chain) falls
/// back to the spelling as-is, which simply never matches a scanned
/// path — the fail-safe direction.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn canonicalize_deepest(spelled: &Path) -> PathBuf {
    // A wildcard component is not a filesystem name. Resolve the literal
    // prefix before the first whole-component wildcard as a path, then
    // reattach the glob suffix lexically. Windows reports a wildcard in
    // the middle of a path as an invalid name rather than a missing leaf,
    // so the error-driven strip loop below otherwise leaves a junctioned
    // deny spelling unresolved and unable to seal its canonical candidate.
    let mut literal_prefix = PathBuf::new();
    let mut glob_suffix = Vec::new();
    let mut in_glob = false;
    for component in spelled.components() {
        let text = component.as_os_str().to_string_lossy();
        if !in_glob && (text == "*" || text == "**") {
            in_glob = true;
        }
        if in_glob {
            glob_suffix.push(component.as_os_str().to_os_string());
        } else {
            literal_prefix.push(component);
        }
    }
    if in_glob {
        let mut out = canonicalize_deepest(&literal_prefix);
        for component in glob_suffix {
            out.push(component);
        }
        return out;
    }
    let mut suffix = Vec::new();
    let mut cursor = spelled;
    loop {
        match cursor.canonicalize() {
            Ok(canon) => {
                let mut out = canon;
                for component in suffix.iter().rev() {
                    out.push(component);
                }
                return out;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return spelled.to_path_buf();
                };
                suffix.push(name.to_os_string());
                cursor = cursor.parent().unwrap_or(Path::new(""));
            }
            Err(_) => return spelled.to_path_buf(),
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn merge_scanned_directory_identities(
    merged: &mut std::collections::HashMap<PathBuf, crate::fspriv::FileIdentity>,
    tree: &CarvedTree,
) -> Result<(), String> {
    for (directory, identity) in &tree.directory_identities {
        match merged.entry(directory.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                if *entry.get() != *identity {
                    return Err(format!(
                        "overlapping scans disagree about the identity of '{}'",
                        directory.display()
                    ));
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(*identity);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn carve_roots_with_limit(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    grant_limit: usize,
) -> Result<DiscoveryGrants, ToolsListError> {
    carve_roots_with_limit_and_exec_map(policy, parents, preserve, deadline, grant_limit, &[])
}

fn carve_roots_with_limit_and_exec_map(
    policy: &mut crate::policy::Policy,
    parents: &[PathBuf],
    preserve: &[PathBuf],
    deadline: Option<Instant>,
    grant_limit: usize,
    _exec_map_dirs: &[PathBuf],
) -> Result<DiscoveryGrants, ToolsListError> {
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
    // Scan every root before planning any grant: collapsibility is a
    // property of the *merged* secret evidence — overlapping roots mean a
    // secret recorded by one root's walk can sit beneath a clean subtree
    // of another, and neither scan alone proves that corner clean.
    let mut trees = Vec::new();
    let mut unscanned = Vec::new();
    for parent in parents {
        let tree = carved_grant_paths_for_discovery(parent, &mut budget, deadline)
            .map_err(|detail| error(parent, detail))?;
        secrets.extend(tree.secrets.iter().cloned());
        unscanned.extend(tree.unscanned.iter().cloned());
        trees.push((parent, tree));
    }
    let mut preserved_scan_incomplete = std::collections::HashSet::new();
    for parent in parents {
        if !preserve.contains(parent) {
            continue;
        }
        if unscanned
            .iter()
            .any(|path| path.starts_with(parent) || parent.starts_with(path))
        {
            preserved_scan_incomplete.insert(parent.clone());
            next.fs
                .read_only
                .retain(|entry| !grant_names_dir(entry, parent));
        }
    }

    // Merge the emissions exactly the way the per-root loop deduplicated
    // them: a file scanned through two overlapping roots is one grant,
    // a directory listed once stays listed once.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut plan = CarvePlan {
        files: Default::default(),
        directories: Default::default(),
        collapsed: Vec::new(),
        #[cfg(windows)]
        collapsed_exact: std::collections::HashMap::new(),
    };
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let mut merged_files: std::collections::BTreeSet<PathBuf> = Default::default();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut scanned_directory_identities = std::collections::HashMap::new();
    for (parent, tree) in trees {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        merge_scanned_directory_identities(&mut scanned_directory_identities, &tree)
            .map_err(|detail| error(parent, detail))?;
        let keep_parent = preserve.contains(parent)
            && !preserved_scan_incomplete.contains(parent)
            && next.fs.read_only.iter().any(|g| grant_names_dir(g, parent));
        if keep_parent {
            continue;
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            for directory in &tree.directories {
                exact_policy_path(directory).map_err(|detail| error(parent, detail))?;
                plan.directories.insert(directory.clone());
            }
            for file in &tree.files {
                exact_policy_path(file).map_err(|detail| error(parent, detail))?;
                plan.files.insert(file.clone());
            }
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = parent;
            merged_files.extend(tree.files);
        }
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        let parent = parents
            .first()
            .map_or_else(|| Path::new(""), |p| p.as_path());
        filter_unscanned_plan(&mut plan, &unscanned, deadline)
            .map_err(|detail| error(parent, detail))?;

        // The grant count the plan costs: one per distinct directory
        // listing, one per exact file the policy does not already spell,
        // plus one per collapsed subtree's recursive entry. Files already
        // covered by a pre-existing grant cost nothing — same rule the
        // streaming emission applied.
        let seen: std::collections::HashSet<String> = next.fs.read_only.iter().cloned().collect();
        let uncosted = |path: &Path| exact_policy_path(path).is_ok_and(|s| seen.contains(&s));
        // Windows retains both the ACL object and its recursive access
        // verification handle for a collapsed tree. Other backends spend
        // one rule for the same plan entry.
        let collapsed_cost = if cfg!(windows) { 2 } else { 1 };
        // A collapsed spelling already present in policy is not free on
        // Windows: without collapse it would have been one ordinary ACL
        // grant, while the recursive form adds the pre-resume verification
        // handle. Charge only that marginal handle here; the ACL grant
        // itself was already part of the non-discovery policy surface.
        let uncosted_collapsed_cost = if cfg!(windows) { 1 } else { 0 };
        let cost = |plan: &CarvePlan| -> usize {
            plan.directories.len()
                + plan.files.iter().filter(|f| !uncosted(f)).count()
                + plan
                    .collapsed
                    .iter()
                    .map(|c| {
                        if uncosted(c) {
                            uncosted_collapsed_cost
                        } else {
                            collapsed_cost
                        }
                    })
                    .sum::<usize>()
        };
        // Blocked paths: the merged secret evidence plus every deny
        // the policy already carries — a recursive grant covering
        // either would re-allow it. Scanned paths are canonical, so
        // a deny spelled through a symlinked ancestor must compare
        // in the same shape — resolved best-effort, with the
        // spelling itself as the fallback for spellings nothing can
        // resolve (glob components resolve to nothing and simply
        // never match a scanned path, which is the fail-safe
        // direction). A missing leaf does not make the deny
        // irrelevant: the recursive grant covers entries created
        // after the scan, so a forward-looking deny inside the tree
        // must still seal it — resolution therefore reattaches the
        // missing suffix to the deepest existing ancestor.
        // Entries the scan itself could not stat block exactly the
        // same way: their subtree was never proven secret-free.
        let mut blocked: Vec<PathBuf> = secrets.clone();
        blocked.extend(unscanned.iter().cloned());
        let mut total = cost(&plan);
        // Deny resolution touches the filesystem; keep the historical
        // count-only platforms free of that work when no count pressure
        // applies. macOS always needs the blocked set for its byte pass.
        if total > grant_limit || cfg!(target_os = "macos") {
            blocked.extend(
                next.fs
                    .denied_paths
                    .iter()
                    .map(|d| canonicalize_deepest(Path::new(d))),
            );
        }
        if total > grant_limit {
            let costed = |path: &Path| !uncosted(path);
            let collapses = select_collapses(
                &plan,
                &blocked,
                total,
                grant_limit,
                &costed,
                collapsed_cost,
                uncosted_collapsed_cost,
            );
            apply_collapses(&mut plan, &collapses);
            total = cost(&plan);
            if total > grant_limit {
                let parent = parents
                    .first()
                    .map_or_else(|| Path::new(""), |p| p.as_path());
                return Err(error(parent, grant_budget_detail(grant_limit)));
            }
        }
        // macOS has a second, physical budget: the count of entries can
        // fit while their SBPL text cannot compile. The count pass above
        // remains unchanged; this pass only adds further collapses when
        // the renderer-shaped byte estimate crosses the seatbelt ceiling.
        // Each iteration re-estimates the whole plan, so shared ancestor
        // savings and subsumed nested collapses are accounted exactly in
        // the accepted state rather than accumulated speculatively.
        #[cfg(target_os = "macos")]
        {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(error(parent, "carve deadline expired".to_owned()));
            }
            let ceiling = crate::warden::macos_sandbox::SBPL_COMPILE_CEILING_BYTES;
            let mut estimate_cache = SbplEstimateCache::default();
            let map_dirs = sbpl_exec_map_index(_exec_map_dirs, &mut estimate_cache);
            let denied_canon = sbpl_denied_canonical_paths(&next, &mut estimate_cache);
            let mut profile_bytes = estimate_discovery_sbpl_bytes(
                &next,
                &plan,
                &map_dirs,
                &denied_canon,
                &mut estimate_cache,
            )
            .map_err(|detail| error(parent, detail))?;
            while profile_bytes > ceiling {
                let collapse = {
                    let mut reestimate = ByteReestimate {
                        policy: &next,
                        map_dirs: &map_dirs,
                        denied_canon: &denied_canon,
                        cache: &mut estimate_cache,
                        current_bytes: profile_bytes,
                    };
                    select_byte_collapse(
                        &plan,
                        &blocked,
                        &uncosted,
                        total,
                        grant_limit,
                        &mut reestimate,
                    )
                };
                let Some(collapse) = collapse else {
                    break;
                };
                apply_collapses(&mut plan, &[collapse.to_path_buf()]);
                total = cost(&plan);
                profile_bytes = estimate_discovery_sbpl_bytes(
                    &next,
                    &plan,
                    &map_dirs,
                    &denied_canon,
                    &mut estimate_cache,
                )
                .map_err(|detail| error(parent, detail))?;
            }
            // Exhaustion is deliberately not a new legislator-side
            // refusal. The remaining exact entries are the most precise
            // evidence for the backend's existing oversize-profile
            // error, and `sbpl_profile_for_spawn` stays the authoritative
            // fail-closed gate at the real compile ceiling.
        }
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let mut scopes = DiscoveryGrants::default();
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let scopes = DiscoveryGrants::default();
    let mut seen: std::collections::HashSet<String> = next.fs.read_only.iter().cloned().collect();
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        for directory in &plan.directories {
            scopes.directories.insert(directory.clone());
        }
        scopes.collapsed = plan.collapsed.iter().cloned().collect();
        #[cfg(windows)]
        {
            scopes.collapsed_exact = plan.collapsed_exact.clone();
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        for collapse in &plan.collapsed {
            let Some(identity) = scanned_directory_identities.get(collapse) else {
                return Err(error(
                    collapse,
                    "collapsed directory scan identity missing".to_owned(),
                ));
            };
            scopes
                .collapsed_identities
                .insert(collapse.clone(), *identity);
        }
        // Collapsed subtrees spell their recursive grant first — emission
        // order is cosmetic, but a stable one keeps profiles diffable.
        for collapse in &plan.collapsed {
            let s = exact_policy_path(collapse).map_err(|detail| error(collapse, detail))?;
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
        for grant in &plan.files {
            let s = exact_policy_path(grant).map_err(|detail| error(grant, detail))?;
            scopes.files.insert(grant.clone());
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        // No backend on this target tracks grant granularity — enforce
        // the budget on the merged exact files directly.
        let cost = merged_files
            .iter()
            .filter(|f| exact_policy_path(f).is_ok_and(|s| !seen.contains(&s)))
            .count();
        if cost > grant_limit {
            let parent = parents
                .first()
                .map_or_else(|| Path::new(""), |p| p.as_path());
            return Err(error(parent, grant_budget_detail(grant_limit)));
        }
        for grant in &merged_files {
            let s = exact_policy_path(grant).map_err(|detail| error(grant, detail))?;
            if seen.insert(s.clone()) {
                next.fs.read_only.push(s);
            }
        }
    }
    // Linux READ_DIR is inherited. Keep clean siblings listable without
    // granting enumeration through an ancestor of a reserved directory.
    #[cfg(target_os = "linux")]
    for secret in &secrets {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(error(secret, "carve deadline expired".to_owned()));
        }
        if !secret.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
            for parent in secret.ancestors() {
                scopes.directories.remove(parent);
            }
        }
    }
    // An unscanned entry may itself be a directory whose contents were never
    // proven. Treat it like a reserved directory: Landlock READ_DIR inherits
    // beneath the grant, so its ancestors cannot stay listable. Entries in
    // disjoint scanned subtrees keep their own listing grants.
    #[cfg(target_os = "linux")]
    for path in &unscanned {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(error(path, "carve deadline expired".to_owned()));
        }
        for parent in path.ancestors() {
            scopes.directories.remove(parent);
        }
    }
    deny_covered_secrets(&mut next, &secrets, deadline).map_err(|detail| {
        ToolsListError::ProcessSpawn(io::Error::other(format!(
            "cannot finalize secret-free discovery grants: {detail}"
        )))
    })?;
    // The deadline bounds the whole carve, not just the walk: a scan
    // that finished inside its budget still must not commit grants
    // whose planning and coverage pass ran past the caller's limit —
    // the secret list being empty skips those passes' own checks.
    if deadline.is_some_and(|d| Instant::now() >= d) {
        let parent = parents
            .first()
            .map_or_else(|| Path::new(""), |p| p.as_path());
        return Err(error(parent, "carve deadline expired".to_owned()));
    }
    *policy = next;
    Ok(scopes)
}

/// Exact conversion of a carved native path into the UTF-8 string
/// policy. Lossy substitution is never acceptable for an enforcement
/// spelling: it can rename the object or collapse distinct names. The
/// string policy cannot represent non-Unicode Unix/Windows names, so
/// their presence fails the carve closed instead.
fn exact_policy_path(path: &Path) -> Result<String, String> {
    let text = path.to_str().ok_or_else(|| {
        format!(
            "path '{}' is not representable exactly as UTF-8 policy text",
            path.display()
        )
    })?;
    if crate::fsoverlap::glob_base(text) != Some(text) {
        return Err(format!(
            "path '{text}' contains a policy wildcard component"
        ));
    }
    Ok(text.to_owned())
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

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod identity_merge_tests {
    use super::*;

    fn identity(index: u64) -> crate::fspriv::FileIdentity {
        crate::fspriv::FileIdentity { device: 7, index }
    }

    #[test]
    fn overlapping_scan_identities_must_agree() {
        let directory = PathBuf::from("scan-root");
        let first = identity(10);
        let second = identity(11);
        let mut merged = std::collections::HashMap::new();
        let mut same = CarvedTree::default();
        same.directory_identities.push((directory.clone(), first));
        assert!(merge_scanned_directory_identities(&mut merged, &same).is_ok());
        assert!(merge_scanned_directory_identities(&mut merged, &same).is_ok());
        assert_eq!(merged.get(&directory), Some(&first));

        let mut replaced = CarvedTree::default();
        replaced
            .directory_identities
            .push((directory.clone(), second));
        let err = merge_scanned_directory_identities(&mut merged, &replaced).unwrap_err();
        assert!(
            err.contains("overlapping scans disagree"),
            "unexpected error: {err}"
        );
        assert_eq!(merged.get(&directory), Some(&first));
    }

    #[test]
    fn collapse_selection_uses_the_platform_recursive_replacement_cost() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let plan = CarvePlan {
            files: [root.join("a.txt"), root.join("b.txt")]
                .into_iter()
                .collect(),
            directories: [root.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        let costed = |_: &Path| true;

        assert!(
            select_collapses(&plan, &[], 3, 2, &costed, 1, 0).contains(&root),
            "a one-resource recursive grant saves one entry here"
        );
        assert!(
            select_collapses(&plan, &[], 3, 2, &costed, 2, 1).is_empty(),
            "a two-resource recursive grant only ties the two exact files"
        );
    }

    fn collapse_fixture_files(dir: &Path, stem: &str, count: usize) -> Vec<PathBuf> {
        std::fs::create_dir_all(dir).unwrap();
        (0..count)
            .map(|index| {
                let file = dir.join(format!("{stem}-{index}.txt"));
                std::fs::write(&file, b"x").unwrap();
                file
            })
            .collect()
    }

    #[test]
    fn collapse_selection_charges_a_free_child_consistently_when_choosing_its_parent() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let child = root.join("child");
        let child_files = collapse_fixture_files(&child, "child", 4);
        let plan = CarvePlan {
            files: child_files.into_iter().collect(),
            directories: [root.clone(), child.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        let costed = |path: &Path| path != child;

        let collapses = select_collapses(&plan, &[], 100, 0, &costed, 2, 1);
        assert_eq!(collapses, vec![root]);
    }

    #[test]
    fn collapse_selection_accepts_a_parent_before_its_contents() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let child = root.join("child");
        let mut files = collapse_fixture_files(&child, "child", 4);
        files.extend(collapse_fixture_files(&root, "root", 3));
        let plan = CarvePlan {
            files: files.into_iter().collect(),
            directories: [root.clone(), child.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        let costed = |path: &Path| path != child;

        let collapses = select_collapses(&plan, &[], 100, 0, &costed, 2, 1);
        assert_eq!(collapses, vec![root]);
    }

    #[test]
    fn collapse_selection_keeps_disjoint_candidates_eligible() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let first = root.join("first");
        let second = root.join("first-sibling");
        let mut files = collapse_fixture_files(&first, "first", 3);
        files.extend(collapse_fixture_files(&second, "second", 3));
        let plan = CarvePlan {
            files: files.into_iter().collect(),
            directories: [first.clone(), second.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        let costed = |_: &Path| true;

        let collapses = select_collapses(&plan, &[], 100, 0, &costed, 2, 1);
        assert_eq!(collapses.len(), 2);
        assert!(collapses.contains(&first));
        assert!(collapses.contains(&second));
    }

    #[test]
    fn collapse_selection_charges_preexisting_replacement_cost() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let first = root.join("first");
        let second = root.join("second");
        let mut files = collapse_fixture_files(&first, "first", 3);
        files.extend(collapse_fixture_files(&second, "second", 3));
        let plan = CarvePlan {
            files: files.into_iter().collect(),
            directories: [first.clone(), second.clone()].into_iter().collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        let costed = |path: &Path| path != first && path != second;

        // Each pre-existing root still adds the one Windows verification
        // handle, so the correct saving is two entries per collapse. With
        // total 4 and limit 1, selection must continue to the second
        // disjoint collapse instead of stopping after an uncharged first
        // replacement appears to fit.
        let collapses = select_collapses(&plan, &[], 4, 1, &costed, 2, 1);
        assert_eq!(collapses.len(), 2);
        assert!(collapses.contains(&first));
        assert!(collapses.contains(&second));
    }

    #[test]
    fn unscanned_filter_excludes_subtrees_and_honors_the_deadline() {
        let denied = PathBuf::from("root/denied");
        let sibling = PathBuf::from("root/sibling.txt");
        let prefix_sibling = PathBuf::from("root/denied.txt");
        let mut plan = CarvePlan {
            files: [
                denied.join("payload.txt"),
                sibling.clone(),
                prefix_sibling.clone(),
            ]
            .into_iter()
            .collect(),
            directories: [denied.clone(), PathBuf::from("root/other")]
                .into_iter()
                .collect(),
            collapsed: Vec::new(),
            #[cfg(windows)]
            collapsed_exact: std::collections::HashMap::new(),
        };
        filter_unscanned_plan(&mut plan, std::slice::from_ref(&denied), None).unwrap();
        assert!(!plan.files.contains(&denied.join("payload.txt")));
        assert!(plan.files.contains(&sibling));
        assert!(plan.files.contains(&prefix_sibling));
        assert_eq!(plan.files.len(), 2);
        assert!(!plan.directories.contains(&denied));
        assert!(plan.directories.contains(&PathBuf::from("root/other")));

        let past = Instant::now() - std::time::Duration::from_secs(1);
        let err = filter_unscanned_plan(&mut plan, &[denied], Some(past)).unwrap_err();
        assert!(err.contains("deadline"), "{err}");
    }
}

/// Synthetic byte-collapse selection trials. The paths are deliberately
/// nonexistent: resolution falls back to the spelling deterministically
/// and nothing is a symlink, so the estimator's arithmetic — not the
/// host filesystem — decides every expectation. The shape under test is
/// a single deep chain beneath a scan root a secret seal keeps
/// uncollapsible: every chain directory is inflated additive-negative by
/// synthetic exec-map roots nested at the chain bottom (their lines are
/// skipped under the carved root, but each one prices into the
/// intersections a recursive grant would have to narrow around), while
/// the ancestor-metadata lines of the chain components — which no
/// additive saving can attribute — vanish only when the collapse
/// actually happens.
#[cfg(all(test, target_os = "macos"))]
mod byte_collapse_tests {
    use super::*;
    use std::path::PathBuf;

    fn chain_dir(depth: usize) -> PathBuf {
        let mut dir = PathBuf::from("/synth/root");
        for level in 1..=depth {
            dir.push(format!("c{level}"));
        }
        dir
    }

    /// `/synth/root` plus the chain `c1..c5`, one exact file at the
    /// bottom, and a secret sealing the scan root alone — every chain
    /// directory stays a collapse candidate.
    fn chain_plan() -> CarvePlan {
        let mut directories = std::collections::BTreeSet::new();
        directories.insert(PathBuf::from("/synth/root"));
        for depth in 1..=5 {
            directories.insert(chain_dir(depth));
        }
        let mut files = std::collections::BTreeSet::new();
        files.insert(chain_dir(5).join("mod.py"));
        CarvePlan {
            files,
            directories,
            collapsed: Vec::new(),
        }
    }

    fn blocked() -> Vec<PathBuf> {
        vec![PathBuf::from("/synth/root/secret.env")]
    }

    /// Synthetic exec-map roots nested at the chain bottom so every
    /// chain candidate prices the same intersections into its recursive
    /// grant.
    fn synthetic_map_dirs(count: usize) -> Vec<PathBuf> {
        (1..=count)
            .map(|n| chain_dir(5).join(format!("map{n:02}")))
            .collect()
    }

    fn select_with_maps(
        plan: &CarvePlan,
        map_count: usize,
    ) -> (Option<PathBuf>, usize, SbplEstimateCache) {
        let policy = crate::policy::Policy::default();
        let mut cache = SbplEstimateCache::default();
        let map_dirs = sbpl_exec_map_index(&synthetic_map_dirs(map_count), &mut cache);
        let denied_canon: Vec<String> = Vec::new();
        let current_bytes =
            estimate_discovery_sbpl_bytes(&policy, plan, &map_dirs, &denied_canon, &mut cache)
                .expect("synthetic plan estimates cleanly");
        let mut reestimate = ByteReestimate {
            policy: &policy,
            map_dirs: &map_dirs,
            denied_canon: &denied_canon,
            cache: &mut cache,
            current_bytes,
        };
        let selected =
            select_byte_collapse(plan, &blocked(), &|_| false, 0, usize::MAX, &mut reestimate);
        (selected, current_bytes, cache)
    }

    #[test]
    fn exact_reestimate_selects_collapse_the_additive_bound_hides() {
        let plan = chain_plan();
        // Eight synthetic map roots price each chain candidate's
        // intersections well above its exact-file and listing savings,
        // so the additive bound rejects every candidate. Collapsing
        // `c1` still wins exactly: the metadata lines of `c1..c5` —
        // walk-input ancestors with no surviving input beneath them —
        // vanish with the collapsed entries.
        let (selected, current_bytes, mut cache) = select_with_maps(&plan, 8);
        assert_eq!(selected, Some(chain_dir(1)));
        // The acceptance loop's own measurement confirms what the trial
        // promised: applying the selection lowers the whole-plan
        // estimate rather than merely rearranging it.
        let policy = crate::policy::Policy::default();
        let map_dirs = sbpl_exec_map_index(&synthetic_map_dirs(8), &mut cache);
        let mut accepted = plan.clone();
        apply_collapses(&mut accepted, &[chain_dir(1)]);
        let after = estimate_discovery_sbpl_bytes(&policy, &accepted, &map_dirs, &[], &mut cache)
            .expect("accepted plan estimates cleanly");
        assert!(
            after < current_bytes,
            "accepted collapse must lower the estimate: before={current_bytes} after={after}"
        );
    }

    #[test]
    fn exact_reestimate_rejects_when_no_collapse_is_exactly_positive() {
        let plan = chain_plan();
        // Twenty map roots price the intersections so high that even the
        // vanishing-metadata saving cannot close the gap — no collapse
        // of this chain is a byte win, and selection must say so rather
        // than widen trees for nothing.
        let (selected, _, _) = select_with_maps(&plan, 20);
        assert_eq!(selected, None);
    }

    #[test]
    fn additive_positive_collapse_still_wins_without_exact_trials() {
        // Control for the fast path: the same chain without any map
        // dirs is additive-positive at every level, and the largest
        // saving — the shallowest chain directory — is selected
        // exactly as before the exact-reestimate fallback existed.
        let plan = chain_plan();
        let (selected, _, _) = select_with_maps(&plan, 0);
        assert_eq!(selected, Some(chain_dir(1)));
    }

    /// The conformance invariant the shared constructors exist for:
    /// measured against the spawn-side renderer itself, the estimate
    /// never promises less SBPL text than the plan really produces.
    /// Underestimating is the dangerous direction — it stops the
    /// collapse pressure early and the launch dies at the compile
    /// ceiling instead of fitting — so pin it on both an exact plan
    /// and a collapsed one, over a real tree on this host's real
    /// (symlinked, on macOS) tempdir chain.
    #[test]
    fn estimate_never_underestimates_the_real_render() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let nested = root.join("lib").join("deep");
        std::fs::create_dir_all(&nested).unwrap();
        for n in 0..6 {
            std::fs::File::create(nested.join(format!("mod_{n}.py"))).unwrap();
        }
        std::fs::File::create(root.join("top.py")).unwrap();
        crate::fspriv::require_unreplaceable_ancestry(&root).unwrap();

        for (label, budget) in [("exact", 100usize), ("collapsed", 5usize)] {
            let mut policy = crate::policy::Policy::default();
            policy.fs.read_only = vec![format!("{}/**", root.to_str().unwrap())];
            let grants =
                carve_roots_with_limit(&mut policy, std::slice::from_ref(&root), &[], None, budget)
                    .unwrap();
            assert_eq!(
                grants.collapsed.is_empty(),
                budget == 100,
                "{label}: unexpected collapse shape {:?}",
                grants.collapsed
            );
            if budget == 5 {
                assert!(grants.collapsed.contains(&root));
                assert!(
                    grants.files.len() + grants.directories.len() + grants.collapsed.len()
                        <= budget,
                    "the eligible collapse must bring the 10-grant exact plan within budget: {:?}",
                    grants.collapsed
                );
            }
            // Reconstruct the plan the final estimate described: the
            // emission derives exactly these sets from it.
            let plan = CarvePlan {
                files: grants.files.iter().cloned().collect(),
                directories: grants.directories.iter().cloned().collect(),
                collapsed: grants.collapsed.iter().cloned().collect(),
            };
            let exec_map_dirs = vec![nested.clone()];
            let mut cache = SbplEstimateCache::default();
            let map_dirs = sbpl_exec_map_index(&exec_map_dirs, &mut cache);
            let denied_canon = sbpl_denied_canonical_paths(&policy, &mut cache);
            let estimate =
                estimate_discovery_sbpl_bytes(&policy, &plan, &map_dirs, &denied_canon, &mut cache)
                    .expect("the plan estimates cleanly");
            let tmpdir_fixture = tempfile::tempdir().unwrap();
            let tmpdir = tmpdir_fixture.path().to_path_buf();
            let rendered = crate::warden::macos_sandbox::generate_sbpl_for_spawn(
                &policy,
                &tmpdir.to_string_lossy(),
                &exec_map_dirs,
                Some(&grants),
            )
            .unwrap_or_else(|e| panic!("{label}: the real renderer must accept the plan: {e}"));
            assert!(
                estimate >= rendered.len(),
                "{label}: estimate {estimate} underestimates the real render of {} bytes",
                rendered.len()
            );
            // The overestimate is a bounded margin, not a blowup: the
            // fixed-skeleton reserve, the upper-shape tmpdir spelling,
            // and unshared ancestor overlaps cost a handful of KiB on a
            // small tree — an order of magnitude more means the mirror
            // drifted.
            assert!(
                estimate - rendered.len() < 64 * 1024,
                "{label}: estimate {estimate} diverged from the render of {} bytes",
                rendered.len()
            );
        }
    }
}
