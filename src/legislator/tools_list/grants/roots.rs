//! Command/interpreter runtime-root derivation for discovery grants.

use std::io::Read;
use std::path::{Path, PathBuf};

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
pub(super) fn discovery_exec_map_dirs(
    resolved_image: Option<&Path>,
    selected_image: Option<&Path>,
    command: &[String],
) -> Vec<PathBuf> {
    // `code_map_dirs` deliberately treats the spelled executable as a code
    // root as well as its canonical target: a venv symlink's location is
    // how the interpreter finds its prefix, and exec also needs to read
    // that symlink itself. Feeding only the canonical image here would plan
    // the base runtime while losing the venv the launch deliberately
    // preserves.
    let launch_spelling = selected_image.or(resolved_image);
    let mut dirs = launch_spelling
        .map(|exe| crate::warden::macos_sandbox::code_map_dirs(exe, command))
        .unwrap_or_default();
    for dir in ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"] {
        dirs.push(PathBuf::from(dir));
    }
    for dir in path_dir_roots() {
        dirs.push(dir);
    }
    dirs
}

/// The executable resolution every command-derived root in one planning
/// pass uses. A retained launch resolution always wins; the fresh lookup
/// is only the compatibility path for callers (notably tests and the
/// diagnostic self-test) that never captured one.
pub(super) fn resolved_command_image(
    command: &[String],
    retained_image: Option<&Path>,
    retained_selection: Option<&Path>,
) -> Option<(PathBuf, PathBuf)> {
    if let Some(image) = retained_image {
        let selection = retained_selection.unwrap_or(image);
        return Some((image.to_path_buf(), selection.to_path_buf()));
    }
    command.first().and_then(|argv0| {
        crate::workload::resolve_command_path_with_selection(argv0)
            .ok()
            .map(|resolution| (resolution.executable, resolution.selected))
    })
}

/// The directories the probe walk grants for a discovery command — the
/// executable's parent plus the parent of every path-valued argument
/// (the workload's own tree), and any interpreter install prefix the
/// base grants do not already cover. Keep the canonical spelling so verbatim
/// components on Windows keep naming the same object during enforcement.
#[cfg(test)]
pub(in crate::legislator::tools_list) fn command_parent_dirs(command: &[String]) -> Vec<PathBuf> {
    let resolved = resolved_command_image(command, None, None);
    command_parent_dirs_for_image(
        command,
        resolved.as_ref().map(|(image, _)| image.as_path()),
        resolved.as_ref().map(|(_, selection)| selection.as_path()),
    )
}

fn command_image_parent_dirs(resolved: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = resolved.and_then(Path::parent) {
        push(&mut dirs, parent);
    }
    dirs
}

#[cfg(test)]
pub(super) fn command_image_and_arg_parent_dirs(
    command: &[String],
    resolved: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = command_image_parent_dirs(resolved);
    for parent in direct_arg_parent_dirs(command) {
        push(&mut dirs, &parent);
    }
    dirs
}

#[cfg(test)]
pub(super) fn command_parent_dirs_for_image(
    command: &[String],
    resolved: Option<&Path>,
    selection: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = command_image_and_arg_parent_dirs(command, resolved);
    for dir in interpreter_prefix_dirs_for_image(command, resolved, selection) {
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
pub(super) fn covered_by_probe_base(path: &Path) -> bool {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    crate::legislator::self_test_warden::PROBE_BASE_DIRS
        .iter()
        .any(|root| resolved.starts_with(*root))
}

pub(in crate::legislator::tools_list) fn interpreter_prefix_dirs_for_image(
    command: &[String],
    resolved: Option<&Path>,
    selection: Option<&Path>,
) -> Vec<PathBuf> {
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
        let venv_covered = covered_by_probe_base(parent);
        // An empty or root prefix names no install tree — a `/`
        // carve root would scan the entire filesystem.
        if !prefix.as_os_str().is_empty() && prefix.parent().is_some() && !venv_covered {
            push(dirs, prefix);
        }
        // A venv names its base install in `pyvenv.cfg` — `home =` is
        // the base's executable dir, and the install prefix sits one
        // level up of a `bin`/`Scripts` spelling (or *is* `home` on
        // Windows, where python.exe lives at the install root). A
        // copied `python.exe` exposes the base nowhere else: without
        // this the child dies at interpreter init with no stdlib.
        if let Some(home) = pyvenv_home(prefix) {
            // `home` is derived metadata, not proof of an install root.
            // Resolve it before deriving the base so a symlinked `bin`
            // cannot make a covered system prefix look like a distinct
            // carve root.
            let home = home.canonicalize().unwrap_or(home);
            let home_is_bin = home
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.eq_ignore_ascii_case("bin") || n == "sbin" || n == "Scripts")
                .unwrap_or(false);
            let base = match (home_is_bin, home.parent()) {
                (true, Some(base)) => base,
                _ => home.as_path(),
            };
            // Empty and filesystem-root bases name no valid install tree
            // and must not become carve roots for the whole filesystem.
            // Ordinary uncovered prefixes such as `/opt/python` remain
            // eligible.
            if base.as_os_str().is_empty() || base.parent().is_none() {
                return;
            }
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
    if let Some(selection) = selection {
        push_prefix(&mut dirs, selection);
    } else if let Some(argv0) = command.first() {
        // Compatibility for callers that never retained a resolution.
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
pub(in crate::legislator::tools_list) fn pyvenv_home(venv_root: &Path) -> Option<PathBuf> {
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
pub(in crate::legislator::tools_list) fn needs_inherited_cwd(command: &[String]) -> bool {
    command.iter().skip(1).any(|arg| {
        if arg.starts_with('-') {
            return false;
        }
        let path = Path::new(arg);
        path.is_relative() && path.exists()
    })
}

fn push_node_modules_roots_for_path(dirs: &mut Vec<PathBuf>, path: &Path) {
    if !path.exists() {
        return;
    }
    // Dependency resolution walks upward through *every* enclosing
    // node_modules directory — including the adjacent `node_modules`
    // child of every ancestor, which is where resolution looks first
    // for an entry point that is NOT itself inside a dependency tree
    // (`/proj/src/deep/server.js` resolves through
    // `/proj/src/deep/node_modules`, `/proj/src/node_modules`,
    // `/proj/node_modules`, …). Nested package layouts can therefore
    // need both the nearest package root and an outer workspace root;
    // accepting the first one and stopping would still leave sibling
    // dependencies of the outer root unreadable. The same probe-deny
    // filter and secret carve apply either way — insertion dedupes
    // canonical roots, and overlapping candidates collapse to one.
    for ancestor in path.ancestors() {
        if ancestor
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == "node_modules")
            .unwrap_or(false)
            && preserves_probe_deny(ancestor)
        {
            push(dirs, ancestor);
        }
        let adjacent = ancestor.join("node_modules");
        if adjacent.is_dir() && preserves_probe_deny(&adjacent) {
            push(dirs, &adjacent);
        }
    }
}

/// Every `node_modules` ancestor of each existing path argument and of the
/// resolved executable image. A server entry point under
/// `node_modules/<pkg>/dist/` resolves its dependencies by walking *up* to
/// the shared `node_modules` root — granting only the entry's own package
/// directory leaves its sibling packages unreadable inside the sandbox.
pub(in crate::legislator::tools_list) fn node_modules_roots(command: &[String]) -> Vec<PathBuf> {
    let resolved = resolved_command_image(command, None, None);
    node_modules_roots_for_image(command, resolved.as_ref().map(|(image, _)| image.as_path()))
}

pub(super) fn node_modules_roots_for_image(
    command: &[String],
    resolved: Option<&Path>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(image) = resolved {
        push_node_modules_roots_for_path(&mut dirs, image);
    }
    for arg in command.iter().skip(1) {
        if arg.starts_with('-') {
            continue;
        }
        let spelled = Path::new(arg);
        push_node_modules_roots_for_path(&mut dirs, spelled);
        // A symlinked entry point resolves its dependencies relative to
        // the REAL file, not the spelled link: `bin/start` linked to
        // `../node_modules/<pkg>/dist/index.js` needs the dependency roots
        // of the canonical tree even when the spelled chain never enters
        // node_modules. The spelled inspection above stays for launches
        // that preserve symlink paths (the interpreter's own resolution
        // then walks the spelled chain too).
        if let Ok(canonical) = spelled.canonicalize()
            && canonical != spelled
        {
            push_node_modules_roots_for_path(&mut dirs, &canonical);
        }
    }
    dirs
}

/// One canonical carve root into `dirs`, deduped.
pub(in crate::legislator::tools_list) fn push(list: &mut Vec<PathBuf>, dir: &Path) {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if !list.contains(&dir) {
        list.push(dir);
    }
}

pub(super) fn push_unique(list: &mut Vec<String>, value: &str) {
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
pub(super) fn push_discovery_dir_grant(list: &mut Vec<String>, spec: &str) {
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
pub(in crate::legislator::tools_list) fn preserves_probe_deny(dir: &Path) -> bool {
    let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let probe = Path::new(crate::legislator::self_test::WARDEN_PROBE_PATH);
    let probe = probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf());
    !probe.starts_with(&canonical)
}

/// The argument-parent carve roots alone — the self-test keeps its
/// executable-parent grant untouched but must still carve the argument
/// roots a bare argument's workspace falls under.
pub(super) fn direct_arg_parent_dirs(command: &[String]) -> Vec<PathBuf> {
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
pub(in crate::legislator::tools_list) fn path_dir_roots() -> Vec<PathBuf> {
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
    let resolved = resolved_command_image(command, None, None);
    runtime_grant_dirs_for_image(
        command,
        resolved.as_ref().map(|(image, _)| image.as_path()),
        resolved.as_ref().map(|(_, selection)| selection.as_path()),
    )
}

pub(super) fn runtime_grant_dirs_for_image(
    command: &[String],
    resolved: Option<&Path>,
    selection: Option<&Path>,
) -> Vec<PathBuf> {
    let node_modules = node_modules_roots_for_image(command, resolved);
    runtime_grant_dirs_for_image_with_node_modules(command, resolved, selection, &node_modules)
}

fn runtime_grant_dirs_for_image_with_node_modules(
    command: &[String],
    resolved: Option<&Path>,
    selection: Option<&Path>,
    node_modules: &[PathBuf],
) -> Vec<PathBuf> {
    if command.is_empty() {
        return Vec::new();
    }
    let mut dirs = interpreter_prefix_dirs_for_image(command, resolved, selection);
    for dir in node_modules {
        push(&mut dirs, dir);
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

/// Discovery scan roots split by obligation. `parents` is the complete
/// command-derived scan surface; `payload` is the subset derived from
/// path-valued argument parents and workload dependency roots. The latter
/// must never use the protected-runtime availability filter because omitting
/// a required payload would let discovery succeed while the workload cannot
/// read it.
pub(super) struct CommandDiscoveryRoots {
    pub(super) parents: Vec<PathBuf>,
    pub(super) payload: Vec<PathBuf>,
}

/// Compute the complete root set once with the launch's retained image:
/// executable parent, install prefixes, argument roots, `node_modules`
/// roots, and helper PATH dirs all describe the same launch snapshot.
pub(super) fn command_discovery_root_sets(
    command: &[String],
    retained_image: Option<&Path>,
    retained_selection: Option<&Path>,
) -> CommandDiscoveryRoots {
    let resolved = resolved_command_image(command, retained_image, retained_selection);
    let image = resolved.as_ref().map(|(image, _)| image.as_path());
    let selection = resolved.as_ref().map(|(_, selection)| selection.as_path());
    let mut parents = command_image_parent_dirs(image);
    let mut payload = direct_arg_parent_dirs(command);
    let node_modules = node_modules_roots_for_image(command, image);
    for dir in &node_modules {
        push(&mut payload, dir);
    }
    for parent in &payload {
        push(&mut parents, parent);
    }
    // The retained selection may be a same-file alias whose parent is a
    // different directory from the canonical image's parent (a venv shim,
    // for example). That directory is a code-scan input in its own right:
    // carve and render it without replacing the launch-link spelling itself.
    if let Some(parent) = selection.and_then(Path::parent)
        && parent.parent().is_some()
        && preserves_probe_deny(parent)
    {
        push(&mut parents, parent);
    }
    // Interpreter prefixes and node_modules roots already belong to the
    // runtime surface. Taking them only from that single computation
    // prevents two independent filesystem observations of the same tree.
    for dir in
        runtime_grant_dirs_for_image_with_node_modules(command, image, selection, &node_modules)
    {
        push(&mut parents, &dir);
    }
    CommandDiscoveryRoots { parents, payload }
}

/// True when a `read_only` spelling grants exactly `dir` — `dir`,
/// `dir/**`, or `dir/*` all reduce to the same root the carve
/// replaces.
pub(in crate::legislator::tools_list) fn grant_names_dir(entry: &str, dir: &Path) -> bool {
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
pub(in crate::legislator::tools_list) fn exe_parent_dir(
    command: &[String],
    retained: Option<&Path>,
) -> Option<PathBuf> {
    let resolved = resolved_command_image(command, retained, None)?.0;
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
pub(in crate::legislator::tools_list) fn shared_exe_roots(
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
