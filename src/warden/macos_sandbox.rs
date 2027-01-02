//! macOS sandbox implementation using `sandbox-exec` and SBPL.
//!
//! Generates deny-default SBPL profiles from the existing [`Policy`] struct
//! and spawns child processes via `sandbox-exec`. Discovery uses a private
//! profile file because an expanded exact-path policy can exceed Darwin's ARG_MAX.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use libc::{SIGKILL, kill as libc_kill};
#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::execution::TargetOs;
use crate::policy::Policy;
use crate::policy::isolation::carve::ScanLimits;
use crate::policy::validator::{
    covers_or_same_for, deny_pattern_covers, deny_pattern_intersects_recursive_grant_for,
};
use crate::warden::SpawnOptions;
use crate::warden::env::DYLD_FALLBACK_DIRS;
pub(crate) use crate::warden::sbpl_deny::escape_sbpl_path;
use crate::warden::{sbpl_deny, sbpl_elsewhere, worker_files};

fn is_local_hostname(name: &str) -> bool {
    name == "localhost" || name == "*" || name == "127.0.0.1" || name == "[::1]" || name == "::1"
}

/// Whether `host` names an explicit loopback endpoint —
/// `localhost`, `127.0.0.1`, `::1`, or `[::1]` — with an optional
/// `:port`. Bare-port (`"443"`), wildcard (`"*:443"`, `":443"`), and
/// every other host form are NOT explicit: their destination set is
/// wider than loopback, so proxy mode routes them to the CONNECT
/// proxy rather than granting a direct `localhost:port` rule.
///
/// The `:port` split only applies where `:` can be a port separator:
/// `[v6]:port`, `name:port`, `v4:port`. A bare string with more than
/// one colon is an IPv6 literal — its colons are hex-field
/// separators, never a port split. The parser stores
/// `host="::1:8080"` as the v6 address `::1:8080` (not `::1` port
/// 8080), and stores `[::1]:8080` / `host="::1" port=8080` as the
/// bare literal `::1` plus a port qualifier — so the whole literal
/// is the host identity here.
fn is_explicit_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if let Some((v6, _)) = lower
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
    {
        return v6 == "::1";
    }
    if lower.matches(':').count() > 1 {
        return lower == "::1";
    }
    // At most one ':' remains — it can only be a port separator.
    let name = lower.split(':').next().unwrap_or(lower.as_str());
    matches!(name, "localhost" | "127.0.0.1")
}

/// Extract a port number from a host string.
///
/// Supports formats: `"localhost:8080"`, `"*:443"`, `":80"`, `"127.0.0.1:80"`,
/// or plain `"8080"`. Remote hostnames are not converted to localhost.
fn extract_local_port(host: &str) -> Result<Option<u16>, WardenError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(port) = trimmed.parse::<u16>() {
        return Ok(if port == 0 { None } else { Some(port) });
    }
    let lower = trimmed.to_ascii_lowercase();
    // Check the whole string before splitting on ':'. Bare IPv6 loopback
    // "::1" would otherwise become (":", "1") via rsplit_once.
    if is_local_hostname(&lower) {
        return Ok(None);
    }
    // A bare multi-colon string is an IPv6 literal, not host:port —
    // `::1:8080` is the v6 address `::1:8080`, never `::1` port 8080
    // (the policy grammar stores it exactly that way and rejects
    // unbracketed `v6:port` spellings for the same reason; the port
    // form is `[v6]:port`). Any non-loopback v6 literal is a remote
    // host for the localhost-only mechanism.
    if !lower.starts_with('[') && lower.matches(':').count() > 1 {
        return Err(WardenError::sandbox_setup(
            crate::error::SandboxStage::Policy,
            format!(
                "macOS SBPL cannot pin remote host '{trimmed}'; refuse rather than mapping to localhost"
            ),
        ));
    }
    let (name, port_part) = if let Some((h, p)) = lower.rsplit_once(':') {
        (h, Some(p))
    } else {
        (lower.as_str(), None)
    };
    let local = is_local_hostname(name) || name.is_empty();
    if !local {
        return Err(WardenError::sandbox_setup(
            crate::error::SandboxStage::Policy,
            format!(
                "macOS SBPL cannot pin remote host '{trimmed}'; refuse rather than mapping to localhost"
            ),
        ));
    }
    match port_part {
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .map(Some)
            .ok_or_else(|| {
                WardenError::sandbox_setup(
                    crate::error::SandboxStage::Policy,
                    format!("invalid local port in '{trimmed}'"),
                )
            }),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// SBPL rule-line constructors
//
// Every variable-shaped profile line is built exactly here — the spawn
// renderer emits them verbatim, and the discovery carver's byte planner
// measures `.len()` of the same constructors, so the estimate can never
// drift from the rendered shape when either side changes. Each takes
// the already-escaped path text (`escape_sbpl_path`); each embeds its
// path exactly once, so the byte length is linear in the escaped path.

/// `(allow <ops> (require-all (literal "<escaped>") (vnode-type REGULAR-FILE)))`
/// — a discovery exact-file grant; `exec_mappable` adds the
/// `file-map-executable` op a file beneath a code root carries.
pub(crate) fn sbpl_exact_file_rule(escaped: &str, exec_mappable: bool) -> String {
    let ops = if exec_mappable {
        "file-read* file-map-executable"
    } else {
        "file-read*"
    };
    format!("(allow {ops} (require-all (literal \"{escaped}\") (vnode-type REGULAR-FILE)))\n")
}

/// `(allow file-read* (require-all (literal "<escaped>") (vnode-type DIRECTORY)))`
/// — a discovery directory-listing grant.
pub(crate) fn sbpl_directory_rule(escaped: &str) -> String {
    format!("(allow file-read* (require-all (literal \"{escaped}\") (vnode-type DIRECTORY)))\n")
}

/// `(allow file-read* (subpath "<escaped>"))` — a recursive read-only grant.
pub(crate) fn sbpl_read_subpath_rule(escaped: &str) -> String {
    format!("(allow file-read* (subpath \"{escaped}\"))\n")
}

/// Recursive read coverage of a collapsed discovery tree. Exact discovery
/// grants only ever cover regular files and directory listings, so the
/// collapsed form names those two vnode types explicitly rather than
/// widening existing FIFOs, sockets, or devices into the grant. Links have a
/// rule of their own, [`sbpl_scanned_links_rule`].
pub(crate) fn sbpl_collapsed_read_rules(escaped: &str) -> String {
    format!(
        "(allow file-read* (require-all (subpath \"{escaped}\") (vnode-type REGULAR-FILE)))\n\
         (allow file-read* (require-all (subpath \"{escaped}\") (vnode-type DIRECTORY)))\n"
    )
}

/// `(allow file-read* file-write* (subpath "<escaped>"))` — a writable grant,
/// the private tmpdir included.
pub(crate) fn sbpl_read_write_subpath_rule(escaped: &str) -> String {
    format!("(allow file-read* file-write* (subpath \"{escaped}\"))\n")
}

/// `(allow file-read* (literal "<escaped>"))` — a symlink hop's read or a
/// tmpdir ancestor's directory read.
pub(crate) fn sbpl_read_literal_rule(escaped: &str) -> String {
    format!("(allow file-read* (literal \"{escaped}\"))\n")
}

/// The launch symlink leaf itself: exec'ing a venv interpreter through its
/// selected spelling reads and maps the link before resolution. A helper's
/// configuration file is granted the same way. It may be missing, so the rule
/// excludes a directory in its place rather than naming the allowed types.
pub(crate) fn sbpl_launch_link_rule(escaped: &str) -> String {
    format!(
        "(allow file-read* file-map-executable (require-all (literal \"{escaped}\") (require-not (vnode-type DIRECTORY))))\n"
    )
}

/// Following the links in a tree that discovery scanned. It opens what the
/// links say, not what they point at: the target needs a grant of its own.
pub(crate) fn sbpl_scanned_links_rule(escaped: &str, exclusions: &[String]) -> String {
    let mut carved = String::new();
    for exclusion in exclusions {
        carved.push_str(&format!(" (require-not (subpath \"{exclusion}\"))"));
    }
    format!(
        "(allow file-read* (require-all (subpath \"{escaped}\") (vnode-type SYMLINK){carved}))\n"
    )
}

/// The trees whose links discovery may follow, each with the paths inside it
/// that stay closed. `scanned` holds every directory the scan granted.
pub(crate) fn scanned_link_trees<'a>(
    scanned: impl Iterator<Item = &'a PathBuf>,
    closed: &[&'a Path],
) -> Vec<(&'a Path, Vec<&'a Path>)> {
    let scanned: std::collections::BTreeSet<&Path> = scanned.map(PathBuf::as_path).collect();
    let mut trees: Vec<(&Path, Vec<&Path>)> = Vec::new();
    // A directory sorts before everything below it.
    for dir in scanned {
        if trees.iter().any(|(tree, _)| dir.starts_with(tree))
            || closed.iter().any(|path| dir.starts_with(path))
        {
            continue;
        }
        let inside = closed.iter().filter(|path| path.starts_with(dir));
        trees.push((dir, inside.copied().collect()));
    }
    trees
}

/// `(allow file-read-metadata (literal "<escaped>"))` — traversal metadata on
/// one ancestor of a granted path.
pub(crate) fn sbpl_metadata_literal_rule(escaped: &str) -> String {
    format!("(allow file-read-metadata (literal \"{escaped}\"))\n")
}

/// `(allow file-read* file-map-executable …)` — an executable code source:
/// plain `(subpath)` for a bare root, or `(require-all (subpath) …)` with
/// `(require-not (subpath))` exclusions carving nested trees back out.
/// `exclusions` are already-escaped paths.
pub(crate) fn sbpl_exec_read_rule(escaped: &str, exclusions: &[String]) -> String {
    let filter = if exclusions.is_empty() {
        format!("(subpath \"{escaped}\")")
    } else {
        let mut carved = String::new();
        for exclusion in exclusions {
            carved.push_str(&format!(" (require-not (subpath \"{exclusion}\"))"));
        }
        format!("(require-all (subpath \"{escaped}\"){carved})")
    };
    format!("(allow file-read* file-map-executable {filter})\n")
}

/// Starting programs from a place, which the base of the profile allows
/// everywhere and a later deny may have taken away.
pub(crate) fn sbpl_exec_rule(escaped: &str) -> String {
    format!("(allow process-exec (subpath \"{escaped}\"))\n")
}

/// `(allow file-map-executable (subpath "<escaped>"))` — the executable-map
/// scope of a collapsed tree/code-root intersection.
pub(crate) fn sbpl_exec_map_rule(escaped: &str) -> String {
    format!("(allow file-map-executable (subpath \"{escaped}\"))\n")
}

/// `(deny file-map-executable (subpath "<escaped>"))` — the writable carve-out
/// narrowing exec-map breadth (last matching rule wins in SBPL).
pub(crate) fn sbpl_deny_exec_map_rule(escaped: &str) -> String {
    format!("(deny file-map-executable (subpath \"{escaped}\"))\n")
}

/// Cloning a folder copies all of it and asks only for the folder itself, so
/// what is closed inside could be read in the copy. Files can be cloned.
const NO_FOLDER_CLONES: &str = "(deny file-clone (vnode-type DIRECTORY))\n";

/// The profile allows `process-exec` everywhere. Say so where a version 4
/// policy is started or planned.
#[cfg(target_os = "macos")]
pub(crate) const EXECUTE_NOT_SEPARATE: &str = "macOS does not keep programs in ranges allowed \
     with mode=\"read\" or mode=\"write\" from being started";

/// What a process without every destination has to live with, depending on
/// whether `policy` lets macOS check certificates for it.
pub(crate) fn certificate_check_limit(policy: &Policy, proxied: bool) -> Option<&'static str> {
    let limited = proxied || policy.network.outbound.deny_all_others;
    limited.then_some(if policy.network.system_certificate_check {
        "'system-certificate-check' opens a way around the allowed destinations: to \
         verify a certificate, macOS fetches what the URLs in it name, from any web server \
         and for any program that asks"
    } else {
        "programs that have macOS check certificates, such as those written in Go, verify \
         no server, so their HTTPS connections fail; 'system-certificate-check allow=#true' \
         in 'network' lets them, and opens a way around the allowed destinations"
    })
}

// ---------------------------------------------------------------------------
// Workload code-map derivation
//
// A deny-default profile gates `file-map-executable`, which dyld needs
// for every dylib it loads from disk (shared-cache system libraries are
// covered by the /usr/lib + /System/Library grants below). A runtime
// whose code lives in a package-manager tree — Homebrew, MacPorts, Nix,
// a pyenv/nvm toolchain dir, the CommandLineTools a /usr/bin xcselect
// shim execs — dies in dyld before the workload runs. `code_map_dirs`
// derives the directories legitimately supplying that code at launch
// time from the resolved executable and argv, so no policy input is
// needed for the workload's own runtime.
//
// Every derived grant is read-only to the child (no file-write* on these
// dirs), so a granted dir can never become a drop-and-run channel — the
// same reason the private TMPDIR is never map-executable. The child can
// still try to exec anything it can map (process-exec is already
// unconditional); the grant merely says which already-installed code
// dyld may map.
// ---------------------------------------------------------------------------

/// Install trees whose whole subtree may supply code — granting the
/// prefix covers the package's dylibs, its dlopen'd modules, and every
/// sibling package the dependency walk would otherwise surface one root
/// at a time. Each is operator-installed, child-read-only content.
const RUNTIME_PREFIXES: &[&str] = &[
    "/opt/homebrew",                       // Homebrew (arm64)
    "/usr/local",                          // Homebrew (Intel) / manual installs
    "/opt/local",                          // MacPorts
    "/nix/store",                          // Nix store — content-addressed, read-only
    "/sw",                                 // Fink
    "/Library/Developer/CommandLineTools", // CLT toolchain + its python3
];

/// Immediate-parent names that mark the file's grandparent as the
/// package/toolchain root — `…/bin/python` ⇒ the venv/env dir that also
/// carries `lib/…/lib-dynload` or `node_modules`.
const CODE_LAYOUT_DIRS: &[&str] = &["bin", "sbin", "lib", "libexec", ".bin"];

/// Package/layout dirs one level above a payload file — `dist/`,
/// `build/` etc. — whose parent is the project root that may vendor
/// native code (node_modules with `.node` addons).
const PAYLOAD_LAYOUT_DIRS: &[&str] = &["dist", "build", "out", "src", "lib"];

/// Paths the base profile already makes readable — deriving a code root
/// inside them is redundant noise (their dyld-mappable subset,
/// /usr/lib + /System/Library, is already granted exec-map below).
const BASE_READ_ROOTS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/share",
    "/System",
    "/private/etc",
    "/etc",
    "/dev",
    "/private/var/db/timezone",
];

/// `/usr/bin` interpreter shims (python3, ruby, …) are libxcselect
/// trampolines that re-exec the real binary inside CommandLineTools —
/// an indirection invisible to load-command analysis. Seeing the shim
/// library in a dep list means the CLT tree must be mappable.
const XCSELECT_DYLIB: &str = "libxcselect.dylib";
const CLT_ROOT: &str = "/Library/Developer/CommandLineTools";

// dyld's built-in fallback for an `@rpath` reference lives next to the
// env-block merge that re-exports it: crate::warden::env::DYLD_FALLBACK_DIRS.

/// Dep-walk bounds: hostile or corrupt binaries cannot balloon the
/// derivation. Real interpreter closures (python → a dozen dylibs) sit
/// far below these.
const MAX_DEP_FILES: usize = 512;
const MAX_DEP_DEPTH: usize = 8;
const MAX_MACHO_BYTES: u64 = 64 * 1024 * 1024;

/// Whether `file` already sits under a base-profile read grant — such
/// files need no derived root (their exec/mmap coverage is unchanged
/// from today; only files *outside* need new grants).
fn under_base_read_roots(file: &Path) -> bool {
    BASE_READ_ROOTS
        .iter()
        .map(Path::new)
        .any(|root| file.starts_with(root))
}

/// The directory that supplies `file`'s code context:
/// - under a package-manager runtime prefix → that prefix;
/// - `…/<code-layout-dir>/<file>` → the package root (the dir that also
///   holds `lib/` with the runtime's dlopen'd modules);
/// - `payload` files under a `…/<payload-layout-dir>/` → the project
///   root that may vendor native addons next to it (`node_modules/`);
/// - otherwise → the file's own directory.
///
/// Returns `None` for files already covered by the base profile and for
/// candidates too shallow to bless (`/usr`, `/`) — the two-levels-below-
/// root minimum keeps the grant from ever reaching a system root.
fn code_root_for(file: &Path, payload: bool) -> Option<PathBuf> {
    if under_base_read_roots(file) {
        return None;
    }
    for prefix in RUNTIME_PREFIXES {
        let p = Path::new(prefix);
        if file.starts_with(p) && p.is_dir() {
            return Some(p.to_path_buf());
        }
    }
    let parent = file.parent()?;
    let climbed = match parent.file_name().and_then(|n| n.to_str()) {
        Some(name) if CODE_LAYOUT_DIRS.contains(&name) => parent.parent().unwrap_or(parent),
        Some(name) if payload && PAYLOAD_LAYOUT_DIRS.contains(&name) => {
            parent.parent().unwrap_or(parent)
        }
        _ => parent,
    };
    accept_code_dir(climbed).or_else(|| accept_code_dir(parent))
}

fn accept_code_dir(dir: &Path) -> Option<PathBuf> {
    // Depth ≥ 3 (`/a/b/c`…, i.e. two components below root) keeps the
    // grant below component roots like `/usr`, `/opt`, or `/Library`;
    // nonexistent or base-covered dirs are out.
    if dir.components().count() < 3 || under_base_read_roots(dir) || !dir.is_dir() {
        return None;
    }
    Some(dir.to_path_buf())
}

/// Expand `@loader_path`/`@executable_path` inside an install name or
/// LC_RPATH value. Anything else is returned unchanged.
fn expand_dyld_var(name: &str, loader_dir: &Path, exe_dir: &Path) -> PathBuf {
    if let Some(rest) = name.strip_prefix("@loader_path/") {
        loader_dir.join(rest)
    } else if let Some(rest) = name.strip_prefix("@executable_path/") {
        exe_dir.join(rest)
    } else {
        PathBuf::from(name)
    }
}

/// Candidate real paths for one Mach-O library reference. `@rpath`
/// expands against the accumulated rpath set plus dyld's fallback
/// dirs; candidates that do not exist are simply never queued.
fn dep_candidates(
    name: &str,
    loader_dir: &Path,
    exe_dir: &Path,
    rpaths: &[PathBuf],
) -> Vec<PathBuf> {
    if let Some(rest) = name.strip_prefix("@rpath/") {
        let mut out: Vec<PathBuf> = rpaths.iter().map(|rp| rp.join(rest)).collect();
        out.extend(DYLD_FALLBACK_DIRS.iter().map(|d| Path::new(d).join(rest)));
        out
    } else {
        vec![expand_dyld_var(name, loader_dir, exe_dir)]
    }
}

/// `(libs, rpaths)` pairs for every Mach-O slice in `bytes` — fat
/// containers contribute all arches so the grant set stays correct
/// regardless of which slice the machine runs.
pub(crate) fn macho_linkage(bytes: &[u8]) -> Vec<(Vec<String>, Vec<String>)> {
    use goblin::mach::{Mach, SingleArch};
    let mut slices = Vec::new();
    match Mach::parse(bytes) {
        Ok(Mach::Binary(m)) => slices.push(m),
        Ok(Mach::Fat(multi)) => {
            // Each arch slice parses lazily — a corrupt slice skips,
            // it does not poison the others.
            for arch in &multi {
                if let Ok(SingleArch::MachO(m)) = arch {
                    slices.push(m);
                }
            }
        }
        _ => return Vec::new(),
    }
    slices
        .iter()
        .map(|m| {
            (
                m.libs
                    .iter()
                    .filter(|l| **l != "self")
                    .map(|l| l.to_string())
                    .collect(),
                m.rpaths.iter().map(|r| r.to_string()).collect(),
            )
        })
        .collect()
}

/// `..`/`.` folding without touching the filesystem — the rpath dirs a
/// relocated binary needs are a *spelling* problem, not a resolution
/// one, so symlink-following canonicalization would hide `..` escapes
/// the same way `components().collect()` keeps them.
fn normalize_lexically(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// The `DYLD_FALLBACK_LIBRARY_PATH` a *relocated* executable needs: a
/// verified exe is exec'd through its staged snapshot path, so its own
/// `LC_RPATH` entries spelled relative to `@executable_path`/
/// `@loader_path` — e.g. a shared Node build's
/// `@rpath/libnode.N.dylib` — resolve against the empty staging dir and
/// die in dyld before the workload runs. dyld consults the fallback
/// list only after every `LC_RPATH` candidate misses, so expanding
/// those rpaths against the *real* exe dir recovers the install prefix
/// the launch verified. Deps load from their real locations — runtime
/// code is outside the pin scope exactly like interpreter imports —
/// while the staged image itself stays the verified bytes.
///
/// `staged` is the staged executable path; `real_exe` is the verified
/// image's original path (its parent is what `@executable_path` means
/// when the launch is not relocated). Best-effort: bytes that cannot
/// be read or parsed contribute no dirs — a monolithic binary needs
/// none anyway.
pub(crate) fn staged_exec_dyld_fallback_dirs(staged: &Path, real_exe: &Path) -> Vec<PathBuf> {
    let Ok(bytes) = std::fs::read(staged) else {
        return Vec::new();
    };
    let real_dir = real_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    let expand = |rpath: &str| -> Option<PathBuf> {
        if let Some(rest) = rpath.strip_prefix("@executable_path/") {
            Some(normalize_lexically(&real_dir.join(rest)))
        } else if rpath == "@executable_path" {
            Some(real_dir.clone())
        } else if let Some(rest) = rpath.strip_prefix("@loader_path/") {
            Some(normalize_lexically(&real_dir.join(rest)))
        } else if rpath == "@loader_path" {
            Some(real_dir.clone())
        } else {
            None
        }
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for (_, rpaths) in macho_linkage(&bytes) {
        for rpath in &rpaths {
            if let Some(dir) = expand(rpath)
                && dir.is_dir()
                && !dirs.contains(&dir)
            {
                dirs.push(dir);
            }
        }
    }
    dirs
}

/// The `bash -c` body that re-execs a distinct verified image under the
/// caller's `argv[0]` spelling. When the exe launched relocated (its
/// staged snapshot), [`staged_exec_dyld_fallback_dirs`] recovers the
/// real install prefix as `DYLD_FALLBACK_LIBRARY_PATH` — but on the
/// sandboxed route that env value never reaches the workload: dyld
/// prunes `DYLD_*` from the environment of the SIP-restricted
/// `sandbox-exec`/`bash` in between. Re-exporting it inside the
/// wrapper survives — bash is already running when `export` executes,
/// and the following `exec` targets an unrestricted binary whose dyld
/// honors the var. Outside the bash arm the env applies directly.
/// `library` is to be loaded into the workload, and reaches it the same way.
pub(crate) fn exec_a_command(fallback_dirs: &[PathBuf], library: Option<&Path>) -> String {
    let library: Vec<PathBuf> = library.map(Path::to_path_buf).into_iter().collect();
    let mut command = String::new();
    for (name, paths) in [
        ("DYLD_FALLBACK_LIBRARY_PATH", fallback_dirs),
        ("DYLD_INSERT_LIBRARIES", &library),
    ] {
        if paths.is_empty() {
            continue;
        }
        let joined = paths
            .iter()
            .map(|d| d.to_string_lossy())
            .collect::<Vec<_>>()
            .join(":");
        // Single-quote the path list; a literal ' re-opens and escapes.
        let quoted = joined.replace('\'', "'\\''");
        command.push_str(&format!("export {name}='{quoted}'; "));
    }
    command + "builtin exec -a \"$0\" \"$@\""
}

/// Starts the server inside the sandbox where [`launched_by_shell`] says so.
pub(crate) const LAUNCH_SHELL: &str = "/bin/bash";

/// Whether `program` needs [`LAUNCH_SHELL`] to run under the name `command`.
/// One that loads a library ([`EgressProfile::loads_library`]) always does.
pub(crate) fn launched_by_shell(program: &Path, command: &str) -> bool {
    program != Path::new(command)
}

/// Append the workload launch args to a `sandbox-exec` command —
/// `command args…` directly, or through `bash -p -c "exec -a"` when a
/// distinct verified executable must run under the caller's argv[0].
///
/// `sandbox-exec` re-execs the given path with argv[0] equal to that
/// path, so a distinct verified executable goes through bash —
/// `exec -a` is a bash builtin, while /bin/sh may resolve (via
/// /var/select/sh) to a shell that lacks it. `-p` keeps the wrapper in
/// privileged mode: $ENV/$BASH_ENV are not read, exported functions are
/// not imported, and SHELLOPTS/BASHOPTS/CDPATH/GLOBIGNORE from the
/// environment are ignored — a hostile spawn environment cannot
/// reshape the launch. `builtin` pins the exec call to the builtin as
/// well, so no inherited function name can intercept it.
///
/// A relocated exe also needs its fallback lib dirs re-exported
/// *inside* the wrapper — SIP-restricted `sandbox-exec`/`bash` execs
/// prune `DYLD_*` from the environment before the `-c` string runs.
/// [`exec_a_command`] emits that export over the *merged* fallback the
/// env block computes (`spawn_dyld_fallback_dirs`: inherited entries +
/// derived dirs + the platform defaults that replace an absent
/// inherited list), so the in-wrapper `DYLD_FALLBACK_LIBRARY_PATH`
/// matches what the child env would have carried. Both `sandbox-exec`
/// spawn paths share this construction so argument order, argv[0]
/// handling, and fallback quoting can never diverge.
pub(crate) fn apply_exec_a_wrapper(
    cmd: &mut tokio::process::Command,
    program: Option<&Path>,
    command: &str,
    args: &[String],
    opts: &SpawnOptions,
) {
    match program {
        Some(p) if launched_by_shell(p, command) => {
            launch_by_shell(cmd, opts, None, p, OsStr::new(command)).args(args);
        }
        _ => {
            cmd.arg(command).args(args);
        }
    }
}

/// The same for a process with a proxy of its own, which loads `library` if it
/// is given.
pub(crate) fn apply_library_wrapper(
    cmd: &mut tokio::process::Command,
    launch: &super::macos_proxy::library::handoff::Launch,
    library: Option<&Path>,
    opts: &SpawnOptions,
) {
    let (name, args) = launch.args.split_first().expect("the name of the program");
    launch_by_shell(cmd, opts, library, &launch.program, name).args(args);
}

fn launch_by_shell<'a>(
    cmd: &'a mut tokio::process::Command,
    opts: &SpawnOptions,
    library: Option<&Path>,
    program: &Path,
    name: &OsStr,
) -> &'a mut tokio::process::Command {
    let fallback = crate::warden::env::spawn_dyld_fallback_dirs(opts);
    cmd.arg(LAUNCH_SHELL)
        .args(["-p", "-c"])
        .arg(exec_a_command(&fallback, library))
        .arg(name)
        .arg(program)
}

/// The script an interpreted launch runs.
fn payload_script(exe: &Path, argv: &[String]) -> Option<PathBuf> {
    crate::workload::interpreter_from_command(exe.file_name()?.to_str()?)?;
    let at = crate::workload::first_payload_arg_index_with_exe(argv, Some(exe))?;
    Some(PathBuf::from(&argv[at]))
}

/// [`SpawnOptions::server_code`], with `code_dirs` from [`code_map_dirs`].
///
/// Of a project whose script lies in `dist/` or the like, only that folder
/// counts, with the libraries of the project that the program links: the rest
/// of the project may hold the data of single tools.
pub(crate) fn server_code(exe: &Path, argv: &[String], code_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let spellings = |path: PathBuf| [path.canonicalize().ok(), Some(path)];
    let script = payload_script(exe, argv);
    let scripts: Vec<PathBuf> = script
        .clone()
        .map(spellings)
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    // What the program needs itself stays whole.
    let own = spellings(exe.to_path_buf()).map(|exe| code_root_for(&exe?, false));
    let narrowed = |dir: &PathBuf| {
        let mut folders = scripts.iter().filter_map(|script| script.parent());
        folders.find(|folder| folder.parent() == Some(dir) && !own.contains(&Some(dir.clone())))
    };
    let mut out = vec![exe.to_path_buf()];
    out.extend(script);
    let mut projects = Vec::new();
    for dir in code_dirs {
        match narrowed(dir) {
            Some(folder) => {
                out.push(folder.to_path_buf());
                projects.push(dir);
            }
            None => out.push(dir.clone()),
        }
    }
    if !projects.is_empty() {
        let real = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
        out.extend(linked_libraries(&real).into_iter().filter(|library| {
            let mut names = spellings(library.clone()).into_iter().flatten();
            names.any(|name| projects.iter().any(|project| name.starts_with(project)))
        }));
    }
    out
}

/// The directories the workload legitimately maps code from — every
/// entry lands as `file-read* + file-map-executable` in the profile.
///
/// Inputs: the *resolved* executable path (spelling and canonical forms
/// are both considered — a `venv/bin/python` spelling contributes the
/// venv root even though its canonical target lives in Homebrew) and
/// the launch argv, from which an interpreted payload's package dir is
/// derived (the interpreter reads the script by path, and the project
/// dir may vendor native addons it dlopens).
///
/// The executable's Mach-O dylib references are followed transitively —
/// that is what surfaces out-of-prefix dependencies a prefix table
/// cannot see (a `/usr/bin/python3` shim reaching CommandLineTools, a
/// vendored binary linking `/opt/other/lib`). Bounded by
/// `MAX_DEP_FILES`/`MAX_DEP_DEPTH`/`MAX_MACHO_BYTES`; a file that fails
/// to parse simply contributes no deps — the derivation is best-effort
/// because a missed grant surfaces as a dyld error at exec, never as a
/// widened profile.
pub(crate) fn code_map_dirs(exe: &Path, argv: &[String]) -> Vec<PathBuf> {
    use std::collections::{BTreeSet, HashSet, VecDeque};

    let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
    // Keyed by (canonical path, payload flag): a payload file that is
    // also a Mach-O dep must still contribute its project-root climb.
    let mut seen: HashSet<(PathBuf, bool)> = HashSet::new();
    let mut rpaths: Vec<PathBuf> = Vec::new();
    let mut queue: VecDeque<(PathBuf, usize, bool)> = VecDeque::new();
    let mut xcselect = false;

    let canon_exe = exe.canonicalize().unwrap_or_else(|_| exe.to_path_buf());
    let exe_dir = canon_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));

    // Seeds: spelled exe (venv/toolchain link spellings carry their own
    // package root), canonical exe (drives the dep walk), and — for an
    // interpreted launch — the payload script.
    let mut seeds = vec![(exe.to_path_buf(), false), (canon_exe.clone(), false)];
    seeds.extend(payload_script(exe, argv).map(|script| (script, true)));
    for (seed, payload) in seeds {
        queue.push_back((seed, 0, payload));
    }

    while let Some((file, depth, payload)) = queue.pop_front() {
        if seen.len() >= MAX_DEP_FILES {
            break;
        }
        let canon = file.canonicalize().unwrap_or_else(|_| file.clone());
        // The spelling is evidence too: venv/toolchain symlink locations are
        // how interpreters locate their prefix, while the canonical object
        // drives the Mach-O dependency walk below. Collect it BEFORE the
        // seen check — a second spelling of an already-walked canonical file
        // needs no further read or analysis, but its own package root (a
        // different venv or symlinked libdir reaching the same object) is
        // still evidence the first spelling never carried.
        if let Some(root) = code_root_for(&file, payload) {
            roots.insert(root);
        }
        if !seen.insert((canon.clone(), payload)) {
            continue;
        }
        if canon != file
            && let Some(root) = code_root_for(&canon, payload)
        {
            roots.insert(root);
        }
        if depth >= MAX_DEP_DEPTH {
            continue;
        }
        match std::fs::metadata(&canon) {
            Ok(m) if m.is_file() && m.len() <= MAX_MACHO_BYTES => {}
            _ => continue,
        }
        let bytes = match std::fs::read(&canon) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let loader_dir = canon
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
        for (libs, file_rpaths) in macho_linkage(&bytes) {
            for rp in file_rpaths {
                let expanded = expand_dyld_var(&rp, &loader_dir, &exe_dir);
                if !rpaths.contains(&expanded) {
                    rpaths.push(expanded);
                }
            }
            for lib in libs {
                if lib.contains(XCSELECT_DYLIB) {
                    xcselect = true;
                }
                for cand in dep_candidates(&lib, &loader_dir, &exe_dir, &rpaths) {
                    if cand.exists() {
                        queue.push_back((cand, depth + 1, false));
                    }
                }
            }
        }
    }

    // A libxcselect shim re-execs CommandLineTools binaries whose whole
    // tree must map — the one indirection load commands cannot show.
    if xcselect {
        let clt = Path::new(CLT_ROOT);
        if clt.is_dir() {
            roots.insert(clt.to_path_buf());
        }
    }
    roots.into_iter().collect()
}

/// The libraries outside the base profile that `exe` links, directly or
/// through another library, spelled the way dyld opens them.
pub(crate) fn linked_libraries(exe: &Path) -> Vec<PathBuf> {
    let exe_dir = exe.parent().unwrap_or(Path::new("/"));
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // Each file with the `@rpath` directories of the files that led to it:
    // dyld does not search those of an unrelated library.
    let mut queue = std::collections::VecDeque::from([(exe.to_path_buf(), Vec::new())]);
    while let Some((file, chain)) = queue.pop_front() {
        let Ok(real) = file.canonicalize() else {
            continue;
        };
        if seen.len() >= MAX_DEP_FILES || !seen.insert(real.clone()) {
            continue;
        }
        let small = std::fs::metadata(&real).is_ok_and(|m| m.len() <= MAX_MACHO_BYTES);
        let Some(bytes) = small.then(|| std::fs::read(&real).ok()).flatten() else {
            continue;
        };
        let loader_dir = real.parent().unwrap_or(Path::new("/"));
        for (libs, file_rpaths) in macho_linkage(&bytes) {
            let mut rpaths = chain.clone();
            rpaths.extend(
                file_rpaths
                    .iter()
                    .map(|rpath| expand_dyld_var(rpath, loader_dir, exe_dir)),
            );
            for candidate in libs
                .iter()
                .flat_map(|lib| dep_candidates(lib, loader_dir, exe_dir, &rpaths))
            {
                let library = normalize_lexically(&candidate);
                if library.is_file()
                    && !under_base_read_roots(&library)
                    && !found.contains(&library)
                {
                    queue.push_back((library.clone(), rpaths.clone()));
                    found.push(library);
                }
            }
        }
    }
    found
}

/// `/usr/bin/git` and its siblings are stubs that find the real program
/// through `xcode-select`.
pub(crate) fn is_apple_developer_shim(exe: &Path) -> bool {
    exe.starts_with("/usr/bin")
        && std::fs::read(exe).is_ok_and(|bytes| {
            macho_linkage(&bytes)
                .iter()
                .any(|(libs, _)| libs.iter().any(|lib| lib.contains(XCSELECT_DYLIB)))
        })
}

/// Generate a deny-default SBPL profile from the given policy.
#[cfg(test)]
pub fn generate_sbpl(policy: &Policy) -> Result<String, WardenError> {
    generate_sbpl_with_tmpdir(policy, "/private/tmp/mcp-writ-unused")
}

/// Generate SBPL that permits writes only under `tmpdir` (a private directory).
pub fn generate_sbpl_with_tmpdir(policy: &Policy, tmpdir: &str) -> Result<String, WardenError> {
    Ok(sbpl_profile(policy, tmpdir, &[])?.0)
}

/// Generate the profile through the spawn-side builder a real launch
/// uses — discovery scopes deciding the exact-file classifications,
/// directory listings, and collapsed-tree intersections — so tests
/// measuring the compile ceiling exercise the authoritative byte shape
/// rather than the policy-only approximation above.
#[cfg(test)]
pub fn generate_sbpl_for_spawn(
    policy: &Policy,
    tmpdir: &str,
    exec_map_dirs: &[PathBuf],
    discovery: Option<&super::DiscoveryGrants>,
) -> Result<String, WardenError> {
    Ok(sbpl_profile_for_spawn(
        policy,
        tmpdir,
        EgressProfile::Native,
        exec_map_dirs,
        &[],
        discovery,
    )?
    .0)
}

/// How the profile's network section is built.
///
/// `Native` is the direct-egress behavior: under `deny_all_others` only
/// `localhost:port` entries extracted from `allow host=` rules emit
/// remote-TCP allows, everything else is kernel-denied, and the OS
/// resolver and trustd stay denied because both connect for whoever asks
/// them (`system-certificate-check` opens trustd); without it the profile grants unrestricted
/// `network-outbound` (+ `network-bind` when `allow_listen` is set) and
/// keeps the mDNSResponder lookup needed by ordinary resolution.
/// `ConnectProxy` is for `macos-proxy-run`, and for a version 4 process with
/// limited destinations: the only remote-TCP endpoint the
/// kernel lets the workload reach is the loopback CONNECT proxy (plus
/// any `localhost:port` rules the policy declares) — the policy's real
/// destination rules are enforced by the proxy, not by SBPL, so
/// `deny_all_others` never widens to unrestricted outbound and the OS
/// resolver (mDNSResponder) is not granted at all either (an OS-resolved
/// name could reach an external DNS server the policy never judged —
/// resolution is the proxy's job). trustd is such a way out too, so it takes
/// `system-certificate-check` here as well.
pub(crate) enum EgressProfile {
    Native,
    ConnectProxy {
        proxy_port: u16,
        /// The library loaded into the process, for programs that know no
        /// proxy.
        library: Option<PathBuf>,
    },
}

impl EgressProfile {
    /// What `run` uses for `policy`, before its proxy has a port. Up to
    /// version 3 a destination beyond this machine is refused instead.
    pub(super) fn planned(policy: &Policy) -> Self {
        if crate::policy::isolation::network::proxied(policy, TargetOs::MacOs) {
            Self::ConnectProxy {
                proxy_port: 0,
                library: Some(super::macos_proxy::library::planned_path()),
            }
        } else {
            Self::Native
        }
    }

    /// Whether `run` starts the process of `policy` with a library.
    pub(crate) fn loads_library(policy: &Policy) -> bool {
        matches!(Self::planned(policy), Self::ConnectProxy { .. })
    }
}

/// Generate the SBPL profile together with the grant entries the same
/// emission produced — the launch report lists exactly these entries, so
/// the permission table can never diverge from the generated profile.
///
/// `grants` describes the *profile contents* (what the profile would
/// permit). Whether the kernel accepted the profile is a separate,
/// control-level observation — `sandbox-exec` does not expose it.
pub(super) fn sbpl_profile(
    policy: &Policy,
    tmpdir: &str,
    exec_map_dirs: &[PathBuf],
) -> Result<(String, Vec<ProcessGrant>), WardenError> {
    sbpl_profile_with_egress(policy, tmpdir, EgressProfile::Native, exec_map_dirs)
}

/// [`sbpl_profile`] with an explicit egress mode — see
/// [`EgressProfile`] for what the two modes emit. `exec_map_dirs`
/// names the dirs whose contents the child may map executable: a pin
/// plan's snapshot staging dirs plus the workload's derived code roots
/// (see [`code_map_dirs`]). Empty when nothing sandbox-mappable is
/// pinned or derivable — the profile then permits code only from the
/// base system-library grants.
pub(super) fn sbpl_profile_with_egress(
    policy: &Policy,
    tmpdir: &str,
    egress: EgressProfile,
    exec_map_dirs: &[PathBuf],
) -> Result<(String, Vec<ProcessGrant>), WardenError> {
    sbpl_profile_for_spawn(policy, tmpdir, egress, exec_map_dirs, &[], None)
}

pub(crate) const SBPL_COMPILE_CEILING_BYTES: usize = super::worker_files::MAX_PROFILE_BYTES;

/// Whether `dir`, a folder derived for code, is the project around the
/// server's code (see [`server_code`]) and lies in a place that only other
/// processes of the server may use. The process then gets the code alone.
fn project_of_others(policy: &Policy, dir: &str, server_code: &[PathBuf]) -> bool {
    let Some(bindings) = policy.grant_bindings.as_deref() else {
        return false;
    };
    let within = |outer: &str, inner: &str| covers_or_same_for(outer, inner, TargetOs::MacOs);
    let mut around = false;
    for code in server_code {
        let code = canonical_grant_path(&code.to_string_lossy());
        if within(&code, dir) {
            return false;
        }
        around |= within(dir, &code);
    }
    let mut others = bindings.elsewhere.values().cloned();
    let mut own = policy.fs.allows().map(|path| match bindings.get(path) {
        Some(bound) => bound.resolved_pattern(),
        None => canonical_grant_path(path),
    });
    around
        && others.any(|place| within(&grant_subtree(place), dir))
        && !own.any(|place| within(&grant_subtree(place), dir))
}

/// What only other processes of the server may use, but lies in `added` or in
/// the folders of the system. An error where the process of `policy` could
/// not run the server without it.
fn places_of_others(
    policy: &Policy,
    added: &[String],
    server_code: &[PathBuf],
) -> Result<Vec<sbpl_elsewhere::ClosedPlace>, WardenError> {
    let Some(bindings) = policy.grant_bindings.as_deref() else {
        return Ok(Vec::new());
    };
    let elsewhere = bindings
        .elsewhere
        .iter()
        .map(|(spelling, place)| (spelling.clone(), grant_subtree(place.clone())))
        .collect();
    let own: Vec<String> = policy
        .fs
        .allows()
        .map(|path| match bindings.get(path) {
            Some(bound) => bound.resolved_pattern(),
            None => canonical_grant_path(path),
        })
        .map(grant_subtree)
        .collect();
    // A link has a place of its own beside what it leads to.
    let server: Vec<String> = server_code
        .iter()
        .map(|path| path.to_string_lossy())
        .flat_map(|path| [canonical_grant_path(&path), path.into_owned()])
        .collect();
    let ranges = sbpl_elsewhere::Ranges {
        own: &own,
        system: BASE_READ_ROOTS,
        added,
        server: &server,
    };
    sbpl_elsewhere::closed_places(&elsewhere, &ranges)
}

/// The private temporary folder of a launch that is only looked at.
pub(super) fn planned_tmpdir(opts: &SpawnOptions) -> PathBuf {
    // The real parent, so that what leads to it resolves as at a launch.
    opts.tmpdir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("mcp-writ-sbx-<launch>")) // nosemgrep: rust.lang.security.temp-dir.temp-dir
}

/// Why no profile can be made for `policy`, found without starting anything.
pub(super) fn policy_refusal(policy: &Policy, opts: &SpawnOptions) -> Option<WardenError> {
    sbpl_profile_for_spawn(
        policy,
        &planned_tmpdir(opts).to_string_lossy(),
        EgressProfile::planned(policy),
        &opts.exec_map_dirs,
        &opts.server_code,
        opts.discovery_grants.as_ref(),
    )
    .err()
}

pub(super) fn sbpl_profile_for_spawn(
    policy: &Policy,
    tmpdir: &str,
    egress: EgressProfile,
    exec_map_dirs: &[PathBuf],
    server_code: &[PathBuf],
    discovery: Option<&super::DiscoveryGrants>,
) -> Result<(String, Vec<ProcessGrant>), WardenError> {
    let bindings = policy.grant_bindings.as_deref();
    let verify = || -> Result<(), WardenError> {
        if let Some(bindings) = bindings {
            bindings.verify().map_err(|e| {
                WardenError::sandbox_setup(SandboxStage::Policy, format!("macOS SBPL: {e}"))
            })?;
        }
        Ok(())
    };
    verify()?;
    // Use the same approved spelling for both conflict checks and emission.
    let approved_pattern = |spelling: &str| match bindings.and_then(|b| b.get(spelling)) {
        Some(bound) => bound.resolved_pattern(),
        None => canonical_grant_path(spelling),
    };
    let grant_path = |spelling: &str| grant_subtree(approved_pattern(spelling));
    let mut p = String::with_capacity(2048);
    let mut grants: Vec<ProcessGrant> = Vec::new();

    fn fs_grant(
        grants: &mut Vec<ProcessGrant>,
        path: &str,
        access: FsAccess,
        origin: GrantOrigin,
        reason: Option<&str>,
    ) {
        grants.push(ProcessGrant {
            subject: GrantSubject::FsPath {
                path: path.to_string(),
                access,
            },
            origin,
            state: ControlState::Planned,
            reason: reason.map(str::to_string),
        });
    }
    fn rule_grant(
        grants: &mut Vec<ProcessGrant>,
        kind: &'static str,
        name: &str,
        origin: GrantOrigin,
    ) {
        grants.push(ProcessGrant {
            subject: GrantSubject::Rule {
                kind,
                name: name.to_string(),
            },
            origin,
            state: ControlState::Planned,
            reason: None,
        });
    }
    /// Emit `(allow <rule_body>)` and record the matching grant — one
    /// call keeps the profile line and the grant entry on the same
    /// inputs, so the launch report cannot diverge from the profile.
    fn emit_rule(
        p: &mut String,
        grants: &mut Vec<ProcessGrant>,
        rule_body: &str,
        kind: &'static str,
        name: &str,
        origin: GrantOrigin,
    ) {
        p.push_str(&format!("(allow {rule_body})\n"));
        rule_grant(grants, kind, name, origin);
    }
    /// Emit `(allow <op> (<selector> "<path>"))`, record the matching fs
    /// grant, and queue `path` as an ancestor/symlink walk input — the
    /// SBPL line, the grant entry, and the walk input share one source.
    #[expect(clippy::too_many_arguments)]
    fn emit_fs(
        p: &mut String,
        grants: &mut Vec<ProcessGrant>,
        walk_inputs: &mut Vec<String>,
        op: &str,
        selector: &str,
        path: &str,
        access: FsAccess,
        origin: GrantOrigin,
    ) {
        p.push_str(&format!("(allow {op} ({selector} \"{path}\"))\n"));
        fs_grant(grants, path, access, origin, None);
        walk_inputs.push(path.to_string());
    }
    // Paths the ancestor/symlink walk must cover — every path the
    // profile grants, collected as each rule emits. The launch report
    // and this walk can never diverge from the generated profile.
    let mut walk_inputs: Vec<String> = Vec::new();

    // --- Base: deny-default ---
    p.push_str("(version 1)\n(deny default)\n");

    // --- Essential process operations ---
    if !policy.denies_child_processes() {
        emit_rule(
            &mut p,
            &mut grants,
            "process-fork",
            "operation",
            "process-fork",
            GrantOrigin::OsImplementation,
        );
    }
    // Other processes must not be seen from here: the arguments of one come
    // with its environment. `(deny default)` leaves `process-info*` open, and
    // the arguments stay open until both are denied. A process still reads
    // its own.
    p.push_str("(deny process-info*)\n");
    for op in [
        "process-exec",
        "signal (target self)",
        "process-info* (target same-sandbox)",
        "sysctl-read (require-not (sysctl-name-prefix \"kern.procargs\"))",
    ] {
        emit_rule(
            &mut p,
            &mut grants,
            op,
            "operation",
            op,
            GrantOrigin::OsImplementation,
        );
    }

    // --- System library reads (required by most processes) ---
    for path in ["/usr/lib", "/System/Library", "/usr/share"] {
        emit_fs(
            &mut p,
            &mut grants,
            &mut walk_inputs,
            "file-read*",
            "subpath",
            path,
            FsAccess::Read,
            GrantOrigin::OsImplementation,
        );
    }

    // --- Dynamic library/framework mapping (required by dyld) ---
    for path in ["/usr/lib", "/System/Library"] {
        emit_rule(
            &mut p,
            &mut grants,
            &format!("file-map-executable (subpath \"{path}\")"),
            "file_map_executable",
            path,
            GrantOrigin::OsImplementation,
        );
    }

    // --- Executable binary paths (required for exec to load binaries) ---
    for path in ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"] {
        emit_fs(
            &mut p,
            &mut grants,
            &mut walk_inputs,
            "file-read-data file-read-metadata",
            "subpath",
            path,
            FsAccess::Read,
            GrantOrigin::OsImplementation,
        );
    }

    // --- Standard config and metadata paths ---
    for path in [
        "/etc/hosts",
        "/etc/resolv.conf",
        "/private/etc/hosts",
        "/private/etc/resolv.conf",
        "/",
    ] {
        emit_fs(
            &mut p,
            &mut grants,
            &mut walk_inputs,
            "file-read*",
            "literal",
            path,
            FsAccess::Read,
            GrantOrigin::OsImplementation,
        );
    }

    // Local timezone data: tz detection (tzlocal, ICU) reads
    // /etc/localtime -> /var/db/timezone/zoneinfo/…; without it a
    // sandboxed server silently computes a different local zone than the
    // unsandboxed host.
    for (selector, path) in [
        ("literal", "/etc/localtime"),
        ("literal", "/private/etc/localtime"),
        ("subpath", "/private/var/db/timezone"),
    ] {
        emit_fs(
            &mut p,
            &mut grants,
            &mut walk_inputs,
            "file-read*",
            selector,
            path,
            FsAccess::Read,
            GrantOrigin::OsImplementation,
        );
    }

    // --- Symlink resolution metadata ---
    p.push_str("(allow file-read-metadata (literal \"/var\"))\n");
    fs_grant(
        &mut grants,
        "/var",
        FsAccess::Traverse,
        GrantOrigin::OsImplementation,
        None,
    );

    // --- Device nodes ---
    for (op, selector, path, access) in [
        ("file-read*", "literal", "/dev/null", FsAccess::Read),
        ("file-read*", "literal", "/dev/urandom", FsAccess::Read),
        ("file-read*", "literal", "/dev/random", FsAccess::Read),
        (
            "file-write-data",
            "literal",
            "/dev/null",
            FsAccess::ReadWrite,
        ),
        (
            "file-read-data file-write-data",
            "subpath",
            "/dev/fd",
            FsAccess::ReadWrite,
        ),
    ] {
        emit_fs(
            &mut p,
            &mut grants,
            &mut walk_inputs,
            op,
            selector,
            path,
            access,
            GrantOrigin::OsImplementation,
        );
    }

    // Every rule for a place of this process alone, with that place.
    let mut allowed: Vec<(String, String)> = Vec::new();

    // --- Private TMPDIR only (no shared /tmp or /private/tmp) ---
    let escaped_tmp = escape_sbpl_path(tmpdir)?;
    let rule = sbpl_read_write_subpath_rule(&escaped_tmp);
    p.push_str(&rule);
    allowed.push((canonical_grant_path(tmpdir), rule));
    grants.push(ProcessGrant {
        subject: GrantSubject::PrivateTmpdir,
        origin: GrantOrigin::Runtime,
        state: ControlState::Planned,
        reason: None,
    });
    walk_inputs.push(tmpdir.to_string());

    // --- IOKit (required for basic system queries) ---
    emit_rule(
        &mut p,
        &mut grants,
        "iokit-open (iokit-registry-entry-class \"RootDomainUserClient\")",
        "iokit_open",
        "RootDomainUserClient",
        GrantOrigin::OsImplementation,
    );

    // --- Mach services (required for basic operation) ---
    let mach_services = [
        "com.apple.system.logger",
        "com.apple.system.opendirectoryd.libinfo",
        "com.apple.system.DirectoryService.libinfo_v1",
        "com.apple.cfprefsd.daemon",
        "com.apple.cfprefsd.agent",
        "com.apple.logd",
        "com.apple.secinitd",
        "com.apple.bsd.dirhelper",
    ];
    p.push_str("(allow mach-lookup\n");
    for (i, service) in mach_services.iter().enumerate() {
        let closing = if i + 1 == mach_services.len() {
            ")"
        } else {
            ""
        };
        p.push_str(&format!("  (global-name \"{service}\"){closing}\n"));
        rule_grant(
            &mut grants,
            "mach_lookup",
            service,
            GrantOrigin::OsImplementation,
        );
    }

    // --- Syslog socket (required for logging) ---
    emit_rule(
        &mut p,
        &mut grants,
        "network-outbound (literal \"/private/var/run/syslog\")",
        "unix_socket_outbound",
        "/private/var/run/syslog",
        GrantOrigin::OsImplementation,
    );

    // Spelled-path conflict checks ran at load time, but a grant like
    // `/etc` canonicalizes to `/private/etc` and could still reach a
    // denied subtree the spelled comparison never saw — under
    // deny-default SBPL an `(allow …)` line is the only thing that would
    // reopen it, so re-check the canonical forms.
    let denied_canon: Vec<String> = policy
        .fs
        .denied_paths
        .iter()
        .map(|d| approved_pattern(d))
        .collect();

    // The same canonical-form argument applies to the writable set: the
    // load-time writable∩executable check compares spelled paths, and
    // runtime-derived exec roots never pass through it at all, so the
    // drop-and-run check has to re-run here on resolved spellings.
    // `tmpdir` is part of the writable surface — its `(allow …
    // file-write* (subpath))` line is emitted above.
    let writable_canon: Vec<String> = policy
        .fs
        .read_write
        .iter()
        .map(|w| grant_path(w))
        .chain(std::iter::once(canonical_grant_path(tmpdir)))
        .collect();
    // Writable paths sitting strictly inside an exec grant — carved out
    // of exec-map coverage below, after every allow lands.
    let mut writable_carves: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();

    let map_dirs: std::collections::BTreeMap<_, _> = exec_map_dirs
        .iter()
        .map(|d| {
            let path = d.to_string_lossy();
            let canon = grant_path(&path);
            (path.into_owned(), canon)
        })
        .filter(|(_, canon)| !project_of_others(policy, canon, server_code))
        .collect();
    // A version 4 worker may be denied a part of what it is allowed: the
    // denies follow every allow below. Up to version 3 such a policy is
    // refused.
    let worker = if policy.uses_isolation() {
        let code: Vec<PathBuf> = map_dirs.values().map(PathBuf::from).collect();
        let files = worker_files::prepare(policy, &code, ScanLimits::default())?;
        for (path, what) in std::iter::once((Path::new(tmpdir), "private temporary folder")).chain(
            code.iter()
                .map(|path| (path.as_path(), "code of the server")),
        ) {
            let path = canonical_grant_path(&path.to_string_lossy());
            if let Some(deny) = files.scan.denies().iter().find(|deny| deny.covers(&path)) {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    format!("the deny '{}' covers '{path}', the {what}", deny.spelling),
                ));
            }
        }
        Some(files)
    } else {
        None
    };
    // What a version 4 grant gets no rule for, and why.
    let withheld = |spelling: &str| worker.as_ref().and_then(|files| files.withheld(spelling));
    let refuse_overlap = |spelled: &str, canon: &str, subtree: bool| match worker {
        Some(_) => Ok(()),
        None => reject_denied_grant(spelled, canon, &denied_canon, subtree),
    };
    let skipped = |path: &str, access: FsAccess, reason: &str| ProcessGrant {
        subject: GrantSubject::FsPath {
            path: path.to_string(),
            access,
        },
        origin: GrantOrigin::Policy,
        state: ControlState::Skipped,
        reason: Some(reason.to_string()),
    };
    let mut carved_roots: Vec<PathBuf> = Vec::new();
    if let Some(scopes) = discovery {
        for dir in &scopes.directories {
            if dir.parent().is_none_or(|p| !scopes.directories.contains(p)) {
                carved_roots.push(dir.clone());
            }
        }
        // Unscanned evidence carries no discovery grant, but it must still
        // narrow a broader derived code root: without the exclusion that
        // runtime grant would reintroduce recursive reads the scan never
        // proved secret-free.
        carved_roots.extend(scopes.unscanned.iter().cloned());
    }

    // --- Policy: read-only paths ---
    for path in &policy.fs.read_only {
        if let Some(reason) = withheld(path) {
            grants.push(skipped(path, FsAccess::Read, reason));
            continue;
        }
        let exact = discovery.is_some_and(|g| g.files.contains(Path::new(path)));
        let collapsed = discovery.is_some_and(|g| g.collapsed.contains(Path::new(path)));
        // Carved paths already name the scanned canonical tree. Re-resolving
        // them here could grant a different target after a link change.
        let canon = if exact || collapsed {
            path.clone()
        } else {
            grant_path(path)
        };
        refuse_overlap(path, &canon, !exact)?;
        let escaped = escape_sbpl_path(&canon)?;
        let map = if exact {
            map_dirs.values().any(|d| Path::new(&canon).starts_with(d))
        } else {
            false
        };
        // A collapsed subtree's exec-map scope is the intersection with
        // each code root, never the whole tree on any overlap: the scan
        // proved the tree secret-free, not code-bearing — only the
        // region a derived code root actually covers needed the
        // per-file exec-map the exact carve carried. A collapsed tree
        // inside a code root intersects in full (the whole subtree maps,
        // the same posture the collapse accepted for reads); a code
        // root inside the tree intersects as just that root.
        let mut exec_intersections: std::collections::BTreeSet<String> = Default::default();
        if collapsed {
            let canon_path = Path::new(&canon);
            for d in map_dirs.values() {
                let map_dir = Path::new(d);
                if canon_path.starts_with(map_dir) {
                    exec_intersections.insert(canon.clone());
                } else if map_dir.starts_with(canon_path) {
                    exec_intersections.insert(d.clone());
                }
            }
        }
        if exact {
            p.push_str(&sbpl_exact_file_rule(&escaped, map));
        } else if collapsed {
            p.push_str(&sbpl_collapsed_read_rules(&escaped));
        } else {
            let rule = sbpl_read_subpath_rule(&escaped);
            p.push_str(&rule);
            allowed.push((canon.clone(), rule));
        }
        for intersection in &exec_intersections {
            reject_exec_in_writable(
                intersection,
                intersection,
                &writable_canon,
                &mut writable_carves,
            )?;
            let escaped_exec = escape_sbpl_path(intersection)?;
            p.push_str(&sbpl_exec_map_rule(&escaped_exec));
            fs_grant(
                &mut grants,
                intersection,
                FsAccess::Execute,
                GrantOrigin::Policy,
                Some("code root inside a collapsed discovery tree"),
            );
        }
        // Record the canonical path the SBPL line actually grants; keep the
        // spelled form in the reason when canonicalization rewrote it, and
        // feed the spelled form to the ancestor/symlink walk — the spelled
        // chain is where its symlink hops live.
        let reason = (canon != *path).then(|| format!("canonicalized from {path}"));
        fs_grant(
            &mut grants,
            &canon,
            if map {
                FsAccess::Execute
            } else {
                FsAccess::Read
            },
            GrantOrigin::Policy,
            reason.as_deref(),
        );
        walk_inputs.push(path.clone());
    }

    let mut launch_link_spellings = std::collections::BTreeSet::new();
    if let Some(discovery) = discovery {
        // Exact-file grants are literal paths in a declarative profile: a
        // replacement symlink planted after scan time would carry the grant
        // to whatever it points at — potentially a denied secret. Seatbelt
        // cannot express no-follow, so enforcement re-validates the scan's
        // object-type proof as close to launch as this layer gets and fails
        // closed on any replacement. The residual post-check swap window is
        // the same boundary every path-based sandbox rule carries.
        for file in &discovery.files {
            let md = std::fs::symlink_metadata(file).map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "exact discovery file '{}' {}: {e}",
                        file.display(),
                        if e.kind() == std::io::ErrorKind::NotFound {
                            "vanished before launch"
                        } else {
                            "could not be revalidated before launch"
                        }
                    ),
                )
            })?;
            if !md.is_file() || md.file_type().is_symlink() {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "exact discovery file '{}' changed type since the scan; refusing to carry its grant",
                        file.display()
                    ),
                ));
            }
            // The final-component check alone is insufficient: scan paths are
            // canonical, so an ancestor replaced by a symlink since the scan
            // would carry the literal rule to a file outside the scanned tree
            // (Seatbelt resolves symlinks when matching). Canonicalizing must
            // reproduce the recorded spelling exactly — a divergence means
            // the ancestry changed and the grant must not launch.
            match std::fs::canonicalize(file) {
                Ok(canonical) if canonical == *file => {}
                Ok(canonical) => {
                    return Err(WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!(
                            "exact discovery file '{}' resolves to '{}' since the scan; refusing to carry its grant",
                            file.display(),
                            canonical.display()
                        ),
                    ));
                }
                Err(e) => {
                    return Err(WardenError::sandbox_setup(
                        SandboxStage::Apply,
                        format!(
                            "exact discovery file '{}' cannot be revalidated: {e}",
                            file.display()
                        ),
                    ));
                }
            }
        }
        for link in &discovery.launch_links {
            let path = link.to_str().ok_or_else(|| {
                WardenError::sandbox_setup(SandboxStage::Policy, "non-UTF-8 launch link")
            })?;
            // Only a helper's configuration is a regular file here. The
            // helper works without it.
            if link.symlink_metadata().is_ok_and(|meta| meta.is_file())
                && denied_canon
                    .iter()
                    .any(|denied| covers_or_same_for(denied, path, TargetOs::MacOs))
            {
                continue;
            }
            reject_exec_in_writable(path, path, &writable_canon, &mut writable_carves)?;
            let escaped = escape_sbpl_path(path)?;
            p.push_str(&sbpl_launch_link_rule(&escaped));
            fs_grant(
                &mut grants,
                path,
                FsAccess::Execute,
                GrantOrigin::Runtime,
                Some("symlink to a launched program or its library, or its configuration file"),
            );
            // Queue the leaf so its parent is part of the ancestor walk, but
            // suppress the leaf's plainer generic read rule below: SBPL's
            // last-match semantics would strip executable-map permission.
            launch_link_spellings.insert(path.to_owned());
            walk_inputs.push(path.to_owned());
        }
        for dir in &discovery.directories {
            let path = dir.to_str().ok_or_else(|| {
                WardenError::sandbox_setup(SandboxStage::Policy, "non-UTF-8 discovery directory")
            })?;
            if denied_canon
                .iter()
                .any(|denied| covers_or_same_for(denied, path, TargetOs::MacOs))
            {
                continue;
            }
            let escaped = escape_sbpl_path(path)?;
            p.push_str(&sbpl_directory_rule(&escaped));
            fs_grant(
                &mut grants,
                path,
                FsAccess::Traverse,
                GrantOrigin::Runtime,
                Some("discovery directory listing"),
            );
            walk_inputs.push(path.to_owned());
        }
        // Homebrew's programs open their libraries through links, and so do
        // packages that pnpm installed.
        let closed: Vec<&Path> = (discovery.unscanned.iter().map(PathBuf::as_path))
            .chain(denied_canon.iter().map(Path::new))
            .collect();
        let escape = |path: &Path| {
            escape_sbpl_path(path.to_str().ok_or_else(|| {
                WardenError::sandbox_setup(SandboxStage::Policy, "non-UTF-8 discovery directory")
            })?)
        };
        let scanned = discovery.directories.iter().chain(&discovery.collapsed);
        for (tree, inside) in scanned_link_trees(scanned, &closed) {
            let inside: Vec<String> = inside.into_iter().map(escape).collect::<Result<_, _>>()?;
            p.push_str(&sbpl_scanned_links_rule(&escape(tree)?, &inside));
            fs_grant(
                &mut grants,
                &tree.to_string_lossy(),
                FsAccess::Traverse,
                GrantOrigin::Runtime,
                Some("symlinks in a scanned discovery tree"),
            );
        }
    }

    // --- Policy: read-write paths ---
    for path in &policy.fs.read_write {
        if let Some(reason) = withheld(path) {
            grants.push(skipped(path, FsAccess::ReadWrite, reason));
            continue;
        }
        let canon = grant_path(path);
        refuse_overlap(path, &canon, true)?;
        let escaped = escape_sbpl_path(&canon)?;
        let rule = sbpl_read_write_subpath_rule(&escaped);
        p.push_str(&rule);
        allowed.push((canon.clone(), rule));
        let reason = (canon != *path).then(|| format!("canonicalized from {path}"));
        fs_grant(
            &mut grants,
            &canon,
            FsAccess::ReadWrite,
            GrantOrigin::Policy,
            reason.as_deref(),
        );
        walk_inputs.push(path.clone());
    }

    // --- Policy: executable paths (`mode="exec"`) ---
    // Readable AND mappable as code — a runtime prefix or project dir
    // the user opts in to as a code source. Never writable: the grammar
    // keeps exec disjoint from mode="write" so the profile's
    // writable-never-executable invariant cannot be escaped by policy.
    for path in &policy.fs.executable {
        if let Some(reason) = withheld(path) {
            grants.push(skipped(path, FsAccess::Execute, reason));
            continue;
        }
        let canon = grant_path(path);
        refuse_overlap(path, &canon, true)?;
        reject_exec_in_writable(path, &canon, &writable_canon, &mut writable_carves)?;
        let escaped = escape_sbpl_path(&canon)?;
        let rule = sbpl_exec_read_rule(&escaped, &[]);
        p.push_str(&rule);
        allowed.push((canon.clone(), rule + &sbpl_exec_rule(&escaped)));
        let reason = (canon != *path).then(|| format!("canonicalized from {path}"));
        fs_grant(
            &mut grants,
            &canon,
            FsAccess::Execute,
            GrantOrigin::Policy,
            reason.as_deref(),
        );
        walk_inputs.push(path.clone());
    }

    // --- Exec-mappable dirs: staged snapshot dirs (a pinned workload
    //     execs the staged copies by path — macOS has no exec'able fd
    //     spelling) and derived workload code roots (runtime prefixes,
    //     dylib package dirs, payload dirs). Read + executable-map but
    //     no write — the child can never turn one into a drop-and-run
    //     channel, matching the private-TMPDIR posture.
    let added: Vec<String> = map_dirs.values().cloned().collect();
    for (staged, canon) in map_dirs {
        refuse_overlap(&staged, &canon, true)?;
        reject_exec_in_writable(&staged, &canon, &writable_canon, &mut writable_carves)?;
        // Runtime-derived code roots can overlap a carved payload. Keep the
        // original mapping permission on its listed files only.
        if carved_roots
            .iter()
            .any(|root| Path::new(&canon).starts_with(root))
        {
            continue;
        }
        let escaped = escape_sbpl_path(&canon)?;
        let mut exclusions: Vec<String> = Vec::new();
        for root in carved_roots
            .iter()
            .filter(|root| root.as_path().starts_with(&canon))
        {
            let root = root.to_str().ok_or_else(|| {
                WardenError::sandbox_setup(SandboxStage::Policy, "non-UTF-8 discovery exclusion")
            })?;
            exclusions.push(escape_sbpl_path(root)?);
        }
        let rule = sbpl_exec_read_rule(&escaped, &exclusions);
        p.push_str(&rule);
        allowed.push((canon.clone(), rule + &sbpl_exec_rule(&escaped)));
        fs_grant(
            &mut grants,
            &canon,
            FsAccess::Execute,
            GrantOrigin::Runtime,
            (!exclusions.is_empty()).then_some("excludes carved discovery trees"),
        );
        walk_inputs.push(staged);
    }

    // --- Places of other processes in the ranges added above ---
    let closed = places_of_others(policy, &added, server_code)?;
    p.push_str(&sbpl_elsewhere::rules(&closed, &allowed)?);
    if let Some(files) = &worker {
        let limits = ScanLimits::default();
        for folder in sbpl_elsewhere::refuse_second_names(&files.scan, &closed, &allowed, limits)? {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "fs_unverified",
                    name: folder.display().to_string(),
                },
                origin: GrantOrigin::Runtime,
                state: ControlState::Skipped,
                reason: Some(
                    "allowed to other processes of the server only, but cannot be read: hard \
                     links to files in it are not detected"
                        .to_string(),
                ),
            });
        }
    }
    for place in closed {
        grants.push(ProcessGrant {
            subject: GrantSubject::Rule {
                kind: "fs_other_worker",
                name: place.spelling,
            },
            origin: GrantOrigin::Runtime,
            state: ControlState::Planned,
            reason: Some(format!(
                "'{}' is allowed to other processes of the server only, so it is taken out of \
                 what this one reads automatically",
                place.path
            )),
        });
    }

    // --- Exec-map carve-outs: a writable path nested inside an exec
    //     grant keeps its declared read+write coverage but can never
    //     supply code — the derived exec-map breadth is what narrows.
    //     Emitted after every map-executable allow because SBPL takes
    //     the last matching rule.
    for i in writable_carves {
        let escaped = escape_sbpl_path(&writable_canon[i])?;
        p.push_str(&sbpl_deny_exec_map_rule(&escaped));
    }

    // --- Traversal: a granted path is unreachable when its ancestors
    // cannot even be stat'd — runtimes walk components explicitly
    // (Node's realpathSync module loader, CPython's getpath realpath).
    // Grant metadata on every ancestor of every granted path; "/" is
    // already covered by the literal above. Symlink hops in the spelled
    // form additionally need file-read-data — following the link is a
    // read of the link vnode (e.g. /tmp -> private/tmp).
    // BTreeSet: SBPL lines and grant entries are emitted in sorted order
    // so the same policy always produces the same profile text.
    //
    // /bin/sh is a shim that opens this symlink at startup to pick the
    // real shell; it is a walk input only — the leaf-symlink check below
    // grants file-read* on it.
    walk_inputs.push("/private/var/select/sh".to_string());
    let mut ancestors = std::collections::BTreeSet::new();
    let mut links = std::collections::BTreeSet::new();
    for spelled in &walk_inputs {
        for anc in Path::new(&grant_path(spelled)).ancestors().skip(1) {
            let s = anc.to_string_lossy().into_owned();
            if s != "/" {
                ancestors.insert(s);
            }
        }
        // Keep the symlink hops from the authored spelling (e.g. /tmp),
        // but spell a relative hop as a literal under the approved cwd.
        let absolute = bindings
            .filter(|b| Path::new(spelled).is_relative() && b.get(spelled).is_some())
            .map(|b| b.cwd.resolved.join(spelled));
        let spelled_path = absolute.as_deref().unwrap_or_else(|| Path::new(spelled));
        for anc in spelled_path.ancestors() {
            if anc.parent().is_none() {
                continue;
            }
            let s = anc.to_string_lossy().into_owned();
            let is_link = std::fs::symlink_metadata(anc)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            if is_link {
                if !launch_link_spellings.contains(&s) {
                    links.insert(s);
                }
            } else if anc != spelled_path {
                ancestors.insert(s);
            }
        }
    }
    for s in links {
        let escaped = escape_sbpl_path(&s)?;
        p.push_str(&sbpl_read_literal_rule(&escaped));
        fs_grant(
            &mut grants,
            &s,
            FsAccess::Read,
            GrantOrigin::Runtime,
            Some("symlink hop on a granted path"),
        );
    }
    // getcwd(2) re-opens every `..` component — a directory read, not
    // traversal metadata. The private tmpdir's ancestor chain (the cwd
    // a deny-by-default child is started in) additionally gets a real
    // read grant so shells and subprocess machinery can resolve their
    // working directory; those dirs keep their traversal metadata
    // below as well — the emits are additive.
    let readable_ancestors: std::collections::BTreeSet<String> =
        Path::new(&canonical_grant_path(tmpdir))
            .ancestors()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned())
            .filter(|s| s != "/")
            .collect();
    for s in &readable_ancestors {
        let escaped = escape_sbpl_path(s)?;
        p.push_str(&sbpl_read_literal_rule(&escaped));
        fs_grant(
            &mut grants,
            s,
            FsAccess::Read,
            GrantOrigin::Runtime,
            Some("private tmpdir ancestor — getcwd needs a directory read"),
        );
    }
    for s in ancestors {
        let escaped = escape_sbpl_path(&s)?;
        p.push_str(&sbpl_metadata_literal_rule(&escaped));
        fs_grant(
            &mut grants,
            &s,
            FsAccess::Traverse,
            GrantOrigin::Runtime,
            Some("ancestor of a granted path"),
        );
    }

    // After every rule that allows files: the last one that fits decides.
    p.push_str(NO_FOLDER_CLONES);

    // --- Denied parts of the allowed ranges ---
    if let Some(files) = &worker {
        let writable: Vec<PathBuf> = writable_canon.iter().map(PathBuf::from).collect();
        p.push_str(&sbpl_deny::deny_rules(&files.scan, &writable)?);
        for deny in files.scan.denies() {
            rule_grant(&mut grants, "fs_deny", &deny.spelling, GrantOrigin::Policy);
        }
        grants.extend(files.notes());
    }

    // --- Network rules ---
    let proxied = matches!(egress, EgressProfile::ConnectProxy { .. });
    if let EgressProfile::ConnectProxy {
        proxy_port,
        library,
    } = egress
    {
        if let Some(library) = library {
            p.push_str(&library_rules(&library)?);
            fs_grant(
                &mut grants,
                &library.to_string_lossy(),
                FsAccess::Execute,
                GrantOrigin::Runtime,
                Some("takes the connections of programs that know no proxy to it"),
            );
        }
        // The single endpoint every outbound TCP connect is pinned to —
        // the loopback CONNECT proxy, which evaluates the policy's real
        // destination rules. Emitted unconditionally so the kernel
        // never sees an unrestricted `network-outbound`, whatever the
        // policy's default posture says.
        emit_rule(
            &mut p,
            &mut grants,
            &format!("network-outbound (remote tcp \"localhost:{proxy_port}\")"),
            "connect_proxy",
            &match proxy_port {
                0 => "localhost (port chosen at launch)".to_string(),
                port => format!("localhost:{port}"),
            },
            GrantOrigin::Runtime,
        );
    }
    if proxied || policy.network.outbound.deny_all_others {
        // Consume the allow rules *with* their qualifiers, not the
        // flat `allowed`/`allowed_cidrs` lists: a parsed
        // `allow host="localhost:8080"` folds its port out of
        // `allowed` (`allowed_port_qualified` keeps the spelling), and
        // bare-port / scoped-wildcard entries (`443`, `* port=443`)
        // exist only in `egress_rules` — iterating the flat lists
        // would emit no rule for any of them. The qualifiers also
        // gate the emit itself: SBPL `remote tcp` rules carry no
        // proto, so a `proto=udp`-only rule must be skipped rather
        // than silently widened to a TCP grant it never declared.
        for rule in policy
            .network
            .outbound
            .egress_rules()
            .iter()
            .filter(|r| r.allow)
        {
            let host = match &rule.dest {
                crate::policy::EgressDest::Host(h) => h.as_str(),
                // `cidr` entries are IP-layer rules — the SBPL profile
                // can only express `localhost:port` remote endpoints,
                // so none of them emit a rule.
                crate::policy::EgressDest::Cidr(cidr) => {
                    grants.push(ProcessGrant {
                        subject: GrantSubject::Rule {
                            kind: "net_destination_cidr",
                            name: cidr.clone(),
                        },
                        origin: GrantOrigin::Policy,
                        state: ControlState::Skipped,
                        reason: Some(if proxied {
                            "SBPL remote rules express localhost ports only — this \
                             IP-layer entry is enforced by the CONNECT proxy"
                                .to_string()
                        } else {
                            "SBPL remote rules express localhost ports only — this \
                             IP-layer entry is enforced at the RPC layer only"
                                .to_string()
                        }),
                    });
                    continue;
                }
                // `allow unix=` is a Linux-only opt-in — the schema
                // validator refuses it off Linux, so the arm only
                // guards a programmatic policy that skipped
                // validation.
                crate::policy::EgressDest::Unix(u) => {
                    grants.push(ProcessGrant {
                        subject: GrantSubject::Rule {
                            kind: "unix_connect",
                            name: format!("unix={u}"),
                        },
                        origin: GrantOrigin::Policy,
                        state: ControlState::Skipped,
                        reason: Some(
                            "AF_UNIX opt-ins are a Linux-only opt-in — the SBPL \
                             profile cannot express socket-path grants"
                                .to_string(),
                        ),
                    });
                    continue;
                }
            };
            // The grant row names the effective destination spelling
            // (`host` plus a declared `:port` the flat list folded).
            let rule_name = match rule.port {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
            let skip = |grants: &mut Vec<ProcessGrant>, reason: String| {
                grants.push(ProcessGrant {
                    subject: GrantSubject::Rule {
                        kind: "tcp_host",
                        name: rule_name.clone(),
                    },
                    origin: GrantOrigin::Policy,
                    state: ControlState::Skipped,
                    reason: Some(reason),
                });
            };
            // A rule whose qualifiers cover no TCP gets no rule —
            // emitting `remote tcp` would grant a TCP reach the
            // policy never allowed (the SBPL form cannot express
            // proto).
            let tcp_blocked = !rule.proto.covers(crate::policy::EgressProto::Tcp);
            let extracted = match extract_local_port(host) {
                Ok(spelled_port) => {
                    // `Ok` = a local shape (loopback name, wildcard,
                    // or bare port); the effective port is the
                    // spelling's own port else the rule qualifier's.
                    spelled_port.or(rule.port)
                }
                Err(e) => {
                    // In proxy mode a remote host/name is not a build
                    // failure (the proxy enforces it); under the native
                    // path the refusal contract of `extract_local_port`
                    // still applies — propagate it there.
                    if !proxied {
                        return Err(e);
                    }
                    let reason = if tcp_blocked {
                        "no local port extracted and no TCP coverage — no SBPL rule \
                         is emitted; UDP has no CONNECT-proxy path and is denied \
                         outright, so the rule authorizes nothing on this path"
                            .to_string()
                    } else {
                        "no local port extracted; no SBPL rule is emitted — \
                         this destination is enforced by the CONNECT proxy"
                            .to_string()
                    };
                    skip(&mut grants, reason);
                    continue;
                }
            };
            match extracted {
                Some(port) => {
                    if proxied && !is_explicit_loopback_host(host) {
                        // Proxy mode: only an entry that names an
                        // explicit loopback endpoint gets a direct
                        // `localhost:port` rule — bare-port and
                        // `*`-wildcard spellings name a wider
                        // destination set than loopback, so they route
                        // to the CONNECT proxy (which judges each
                        // CONNECT authority) instead of a direct SBPL
                        // grant the policy did not declare.
                        skip(
                            &mut grants,
                            "not an explicit loopback endpoint; no SBPL rule is \
                             emitted — this destination is enforced by the CONNECT \
                             proxy"
                                .to_string(),
                        );
                    } else if tcp_blocked {
                        skip(
                            &mut grants,
                            if proxied {
                                "rule covers no TCP and UDP egress is denied outright \
                                 on this path — no SBPL rule is emitted"
                                    .to_string()
                            } else {
                                "rule covers no TCP — SBPL remote rules are tcp-only, \
                                 so emitting one would widen it; enforced at the RPC \
                                 layer only"
                                    .to_string()
                            },
                        );
                    } else {
                        emit_rule(
                            &mut p,
                            &mut grants,
                            &format!("network-outbound (remote tcp \"localhost:{port}\")"),
                            "tcp_loopback",
                            &format!("localhost:{port}"),
                            GrantOrigin::Policy,
                        );
                    }
                }
                None => {
                    if tcp_blocked {
                        skip(
                            &mut grants,
                            if proxied {
                                "rule covers no TCP and UDP egress is denied outright \
                                 on this path — no SBPL rule is emitted"
                                    .to_string()
                            } else {
                                "rule covers no TCP — SBPL remote rules are tcp-only, \
                                 so emitting one would widen it; enforced at the RPC \
                                 layer only"
                                    .to_string()
                            },
                        );
                    } else {
                        skip(
                            &mut grants,
                            if proxied {
                                "no local port extracted; no SBPL rule is emitted — \
                                 this destination is enforced by the CONNECT proxy"
                                    .to_string()
                            } else {
                                "no local port extracted; no SBPL rule is emitted — \
                                 this entry is enforced at the RPC layer only"
                                    .to_string()
                            },
                        );
                    }
                }
            }
        }
        // In proxy mode `allow_listen` is honored as loopback-only: the
        // workload may bind/accept TCP on loopback, never an external
        // interface. UDP has no proxy path and stays fully denied.
        if proxied && policy.network.inbound.allow_listen {
            emit_rule(
                &mut p,
                &mut grants,
                "network-bind (local tcp \"localhost:*\")",
                "network_bind",
                "loopback-only (proxy mode)",
                GrantOrigin::Policy,
            );
            emit_rule(
                &mut p,
                &mut grants,
                "network-inbound (local tcp \"localhost:*\")",
                "network_inbound",
                "loopback-only (proxy mode)",
                GrantOrigin::Policy,
            );
        }
    } else {
        emit_rule(
            &mut p,
            &mut grants,
            "network-outbound",
            "network_outbound",
            "unrestricted",
            GrantOrigin::Policy,
        );
        if policy.network.inbound.allow_listen {
            emit_rule(
                &mut p,
                &mut grants,
                "network-bind",
                "network_bind",
                "unrestricted",
                GrantOrigin::Policy,
            );
        }
    }

    // --- DNS resolution (allow mDNSResponder only when egress is open) ---
    // In CONNECT-proxy mode the OS resolver stays denied: an
    // OS-resolved name could reach an upstream DNS server the policy
    // never judged (a covert egress channel), and proxied clients do
    // not need it — they hand the hostname to the proxy, which resolves
    // outside the sandbox. Native deny-all egress makes the same
    // trade-off: the resolver is itself an unmediated network service,
    // so `getaddrinfo` fails closed rather than punching a DNS-shaped
    // hole through the denied outbound posture. Open native egress keeps
    // the lookup because ordinary resolution is part of that posture.
    let every_destination = !proxied && !policy.network.outbound.deny_all_others;
    if every_destination {
        emit_rule(
            &mut p,
            &mut grants,
            "mach-lookup (global-name \"com.apple.mDNSResponder\")",
            "mach_lookup",
            "com.apple.mDNSResponder",
            GrantOrigin::OsImplementation,
        );
    }

    // --- Certificates ---
    // To verify a certificate, trustd fetches what its URLs name, and a
    // process can write any URL into a certificate of its own. So whoever
    // reaches trustd also reaches every web server. That is nothing new for
    // a process with every destination. For any other the policy has to say
    // so: Go, for one, verifies no certificate without trustd.
    if every_destination || policy.network.system_certificate_check {
        for service in ["com.apple.trustd", "com.apple.trustd.agent"] {
            emit_rule(
                &mut p,
                &mut grants,
                &format!("mach-lookup (global-name \"{service}\")"),
                "mach_lookup",
                service,
                GrantOrigin::OsImplementation,
            );
        }
    }

    // The seatbelt compiler stalls — `sandbox-exec` hangs forever with
    // no error and no exec — past roughly 700 KB of SBPL text (measured
    // on macOS 26: ~716 KB compiles, ~740 KB never starts the child).
    // Grant budgets are counted in entries, but path length and the
    // ancestor-metadata lines decide the byte total, so the count alone
    // cannot promise a compilable profile. Refuse oversize text here,
    // where the failure is a bounded error instead of an infinite hang.
    if p.len() > SBPL_COMPILE_CEILING_BYTES {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Policy,
            format!(
                "sandbox profile is {} bytes, over the {}-byte compile ceiling — the \
                 macOS seatbelt compiler cannot reliably compile profiles past \
                 roughly 700 KB and hangs forever instead of failing; narrow the \
                 filesystem grants",
                p.len(),
                SBPL_COMPILE_CEILING_BYTES
            ),
        ));
    }

    // The auxiliary traversal rules inspect link metadata. Refuse a
    // changed binding before this profile can be handed to sandbox-exec.
    verify()?;
    Ok((p, grants))
}

/// The library is loaded, the relays beside it are started, and neither is
/// written, also where the policy lets the process write around them. The
/// folders above are those of the private temporary folder, and open like them.
fn library_rules(library: &Path) -> Result<String, WardenError> {
    let folder = library.parent().unwrap_or(library);
    let file = escape_sbpl_path(&library.to_string_lossy())?;
    let folder = escape_sbpl_path(&folder.to_string_lossy())?;
    Ok(format!(
        "(allow file-read* process-exec (subpath \"{folder}\"))\n\
         (allow file-map-executable (literal \"{file}\"))\n\
         (deny file-write* (subpath \"{folder}\"))\n"
    ))
}

/// Resolve a policy path to the form the kernel matches. Sandbox filters
/// compare the fully-resolved vnode path, so a grant written as `/tmp/x`
/// would never match `/private/tmp/x`. Canonicalize the deepest existing
/// ancestor and reattach the remainder so write targets that do not
/// exist yet still resolve; fall back to the literal when nothing does.
pub(crate) fn canonical_grant_path(path: &str) -> String {
    let mut cursor = Path::new(path).to_path_buf();
    let mut tail = Vec::new();
    loop {
        match cursor.canonicalize() {
            Ok(mut canon) => {
                for seg in tail.iter().rev() {
                    canon.push(seg);
                }
                return canon.to_string_lossy().into_owned();
            }
            Err(_) => match cursor.file_name() {
                Some(name) => {
                    tail.push(name.to_os_string());
                    cursor.pop();
                }
                None => return path.to_string(),
            },
        }
    }
}

/// The path an SBPL `subpath` filter takes for the grant `pattern`. The
/// filter compares literal strings and covers the path and everything below
/// it, which is what a trailing `/**` says, so that suffix goes. Any other
/// wildcard stays and matches nothing: dropping it would grant more than the
/// policy names.
pub(crate) fn grant_subtree(mut pattern: String) -> String {
    let root = pattern.trim_end_matches("/**");
    // `/**` alone names the whole filesystem, never an empty path.
    if !root.is_empty() && !root.split('/').any(|part| matches!(part, "*" | "**")) {
        pattern.truncate(root.len());
    }
    pattern
}

/// A canonicalized grant must not equal, contain, or sit inside a
/// canonicalized denied path — any overlap means the `(allow …)` line
/// would silently re-allow what the policy denied.
fn reject_denied_grant(
    spelled: &str,
    canon: &str,
    denied_canon: &[String],
    subtree_grant: bool,
) -> Result<(), WardenError> {
    for denied in denied_canon {
        let overlaps = if subtree_grant {
            deny_pattern_intersects_recursive_grant_for(denied, canon, TargetOs::MacOs)
        } else {
            deny_pattern_covers(denied, canon)
        };
        if overlaps {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Policy,
                format!(
                    "filesystem grant '{spelled}' resolves to '{canon}', which overlaps denied path '{denied}'"
                ),
            ));
        }
    }
    Ok(())
}

/// A canonicalized exec grant must not sit inside (or equal) a
/// canonicalized writable path — a writable code root is the
/// drop-and-run channel the writable-never-executable invariant exists
/// to close, and no narrowing can preserve both halves. The opposite
/// direction resolves differently: a writable path strictly *inside*
/// the exec dir is declared data-writability colliding with derived
/// exec-map breadth, so the writable grant keeps its declared coverage
/// while exec-map is carved back out of the writable subtree at
/// emission (SBPL is last-match-wins — the carve-out deny lands after
/// every map-executable allow). Records those carve-outs, as indexes
/// into `writable_canon`, for the caller to emit.
fn reject_exec_in_writable(
    spelled: &str,
    canon: &str,
    writable_canon: &[String],
    carves: &mut std::collections::BTreeSet<usize>,
) -> Result<(), WardenError> {
    for (i, writable) in writable_canon.iter().enumerate() {
        if covers_or_same_for(writable, canon, TargetOs::MacOs) {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Policy,
                format!(
                    "executable filesystem grant '{spelled}' resolves to '{canon}', which overlaps writable path '{writable}': a writable+executable directory is a drop-and-run channel"
                ),
            ));
        }
        if covers_or_same_for(canon, writable, TargetOs::MacOs) {
            carves.insert(i);
        }
    }
    Ok(())
}

/// Per-launch private directory used as TMPDIR inside the sandbox.
/// Removed when dropped (kept alive by the child wrapper).
pub struct PrivateTmpDir {
    path: PathBuf,
}

impl PrivateTmpDir {
    pub(crate) fn create(label: &str) -> Result<Self, WardenError> {
        crate::fspriv::create_private_tempdir(label)
            .map(|path| Self { path })
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("creating private TMPDIR: {e}"),
                )
            })
    }

    pub(super) fn profile_argument(
        &self,
        profile: String,
        discovery: bool,
    ) -> Result<(&'static str, std::ffi::OsString), WardenError> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !discovery {
            return Ok(("-p", profile.into()));
        }
        let path = self.path.join("discovery.sb");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                file.write_all(profile.as_bytes())
            })
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("writing discovery profile: {e}"),
                )
            })?;
        Ok(("-f", path.into_os_string()))
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Create a per-launch private directory used as TMPDIR inside the sandbox.
pub fn create_private_tmpdir() -> Result<PrivateTmpDir, WardenError> {
    PrivateTmpDir::create("sbx")
}

/// Child process plus the private TMPDIR that must outlive it.
pub struct MacosChild {
    child: Child,
    /// Process group id captured at spawn (`process_group(0)` ⇒ pgid ==
    /// child pid). The group outlives its leader while any descendant
    /// still belongs to it, so the retained id stays a valid kill target
    /// after the leader has exited — unlike a `child.id()` read.
    pgid: u32,
    /// Whether the leader has been reaped by `wait`/`try_wait`. Once
    /// reaped, the freed pid/pgid may name a recycled, unrelated
    /// process group — group signaling must stop.
    reaped: bool,
    _tmpdir: PrivateTmpDir,
}

impl MacosChild {
    /// Observe the leader's exit before reaping it. A blocking `WNOWAIT`
    /// waitid keeps the zombie — and therefore the pgid the sweep names —
    /// allocated; sweeping after `wait` has already reaped could signal a
    /// recycled, unrelated process group.
    pub fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        if !self.reaped && self.leader_exited_unreaped(true).unwrap_or(false) {
            // Leader is a zombie still pinning the group — sweep the
            // surviving descendants, then the real wait reaps it below.
            self.sweep_group();
        }
        let status = self.child.wait();
        if status.is_ok() {
            self.reaped = true;
        }
        status
    }

    /// True when the leader has exited but not yet been reaped — see
    /// [`exited_unreaped`] for the probe semantics. A probe failure
    /// surfaces as `Err`.
    #[cfg(unix)]
    fn leader_exited_unreaped(&self, blocking: bool) -> std::io::Result<bool> {
        exited_unreaped(self.child.id(), blocking)
    }

    /// Freeze/capture descendants, then SIGKILL the process group by
    /// the pgid captured at spawn. The ordering matters for explicit
    /// kills: a `setsid` escapee is still parent-linked while the
    /// leader lives, but becomes unreachable if the leader is killed
    /// before the scan. Skipped once the leader has been reaped: the
    /// freed pgid could then name a recycled, unrelated group.
    fn sweep_group(&self) {
        if self.reaped {
            return;
        }
        crate::warden::child::freeze_kill_unix_descendants(self.child.id(), self.pgid);
    }

    pub fn kill(&mut self) -> std::io::Result<()> {
        self.sweep_group();
        self.child.kill()
    }

    /// Non-blocking poll that reaps on `Some`. The `WNOWAIT` probe is
    /// authoritative: a *confirmed* "still running" report returns
    /// `None` *without* ever letting the inner call reap — an exit
    /// landing after the probe is the next poll's report, so `probe →
    /// sweep while the pgid is pinned → reap` is the only order this
    /// method produces. A probe that cannot answer surfaces as `Err`
    /// *without* reaping: letting the inner call reap there could mark
    /// `reaped` while the descendant sweep never ran — stranding the leader's
    /// descendants and pinning the sweep behind a flag that says the
    /// group is already gone. A reaped leader delegates to the inner
    /// call so its cached status is preserved.
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        if self.reaped {
            return self.child.try_wait();
        }
        match self.leader_exited_unreaped(false) {
            Ok(false) => return Ok(None),
            Err(e) => return Err(e),
            Ok(true) => {
                // Leader is a zombie still pinning the group — sweep
                // the surviving descendants, then the inner call
                // reaps it.
                self.sweep_group();
            }
        }
        let status = self.child.try_wait();
        if matches!(status, Ok(Some(_))) {
            self.reaped = true;
        }
        status
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }
}

impl std::ops::Deref for MacosChild {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for MacosChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for MacosChild {
    fn drop(&mut self) {
        // The group is killed whether or not the leader already exited:
        // descendants it spawned still hold the pgid and must not
        // outlive the session. `sweep_group` skips a reaped leader —
        // the freed pgid may have been recycled into another group.
        self.sweep_group();
        match self.try_wait() {
            Ok(Some(_)) => {}
            _ => {
                let _ = self.child.kill();
                let _ = self.wait();
            }
        }
    }
}

/// Spawn a child process sandboxed via `sandbox-exec`.
///
/// The helper is invoked by its validated absolute path only — `PATH`
/// order can never substitute a fake helper that skips the profile.
pub fn spawn_sandboxed(
    policy: &Policy,
    command: &str,
    args: &[String],
) -> Result<MacosChild, WardenError> {
    let helper = super::sandbox_exec::sandbox_exec_path()?;
    let tmpdir = create_private_tmpdir()?;
    let sbpl = generate_sbpl_with_tmpdir(policy, tmpdir.path().to_string_lossy().as_ref())?;

    let mut cmd = Command::new(&helper);
    cmd.arg("-p")
        .arg(&sbpl)
        .arg("--")
        .arg(command)
        .args(args)
        .env("TMPDIR", tmpdir.path())
        .env("TMP", tmpdir.path())
        .env("TEMP", tmpdir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // The workload's stderr is attacker-controlled — piped through
        // the sanitized relay, never raw to the terminal.
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        cmd.process_group(0);
        // fd hygiene: the child seals every ambient descriptor above
        // stdio — sandboxed or not, inherited fds are capabilities the
        // SBPL path rules never mediated.
        super::attach_fd_hygiene(&mut cmd, &[])
            .map_err(|e| WardenError::sandbox_setup(SandboxStage::Prepare, e.to_string()))?;
    }
    let mut child = super::child::spawn_and_register(|| cmd.spawn(), |c| c.id(), 0)
        .map_err(WardenError::ProcessSpawn)?;
    if let Some(err) = child.stderr.take()
        && let Err(error) = crate::termutil::relay_child_stderr_blocking(err)
    {
        let pgid = child.id();
        let mut child = MacosChild {
            child,
            pgid,
            reaped: false,
            _tmpdir: tmpdir,
        };
        let _ = child.kill();
        let _ = child.wait();
        return Err(WardenError::ProcessSpawn(error));
    }
    let pgid = child.id();
    Ok(MacosChild {
        child,
        pgid,
        reaped: false,
        _tmpdir: tmpdir,
    })
}

/// `Ok(true)` when `pid` exited but has not yet been reaped, `Ok(false)`
/// when it is confirmed still running. The `WNOWAIT` waitid reports the
/// exit while keeping the zombie, so the pid — and the process-group id
/// a sweep names — stays reserved until a real wait consumes it.
/// `blocking` omits `WNOHANG` so the probe itself waits for the exit
/// (used by `MacosChild::wait`); callers polling pass `WNOHANG`.
/// `waitid` is the call where `WNOWAIT` is specified; under `WNOHANG` it
/// returns 0 for both a report and "nothing to report", so `si_pid`
/// distinguishes the two. EINTR is retried — a caught signal landing
/// mid-probe is not evidence of state. Any other wait error surfaces
/// as `Err` so callers can tell "confirmed running" apart from
/// "unanswerable probe".
#[cfg(unix)]
fn exited_unreaped(pid: u32, blocking: bool) -> std::io::Result<bool> {
    let flags = libc::WEXITED | libc::WNOWAIT | if blocking { 0 } else { libc::WNOHANG };
    loop {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) };
        if ret == 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            return Ok(unsafe { info.si_pid() } == pid as libc::pid_t);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINTR) {
            // A probe that could not answer (ECHILD — not or no longer
            // a waitable child) is surfaced, not read as "running":
            // treating it as alive would poll a dead launch forever.
            return Err(e);
        }
    }
}

/// Result of the post-spawn liveness probe ([`initial_exit_check`]).
///
/// `sandbox-exec` applies the profile to itself and then execs the
/// workload, so a rejected profile or an un-exec'able command exits the
/// process within milliseconds — though a workload that simply finishes
/// quickly exits the same way, so an early exit alone does not prove
/// rejection. Surviving the window is the only post-spawn fact the
/// mechanism exposes — it never proves the kernel accepted individual
/// rules.
pub(crate) enum SpawnLiveness {
    /// The process was still running when the probe window ended.
    Running,
    /// The process exited inside the probe window (status recorded).
    Exited(std::process::ExitStatus),
    /// The probe itself failed (`try_wait` error); state is unknown.
    PollFailed,
}

/// Total window [`initial_exit_check`] observes. A `sandbox-exec`
/// startup failure exits in single-digit milliseconds; the window
/// bounds the check without adding noticeable latency to a healthy
/// launch.
const INITIAL_EXIT_WINDOW: Duration = Duration::from_millis(150);
/// Poll granularity inside the window.
const INITIAL_EXIT_POLL: Duration = Duration::from_millis(10);

/// Bounded post-spawn liveness probe: polls until the child exits or
/// [`INITIAL_EXIT_WINDOW`] elapses. This is the only way to catch a
/// `sandbox-exec` startup rejection — `spawn()` succeeding only proves
/// the binary ran, and the child's stderr is the workload's own
/// channel, never parsed as evidence. Awaits between polls so the
/// spawn path never holds a runtime worker thread for the window.
///
/// The exit is observed through a non-reaping `WNOWAIT` probe first:
/// while the zombie still pins its pid/pgid the process group is
/// swept (`process_group(0)` ⇒ pgid == pid), and only then does
/// `try_wait` reap the leader. Sweeping after the reap could signal a
/// recycled, unrelated group. An exit landing between the probe and
/// the inner `try_wait` reaps without a sweep — the freed pgid must
/// still never be signaled, so skipping is the safe direction.
pub(super) async fn initial_exit_check(child: &mut tokio::process::Child) -> SpawnLiveness {
    let deadline = Instant::now() + INITIAL_EXIT_WINDOW;
    loop {
        #[cfg(unix)]
        if let Some(pid) = child.id()
            && exited_unreaped(pid, false).unwrap_or(false)
        {
            // Leader is a zombie pinning the group — descendants it
            // spawned still hold the pgid and must not outlive the
            // session. Their parent links were already lost when the
            // leader exited, so an ancestry scan cannot recover them
            // here; the group signal is the only remaining reach. The
            // `try_wait` below then reaps the leader.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let _ = unsafe { libc_kill(-(pid as i32), SIGKILL) };
        }
        match child.try_wait() {
            Ok(Some(status)) => return SpawnLiveness::Exited(status),
            Ok(None) if Instant::now() >= deadline => return SpawnLiveness::Running,
            Ok(None) => tokio::time::sleep(INITIAL_EXIT_POLL).await,
            Err(_) => return SpawnLiveness::PollFailed,
        }
    }
}

#[cfg(test)]
mod tests;
