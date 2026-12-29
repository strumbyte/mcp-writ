//! Sandboxed spawn helpers and the fixture policy snippets that
//! authorize them.

use std::path::Path;
use std::time::{Duration, Instant};

use super::paths::policy_path_str;

/// The Auditor fixtures inherit this process's cwd. On Windows the
/// /workspace/** pattern also inherits its drive, so approve that binding
/// explicitly without changing the provenance of unrelated fixtures.
#[cfg(windows)]
pub fn approve_workspace_fixture(
    cmd: &mut tokio::process::Command,
    policy_path: &Path,
    server: Option<&str>,
) {
    use mcp_writ::policy::authority::{POLICY_APPROVAL_SHA256_ENV, effective_hash_for_approval};

    let policy = mcp_writ::policy::loader::load_policy(policy_path)
        .expect("load Auditor fixture policy")
        .bind_to_server(server)
        .expect("bind Auditor fixture server");
    if policy
        .tools
        .iter()
        .filter(|tool| tool.allowed)
        .filter_map(|tool| tool.fs.as_ref())
        .any(|fs| fs.allowed_paths.iter().any(|path| path == "/workspace/**"))
    {
        cmd.env(
            POLICY_APPROVAL_SHA256_ENV,
            effective_hash_for_approval(&policy).expect("approve workspace fixture"),
        );
    }
}

/// Load `policy_path`, bind it to `server`, and return the review-time
/// approval digest the launch gate expects in
/// `MCP_WRIT_POLICY_APPROVAL_SHA256`. Fixture policies live in
/// user-owned temporary trees, so without this pin (or the broad
/// replaceable-path downgrade) the provenance gate refuses the launch
/// before the substrate under test is ever reached — the digest is the
/// production-accurate way through, and grants in these fixtures are
/// absolute, so the digest carries no cwd dependency.
///
/// This is the *native launch* digest (`.policy.hash`): correct for
/// `run`/`macos-proxy-run`-style host launches. Container/VM exports
/// compare the portable document hash instead — use
/// [`fixture_document_digest`] there.
pub fn fixture_approval_digest(policy_path: &Path, server: Option<&str>) -> String {
    use mcp_writ::policy::authority::effective_hash_for_approval;

    let policy = mcp_writ::policy::loader::load_policy(policy_path)
        .expect("load fixture policy")
        .bind_to_server(server)
        .expect("bind fixture server");
    effective_hash_for_approval(&policy).expect("approve fixture policy")
}

/// The portable document digest (`.policy.document_hash`) of the bound
/// fixture policy — the authority `run-image`/container/VM export gates
/// compare, since host-side filesystem bindings cannot attest guest
/// objects. Same provenance motivation as [`fixture_approval_digest`].
pub fn fixture_document_digest(policy_path: &Path, server: Option<&str>) -> String {
    use mcp_writ::policy::authority::document_hash_for_approval;

    let policy = mcp_writ::policy::loader::load_policy(policy_path)
        .expect("load fixture policy")
        .bind_to_server(server)
        .expect("bind fixture server");
    document_hash_for_approval(&policy).expect("approve fixture document")
}

/// The `sha256:<hex>` digest pin of a file's bytes — the spelling
/// `MCP_WRIT_RUNNER_SHA256` expects for an operator-selected
/// `--runner-binary` override.
pub fn sha256_pin_of(path: &Path) -> String {
    use sha2::Digest;

    let bytes = std::fs::read(path).expect("read artifact for digest pin");
    let digest = sha2::Sha256::digest(&bytes);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Serializes sandboxed test sessions within a test binary.
///
/// A Warden spawn mutates the filesystem DACL of every granted path
/// (add the container ACE, strip it again at teardown). That is a
/// read-modify-write on a shared object: two parallel sessions on the
/// same directories can lose each other's ACE mid-run, so the child
/// dies on an access it should hold. Holding this lock across a
/// sandboxed session keeps grant/restore pairs non-overlapping inside
/// one test binary (cargo already runs test binaries one at a time).
/// On Unix Landlock carries no such shared-mutation hazard, but the
/// lock is cheap there — tests lock unconditionally so the contract
/// stays platform-independent.
///
/// A `tokio` mutex because `#[tokio::test]` runs the whole binary on
/// one thread — a blocking `std::sync::Mutex::lock` would deadlock the
/// executor while a sibling task holds the guard. Sync callers take
/// `.blocking_lock()`, async callers `.lock().await`.
pub fn sandbox_spawn_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

/// How long a dropped [`ChildGuard`] lets its child exit by itself.
const CHILD_EXIT_GRACE: Duration = Duration::from_secs(20);

/// Ends the child when the test does.
///
/// Tests close stdin and return, so the child is still tearing its
/// session down when this drops. Killing it there would leave the
/// session's private cgroup behind. A child that outlives the grace
/// period fails the test: either it hangs, or the test still holds its
/// stdin open. A test that already panicked kills its child at once.
pub struct ChildGuard(pub tokio::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        if std::thread::panicking() {
            let _ = self.0.start_kill();
            return;
        }
        let deadline = Instant::now() + CHILD_EXIT_GRACE;
        while matches!(self.0.try_wait(), Ok(None)) {
            if Instant::now() >= deadline {
                let _ = self.0.start_kill();
                panic!("the child did not exit within {CHILD_EXIT_GRACE:?} of the test ending");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

// ─── sandboxed spawn helpers ─────────────────────────────────────────────
// Shared by `path_resolution_e2e` and `real_servers_e2e`. These never set
// `MCP_WRIT_SKIP_SANDBOX`, so the Warden actually applies.

/// `mcp-writ run` spawn helper for evidence runs. `dry_run` adds `--dry-run`
/// (Auditor/manifest checks still apply; the OS sandbox does not).
/// `cwd` sets the guard's working directory, which the spawned server
/// inherits — needed when a relative argument must resolve under a
/// controlled, ungranted directory.
///
/// Never sets `MCP_WRIT_SKIP_SANDBOX`, so a sandboxed run actually applies
/// the Warden.
pub fn spawn_guard(
    policy_path: &Path,
    audit_log: &Path,
    child_argv: &[String],
    extra_env: &[(&str, &str)],
    dry_run: bool,
    cwd: Option<&Path>,
) -> tokio::process::Child {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_mcp-writ"));
    cmd.args([
        "run",
        "--transport",
        "stdio",
        "--policy",
        policy_path.to_str().expect("policy path utf-8"),
        "--audit-log",
        audit_log.to_str().expect("audit path utf-8"),
    ]);
    if dry_run {
        cmd.arg("--dry-run");
    }
    cmd.arg("--");
    cmd.args(child_argv);
    // A parent-level skip var must not leak into the evidence run.
    cmd.env_remove("MCP_WRIT_SKIP_SANDBOX");
    // Fixture policy/audit paths live under %TEMP% — on hosts whose
    // temp ACL grants another principal replace access the guard's
    // ancestry gate would refuse them. That refusal is host-ACL
    // dependent and not what these tests exercise, so they opt out the
    // same way `tests/integration.rs` and `tool_enforcement_e2e` do.
    cmd.env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if let Some(cwd) = cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn mcp-writ binary - did you run `cargo build`?")
}

/// `mcp-writ run` spawn helper for sandboxed evidence runs: no
/// `MCP_WRIT_SKIP_SANDBOX` so the Warden actually applies.
pub fn spawn_guard_sandboxed(
    policy_path: &Path,
    audit_log: &Path,
    child_argv: &[String],
    extra_env: &[(&str, &str)],
) -> tokio::process::Child {
    spawn_guard(policy_path, audit_log, child_argv, extra_env, false, None)
}

/// Filesystem grants for a sandboxed run, split by OS grant semantics:
/// Linux Landlock `PathBeneath` covers a whole subtree, while the Windows
/// AppContainer DACL grant is per-object (non-recursive) so individual
/// files must be named.
///
/// `unix_dirs` are directories covered by Landlock subtree grants;
/// `windows_objects` are the per-object DACL grants (the executable image,
/// directories for traversal, and each file the child must open). `exe` is
/// the child image; its parent directory is granted on Unix for the loader.
/// Entries must be literal paths — `/**` glob suffixes are not expanded by
/// the Windows DACL grant or the macOS SBPL `subpath` emitter.
pub fn sandbox_fs_allows(unix_dirs: &[&Path], windows_objects: &[&Path], exe: &Path) -> String {
    let f = |p: &Path| policy_path_str(p);
    // Schema-v2 rejects an identical `allow` twice in one `filesystem`
    // block — the probe living inside a granted dir (`exe.parent()` ∈
    // `unix_dirs`) or a caller dir overlapping the fixed runtime list
    // would emit the same line twice.
    let mut seen = std::collections::HashSet::new();
    let mut emit = |out: &mut String, line: String| {
        if seen.insert(line.clone()) {
            out.push_str(&line);
        }
    };
    let mut out = String::new();
    if cfg!(unix) {
        // Landlock PathBeneath covers the whole subtree beneath a granted
        // directory. Runtime dirs are needed for the dynamically linked exe.
        for dir in unix_dirs {
            emit(
                &mut out,
                format!("        allow \"{}\" mode=\"read\"\n", f(dir)),
            );
        }
        if let Some(exe_dir) = exe.parent() {
            emit(
                &mut out,
                format!("        allow \"{}\" mode=\"read\"\n", f(exe_dir)),
            );
        }
        for dir in [
            "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev",
        ] {
            if Path::new(dir).exists() {
                emit(&mut out, format!("        allow \"{dir}\" mode=\"read\"\n"));
            }
        }
    } else if cfg!(windows) {
        // Per-object DACL grants: the executable image, the directories for
        // traversal, and each file the child must actually open.
        for path in windows_objects {
            emit(
                &mut out,
                format!("        allow \"{}\" mode=\"read\"\n", f(path)),
            );
        }
    }
    out
}

/// Linux seccomp baseline for the tests' own fixture executables (a `rustc`
/// -built image). Real Node/Python servers use the runtime files under
/// `examples/policies/runtime/` instead — `host_defaults_kdl` reads them.
///
/// `pub` for policies that are not built by [`sandboxed_policy`] but must
/// still satisfy the Linux spawn-time requirement that `syscalls.allowed`
/// include `execve`.
pub const FIXTURE_SYSCALLS_KDL: &str = concat!(
    "    syscalls {\n",
    "        allow \"read\" \"write\" \"close\" \"openat\" \"open\" \"newfstatat\" \"stat\" ",
    "\"fstat\" \"lstat\" \"lseek\" \"mmap\" \"mprotect\" \"munmap\" \"brk\" ",
    "\"rt_sigaction\" \"rt_sigprocmask\" \"rt_sigreturn\" \"ioctl\" \"pread64\" ",
    "\"pwrite64\" \"readv\" \"writev\" \"getcwd\" \"chdir\" \"fcntl\" \"flock\" ",
    "\"fsync\" \"dup\" \"dup2\" \"dup3\" \"pipe\" \"pipe2\" \"clone\" \"clone3\" ",
    "\"execve\" \"exit\" \"exit_group\" \"wait4\" \"kill\" \"getpid\" \"getppid\" ",
    "\"getuid\" \"getgid\" \"geteuid\" \"getegid\" \"setsid\" \"sigaltstack\" ",
    "\"futex\" \"nanosleep\" \"clock_gettime\" \"clock_nanosleep\" \"getrandom\" ",
    "\"prctl\" \"arch_prctl\" \"set_tid_address\" \"set_robust_list\" ",
    "\"sched_getaffinity\" \"sched_yield\" \"madvise\" \"prlimit64\" \"rseq\" ",
    "\"getdents64\" \"access\" \"readlink\" \"epoll_create1\" \"epoll_ctl\" ",
    "\"epoll_pwait\" \"epoll_wait\" \"poll\" \"select\"\n",
    "    }\n"
);

/// `sandbox` properties a supervised launch on *this host* must declare
/// — the waivers an operator would write. `require_lifetime_boundary`
/// defaults on: macOS provides no kernel descendant-boundary mechanism
/// at all, a pre-ABI-4 Linux kernel cannot fully enforce the Landlock
/// ruleset that pins a member cgroup, and a Linux host whose cgroup v2
/// hierarchy the launcher cannot write (GitHub-hosted runners grant no
/// delegated subtree) arms nothing — all three need the explicit
/// `=#false`. The old kernel also needs `allow_degraded` for its
/// partially enforced ruleset; a cgroup-less but fully enforcing host
/// is not degraded. Capable hosts get an empty string — no waiver is
/// emitted where the boundary is enforceable.
pub fn sandbox_waiver_props() -> String {
    #[cfg(target_os = "linux")]
    {
        let below_v4 = super::binaries::linux_below_landlock_v4();
        let mut props = String::new();
        if below_v4 {
            props.push_str(" allow_degraded=#true");
        }
        if below_v4 || super::binaries::linux_cgroup_v2_unwritable() {
            props.push_str(" require_lifetime_boundary=#false");
        }
        props
    }
    #[cfg(target_os = "macos")]
    {
        " require_lifetime_boundary=#false".to_string()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        String::new()
    }
}

/// One `sandbox` node merging caller props with the host waivers — the
/// parser keeps only the first `sandbox` node, so callers never append
/// a second one. Emits an empty string when the merged set is empty.
pub fn sandbox_waiver_node(extra_props: &str) -> String {
    let mut props = sandbox_waiver_props();
    let extra = extra_props.trim();
    if !extra.is_empty() {
        props.push(' ');
        props.push_str(extra);
    }
    if props.is_empty() {
        String::new()
    } else {
        format!("sandbox{props}\n")
    }
}

/// Compose a minimal sandboxed policy: `defaults` with the given fs allow
/// lines plus the fixture syscall baseline (Unix), one merged `sandbox`
/// waiver node, `logging`, and the caller's `server` block verbatim.
pub fn sandboxed_policy(fs_allows: &str, server_kdl: &str) -> String {
    sandboxed_policy_with_sandbox(fs_allows, server_kdl, "")
}

/// [`sandboxed_policy`] with caller `sandbox` props merged into the same
/// node — never append a standalone `sandbox ...` line, the parser
/// keeps only the first node and would silently drop one of them.
pub fn sandboxed_policy_with_sandbox(
    fs_allows: &str,
    server_kdl: &str,
    sandbox_props: &str,
) -> String {
    let syscalls = if cfg!(unix) { FIXTURE_SYSCALLS_KDL } else { "" };
    let sandbox = sandbox_waiver_node(sandbox_props);
    format!(
        "policy version=1\ndefaults {{\n    filesystem {{\n        secret-overlay #true\n{fs_allows}    }}\n{syscalls}}}\n{sandbox}logging level=\"info\" fail_closed=#false\n{server_kdl}"
    )
}

/// The cleanup owner a guard started on macOS: its child that runs the
/// owner command.
#[cfg(target_os = "macos")]
pub fn cleanup_owner_of(guard: libc::pid_t) -> libc::pid_t {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,command="])
        .output()
        .expect("list processes");
    assert!(out.status.success(), "{out:?}");
    let owners: Vec<libc::pid_t> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let parent: libc::pid_t = fields.next()?.parse().ok()?;
            let _exe = fields.next()?;
            (parent == guard && fields.next()? == mcp_writ::stop_signal::owner::SUBCOMMAND)
                .then_some(pid)
        })
        .collect();
    assert_eq!(owners.len(), 1, "the cleanup owners of {guard}: {owners:?}");
    owners[0]
}
