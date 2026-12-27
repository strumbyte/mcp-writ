//! Parent side of the namespaced launch: socketpair → spawn
//! `namespaced-init` → handshake until `READY`+TUN-fd (or `ERR`) →
//! hold the child until the caller starts the proxy, then `GO`.
//!
//! The child is spawned in its own process group so teardown is a
//! group kill, identical to the `unotify-run` contract. `stdin`/`stdout`
//! are piped through unchanged — to the workload this is an ordinary
//! stdio MCP session; only its network sits inside the namespace.

use super::NamespaceLifetime;
use crate::policy::grant_binding::GrantBindings;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// How much of the namespaced route a launch uses.
pub enum Confinement {
    /// The full route: private netns + TUN, masked trees, Landlock and
    /// seccomp. The read-only memfd carries the *effective* (bound)
    /// policy as KDL — init re-loads it through `/proc/self/fd/N` so the
    /// bytes it builds its rules from are identical to the parent's
    /// view. Kept open by the parent until `go()` reports SANDBOXED.
    Sandboxed { policy_kdl_fd: std::fs::File },
    /// Only the PID namespace (with the user and mount namespaces it
    /// needs), so an unsandboxed workload still cannot outlive its
    /// launch. Files and network stay the host's.
    LifetimeOnly,
}

/// Inputs the parent prepares before spawning the init helper.
pub struct SpawnConfig {
    /// Workload argv — `[0]` keeps the caller's spelling inside the
    /// child (same `arg0` contract as `run`).
    pub argv: Vec<String>,
    /// Resolved argv[0] — the verified executable image init execs.
    pub resolved_exe: std::path::PathBuf,
    /// What init builds around the workload.
    pub confinement: Confinement,
    /// Working directory for the workload; `None` inherits the
    /// launcher's.
    pub cwd: Option<std::path::PathBuf>,
    /// Restricted child environment assembled by the caller
    /// (`spawn_env_pairs`); `None` inherits the parent env.
    pub env: Option<Vec<(std::ffi::OsString, std::ffi::OsString)>>,
    /// fd-exec handoff: the pin's `F_DUPFD_CLOEXEC` descriptor numbers —
    /// uncloaked in this spawn's `pre_exec` (so they survive init's own
    /// re-exec) and listed in `MCP_WRIT_NS_KEEPFDS` so init's fd scrub
    /// keeps them open for the workload exec.
    pub exec_uncloak_fds: Vec<std::os::fd::RawFd>,
    /// Owners for the raw descriptor numbers above, held inside the
    /// queued worker's config through the first `pre_exec` use.
    pub exec_uncloak_fd_owners: Vec<std::sync::Arc<std::fs::File>>,
    /// Entrypoint pin handoff: `(dup fd, resolved payload path,
    /// sha256)` for a payload-bound `entrypoint-hash`. The fd uncloaks
    /// in this spawn's `pre_exec` like the exe pins but is *not*
    /// keep-listed — init re-hashes the bytes it reads through the
    /// descriptor and mounts the verified copy over the path inside
    /// its mount namespace (`MCP_WRIT_NS_ENTRYPIN_*`) as defense in
    /// depth; init's scrub then closes the descriptor before the
    /// workload exec. Host-side renames can still move the dentry the
    /// bind mount follows, so this is not the immutability proof.
    pub entry_pin: Option<(std::os::fd::RawFd, std::path::PathBuf, String)>,
    /// Owner for the entrypoint pin descriptor in `entry_pin`.
    pub entry_pin_owner: Option<std::sync::Arc<std::fs::File>>,
}

/// The launched namespaced workload. `sock` is the handshake end —
/// `go()` reads it through the exec epoch (CLOEXEC EOF on success,
/// `ERR exec` on failure), so once `go` returns the socket's only
/// remaining meaning is "init died without execing".
pub struct NamespacedChild {
    cleanup_worker: super::launch::StartupCleanupWorker,
    pub child: std::process::Child,
    pub(crate) lifetime: NamespaceLifetime,
    pub(crate) cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    /// The TUN device inside the child's netns — the proxy's only
    /// window into workload egress. Owned by the parent: if the proxy
    /// dies the fd closes and the workload's packets have nowhere to
    /// go (fail-closed).
    pub tun: std::fs::File,
    sock: std::fs::File,
    /// Set when init reported a successful sandbox apply (`SANDBOXED`)
    /// — read after [`Self::go`].
    pub sandbox_applied: std::cell::Cell<Option<bool>>,
}

/// PR-16 — the tokio-spawned twin of [`NamespacedChild`]: the `run`
/// route needs piped stdio and an async-reaped child, everything else
/// (socketpair handshake, TUN ownership, GO protocol) is identical.
pub struct NamespacedChildTokio {
    pub(super) cleanup_worker: super::launch::StartupCleanupWorker,
    pub child: tokio::process::Child,
    /// Captured at spawn: `child.id()` is `None` once the child is reaped.
    pid: i32,
    pub(super) lifetime: NamespaceLifetime,
    pub(super) cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    /// The TUN device inside the child's netns — the proxy's only
    /// window into workload egress. `None` on a lifetime-only launch.
    pub tun: Option<std::fs::File>,
    annotate: Annotate,
    sock: std::fs::File,
    /// Set when init reported a successful sandbox apply (`SANDBOXED`)
    /// — read after [`Self::go`].
    pub sandbox_applied: std::cell::Cell<Option<bool>>,
}

/// Tell init to apply the sandbox and exec; block until the exchange
/// completes (bounded — a wedged init is killed after the timeout and
/// reported as a spawn failure). Shared by the std and tokio child
/// types — the handshake protocol does not differ.
///
/// Two reads, fail-closed:
///
/// 1. The sandbox verdict — `SANDBOXED` / `SANDBOX-SKIPPED` (the debug
///    hatch) or `ERR <stage>`. EOF, a short write, or any unrecognized
///    reply is an error: init dying between READY and its status
///    report must read as a launch failure, never as a skipped sandbox.
/// 2. The exec epoch — init keeps the handshake socket CLOEXEC, so a
///    successful `execve` closes it and this read returns EOF. An
///    `execvp` failure instead reports `ERR exec` here: a workload
///    that never execed cannot be recorded as a launched one. The
///    residual is init dying between status and exec — the namespace
///    tree dies with it (pidns-init exit 97), so the run still cannot
///    go unenforced; the launch records it through the exit status.
fn go_handshake(
    sock: &std::fs::File,
    annotate: Annotate,
    sandbox_applied: &std::cell::Cell<Option<bool>>,
) -> Result<(), String> {
    use std::io::{Read, Write};
    set_sock_timeout(sock.as_raw_fd(), 10).map_err(|e| format!("handshake timeout setup: {e}"))?;
    let mut sock = sock;
    sock.write_all(b"G")
        .map_err(|e| format!("GO write failed: {e}"))?;
    let mut buf = [0u8; 512];
    let n = sock
        .read(&mut buf)
        .map_err(|e| format!("post-GO status read failed: {e}"))?;
    if n == 0 {
        return Err(
            "init exited between READY and its sandbox verdict (EOF on the \
             handshake socket)"
                .to_string(),
        );
    }
    let line = String::from_utf8_lossy(&buf[..n]);
    // Stream reads can coalesce init's two writes (`SANDBOXED` then
    // `ERR exec`) into one buffer — match the verdict as a *prefix* so
    // the tail still reports as the exec-stage failure it is.
    let (applied, tail) = if let Some(t) = line.strip_prefix("SANDBOXED") {
        (true, t)
    } else if let Some(t) = line.strip_prefix("SANDBOX-SKIPPED") {
        (false, t)
    } else if line.starts_with("ERR ") {
        return Err(format!("init post-GO failure: {}", annotate(&line)));
    } else {
        return Err(format!("unrecognized init status: {}", line.trim()));
    };
    sandbox_applied.set(Some(applied));
    // Exec epoch: CLOEXEC close (EOF) = the workload execed; a second
    // message is the exec failure report. Anything else is a broken
    // helper — refuse.
    let tail = if tail.is_empty() {
        let n = sock
            .read(&mut buf)
            .map_err(|e| format!("post-status read failed: {e}"))?;
        String::from_utf8_lossy(&buf[..n]).into_owned()
    } else {
        tail.to_string()
    };
    if !tail.is_empty() {
        return Err(format!("init exec stage failed: {}", annotate(&tail)));
    }
    Ok(())
}

/// Append a known-cause hint to init's `ERR <stage> errno=<n>` report
/// (PR-35): the stage name and errno stay verbatim — a diagnostic must
/// never re-label them — and the appended text names the environment
/// constraint the `<stage> <errno>` pair usually means. Lines that are
/// not `ERR`-shaped, and pairs with no established cause, return
/// unchanged (a guessed cause would be worse than a bare errno).
fn annotate_init_err(line: &str) -> String {
    let trimmed = line.trim();
    match err_stage_hint(trimmed) {
        Some(hint) => format!("{trimmed} — {hint}"),
        None => trimmed.to_string(),
    }
}

/// Renders init's `ERR` line for the route that spawned it.
type Annotate = fn(&str) -> String;

/// [`annotate_init_err`] for a lifetime-only launch, which masks no trees
/// and has no `--linux-mechanism` alternative.
fn annotate_lifetime_err(line: &str) -> String {
    let trimmed = line.trim();
    let refused = ["unshare", "idmap", "mount", "proc-mount"]
        .iter()
        .any(|stage| trimmed == format!("ERR {stage} errno={}", libc::EPERM))
        // `user.max_user_namespaces` reached, 0 included.
        || trimmed == format!("ERR unshare errno={}", libc::ENOSPC);
    if refused {
        format!(
            "{trimmed} — the host refused an unprivileged user and PID \
             namespace; check kernel.unprivileged_userns_clone, \
             user.max_user_namespaces, \
             kernel.apparmor_restrict_unprivileged_userns, and any container \
             profile that masks /proc"
        )
    } else {
        trimmed.to_string()
    }
}

fn err_stage_hint(line: &str) -> Option<&'static str> {
    let rest = line.strip_prefix("ERR ")?;
    let (stage, errno_raw) = rest.split_once(' ')?;
    let errno: i32 = errno_raw.strip_prefix("errno=")?.parse().ok()?;
    match (stage, errno) {
        ("proc-mount", libc::EPERM) => Some(
            "remounting /proc inside the new user+pid namespace requires the \
             current /proc to be fully visible — inside a container or a \
             nested user namespace (where parts of /proc are masked) the \
             kernel refuses EPERM; this is an environment constraint, not a \
             product bug — use `--linux-mechanism native` on this host",
        ),
        ("unshare", libc::EPERM) => Some(
            "unprivileged user-namespace creation was refused — check the \
             kernel.unprivileged_userns_clone and user.max_user_namespaces \
             sysctls and any LSM/container profile; recent WSL2 kernels \
             support userns",
        ),
        ("idmap", libc::EPERM) => Some(
            "the uid_map/gid_map write was refused — the maps must be \
             written by a process in the new userns's parent namespace \
             (self-map after unshare(CLONE_NEWUSER) is EPERM on WSL2); \
             check the userns sysctl settings on this host",
        ),
        ("exec", libc::ENOENT) => Some(
            "the workload's executable did not resolve inside the namespace — \
             init covers /run, and /tmp when the resolv.conf redirect needs a \
             bind-mount source, with a private tmpfs, so a workload path under \
             either is invisible to exec (the selection's masked-tree screen \
             normally refuses such a launch before spawn; a relative or \
             cwd-dependent spelling can still slip past it) — place the \
             workload outside the masked tree or use --linux-mechanism native",
        ),
        _ => None,
    }
}

impl NamespacedChild {
    /// Tell init to apply the sandbox and exec. Blocks until init's
    /// `SANDBOXED`/`SANDBOX-SKIPPED`/`ERR` reply *and* the exec epoch
    /// (the handshake socket's CLOEXEC close proves `execve` ran; an
    /// exec failure reports `ERR exec`) — bounded by the socket
    /// timeout; a wedged init is killed after it and reported as a
    /// spawn failure.
    pub fn go(&mut self) -> Result<(), String> {
        go_handshake(&self.sock, annotate_init_err, &self.sandbox_applied)
    }

    /// The receipt is bounded. Its independent owner holds the original
    /// child, pins and cgroup until the full boundary confirms teardown.
    pub(crate) fn finish_startup_abort<Pins: super::custody::PinHandles + Send + 'static>(
        mut self,
        cgroup: Option<super::super::cgroup::LifetimeCgroup>,
        launch_pins: Pins,
    ) -> io::Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut warned = false;
        // The CLI will exit after its bounded receipt. If an inspection is
        // still inconclusive, a thread in that CLI cannot be the last owner.
        let (mut guardian, contact) = loop {
            if matches!(self.inspect_abort(cgroup.as_ref()), Ok(true)) {
                return Ok(());
            }
            let transfer = (|| {
                let leader = match self.child.try_wait() {
                    Ok(Some(_)) => None,
                    Err(e) if e.raw_os_error() == Some(libc::ECHILD) => None,
                    Ok(None) => Some(super::open_pidfd(self.child.id())?),
                    Err(e) => return Err(e),
                };
                let mut pids = vec![
                    self.lifetime.forwarder.as_raw_fd(),
                    self.lifetime.init.as_raw_fd(),
                ];
                pids.extend(leader.as_ref().map(AsRawFd::as_raw_fd));
                super::custody::transfer(
                    &pids,
                    cgroup.as_ref().map(|g| g.fd.as_raw_fd()),
                    &launch_pins,
                )
            })();
            match transfer {
                Ok(owner) => break owner,
                Err(e) => {
                    if !warned {
                        eprintln!(
                            "cannot transfer namespace cleanup custody: {e}; retaining original handles until confirmation or handoff"
                        );
                        warned = true;
                    }
                    if let Some(group) = &cgroup {
                        group.kill_members();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        };
        let worker = self.cleanup_worker.clone();
        super::launch::registered_startup_cleanup(
            worker,
            move || {
                super::launch::recover_startup_cleanup(self.pid(), || {
                    if let Some(group) = &cgroup {
                        group.kill_members();
                    }
                    self.inspect_abort(cgroup.as_ref())
                });
                drop(launch_pins);
                drop(contact);
                let _ = guardian.wait();
            },
            deadline.saturating_duration_since(std::time::Instant::now()),
        )
    }

    fn inspect_abort(
        &mut self,
        cgroup: Option<&super::super::cgroup::LifetimeCgroup>,
    ) -> io::Result<bool> {
        self.lifetime.terminate();
        match self.child.try_wait() {
            Ok(None) => {
                self.child.kill()?;
                return Ok(false);
            }
            Err(e) if e.raw_os_error() != Some(libc::ECHILD) => return Err(e),
            _ => {}
        }
        if !self.lifetime.finished()? {
            return Ok(false);
        }
        cgroup.map_or(Ok(true), |group| {
            group.view().subtree_populated().map(|live| !live)
        })
    }

    /// The child's pid, for process-group teardown.
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }
}

impl NamespacedChildTokio {
    /// Same [`NamespacedChild::go`] handshake on the tokio child — a
    /// bounded blocking socket exchange ending at the exec epoch; call
    /// inside `spawn_blocking` or accept the short stall (init answers
    /// within the timeout).
    pub fn go(&mut self) -> Result<(), String> {
        go_handshake(&self.sock, self.annotate, &self.sandbox_applied)
    }

    /// The child's pid, for process-group teardown.
    pub fn pid(&self) -> i32 {
        self.pid
    }
}

/// Blocking handshake read: returns on `READY` (fd attached),
/// `ERR <stage>` (init refused), EOF, or timeout — all non-READY
/// outcomes are launch failures.
fn await_ready(sock: &mut std::fs::File) -> Result<(std::fs::File, NamespaceLifetime), String> {
    let [tun, forwarder, init] = await_ready_fds(sock, annotate_init_err)?;
    let tun = std::fs::File::from(tun);
    set_nonblocking(tun.as_raw_fd()).map_err(|e| format!("tun nonblocking failed: {e}"))?;
    Ok((tun, NamespaceLifetime { forwarder, init }))
}

/// The `READY` message's descriptors, whose count the route fixes.
fn await_ready_fds<const N: usize>(
    sock: &mut std::fs::File,
    annotate: Annotate,
) -> Result<[OwnedFd; N], String> {
    set_sock_timeout(sock.as_raw_fd(), 15).map_err(|e| format!("handshake timeout setup: {e}"))?;
    let mut data = [0u8; 512];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut _,
        iov_len: data.len(),
    };
    // cmsghdr alignment is required by the ancillary accessors. Three
    // headers fit the three descriptors on 32- and 64-bit Linux.
    // SAFETY: a zeroed cmsghdr is valid control-buffer storage.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut cmsg: [libc::cmsghdr; 3] = unsafe { std::mem::zeroed() };
    // SAFETY: `msghdr` is a POD struct of pointers and scalars, so the
    // all-zero bit pattern is the valid "unset" value; the fields the
    // kernel reads are assigned immediately below.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut _;
    // `msg_controllen` is `size_t` on glibc and `socklen_t` on musl —
    // `as _` lands the field's own width on either ABI.
    msg.msg_controllen = std::mem::size_of_val(&cmsg) as _;
    // SAFETY: `msg` is fully initialized — `iov` names the writable
    // 512-byte `data` and msg_control the CMSG_SPACE-sized `cmsg` — so
    // recvmsg writes stay inside live buffers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(format!(
            "handshake recvmsg failed: {}",
            io::Error::last_os_error()
        ));
    }
    if n == 0 {
        return Err("init exited before READY (no message)".to_string());
    }
    // Own every delivered descriptor before validating the message. A
    // truncated or unexpected packet may still contain valid SCM_RIGHTS.
    let mut fds = Vec::new();
    // SAFETY: recvmsg populated the aligned, live control buffer; the
    // CMSG accessors bound each header and DATA by the kernel's length.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut hdr = libc::CMSG_FIRSTHDR(&msg);
        while !hdr.is_null() {
            if (*hdr).cmsg_level == libc::SOL_SOCKET && (*hdr).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*hdr).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                for i in 0..bytes / std::mem::size_of::<RawFd>() {
                    let fd = libc::CMSG_DATA(hdr).cast::<RawFd>().add(i).read_unaligned();
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            }
            hdr = libc::CMSG_NXTHDR(&msg, hdr);
        }
    }
    let line = String::from_utf8_lossy(&data[..n as usize]);
    if line.starts_with("ERR ") {
        return Err(format!("init refused: {}", annotate(&line)));
    }
    if line != "READY" || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err(format!(
            "unexpected or truncated init message: {}",
            line.trim()
        ));
    }
    fds.try_into().map_err(|fds: Vec<OwnedFd>| {
        format!(
            "READY carried {} descriptors where this launch requires {N}",
            fds.len()
        )
    })
}

fn ready_failure(
    detail: String,
    worker: super::launch::StartupCleanupWorker,
    pid: u32,
    cgroup: Option<super::super::cgroup::LifetimeCgroup>,
    reap: impl FnMut() -> io::Result<bool> + Send + 'static,
) -> String {
    let cleanup = super::launch::registered_startup_cleanup(
        worker,
        move || {
            let leader = pid as libc::pid_t;
            super::launch::recover_startup_cleanup(leader, || {
                super::lifetime::terminate_before_ready(pid).map(|()| true)
            });
            super::launch::recover_startup_cleanup(leader, reap);
            if let Some(group) = cgroup {
                super::launch::recover_startup_cleanup(leader, || {
                    group.kill_members();
                    group.view().subtree_populated().map(|live| !live)
                });
            }
            super::super::child::unregister_launch_root(pid);
        },
        std::time::Duration::from_secs(5),
    );
    match cleanup {
        Ok(()) => detail,
        Err(e) => format!("{detail}; namespaced helper cleanup unconfirmed: {e}"),
    }
}

fn arm_cgroup(
    cmd: &mut std::process::Command,
    tag: &str,
) -> Option<super::super::cgroup::LifetimeCgroup> {
    let (cg, writer) = super::super::cgroup::LifetimeCgroup::create_with_writer(tag)?;
    cg.attach_join(cmd, writer, false);
    Some(cg)
}

/// Stdio wiring for the init child — `Inherit` keeps the
/// `namespaced-run` PoC contract (an interactive session), `Piped`
/// gives the `run` route the stdin/stdout it proxies.
pub enum SpawnStdio {
    Inherit,
    Piped,
}

/// Build the `namespaced-init` command — shared by the std and tokio
/// spawn paths so the env/fd/pre-exec contract can never drift. The
/// policy memfd must survive the exec into init — the caller created
/// it without CLOEXEC.
fn build_init_command(
    cfg: &SpawnConfig,
    child_sock: RawFd,
    stdio: SpawnStdio,
) -> Result<std::process::Command, String> {
    // These handles are ownership, not data for the command: reading them
    // here documents that the worker-held `SpawnConfig` keeps the raw fd
    // numbers valid through `pre_exec` even if the caller future is gone.
    let _pin_owners = (&cfg.exec_uncloak_fd_owners, &cfg.entry_pin_owner);
    let mut cmd = std::process::Command::new("/proc/self/exe");
    cmd.arg(super::INIT_SUBCOMMAND).arg("--").args(&cfg.argv);
    match stdio {
        // Inherit stdio — to the workload this is an ordinary stdio
        // MCP session (same contract as `unotify-run`); only its
        // network sits inside the namespace. Stderr is piped in both
        // modes: the workload's diagnostics are attacker-controlled
        // bytes and cross to the terminal through the sanitized
        // relay, never raw.
        SpawnStdio::Inherit => {
            cmd.stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::piped());
        }
        // The `run` route proxies stdin/stdout; stderr is piped for
        // the same sanitized relay.
        SpawnStdio::Piped => {
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
        }
    }
    if let Some(env) = &cfg.env {
        cmd.env_clear();
        for (k, v) in env {
            // The `MCP_WRIT_NS_*` contract is a parent→init control
            // channel, not environment: a policy `allowed_names` entry
            // must not be able to inject it through the filtered block.
            if super::init_env::ALL
                .iter()
                .any(|n| k.as_os_str() == std::ffi::OsStr::new(n))
            {
                continue;
            }
            cmd.env(k, v);
        }
    } else {
        // Inherit-all keeps the same rule — ambient `MCP_WRIT_NS_*`
        // values in the caller's environment are not forwarded; only
        // the explicit sets below reach init.
        for var in super::init_env::ALL {
            cmd.env_remove(var);
        }
    }
    // Init control vars are always written last so neither the ambient
    // environment nor the policy-filtered block can shadow them.
    cmd.env(super::init_env::SOCK_FD, child_sock.to_string())
        .env(super::init_env::EXE, cfg.resolved_exe.as_os_str());
    if let Some(dir) = &cfg.cwd {
        cmd.current_dir(dir);
    }
    // Descriptors init itself needs besides stdio.
    let mut handed_over = vec![child_sock];
    let sandboxed = match &cfg.confinement {
        Confinement::Sandboxed { policy_kdl_fd } => {
            let fd = policy_kdl_fd.as_raw_fd();
            handed_over.push(fd);
            cmd.env(super::init_env::POLICY, format!("/proc/self/fd/{fd}"));
            true
        }
        Confinement::LifetimeOnly => {
            cmd.env(super::init_env::LIFETIME_ONLY, "1");
            false
        }
    };
    if sandboxed && skip_sandbox_requested() {
        // Debug hatch — an explicit supervisor-side opt-in. Init
        // answers `SANDBOX-SKIPPED` so the run records the weakened
        // state honestly instead of claiming `sandbox_applied`.
        eprintln!(
            "Warning: {}=1 — the namespaced workload will run without \
             Landlock/seccomp (debug hatch; the report records the skip)",
            super::init_env::SKIP_SANDBOX
        );
        cmd.env(super::init_env::SKIP_SANDBOX, "1");
    }
    // PR-05 fixture hook (debug builds only): forward the forced
    // `/tmp` mask so init's actual mount sequence and the parent's
    // `tmp_mask_planned` prediction take the same branch — the masked
    // tree the e2e legs exercise is real either way.
    #[cfg(debug_assertions)]
    if std::env::var(super::init_env::FORCE_TMP_MASK).as_deref() == Ok("1") {
        cmd.env(super::init_env::FORCE_TMP_MASK, "1");
    }
    // fd handoff: uncloak the pin's dup'd descriptors in this child's
    // pre_exec — never in the parent — so they survive init's re-exec.
    // `KEEPFDS` lists only the exe's fds (init's scrub keeps them open
    // for the workload exec); the entrypoint pin fd rides the same
    // uncloak list but is *not* keep-listed — the staged copy has
    // already been minted from the verified bytes, so init's scrub
    // closes the descriptor before the workload exec. Every other
    // descriptor is sealed here: the helpers that wait for the workload
    // never exec again, so its own scrub would not close their copies.
    handed_over.extend(&cfg.exec_uncloak_fds);
    if let Some((fd, _, _)) = &cfg.entry_pin {
        handed_over.push(*fd);
    }
    super::super::attach_fd_hygiene(&mut cmd, &handed_over)
        .map_err(|e| format!("list descriptors to seal: {e}"))?;
    if !cfg.exec_uncloak_fds.is_empty() {
        let keep = cfg
            .exec_uncloak_fds
            .iter()
            .map(|f| f.to_string())
            .collect::<Vec<_>>()
            .join(",");
        cmd.env(super::init_env::KEEPFDS, keep);
    }
    if let Some((fd, target, sha)) = &cfg.entry_pin {
        cmd.env(super::init_env::ENTRYPIN_FD, fd.to_string())
            .env(super::init_env::ENTRYPIN_TARGET, target.as_os_str())
            .env(super::init_env::ENTRYPIN_SHA, sha);
    }
    Ok(cmd)
}

/// Run `spawn` on a thread that lives as long as this process. The init
/// helper asks the kernel to kill it when its parent dies, and the kernel
/// takes that to be the *thread* that spawned it. A runtime's blocking
/// thread ends after some idle seconds, and would end a live session.
fn spawn_on_lasting_thread<T: Send + 'static>(
    spawn: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    use std::sync::{Mutex, mpsc};
    type Job = Box<dyn FnOnce() + Send>;
    static SPAWNER: Mutex<Option<mpsc::Sender<Job>>> = Mutex::new(None);

    let (done, result) = mpsc::channel();
    {
        let mut spawner = SPAWNER.lock().unwrap_or_else(|e| e.into_inner());
        if spawner.is_none() {
            let (jobs, queue) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("writ-ns-spawn".into())
                .spawn(move || queue.into_iter().for_each(|job| job()))?;
            *spawner = Some(jobs);
        }
        let job: Job = Box::new(move || {
            let _ = done.send(spawn());
        });
        // A refused job is dropped with its `done`, which `recv` reports.
        let _ = spawner.as_ref().map(|jobs| jobs.send(job));
    }
    result
        .recv()
        .map_err(|_| io::Error::other("the namespace spawn thread ended"))?
}

/// Spawn `namespaced-init` and complete the READY handshake. On any
/// failure the half-spawned child is killed (group) and reaped.
pub fn spawn_namespaced_child(cfg: &SpawnConfig) -> Result<NamespacedChild, String> {
    if cfg.argv.is_empty() {
        return Err("empty workload argv".to_string());
    }
    let cleanup_worker = super::launch::StartupCleanupWorker::reserve()?;
    let (parent_sock, child_sock) = socketpair()?;

    let mut cmd = match build_init_command(cfg, child_sock, SpawnStdio::Inherit) {
        Ok(cmd) => cmd,
        Err(e) => {
            // SAFETY: nothing was spawned, so both socketpair ends are still
            // owned here and each is closed once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::close(child_sock);
                libc::close(parent_sock);
            }
            return Err(e);
        }
    };
    // The lineage tag is bound beside the spawn so registration can
    // attribute this session's orphaned escapees by marker value.
    let launch_tag = super::super::child::apply_unix_process_group(&mut cmd);
    let cgroup = arm_cgroup(&mut cmd, "ns");
    // The child end must survive the exec into the init binary.
    let child = match super::super::child::spawn_and_register(
        || spawn_on_lasting_thread(move || cmd.spawn()),
        |c| c.id(),
        launch_tag,
    ) {
        Ok(mut c) => {
            if let Some(err) = c.stderr.take()
                && let Err(error) = crate::termutil::relay_child_stderr_blocking(err)
            {
                // SAFETY: the spawn succeeded, so the child owns its
                // inherited socket copy; both parent-owned ends are still
                // live and each is closed exactly once before cleanup.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe {
                    libc::close(child_sock);
                    libc::close(parent_sock);
                }
                let pid = c.id();
                let mut child = c;
                return Err(ready_failure(
                    format!("start child stderr relay: {error}"),
                    cleanup_worker,
                    pid,
                    cgroup,
                    move || child.try_wait().map(|s| s.is_some()),
                ));
            }
            c
        }
        Err(e) => {
            // SAFETY: the spawn failed, so no child inherited
            // `child_sock` — both socketpair ends are still owned by
            // this process and each is closed once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(child_sock) };
            // SAFETY: `parent_sock` is this process's live socketpair
            // end, closed once on this error path.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(parent_sock) };
            return Err(format!("init spawn failed: {e}"));
        }
    };
    // SAFETY: the spawned child holds `child_sock` through its inherited
    // (non-CLOEXEC) copy; the parent's copy is closed exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(child_sock) };
    // SAFETY: `parent_sock` is this process's still-open socketpair end,
    // owned and not yet wrapped — `File` takes ownership once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut sock = unsafe { std::fs::File::from_raw_fd(parent_sock) };

    match await_ready(&mut sock) {
        Ok((tun, lifetime)) => Ok(NamespacedChild {
            cleanup_worker,
            lifetime,
            cgroup: cgroup.filter(|cg| cg.member(child.id())),
            child,
            tun,
            sock,
            sandbox_applied: std::cell::Cell::new(None),
        }),
        Err(e) => {
            drop(sock);
            let pid = child.id();
            let mut child = child;
            Err(ready_failure(e, cleanup_worker, pid, cgroup, move || {
                child.try_wait().map(|s| s.is_some())
            }))
        }
    }
}

/// PR-16 — the `run`-route spawn: same init helper, same handshake,
/// but the child is a `tokio::process::Child` with piped stdin/stdout
/// so the MCP proxy can mediate the session. On any failure the
/// half-spawned child is group-killed and reaped exactly like the
/// sync path.
///
/// The whole sequence is blocking (socketpair handshake + bounded
/// READY read) — callers run it inside `tokio::task::spawn_blocking`
/// or accept the bounded stall; the parent `READY` wait is capped at
/// 15s by `await_ready`'s socket timeout.
pub(super) fn spawn_namespaced_child_tokio(
    cfg: &SpawnConfig,
) -> Result<NamespacedChildTokio, String> {
    if cfg.argv.is_empty() {
        return Err("empty workload argv".to_string());
    }
    let cleanup_worker = super::launch::StartupCleanupWorker::reserve()?;
    let (parent_sock, child_sock) = socketpair()?;

    // `tokio::process::Command` wraps the std builder, so the pre_exec
    // uncloak closure and the env contract carry over unchanged.
    let mut cmd = match build_init_command(cfg, child_sock, SpawnStdio::Piped) {
        Ok(cmd) => cmd,
        Err(e) => {
            // SAFETY: nothing was spawned, so both socketpair ends are still
            // owned here and each is closed once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::close(child_sock);
                libc::close(parent_sock);
            }
            return Err(e);
        }
    };
    // Stamped on the std builder before the tokio conversion — the env
    // contract carries over unchanged.
    let launch_tag = super::super::child::apply_unix_process_group(&mut cmd);
    // The init helper forks before READY. Its descendants inherit the
    // cgroup only if it joins before its first instruction.
    // An unsandboxed workload could move itself or others across that
    // cgroup, so a lifetime-only launch relies on its PID namespace alone.
    let lifetime_only = matches!(cfg.confinement, Confinement::LifetimeOnly);
    let cgroup = if lifetime_only {
        None
    } else {
        arm_cgroup(&mut cmd, "run")
    };
    let mut cmd = tokio::process::Command::from(cmd);
    // The registration pid, captured under the registration lock — the
    // failure arm below names this (a completed tokio child's `id()`
    // can already be `None`).
    let mut registered_pid = 0u32;
    let runtime = tokio::runtime::Handle::current();
    let mut child = match super::super::child::spawn_and_register(
        || {
            spawn_on_lasting_thread(move || {
                let _entered = runtime.enter();
                cmd.spawn()
            })
        },
        |c| {
            registered_pid = c.id().unwrap_or(0);
            registered_pid
        },
        launch_tag,
    ) {
        Ok(mut c) => {
            if let Some(err) = c.stderr.take() {
                crate::termutil::relay_child_stderr(err);
            }
            c
        }
        Err(e) => {
            // SAFETY: the spawn failed, so no child inherited
            // `child_sock` — both socketpair ends are still owned by
            // this process and each is closed once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(child_sock) };
            // SAFETY: `parent_sock` is this process's live socketpair
            // end, closed once on this error path.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::close(parent_sock) };
            return Err(format!("init spawn failed: {e}"));
        }
    };
    // SAFETY: the spawned child holds `child_sock` through its inherited
    // (non-CLOEXEC) copy; the parent's copy is closed exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(child_sock) };
    // SAFETY: `parent_sock` is this process's still-open socketpair end,
    // owned and not yet wrapped — `File` takes ownership once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut sock = unsafe { std::fs::File::from_raw_fd(parent_sock) };

    let (ready, annotate): (_, Annotate) = if lifetime_only {
        let ready = await_ready_fds(&mut sock, annotate_lifetime_err)
            .map(|[forwarder, init]| (None, NamespaceLifetime { forwarder, init }));
        (ready, annotate_lifetime_err)
    } else {
        let ready = await_ready(&mut sock).map(|(tun, lifetime)| (Some(tun), lifetime));
        (ready, annotate_init_err)
    };
    match ready {
        Ok((tun, lifetime)) => Ok(NamespacedChildTokio {
            annotate,
            cleanup_worker,
            lifetime,
            cgroup: cgroup.filter(|cg| cg.member(registered_pid)),
            child,
            pid: registered_pid as i32,
            tun,
            sock,
            sandbox_applied: std::cell::Cell::new(None),
        }),
        Err(e) => {
            drop(sock);
            Err(ready_failure(
                e,
                cleanup_worker,
                registered_pid,
                cgroup,
                move || child.try_wait().map(|s| s.is_some()),
            ))
        }
    }
}

// Init re-execs and cannot use the parent's Rust File handles. Put a
// commitment to the parent's exact targets in the same sealed memfd,
// never in workload-controlled environment variables or policy fields.
fn grant_commitment(bindings: Option<&GrantBindings>) -> String {
    bindings.map_or_else(
        || "none".to_owned(),
        |bindings| bindings.digest("mcp-writ/namespaced-init/v1"),
    )
}

pub(super) fn read_init_policy(
    content: &str,
) -> Result<crate::policy::Policy, crate::error::PolicyError> {
    use crate::error::PolicyError;
    let (expected, kdl) = content
        .split_once('\n')
        .ok_or_else(|| PolicyError::Validation("missing namespaced grant commitment".into()))?;
    let mut policy = crate::policy::kdl_parse::parse_kdl_policy(kdl)?;
    crate::policy::validator::validate_policy_for_target(
        &policy,
        &crate::execution::ExecutionTarget::native(),
    )?;
    policy.grant_bindings = GrantBindings::capture(&policy).map_err(PolicyError::Validation)?;
    if grant_commitment(policy.grant_bindings.as_deref()) != expected {
        return Err(PolicyError::Validation(
            "filesystem grants changed before namespaced launch".into(),
        ));
    }
    Ok(policy)
}

/// Serialize the effective policy into a sealed read-only memfd init
/// inherits. `memfd_create` with `MFD_ALLOW_SEALING` (needed to seal
/// at all) and without `MFD_CLOEXEC` — the fd must survive the exec
/// into the helper. The bytes are then `F_SEAL_*`-frozen so no
/// fd-sharing writer can rewrite the policy between the handoff and
/// init's read. Shared by `namespaced-run` and the `run` namespaced
/// dispatch — one policy-serialization source, never two.
pub(crate) fn policy_memfd(policy: &crate::policy::Policy) -> io::Result<std::fs::File> {
    use std::io::{Seek, Write};
    // The CLI retains its approved snapshot. A programmatic launch can
    // supply a policy without one. Capture those static grants before
    // sealing, never refreshing an existing approval or accepting a
    // cwd-dependent grant without one.
    let bindings = match &policy.grant_bindings {
        Some(approved) => Some(approved.clone()),
        None => {
            let captured = GrantBindings::capture(policy).map_err(io::Error::other)?;
            if let Some(b) = &captured {
                b.require_static(None).map_err(io::Error::other)?;
            }
            captured
        }
    };
    const MFD_ALLOW_SEALING: u32 = 0x0002;
    // SAFETY: the name is a NUL-terminated static C string and the flag
    // a scalar — memfd_create takes no writable pointers.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"mcp-writ-policy".as_ptr(),
            MFD_ALLOW_SEALING,
        ) as i32
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is the fresh memfd descriptor returned above — owned
    // by this process, not aliased, wrapped into File exactly once.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let kdl = crate::policy::kdl_emit::to_kdl(policy);
    writeln!(f, "{}", grant_commitment(bindings.as_deref()))?;
    f.write_all(kdl.as_bytes())?;
    f.seek(std::io::SeekFrom::Start(0))?;
    // Freeze the content: no writes, growth, shrink, or further
    // sealing changes. An init that inherits the fd reads exactly
    // the bytes written here.
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: `fd` is the live memfd owned by `f`; F_ADD_SEALS takes
    // scalar arguments and touches no user memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

#[test]
fn namespaced_memfd_captures_unbound_static_grants() {
    let dir = crate::testutil::real_tempdir().unwrap();
    let mut policy = crate::policy::Policy::default();
    policy
        .fs
        .read_only
        .push(dir.path().to_str().unwrap().to_owned());
    policy.fs.allow_specified = true;
    assert!(policy.grant_bindings.is_none());
    let content = std::io::read_to_string(policy_memfd(&policy).unwrap()).unwrap();
    let child = read_init_policy(&content).unwrap();
    assert!(child.grant_bindings.is_some());
    assert_eq!(
        child.grant_bindings,
        GrantBindings::capture(&policy).unwrap()
    );
    policy.fs.read_only = vec!["relative/**".into()];
    assert!(policy_memfd(&policy).is_err());
}

#[test]
fn namespaced_grant_commitment_survives_reexec_and_refuses_new_objects() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let mut policy = crate::policy::Policy::default();
    policy.fs.read_only.push(data.to_str().unwrap().to_owned());
    policy.fs.allow_specified = true;
    policy.grant_bindings = GrantBindings::capture(&policy).unwrap();
    let content = std::io::read_to_string(policy_memfd(&policy).unwrap()).unwrap();
    let child = read_init_policy(&content).unwrap();
    assert_eq!(child.grant_bindings, policy.grant_bindings);
    std::fs::rename(&data, dir.path().join("moved")).unwrap();
    std::fs::create_dir(&data).unwrap();
    assert!(read_init_policy(&content).is_err());
    // Re-serializing must not replace the previously approved identity.
    let stale = std::io::read_to_string(policy_memfd(&policy).unwrap()).unwrap();
    assert!(read_init_policy(&stale).is_err());
}

/// The skip-sandbox hatch is honored only as an explicit parent-side
/// decision: `=1` on the supervisor's own environment forwards the
/// flag to init. It can never arrive through the policy-filtered env
/// block — the spawn above strips `MCP_WRIT_NS_*` from it first.
fn skip_sandbox_requested() -> bool {
    std::env::var(super::init_env::SKIP_SANDBOX).as_deref() == Ok("1")
}

fn socketpair() -> Result<(RawFd, RawFd), String> {
    let mut pair = [0i32; 2];
    // No SOCK_CLOEXEC on the child end — it must live through exec.
    // SAFETY: `pair` is a valid, writable `[c_int; 2]` — exactly the
    // two-fd array socketpair(2) fills.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, pair.as_mut_ptr()) } < 0 {
        return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: `pair[0]` is a live descriptor the socketpair just
    // returned; F_SETFD takes scalar arguments.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::fcntl(pair[0], libc::F_SETFD, libc::FD_CLOEXEC);
        // pair[1] deliberately stays inheritable.
    }
    Ok((pair[0], pair[1]))
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is the caller's live descriptor; F_GETFL/F_SETFL take
    // scalar arguments and touch no user memory — a bad fd fails EBADF.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `SO_RCVTIMEO` — `File` has no read-timeout API.
fn set_sock_timeout(fd: RawFd, secs: u64) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: secs as _,
        tv_usec: 0,
    };
    // SAFETY: `tv` is an initialized timeval and the call passes its
    // exact size; `fd` is the caller's live descriptor — a bad fd fails
    // EBADF rather than touching memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as u32,
        )
    } < 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::annotate_init_err;

    #[test]
    fn a_child_outlives_the_thread_that_asked_for_it() {
        use std::os::unix::process::CommandExt;
        let mut child = std::thread::spawn(|| {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("30");
            // SAFETY: the closure makes one scalar-only system call.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                cmd.pre_exec(|| {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    Ok(())
                });
            }
            super::spawn_on_lasting_thread(move || cmd.spawn()).unwrap()
        })
        .join()
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let status = child.try_wait().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(status, None, "the child died with its requesting thread");
    }

    #[test]
    fn lifetime_refusals_name_the_host_setting() {
        let hint = |e: &str| super::annotate_lifetime_err(e).contains("max_user_namespaces");
        assert!(hint(&format!("ERR unshare errno={}", libc::ENOSPC)));
        assert!(hint(&format!("ERR proc-mount errno={}", libc::EPERM)));
        assert!(!hint(&format!("ERR exec errno={}", libc::ENOENT)));
    }

    #[tokio::test]
    async fn startup_owner_retains_cgroup_after_terminal_inspection_error() {
        use std::os::fd::AsRawFd;
        if !super::super::lifetime::pidfd_lifecycle_supported() {
            return;
        }
        let mut cmd = tokio::process::Command::new("/bin/true");
        let tag = crate::warden::child::apply_unix_process_group_tokio(&mut cmd);
        let mut child =
            crate::warden::child::spawn_and_register(|| cmd.spawn(), |c| c.id().unwrap(), tag)
                .unwrap();
        // Another direct waiter has already consumed this leader's status.
        // ECHILD must still lead to inspecting both pidfds and the cgroup.
        let leader = child.id().unwrap() as libc::pid_t;
        // SAFETY: positive PID of the fixture's direct child, no status buffer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let reaped = unsafe { libc::waitpid(leader, std::ptr::null_mut(), 0) };
        assert_eq!(reaped, leader);
        assert_eq!(
            child.try_wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        let helper = || {
            std::process::Command::new("/bin/sleep")
                .arg("10")
                .spawn()
                .unwrap()
        };
        let mut forwarder = helper();
        let mut init = helper();
        let launched = super::NamespacedChildTokio {
            cleanup_worker: super::super::launch::StartupCleanupWorker::reserve().unwrap(),
            lifetime: super::NamespaceLifetime {
                forwarder: super::super::lifetime::open_pidfd(forwarder.id()).unwrap(),
                init: super::super::lifetime::open_pidfd(init.id()).unwrap(),
            },
            child,
            pid: leader,
            cgroup: None,
            tun: Some(std::fs::File::open("/dev/null").unwrap()),
            annotate: super::annotate_init_err,
            sock: std::fs::File::open("/dev/null").unwrap(),
            sandbox_applied: Default::default(),
        };
        let dir = tempfile::tempdir().unwrap();
        let group = crate::warden::cgroup::LifetimeCgroup {
            dir: dir.path().to_owned(),
            fd: std::fs::File::open(dir.path()).unwrap(),
        };
        let fd = format!("/proc/self/fd/{}", group.fd.as_raw_fd());
        let mut completion = super::super::launch::startup_cleanup_receipt(launched, group);
        let deadline = std::time::Duration::from_secs(5);
        // The missing cgroup.events produces ENOENT even after both pidfds
        // have confirmed the helpers' exit. The directory owner must survive.
        tokio::time::timeout(deadline, async {
            while std::path::Path::new(&format!("/proc/{}", init.id())).exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(30),
                completion.wait_for(|done| *done)
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read_link(&fd).unwrap(), dir.path());
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").unwrap();
        tokio::time::timeout(deadline, completion.wait_for(|done| *done))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(std::fs::read_link(fd).ok().as_deref(), Some(dir.path()));
        assert_eq!(
            forwarder.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(init.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn standalone_abort_retains_launch_pins_after_an_inspection_error() {
        if !super::super::lifetime::pidfd_lifecycle_supported() {
            return;
        }
        let mut forwarder = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let mut init = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let child = super::NamespacedChild {
            cleanup_worker: super::super::launch::StartupCleanupWorker::reserve().unwrap(),
            lifetime: super::NamespaceLifetime {
                forwarder: super::super::lifetime::open_pidfd(forwarder.id()).unwrap(),
                init: super::super::lifetime::open_pidfd(init.id()).unwrap(),
            },
            child: std::process::Command::new("true").spawn().unwrap(),
            cgroup: None,
            tun: std::fs::File::open("/dev/null").unwrap(),
            sock: std::fs::File::open("/dev/null").unwrap(),
            sandbox_applied: Default::default(),
        };
        let dir = tempfile::tempdir().unwrap();
        let group = crate::warden::cgroup::LifetimeCgroup {
            dir: dir.path().to_owned(),
            fd: std::fs::File::open(dir.path()).unwrap(),
        };
        let pin = std::sync::Arc::new(std::fs::File::open("/dev/null").unwrap());
        let held = std::sync::Arc::downgrade(&pin);
        struct DelayedTransfer {
            pin: std::sync::Arc<std::fs::File>,
            allowed: std::sync::Arc<std::sync::atomic::AtomicBool>,
            attempted: std::sync::mpsc::Sender<()>,
        }
        impl super::super::custody::PinHandles for DelayedTransfer {
            fn retained_fds(&self) -> Vec<std::os::fd::RawFd> {
                use std::os::fd::AsRawFd;
                if self.allowed.load(std::sync::atomic::Ordering::Acquire) {
                    vec![self.pin.as_raw_fd()]
                } else {
                    let _ = self.attempted.send(());
                    vec![-1]
                }
            }
        }
        let allowed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (attempted, rejected) = std::sync::mpsc::channel();
        let pin = DelayedTransfer {
            pin,
            allowed: allowed.clone(),
            attempted,
        };
        let (done, receipt) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            done.send(child.finish_startup_abort(Some(group), pin))
                .unwrap();
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::path::Path::new(&format!("/proc/{}", init.id())).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "namespace init was not reaped"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // The pidfds are done but the missing cgroup.events still leaves
        // teardown unconfirmed. The CLI may not release its launch pin.
        assert!(matches!(
            receipt.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        rejected
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        assert!(held.upgrade().is_some());
        allowed.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(
            receipt
                .recv_timeout(std::time::Duration::from_secs(7))
                .unwrap()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
        worker.join().unwrap();
        assert!(
            held.upgrade().is_some(),
            "returning an unconfirmed receipt released the pin"
        );
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while held.upgrade().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "the recovery owner did not release the pin after confirmation"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            forwarder.wait().unwrap_err().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(init.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn proc_mount_eperm_gets_the_environment_hint() {
        let annotated = annotate_init_err("ERR proc-mount errno=1");
        // The stage name and errno stay verbatim; the hint names the
        // constraint and the native route.
        assert!(annotated.contains("ERR proc-mount errno=1"), "{annotated}");
        assert!(annotated.contains("fully visible"), "{annotated}");
        assert!(annotated.contains("linux-mechanism native"), "{annotated}");
    }

    #[test]
    fn unshare_and_idmap_eperm_get_userns_hints() {
        let unshare = annotate_init_err("ERR unshare errno=1");
        assert!(unshare.contains("unprivileged user-namespace"), "{unshare}");
        let idmap = annotate_init_err("ERR idmap errno=1");
        assert!(idmap.contains("parent namespace"), "{idmap}");
        assert!(idmap.contains("WSL2"), "{idmap}");
    }

    #[test]
    fn exec_enoent_gets_the_masked_tree_hint() {
        // PR-05 — the historical masked-tree failure: the line stays
        // verbatim and the hint names the masked roots plus the two
        // remediations (relocation, `--linux-mechanism native`).
        let annotated = annotate_init_err("ERR exec errno=2");
        assert!(annotated.contains("ERR exec errno=2"), "{annotated}");
        assert!(annotated.contains("/run"), "{annotated}");
        assert!(annotated.contains("/tmp"), "{annotated}");
        assert!(annotated.contains("masked"), "{annotated}");
        assert!(annotated.contains("linux-mechanism native"), "{annotated}");
    }

    #[test]
    fn unrecognized_lines_and_pairs_pass_through() {
        // No hint is ever a guessed cause: unknown stages, other
        // errnos, and non-errno ERR forms keep the line verbatim.
        for line in [
            "ERR exec errno=13",
            "ERR unshare errno=0",
            "ERR proc-mount errno=22",
            "ERR sandbox policy-load bad kdl",
            "ERR argv missing-sockfd-or-workload",
            "something else entirely",
        ] {
            assert_eq!(annotate_init_err(line), line.trim());
        }
    }
}
