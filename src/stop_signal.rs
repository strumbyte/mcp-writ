//! The signals that end a host-side session (`run`, `run-image`), and what
//! cleans up after a guard that could not: after a SIGKILL. Linux has the
//! kernel signal the guard's child ([`end_with_guard`]); macOS has a
//! cleanup owner ([`owner`]).

#[cfg(target_os = "macos")]
pub mod owner;

/// A signal that ends a host-side session.
#[derive(Debug, PartialEq, Eq)]
pub struct StopSignal {
    pub name: &'static str,
    /// `reason=` of the `server.disconnected` record.
    pub reason: &'static str,
    /// The exit code, `128 + signal`.
    pub code: i32,
}

pub const INTERRUPT: StopSignal = StopSignal {
    name: "SIGINT",
    reason: "sigint",
    code: 130,
};

#[cfg(unix)]
const TERMINATE: StopSignal = StopSignal {
    name: "SIGTERM",
    reason: "sigterm",
    code: 143,
};

#[cfg(unix)]
const HANGUP: StopSignal = StopSignal {
    name: "SIGHUP",
    reason: "sighup",
    code: 129,
};

/// Whether SIGHUP is ignored, as `nohup` leaves it for the guard it starts.
#[cfg(unix)]
fn hangup_ignored() -> bool {
    // SAFETY: `sigaction` is a POD struct for which all-zero is valid; a
    // null new action only reads the current one into it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// The signals a host-side session ends on. A launch registers them before
/// it creates anything that must be cleaned up, so one that arrives while
/// the session is still being set up is held for the wait loop instead of
/// ending the guard over a running server.
///
/// A Unix signal that is not registered keeps its default disposition.
#[derive(Default)]
pub struct StopSignals {
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sighup: Option<tokio::signal::unix::Signal>,
}

impl StopSignals {
    #[cfg(unix)]
    pub fn register() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        let listen = |kind| {
            signal(kind)
                .inspect_err(|e| tracing::warn!("cannot listen for {kind:?}: {e}"))
                .ok()
        };
        Self {
            sigint: listen(SignalKind::interrupt()),
            sigterm: listen(SignalKind::terminate()),
            sighup: (!hangup_ignored())
                .then(|| listen(SignalKind::hangup()))
                .flatten(),
        }
    }

    #[cfg(not(unix))]
    pub fn register() -> Self {
        Self {}
    }

    #[cfg(unix)]
    pub async fn recv(&mut self) -> &'static StopSignal {
        async fn next(signal: &mut Option<tokio::signal::unix::Signal>) {
            match signal {
                Some(signal) => {
                    signal.recv().await;
                }
                None => std::future::pending().await,
            }
        }
        tokio::select! {
            _ = next(&mut self.sigint) => &INTERRUPT,
            _ = next(&mut self.sigterm) => &TERMINATE,
            _ = next(&mut self.sighup) => &HANGUP,
        }
    }

    #[cfg(not(unix))]
    pub async fn recv(&mut self) -> &'static StopSignal {
        let _ = tokio::signal::ctrl_c().await;
        &INTERRUPT
    }
}

/// Send stderr to `/dev/null` once nobody can read it any more, as after a
/// terminal hangup. `eprintln!` panics on a stream it cannot write to, and
/// the session still has records to finish.
#[cfg(unix)]
pub fn discard_dead_stderr() {
    use std::os::fd::AsRawFd;
    let mut stderr = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: 0,
        revents: 0,
    };
    // SAFETY: one live `pollfd`, and a zero timeout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ready = unsafe { libc::poll(&mut stderr, 1, 0) };
    if ready == 1
        && stderr.revents & (libc::POLLERR | libc::POLLHUP) != 0
        && let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null")
    {
        // SAFETY: `null` is open for the call; fd 2 is this process's stderr.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) };
    }
}

/// Have the kernel send `signal` to the child of `cmd` when this process
/// dies, which SIGKILL gives no chance to do. It reaches that child alone,
/// not its descendants, and the child can turn it off.
///
/// The kernel acts on the end of the *thread* that spawns `cmd`: spawn it
/// from the calling thread or from one that also lasts until the process
/// ends. Of the callers, only the main thread is known to, so a command
/// prepared on another one is left as it is.
#[cfg(target_os = "linux")]
pub fn end_with_guard(cmd: &mut std::process::Command, signal: libc::c_int) {
    use std::os::unix::process::CommandExt;
    let guard = std::process::id() as libc::pid_t;
    // SAFETY: an argument-free query, and a closure of scalar-only,
    // async-signal-safe system calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if libc::gettid() != guard {
            return;
        }
        cmd.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, signal);
            // The guard may have died before the call above.
            if libc::getppid() != guard {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}
