//! The seccomp-BPF filter built from a policy's syscall list.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, apply_filter,
};

use crate::enforcement::{ControlState, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::WardenError;
use crate::linux_syscalls::{self, HOST};
use crate::policy::Policy;

/// What keeps the sockets of a process to their destinations, beside this
/// filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketRoute {
    /// Landlock, which knows only ports of TCP.
    Native,
    /// A network namespace of its own.
    Namespaced,
    /// The supervisor of [`super::destinations`], which makes the calls that
    /// name one.
    Supervised,
}

/// Compile a seccomp-BPF program based on the given policy.
///
/// This compiles the BPF filter in the parent process (before fork),
/// avoiding memory allocations and lock acquisitions in `pre_exec`.
///
/// `execve`/`execveat` are not injected here — the filter contains them
/// only when the policy itself lists them. Used when the policy already
/// allows exec (`compile_seccomp_for_spawn` is the sibling for the
/// spawn-exec injection case).
pub fn compile_seccomp(policy: &Policy) -> Result<BpfProgram, WardenError> {
    compile_seccomp_inner(policy, false, SocketRoute::Native)
}

/// PR-09 namespaced variant — identical rules except the `socket()`
/// family pin, which is unconditional there rather than tied to the
/// egress posture (see `collect_syscall_rules`). Not part of the native
/// pipeline's public surface.
pub(super) fn compile_seccomp_inner_namespaced(
    policy: &Policy,
    allow_startup_exec: bool,
) -> Result<BpfProgram, WardenError> {
    compile_seccomp_inner(policy, allow_startup_exec, SocketRoute::Namespaced)
}

/// For a process whose destinations a supervisor limits.
pub(super) fn compile_seccomp_supervised(
    policy: &Policy,
    allow_startup_exec: bool,
) -> Result<BpfProgram, WardenError> {
    compile_seccomp_inner(policy, allow_startup_exec, SocketRoute::Supervised)
}

/// Seccomp filter used for the initial spawn exec.
///
/// Injects `execve`/`execveat` so the child image can be started. The
/// allowance then remains for the process lifetime — a single filter
/// cannot be swapped after exec, so the exec'd image keeps the ability
/// to exec again. The launch report's `os.syscalls` control and the
/// grant reason spell this out; the earlier "post-exec filter" idea was
/// never wired into the apply pipeline and its helper was removed.
pub fn compile_seccomp_for_spawn(policy: &Policy) -> Result<BpfProgram, WardenError> {
    compile_seccomp_inner(policy, true, SocketRoute::Native)
}

/// The normalized syscall name list for one filter: the policy's
/// `syscalls.allowed` minus `syscalls.denied` (the v3 defaults-level
/// deny — union semantics make it the only narrowing spelling, so
/// deny-wins applies before any grant is derived) plus the startup
/// `execve`/`execveat` the spawn filter needs when `allow_startup_exec`
/// is set. Both the BPF rule build and the report's syscall grant
/// entries derive from this list, so the two cannot diverge.
fn allowed_syscall_names(policy: &Policy, allow_startup_exec: bool) -> Vec<String> {
    let mut allowed_syscalls: Vec<String> = policy
        .syscalls
        .allowed
        .iter()
        .filter(|s| !policy.syscalls.denied.contains(*s))
        .cloned()
        .collect();
    if allow_startup_exec {
        let denied_nrs = denied_syscall_numbers(policy);
        // execve and execveat are distinct numbers — a deny on one
        // must not suppress the other's startup injection.
        for required in ["execve", "execveat"] {
            let denied = syscall_numbers(required)
                .iter()
                .any(|nr| denied_nrs.contains(nr));
            if !denied && !allowed_syscalls.iter().any(|s| s == required) {
                allowed_syscalls.push(required.to_string());
            }
        }
    }
    allowed_syscalls
}

/// Process-grant entries for the same normalized names the compiled
/// filter is built from. `Planned` entries resolved to a syscall number
/// on this architecture and became filter rules; `Skipped` entries did
/// not (`reason` says why).
pub fn syscall_grant_intents(
    policy: &Policy,
    allow_startup_exec: bool,
    route: SocketRoute,
) -> Vec<ProcessGrant> {
    let namespaced = route == SocketRoute::Namespaced;
    let supervised = route == SocketRoute::Supervised;
    let mut grants = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let allowed = allowed_syscall_names(policy, allow_startup_exec);
    let denied_nrs = denied_syscall_numbers(policy);
    // An explicit "clone" entry makes the SYS_clone rule unconditional
    // (see collect_syscall_rules), so a fork/vfork grant does not pin
    // its flag word in that case.
    let clone_allowed = allowed.iter().any(|s| s == "clone");
    for name in allowed {
        if !seen.insert(name.clone()) {
            continue;
        }
        let injected = !policy.syscalls.allowed.iter().any(|s| s == &name);
        let origin = if injected {
            GrantOrigin::Runtime
        } else {
            GrantOrigin::Policy
        };
        let nrs = syscall_numbers(&name);
        if nrs.is_empty() {
            grants.push(ProcessGrant {
                subject: GrantSubject::Syscall { name },
                origin,
                state: ControlState::Skipped,
                reason: Some("no syscall mapping on this architecture".to_string()),
            });
            continue;
        }
        if nrs.iter().all(|nr| denied_nrs.contains(nr)) {
            grants.push(ProcessGrant {
                subject: GrantSubject::Syscall { name },
                origin,
                state: ControlState::Skipped,
                reason: Some(
                    "every syscall number this name maps to is denied by policy".to_string(),
                ),
            });
            continue;
        }
        let no_children = policy.denies_child_processes();
        if no_children && matches!(name.as_str(), "fork" | "vfork") {
            grants.push(ProcessGrant {
                subject: GrantSubject::Syscall { name },
                origin,
                state: ControlState::Skipped,
                reason: Some(NO_CHILDREN.to_string()),
            });
            continue;
        }
        let mut reason: Vec<String> = Vec::new();
        if no_children && name == "clone" {
            reason.push(format!("creates threads only: {NO_CHILDREN}"));
        }
        if no_children && name == "clone3" {
            reason.push(format!(
                "answered as not implemented, so that the C library creates threads with \
                 clone: {NO_CHILDREN}"
            ));
        }
        if injected {
            reason.push(
                "execve/execveat injected for startup; remains allowed for the \
                 process lifetime"
                    .to_string(),
            );
        }
        if linux_syscalls::DANGEROUS.contains(&name.as_str()) {
            reason.push("dangerous syscall explicitly allowed by policy".to_string());
        }
        if name == "socket" {
            if supervised {
                reason.push(
                    "restricted to TCP and UDP over AF_INET/AF_INET6; the supervisor judges \
                     where they go"
                        .to_string(),
                );
            } else if namespaced {
                reason.push(
                    "socket() narrowed to AF_INET/AF_INET6 only — AF_UNIX, \
                     AF_VSOCK, AF_PACKET and AF_NETLINK stay denied: unix \
                     pathnames resolve on the shared host filesystem \
                     (Landlock does not mediate AF_UNIX connect below ABI v9) \
                     and the other families are not namespaced by netns, so \
                     any of them would bypass the TUN boundary"
                        .to_string(),
                );
            } else if policy.network.outbound.deny_all_others {
                let mut unix = false;
                let mut unix_star = false;
                for u in policy.network.outbound.unix_allows() {
                    unix = true;
                    unix_star |= u == "*";
                }
                reason.push(
                    if unix_star {
                        "restricted to AF_INET/AF_INET6 SOCK_STREAM plus the whole \
                     AF_UNIX family by 'allow unix=\"*\"'; other families stay \
                     denied"
                    } else if unix {
                        "restricted to AF_INET/AF_INET6 SOCK_STREAM plus AF_UNIX \
                     SOCK_STREAM by 'allow unix=' path opt-ins (Landlock \
                     ResolveUnix scopes the path on ABI v9); other families \
                     and datagram types stay denied"
                    } else {
                        "restricted to AF_INET/AF_INET6 SOCK_STREAM — AF_UNIX, \
                     AF_VSOCK, AF_PACKET and AF_NETLINK close the IPC escape \
                     route; datagram types stay denied"
                    }
                    .to_string(),
                );
            }
        }
        if name == "setsockopt" && supervised {
            reason.push("options that route through other hosts stay denied".to_string());
        }
        if matches!(name.as_str(), "sendto" | "sendmsg" | "sendmmsg")
            && route == SocketRoute::Native
            && policy.network.outbound.deny_all_others
        {
            reason.push(
                "MSG_FASTOPEN pinned clear — unotify sees connect(2) only, so \
                 the flag's connect-less send would carry an unsupervised \
                 destination; unconnected datagram sockets already cannot \
                 exist under the socket() type pin"
                    .to_string(),
            );
        }
        if name == "socketpair" {
            let unix_star = route == SocketRoute::Native
                && policy
                    .network
                    .outbound
                    .unix_allows()
                    .iter()
                    .any(|u| u == "*");
            if unix_star {
                reason.push(
                    "unrestricted — 'allow unix=\"*\"' opted the whole AF_UNIX \
                     family in"
                        .to_string(),
                );
            } else if route != SocketRoute::Native || policy.network.outbound.deny_all_others {
                reason.push(
                    "AF_UNIX SOCK_DGRAM denied — a datagram pair can sendto(2) any \
                     unix pathname the socket() pin cannot reach; stream/seqpacket \
                     pairs stay"
                        .to_string(),
                );
            }
        }
        if matches!(
            name.as_str(),
            "kill" | "tkill" | "tgkill" | "pidfd_send_signal"
        ) {
            if namespaced {
                reason.push(
                    "cross-domain signals confined to in-namespace pids by \
                     CLONE_NEWPID"
                        .to_string(),
                );
            } else {
                let abi = super::landlock_impl::kernel_abi();
                reason.push(if abi >= 6 {
                    "cross-domain signals denied by Landlock Scope::Signal \
                     (ABI v6)"
                        .to_string()
                } else {
                    format!(
                        "kernel Landlock ABI v{abi} predates Scope::Signal (v6) \
                         — signals to outside processes are unmediated"
                    )
                });
            }
        }
        if (name == "fork" || name == "vfork") && !clone_allowed {
            reason.push("clone(2) flag word pinned to the fork form".to_string());
        }
        grants.push(ProcessGrant {
            subject: GrantSubject::Syscall { name },
            origin,
            state: ControlState::Planned,
            reason: if reason.is_empty() {
                None
            } else {
                Some(reason.join("; "))
            },
        });
    }
    grants
}

const NO_CHILDREN: &str = "the policy does not allow child processes";

/// `program`, answering `clone3` with `ENOSYS`. Its flags are behind a
/// pointer, which a filter cannot follow; the C library then uses `clone`,
/// whose flags it can read. The jumps in `program` are relative, so
/// instructions may go before it.
fn without_clone3(program: BpfProgram) -> BpfProgram {
    let instruction = |code: u32, jf: u8, k: u32| seccompiler::sock_filter {
        code: code as u16,
        jt: 0,
        jf,
        k,
    };
    let number = std::mem::offset_of!(libc::seccomp_data, nr) as u32;
    let mut out = vec![
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, number),
        instruction(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            1,
            libc::SYS_clone3 as u32,
        ),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
        ),
    ];
    out.extend(program);
    out
}

fn compile_seccomp_inner(
    policy: &Policy,
    allow_startup_exec: bool,
    route: SocketRoute,
) -> Result<BpfProgram, WardenError> {
    let allowed_syscalls = allowed_syscall_names(policy, allow_startup_exec);

    // Translate policy syscall names to numeric rules, dropping any nr a
    // denied name resolves to — aliases share numbers (`deny "fork"` and
    // `allow "clone"` both reach SYS_clone).
    let rules = collect_syscall_rules(policy, &allowed_syscalls, route)?;

    // Step 3: Determine target architecture.
    let arch = target_arch()?;

    // Step 4: Build filter.
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(1), // EPERM
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| {
        WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("seccomp: failed to build filter: {e}"),
        )
    })?;

    // Step 5: Compile to BPF.
    let program: BpfProgram = filter.try_into().map_err(|e| {
        WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("seccomp: failed to compile BPF: {e}"),
        )
    })?;

    if policy.denies_child_processes() {
        return Ok(without_clone3(program));
    }
    Ok(program)
}

/// Every syscall number a `deny` name resolves to on this architecture.
/// The name-level prune in `allowed_syscall_names` cannot see that a
/// denied name and an allowed alias share a number (`deny "fork"` vs
/// `allow "clone"` — both reach SYS_clone), so the rule build and the
/// grant report apply deny-wins a second time on the resolved numbers.
fn denied_syscall_numbers(policy: &Policy) -> std::collections::HashSet<i64> {
    policy
        .syscalls
        .denied
        .iter()
        .flat_map(|name| syscall_numbers(name))
        .collect()
}

/// Build the syscall-nr → rules map for a set of allowed policy names.
///
/// Each nr maps to a vector of or-bound rules; an empty vector means the
/// syscall matches unconditionally.
fn collect_syscall_rules(
    policy: &Policy,
    allowed_syscalls: &[String],
    route: SocketRoute,
) -> Result<BTreeMap<i64, Vec<SeccompRule>>, WardenError> {
    let namespaced = route == SocketRoute::Namespaced;
    let supervised = route == SocketRoute::Supervised;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let denied_nrs = denied_syscall_numbers(policy);

    for name in allowed_syscalls {
        if linux_syscalls::DANGEROUS.contains(&name.as_str()) {
            tracing::warn!("seccomp: dangerous syscall '{name}' is explicitly allowed by policy");
        }

        let nrs = syscall_numbers(name);
        if nrs.is_empty() {
            tracing::warn!(
                "seccomp: syscall name '{name}' has no mapping on this architecture, skipping"
            );
            continue;
        }
        for nr in nrs {
            // Deny-wins by number: a denied name's nr is unreachable
            // through an allowed alias as well (`deny "fork"` closes
            // the SYS_clone an `allow "clone"` would grant).
            if denied_nrs.contains(&nr) {
                continue;
            }
            if policy.denies_child_processes()
                && linux_syscalls::PROCESS.contains(&name.as_str())
                && !matches!(name.as_str(), "execve" | "execveat")
            {
                // `clone` is the only way left to create a thread, and the
                // kernel shares the process with a new task only for this
                // flag. `without_clone3` answers `clone3`.
                if name == "clone" {
                    rules.insert(nr, vec![thread_only()?]);
                }
                continue;
            }
            // socket() carries the AF_UNIX/deny-all boundary on the
            // native route *and* the TUN boundary on the namespaced
            // route:
            // - namespaced: the workload's sockets must dead-end inside
            //   its netns — only IP families cross the TUN boundary, so
            //   socket() is pinned to an explicit AF_INET/AF_INET6
            //   allowlist: AF_UNIX reaches host daemons through the
            //   shared mountns (Landlock does not mediate AF_UNIX
            //   connect(2) below ABI v9), and AF_VSOCK/AF_PACKET/
            //   AF_NETLINK/etc. are not namespaced by netns at all —
            //   they would bypass the TUN entirely.
            // - native under deny-all: the family pin is the same
            //   escape closure — AF_UNIX pathnames resolve on the
            //   shared host filesystem, abstract sockets ignore paths,
            //   and Landlock mediates neither below ABI v6/v9 — so the
            //   family closes at creation and the policy's `allow
            //   unix=` opt-ins reopen it: `"*"` admits the whole
            //   family, a path opt-in admits connection-oriented types
            //   (pathname sends stay Landlock-scoped where the kernel
            //   can express it).
            // Under an open posture the native route pins nothing —
            // matching the unrestricted TCP the posture promises.
            let pin_socket =
                route != SocketRoute::Native || policy.network.outbound.deny_all_others;
            if name == "socket" && supervised {
                rules.insert(nr, supervised_sockets()?);
            } else if name == "setsockopt" && supervised {
                rules.insert(nr, supervised_options()?);
            } else if name == "socket" && pin_socket {
                const SOCK_TYPE_MASK: u64 = 0xf;
                let cond = |arg: u8, op: SeccompCmpOp, value: u64| {
                    SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value).map_err(|e| {
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Prepare,
                            format!("seccomp socket condition: {e}"),
                        )
                    })
                };
                let rule = |conds: Vec<SeccompCondition>| {
                    SeccompRule::new(conds).map_err(|e| {
                        WardenError::sandbox_setup(
                            crate::error::SandboxStage::Prepare,
                            format!("seccomp socket rule: {e}"),
                        )
                    })
                };
                let stream = |family: u64| {
                    rule(vec![
                        cond(0, SeccompCmpOp::Eq, family)?,
                        cond(
                            1,
                            SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
                            libc::SOCK_STREAM as u64,
                        )?,
                    ])
                };
                let mut fam_rules = if namespaced {
                    // Namespaced: family pin only — the in-netns
                    // workload needs SOCK_DGRAM for DNS/UDP (the proxy
                    // relays datagrams), and every type inside the IP
                    // families still dead-ends at the TUN boundary.
                    vec![
                        rule(vec![cond(0, SeccompCmpOp::Eq, libc::AF_INET as u64)?])?,
                        rule(vec![cond(0, SeccompCmpOp::Eq, libc::AF_INET6 as u64)?])?,
                    ]
                } else {
                    vec![
                        stream(libc::AF_INET as u64)?,
                        stream(libc::AF_INET6 as u64)?,
                    ]
                };
                if !namespaced {
                    // D-2: `allow unix=` opens the family under the
                    // restricted posture. `"*"` is the whole family —
                    // every socket type, matching the unscoped opt-in
                    // spelling. A path opt-in only needs
                    // connection-oriented sockets — unix datagram
                    // sockets stay denied so a `sendto` cannot reach a
                    // pathname outside the grant.
                    let mut unix_star = false;
                    let mut unix_path = false;
                    for u in policy.network.outbound.unix_allows() {
                        if u == "*" {
                            unix_star = true;
                        } else {
                            unix_path = true;
                        }
                    }
                    if unix_star {
                        fam_rules.push(rule(vec![cond(
                            0,
                            SeccompCmpOp::Eq,
                            libc::AF_UNIX as u64,
                        )?])?);
                    }
                    if unix_path {
                        fam_rules.push(stream(libc::AF_UNIX as u64)?);
                    }
                }
                rules.insert(nr, fam_rules);
            } else if name == "socketpair" && pin_socket {
                // Shared across both routes: socketpair(2) needs no
                // pathname at creation — but a SOCK_DGRAM pair can
                // sendto(2) any host unix pathname, the same escape the
                // socket() family pin closes (and on the native route
                // the family pin does not cover socketpair's domain
                // word at all). Refuse only that combination: a
                // non-Unix domain has no unix pathname to reach, and
                // connection-bound types (stream/seqpacket) have no
                // sendto target, so local IPC pairs stay. `allow
                // unix="*"` opted the whole family in — datagram
                // sockets are already creatable there, so keeping the
                // pair denied would contradict the opt-in. An open
                // native posture pins nothing here either — the pair
                // buys no mediation the unrestricted socket() does not
                // already waive.
                let unix_star = route == SocketRoute::Native
                    && policy
                        .network
                        .outbound
                        .unix_allows()
                        .iter()
                        .any(|u| u == "*");
                if unix_star {
                    // An empty rule vector is the unconditional allow —
                    // the whole family opted in, so socketpair needs no
                    // domain/type conditions.
                    rules.insert(nr, vec![]);
                } else {
                    const SOCK_TYPE_MASK: u64 = 0xf;
                    let cond = |arg: u8, op: SeccompCmpOp, value: u64| {
                        SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value).map_err(
                            |e| {
                                WardenError::sandbox_setup(
                                    crate::error::SandboxStage::Prepare,
                                    format!("seccomp socketpair condition: {e}"),
                                )
                            },
                        )
                    };
                    let rule = |conds: Vec<SeccompCondition>| {
                        SeccompRule::new(conds).map_err(|e| {
                            WardenError::sandbox_setup(
                                crate::error::SandboxStage::Prepare,
                                format!("seccomp socketpair rule: {e}"),
                            )
                        })
                    };
                    rules.insert(
                        nr,
                        vec![
                            rule(vec![cond(0, SeccompCmpOp::Ne, libc::AF_UNIX as u64)?])?,
                            rule(vec![cond(
                                1,
                                SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
                                libc::SOCK_STREAM as u64,
                            )?])?,
                            rule(vec![cond(
                                1,
                                SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
                                libc::SOCK_SEQPACKET as u64,
                            )?])?,
                        ],
                    );
                }
            } else if matches!(name.as_str(), "sendto" | "sendmsg" | "sendmmsg")
                && (supervised || !namespaced && policy.network.outbound.deny_all_others)
            {
                // Destination-bearing sends on the restricted native
                // route: the socket() pin already denies unconnected
                // INET datagram sockets and unotify supervises every
                // connect(2) — but sendto(2) on a SOCK_STREAM socket
                // with MSG_FASTOPEN connects from the send's own
                // sockaddr without any connect(2) call (sendmsg/sendmmsg
                // take the same flag in their trailing scalar word).
                // Pin the flags word so the fast-open bit must be
                // clear; AF_UNIX self-pipe sends and connected sends
                // pass unchanged. The namespaced route needs no pin —
                // its TUN boundary evaluates the SYN itself — and an
                // open posture promises unrestricted TCP already.
                let flags_arg: u8 = if name == "sendmsg" { 2 } else { 3 };
                let cond = SeccompCondition::new(
                    flags_arg,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(libc::MSG_FASTOPEN as u64),
                    0,
                )
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        crate::error::SandboxStage::Prepare,
                        format!("seccomp {name} flags condition: {e}"),
                    )
                })?;
                let rule = SeccompRule::new(vec![cond]).map_err(|e| {
                    WardenError::sandbox_setup(
                        crate::error::SandboxStage::Prepare,
                        format!("seccomp {name} flags rule: {e}"),
                    )
                })?;
                rules.insert(nr, vec![rule]);
            } else if (name == "fork" || name == "vfork") && nr == libc::SYS_clone {
                // fork/vfork expand to clone(2): pin clone's flag word to
                // exactly the bits those operations need so the grant
                // cannot mint namespaces or share memory/threads. The
                // exit signal is fixed at SIGCHLD; only the benign
                // CHILD_*TID bookkeeping flags stay optional.
                let required: u64 = libc::SIGCHLD as u64
                    | if name == "vfork" {
                        libc::CLONE_VM as u64 | libc::CLONE_VFORK as u64
                    } else {
                        0
                    };
                let optional: u64 =
                    libc::CLONE_CHILD_SETTID as u64 | libc::CLONE_CHILD_CLEARTID as u64;
                let cond = SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::MaskedEq(!optional),
                    required,
                )
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        crate::error::SandboxStage::Prepare,
                        format!("seccomp {name} clone condition: {e}"),
                    )
                })?;
                let rule = SeccompRule::new(vec![cond]).map_err(|e| {
                    WardenError::sandbox_setup(
                        crate::error::SandboxStage::Prepare,
                        format!("seccomp {name} clone rule: {e}"),
                    )
                })?;
                match rules.get_mut(&nr) {
                    // An empty rule vector is an unconditional allow: an
                    // explicit "clone" entry must not be narrowed by a
                    // fork/vfork expansion.
                    Some(existing) if existing.is_empty() => {}
                    Some(existing) => existing.push(rule),
                    None => {
                        rules.insert(nr, vec![rule]);
                    }
                }
            } else {
                rules.insert(nr, vec![]);
            }
        }
    }

    Ok(rules)
}

/// Or-bound rules, each an and-bound list of `(argument, operator, value)`.
fn rules_of(
    rules: &[Vec<(u8, SeccompCmpOp, i32)>],
) -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
    let rule = |conditions: &Vec<(u8, SeccompCmpOp, i32)>| {
        let conditions = conditions.iter().map(|(arg, op, value)| {
            SeccompCondition::new(*arg, SeccompCmpArgLen::Dword, op.clone(), *value as u64)
        });
        SeccompRule::new(conditions.collect::<Result<_, _>>()?)
    };
    rules.iter().map(rule).collect()
}

fn supervised_rules(
    name: &str,
    rules: &[Vec<(u8, SeccompCmpOp, i32)>],
) -> Result<Vec<SeccompRule>, WardenError> {
    rules_of(rules).map_err(|e| {
        WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("seccomp {name} rule: {e}"),
        )
    })
}

/// TCP and UDP, which the supervisor can judge. Not MPTCP, which connects to
/// more addresses than it was given.
fn supervised_sockets() -> Result<Vec<SeccompRule>, WardenError> {
    let mut rules = Vec::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        for (kind, protocol) in [
            (libc::SOCK_STREAM, libc::IPPROTO_TCP),
            (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
        ] {
            for protocol in [0, protocol] {
                rules.push(vec![
                    (0, SeccompCmpOp::Eq, family),
                    (1, SeccompCmpOp::MaskedEq(0xf), kind),
                    (2, SeccompCmpOp::Eq, protocol),
                ]);
            }
        }
    }
    supervised_rules("socket", &rules)
}

/// All options but those that send packets to another host than the one the
/// supervisor sees.
fn supervised_options() -> Result<Vec<SeccompRule>, WardenError> {
    use SeccompCmpOp::{Eq, Ne};
    const LEVEL: u8 = 1;
    const OPTION: u8 = 2;
    let (v4, v6) = (libc::IPPROTO_IP, libc::IPPROTO_IPV6);
    supervised_rules(
        "setsockopt",
        &[
            vec![(LEVEL, Ne, v4), (LEVEL, Ne, v6)],
            vec![(LEVEL, Eq, v4), (OPTION, Ne, libc::IP_OPTIONS)],
            vec![
                (LEVEL, Eq, v6),
                (OPTION, Ne, libc::IPV6_RTHDR),
                (OPTION, Ne, IPV6_2292PKTOPTIONS),
                (OPTION, Ne, IPV6_FLOWLABEL_MGR),
            ],
        ],
    )
}

/// Both take options of whole packets; libc does not export them.
const IPV6_2292PKTOPTIONS: i32 = 6;
const IPV6_FLOWLABEL_MGR: i32 = 32;

/// Matches a `clone` that adds a thread to the calling process.
fn thread_only() -> Result<SeccompRule, WardenError> {
    let thread = libc::CLONE_THREAD as u64;
    SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(thread),
        thread,
    )
    .and_then(|condition| SeccompRule::new(vec![condition]))
    .map_err(|e| {
        WardenError::sandbox_setup(
            crate::error::SandboxStage::Prepare,
            format!("seccomp clone rule: {e}"),
        )
    })
}

pub fn policy_allows_execve(policy: &Policy) -> bool {
    // The spawn entrypoint issues `execve` on every supported libc —
    // `std::process::Command` exec's through execvpe and the
    // namespaced init through execvp, both of which land on SYS_execve
    // on glibc and musl; nothing on the spawn path calls `execveat`
    // (only `fexecve` would). An `execveat`-only grant therefore
    // cannot carry the spawn: letting it pass this check would build
    // a filter that blocks the child's startup exec at runtime.
    // Deny-wins by resolved number — a denied alias sharing execve's
    // nr closes it too.
    let denied_nrs = denied_syscall_numbers(policy);
    policy.syscalls.allowed.iter().any(|s| s == "execve")
        && !syscall_numbers("execve")
            .iter()
            .any(|nr| denied_nrs.contains(nr))
}

/// True when `syscalls.denied` resolves onto execve's syscall number —
/// an explicit verdict the startup injection must not overrule
/// (`allowed_syscall_names` refuses to inject a denied nr, so the
/// child's spawn exec would fail at runtime regardless of what
/// `sandbox.allow_degraded` tolerates).
pub(crate) fn execve_denied(policy: &Policy) -> bool {
    let denied_nrs = denied_syscall_numbers(policy);
    syscall_numbers("execve")
        .iter()
        .any(|nr| denied_nrs.contains(nr))
}

/// Spawning a child requires either an explicit execve allowance or
/// `sandbox.allow_degraded` (which leaves leftover execve in the
/// inherited filter).
///
/// When the effective list lacks `execve` the refusal names the file
/// that wrote it — the load's provenance log says which declaration
/// (an `extends`/include/when replacement) last owned
/// `defaults.syscalls`, so an operator editing the entry file's
/// list is not sent to the wrong file.
pub fn require_execve_allowance(policy: &Policy) -> Result<(), WardenError> {
    if policy_allows_execve(policy) {
        return Ok(());
    }
    // A declared `deny` is a verdict, not a missing grant: the spawn
    // filter cannot inject a denied nr, so execve stays denied and the
    // child's startup exec would fail at runtime — `allow_degraded`
    // only tolerates a grant the policy never made.
    if execve_denied(policy) {
        return Err(WardenError::sandbox_setup(
            crate::error::SandboxStage::Policy,
            "syscalls.denied covers execve — the spawn filter cannot inject a denied \
             syscall, so the child's startup exec would be refused at runtime; remove \
             the 'deny' entry or grant execve in syscalls.allowed",
        ));
    }
    if policy.sandbox.allow_degraded {
        tracing::warn!(
            "syscalls.allowed does not include execve; spawn filter will leave execve \
             available because sandbox.allow_degraded=true"
        );
        return Ok(());
    }
    let mut msg = String::from(
        "syscalls.allowed must include execve to spawn a child process — the spawn \
         entrypoint issues execve (execveat is a different syscall and cannot carry \
         it) — or set sandbox.allow_degraded=#true to accept leftover execve in the \
         inherited filter",
    );
    if let Some(detail) = execve_provenance_detail(policy) {
        msg.push_str(&detail);
    }
    Err(WardenError::sandbox_setup(
        crate::error::SandboxStage::Policy,
        msg,
    ))
}

/// The provenance clause for the execve refusal — who wrote the
/// effective `defaults.syscalls`, and who lost `execve` along the
/// way. `None` for a policy without load provenance (directly built
/// or JSON-loaded) or when the records say nothing.
pub(crate) fn execve_provenance_detail(policy: &Policy) -> Option<String> {
    let prov = policy.provenance.as_deref()?;
    let mut out = String::new();
    if let Some((file, line)) = prov.field_writer("defaults.syscalls") {
        out.push_str(" — the effective allowlist was written by '");
        out.push_str(&file.display().to_string());
        if let Some(line) = line {
            out.push_str(&format!(":{line}"));
        }
        out.push('\'');
    }
    for (contributor, replacer) in prov.dropped_from("defaults.syscalls", "execve") {
        out.push_str(&format!(
            "; '{}' replaced 'execve' declared by '{}'",
            replacer.display(),
            contributor.display()
        ));
    }
    (!out.is_empty()).then_some(out)
}

/// Apply a pre-compiled seccomp-BPF program.
///
/// Safe to call within `pre_exec` after fork: `apply_filter` performs only a
/// direct syscall, and the error path unwraps the inner `io::Error` (an Os
/// repr that never heap-allocates) instead of formatting a message.
pub fn apply_seccomp_program(program: &BpfProgram) -> std::io::Result<()> {
    apply_filter(program).map_err(|e| match e {
        seccompiler::Error::Prctl(e) | seccompiler::Error::Seccomp(e) => e,
        _ => std::io::Error::from_raw_os_error(libc::EACCES),
    })
}

/// Set the `PR_SET_NO_NEW_PRIVS` bit via `prctl(2)`.
///
/// This is a prerequisite for unprivileged seccomp filter installation.
/// Once set, the bit is inherited across `fork`/`clone`/`execve` and
/// cannot be unset.
///
/// Returns the raw prctl errno as an `io::Error` so callers in `pre_exec`
/// context get a meaningful failure without any heap allocation.
pub(crate) fn set_no_new_privs() -> std::io::Result<()> {
    // SAFETY: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) is a well-defined
    // Linux syscall with no pointer arguments.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Map the runtime architecture to seccompiler's `TargetArch`.
fn target_arch() -> Result<TargetArch, WardenError> {
    #[cfg(target_arch = "x86_64")]
    {
        return Ok(TargetArch::x86_64);
    }

    #[cfg(target_arch = "aarch64")]
    {
        return Ok(TargetArch::aarch64);
    }

    #[allow(unreachable_code)]
    Err(WardenError::sandbox_setup(
        crate::error::SandboxStage::Prepare,
        "seccomp: unsupported architecture (only x86_64 and aarch64 supported)",
    ))
}

/// Translate a syscall name (as written in the policy file) to every
/// Linux syscall number that can carry it on this architecture.
///
/// Policy names denote *operations* (`open`), but libcs implement them
/// through canonical syscalls (`openat`), and on aarch64 the legacy forms
/// do not exist at all — a policy written for x86_64 would silently lose
/// its coverage there. Each name therefore expands to the canonical
/// nr(s) libc can emit on this target, plus the native nr where the
/// architecture still provides the legacy form.
///
/// Returns an empty vec for unrecognised names so the caller can log a
/// warning without aborting the whole filter setup.
fn syscall_numbers(name: &str) -> Vec<i64> {
    // Operation aliases: the canonical nr(s) carrying the operation on
    // every supported arch — e.g. aarch64 has no `open`, libc emits `openat`.
    let mut nrs: Vec<i64> = match name {
        "open" | "creat" => vec![libc::SYS_openat],
        // Path-based stat only: `fstat` is a real fd-based syscall on
        // both arches (aarch64 nr 80), not an alias.
        "stat" | "lstat" => vec![libc::SYS_newfstatat],
        "access" => vec![libc::SYS_faccessat, libc::SYS_faccessat2],
        "readlink" => vec![libc::SYS_readlinkat],
        "pipe" => vec![libc::SYS_pipe2],
        "dup2" => vec![libc::SYS_dup3],
        "poll" => vec![libc::SYS_ppoll],
        "select" => vec![libc::SYS_pselect6],
        "epoll_wait" => vec![libc::SYS_epoll_pwait],
        "mkdir" => vec![libc::SYS_mkdirat],
        "mknod" => vec![libc::SYS_mknodat],
        // unlinkat is the single primitive for both operations.
        "unlink" | "rmdir" => vec![libc::SYS_unlinkat],
        "chmod" => vec![libc::SYS_fchmodat],
        "chown" | "lchown" => vec![libc::SYS_fchownat],
        "link" => vec![libc::SYS_linkat],
        "symlink" => vec![libc::SYS_symlinkat],
        // aarch64 wires renameat at asm-generic nr 38; libc emits
        // renameat for rename()/renameat() there. renameat2's flag
        // operations (RENAME_NOREPLACE/EXCHANGE/WHITEOUT) are a separate
        // operation, granted only by an explicit "renameat2" entry.
        "rename" | "renameat" => vec![libc::SYS_renameat],
        // clone is the only fork primitive on aarch64; the allowlist has
        // no flag granularity for it on either arch.
        "fork" | "vfork" => vec![libc::SYS_clone],
        "accept" => vec![libc::SYS_accept, libc::SYS_accept4],
        // libc implements get/setrlimit through prlimit64 (its pid argument
        // can target other processes — the widening is inherent to that
        // call, not this mapping).
        "getrlimit" | "setrlimit" => vec![libc::SYS_prlimit64],
        "futimesat" | "utime" | "utimes" => vec![libc::SYS_utimensat],
        "getdents" => vec![libc::SYS_getdents64],
        "eventfd" => vec![libc::SYS_eventfd2],
        "signalfd" => vec![libc::SYS_signalfd4],
        "inotify_init" => vec![libc::SYS_inotify_init1],
        "epoll_create" => vec![libc::SYS_epoll_create1],
        _ => Vec::new(),
    };
    if let Some(nr) = HOST.number(name)
        && !nrs.contains(&nr)
    {
        nrs.push(nr);
    }
    nrs
}

#[cfg(test)]
mod tests;
