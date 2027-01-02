use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, Errno, NetPort,
    PathBeneath, PathFd, RestrictionStatus, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetStatus, Scope,
};

use std::os::fd::{AsFd, BorrowedFd};
use std::path::PathBuf;

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::error::{SandboxStage, WardenError};
use crate::policy::Policy;
use crate::policy::grant_binding::GrantBindings;

mod worker;
pub(in crate::warden) use worker::check_file_rules;

/// The ruleset built for a policy together with the process-wide grant
/// entries it produced — the launch report describes exactly this data.
pub struct LandlockBuild {
    pub ruleset: RulesetCreated,
    /// Per-entry outcomes of the same decisions that added (or skipped)
    /// rules: `Planned` entries became ruleset rules, `Skipped` entries
    /// name the policy element and the reason no rule exists for it.
    pub grants: Vec<ProcessGrant>,
    /// Human-readable list of the rights the ruleset *requested* — the
    /// `restrict_self` level only says *that* the kernel applied what it
    /// was asked for, so the report names the request itself
    /// (`fs=… net=… scope=…`). `FullyEnforced` alone never proves a
    /// specific control is in place.
    pub requested_rights: String,
}

/// Kernel-reported Landlock ABI — `0` when the kernel has no Landlock
/// support. Raw syscall: the ABI probe takes no ruleset.
pub(crate) fn kernel_abi() -> u8 {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret < 0 { 0 } else { ret as u8 }
}

/// Linux `V9FS_MAGIC`. `libc` does not expose filesystem magic numbers
/// uniformly across the supported targets.
const V9FS_MAGIC: libc::c_long = 0x0102_1997;

fn unmediatable_fs_type(fs_type: libc::c_long) -> Option<&'static str> {
    match fs_type {
        V9FS_MAGIC => Some("9p/v9fs — e.g. a WSL drvfs mount"),
        _ => None,
    }
}

/// `Some(<fs name>)` when `spelling`'s grant base sits on a filesystem
/// Landlock cannot mediate. Landlock's path-beneath walk compares the
/// kernel inode objects along the file's dentry chain against the
/// rule's object — on filesystems that mint a fresh inode object per
/// lookup the comparison can never succeed: the ruleset reports
/// `FullyEnforced` while every access under the granted tree is
/// denied. The launch must refuse — shipping the grant would be dead
/// policy, not a weaker sandbox.
///
/// The table is limited to filesystems observed to fail this way.
/// WSL2 exposes Windows drives through a 9p protocol mount (`drvfs`,
/// `statfs` f_type `V9FS_MAGIC`); stable-inode filesystems (tmpfs,
/// ext*, overlayfs, NFS) mediate correctly and are not listed.
pub(crate) fn unmediatable_grant_fs(spelling: &str) -> Option<&'static str> {
    // The grant builder opens the glob base — the same reduction the
    // fs-overlap resolver applies — so that is what gets probed.
    let base = crate::fsoverlap::glob_base(spelling)?;
    let c = std::ffi::CString::new(base).ok()?;
    // SAFETY: libc::statfs is a C integer aggregate for which the
    // all-zero bit pattern is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // A failed probe is indeterminate, not clean — but an unreadable
    // or nonexistent base already fails the build-time PathFd open,
    // so no verdict is needed here.
    // SAFETY: `c` is a valid NUL-terminated string for the call and `st`
    // is a valid, sized output buffer; statfs only writes through it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    unmediatable_fs_type(st.f_type as libc::c_long)
}

/// The same filesystem classification for an object already opened for
/// a rule. Unlike the path probe, failure here is not indeterminate —
/// the descriptor exists and the launch must not guess.
fn unmediatable_grant_fd(fd: &impl AsFd) -> std::io::Result<Option<&'static str>> {
    use std::os::fd::AsRawFd;

    // SAFETY: libc::statfs is a C integer aggregate for which the
    // all-zero bit pattern is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut st = unsafe { std::mem::zeroed::<libc::statfs>() };
    // SAFETY: the fd borrow is alive for the call and `st` is a valid,
    // sized output buffer; fstatfs only writes through that pointer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fstatfs(fd.as_fd().as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unmediatable_fs_type(st.f_type as libc::c_long))
}

/// Classify a candidate grant directory through the same descriptor-based
/// filesystem check the final rule builder applies. The descriptor is
/// object-only, directory-only, non-following, and close-on-exec; the
/// temporary `File` closes it before this probe returns.
pub(crate) fn unmediatable_grant_dir_fs(
    path: &std::path::Path,
) -> std::io::Result<Option<&'static str>> {
    use std::os::unix::fs::OpenOptionsExt;

    let fd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    unmediatable_grant_fd(&fd)
}

fn fs_grant(
    path: &str,
    access: FsAccess,
    origin: GrantOrigin,
    state: ControlState,
    reason: Option<String>,
) -> ProcessGrant {
    ProcessGrant {
        subject: GrantSubject::FsPath {
            path: path.to_string(),
            access,
        },
        origin,
        state,
        reason,
    }
}

/// Reason attached to a grant whose glob spelling was resolved to a base
/// directory (`/**` → its root, ...). `None` for plain paths.
fn glob_base_reason(path: &str) -> Option<String> {
    landlock_base_path(path)
        .filter(|base| *base != path)
        .map(|base| format!("glob resolved to base '{base}'"))
}

/// Apply Landlock filesystem restrictions based on the given policy.
///
/// Creates a default-deny ruleset and selectively opens access to paths
/// listed in the policy's `fs.read_only` and `fs.read_write` sections,
/// plus any per-tool `fs.allowed_paths`.
///
/// After `restrict_self()`, the calling process (and all future children)
/// are permanently constrained. The restrictions cannot be removed, only
/// tightened further.
pub fn create_landlock_ruleset(policy: &Policy) -> Result<LandlockBuild, WardenError> {
    create_landlock_ruleset_for_launch(policy, None)
}

pub(super) fn create_landlock_ruleset_for_launch(
    policy: &Policy,
    discovery: Option<&super::DiscoveryGrants>,
) -> Result<LandlockBuild, WardenError> {
    create_landlock_ruleset_inner(policy, NetMode::Default, discovery)
}

/// PR-10 variant for `ebpf-run`: only the `ConnectTcp` handling is
/// dropped — on this route the cgroup `INET4/6_CONNECT` programs are
/// the connect authority (kernel-enforced verdict + ring-buffer deny
/// event). Keeping Landlock's `socket_connect` hook would deny matched
/// egress at the LSM layer *before* the cgroup hook runs, so the deny
/// would never be observed — the wrong layer would own the verdict.
/// `BindTcp` stays handled with zero rules added, preserving the
/// deny-all-bind posture the other routes enforce. Filesystem handling
/// is unchanged.
pub fn create_landlock_ruleset_ebpf(policy: &Policy) -> Result<LandlockBuild, WardenError> {
    create_landlock_ruleset_inner(policy, NetMode::Ebpf, None)
}

/// Which route the ruleset is being built for — controls which
/// `AccessNet` rights Landlock claims authority over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NetMode {
    /// Ordinary route: Landlock narrows TCP connect by port where
    /// expressible.
    Default,
    /// `namespaced-init` (PR-09): port narrowing only when exactly
    /// expressible, else the TUN proxy owns connect decisions.
    Namespaced,
    /// `ebpf-run` (PR-10): `ConnectTcp` stays *unhandled* — the cgroup
    /// connect hooks are the enforcement layer and must see denied
    /// connects to emit their audit events. `BindTcp` alone stays
    /// handled (no netport rules are added for it): inbound listen is
    /// denied by default exactly as on the other routes.
    Ebpf,
    /// A supervisor makes the allowed connects outside of this domain. No
    /// port is opened here, so a connect that it did not make fails.
    Supervised,
}

/// For a process whose destinations a supervisor limits.
pub(super) fn create_landlock_ruleset_supervised(
    policy: &Policy,
    discovery: Option<&super::DiscoveryGrants>,
) -> Result<LandlockBuild, WardenError> {
    create_landlock_ruleset_inner(policy, NetMode::Supervised, discovery)
}

/// PR-09 variant for `namespaced-init`: the netport section keeps the
/// `ConnectTcp` narrowing *when it is exactly expressible* — every
/// TCP-covering allow must carry a port qualifier, so the collected
/// port set cannot accidentally deny an allowed destination. With any
/// unqualified TCP allow the `ConnectTcp` handling is dropped instead
/// of widened: inside the dedicated netns every connect dead-ends at
/// the TUN, and the userspace proxy is the destination-aware layer
/// Landlock cannot be. An open posture (`deny_all_others=false`) is
/// such an unqualified allow: it is not an `egress_rules` entry, so
/// it is seeded into the check rather than collected from rules.
pub fn create_landlock_ruleset_namespaced(policy: &Policy) -> Result<LandlockBuild, WardenError> {
    create_landlock_ruleset_inner(policy, NetMode::Namespaced, None)
}

/// The namespaced `ConnectTcp` plan: `Some(ports)` only when the port
/// set is *exactly* the policy's TCP allow surface — i.e. the posture
/// denies unmatched egress and every TCP-covering allow carries a
/// port. `None` means the handling cannot be expressed in port terms
/// and must be delegated to the proxy: an unqualified TCP allow
/// (e.g. `allow host="1.1.1.1"`), or an open posture
/// (`deny_all_others=false`, spelled by a bare `allow host="*"`) —
/// the posture is not an `egress_rules` entry, so it is seeded into
/// the check rather than collected from rules, since an empty port
/// set would install a deny-all.
fn namespaced_netport_plan(outbound: &crate::policy::OutboundPolicy) -> Option<Vec<u16>> {
    let mut unbound = !outbound.deny_all_others;
    let mut ports = Vec::new();
    for rule in outbound.egress_rules() {
        if !rule.allow
            || !rule.proto.covers(crate::policy::EgressProto::Tcp)
            || matches!(rule.dest, crate::policy::EgressDest::Unix(_))
        {
            continue;
        }
        match rule.port {
            Some(p) if !ports.contains(&p) => ports.push(p),
            Some(_) => {}
            None => unbound = true,
        }
    }
    if unbound {
        None
    } else {
        ports.sort_unstable();
        Some(ports)
    }
}

/// The net-access set Landlock claims, per route. Default and the
/// exactly-expressible namespaced case handle all of V4
/// (`ConnectTcp` + `BindTcp`); since only `ConnectTcp` rules are ever
/// added, TCP bind stays default-denied. The ebpf route claims
/// `BindTcp` alone — `ConnectTcp` must remain *unhandled* so denied
/// connects reach the cgroup hook instead of dying at the LSM — while
/// still refusing every TCP bind. The inexact namespaced case handles
/// nothing: the TUN proxy is the connect authority.
fn net_handle_set(
    net_mode: NetMode,
    namespaced_netports: Option<&Vec<u16>>,
) -> BitFlags<AccessNet> {
    match net_mode {
        NetMode::Default | NetMode::Supervised => AccessNet::from_all(ABI::V4),
        NetMode::Namespaced if namespaced_netports.is_some() => AccessNet::from_all(ABI::V4),
        NetMode::Ebpf => AccessNet::BindTcp.into(),
        NetMode::Namespaced => BitFlags::EMPTY,
    }
}

const RESOLV_CONF: &str = "/etc/resolv.conf";

fn resolv_conf_grant(state: ControlState, reason: String) -> ProcessGrant {
    ProcessGrant {
        subject: GrantSubject::Rule {
            kind: "resolv-conf",
            name: RESOLV_CONF.to_string(),
        },
        origin: GrantOrigin::Runtime,
        state,
        reason: Some(reason),
    }
}

/// Lets the process read `/etc/resolv.conf`, and nothing beside it.
fn add_resolv_conf(
    ruleset: RulesetCreated,
    read_access: BitFlags<AccessFs>,
    grants: &mut Vec<ProcessGrant>,
    reason: &str,
) -> Result<RulesetCreated, WardenError> {
    let mut grant = |state, reason| grants.push(resolv_conf_grant(state, reason));
    match PathFd::new(RESOLV_CONF) {
        Ok(fd) => {
            let ruleset = ruleset
                .add_rule(path_beneath(fd, read_access)?)
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Prepare,
                        format!("Landlock: failed to add resolv.conf plumbing rule: {e}"),
                    )
                })?;
            grant(ControlState::Planned, reason.to_string());
            Ok(ruleset)
        }
        Err(e) => {
            grant(
                ControlState::Skipped,
                format!("cannot open for a Landlock rule: {e}"),
            );
            Ok(ruleset)
        }
    }
}

fn create_landlock_ruleset_inner(
    policy: &Policy,
    net_mode: NetMode,
    discovery: Option<&super::DiscoveryGrants>,
) -> Result<LandlockBuild, WardenError> {
    let bindings = policy.grant_bindings.as_deref();
    if let Some(bindings) = bindings {
        bindings.verify().map_err(|e| {
            WardenError::sandbox_setup(SandboxStage::Policy, format!("Landlock: {e}"))
        })?;
    }
    let mut grants = Vec::new();
    let read_access = AccessFs::from_read(ABI::V3);

    // Namespaced netport plan: add `ConnectTcp` handling only when the
    // collected ports are exactly the policy's TCP allow surface —
    // i.e. every TCP-covering allow carries a port. An unqualified TCP
    // allow (e.g. `allow host="1.1.1.1"`) cannot be expressed without
    // wrongly denying its other ports, so the handling is dropped and
    // the proxy is the TCP layer.
    let namespaced_netports: Option<Vec<u16>> = if net_mode == NetMode::Namespaced {
        namespaced_netport_plan(&policy.network.outbound)
    } else {
        None
    };
    let handle_net = net_handle_set(net_mode, namespaced_netports.as_ref());

    // PR-18: the measured kernel ABI drives the scoped-restriction and
    // `ResolveUnix` decisions below. The probe is a null-argument
    // `landlock_create_ruleset` syscall — the same fact `select.rs`
    // reasons about at mechanism choice.
    let abi = kernel_abi();

    // PR-18 (D-2): `allow unix=` opt-ins. `"*"` opens the whole AF_UNIX
    // family on any kernel — the abstract-socket scope must then stay
    // off or the opt-in would be denied at the scope check — and it
    // supersedes every path-bound opt-in declared beside it. An
    // absolute path binds a `ResolveUnix` grant to the socket inode
    // itself — `ResolveUnix` is file-compatible, so the rule need not
    // inherit the parent directory's subtree — which requires Landlock
    // ABI v9 (kernel 7.1): a path opt-in that is not superseded is
    // refused below v9 rather than silently opening the family. The
    // opt-in only expresses when the route restricts the
    // family (`deny_all_others` + the native/ebpf seccomp pin); under
    // an open posture or on the namespaced route the grants are
    // recorded but never expressed (the namespaced family pin stays
    // absolute).
    let unix_allows = policy.network.outbound.unix_allows();
    let unix_family_open = unix_allows.iter().any(|u| u == "*");
    let unix_paths: Vec<&String> = unix_allows.iter().filter(|u| u.as_str() != "*").collect();
    let unix_expressible = !matches!(net_mode, NetMode::Namespaced | NetMode::Supervised)
        && policy.network.outbound.deny_all_others;
    if !unix_paths.is_empty() && unix_expressible && !unix_family_open && abi < 9 {
        return Err(WardenError::sandbox_setup(
            SandboxStage::Policy,
            format!(
                "Landlock: 'allow unix=<path>' requires kernel Landlock ABI v9 \
                 (ResolveUnix, kernel 7.1) — the measured ABI is v{abi}. Below \
                 v9 the rule could only be honored by opening the whole AF_UNIX \
                 family; use 'allow unix=\"*\"' to accept that, or a newer kernel"
            ),
        ));
    }

    // PR-18: scoped restrictions are an ABI v6 feature (kernel 6.12).
    // `Signal` confines kill/tgkill/pidfd_send_signal to the sandboxed
    // domain; `AbstractUnixSocket` closes the anonymous-name connect
    // path no filesystem rule can reach. Both are requested on every
    // Linux route — they are the workload's own containment, not a
    // policy grant — unless `unix="*"` deliberately opted the whole
    // family out of abstract-socket scoping. On ABI<6 nothing is
    // requested and the matching controls report `not_applied`.
    let mut scope_flags: BitFlags<Scope> = BitFlags::EMPTY;
    if abi >= 6 {
        scope_flags |= Scope::Signal;
        if !unix_family_open || !unix_expressible {
            scope_flags |= Scope::AbstractUnixSocket;
        }
    }

    // Create a default-deny ruleset: V1/V2/V3 filesystem (including Truncate) + V4 network.
    // BestEffort ensures graceful degradation on older kernels:
    // - Kernel < 5.13: no Landlock at all
    // - Kernel 5.13–6.1: V1/V2 filesystem, truncate silently degraded
    // - Kernel 6.2–6.6: V3 filesystem with truncate enforcement
    // - Kernel >= 6.7: full filesystem (with truncate) + TCP network enforcement
    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: failed to handle access rights V1: {e}"),
            )
        })?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V2))
        .map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: failed to handle access rights V2: {e}"),
            )
        })?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(ABI::V3))
        .map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: failed to handle access rights V3 (truncate): {e}"),
            )
        })?
        .set_compatibility(CompatLevel::BestEffort);
    let ruleset = if !handle_net.is_empty() {
        ruleset.handle_access(handle_net).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: failed to handle net access rights: {e}"),
            )
        })?
    } else {
        ruleset
    };
    // PR-18: ABI v6 scoped restrictions. BestEffort keeps the request
    // honest — the kernel either lands the scope (ABI >= 6, the only
    // case where it is requested) or `restrict_self` reports the
    // ruleset partial, which the launch gate and the report both
    // surface.
    let ruleset = if !scope_flags.is_empty() {
        ruleset.scope(scope_flags).map_err(|e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: failed to request scoped restrictions: {e}"),
            )
        })?
    } else {
        ruleset
    };
    // PR-18 (D-2): `ResolveUnix` is the ABI v9 pathname-AF_UNIX
    // mediation right. It is handled only when a path-bound `unix=`
    // opt-in exists — handling it unconditionally would deny every
    // unix connect the open posture otherwise permits, and a `"*"`
    // opt-in that opened the family must not be re-narrowed by a
    // path rule it already supersedes.
    let handle_resolve_unix = !unix_paths.is_empty() && unix_expressible && !unix_family_open;
    let ruleset = if handle_resolve_unix {
        ruleset
            .handle_access(BitFlags::from(AccessFs::ResolveUnix))
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("Landlock: failed to handle ResolveUnix: {e}"),
                )
            })?
    } else {
        ruleset
    };
    let ruleset = ruleset.create().map_err(|e| {
        WardenError::sandbox_setup(
            SandboxStage::Prepare,
            format!("Landlock: failed to create ruleset: {e}"),
        )
    })?;

    let mut ruleset = if policy.uses_isolation() {
        worker::add_file_rules(ruleset, policy, &mut grants)?
    } else {
        add_file_rules(ruleset, policy, discovery, &mut grants)?
    };

    // PR-18: the `restrict_self` status cannot tell which pieces of the
    // request landed — report the request itself.
    let requested_rights = {
        let fs = if handle_resolve_unix {
            "v1..v3+resolve_unix"
        } else {
            "v1..v3"
        };
        let mut net = Vec::new();
        if handle_net.contains(AccessNet::ConnectTcp) {
            net.push("connect_tcp");
        }
        if handle_net.contains(AccessNet::BindTcp) {
            net.push("bind_tcp");
        }
        let net = if net.is_empty() {
            "-".to_string()
        } else {
            net.join("+")
        };
        let mut scope = Vec::new();
        if scope_flags.contains(Scope::AbstractUnixSocket) {
            scope.push("abstract_unix_socket");
        }
        if scope_flags.contains(Scope::Signal) {
            scope.push("signal");
        }
        let scope = if scope.is_empty() {
            "-".to_string()
        } else {
            scope.join("+")
        };
        format!("fs={fs} net={net} scope={scope}")
    };

    // PR-18: scoped-restriction grant records — the implementation's
    // own containment baseline. On ABI<6 kernels nothing was requested;
    // the controls that depend on the scope report `not_applied`.
    if abi >= 6 {
        grants.push(ProcessGrant {
            subject: GrantSubject::Rule {
                kind: "landlock_scope",
                name: "abstract-unix-socket".to_string(),
            },
            origin: GrantOrigin::OsImplementation,
            state: if unix_family_open && unix_expressible {
                ControlState::Skipped
            } else {
                ControlState::Planned
            },
            reason: Some(if unix_family_open && unix_expressible {
                "'allow unix=\"*\"' opts the whole AF_UNIX family in — \
                 abstract-socket scoping is deliberately not requested"
                    .to_string()
            } else {
                "Landlock scope (ABI v6): connects to abstract AF_UNIX sockets \
                 outside the sandbox are denied"
                    .to_string()
            }),
        });
        grants.push(ProcessGrant {
            subject: GrantSubject::Rule {
                kind: "landlock_scope",
                name: "signal".to_string(),
            },
            origin: GrantOrigin::OsImplementation,
            state: ControlState::Planned,
            reason: Some(
                "Landlock scope (ABI v6): kill/tgkill/pidfd_send_signal to \
                 processes outside the sandbox are denied"
                    .to_string(),
            ),
        });
    } else {
        for name in ["abstract-unix-socket", "signal"] {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "landlock_scope",
                    name: name.to_string(),
                },
                origin: GrantOrigin::OsImplementation,
                state: ControlState::NotApplied,
                reason: Some(format!(
                    "kernel Landlock ABI v{abi} predates scoped restrictions \
                     (v6, kernel 6.12) — the scope was not requested"
                )),
            });
        }
    }

    // PR-18 (D-2): `allow unix=` grant records + ResolveUnix rules.
    // On the namespaced route and under an open posture the opt-in is
    // recorded but never expressed — selection refuses the former and
    // the family is unrestricted under the latter.
    for u in &unix_allows {
        if net_mode == NetMode::Namespaced {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "unix_connect",
                    name: format!("unix={u}"),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "the namespaced route pins socket() families to \
                     AF_INET/AF_INET6 — AF_UNIX opt-ins are refused at \
                     selection"
                        .to_string(),
                ),
            });
            continue;
        }
        if !policy.network.outbound.deny_all_others {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "unix_connect",
                    name: format!("unix={u}"),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "the open posture already leaves AF_UNIX unrestricted — \
                     the opt-in has no effect (abstract-socket scoping still \
                     applies on Landlock ABI v6+)"
                        .to_string(),
                ),
            });
            continue;
        }
        if *u == "*" {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "unix_family",
                    name: "unix=*".to_string(),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Planned,
                reason: Some(format!(
                    "AF_UNIX opened by 'allow unix=\"*\"': the seccomp socket() \
                     pin admits the family and abstract-socket scoping is \
                     lifted{}",
                    if abi >= 9 {
                        ""
                    } else {
                        " — ResolveUnix path scoping is unavailable below \
                         Landlock ABI v9, so the family is path-unscoped"
                    }
                )),
            });
            continue;
        }
        // A declared `"*"` supersedes every path-bound opt-in beside it:
        // the family is already open and `ResolveUnix` was deliberately
        // left unhandled — a path rule here would fail `UnhandledAccess`.
        if unix_family_open {
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: "unix_connect",
                    name: format!("unix={u}"),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "superseded by 'allow unix=\"*\"' — the whole AF_UNIX \
                     family is already open; no ResolveUnix rule is added"
                        .to_string(),
                ),
            });
            continue;
        }
        // `ResolveUnix` is file-compatible: anchoring the rule at the
        // socket inode itself grants exactly that object rather than its
        // parent directory. Resolve the spelling first and disclose the
        // object actually carrying the grant (the same resolution
        // `open_landlock_path` applies to fs grants).
        match open_unix_grant_object(u) {
            Ok((fd, resolved)) => {
                ruleset = ruleset
                    .add_rule(path_beneath(fd, BitFlags::from(AccessFs::ResolveUnix))?)
                    .map_err(|e| {
                        WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("Landlock: failed to add ResolveUnix rule for '{u}': {e}"),
                        )
                    })?;
                let resolved_s = resolved.to_string_lossy().to_string();
                let mut reason = format!(
                    "Landlock ResolveUnix grants AF_UNIX connect/sendto to \
                     the socket object '{u}' — for server sockets created \
                     outside the sandboxed Landlock domain the rule is \
                     pinned to the socket inode present at launch, so \
                     replacement sockets at the same path stay denied; \
                     server sockets created in the same or a more deeply \
                     nested domain remain reachable without that path check"
                );
                if resolved.as_path() != std::path::Path::new(u) {
                    reason.push_str(&format!("; bound to resolved object '{resolved_s}'"));
                }
                grants.push(ProcessGrant {
                    subject: GrantSubject::Rule {
                        kind: "unix_connect",
                        name: format!("unix={u}"),
                    },
                    origin: GrantOrigin::Policy,
                    state: ControlState::Planned,
                    reason: Some(reason),
                });
            }
            Err(e) => {
                grants.push(ProcessGrant {
                    subject: GrantSubject::Rule {
                        kind: "unix_connect",
                        name: format!("unix={u}"),
                    },
                    origin: GrantOrigin::Policy,
                    state: ControlState::Skipped,
                    reason: Some(format!(
                        "cannot pin the exact socket object '{u}' for a \
                         Landlock rule: {e} — the opt-in is not applied, so \
                         connects to server sockets created outside the \
                         sandboxed Landlock domain stay denied; server \
                         sockets created in the same or a more deeply nested \
                         domain remain reachable without needing this path rule"
                    )),
                });
            }
        }
    }

    // Add TCP connect rules for the port-only allow rules —
    // `allow host="443"` / `allow host="*" port=443` spellings are the
    // only egress shape a `ConnectTcp` netport rule can express (a port
    // with no destination bound). BindTcp is NOT whitelisted: all TCP
    // bind is denied by default. Every other allow rule is reported as
    // skipped rather than silently widened.
    //
    // In namespaced mode the kernel port narrowing is only a
    // defense-in-depth layer — the TUN proxy is the destination-aware
    // enforcement point — so the collected port set is the union of
    // *every* TCP-covering allow's port qualifier. When it is not
    // exactly expressible (an unqualified TCP allow exists, including
    // an open posture) the `ConnectTcp` handling was dropped above and
    // every TCP rule is recorded as delegated instead.
    // PR-10: on the cgroup-eBPF route `ConnectTcp` is delegated to the
    // kernel-side connect programs — every egress allow is recorded as
    // delegated rather than silently dropped. `BindTcp` remains
    // handled-with-no-rules above, so `bind(2)`/`listen(2)` stay
    // denied exactly as on the default route.
    if net_mode == NetMode::Ebpf {
        for rule in policy.network.outbound.egress_rules() {
            if !rule.allow || matches!(rule.dest, crate::policy::EgressDest::Unix(_)) {
                continue;
            }
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: match rule.dest {
                        crate::policy::EgressDest::Host(_) => "tcp_host",
                        crate::policy::EgressDest::Cidr(_) => "net_destination_cidr",
                        crate::policy::EgressDest::Unix(_) => unreachable!("filtered above"),
                    },
                    name: rule.describe(),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "destination/protocol narrowing delegated to the cgroup-eBPF \
                     connect hooks; TCP bind stays denied by the ruleset default"
                        .to_string(),
                ),
            });
        }
        return Ok(LandlockBuild {
            ruleset,
            grants,
            requested_rights,
        });
    }

    if net_mode == NetMode::Namespaced {
        for rule in policy.network.outbound.egress_rules() {
            if !rule.allow
                || !rule.proto.covers(crate::policy::EgressProto::Tcp)
                || matches!(rule.dest, crate::policy::EgressDest::Unix(_))
            {
                continue;
            }
            if namespaced_netports.is_some() && rule.port.is_some() {
                // Port is covered by the netport set below; the
                // destination narrowing still happens in the proxy.
                continue;
            }
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: match rule.dest {
                        crate::policy::EgressDest::Host(_) => "tcp_host",
                        crate::policy::EgressDest::Cidr(_) => "net_destination_cidr",
                        crate::policy::EgressDest::Unix(_) => unreachable!("filtered above"),
                    },
                    name: rule.describe(),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "destination/protocol narrowing delegated to the namespace \
                     egress proxy; Landlock netport rules bind a port only"
                        .to_string(),
                ),
            });
        }
        if let Some(ports) = &namespaced_netports {
            for &port in ports {
                ruleset = ruleset
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                    .map_err(|e| {
                        WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("Landlock: failed to add connect rule for port {port}: {e}"),
                        )
                    })?;
                grants.push(ProcessGrant {
                    subject: GrantSubject::TcpConnect { port },
                    origin: GrantOrigin::Policy,
                    state: ControlState::Planned,
                    reason: Some(
                        "namespaced: grants connect to any destination on this port; \
                         per-destination rules are enforced at the TUN proxy"
                            .to_string(),
                    ),
                });
            }
        }
        // Plumbing grant: init replaces the workload's
        // `/etc/resolv.conf` with an injected file living on a private
        // tmpfs (or a tmpfs path under the new `/run`), so libc
        // resolvers find the proxy's nameserver spelling. Landlock
        // rules bind the filesystem of the PathFd they were built
        // from — a policy grant on the host's `/etc` can never cover
        // the injected inode — and this process is already inside the
        // child's mountns when the namespaced ruleset is built, so
        // opening the path here lands on the injected file itself.
        // The grant reaches exactly that one object; when the file is
        // absent or the redirect failed, no rule is added and
        // resolution stays broken (fail-closed either way).
        ruleset = add_resolv_conf(
            ruleset,
            read_access,
            &mut grants,
            "namespaced init injects this resolv.conf on a private tmpfs the \
             policy's fs grants cannot cover; the grant reaches only the \
             injected file — the port-53 DNS gate is its only upstream",
        )?;
        return Ok(LandlockBuild {
            ruleset,
            grants,
            requested_rights,
        });
    }

    if net_mode == NetMode::Supervised {
        for rule in policy.network.outbound.egress_rules() {
            if rule.allow {
                grants.push(ProcessGrant {
                    subject: GrantSubject::Rule {
                        kind: "destination",
                        name: rule.describe(),
                    },
                    origin: GrantOrigin::Policy,
                    state: ControlState::Planned,
                    reason: Some(
                        "a supervisor judges every destination and connects for the process"
                            .to_string(),
                    ),
                });
            }
        }
        if super::destinations::uses_names(policy) {
            if let Some(deny) = worker::denial_of(policy, std::path::Path::new(RESOLV_CONF))? {
                // C libraries then ask this machine, and are answered too.
                grants.push(resolv_conf_grant(
                    ControlState::Skipped,
                    format!("denied by '{deny}'"),
                ));
            } else {
                ruleset = add_resolv_conf(
                    ruleset,
                    read_access,
                    &mut grants,
                    "names the server of a lookup, which is then answered by the rules of this \
                     process",
                )?;
            }
        }
        return Ok(LandlockBuild {
            ruleset,
            grants,
            requested_rights,
        });
    }

    let mut seen_ports: Vec<u16> = Vec::new();
    for rule in policy.network.outbound.egress_rules() {
        if !rule.allow || matches!(rule.dest, crate::policy::EgressDest::Unix(_)) {
            continue;
        }
        let bare_port = rule.port.filter(|_| {
            matches!(rule.dest, crate::policy::EgressDest::Host(ref h) if h == "*")
                && rule.proto.covers(crate::policy::EgressProto::Tcp)
        });
        let Some(port) = bare_port else {
            tracing::warn!(
                "Landlock: skipping egress rule '{}' (netport rules bind a port only)",
                rule.describe()
            );
            grants.push(ProcessGrant {
                subject: GrantSubject::Rule {
                    kind: match rule.dest {
                        crate::policy::EgressDest::Host(_) => "tcp_host",
                        crate::policy::EgressDest::Cidr(_) => "net_destination_cidr",
                        crate::policy::EgressDest::Unix(_) => unreachable!("filtered above"),
                    },
                    name: rule.describe(),
                },
                origin: GrantOrigin::Policy,
                state: ControlState::Skipped,
                reason: Some(
                    "Landlock netport rules cannot bind a destination or protocol — \
                     this rule is enforced at the RPC layer and by any launch \
                     mechanism that expresses it"
                        .to_string(),
                ),
            });
            continue;
        };
        if seen_ports.contains(&port) {
            continue;
        }
        seen_ports.push(port);
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("Landlock: failed to add connect rule for port {port}: {e}"),
                )
            })?;
        grants.push(ProcessGrant {
            subject: GrantSubject::TcpConnect { port },
            origin: GrantOrigin::Policy,
            state: ControlState::Planned,
            reason: Some(
                "grants connect to any destination on this port; per-destination \
                 rules are enforced at the RPC layer"
                    .to_string(),
            ),
        });
    }

    Ok(LandlockBuild {
        ruleset,
        grants,
        requested_rights,
    })
}

/// The filesystem rules of policy versions 1 to 3: `defaults` plus the
/// paths of every allowed tool.
fn add_file_rules(
    mut ruleset: RulesetCreated,
    policy: &Policy,
    discovery: Option<&super::DiscoveryGrants>,
    grants: &mut Vec<ProcessGrant>,
) -> Result<RulesetCreated, WardenError> {
    let bindings = policy.grant_bindings.as_deref();
    let read_access = AccessFs::from_read(ABI::V3);
    // Narrower access mask for read-write paths: read + write + truncate (V3)
    let read_write_access = AccessFs::from_read(ABI::V3) | AccessFs::from_write(ABI::V3);

    // Check for parent allow + child deny in global fs rules — on the
    // spelling *and* on the resolved base the rule builder opens. An
    // allow spelled through a symlink alias resolves to the real parent
    // object, and Landlock grants that object wholesale: the deny's real
    // child underneath it is silently covered unless resolved
    // containment is checked in this direction too (the opposite
    // direction already exists — `deny_covers_grant` suppresses a
    // covered allow per grant below).
    for denied in &policy.fs.denied_paths {
        for allowed in policy
            .fs
            .read_only
            .iter()
            .chain(policy.fs.read_write.iter())
            .chain(policy.fs.executable.iter())
        {
            if crate::policy::validator::covers_or_same(allowed, denied)
                || resolved_covers(bindings, allowed, denied)
            {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    format!(
                        "Landlock policy error: denied path '{denied}' is a subpath of allowed path '{allowed}'. Landlock cannot carve out sub-paths from parent directory grants"
                    ),
                ));
            }
        }
    }

    if let Some(scopes) = discovery {
        for dir in &scopes.directories {
            let spelling = dir.to_string_lossy();
            // A READ_DIR rule includes subdirectories. An explicit nested
            // deny takes precedence even when it was spelled via an alias.
            if deny_covers_grant(bindings, policy.fs.denied_paths.iter(), &spelling)
                || policy
                    .fs
                    .denied_paths
                    .iter()
                    .any(|d| resolved_covers(bindings, &spelling, d))
                || deny_intersects_recursive_grant(
                    bindings,
                    policy.fs.denied_paths.iter(),
                    &[RecursiveGrantSpelling::Literal(spelling.as_ref())],
                )
            {
                grants.push(fs_grant(
                    &spelling,
                    FsAccess::Traverse,
                    GrantOrigin::Runtime,
                    ControlState::Skipped,
                    Some(RECURSIVE_DENY_REASON.to_string()),
                ));
                continue;
            }
            let fd = open_discovery_object(dir, true, None)?;
            ruleset = ruleset
                .add_rule(path_beneath(fd, AccessFs::ReadDir.into())?)
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Prepare,
                        format!("Landlock: list '{spelling}': {e}"),
                    )
                })?;
            grants.push(fs_grant(
                &spelling,
                FsAccess::Traverse,
                GrantOrigin::Runtime,
                ControlState::Planned,
                Some("enumerate discovery directories (READ_DIR)".into()),
            ));
        }
    }

    // Allow read-only access to specified paths (denied paths excluded).
    // `mode="exec"` entries ride the same rule — Landlock's read access
    // set already carries EXECUTE, so they land as read+execute grants.
    for (path, access, field) in policy
        .fs
        .read_only
        .iter()
        .map(|p| (p, FsAccess::Read, "read_only"))
        .chain(
            policy
                .fs
                .executable
                .iter()
                .map(|p| (p, FsAccess::Execute, "executable")),
        )
    {
        let literal = std::path::Path::new(path);
        if discovery.is_some_and(|scopes| scopes.files.contains(literal)) {
            if deny_covers_open_file_grant(bindings, policy.fs.denied_paths.iter(), path) {
                grants.push(fs_grant(
                    path,
                    access,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(RECURSIVE_DENY_REASON.to_string()),
                ));
                continue;
            }
            let fd = open_discovery_object(literal, false, None)?;
            ruleset = ruleset
                .add_rule(path_beneath(
                    fd,
                    read_access & AccessFs::from_file(ABI::V3),
                )?)
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Prepare,
                        format!("Landlock: grant scanned file '{path}': {e}"),
                    )
                })?;
            grants.push(fs_grant(
                path,
                access,
                GrantOrigin::Policy,
                ControlState::Planned,
                None,
            ));
            continue;
        }
        if deny_covers_grant(bindings, policy.fs.denied_paths.iter(), path) {
            grants.push(fs_grant(
                path,
                access,
                GrantOrigin::Policy,
                ControlState::Skipped,
                Some("denied by a policy deny rule".to_string()),
            ));
            continue;
        }
        if discovery.is_some_and(|scopes| scopes.collapsed.contains(literal)) {
            if deny_intersects_recursive_grant(
                bindings,
                policy.fs.denied_paths.iter(),
                &[RecursiveGrantSpelling::Policy(path.as_str())],
            ) {
                grants.push(fs_grant(
                    path,
                    access,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(RECURSIVE_DENY_REASON.to_string()),
                ));
                continue;
            }
            let Some(expected) =
                discovery.and_then(|scopes| scopes.collapsed_identities.get(literal).copied())
            else {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("Landlock: collapsed discovery scan identity missing for '{path}'"),
                ));
            };
            let fd = open_discovery_object(literal, true, Some(expected))?;
            ruleset = ruleset
                .add_rule(path_beneath(fd, read_access)?)
                .map_err(|e| {
                    WardenError::sandbox_setup(
                        SandboxStage::Prepare,
                        format!("Landlock: grant collapsed directory '{path}': {e}"),
                    )
                })?;
            grants.push(fs_grant(
                path,
                access,
                GrantOrigin::Policy,
                ControlState::Planned,
                None,
            ));
            continue;
        }
        match open_landlock_path(bindings, path) {
            Ok((fd, resolved)) => {
                if deny_intersects_open_recursive_grant(
                    bindings,
                    policy.fs.denied_paths.iter(),
                    path,
                    &fd,
                    &resolved,
                ) {
                    grants.push(fs_grant(
                        path,
                        access,
                        GrantOrigin::Policy,
                        ControlState::Skipped,
                        Some(RECURSIVE_DENY_REASON.to_string()),
                    ));
                    continue;
                }
                ruleset = ruleset
                    .add_rule(path_beneath(fd, read_access)?)
                    .map_err(|e| {
                        WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("Landlock: failed to add read rule for '{path}': {e}"),
                        )
                    })?;
                grants.push(fs_grant(
                    path,
                    access,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    grant_reason(path, &resolved),
                ));
            }
            Err(e) => {
                tracing::warn!("Landlock: skipping {field} path '{path}': {e}");
                grants.push(fs_grant(
                    path,
                    access,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(format!("cannot open for a Landlock rule: {e}")),
                ));
            }
        }
    }

    // Allow read-write access to specified paths (denied paths excluded).
    for path in &policy.fs.read_write {
        if deny_covers_grant(bindings, policy.fs.denied_paths.iter(), path) {
            grants.push(fs_grant(
                path,
                FsAccess::ReadWrite,
                GrantOrigin::Policy,
                ControlState::Skipped,
                Some("denied by a policy deny rule".to_string()),
            ));
            continue;
        }
        match open_landlock_path(bindings, path) {
            Ok((fd, resolved)) => {
                if deny_intersects_open_recursive_grant(
                    bindings,
                    policy.fs.denied_paths.iter(),
                    path,
                    &fd,
                    &resolved,
                ) {
                    grants.push(fs_grant(
                        path,
                        FsAccess::ReadWrite,
                        GrantOrigin::Policy,
                        ControlState::Skipped,
                        Some(RECURSIVE_DENY_REASON.to_string()),
                    ));
                    continue;
                }
                ruleset = ruleset
                    .add_rule(path_beneath(fd, read_write_access)?)
                    .map_err(|e| {
                        WardenError::sandbox_setup(
                            SandboxStage::Prepare,
                            format!("Landlock: failed to add read-write rule for '{path}': {e}"),
                        )
                    })?;
                grants.push(fs_grant(
                    path,
                    FsAccess::ReadWrite,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    grant_reason(path, &resolved),
                ));
            }
            Err(e) => {
                tracing::warn!("Landlock: skipping read_write path '{path}': {e}");
                grants.push(fs_grant(
                    path,
                    FsAccess::ReadWrite,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(format!("cannot open for a Landlock rule: {e}")),
                ));
            }
        }
    }

    // Apply per-tool filesystem rules.
    // Only allowed tools contribute paths. Paths are given read or read-write access based on mode.
    for tool in &policy.tools {
        if !tool.allowed {
            tracing::debug!("Landlock: skipping paths for denied tool '{}'", tool.name);
            continue;
        }

        if let Some(ref fs) = tool.fs {
            // Reject if Landlock additive model cannot carve out a sub-path denial
            for denied in fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()) {
                for allowed in &fs.allowed_paths {
                    if crate::policy::validator::covers_or_same(allowed, denied) {
                        return Err(WardenError::sandbox_setup(
                            SandboxStage::Policy,
                            format!(
                                "Landlock policy error: tool '{}' path '{denied}' is denied but parent '{allowed}' is allowed. Landlock cannot carve out sub-paths from parent grants",
                                tool.name
                            ),
                        ));
                    }
                }
            }

            let tool_origin = || GrantOrigin::Tool(tool.name.clone());

            // Read-only paths from tool
            for path in &fs.read_only_paths {
                if deny_covers_grant(
                    bindings,
                    fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                    path,
                ) {
                    grants.push(fs_grant(
                        path,
                        FsAccess::Read,
                        tool_origin(),
                        ControlState::Skipped,
                        Some("denied by a deny rule".to_string()),
                    ));
                    continue;
                }
                match open_landlock_path(bindings, path) {
                    Ok((fd, resolved)) => {
                        if deny_intersects_open_recursive_grant(
                            bindings,
                            fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                            path,
                            &fd,
                            &resolved,
                        ) {
                            grants.push(fs_grant(
                                path,
                                FsAccess::Read,
                                tool_origin(),
                                ControlState::Skipped,
                                Some(RECURSIVE_DENY_REASON.to_string()),
                            ));
                            continue;
                        }
                        ruleset = ruleset
                            .add_rule(path_beneath(fd, read_access)?)
                            .map_err(|e| {
                                WardenError::sandbox_setup(
                                    SandboxStage::Prepare,
                                    format!(
                                        "Landlock: failed to add read tool rule for '{}' path '{path}': {e}",
                                        tool.name
                                    ),
                                )
                            })?;
                        grants.push(fs_grant(
                            path,
                            FsAccess::Read,
                            tool_origin(),
                            ControlState::Planned,
                            grant_reason(path, &resolved),
                        ));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Landlock: skipping tool '{}' read_only path '{path}': {e}",
                            tool.name
                        );
                        grants.push(fs_grant(
                            path,
                            FsAccess::Read,
                            tool_origin(),
                            ControlState::Skipped,
                            Some(format!("cannot open for a Landlock rule: {e}")),
                        ));
                    }
                }
            }

            // Read-write paths from tool
            for path in &fs.read_write_paths {
                if deny_covers_grant(
                    bindings,
                    fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                    path,
                ) {
                    grants.push(fs_grant(
                        path,
                        FsAccess::ReadWrite,
                        tool_origin(),
                        ControlState::Skipped,
                        Some("denied by a deny rule".to_string()),
                    ));
                    continue;
                }
                match open_landlock_path(bindings, path) {
                    Ok((fd, resolved)) => {
                        if deny_intersects_open_recursive_grant(
                            bindings,
                            fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                            path,
                            &fd,
                            &resolved,
                        ) {
                            grants.push(fs_grant(
                                path,
                                FsAccess::ReadWrite,
                                tool_origin(),
                                ControlState::Skipped,
                                Some(RECURSIVE_DENY_REASON.to_string()),
                            ));
                            continue;
                        }
                        ruleset = ruleset
                            .add_rule(path_beneath(fd, read_write_access)?)
                            .map_err(|e| {
                                WardenError::sandbox_setup(
                                    SandboxStage::Prepare,
                                    format!(
                                        "Landlock: failed to add read-write tool rule for '{}' path '{path}': {e}",
                                        tool.name
                                    ),
                                )
                            })?;
                        grants.push(fs_grant(
                            path,
                            FsAccess::ReadWrite,
                            tool_origin(),
                            ControlState::Planned,
                            grant_reason(path, &resolved),
                        ));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Landlock: skipping tool '{}' read_write path '{path}': {e}",
                            tool.name
                        );
                        grants.push(fs_grant(
                            path,
                            FsAccess::ReadWrite,
                            tool_origin(),
                            ControlState::Skipped,
                            Some(format!("cannot open for a Landlock rule: {e}")),
                        ));
                    }
                }
            }

            // Backward compatibility: allowed_paths without explicit mode defaults to read-only
            for path in &fs.allowed_paths {
                if fs.read_only_paths.contains(path)
                    || fs.read_write_paths.contains(path)
                    || deny_covers_grant(
                        bindings,
                        fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                        path,
                    )
                {
                    if !fs.read_only_paths.contains(path) && !fs.read_write_paths.contains(path) {
                        grants.push(fs_grant(
                            path,
                            FsAccess::Read,
                            tool_origin(),
                            ControlState::Skipped,
                            Some("denied by a deny rule".to_string()),
                        ));
                    }
                    continue;
                }
                match open_landlock_path(bindings, path) {
                    Ok((fd, resolved)) => {
                        if deny_intersects_open_recursive_grant(
                            bindings,
                            fs.denied_paths.iter().chain(policy.fs.denied_paths.iter()),
                            path,
                            &fd,
                            &resolved,
                        ) {
                            grants.push(fs_grant(
                                path,
                                FsAccess::Read,
                                tool_origin(),
                                ControlState::Skipped,
                                Some(RECURSIVE_DENY_REASON.to_string()),
                            ));
                            continue;
                        }
                        ruleset = ruleset
                            .add_rule(path_beneath(fd, read_access)?)
                            .map_err(|e| {
                                WardenError::sandbox_setup(
                                    SandboxStage::Prepare,
                                    format!(
                                        "Landlock: failed to add fallback tool rule for '{}' path '{path}': {e}",
                                        tool.name
                                    ),
                                )
                            })?;
                        grants.push(fs_grant(
                            path,
                            FsAccess::Read,
                            tool_origin(),
                            ControlState::Planned,
                            grant_reason(path, &resolved),
                        ));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Landlock: skipping tool '{}' fallback path '{path}': {e}",
                            tool.name
                        );
                        grants.push(fs_grant(
                            path,
                            FsAccess::Read,
                            tool_origin(),
                            ControlState::Skipped,
                            Some(format!("cannot open for a Landlock rule: {e}")),
                        ));
                    }
                }
            }
        }
    }

    Ok(ruleset)
}

/// Apply a created ruleset in a `pre_exec` hook, returning the raw
/// `RestrictionStatus` so the caller can record the kernel-reported
/// enforcement level *before* deciding whether it is acceptable.
///
/// Errors are `io::Error` built from raw errnos (extracted via
/// [`landlock::Errno`]) so no heap allocation happens on the post-fork
/// error path.
pub fn restrict_self_observed(
    ruleset: landlock::RulesetCreated,
) -> Result<RestrictionStatus, std::io::Error> {
    ruleset
        .restrict_self()
        .map_err(|e| std::io::Error::from_raw_os_error(*Errno::from(e)))
}

/// The `allow_degraded` decision, kept separate from the recorded level:
/// anything short of `FullyEnforced` aborts the spawn (EACCES) unless the
/// policy opted in. Runs after the status has been written to the shared
/// apply record, so a refused spawn still reports the real level.
pub fn enforcement_gate(
    status: &RestrictionStatus,
    allow_degraded: bool,
) -> Result<(), std::io::Error> {
    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(()),
        RulesetStatus::NotEnforced | RulesetStatus::PartiallyEnforced => {
            if allow_degraded {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::EACCES))
            }
        }
    }
}

/// Apply the Landlock ruleset to the calling process.
#[allow(dead_code)]
pub fn apply_landlock(policy: &Policy) -> Result<(), WardenError> {
    let ruleset = create_landlock_ruleset(policy)?.ruleset;

    // Lock down the process.  After this call, the constraints are permanent.
    let status = ruleset.restrict_self().map_err(|e| {
        WardenError::sandbox_setup(
            SandboxStage::Apply,
            format!("Landlock: restrict_self failed: {e}"),
        )
    })?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!("Landlock: filesystem and network sandbox applied successfully");
            Ok(())
        }
        RulesetStatus::NotEnforced | RulesetStatus::PartiallyEnforced => {
            if policy.sandbox.allow_degraded {
                tracing::warn!(
                    status = ?status.ruleset,
                    "Landlock not fully enforced; continuing because sandbox.allow_degraded=true"
                );
                Ok(())
            } else {
                Err(WardenError::sandbox_setup(
                    SandboxStage::Apply,
                    format!(
                        "Landlock not fully enforced ({:?}); refuse to launch. \
                         Set sandbox.allow_degraded=true only when a weaker kernel is an accepted risk",
                        status.ruleset
                    ),
                ))
            }
        }
    }
}

/// Strip glob suffixes (`/**`, `/*`, trailing `*`) so Landlock can open a real
/// directory. Policy paths are globs for the Auditor; Landlock needs an fd.
///
/// Returns `None` when the path is empty or still contains wildcards
/// (e.g. `/home/*/.ssh`).
fn landlock_base_path(path: &str) -> Option<&str> {
    // Policy entries are literal path spellings. Trimming here would
    // rename a Unix filename whose first or last character is whitespace,
    // so emptiness is the only input-shape check this resolver may apply.
    let mut p = path;
    if p.is_empty() {
        return None;
    }
    // Only whole-component terminal wildcards reduce to a base
    // directory. A partial-component star (`/a/foo*`) is a literal
    // character under the Auditor's grammar — stripping it would grant
    // `foo` where the policy authorized only the literal `foo*`.
    loop {
        if let Some(rest) = p.strip_suffix("/**") {
            p = rest;
            continue;
        }
        if let Some(rest) = p.strip_suffix("/*") {
            p = rest;
            continue;
        }
        break;
    }
    if p.is_empty() {
        None
    } else if p
        .split('/')
        .any(|component| component == "*" || component == "**")
    {
        // Whole-component wildcard syntax cannot identify one literal
        // base object. Intra-component `*`/`?` are filename characters.
        None
    } else {
        Some(p)
    }
}

/// Deny-wins for additive rulesets: `spelling` is suppressed when any
/// deny names the same normalized pattern or a pattern covering it —
/// a parent deny must silence a descendant allow because no negative
/// rule can carve it back out. Comparison runs on the pattern identity
/// the Auditor applies plus the resolved base the rule builder opens,
/// so a deny of the symlink target suppresses a spelled alias too.
fn deny_covers_grant<'a>(
    bindings: Option<&GrantBindings>,
    mut denies: impl Iterator<Item = &'a String>,
    spelling: &str,
) -> bool {
    denies.any(|d| {
        crate::policy::validator::deny_pattern_covers(d, spelling)
            || resolved_covers(bindings, d, spelling)
    })
}

fn resolved_covers(bindings: Option<&GrantBindings>, deny: &str, allow: &str) -> bool {
    let base = |path: &str| {
        if let Some(bound) = bindings.and_then(|b| b.get(path)) {
            // An interior wildcard names no single subtree. Its deny
            // pattern is checked separately, retaining the suffix.
            landlock_base_path(path).map(|_| bound.resolved.clone())
        } else {
            crate::fsoverlap::resolve_grant_spelling(path)
        }
    };
    let (Some(d), Some(a)) = (base(deny), base(allow)) else {
        return false;
    };
    crate::fsoverlap::path_covers(&d, &a)
}

const RECURSIVE_DENY_REASON: &str = "overlaps an fs.denied_paths entry at or beneath the recursive grant — additive Landlock rules cannot carve out the denied descendant";

enum RecursiveGrantSpelling<'a> {
    Policy(&'a str),
    Literal(&'a str),
}

fn deny_intersects_recursive_grant<'a>(
    bindings: Option<&GrantBindings>,
    mut denies: impl Iterator<Item = &'a String>,
    grant_spellings: &[RecursiveGrantSpelling<'_>],
) -> bool {
    denies.any(|deny| {
        deny_spellings(bindings, deny).iter().any(|deny| {
            grant_spellings.iter().any(|grant| match grant {
                RecursiveGrantSpelling::Policy(grant) => {
                    crate::policy::validator::deny_pattern_intersects_recursive_grant(deny, grant)
                }
                RecursiveGrantSpelling::Literal(grant) => {
                    crate::policy::validator::deny_pattern_intersects_literal_recursive_grant(
                        deny, grant,
                    )
                }
            })
        })
    })
}

fn deny_spellings(bindings: Option<&GrantBindings>, deny: &str) -> Vec<String> {
    let mut spellings = vec![deny.to_owned()];
    let resolved = match bindings.and_then(|b| b.get(deny)) {
        Some(bound) => Some(bound.resolved_pattern()),
        None => resolve_deny_pattern_spelling(deny),
    };
    if let Some(resolved) = resolved
        && resolved != deny
    {
        spellings.push(resolved);
    }
    spellings
}

fn deny_covers_open_file_grant<'a>(
    bindings: Option<&GrantBindings>,
    mut denies: impl Iterator<Item = &'a String>,
    resolved: &str,
) -> bool {
    denies.any(|deny| {
        crate::policy::validator::deny_pattern_covers(deny, resolved)
            || resolved_deny_covers_open_file_grant(bindings, deny, resolved)
    })
}

fn resolved_deny_covers_open_file_grant(
    bindings: Option<&GrantBindings>,
    deny: &str,
    resolved: &str,
) -> bool {
    if let Some(bound) = bindings.and_then(|b| b.get(deny)) {
        return crate::policy::validator::deny_pattern_with_literal_prefix_covers(
            &bound.resolved.to_string_lossy(),
            bound.suffix.as_deref(),
            resolved,
        );
    }
    let Some(parts) = crate::fsoverlap::resolve_deny_pattern_parts(deny) else {
        return false;
    };
    let literal_prefix = parts.literal_prefix.to_string_lossy();
    crate::policy::validator::deny_pattern_with_literal_prefix_covers(
        literal_prefix.as_ref(),
        parts.wildcard_suffix.as_deref(),
        resolved,
    )
}

/// Resolve the literal prefix of a deny pattern while preserving its
/// wildcard suffix. `/work/link/*/private` therefore still intersects a
/// recursive grant on `/work/data` when `link` resolves to `data`.
fn resolve_deny_pattern_spelling(deny: &str) -> Option<String> {
    crate::fsoverlap::resolve_deny_pattern_spelling(deny)
        .map(|path| path.to_string_lossy().into_owned())
}

/// Whether the object opened for a rule overlaps any deny. Directory grants
/// use subtree intersection on both the operator's glob-reduced spelling and
/// the resolved object path; a non-directory grant is suppressed when a deny
/// covers the resolved object itself.
fn deny_intersects_open_recursive_grant<'a>(
    bindings: Option<&GrantBindings>,
    denies: impl Iterator<Item = &'a String>,
    spelling: &str,
    fd: &impl AsFd,
    resolved: &std::path::Path,
) -> bool {
    let resolved = resolved.to_string_lossy();
    if fd_is_non_dir(fd) {
        return deny_covers_open_file_grant(bindings, denies, resolved.as_ref());
    }
    let lexical = landlock_base_path(spelling).unwrap_or(spelling);
    deny_intersects_recursive_grant(
        bindings,
        denies,
        &[
            RecursiveGrantSpelling::Policy(lexical),
            RecursiveGrantSpelling::Literal(resolved.as_ref()),
        ],
    )
}

/// Borrow the approved O_PATH handle for the rule itself. Runtime grants
/// outside the approval set still own a freshly opened PathFd.
enum GrantFd<'a> {
    Approved(&'a std::fs::File),
    Opened(PathFd),
}

impl AsFd for GrantFd<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Approved(file) => file.as_fd(),
            Self::Opened(fd) => fd.as_fd(),
        }
    }
}

fn open_landlock_path<'a>(
    bindings: Option<&'a GrantBindings>,
    path: &str,
) -> Result<(GrantFd<'a>, PathBuf), String> {
    if landlock_base_path(path).is_none() {
        return Err(format!("cannot map glob path to a directory: {path}"));
    }
    if let Some(bound) = bindings.and_then(|b| b.get(path)) {
        // A missing target pins its closest existing ancestor for change
        // detection only. Granting that fd would expose its entire tree.
        if bound.identity.is_none() {
            return Err(format!("grant base did not exist at approval: {path}"));
        }
        return Ok((GrantFd::Approved(&bound.pin), bound.resolved.clone()));
    }
    let resolved = crate::fsoverlap::resolve_grant_spelling(path)
        .ok_or_else(|| format!("cannot resolve grant base for '{path}'"))?;
    PathFd::new(&resolved)
        .map(|fd| (GrantFd::Opened(fd), resolved))
        .map_err(|e| format!("{e}"))
}

/// Pin the literal scanned path and check its type before adding a rule.
/// A scanned file replaced by a directory must never receive READ_FILE.
fn open_discovery_object(
    path: &std::path::Path,
    directory: bool,
    expected_identity: Option<crate::fspriv::FileIdentity>,
) -> Result<std::fs::File, WardenError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let changed = |detail: String| WardenError::ScannedPathChanged {
        path: path.to_path_buf(),
        detail,
    };
    let error = |e: std::io::Error| {
        if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
            || e.raw_os_error() == Some(libc::ELOOP)
        {
            return changed(e.to_string());
        }
        WardenError::sandbox_setup(
            SandboxStage::Prepare,
            format!("Landlock: open scanned path '{}': {e}", path.display()),
        )
    };
    let fd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
        .map_err(error)?;
    let meta = fd.metadata().map_err(error)?;
    let kind = meta.file_type();
    let identity = crate::fspriv::FileIdentity {
        device: meta.dev(),
        index: meta.ino(),
    };
    if kind.is_symlink()
        || kind.is_dir() != directory
        || crate::fspriv::real_path_of(&fd).map_err(error)? != path
        || expected_identity.is_some_and(|expected| identity != expected)
    {
        return Err(changed("it is another object now".to_string()));
    }
    Ok(fd)
}

/// Grant-record reason: the glob-base reduction plus the resolved
/// object identity when the spelling names it through a link or a
/// not-yet-existing ancestor.
fn grant_reason(path: &str, resolved: &std::path::Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(r) = glob_base_reason(path) {
        parts.push(r);
    }
    let resolved_s = resolved.to_string_lossy();
    if resolved_s != landlock_base_path(path).unwrap_or(path) {
        parts.push(format!("bound to resolved object '{resolved_s}'"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// Open the exact object a pathname-AF_UNIX opt-in names. `ResolveUnix`
/// is file-compatible, and the kernel's unix-connect check walks upward
/// from the resolved leaf, so the rule can pin the socket inode itself
/// rather than inheriting every socket beneath its parent directory.
fn open_unix_grant_object(path: &str) -> Result<(PathFd, PathBuf), String> {
    let resolved = crate::fsoverlap::resolve_grant_spelling(path)
        .ok_or_else(|| format!("cannot resolve '{path}'"))?;
    let fd = PathFd::new(&resolved).map_err(|e| e.to_string())?;
    if !fd_is_socket(&fd) {
        return Err(format!(
            "resolved object '{}' is not a unix socket",
            resolved.display()
        ));
    }
    Ok((fd, resolved))
}

/// Build a `PathBeneath` rule, first dropping rights that are meaningless on
/// non-directory targets (`ReadDir`, `Make*`, `Remove*`, `Refer`).
///
/// The landlock crate masks those off itself before issuing the rule (the
/// kernel would reject them with EINVAL), but records the rule as only
/// partially applied, which marks the whole ruleset `PartiallyEnforced` —
/// refused by the `enforcement_gate` unless `allow_degraded` is set.
/// Masking up front keeps the ruleset `FullyEnforced`; the effective
/// kernel rights are identical either way. `ABI::V9` is only the newest
/// file-right mask this crate can express — it does not add a right the
/// caller did not request — and it is needed because `ResolveUnix` is
/// file-compatible. On stat failure the full set is kept — matching the
/// crate's own `path_beneath_rules` behaviour.
///
/// Every rule-building descriptor is also classified with `fstatfs`. A
/// path-beneath rule for a filesystem Landlock cannot mediate is dead
/// policy: it would still install and report enforcement while every
/// later lookup missed the pinned inode identity. Refusing here keeps
/// that failure pre-spawn for dynamic discovery grants as well as
/// declared policy paths.
fn path_beneath<F: AsFd>(fd: F, access: BitFlags<AccessFs>) -> Result<PathBeneath<F>, WardenError> {
    match unmediatable_grant_fd(&fd) {
        Ok(None) => {}
        Ok(Some(fs_name)) => {
            use std::os::fd::AsRawFd;

            let object = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd()))
                .map(|path| format!(" '{}'", path.display()))
                .unwrap_or_default();
            return Err(WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!(
                    "Landlock: grant object{object} is on a filesystem Landlock cannot \
                     mediate ({fs_name}) — the kernel cannot match path-beneath rules \
                     there; place the workload on a local filesystem"
                ),
            ));
        }
        Err(e) => {
            return Err(WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("Landlock: cannot inspect a grant object's filesystem: {e}"),
            ));
        }
    }
    let access = path_beneath_access(&fd, access);
    Ok(PathBeneath::new(fd, access))
}

fn path_beneath_access(fd: &impl AsFd, access: BitFlags<AccessFs>) -> BitFlags<AccessFs> {
    if fd_is_non_dir(fd) {
        access & AccessFs::from_file(ABI::V9)
    } else {
        access
    }
}

/// `fstat` file-type bits for an opened object.
fn fd_file_type(fd: &impl AsFd) -> Option<libc::mode_t> {
    use std::os::fd::AsRawFd;
    // SAFETY: libc::stat is a C integer aggregate for which the all-zero
    // bit pattern is valid.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: the fd borrow is alive for the call and `stat` is a valid,
    // sized output buffer; fstat only writes through that pointer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let stat_ok = unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut stat) } == 0;
    stat_ok.then_some(stat.st_mode & libc::S_IFMT)
}

/// `fstat` check matching the landlock crate's `is_file`: every
/// non-directory inode (regular file, device node, socket, fifo) may carry
/// only the `ACCESS_FILE` subset of rights.
fn fd_is_non_dir(fd: &impl AsFd) -> bool {
    fd_file_type(fd).is_some_and(|kind| kind != libc::S_IFDIR)
}

/// Whether an opened object is a unix-domain socket inode.
fn fd_is_socket(fd: &impl AsFd) -> bool {
    fd_file_type(fd).is_some_and(|kind| kind == libc::S_IFSOCK)
}

#[cfg(test)]
mod tests;
