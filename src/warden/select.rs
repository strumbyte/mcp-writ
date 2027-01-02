//! PR-16 — Linux egress-mechanism selection.
//!
//! The selection table (`docs/improvement-pr-guide-2026-10.ja.md`
//! `#linux-egress-selection`):
//!
//! | request / facts | outcome |
//! |---|---|
//! | `auto`, namespaced capable + satisfies the policy | `namespaced` |
//! | `auto`, namespaced unavailable, native satisfies | `native` |
//! | `auto`, neither satisfies | **refuse** |
//! | `namespaced`, unavailable or unsatisfiable | **refuse** — never falls back |
//! | `native`, unsatisfiable policy | **refuse** |
//!
//! PR-05 adds the workload itself to "unavailable": the resolved
//! executable, the first payload argument, and the pinned entrypoint
//! must still resolve inside init's mount namespace. Init covers
//! `/run`, and `/tmp` when the resolv.conf redirect needs a
//! bind-mount source, with a private tmpfs — a workload path rooted
//! under either is invisible to the exec init performs, so the
//! namespaced route is unavailable *for this workload*. `auto`
//! falls back to native when native satisfies the policy; an
//! explicit `namespaced` refuses with the masked object named — the
//! `missing` list records a `workload_masked:<root>` token either
//! way.
//!
//! "Satisfies" means every declared requirement lands on an
//! enforcement point that actually applies — never a silently wider
//! or narrower mapping:
//!
//! - **native** can express only a deny-all posture whose TCP allows
//!   are bare-port rules (`allow host="*" proto="tcp" port=N` —
//!   Landlock `ConnectTcp` binds a port, never a destination). A
//!   destination-scoped allow is kernel-denied with no rule matching,
//!   a UDP-covered allow is dead policy (datagram socket creation is
//!   denied outright under deny-all), an open posture or a
//!   destination deny cannot be subtracted, and inbound listen is
//!   never granted.
//! - **namespaced** covers TCP+UDP destination IP+port and name rules
//!   via the TUN proxy + embedded DNS gate, in both IP families
//!   (PR-26a: v6 flows are DNAT'd and relayed exactly like v4, so an
//!   explicit v6 destination is satisfiable whenever the host can
//!   route it — a v6 rule the host cannot reach is dead policy and
//!   still refused). Name *allow* rules need a resolver the gate can
//!   forward to, and inbound listen has no path.
//!
//! `decide` is pure — the host facts (probe, upstream, kernel ABI,
//! both sandbox-bit builds, host v6 reachability) are gathered once in
//! [`select_linux_mechanism`] and passed in, so every row of the
//! selection table is unit-testable without namespaces.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

use crate::execution::{
    LinuxMechanismRequest, LinuxNativeMechanism, MechanismSelection, NamespacedProbeEvidence,
};
use crate::policy::{EgressDest, EgressProto, EgressRule, OutboundPolicy, Policy};

use super::landlock_impl::unmediatable_grant_fs;
use super::namespaced::{self, ProbeReport};

/// Host facts a selection decision reads — gathered once per
/// selection run and injected into [`decide`].
struct SelectionInput<'a> {
    policy: &'a Policy,
    /// The `namespaced-probe` result — `Err` when the helper could not
    /// run at all (spawn/parse failure), distinct from a ran probe
    /// that found missing stages. `None` when the probe never ran
    /// (an explicit `native` request skips it — the route it measures
    /// cannot be selected anyway).
    probe: Option<&'a Result<ProbeReport, String>>,
    /// The DNS upstream the embedded gate would forward to:
    /// `--dns-upstream`, else the first *dialable* nameserver (either
    /// family) in `/etc/resolv.conf`, else `None`.
    dns_upstream: Option<SocketAddr>,
    /// Kernel Landlock ABI — 0 when the kernel has no Landlock
    /// support. Measured through the same channel the apply record
    /// reports (`landlock_create_ruleset` version query).
    landlock_abi: u8,
    /// `prepare_linux_child_sandbox` build error, when the native
    /// rule build itself fails.
    native_build_err: Option<String>,
    /// `prepare_linux_child_sandbox_namespaced` build error.
    namespaced_build_err: Option<String>,
    /// Route-existence probe for one v6 destination (a UDP `connect`
    /// performs the kernel route lookup without sending a datagram).
    /// `false` → this destination is unreachable for this host, so an
    /// allow naming it is dead policy.
    host_v6_reach: fn(Ipv6Addr) -> bool,
    /// Route-overlap probe for a v6 *range*: `true` when some host v6
    /// route reaches into `(net, prefix)` — a host that routes only
    /// part of the range still satisfies an allow naming it, since
    /// the destinations it can reach are not dead. `false` → every
    /// destination inside fails at dial, so the allow is dead policy.
    host_v6_range: fn(Ipv6Addr, u8) -> bool,
    /// Whether the host carries any usable v6 at all — consulted by
    /// wildcard v6 rules (`::/0`) whose network address is itself
    /// undialable.
    host_v6_any: bool,
    /// Workload paths the masked screen flagged (PR-05): each entry
    /// names what was screened and the `/run`|`/tmp` root init hides
    /// it under. Empty when every workload path resolves outside the
    /// masked trees — only then can the namespaced route exec this
    /// workload at all.
    workload_masked: Vec<MaskedWorkloadPath>,
}

/// The tree init masks that a workload path resolves under — the
/// `workload_masked:<root>` token suffix plus the cause text a
/// refusal names.
pub(crate) struct MaskedRoot {
    /// `"/run"` | `"/tmp"` — the `missing` token's suffix.
    pub root: &'static str,
    /// Why init masks that tree — the refusal's cause text.
    pub why: &'static str,
}

/// A workload path the masked screen flagged — the evidence one
/// `workload_masked:<root>` `missing` token records.
pub(crate) struct MaskedWorkloadPath {
    /// Which workload component — the diagnostic's subject
    /// (`"resolved executable"`, `"payload argument"`, `"pinned
    /// entrypoint"`).
    pub what: &'static str,
    /// The path as the workload resolves it.
    pub path: std::path::PathBuf,
    /// The masked-root verdict — token suffix plus cause text.
    pub masked: MaskedRoot,
}

/// The workload paths the namespaced route must still resolve inside
/// its mount namespace (PR-05): init covers `/run`, and `/tmp` when
/// the resolv.conf redirect needs a bind-mount source, with a private
/// tmpfs — a workload object rooted under either is invisible to the
/// launch the route would spawn, surfacing today as init's
/// `ERR exec errno=2`.
///
/// Gathered by the caller from the same resolution the launch uses
/// ([`workload_visibility`]). `Default` describes an unknown workload
/// — a `run` whose `argv[0]` fails to resolve, or a `plan` whose
/// `command.resolve` check already failed: the masked screen stays
/// silent for it and the launch's own resolve step reports that
/// error.
#[derive(Clone, Debug, Default)]
pub struct WorkloadVisibility {
    /// The resolved executable image — `resolve_launch`'s `exe`
    /// (canonicalized; the shebang-expanded interpreter on a pinned
    /// `#!` launch). `None` also when the exe execs through an fd
    /// pin — see `exe_fd_exec` below.
    pub resolved_exe: Option<std::path::PathBuf>,
    /// The exe execs through a descriptor spelling
    /// (`/proc/self/fd/N`) a hash pin handed init — the resolved path
    /// is never what the workload opens, so its masking is
    /// irrelevant. When set, `targets()` skips `resolved_exe`: an fd
    /// spelling canonicalizes to the memfd pseudo-path — outside
    /// every masked root — and screening the path would refuse a
    /// launch that genuinely works.
    pub exe_fd_exec: bool,
    /// The first payload argument as the workload resolves it —
    /// `None` when argv carries no path payload (`-m` module and
    /// inline-eval payloads are not filesystem objects).
    pub payload_arg: Option<std::path::PathBuf>,
    /// The pinned entrypoint's real path — `Some` once the launch's
    /// pin plan names a payload-bound `entrypoint-hash` target. On
    /// the front-door routes it coincides with `payload_arg` (the
    /// pin's `PinnedEntry.path` is the same normalized spelling), so
    /// the field exists for callers that already materialized the
    /// pin — `namespaced-run`.
    pub pinned_entrypoint: Option<std::path::PathBuf>,
}

impl WorkloadVisibility {
    /// `(role, path)` candidates the masked screen judges, in exec
    /// order: the image first, then the payload the launched process
    /// opens, then the pinned entrypoint handoff.
    fn targets(&self) -> impl Iterator<Item = (&'static str, &Path)> {
        [
            (
                "resolved executable",
                self.resolved_exe.as_deref().filter(|_| !self.exe_fd_exec),
            ),
            ("payload argument", self.payload_arg.as_deref()),
            ("pinned entrypoint", self.pinned_entrypoint.as_deref()),
        ]
        .into_iter()
        .filter_map(|(role, p)| p.map(|p| (role, p)))
    }

    /// Every candidate a masked root hides — the input `decide`
    /// reads.
    ///
    /// Only a path that exists on the host is a hidden object: the
    /// masked tree's private tmpfs is writable inside the namespace,
    /// so a spelling for a file the workload *creates* there (a
    /// socket to bind, a scratch file) resolves fine and must not be
    /// flagged — screening it would refuse launches that work.
    fn masked(&self) -> Vec<MaskedWorkloadPath> {
        self.targets()
            .filter(|(_, path)| path.exists())
            .filter_map(|(what, path)| {
                masked_namespace_root(path).map(|masked| MaskedWorkloadPath {
                    what,
                    path: path.to_path_buf(),
                    masked,
                })
            })
            .collect()
    }

    /// The first masked candidate — the object a refusal names.
    /// `namespaced-run` runs this screen directly, having no
    /// selection record to consult.
    pub(crate) fn first_masked(&self) -> Option<MaskedWorkloadPath> {
        self.masked().into_iter().next()
    }
}

/// Build the masked-screen input for one launch spelling (PR-05).
/// `eff_argv` is the post-shebang-expansion argv and `resolved_exe`
/// its canonicalized image — `resolve_launch`'s pair; a launch that
/// never resolves carries `WorkloadVisibility::default()` instead.
/// `pinned_entrypoint` is the entrypoint pin's real-path target when
/// the caller already holds the pin (`namespaced-run`); the front
/// door passes `None` because a payload-bound pin's path is the same
/// normalized spelling `payload_arg` covers, and an exe-bound pin
/// execs through `/proc/self/fd/N` — not a filesystem path the
/// screen judges.
///
/// The first payload argument joins the screen whether or not a pin
/// binds it — an unpinned workload resolving under a masked tree
/// ENOENTs inside the namespace exactly like a pinned one. `-m`
/// module and inline-eval payloads carry no filesystem object and
/// are left out. For an executable with no modeled option grammar
/// the payload position is heuristic — the generic scan's first
/// non-flag token may be a subcommand word rather than a path; the
/// host-existence plus masked-root conjunction keeps such
/// coincidences rare, and the flag direction stays conservative (a
/// workload that does open the arg as a path would ENOENT inside
/// the namespace). The arg is normalized the same way the pin
/// normalizes `PinnedEntry.path`: a relative spelling joins the
/// launcher's cwd (the child's inherited one) and `.` components
/// collapse. A relative arg under a masked cwd still flags — the cwd
/// dentry survives the cover, but the workload's own absolute
/// re-resolution of the same file (realpath, sibling imports,
/// `__file__` canonicalization) would hit the covered tree.
/// `exe_fd_exec` marks the resolved exe as exec'ing through a held
/// descriptor spelling instead of its path — see [`exe_pin_fd_exec`]
/// for how callers derive it.
pub(crate) fn workload_visibility(
    eff_argv: &[String],
    resolved_exe: &Path,
    pinned_entrypoint: Option<std::path::PathBuf>,
    exe_fd_exec: bool,
) -> WorkloadVisibility {
    let payload_arg =
        if crate::workload::argv_contains_inline_eval_with_exe(eff_argv, Some(resolved_exe))
            || crate::workload::payload_is_module_with_exe(eff_argv, Some(resolved_exe))
        {
            None
        } else {
            crate::workload::first_payload_arg_with_exe(eff_argv, Some(resolved_exe)).map(|arg| {
                let path = Path::new(arg);
                let joined = match std::env::current_dir() {
                    Ok(cwd) if path.is_relative() => cwd.join(path),
                    _ => path.to_path_buf(),
                };
                crate::verifier::hash::simplify_verbatim(
                    joined.components().collect::<std::path::PathBuf>(),
                )
            })
        };
    WorkloadVisibility {
        resolved_exe: Some(resolved_exe.to_path_buf()),
        exe_fd_exec,
        payload_arg,
        pinned_entrypoint,
    }
}

/// `true` when the launch will exec `resolved_exe` through a held
/// descriptor spelling rather than its path — on Linux the pin's
/// sealed memfd read via `/proc/self/fd/N`, which init's mount
/// namespace resolves regardless of masked trees. That is exactly
/// `bind_launched_workload`'s outcome gate restated: binding succeeds
/// only when a binary/entrypoint entry names the launched exe, so a
/// matching entry means the exe is either fd-exec'd or the launch
/// refused at verification — in both cases its *path* masking is not
/// this screen's evidence. Callers that already materialized the
/// fd-exec plan (`namespaced-run`) pass `plan.is_some()` instead —
/// the plan exists iff the exe pinned.
pub(crate) fn exe_pin_fd_exec(
    hash_entries: &[crate::policy::HashEntry],
    resolved_exe: &Path,
) -> bool {
    hash_entries.iter().any(|e| {
        matches!(
            e.hash_type,
            crate::policy::HashType::Binary | crate::policy::HashType::Entrypoint
        ) && crate::workload::same_file(Path::new(&e.target), resolved_exe)
    })
}

/// The selection outcome `run`/`plan` share. `selected == None` is a
/// refusal: `reason` + `violations` + `missing` state why, and the
/// caller refuses the launch rather than dispatch another mechanism.
pub struct LinuxSelection {
    pub requested: LinuxMechanismRequest,
    /// `None` = refused — no mechanism binds this launch.
    pub selected: Option<LinuxNativeMechanism>,
    /// One-line rationale (the pick's basis, or the refusal cause).
    pub reason: String,
    /// `linux-namespaced` `requires` ids unmet on this host — probe
    /// stage ids, plus `workload_masked:<root>` tokens for each
    /// masked tree a workload path resolves under (PR-05: a
    /// workload-level unavailability, deduped by root).
    pub missing: Vec<String>,
    /// Requirements a candidate mechanism could not satisfy — the
    /// strings themselves name the mechanism they belong to.
    pub violations: Vec<String>,
    /// Probe evidence — `Some` whenever the probe ran, regardless of
    /// outcome.
    pub probe: Option<ProbeReport>,
    /// Probe spawn/parse failure — distinct from "probe ran and found
    /// missing stages".
    pub probe_err: Option<String>,
    /// The upstream the embedded DNS gate would forward to on the
    /// namespaced route.
    pub dns_upstream: Option<SocketAddr>,
}

impl LinuxSelection {
    /// The plan/report `mechanism` member.
    pub fn to_record(&self) -> MechanismSelection {
        MechanismSelection {
            requested: self.requested.name(),
            selected: self.selected.map(LinuxNativeMechanism::capability_id),
            reason: Some(self.reason.clone()),
            missing: self.missing.clone(),
            violations: self.violations.clone(),
            // The upstream is namespaced-route evidence — a record for
            // the native route (selected, or a native-only request)
            // must not carry a configuration that route never consults.
            dns_upstream: self
                .dns_upstream
                .filter(|_| {
                    self.requested != LinuxMechanismRequest::Native
                        && self.selected != Some(LinuxNativeMechanism::Native)
                })
                .map(|u| u.to_string()),
            probe: self.probe.as_ref().map(|p| NamespacedProbeEvidence {
                userns: p.userns,
                netns: p.netns,
                mountns: p.mountns,
                pidns: p.pidns,
                pidfd_open: p.pidfd_open,
                id_map: p.id_map,
                proc_mount: p.proc_mount,
                tun: p.tun,
                loopback_up: p.loopback_up,
                route: p.route,
                ipv6_stack: p.ipv6_stack,
                ipv6: p.ipv6,
                failed_stage: p.failed_stage.clone(),
                detail: p.detail.clone(),
            }),
            connect_proxy: None,
            destinations: None,
            // The `namespaced` session member exists on the namespaced
            // route only — pre-allocated so the report's finalize step
            // can fill `stats`/`sandbox_applied` in place.
            namespaced: (self.selected == Some(LinuxNativeMechanism::Namespaced))
                .then(crate::execution::NamespacedSession::default),
        }
    }

    /// The mechanism id the launch target records (`Some` iff a
    /// mechanism is bound).
    pub fn target_mechanism(&self) -> Option<LinuxNativeMechanism> {
        self.selected
    }
}

/// Gather the host facts and run the selection — the one entry point
/// `run` (launch) and `plan` share so the pre-launch diagnosis and the
/// actual setup check can never diverge. `workload` carries the
/// launch's resolved paths for the masked-tree screen (PR-05);
/// `WorkloadVisibility::default()` describes an unresolved workload
/// the screen stays silent on.
pub fn select_linux_mechanism(
    request: LinuxMechanismRequest,
    policy: &Policy,
    upstream_flag: Option<SocketAddr>,
    workload: WorkloadVisibility,
) -> LinuxSelection {
    // An explicit `native` request never dispatches the namespaced
    // route — skip the namespaced probe (a re-exec plus a full
    // namespace exercise) rather than pay for evidence no outcome
    // reads. `auto`/`namespaced` still probe: the evidence decides
    // the route and lands in the report either way.
    let probe = match request {
        LinuxMechanismRequest::Native => None,
        _ => Some(namespaced::run_probe()),
    };
    let dns_upstream = upstream_flag.or_else(resolv_conf_upstream);
    let landlock_abi = crate::warden::landlock_impl::kernel_abi();
    // Both candidates' rule builds run now: a build failure is a
    // refusal reason, and building twice (here and at spawn) keeps the
    // judgment identical to what the launch would apply. The file rules
    // of a version 4 worker are the same on both routes and can be many,
    // so they are checked once, without adding them all.
    let mut without_files = None;
    let mut files_err = None;
    if policy.uses_isolation() {
        files_err = crate::warden::landlock_impl::check_file_rules(policy)
            .err()
            .map(|e| e.to_string());
        without_files = Some(Policy {
            fs: Default::default(),
            grant_bindings: None,
            ..policy.clone()
        });
    }
    let built = without_files.as_ref().unwrap_or(policy);
    let native_build_err = super::linux_spawn::prepare_linux_child_sandbox(built)
        .err()
        .map(|e| e.to_string())
        .or_else(|| files_err.clone());
    let namespaced_build_err = super::linux_spawn::prepare_linux_child_sandbox_namespaced(built)
        .err()
        .map(|e| e.to_string())
        .or(files_err);
    // PR-05: the resolved exe, payload argument, and pinned
    // entrypoint must still resolve inside init's mount namespace —
    // a path rooted under a tree init masks makes the route
    // unavailable for this workload specifically.
    let workload_masked = workload.masked();
    decide(
        request,
        &SelectionInput {
            policy,
            probe: probe.as_ref(),
            dns_upstream,
            landlock_abi,
            native_build_err,
            namespaced_build_err,
            host_v6_reach: v6_dest_reachable,
            host_v6_range: v6_range_reachable,
            host_v6_any: host_has_v6(),
            workload_masked,
        },
    )
}

fn decide(request: LinuxMechanismRequest, input: &SelectionInput<'_>) -> LinuxSelection {
    // The report record carries the ran probe's evidence — cloned so
    // `input`'s borrow never conflicts with the move into the result.
    // `None` probe = the probe never ran (explicit native request) —
    // no missing evidence and no error is fabricated for it.
    let probe = input.probe.and_then(|r| r.clone().ok());
    let (probe_missing, probe_err) = match &input.probe {
        Some(Ok(p)) => (p.missing().iter().map(|s| s.to_string()).collect(), None),
        Some(Err(e)) => (Vec::new(), Some(e.clone())),
        None => (Vec::new(), None),
    };
    // PR-05: each masked workload path lands as `workload_masked:<root>`
    // in `missing` — the same "unmet requirement" surface the probe
    // stage ids use — so the plan/report mechanism member names the
    // launch-level blocker alongside them (deduped: an exe and a
    // payload under `/tmp` are one blocked tree, not two). The
    // workload tokens join the *record* only: refusal prose that
    // attributes findings to the probe reads `probe_missing` so it
    // never names evidence the probe did not produce.
    let mut missing = probe_missing.clone();
    for m in &input.workload_masked {
        let token = format!("workload_masked:{}", m.masked.root);
        if !missing.iter().any(|t| t == &token) {
            missing.push(token);
        }
    }
    let probe_capable = matches!(&input.probe, Some(Ok(p)) if p.capable());

    let namespaced_violations = namespaced_policy_violations(input);
    let native_violations = native_policy_violations(input);
    let ns_available =
        probe_capable && namespaced_violations.is_empty() && input.workload_masked.is_empty();
    let native_available = native_violations.is_empty();

    let (selected, reason, violations) = match request {
        LinuxMechanismRequest::Namespaced => {
            if !probe_capable {
                (
                    None,
                    format!(
                        "namespaced: launch refused — {}",
                        probe_unavailable_reason(input.probe, &probe_missing)
                    ),
                    // Policy violations are real evidence even when the
                    // probe failed first — a refusal that hides them
                    // would misdiagnose "fix the host" over "fix both".
                    namespaced_violations,
                )
            } else if let Some(m) = input.workload_masked.first() {
                // The workload itself cannot resolve inside the
                // namespace — refuse with the masked object named
                // rather than let init surface it as
                // `ERR exec errno=2`. An explicit `namespaced` never
                // falls back to native.
                (
                    None,
                    format!(
                        "namespaced: launch refused — {} '{}' resolves under a \
                         masked tree — {}; the workload could never resolve it \
                         inside the namespace, and the route never falls back \
                         to native",
                        m.what,
                        m.path.display(),
                        m.masked.why
                    ),
                    namespaced_violations,
                )
            } else if !namespaced_violations.is_empty() {
                (
                    None,
                    "namespaced: launch refused — the policy exceeds what the \
                     namespaced route can satisfy; it never falls back to native"
                        .to_string(),
                    namespaced_violations,
                )
            } else {
                (
                    Some(LinuxNativeMechanism::Namespaced),
                    "namespaced: host probe passed and the route satisfies every \
                     policy requirement"
                        .to_string(),
                    Vec::new(),
                )
            }
        }
        LinuxMechanismRequest::Native => {
            if !native_violations.is_empty() {
                (
                    None,
                    "native: launch refused — the policy exceeds what the native \
                     Landlock+seccomp route can satisfy"
                        .to_string(),
                    native_violations,
                )
            } else {
                (
                    Some(LinuxNativeMechanism::Native),
                    "native: the route satisfies every policy requirement".to_string(),
                    Vec::new(),
                )
            }
        }
        LinuxMechanismRequest::Auto => {
            if ns_available {
                (
                    Some(LinuxNativeMechanism::Namespaced),
                    "auto: namespaced selected — host probe passed and the route \
                     satisfies every policy requirement"
                        .to_string(),
                    Vec::new(),
                )
            } else if native_available {
                (
                    Some(LinuxNativeMechanism::Native),
                    format!(
                        "auto: native selected — {} and native satisfies the policy",
                        ns_unavailable_reason(
                            input.probe,
                            &namespaced_violations,
                            &missing,
                            &input.workload_masked
                        )
                    ),
                    Vec::new(),
                )
            } else {
                // The reason names the actual policy violations too —
                // an empty slice would collapse it to the "requirement
                // inexpressible" placeholder and hide why namespaced
                // was out.
                let mut violations = namespaced_violations;
                let reason = format!(
                    "auto: launch refused — {} and native cannot satisfy the \
                     policy either; there is no weaker mechanism to fall back to",
                    ns_unavailable_reason(
                        input.probe,
                        &violations,
                        &missing,
                        &input.workload_masked
                    )
                );
                // Both route scans extend the same shared dead-grant
                // findings (the unmediatable-fs scan is route-independent),
                // so a grant that kills both routes would report twice —
                // keep the first spelling only.
                for violation in native_violations {
                    if !violations.contains(&violation) {
                        violations.push(violation);
                    }
                }
                // A cause both builds share — a grant on a filesystem
                // Landlock cannot mediate is the common one — fails both
                // builds to the identical error. Exact-string dedup cannot
                // see it through the differing route prefixes, so the twin
                // lines would repeat one long body verbatim. Collapse them
                // into a single both-routes line; errors that differ are
                // unrelated evidence and stay as they are.
                if let (Some(ns_err), Some(native_err)) =
                    (&input.namespaced_build_err, &input.native_build_err)
                    && ns_err == native_err
                    && let Some(pos) = violations
                        .iter()
                        .position(|s| *s == namespaced_build_err_line(ns_err))
                {
                    violations[pos] =
                        format!("namespaced and native sandbox rule builds failed: {ns_err}");
                    let native_line = native_build_err_line(native_err);
                    violations.retain(|s| *s != native_line);
                }
                (None, reason, violations)
            }
        }
    };
    LinuxSelection {
        requested: request,
        selected,
        reason,
        missing,
        violations,
        probe,
        probe_err,
        dns_upstream: input.dns_upstream,
    }
}

/// Why the namespaced route is out for `auto`: the probe's missing
/// ids when it is incapable, else a workload path under init's
/// masked trees (the launch-level blocker — the workload could not
/// exec at all), else the policy's first violation.
fn ns_unavailable_reason(
    probe: Option<&Result<ProbeReport, String>>,
    violations: &[String],
    missing: &[String],
    workload_masked: &[MaskedWorkloadPath],
) -> String {
    match probe {
        Some(Err(e)) => format!("namespaced is unavailable (probe failed: {e})"),
        Some(Ok(p)) if !p.capable() => {
            format!(
                "namespaced is unavailable (missing: {})",
                missing.join(", ")
            )
        }
        Some(Ok(_)) => {
            if let Some(m) = workload_masked.first() {
                format!(
                    "namespaced is unavailable for this workload — {} '{}' \
                     resolves under a masked tree (workload_masked:{})",
                    m.what,
                    m.path.display(),
                    m.masked.root
                )
            } else {
                format!(
                    "namespaced cannot satisfy the policy ({})",
                    violations
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "requirement inexpressible".to_string())
                )
            }
        }
        // `auto` always probes — kept only so the signature stays
        // honest if a future request mode skips it.
        None => "namespaced is unavailable (capability probe not run)".to_string(),
    }
}

/// Why the namespaced route is out for an explicit `namespaced`
/// request: `probe_missing` is the probe's *own* missing-stage ids —
/// `workload_masked` tokens stay off this message so a probe
/// attribution never names evidence the probe did not produce.
fn probe_unavailable_reason(
    probe: Option<&Result<ProbeReport, String>>,
    probe_missing: &[String],
) -> String {
    match probe {
        Some(Err(e)) => format!("the capability probe could not run: {e}"),
        Some(Ok(p)) if !p.capable() => format!(
            "the capability probe found missing stages: {}",
            probe_missing.join(", ")
        ),
        // An explicit `namespaced` request always probes — these arms
        // exist so the helper stays total if that ever changes.
        Some(Ok(_)) => "unreachable: a capable probe cannot refuse".to_string(),
        None => "the capability probe did not run".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Policy ↔ mechanism expressibility checks
// ---------------------------------------------------------------------------

fn is_v6_cidr(c: &str) -> bool {
    c.contains(':')
}

/// `allow host=` entries that are host *names* (not `*`, not an IP
/// literal) need the DNS gate's upstream resolver to mint grants.
fn dest_needs_dns(dest: &EgressDest) -> Option<&str> {
    match dest {
        EgressDest::Host(h) if h != "*" && !crate::policy::host::host_is_ip_literal(h) => {
            Some(h.as_str())
        }
        _ => None,
    }
}

/// The fs grant surface the Landlock ruleset must mediate — shared by
/// the native and namespaced violation predicates and the legacy
/// `linux_mechanism: None` preflight, so the three sites can never
/// drift on what "declared fs" means.
fn policy_has_fs_surface(policy: &Policy) -> bool {
    !policy.fs.read_only.is_empty()
        || !policy.fs.read_write.is_empty()
        || !policy.fs.executable.is_empty()
        || policy.tools.iter().any(|t| {
            t.allowed
                && t.fs.as_ref().is_some_and(|f| {
                    !f.allowed_paths.is_empty()
                        || !f.read_only_paths.is_empty()
                        || !f.read_write_paths.is_empty()
                })
        })
}

/// TCP allow surface — port-bound allows the ruleset's `ConnectTcp`
/// must mediate. `AF_UNIX` opt-ins are socket-family grants, not TCP.
fn policy_has_tcp_surface(policy: &Policy) -> bool {
    policy.network.outbound.egress_rules().iter().any(|r| {
        r.allow && r.proto.covers(EgressProto::Tcp) && !matches!(r.dest, EgressDest::Unix(_))
    })
}

/// Mandatory Landlock controls the kernel `abi` cannot apply at all.
/// Shared by the native selection and the legacy
/// `linux_mechanism: None` dispatch (the in-guest runner's contract)
/// so `sandbox.allow_degraded` — a tolerance for a *weaker* ruleset —
/// never silently drops a declared fs grant or TCP allow on either
/// path.
fn landlock_abi_violations(policy: &Policy, abi: u8) -> Vec<String> {
    abi_violations(policy, abi, policy_has_tcp_surface(policy))
}

/// `has_tcp_surface` is whether Landlock has TCP rules to keep.
fn abi_violations(policy: &Policy, abi: u8, has_tcp_surface: bool) -> Vec<String> {
    let mut v = Vec::new();
    let has_fs_surface = policy_has_fs_surface(policy);
    if abi == 0 {
        if !policy.sandbox.allow_degraded {
            v.push(
                "the kernel has no Landlock support — the fs/net rules cannot \
                 be enforced (and sandbox.allow_degraded is not set to \
                 tolerate the absent ruleset)"
                    .to_string(),
            );
        } else if has_fs_surface || has_tcp_surface {
            v.push(
                "the kernel has no Landlock support — the declared fs grants \
                 and TCP allow surface would be silently unenforced; \
                 sandbox.allow_degraded tolerates a weaker ruleset, not \
                 absent mandatory controls"
                    .to_string(),
            );
        }
    } else if abi < 4 {
        if !policy.sandbox.allow_degraded {
            v.push(format!(
                "kernel Landlock ABI v{abi} predates network rules (v4) — the \
                 requested ruleset would only be PartiallyEnforced and the \
                 launch gate refuses; set sandbox.allow_degraded to accept a \
                 weaker ruleset"
            ));
        } else if has_tcp_surface {
            v.push(format!(
                "kernel Landlock ABI v{abi} predates network rules (v4) — the \
                 TCP allow surface would be dropped, and \
                 sandbox.allow_degraded must not skip a mandatory control"
            ));
        }
    }
    v
}

/// The mandatory Landlock-mediated controls a `linux_mechanism: None`
/// dispatch would silently drop on kernels whose ABI cannot apply
/// them — the same ABI-zero fs/TCP and pre-v4 TCP checks
/// [`native_policy_violations`] runs, for the legacy preflight in
/// `runtime::launch` (the in-guest runner's contract). A process that is
/// `supervised` has its TCP rules from elsewhere.
#[cfg(target_os = "linux")]
pub(crate) fn dropped_landlock_controls_without_selection(
    policy: &Policy,
    supervised: bool,
) -> Vec<String> {
    let abi = crate::warden::landlock_impl::kernel_abi();
    abi_violations(policy, abi, !supervised && policy_has_tcp_surface(policy))
}

/// Requirements the namespaced route cannot satisfy — every string
/// names the rule and the limitation, so a refusal is diagnosable
/// without source access.
fn namespaced_policy_violations(input: &SelectionInput<'_>) -> Vec<String> {
    let policy = input.policy;
    let out = &policy.network.outbound;
    let mut v = Vec::new();

    for rule in out.egress_rules() {
        if !rule.allow {
            continue;
        }
        let text = rule.describe();
        match &rule.dest {
            // IPv6 destinations are satisfiable since PR-26a — but
            // only where the host can actually route them. A v6 allow
            // on a v6-less host is dead policy: every flow it names
            // fails at dial, so declaring it cannot silently mean
            // "reachable". Probed per destination — a ULA-only host
            // can still satisfy ULA rules.
            EgressDest::Host(h) if h.parse::<std::net::Ipv6Addr>().is_ok() => {
                let addr = h.parse::<std::net::Ipv6Addr>().unwrap();
                if !(input.host_v6_reach)(addr) {
                    v.push(format!(
                        "egress rule '{text}' names an IPv6 destination the \
                         host cannot reach — the namespaced route relays v6, \
                         but this host has no route to it, so the allow is \
                         dead policy"
                    ));
                }
            }
            EgressDest::Cidr(c) if is_v6_cidr(c) => {
                // "Reachable" means the host's v6 route table
                // overlaps the range: the overlap's own network
                // address is route-probed, so a host that routes only
                // *part* of the range (a narrower covering route)
                // still satisfies the allow — probing the range's
                // network address alone would condemn it. Only the
                // wildcard itself (`::/0`) asks merely that the host
                // carry v6 at all — narrower spellings that mask to
                // `::` (`::/64`, ...) still need a real overlapping
                // route.
                let reachable =
                    match crate::policy::host::parse_policy_cidr(c).and_then(|(a, p)| match a {
                        IpAddr::V6(v6) => Some((v6, p)),
                        _ => None,
                    }) {
                        Some((_, 0)) => input.host_v6_any,
                        Some((a, p)) => (input.host_v6_range)(a, p),
                        // An unparseable v6 spelling already failed policy
                        // validation — do not double-report it here.
                        None => true,
                    };
                if !reachable {
                    v.push(format!(
                        "egress rule '{text}' names an IPv6 range the host \
                         cannot reach — the namespaced route relays v6, but \
                         this host has no route into it, so the allow is \
                         dead policy"
                    ));
                }
            }
            // The in-namespace seccomp pin denies AF_UNIX creation
            // unconditionally — a unix opt-in can never resolve inside
            // the namespace, so declaring one is dead policy.
            EgressDest::Unix(_) => {
                v.push(format!(
                    "egress rule '{text}' grants an AF_UNIX opt-in — the \
                     namespaced route pins socket() families to \
                     AF_INET/AF_INET6 and cannot express it; the native \
                     route can"
                ));
            }
            _ => {}
        }
        if let Some(_) = dest_needs_dns(&rule.dest)
            && input.dns_upstream.is_none()
        {
            v.push(format!(
                "egress rule '{text}' allows a host name — no upstream resolver \
                 is configured (pass --dns-upstream or set a reachable nameserver \
                 in /etc/resolv.conf); a name allow can never mint a grant"
            ));
        }
        // A port-53 allow is dead policy while the DNS gate is armed:
        // every :53 flow (UDP and TCP alike) is intercepted to the
        // gate, which answers by query *name* — the destination-scoped
        // grant is never evaluated. With no upstream there is no gate
        // and :53 falls through to the ordinary evaluator.
        if rule.allow && rule.port == Some(53) && input.dns_upstream.is_some() {
            v.push(format!(
                "egress rule '{text}' allows port 53 — the namespaced route \
                 intercepts all DNS traffic at the embedded gate, so the \
                 destination-scoped allow never reaches the evaluator"
            ));
        }
    }
    for rule in out.egress_rules() {
        // A destination-scoped :53 *deny* is dead under the gate for
        // the same reason: the flow never reaches the evaluator, so the
        // resolver it meant to block is silently reachable.
        if !rule.allow && rule.port == Some(53) && input.dns_upstream.is_some() {
            v.push(format!(
                "egress deny '{}' names port 53 — the namespaced route \
                 intercepts all DNS traffic at the embedded gate, so the \
                 denied resolver is unreachable only through the gate's \
                 name policy, never by destination",
                rule.describe()
            ));
        }
    }

    // fs grants rooted under a mount point init covers with a private
    // tmpfs can never resolve — the namespaced route must not claim a
    // silently narrower filesystem than the policy wrote. `/run` is
    // always covered (host IPC socket hiding); `/tmp` whenever the
    // resolv.conf redirect needs a bind-mount source there.
    let tmp_masked = tmp_mask_planned();
    // Deduped — a path declared under two mode lists is one dead
    // grant, not two (same treatment the per-tool union gets below).
    let policy_paths: std::collections::BTreeSet<&str> = policy
        .fs
        .read_only
        .iter()
        .chain(policy.fs.read_write.iter())
        .chain(policy.fs.executable.iter())
        .map(String::as_str)
        .collect();
    for path in policy_paths {
        let resolved_base = resolved_grant_base(policy, path);
        if let Some(why) = masked_grant_root(path, tmp_masked, resolved_base.as_deref()) {
            v.push(format!(
                "fs allow '{path}' is rooted under a masked tree — {why}, so \
                 the grant can never resolve"
            ));
        }
    }
    for tool in &policy.tools {
        // A disabled tool's fs lists never reach the ruleset — the
        // builders skip them (same as `unmediatable_fs_violations`),
        // so they cannot be dead grants either.
        if !tool.allowed {
            continue;
        }
        let Some(fs) = &tool.fs else { continue };
        // `allowed_paths` is the union spelling of the mode lists —
        // dedupe so one rule does not report twice.
        let paths: std::collections::BTreeSet<&str> = fs
            .allowed_paths
            .iter()
            .chain(fs.read_only_paths.iter())
            .chain(fs.read_write_paths.iter())
            .map(String::as_str)
            .collect();
        for path in paths {
            let resolved_base = resolved_grant_base(policy, path);
            if let Some(why) = masked_grant_root(path, tmp_masked, resolved_base.as_deref()) {
                v.push(format!(
                    "tool '{}' fs allow '{path}' is rooted under a masked \
                     tree — {why}, so the grant can never resolve",
                    tool.name
                ));
            }
        }
    }

    // fs grants on a filesystem Landlock cannot mediate are dead on
    // the in-namespace ruleset exactly as on the native one — the
    // same kernel walk applies the rules inside.
    v.extend(unmediatable_fs_violations(policy, input.landlock_abi));

    if policy.network.inbound.allow_listen {
        v.push(
            "inbound listen cannot be granted — the namespaced network \
             namespace has no inbound path (all egress dead-ends at the TUN \
             proxy)"
                .to_string(),
        );
    }

    // The in-namespace sandbox requests the same fs ruleset — on a
    // kernel without Landlock it applies nothing. `allow_degraded`
    // tolerates the missing ruleset only when no declared fs control
    // depended on it; a declared grant that silently vanishes is a
    // mandatory control the flag must not skip (PR-16).
    let has_fs_surface = policy_has_fs_surface(policy);
    if input.landlock_abi == 0 {
        if !policy.sandbox.allow_degraded {
            v.push(
                "the kernel has no Landlock support — the filesystem rules \
                 the in-namespace sandbox applies cannot be enforced (and \
                 sandbox.allow_degraded is not set to tolerate the absent \
                 ruleset)"
                    .to_string(),
            );
        } else if has_fs_surface {
            v.push(
                "the kernel has no Landlock support — the declared fs grants \
                 would be silently unenforced inside the namespace; \
                 sandbox.allow_degraded tolerates a weaker ruleset, not \
                 absent mandatory controls"
                    .to_string(),
            );
        }
    }
    if let Some(e) = &input.namespaced_build_err {
        v.push(namespaced_build_err_line(e));
    }
    v
}

/// The violation line a route's sandbox build error reports as. The
/// `auto` merge regenerates these exact strings to recognize when both
/// routes failed to the identical error — keep the construction here so
/// the two sites can never drift apart.
fn namespaced_build_err_line(err: &str) -> String {
    format!("namespaced sandbox rule build failed: {err}")
}

/// See `namespaced_build_err_line`.
fn native_build_err_line(err: &str) -> String {
    format!("native sandbox rule build failed: {err}")
}

/// `true` when init's resolv.conf redirect will cover `/tmp` with a
/// private tmpfs. Mirrors `init.rs`: the bind-mount path is taken iff
/// `/etc/resolv.conf`'s real target is outside `/run` (an absent or
/// unresolvable resolv.conf only warns — nothing is masked). Debug
/// builds also honor `MCP_WRIT_NS_FORCE_TMP_MASK=1` on the
/// supervisor's environment — the same switch the spawn forwards to
/// init — so e2e fixtures pin the masking decision on a host whose
/// resolver already lives under `/run` (a release binary carries
/// neither the read nor the switch).
fn tmp_mask_planned() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var(namespaced::init_env::FORCE_TMP_MASK).as_deref() == Ok("1") {
        return true;
    }
    std::fs::canonicalize("/etc/resolv.conf")
        .map(|t| !t.starts_with("/run"))
        .unwrap_or(false)
}

/// The resolved literal base the launch is accountable to for
/// `spelling`: the approved snapshot when the policy carries grant
/// bindings, otherwise the fresh resolution an unbound rule build
/// performs. `None` when no single base object can be resolved.
fn resolved_grant_base(policy: &Policy, spelling: &str) -> Option<std::path::PathBuf> {
    if let Some(bound) = policy
        .grant_bindings
        .as_deref()
        .and_then(|bindings| bindings.get(spelling))
    {
        return Some(bound.resolved.clone());
    }
    crate::fsoverlap::resolve_grant_spelling(spelling)
}

/// `Some(why)` when the fs allow `spelling` is rooted under a tree
/// init replaces inside the mount namespace, so the grant would name a
/// host object the workload can never reach — silently dead policy.
/// `/run` and `/tmp` are lookup-path covers and stay lexical in
/// [`masked_fs_root`]. `/proc` is instead a replacement of the objects
/// themselves, so it is judged on the approved resolved base: a spelling
/// such as `/proc/self/root` can escape the fresh procfs, while an
/// outside spelling whose approved object resolves into the host procfs
/// remains dead.
fn masked_grant_root(
    spelling: &str,
    tmp_masked: bool,
    resolved_base: Option<&Path>,
) -> Option<&'static str> {
    if let Some(why) = masked_fs_root(spelling, tmp_masked) {
        return Some(why);
    }
    if resolved_base.is_some_and(|base| base.starts_with("/proc")) {
        return Some(
            "init mounts a fresh private procfs over /proc — the approved \
             object lives in the host mount it replaces",
        );
    }
    None
}

/// `Some(why)` when the fs allow `spelling` is lexically rooted under a
/// tree init covers with a private tmpfs — `/run` always, `/tmp` when
/// the resolv.conf redirect needs its bind-mount source there.
///
/// Rooted-under follows the Auditor's base-path grammar (the one
/// `landlock_base_path` applies): only whole-component terminal
/// wildcards reduce — `/run/**` and `/run/*` name the covered tree
/// itself — while an intra-component star is a literal filename
/// character, so `/run*/data` names a directory spelled `run*` and
/// is nobody's covered root. A spelling with an interior whole-component
/// wildcard (`/*/data`) identifies no single base object and is left
/// alone, as is a wide ancestor spelling such as `/**` or `/*` — the
/// hidden subtree is an intentional IPC carve-out, not a per-rule
/// surprise (it is listed in the route's `limitations` instead). The
/// walk is lexical over the spelling (joined to the launcher cwd when
/// relative): a symlink or mount crossing that steps *into* a covered
/// tree stays invisible to it — those grants still fail closed at
/// init's commitment check, just without the early diagnosis.
fn masked_fs_root(spelling: &str, tmp_masked: bool) -> Option<&'static str> {
    // A relative spelling resolves against the launcher's cwd at
    // capture — judge the tree it actually lands in, so an app-local
    // `run/` directory is not condemned by name alone and a cwd
    // genuinely rooted under a masked tree is not missed.
    let joined = if spelling.starts_with('/') {
        spelling.to_string()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => format!("{}/{spelling}", cwd.display()),
            Err(_) => return None,
        }
    };
    // Normalize `.`/`..`/`//` so a spelling cannot duck under or
    // escape a masked root by naming (`/run/../x` resolves outside
    // and is reachable — correctly not flagged).
    let mut segs: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    // Reduce whole-component terminal wildcards exactly as
    // `landlock_base_path` does — `/run/**` and `/run/*` both name
    // the covered tree itself. Interior wildcard components need no
    // special case: one never equals a literal root component, so a
    // spelling whose root-prefix position is a wildcard (`/*/x`) is
    // simply not judged rooted under anything, while a wildcard
    // *below* the matched root (`/run/*/x`) still names only objects
    // inside the masked tree.
    while matches!(segs.last(), Some(&"*" | &"**")) {
        segs.pop();
    }
    // `/var/run` is a `/run` symlink on modern distros — masked iff
    // the host link actually resolves there (checked per selection:
    // distros with a real /var/run dir keep it reachable).
    let var_run_masked = std::fs::canonicalize("/var/run")
        .map(|t| t.starts_with("/run"))
        .unwrap_or(false);
    let roots: &[(&[&str], &'static str)] = &[
        (
            &["run"],
            "the namespaced mount setup covers /run with a private tmpfs",
        ),
        (
            &["var", "run"],
            "the namespaced mount setup covers /run (which /var/run \
             resolves to) with a private tmpfs",
        ),
        (
            &["tmp"],
            "init covers /tmp with a private tmpfs to host the \
             resolv.conf bind-mount source",
        ),
    ];
    for &(root, why) in roots {
        if root == ["var", "run"] && !var_run_masked {
            continue;
        }
        if root == ["tmp"] && !tmp_masked {
            continue;
        }
        if segs.len() < root.len() {
            continue;
        }
        // Literal components only at this point — the comparison is
        // exact spelling equality, no stem interpretation.
        if segs.iter().zip(root.iter()).all(|(seg, want)| seg == want) {
            return Some(why);
        }
    }
    None
}

/// `Some(MaskedRoot)` when `path` — a concrete workload path, not a
/// grant spelling — cannot resolve inside init's mount namespace:
/// `/run` is always covered with a private tmpfs, `/tmp` when the
/// resolv.conf redirect needs its tmpfs. Unlike `masked_fs_root`'s
/// glob-aware spelling walk this judges the spelled path the way the
/// in-namespace lookup would: a masked mount point itself resolves
/// (it is the empty tmpfs root), but nothing beneath it does — so a
/// component resolved *under* a masked root is hidden even when the
/// full path's canonical target is not. A whole-path canonicalize
/// misjudges both directions a symlink can take: a link living under
/// a masked root and pointing out (the spelled path dies on the
/// hidden dentry) and a link outside pointing in (the resolution
/// steps into the covered tree). `/var/run` needs no separate arm: a
/// path spelled through it resolves under `/run`.
pub(crate) fn masked_namespace_root(path: &Path) -> Option<MaskedRoot> {
    masked_namespace_root_under(path, tmp_mask_planned())
}

/// The traversal walk behind [`masked_namespace_root`], with the
/// `/tmp` mask decision explicit so tests pin it without the
/// debug-build fixture env (`MCP_WRIT_NS_FORCE_TMP_MASK`).
fn masked_namespace_root_under(path: &Path, tmp_masked: bool) -> Option<MaskedRoot> {
    let root_of = |p: &Path| -> Option<MaskedRoot> {
        if p.starts_with("/run") {
            Some(MaskedRoot {
                root: "/run",
                why: "the namespaced mount setup covers /run with a private tmpfs",
            })
        } else if tmp_masked && p.starts_with("/tmp") {
            Some(MaskedRoot {
                root: "/tmp",
                why: "init covers /tmp with a private tmpfs to host the resolv.conf \
                     bind-mount source",
            })
        } else {
            None
        }
    };
    // The mount root itself resolves inside the namespace (it is the
    // tmpfs root); only lookups *beneath* it fail, so the equality
    // check and the rooted-under verdict stay distinct predicates.
    let is_masked_mount =
        |p: &Path| p == Path::new("/run") || (tmp_masked && p == Path::new("/tmp"));
    // A relative spelling resolves against the launcher's cwd — the
    // child's inherited one — matching the pin's payload-arg join.
    let spelled = match std::env::current_dir() {
        Ok(cwd) if path.is_relative() => cwd.join(path),
        _ => path.to_path_buf(),
    };
    let mut dir = std::path::PathBuf::from("/");
    for comp in spelled.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                // `..` from the masked tmpfs root escapes to the real
                // parent — canonicalize tracks either side of the
                // mount boundary correctly.
                match std::fs::canonicalize(dir.join("..")) {
                    Ok(resolved) => dir = resolved,
                    Err(_) => return None,
                }
            }
            std::path::Component::Normal(name) => {
                if is_masked_mount(&dir) {
                    // The mount root resolves but its contents do
                    // not — any deeper lookup fails in the empty
                    // private tmpfs.
                    return root_of(&dir);
                }
                match std::fs::canonicalize(dir.join(name)) {
                    Ok(resolved) => {
                        if let Some(m) = root_of(&resolved)
                            && !is_masked_mount(&resolved)
                        {
                            // A crossing lookup — a symlink or spelled
                            // component landing *below* the mount
                            // root — already fails inside: only the
                            // mount root's own dentry exists there.
                            return Some(m);
                        }
                        dir = resolved;
                    }
                    // A component absent on the host is not a hidden
                    // object — the in-namespace tmpfs is writable, so
                    // a tail the workload creates resolves fine.
                    Err(_) => return None,
                }
            }
            std::path::Component::Prefix(_) => {}
        }
    }
    root_of(&dir)
}

/// Violations for declared fs grants rooted on a filesystem Landlock
/// cannot mediate — dead policy on either Landlock-backed route.
/// `landlock_abi == 0` skips the probe: with no Landlock at all the
/// existing no-support violation already covers every fs grant.
fn unmediatable_fs_violations(policy: &Policy, landlock_abi: u8) -> Vec<String> {
    if landlock_abi == 0 {
        return Vec::new();
    }
    let mut v = Vec::new();
    // Deduped — a path declared under two mode lists is one dead
    // grant, not two (the per-tool union below does the same).
    let paths: std::collections::BTreeSet<&str> = policy
        .fs
        .read_only
        .iter()
        .chain(policy.fs.read_write.iter())
        .chain(policy.fs.executable.iter())
        .map(String::as_str)
        .collect();
    for path in paths {
        if let Some(fs_name) = unmediatable_grant_fs(path) {
            v.push(format!(
                "fs allow '{path}' is on a filesystem Landlock cannot \
                 mediate ({fs_name}) — the kernel cannot match \
                 path-beneath rules there, so the grant can never take \
                 effect; place the workload on a local filesystem"
            ));
        }
    }
    for tool in &policy.tools {
        // A disabled tool's fs lists never reach the ruleset — the
        // builders (`create_landlock_ruleset{,_namespaced}`, which both
        // launch routes share) skip them, so they cannot be dead
        // grants either.
        if !tool.allowed {
            continue;
        }
        let Some(fs) = &tool.fs else { continue };
        let paths: std::collections::BTreeSet<&str> = fs
            .allowed_paths
            .iter()
            .chain(fs.read_only_paths.iter())
            .chain(fs.read_write_paths.iter())
            .map(String::as_str)
            .collect();
        for path in paths {
            if let Some(fs_name) = unmediatable_grant_fs(path) {
                v.push(format!(
                    "tool '{}' fs allow '{path}' is on a filesystem \
                     Landlock cannot mediate ({fs_name}) — the kernel \
                     cannot match path-beneath rules there, so the \
                     grant can never take effect; place the workload \
                     on a local filesystem",
                    tool.name
                ));
            }
        }
    }
    v
}

/// `true` when `rule` is an allow the native route can never honor:
/// under deny-all its seccomp socket pin denies datagram creation
/// outright, so a UDP-covering allow is dead policy there. Under an
/// open posture the pin is not applied — the datagrams flow — so the
/// grant is redundant rather than silently violated.
fn udp_allow_dead_on_native(outbound: &OutboundPolicy, rule: &EgressRule) -> bool {
    outbound.deny_all_others && rule.allow && rule.proto.covers(EgressProto::Udp)
}

/// The dead-policy fs grants a dispatch with no mechanism selection
/// would silently carry — the same check the selection verdicts run,
/// for the legacy `linux_mechanism: None` route (`runtime::launch`,
/// the in-guest runner's contract). `landlock_abi == 0` short-circuits
/// inside: with no ruleset nothing is denied, so no grant is dead.
pub(crate) fn dead_fs_grants_without_selection(policy: &Policy) -> Vec<String> {
    unmediatable_fs_violations(policy, crate::warden::landlock_impl::kernel_abi())
}

/// The dead-policy UDP allows a dispatch with no mechanism selection
/// would silently carry. `runtime::launch` runs this on the legacy
/// `linux_mechanism: None` route (the in-guest runner's contract), so
/// the rule the selection verdict refuses never reaches spawn
/// unenforced. The strings carry no route suggestion — no selection
/// exists on that path to suggest one.
pub(crate) fn dead_udp_allows_without_selection(policy: &Policy) -> Vec<String> {
    policy
        .network
        .outbound
        .egress_rules()
        .iter()
        .filter(|r| udp_allow_dead_on_native(&policy.network.outbound, r))
        .map(|r| {
            format!(
                "egress rule '{}' grants UDP — under deny-all the native \
                 path denies datagram socket creation outright, so the \
                 allow is dead policy",
                r.describe()
            )
        })
        .collect()
}

/// Requirements the native Landlock+seccomp route cannot satisfy.
/// The predicate mirrors exactly what the route enforces today:
/// deny-all posture + bare-port TCP allows + no UDP + no inbound —
/// plus the enforcement level the apply gate accepts
/// (`allow_degraded` tolerates a partial/absent Landlock ruleset just
/// as the launch-time `enforcement_gate` does).
fn native_policy_violations(input: &SelectionInput<'_>) -> Vec<String> {
    let policy = input.policy;
    let out = &policy.network.outbound;
    let mut v = Vec::new();

    if !out.deny_all_others {
        v.push(
            "the outbound posture is open (deny-all is off) — the native \
             path's Landlock ConnectTcp handling has no open-posture rule, \
             so every TCP connect would be kernel-denied and deny rules \
             cannot be subtracted"
                .to_string(),
        );
    } else {
        // `"*"` opens the family unscoped on any kernel and supersedes
        // every path-bound opt-in beside it — a superseded path adds no
        // `ResolveUnix` requirement, so it is not flagged below.
        let unix_family_open = out.unix_allows().iter().any(|u| u == "*");
        for rule in out.egress_rules() {
            if !rule.allow {
                continue;
            }
            let text = rule.describe();
            if udp_allow_dead_on_native(out, &rule) {
                v.push(format!(
                    "egress rule '{text}' grants UDP — under deny-all the native \
                     path denies datagram socket creation outright, so the \
                     allow is dead policy; UDP needs the namespaced route"
                ));
                continue;
            }
            match &rule.dest {
                EgressDest::Host(h) if h == "*" => {
                    if rule.port.is_none() {
                        v.push(format!(
                            "egress rule '{text}' grants TCP to any destination on \
                             any port — Landlock netport rules bind a port only, \
                             so the whole allow surface would be kernel-denied"
                        ));
                    }
                }
                EgressDest::Unix(u) => {
                    // D-2: a non-superseded path-bound opt-in needs the
                    // ABI v9 `ResolveUnix` mediation right — below it
                    // the rule could only be honored by opening the
                    // family, which must not happen silently.
                    if u.as_str() != "*" && !unix_family_open && input.landlock_abi < 9 {
                        v.push(format!(
                            "egress rule '{text}' binds an AF_UNIX path — path \
                             scoping needs Landlock ABI v9 (ResolveUnix, kernel \
                             7.1) and this kernel reports v{}; use 'allow \
                             unix=\"*\"' to open the family instead",
                            input.landlock_abi
                        ));
                    }
                }
                _ => {
                    v.push(format!(
                        "egress rule '{text}' binds a destination — Landlock \
                         netport rules bind a port only, so the allow's \
                         connects would be kernel-denied; destination \
                         narrowing needs the namespaced route, or spell the \
                         grant port-only (`allow host=\"*\" port=<port>`) to \
                         stay on this route"
                    ));
                }
            }
        }
    }

    // Up to version 3 the Auditor alone keeps such a deny, for arguments.
    if policy.uses_isolation()
        && !out.tcp_port_rules().is_empty()
        && let Some(deny) = out.egress_rules().iter().find(|r| !r.allow)
    {
        v.push(format!(
            "egress rule '{}' cannot be kept — a port allowed by 'allow \
             host=\"*\" port=<port>' is open to every destination on this path; \
             an exception needs the namespaced route",
            deny.describe()
        ));
    }

    if policy.network.inbound.allow_listen {
        v.push(
            "inbound listen cannot be granted — Landlock BindTcp is not used \
             on this path, so the permission is never delivered"
                .to_string(),
        );
    }

    // The launch-time `enforcement_gate` refuses anything short of
    // `FullyEnforced` unless `sandbox.allow_degraded` opted in — the
    // selection must mirror that *before* the workload launches, or a
    // route that can never pass the gate is claimed selectable. The
    // ruleset requests fs v1..v3 plus net v4 (and, on ABI >= 6, the
    // scope rights — which then always land), so: ABI 0 → NotEnforced,
    // ABI 1..3 → PartiallyEnforced (the request includes v4 rights the
    // kernel cannot apply); ABI >= 4 can land the whole request. Under
    // `allow_degraded` a partial or
    // absent ruleset is tolerated, but never for a *declared* control
    // the kernel cannot apply at all — a dropped mandatory control is
    // exactly what PR-16 says the flag must not skip.
    v.extend(landlock_abi_violations(policy, input.landlock_abi));
    // fs grants on a filesystem Landlock cannot mediate — the ruleset
    // enforces yet the grant can never match, so declaring it is dead
    // policy the launch must not carry silently.
    v.extend(unmediatable_fs_violations(policy, input.landlock_abi));

    if let Some(e) = &input.native_build_err {
        v.push(native_build_err_line(e));
    }
    v
}

// ---------------------------------------------------------------------------
// Host facts
// ---------------------------------------------------------------------------

/// Route-existence probe for one IP destination — a UDP `connect`
/// performs the kernel's route lookup without ever sending a
/// datagram: `Ok` means a socket of that family exists and a route
/// to the destination resolves, `Err` (ENETUNREACH/EINVAL/…) means
/// this destination is dead for this host.
///
/// An unspecified destination is never evidence: the connect path
/// folds `::`→`::1` and `0.0.0.0`→`127.0.0.1` (and `::ffff:0.0.0.0`
/// →`::ffff:127.0.0.1`), so a "reachable" verdict would rest on a
/// dial the data plane must refuse.
fn udp_route_probe(addr: IpAddr) -> bool {
    if crate::policy::host::socket_endpoint(addr).is_unspecified() {
        return false;
    }
    let bind: SocketAddr = match addr {
        IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        IpAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    std::net::UdpSocket::bind(bind)
        .and_then(|s| s.connect(SocketAddr::new(addr, 53)))
        .is_ok()
}

/// Whether one v6 destination is reachable from this host — the
/// route probe on the destination itself. `false` → an allow naming
/// it is dead policy (the dial inside the proxy would fail exactly
/// the same way).
fn v6_dest_reachable(addr: Ipv6Addr) -> bool {
    udp_route_probe(addr.into())
}

/// `addr` masked to `prefix` bits — the canonical network address;
/// `addr` need not be pre-masked.
fn v6_masked_net(addr: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let keep = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    Ipv6Addr::from(u128::from(addr) & keep)
}

/// Whether `addr` falls inside the `(net, prefix)` range — `net`
/// need not be pre-masked; the mask applies to both sides.
fn v6_prefix_contains(net: Ipv6Addr, prefix: u8, addr: Ipv6Addr) -> bool {
    v6_masked_net(addr, prefix) == v6_masked_net(net, prefix)
}

/// One `/proc/net/ipv6_route` line → its (destination, prefix): the
/// first two whitespace-separated fields (a 32-hex-digit address and
/// a hex prefix length). Anything else is not a route entry.
fn parse_v6_route(line: &str) -> Option<(Ipv6Addr, u8)> {
    let mut it = line.split_whitespace();
    let dest = it.next()?;
    let plen = it.next()?;
    if dest.len() != 32 {
        return None;
    }
    let raw = u128::from_str_radix(dest, 16).ok()?;
    let plen = u8::from_str_radix(plen, 16).ok()?;
    (plen <= 128).then_some((Ipv6Addr::from(raw), plen))
}

/// The addresses inside `range` worth probing: one per overlapping
/// host route — the overlap's own network address (prefix ranges
/// nest or are disjoint, so the overlap is the more specific of the
/// pair). Routes lying entirely inside link-local or multicast space
/// are skipped: packets carry no scope id so link-local dials always
/// fail, and a multicast route cannot carry a policy destination —
/// neither is evidence of reachability into the range. (Loopback is
/// deliberately *not* skipped: the proxy can genuinely dial `::1`,
/// so a range containing it is no more dead than `allow host="::1"`.)
fn v6_range_probe_addrs(
    range: (Ipv6Addr, u8),
    routes: impl Iterator<Item = (Ipv6Addr, u8)>,
) -> Vec<Ipv6Addr> {
    const LOCAL_ONLY: [(Ipv6Addr, u8); 2] = [
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    routes
        .filter_map(|route| {
            let (outer, inner) = if range.1 <= route.1 {
                (range, route)
            } else {
                (route, range)
            };
            if !v6_prefix_contains(outer.0, outer.1, inner.0) {
                return None;
            }
            let local_only = LOCAL_ONLY
                .iter()
                .any(|&(n, p)| route.1 >= p && v6_prefix_contains(n, p, route.0));
            (!local_only).then_some(v6_masked_net(inner.0, inner.1))
        })
        .collect()
}

/// Whether the host can route *some* destination inside a v6 range —
/// the fib6 dump is searched for a route overlapping the range and
/// the overlap itself is route-probed, so a host that routes only
/// part of the range still counts (an unreachable/prohibit entry
/// fails its own probe). `false` → every destination inside fails at
/// dial, so an allow naming the range is dead policy. Falls back to
/// probing the range's network address when the dump is unreadable.
fn v6_range_reachable(net: Ipv6Addr, prefix: u8) -> bool {
    let Ok(body) = std::fs::read_to_string("/proc/net/ipv6_route") else {
        return udp_route_probe(net.into());
    };
    v6_range_probe_addrs((net, prefix), body.lines().filter_map(parse_v6_route))
        .into_iter()
        .any(|addr| udp_route_probe(addr.into()))
}

/// Whether the host carries any usable IPv6 at all — consulted for
/// wildcard v6 rules (`::/0`) whose network address is not itself
/// dialable. True when a global-v6 route resolves *or* the host owns
/// a non-loopback, non-link-local v6 identity (a ULA site counts —
/// destinations inside it are still reachable).
fn host_has_v6() -> bool {
    if udp_route_probe("2001:4860:4860::8888".parse().unwrap()) {
        return true;
    }
    let Ok(body) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return false;
    };
    body.lines().any(|line| {
        // Each line starts with the 32-hex-digit address. Loopback
        // (::1) and link-local (fe80::/10) do not make a route.
        let Some(hex) = line.get(..32) else {
            return false;
        };
        let Ok(raw) = u128::from_str_radix(hex, 16) else {
            return false;
        };
        let a = Ipv6Addr::from(raw);
        !a.is_loopback() && !a.is_unicast_link_local()
    })
}

/// First *dialable* `nameserver` in `/etc/resolv.conf`, either
/// family — the resolver the embedded DNS gate forwards to when
/// `--dns-upstream` is absent. Since PR-26a the route is dual-stack,
/// so a v6 nameserver is usable whenever the host can route it;
/// candidates the host cannot dial are skipped (an unreachable
/// upstream would only arm a gate that answers SERVFAIL anyway —
/// and `None` keeps name-bound rules honest at selection).
pub(crate) fn resolv_conf_upstream() -> Option<SocketAddr> {
    let body = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut it = line.split_whitespace();
        if it.next() != Some("nameserver") {
            continue;
        }
        let Some(addr) = it.next().and_then(|a| a.parse::<IpAddr>().ok()) else {
            continue;
        };
        if udp_route_probe(addr) {
            return Some(SocketAddr::new(addr, 53));
        }
    }
    None
}

#[cfg(test)]
mod tests;
