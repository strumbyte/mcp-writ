//! Capability report — the opt-in path's honest enforcement statement.

use std::path::Path;

use crate::audit_log::PolicyAuditContext;
use crate::warden::plan;

use super::supervisor::SupervisorStats;

/// Fixed limitations of the PoC — surfaced in `--report` output and the
/// docs. Keep this list in sync with `docs/guide*.md` and the PR guide.
pub const LIMITATIONS: &[&str] = &[
    "connect(2) only — sendto/sendmsg datagram egress (including TCP \
     setup via MSG_FASTOPEN, which never calls connect), io_uring \
     IORING_OP_CONNECT, proxy-style fd passing, and non-socket \
     channels are outside this layer",
    "allowed INET connects are emulated: the supervisor pins the \
     child's socket object itself (pidfd_getfd) at notification time \
     and connects that same object on the pinned sockaddr, without \
     resuming the child's syscall — neither a sockaddr rewrite nor a \
     sibling close/dup2 of the fd number after the pin can reach the \
     kernel or substitute another socket under the verdict",
    "a sibling racing the fd table *before* the notification lands can \
     influence which object the pin captures, but the verdict and the \
     enforcement then stay glued to that captured object either way — \
     the race chooses one consistent verdict-and-enforcement pair, it \
     cannot split them",
    "non-AF_INET/AF_INET6 families (AF_UNIX, AF_PACKET, ...) are not \
     evaluated against IP rules and never continued: once the pinned \
     socket's immutable SO_DOMAIN confirms it is not INET, the connect \
     is emulated on that socket — an INET/INET6 or unverifiable socket \
     carrying a non-INET sockaddr is denied",
    "pathname AF_UNIX connects are refused — the path would resolve in \
     the supervisor's mount namespace, not the child's — so \
     `allow unix=` does not enable them under this supervisor",
    "abstract AF_UNIX connects are refused unless a deny-all policy \
     declares `allow unix=\"*\"` — the supervisor is outside the child's \
     Landlock domain, so it applies the abstract-socket scope itself; \
     this also refuses listeners inside the child's own sandbox",
    "an emulated AF_UNIX connect carries the supervisor's identity: the \
     peer's SO_PEERCRED reports the supervisor's pid, not the \
     workload's, so a service must not identify the workload by it",
    "the socket's transport is read via getsockopt(SO_PROTOCOL) on the \
     pinned object — only IPPROTO_TCP/IPPROTO_UDP classify as tcp/udp \
     (an SCTP stream socket never matches proto=tcp); anything else, \
     or a failed read, matches only proto=any rules and audits as \
     'other'/'unknown'",
    "a connect from a non-leader thread relies on pidfd_open's \
     PIDFD_THREAD (Linux ≥ 6.9); on older kernels such a connect \
     cannot be supervised and is answered EACCES rather than emulated",
    "supervisor death fails closed: the kernel returns ENOSYS to pending \
     and future connects; the command also kills the supervised child",
    "requires SECCOMP_USER_NOTIF_FLAG_CONTINUE (Linux ≥ 5.5); checked at \
     startup, never silently degraded",
    "foreign-architecture (compat) tasks are killed rather than \
     supervised — their syscall table is not this filter's table",
    "port-qualified allow rules refuse at startup — widening them to \
     every port would be silent",
    "the notification fires only when the policy's own seccomp filter \
     allows connect — a syscall-level connect deny stays denied but is \
     not audited at this layer",
    "the supervised tree is the child's process group; a workload that \
     escapes via setsid loses tree-kill coverage (its own connects stay \
     filtered — the filter is per-task, inherited at clone)",
];

/// JSON literal `null` for optional report fields.
struct JsonNull;

impl nojson::DisplayJson for JsonNull {
    fn fmt(&self, f: &mut nojson::JsonFormatter<'_, '_>) -> std::fmt::Result {
        write!(f.inner_mut(), "null")
    }
}

fn layer_status_json(
    lo: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    l: &crate::enforcement::EgressLayerStatus,
) -> std::fmt::Result {
    lo.member("layer", l.layer)?;
    lo.member("rpc", l.rpc)?;
    match &l.os {
        Some(os) => lo.member("os", os.as_str())?,
        None => lo.member("os", &JsonNull)?,
    }
    match &l.note {
        Some(n) => lo.member("note", n.as_str())?,
        None => lo.member("note", &JsonNull)?,
    }
    Ok(())
}

/// The `layer=ip` egress status under this PoC — the real mechanism
/// plus its honest ceiling, parallel to the Auditor-only note the
/// ordinary Linux path reports. The strings live in the `linux-unotify`
/// row of [`crate::enforcement::capability`].
pub fn ip_layer_status() -> crate::enforcement::EgressLayerStatus {
    crate::enforcement::capability::LINUX_UNOTIFY.layer_status("ip")
}

/// Machine-readable PoC report for `unotify-run --report`: capability
/// state, the two-layer egress disposition, limitations, and (after
/// exit) supervisor counters. `policy` is `None` when the launch
/// refused before one loaded — the report then omits `egress_layers`.
#[allow(clippy::too_many_arguments)] // report assembly; a struct would not clarify it
pub fn report_json(
    launch_id: uuid::Uuid,
    state: &str,
    reason: Option<&str>,
    policy: Option<&crate::policy::Policy>,
    policy_ctx: Option<&PolicyAuditContext>,
    allowlist: Option<&Path>,
    stats: Option<&SupervisorStats>,
    // `linux-unotify` catalog `requires` ids the launch probe found
    // unmet — empty unless `state` is `unsupported`.
    missing: &[&'static str],
) -> String {
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut uname_buf: libc::utsname = unsafe { std::mem::zeroed() };
    // Safety: `uname_buf` is a live, correctly-sized out buffer.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let kernel = if unsafe { libc::uname(&mut uname_buf) } == 0 {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::ffi::CStr::from_ptr(uname_buf.release.as_ptr())
                .to_string_lossy()
                .into_owned()
        }
    } else {
        "unknown".to_string()
    };
    let name_status = crate::enforcement::capability::LINUX_UNOTIFY.layer_status("name");
    nojson::object(|o| -> std::fmt::Result {
        o.member("schema_version", "1.0")?;
        o.member("component", "unotify-run")?;
        o.member("launch_id", launch_id.to_string().as_str())?;
        o.member(
            "capability",
            nojson::object(|c| -> std::fmt::Result {
                // Same catalog row id the plan/launch reports emit as
                // `target.sandbox_mechanism` — the PoC report spells the
                // member `capability.capability_id`.
                c.member(
                    "capability_id",
                    crate::enforcement::capability::LINUX_UNOTIFY.id,
                )?;
                c.member("mechanism", "seccomp-user-notif")?;
                c.member("syscall", "connect")?;
                c.member("kernel_release", kernel.as_str())?;
                c.member("state", state)?;
                if let Some(r) = reason {
                    c.member("reason", r)?;
                }
                c.member(
                    "missing",
                    nojson::array(|a| {
                        for m in missing {
                            a.element(*m)?;
                        }
                        Ok(())
                    }),
                )?;
                c.member(
                    "allowlist_source",
                    allowlist
                        .map(|p| p.display().to_string())
                        .as_deref()
                        .unwrap_or("none"),
                )?;
                Ok(())
            }),
        )?;
        if let Some(policy) = policy {
            let out = &policy.network.outbound;
            o.member(
                "egress_layers",
                nojson::object(|e| -> std::fmt::Result {
                    e.member(
                        "default_action",
                        if out.deny_all_others {
                            "deny_all"
                        } else {
                            "allow_all"
                        },
                    )?;
                    e.member(
                        "layers",
                        nojson::array(|a| {
                            for l in [&name_status, &ip_layer_status()] {
                                a.element(nojson::object(|lo| layer_status_json(lo, l)))?;
                            }
                            Ok(())
                        }),
                    )?;
                    e.member(
                        "rules",
                        nojson::array(|a| {
                            for r in plan::egress_rule_table(policy) {
                                a.element(nojson::object(|ro| {
                                    ro.member("effect", r.effect)?;
                                    ro.member("kind", r.kind)?;
                                    ro.member("rule", r.rule.as_str())?;
                                    ro.member("proto", r.proto)?;
                                    ro.member("port", r.port)?;
                                    ro.member("name_layer", r.name_layer)?;
                                    ro.member("ip_layer", r.ip_layer)?;
                                    Ok(())
                                }))?;
                            }
                            Ok(())
                        }),
                    )?;
                    Ok(())
                }),
            )?;
        }
        if let Some(ctx) = policy_ctx {
            o.member(
                "policy",
                nojson::object(|p| -> std::fmt::Result {
                    p.member("id", ctx.id.as_str())?;
                    p.member("version", ctx.version.as_str())?;
                    p.member("hash", ctx.hash.as_str())?;
                    Ok(())
                }),
            )?;
        }
        o.member(
            "limitations",
            nojson::array(|a| {
                for l in LIMITATIONS {
                    a.element(*l)?;
                }
                Ok(())
            }),
        )?;
        o.member(
            "supervisor_stats",
            nojson::object(|s| -> std::fmt::Result {
                let st = stats.cloned().unwrap_or_default();
                s.member("notifications", st.notifications)?;
                s.member("emulated", st.emulated)?;
                s.member("emulation_denied", st.emulation_denied)?;
                s.member("continued", st.continued)?;
                s.member("denied", st.denied)?;
                s.member("noninet_skipped", st.noninet_skipped)?;
                s.member("noninet_denied", st.noninet_denied)?;
                s.member("unreadable_denied", st.unreadable_denied)?;
                s.member("expired", st.expired)?;
                s.member("audit_unavailable_denied", st.audit_unavailable_denied)?;
                s.member("send_errors", st.send_errors)?;
                s.member("audit_errors", st.audit_errors)?;
                Ok(())
            }),
        )?;
        Ok(())
    })
    .to_string()
}
