//! Grant-intent planning for Windows AppContainer launches.

use std::path::{Path, PathBuf};

use crate::enforcement::{ControlState, FsAccess, GrantOrigin, GrantSubject, ProcessGrant};
use crate::policy::{Policy, TransportType};

use super::super::SpawnOptions;
use super::super::windows_profile::capabilities_for_policy;
use super::WinApply;

/// Deny-wins coverage for one grant spelling: a grant covered by a
/// `denied_paths` entry contributes nothing — the policy semantics
/// already prune it (`deny_pattern_covers`), and an additive ACE would
/// re-allow it — so [`grant_intents`] records it `Skipped` instead of
/// applying it.
pub(super) fn deny_covered_grant(policy: &Policy, spelling: &str) -> bool {
    policy
        .fs
        .denied_paths
        .iter()
        .any(|d| crate::policy::validator::deny_pattern_covers(d, spelling))
}

/// The grant intents the spawn pipeline applies, in application order —
/// capabilities → policy fs paths → tmpdir → executable image + parent
/// traversal → loopback. Both the spawn path and the plan-only report
/// enumerate the same intents; the spawn path additionally applies each
/// and records the outcome on the grant entry.
pub(in crate::warden) fn grant_intents(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    opts: &SpawnOptions,
) -> Vec<(ProcessGrant, Option<WinApply>)> {
    let mut out: Vec<(ProcessGrant, Option<WinApply>)> = Vec::new();
    let mut push = |subject: GrantSubject,
                    origin: GrantOrigin,
                    state: ControlState,
                    reason: Option<String>,
                    apply: Option<WinApply>| {
        out.push((
            ProcessGrant {
                subject,
                origin,
                state,
                reason,
            },
            apply,
        ));
    };

    // Network capabilities based on policy (all-or-none; the AppContainer
    // model cannot express per-destination rules — those stay RPC-layer).
    for cap in capabilities_for_policy(policy) {
        push(
            GrantSubject::Capability {
                name: cap.to_string(),
            },
            GrantOrigin::Policy,
            ControlState::Planned,
            None,
            Some(WinApply::Capability(cap)),
        );
    }

    // Per-destination outbound entries are kept visible: AppContainer
    // capabilities are all-or-none and cannot pin a destination, so the
    // entry is applied nowhere — it is enforced at the RPC layer only.
    // (A `deny_all_others` + nonempty `allowed` policy is rejected at
    // load for a Windows target; surviving entries here come from an
    // unrestricted-outbound policy.)
    for dest in &policy.network.outbound.allowed {
        push(
            GrantSubject::Rule {
                kind: "net_destination",
                name: dest.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "AppContainer cannot express per-destination rules — this \
                 entry is enforced at the RPC layer only"
                    .to_string(),
            ),
            None,
        );
    }
    for cidr in &policy.network.outbound.allowed_cidrs {
        push(
            GrantSubject::Rule {
                kind: "net_destination_cidr",
                name: cidr.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "AppContainer cannot express per-destination rules — this \
                 IP-layer entry is enforced at the RPC layer only"
                    .to_string(),
            ),
            None,
        );
    }

    // Filesystem paths. Best-effort like the executable/traverse grants
    // below: a failed grant never widens access, but it does not guarantee
    // denial either — effective access still follows the object's existing
    // ACL — and system locations (`C:\Program Files`, `C:\Windows`)
    // are covered by ALL_APPLICATION_PACKAGES ACEs that a non-elevated
    // user cannot modify anyway (SetNamedSecurityInfoW returns
    // ERROR_ACCESS_DENIED). Access problems surface at the operation.
    for (list, access, read_only) in [
        (&policy.fs.read_only, FsAccess::Read, true),
        (&policy.fs.read_write, FsAccess::ReadWrite, false),
        // The read-only ACE includes execution. Existing permissions on a
        // carved target must independently satisfy the reported access.
        (&policy.fs.executable, FsAccess::Execute, true),
    ] {
        for path_str in list {
            let path = Path::new(path_str);
            let discovery_exact_file = read_only
                && opts
                    .discovery_grants
                    .as_ref()
                    .is_some_and(|g| g.files.contains(path));
            let access = if discovery_exact_file
                && crate::warden::windows_profile::requires_execute_for_native_image(path)
            {
                FsAccess::Execute
            } else {
                access
            };
            let subject = GrantSubject::FsPath {
                path: path_str.clone(),
                access,
            };
            if deny_covered_grant(policy, path_str) {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(
                        "covered by an fs.denied_paths entry — deny wins, so no \
                         ACL grant is attempted"
                            .to_string(),
                    ),
                    None,
                );
                continue;
            }
            if discovery_exact_file {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    Some("exact file from the discovery scan".to_string()),
                    Some(WinApply::CarvedFile(path.to_path_buf())),
                );
            } else if read_only
                && opts
                    .discovery_grants
                    .as_ref()
                    .is_some_and(|g| g.collapsed.contains(path))
            {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    Some("collapsed recursive directory from the discovery scan".to_string()),
                    Some(WinApply::CollapsedDirectory(path.to_path_buf())),
                );
            } else if path.exists() {
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Planned,
                    None,
                    Some(WinApply::GrantPath {
                        path: path.to_path_buf(),
                        read_only,
                    }),
                );
            } else {
                // Glob spellings never `exists()` as literal paths —
                // report them as unexpanded patterns, not missing files.
                // The `\\?\` namespace prefix itself contains a question
                // mark but is not a wildcard.
                let wildcard_spelling = path_str.strip_prefix("\\\\?\\").unwrap_or(path_str);
                let reason = if wildcard_spelling.contains(['*', '?']) {
                    "glob pattern; Windows DACL grants do not expand glob patterns".to_string()
                } else {
                    "path does not exist; no ACL grant is attempted".to_string()
                };
                push(
                    subject,
                    GrantOrigin::Policy,
                    ControlState::Skipped,
                    Some(reason),
                    None,
                );
            }
        }
    }
    if let Some(scopes) = &opts.discovery_grants {
        for directory in &scopes.directories {
            if !deny_covered_grant(policy, &directory.to_string_lossy()) {
                push(
                    GrantSubject::FsPath {
                        path: directory.to_string_lossy().into_owned(),
                        access: FsAccess::Traverse,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Planned,
                    Some(
                        "enumerate this scanned discovery directory without inheritable access"
                            .to_string(),
                    ),
                    Some(WinApply::ListDirectory(directory.clone())),
                );
            }
        }
    }
    if let Some(tmp) = opts.tmpdir.as_deref() {
        let subject = GrantSubject::FsPath {
            path: tmp.to_string_lossy().into_owned(),
            access: FsAccess::ReadWrite,
        };
        if deny_covered_grant(policy, &tmp.to_string_lossy()) {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "covered by an fs.denied_paths entry — deny wins, so no \
                     ACL grant is attempted"
                        .to_string(),
                ),
                None,
            );
        } else if tmp.exists() {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Planned,
                Some("private TMPDIR".to_string()),
                Some(WinApply::GrantPath {
                    path: tmp.to_path_buf(),
                    read_only: false,
                }),
            );
        } else {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some("tmpdir does not exist; no ACL grant is attempted".to_string()),
                None,
            );
        }
    }

    // The launch image must be readable/executable inside the container
    // and its parent directory traversable — the policy grant list names
    // data paths, not the image itself. Best-effort: a grant fails on
    // filesystems without DACLs or on objects whose security descriptor
    // the user cannot modify (e.g. System32), where the default
    // traverse-bypass still applies; CreateProcessW remains the
    // authoritative check.
    let exe = match program {
        Some(p) => Some(p.to_path_buf()),
        None => match crate::workload::resolve_command_path(command) {
            Ok(p) => Some(p),
            Err(e) => {
                // The intent existed even when nothing can be applied:
                // an unresolvable argv0 is recorded, not dropped.
                push(
                    GrantSubject::FsPath {
                        path: command.to_string(),
                        access: FsAccess::Read,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Skipped,
                    Some(format!("executable image could not be resolved: {e}")),
                    None,
                );
                None
            }
        },
    };
    if let Some(mut exe) = exe {
        // PATH resolution can fall back to the selected spelling (including a
        // relative PATH entry). Use a canonical spelling only if the discovery
        // scan actually recorded it. A scanned image in ordinary Win32
        // spelling must keep its handle check even if a component changes.
        let use_carved_image = opts.discovery_grants.as_ref().is_some_and(|scopes| {
            if exe.is_absolute() && scopes.files.contains(&exe) {
                return true;
            }
            if let Ok(canonical) = exe.canonicalize()
                && scopes.files.contains(&canonical)
            {
                exe = canonical;
                return true;
            }
            if exe.is_absolute()
                && let Some(scanned) = scopes
                    .files
                    .iter()
                    .find(|p| crate::verifier::hash::simplify_verbatim((*p).clone()) == exe)
            {
                exe = scanned.clone();
                return true;
            }
            // A collapse removes scanned exact files from `scopes.files`,
            // but Windows retains the pre-collapse exact entries for
            // fallback. The launch image must still be bound and checked
            // as an exact object even when its parent tree collapsed.
            for (files, _) in scopes.collapsed_exact.values() {
                if files.contains(&exe) {
                    return true;
                }
                if let Ok(canonical) = exe.canonicalize()
                    && files.contains(&canonical)
                {
                    exe = canonical;
                    return true;
                }
                if let Some(scanned) = files
                    .iter()
                    .find(|p| crate::verifier::hash::simplify_verbatim((*p).clone()) == exe)
                {
                    exe = scanned.clone();
                    return true;
                }
            }
            false
        });
        let subject = GrantSubject::FsPath {
            path: exe.to_string_lossy().into_owned(),
            // Windows can create a suspended AppContainer process using
            // the host's image access. Check the carved image with the
            // launch token before allowing its primary thread to resume.
            access: if use_carved_image {
                FsAccess::Execute
            } else {
                FsAccess::Read
            },
        };
        if deny_covered_grant(policy, &exe.to_string_lossy()) {
            // Deny-wins trims the image grant too — the launch then
            // fails at CreateProcessW, which is the deny doing its job.
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "denied launch image: covered by an fs.denied_paths entry — \
                     deny wins, so no ACL grant is attempted"
                        .to_string(),
                ),
                None,
            );
        } else if use_carved_image || exe.is_file() {
            // A scanned launch image is a mandatory exact binding even if
            // the planner cannot currently stat it. Treating that scan race
            // as an ordinary missing-path skip would drop the image check
            // before CreateProcessW; the carved-file application itself is
            // the fail-closed check when the object is still absent.
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Planned,
                Some("executable image".to_string()),
                Some(if use_carved_image {
                    WinApply::CarvedFile(exe.clone())
                } else {
                    WinApply::GrantPath {
                        path: exe.clone(),
                        read_only: true,
                    }
                }),
            );
            if let Some(parent) = exe.parent().filter(|p| p.is_dir()) {
                push(
                    GrantSubject::FsPath {
                        path: parent.to_string_lossy().into_owned(),
                        access: FsAccess::Traverse,
                    },
                    GrantOrigin::Runtime,
                    ControlState::Planned,
                    Some("ancestor of the executable image".to_string()),
                    Some(WinApply::Traverse(parent.to_path_buf())),
                );
            }
        } else {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some("resolved executable is not a file".to_string()),
                None,
            );
        }
    }

    // Deny entries are never applied as DACL work — additive ACEs cannot
    // subtract. Even an LPAC deny with no deny/grant overlap is therefore
    // only a visible `Skipped` report record; enforcement depends on
    // `appcontainer_policy_refusal` rejecting shapes it cannot preserve,
    // not on this planner entry performing DACL work.
    for path_str in &policy.fs.denied_paths {
        push(
            GrantSubject::Rule {
                kind: "fs_deny",
                name: path_str.clone(),
            },
            GrantOrigin::Policy,
            ControlState::Skipped,
            Some(
                "regular AppContainer applies additive ACL grants only; \
                 explicit denies are not enforced — refused unless LPAC \
                 mode makes ambient access absent"
                    .to_string(),
            ),
            None,
        );
    }

    // HTTP transport needs server-inbound loopback, but the only exemption
    // this backend knows how to apply (`LoopbackExempt -a`) is
    // client-outbound. `spawn_sandboxed` refuses HTTP before profile
    // creation; keep a visible non-applied intent here so plan-only output
    // cannot present that refused launch as a planned loopback exemption.
    if matches!(policy.transport.type_, TransportType::Http) {
        push(
            GrantSubject::Rule {
                kind: "loopback_exemption",
                name: "localhost".to_string(),
            },
            GrantOrigin::Runtime,
            ControlState::Skipped,
            Some(
                "server-inbound loopback for HTTP transport is not expressible \
                 with the client-outbound CheckNetIsolation exemption — the \
                 launch refuses before profile creation"
                    .to_string(),
            ),
            None,
        );
    }

    // Every granted path gets traverse-only intents on its ancestors.
    // Consumers that resolve paths — git's realpath-ing ownership check,
    // `realpath(3)`, `Path.resolve` — stat each component on the way
    // down, and bypass-traverse does not cover an object's own
    // attribute read. The ACE is metadata-only (FILE_TRAVERSE +
    // FILE_READ_ATTRIBUTES, non-inherited): the sandboxed child can
    // pass through and stat the ancestor but can neither list it nor
    // read its children, so no sibling or profile content is exposed.
    let mut seen: std::collections::HashSet<PathBuf> = out
        .iter()
        .filter_map(|(_, apply)| match apply {
            Some(
                WinApply::GrantPath { path, .. }
                | WinApply::Traverse(path)
                | WinApply::CarvedFile(path)
                | WinApply::ListDirectory(path)
                | WinApply::CollapsedDirectory(path),
            ) => Some(path.clone()),
            _ => None,
        })
        .collect();
    let mut ancestors: Vec<PathBuf> = Vec::new();
    for (_, apply) in &out {
        let Some(
            WinApply::GrantPath { path, .. }
            | WinApply::CarvedFile(path)
            | WinApply::ListDirectory(path)
            | WinApply::CollapsedDirectory(path),
        ) = apply
        else {
            continue;
        };
        for ancestor in path.ancestors().skip(1) {
            if !ancestor.as_os_str().is_empty() && !seen.contains(ancestor) && ancestor.is_dir() {
                seen.insert(ancestor.to_path_buf());
                ancestors.push(ancestor.to_path_buf());
            }
        }
    }
    for ancestor in ancestors {
        out.push((
            ProcessGrant {
                subject: GrantSubject::FsPath {
                    path: ancestor.to_string_lossy().into_owned(),
                    access: FsAccess::Traverse,
                },
                origin: GrantOrigin::Runtime,
                state: ControlState::Planned,
                reason: Some(
                    "ancestor of a granted path — metadata-only so \
                     realpath-style consumers can stat through"
                        .to_string(),
                ),
            },
            Some(WinApply::Traverse(ancestor)),
        ));
    }

    out
}
