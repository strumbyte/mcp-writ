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

/// Whether scan evidence contains `path` after folding only spelling syntax
/// (verbatim prefix, not symlinks). Consumers still validate the opened
/// object identity, so a folded spelling collision cannot validate a
/// different filesystem object.
pub(in crate::warden) fn scan_paths_contain<'a>(
    scanned: impl Iterator<Item = &'a PathBuf>,
    path: &Path,
) -> bool {
    scanned
        .into_iter()
        .any(|scan_path| crate::fsoverlap::path_spellings_equal(scan_path, path))
}

fn scan_object_identity(path: &Path) -> Option<crate::fspriv::FileIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let file = std::fs::OpenOptions::new()
        .access_mode(windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .ok()?;
    crate::fspriv::file_identity(&file).ok()
}

/// Match the selected image against one scan-path set in the same spelling
/// shape the scan recorded. A successful match rewrites `exe` to the recorded
/// spelling so the later object check pins the exact path the scan proved.
/// Canonicalization and the selected object's identity are supplied by the
/// caller: the image path does not change while the scopes are probed, so a
/// failure must not be retried into an inconsistent answer for each scope.
/// A simplified verbatim spelling is only an alias when both spellings open
/// the same object; verbatim names can differ from their ordinary simplification
/// in trailing-dot and other device-namespace edge cases.
fn scanned_image_match<'a>(
    scanned: impl Iterator<Item = &'a PathBuf>,
    exe: &mut PathBuf,
    canonical: Option<&PathBuf>,
    exe_identity: Option<crate::fspriv::FileIdentity>,
) -> bool {
    let scanned: Vec<_> = scanned.collect();
    if exe.is_absolute() && scanned.iter().any(|path| **path == *exe) {
        return true;
    }
    if let Some(canonical) = canonical
        && let Some(path) = scanned.iter().find(|path| ***path == *canonical)
    {
        *exe = (**path).clone();
        return true;
    }
    if exe.is_absolute()
        && let Some(path) = scanned
            .iter()
            .find(|path| crate::fsoverlap::path_spellings_equal(path, exe))
        && scan_object_identity(path) == exe_identity
        && exe_identity.is_some()
    {
        *exe = (**path).clone();
        return true;
    }
    false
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
    grant_intents_detailed(policy, program, command, opts, None).0
}

pub(super) fn grant_intents_for_spawn(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    opts: &SpawnOptions,
) -> (Vec<(ProcessGrant, Option<WinApply>)>, Option<usize>) {
    grant_intents_detailed(policy, program, command, opts, None)
}

pub(super) fn grant_intents_with_resolution_failure(
    policy: &Policy,
    command: &str,
    resolution_error: &str,
    opts: &SpawnOptions,
) -> (Vec<(ProcessGrant, Option<WinApply>)>, Option<usize>) {
    grant_intents_detailed(policy, None, command, opts, Some(resolution_error))
}

fn grant_intents_detailed(
    policy: &Policy,
    program: Option<&Path>,
    command: &str,
    opts: &SpawnOptions,
    resolution_error: Option<&str>,
) -> (Vec<(ProcessGrant, Option<WinApply>)>, Option<usize>) {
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
        out.len() - 1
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
                && opts.discovery_grants.as_ref().is_some_and(|g| {
                    g.files.contains(path) || scan_paths_contain(g.files.iter(), path)
                });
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
                && opts.discovery_grants.as_ref().is_some_and(|g| {
                    g.collapsed.contains(path) || scan_paths_contain(g.collapsed.iter(), path)
                })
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
        let tmp_spelling = tmp.to_string_lossy();
        let tmp_deny_covered = deny_covered_grant(policy, &tmp_spelling);
        let overlaps_denied_descendant = tmp_deny_covered
            || policy
                .fs
                .denied_paths
                .iter()
                .any(|denied| crate::policy::validator::covers_or_same(&tmp_spelling, denied));
        if overlaps_denied_descendant {
            push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "overlaps an fs.denied_paths entry at or beneath the recursive tmp grant — \
                     additive ACLs cannot carve out the denied descendant"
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
    // traverse-bypass still applies. A skipped image intent is refuse-before-
    // spawn evidence for the launcher rather than something CreateProcessW
    // may retry by ambient access.
    let mut launch_image_index = None;
    let exe = if let Some(error) = resolution_error {
        launch_image_index = Some(push(
            GrantSubject::FsPath {
                path: command.to_string(),
                access: FsAccess::Read,
            },
            GrantOrigin::Runtime,
            ControlState::Skipped,
            Some(format!("executable image could not be resolved: {error}")),
            None,
        ));
        None
    } else {
        match program {
            Some(p) => Some(p.to_path_buf()),
            None => match crate::workload::resolve_command_path(command) {
                Ok(p) => Some(p),
                Err(e) => {
                    // The intent existed even when nothing can be applied:
                    // an unresolvable argv0 is recorded, not dropped.
                    launch_image_index = Some(push(
                        GrantSubject::FsPath {
                            path: command.to_string(),
                            access: FsAccess::Read,
                        },
                        GrantOrigin::Runtime,
                        ControlState::Skipped,
                        Some(format!("executable image could not be resolved: {e}")),
                        None,
                    ));
                    None
                }
            },
        }
    };
    if let Some(mut exe) = exe {
        // PATH resolution can fall back to the selected spelling (including a
        // relative PATH entry). Use a canonical spelling only if the discovery
        // scan actually recorded it. A scanned image in ordinary Win32
        // spelling must keep its handle check even if a component changes.
        let selected_image_spelling = exe.to_string_lossy().into_owned();
        let exe_canonical = exe.canonicalize().ok();
        let exe_identity = scan_object_identity(&exe);
        let selected_is_unscanned = opts.discovery_grants.as_ref().is_some_and(|scopes| {
            let mut probe = exe.clone();
            scanned_image_match(
                scopes.unscanned.iter(),
                &mut probe,
                exe_canonical.as_ref(),
                exe_identity,
            )
        });
        let use_carved_image = !selected_is_unscanned
            && opts.discovery_grants.as_ref().is_some_and(|scopes| {
                if scanned_image_match(
                    scopes.files.iter(),
                    &mut exe,
                    exe_canonical.as_ref(),
                    exe_identity,
                ) {
                    return true;
                }
                // A collapse removes scanned exact files from `scopes.files`,
                // but Windows retains the pre-collapse exact entries for
                // fallback. The launch image must still be bound and checked
                // as an exact object even when its parent tree collapsed.
                for (files, _) in scopes.collapsed_exact.values() {
                    if scanned_image_match(
                        files.iter(),
                        &mut exe,
                        exe_canonical.as_ref(),
                        exe_identity,
                    ) {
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
        if deny_covered_grant(policy, &exe.to_string_lossy())
            || deny_covered_grant(policy, &selected_image_spelling)
        {
            // Deny-wins trims the image grant too; the launcher's pre-spawn
            // skipped-image check is the refusal mechanism.
            launch_image_index = Some(push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "denied launch image: covered by an fs.denied_paths entry — \
                     deny wins, so no ACL grant is attempted"
                        .to_string(),
                ),
                None,
            ));
        } else if selected_is_unscanned {
            launch_image_index = Some(push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some(
                    "unscanned launch image: the discovery scan could not prove this object, \
                     so no unbound ACL grant is attempted"
                        .to_string(),
                ),
                None,
            ));
        } else if use_carved_image || exe.is_file() {
            // A scanned launch image is a mandatory exact binding even if
            // the planner cannot currently stat it. Treating that scan race
            // as an ordinary missing-path skip would drop the image check
            // before CreateProcessW; the carved-file application itself is
            // the fail-closed check when the object is still absent.
            launch_image_index = Some(push(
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
            ));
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
            launch_image_index = Some(push(
                subject,
                GrantOrigin::Runtime,
                ControlState::Skipped,
                Some("resolved executable is not a file".to_string()),
                None,
            ));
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

    (out, launch_image_index)
}
