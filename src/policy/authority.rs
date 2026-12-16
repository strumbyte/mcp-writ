//! Launch-authority provenance for file-backed policies.
//!
//! Unix ownership alone cannot authenticate a policy when the sandboxed
//! workload executes under the launcher's uid: a previous workload can
//! create a same-owner file inside an ordinary write grant and a later
//! launch would mistake it for operator input. Native launches therefore
//! accept file-backed policies only when their effective content is pinned
//! by an operator-approved digest, when Unix root ownership can separate
//! the operator from the workload, or when the documented replaceable-path
//! downgrade is explicitly armed.

use crate::error::PolicyError;

/// Environment variable carrying the operator-approved effective-policy
/// digest (`sha256:<64 hex chars>`). The value must come from review-time
/// operator configuration, not from a file a workload can write.
pub const POLICY_APPROVAL_SHA256_ENV: &str = "MCP_WRIT_POLICY_APPROVAL_SHA256";

/// Require the policy representation that is about to become native-launch
/// authority to carry operator provenance independent of same-uid workload
/// writes.
///
/// The digest branch is checked first because cryptographic content approval
/// is sufficient provenance by itself: the loaded policy has already been
/// composed, so `effective_hash` covers the root document and the content of
/// every `extends`/`include`/`@file` source it incorporated. Without a
/// digest, the ordinary trusted-source gate still applies; on Unix every
/// source must then be root-owned and the workload must not run as uid 0.
/// `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` remains the explicit, launch-audited
/// compatibility downgrade and preserves the legacy ownership decision.
pub fn require_native_launch_policy_authority(policy: &super::Policy) -> Result<(), PolicyError> {
    #[cfg(unix)]
    let workload_uid = {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::geteuid() }
    };
    #[cfg(not(unix))]
    let workload_uid = 0;
    require_native_launch_policy_authority_for_workload(policy, workload_uid)
}

/// [`require_native_launch_policy_authority`] for a launch route that
/// changes the workload credential before spawn. `workload_uid` must be
/// the final uid the untrusted process is guaranteed to run as, not the
/// setup launcher's uid.
pub fn require_native_launch_policy_authority_for_workload(
    policy: &super::Policy,
    workload_uid: u32,
) -> Result<(), PolicyError> {
    require_policy_authority_with_provenance(policy, |policy| {
        require_operator_provenance(policy, workload_uid)
    })
}

/// Require operator provenance for a policy consumed by a host-side
/// enforcement component that does not itself spawn the host workload it
/// constrains — a container/VM export or the DNS resolver. Digest approval
/// has the same meaning as for a native launch. Without one, the sources
/// must be operator-controlled, but the enforcement component's own uid is
/// not the workload credential: a root-owned Unix store therefore remains
/// meaningful even when the resolver or container launcher itself runs as
/// root.
pub fn require_host_side_policy_authority(policy: &super::Policy) -> Result<(), PolicyError> {
    require_policy_authority_with_provenance(policy, require_operator_controlled_sources)
}

/// Which authority branch admitted `policy` — `"digest"`, `"downgrade"`,
/// or `"store"` — or `None` when the policy carries no file sources (the
/// embedded default) and needed no provenance. Meaningful only on a path
/// that already passed [`require_native_launch_policy_authority`]: the
/// gate is fail-closed, so reaching spawn proves exactly one branch
/// applied. The digest branch is evaluated first there, so a present
/// approval variable means the digest matched — a malformed or
/// mismatched value aborts the launch before this inference is ever
/// observed. In-guest components must not use it: the runner strips the
/// input variables and never runs this gate, so the inference would
/// mislabel the launch as `"store"`.
pub fn authority_method(policy: &super::Policy) -> Option<&'static str> {
    if policy.source_files().is_empty() {
        return None;
    }
    if std::env::var_os(POLICY_APPROVAL_SHA256_ENV).is_some() {
        return Some("digest");
    }
    if crate::fspriv::replaceable_paths_permitted() {
        return Some("downgrade");
    }
    Some("store")
}

fn require_policy_authority_with_provenance(
    policy: &super::Policy,
    require_provenance: impl FnOnce(&super::Policy) -> Result<(), PolicyError>,
) -> Result<(), PolicyError> {
    if policy.source_files().is_empty() {
        return Ok(());
    }
    if let Some(expected) = configured_policy_approval()? {
        let actual = effective_hash_for_approval(policy)?;
        if actual == expected {
            return Ok(());
        }
        return Err(PolicyError::Validation(format!(
            "effective policy hash {actual} does not match the operator-approved digest \
             {expected} from {POLICY_APPROVAL_SHA256_ENV}; refusing launch"
        )));
    }

    super::loader::require_trusted_policy_sources(policy)?;
    require_loaded_source_objects(policy)?;
    if crate::fspriv::replaceable_paths_permitted() {
        return Ok(());
    }
    require_provenance(policy)
}

/// Effective hash used for operator approval. Unlike the diagnostic audit
/// hash, this first proves the self-contained KDL round-trips the same
/// enforcement contract: a serialization gap must fail approval closed
/// rather than leave runtime semantics outside the authenticated bytes.
/// Review surfaces that print the operator-copyable approval digest use this
/// same function so a printed digest is never one launch validation would
/// reject for an export round-trip failure.
pub fn effective_hash_for_approval(policy: &super::Policy) -> Result<String, PolicyError> {
    let kdl = policy.to_kdl();
    let reparsed = super::kdl_loader::parse_kdl_policy(&kdl).map_err(|e| {
        PolicyError::Validation(format!(
            "effective policy export does not re-parse for approval: {e}"
        ))
    })?;
    if !super::kdl_emit::policies_equivalent_for_export(policy, &reparsed) {
        return Err(PolicyError::Validation(
            "effective policy export does not reproduce the enforcement contract; \
             refusing digest approval"
                .to_string(),
        ));
    }
    super::kdl_canon::hash_canonical_kdl(&kdl)
}

/// Read and validate the optional approval digest. A present but empty,
/// non-UTF-8, or otherwise malformed value is a configuration error rather
/// than a silent fall-through to filesystem provenance.
fn configured_policy_approval() -> Result<Option<String>, PolicyError> {
    let Some(value) = std::env::var_os(POLICY_APPROVAL_SHA256_ENV) else {
        return Ok(None);
    };
    let value = value.to_str().ok_or_else(|| {
        PolicyError::Validation(format!(
            "{POLICY_APPROVAL_SHA256_ENV} must be UTF-8 sha256:<64 hex chars>"
        ))
    })?;
    normalize_policy_approval(value).map(Some)
}

fn require_loaded_source_objects(policy: &super::Policy) -> Result<(), PolicyError> {
    let Some(provenance) = policy.provenance.as_ref() else {
        return Ok(());
    };
    for source in policy.source_files() {
        let resolved = std::fs::canonicalize(&source).map_err(|e| {
            PolicyError::FileRead(std::io::Error::new(
                e.kind(),
                format!(
                    "policy source '{}' cannot be resolved for load-time identity validation: {e}",
                    source.display()
                ),
            ))
        })?;
        let expected = provenance.source_identities.get(&source).ok_or_else(|| {
            PolicyError::Validation(format!(
                "policy source '{}' has no load-time filesystem identity; refusing launch",
                source.display()
            ))
        })?;
        if expected.len() != 1 {
            return Err(PolicyError::Validation(format!(
                "policy source '{}' was replaced while its bytes were being loaded; refusing launch",
                source.display()
            )));
        }
        let current = open_source_identity(&resolved).map_err(|e| {
            PolicyError::FileRead(std::io::Error::new(
                e.kind(),
                format!(
                    "policy source '{}' cannot be opened for load-time identity validation: {e}",
                    source.display()
                ),
            ))
        })?;
        if current != expected[0] {
            return Err(PolicyError::Validation(format!(
                "policy source '{}' no longer names the filesystem object whose bytes were loaded; \
                 refusing launch",
                source.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_source_identity(path: &std::path::Path) -> std::io::Result<crate::fspriv::FileIdentity> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    crate::fspriv::file_identity(&file)
}

#[cfg(not(unix))]
fn open_source_identity(path: &std::path::Path) -> std::io::Result<crate::fspriv::FileIdentity> {
    crate::fspriv::file_identity(&std::fs::File::open(path)?)
}

/// Normalize an approval digest to the lowercase `sha256:<hex>` spelling
/// `Policy::effective_hash` emits. Uppercase hex is accepted as input;
/// every other shape fails closed.
fn normalize_policy_approval(value: &str) -> Result<String, PolicyError> {
    let value = value.trim().to_ascii_lowercase();
    let valid = value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()));
    if valid {
        Ok(value)
    } else {
        Err(PolicyError::Validation(format!(
            "{POLICY_APPROVAL_SHA256_ENV} must be sha256:<64 hex chars>"
        )))
    }
}

#[cfg(not(any(unix, windows)))]
fn require_operator_provenance(
    policy: &super::Policy,
    _workload_uid: u32,
) -> Result<(), PolicyError> {
    require_operator_controlled_sources(policy)
}

#[cfg(not(any(unix, windows)))]
fn require_operator_controlled_sources(_policy: &super::Policy) -> Result<(), PolicyError> {
    Err(PolicyError::Validation(
        "cannot prove operator provenance for a file-backed policy on this OS; set a \
         review-time effective-policy digest in MCP_WRIT_POLICY_APPROVAL_SHA256 or arm \
         MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 as the audited compatibility downgrade"
            .to_string(),
    ))
}

/// Windows provenance without a digest: the file and every replacement
/// component must be controlled by an administrator-class principal, with
/// no DACL write/replace grant to the invoking user. The workload token
/// carries that same user SID even inside AppContainer, so caller-owned
/// files cannot distinguish operator bytes from workload-planted bytes.
#[cfg(windows)]
fn require_operator_provenance(
    policy: &super::Policy,
    _workload_uid: u32,
) -> Result<(), PolicyError> {
    require_operator_controlled_sources(policy)
}

#[cfg(windows)]
fn require_operator_controlled_sources(policy: &super::Policy) -> Result<(), PolicyError> {
    for source in policy.source_files() {
        require_windows_operator_controlled_source(&source)?;
    }
    Ok(())
}

#[cfg(windows)]
fn require_windows_operator_controlled_source(source: &std::path::Path) -> Result<(), PolicyError> {
    let resolved = std::fs::canonicalize(source).map_err(|e| {
        PolicyError::FileRead(std::io::Error::new(
            e.kind(),
            format!(
                "policy source '{}' cannot be resolved: {e}",
                source.display()
            ),
        ))
    })?;
    require_windows_admin_controlled_chain(&resolved)
        .map_err(|e| windows_provenance_failure(source, e.to_string()))?;
    let spelled = if source.is_absolute() {
        source.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(PolicyError::FileRead)?
            .join(source)
    };
    if spelled != resolved {
        require_windows_admin_controlled_chain(&spelled)
            .map_err(|e| windows_provenance_failure(source, e.to_string()))?;
    }

    let file = std::fs::File::open(&resolved).map_err(|e| {
        PolicyError::FileRead(std::io::Error::new(
            e.kind(),
            format!(
                "policy source '{}' cannot be opened for provenance validation: {e}",
                source.display()
            ),
        ))
    })?;
    if !file.metadata().map_err(PolicyError::FileRead)?.is_file() {
        return Err(windows_provenance_failure(
            source,
            "it is not a regular file".to_string(),
        ));
    }
    let owner_trusted = crate::fspriv::handle_owner_is_trusted(&file, false)
        .map_err(|e| windows_provenance_failure(source, e.to_string()))?;
    if !owner_trusted {
        return Err(windows_provenance_failure(
            source,
            "its owner is not an administrator-class principal; a sandboxed workload running \
             under the same user account could have planted it"
                .to_string(),
        ));
    }
    let untrusted_write = crate::fspriv::handle_dacl_grants_file_write(&file, false)
        .map_err(|e| windows_provenance_failure(source, e.to_string()))?;
    if untrusted_write {
        return Err(windows_provenance_failure(
            source,
            "its DACL grants write, delete, or protection control to a non-administrator \
             principal"
                .to_string(),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn require_windows_admin_controlled_chain(path: &std::path::Path) -> std::io::Result<()> {
    let mut ancestor = path.parent();
    while let Some(parent) = ancestor {
        let owner = match crate::fspriv::path_owner_is_trusted(parent, false) {
            Ok(owner) => Some(owner),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if let Some(owner) = owner {
            if !owner {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "replacement-chain component '{}' is not owned by an administrator-class principal",
                        parent.display()
                    ),
                ));
            }
            if crate::fspriv::dir_dacl_grants_replace_rights(parent, false)? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "replacement-chain component '{}' grants replace or protection control to a non-administrator principal",
                        parent.display()
                    ),
                ));
            }
        }
        ancestor = parent.parent();
    }
    Ok(())
}

#[cfg(windows)]
fn windows_provenance_failure(source: &std::path::Path, reason: String) -> PolicyError {
    PolicyError::Validation(format!(
        "cannot prove operator provenance for policy source '{}': {reason}. Move the \
         policy and its extends/include/@file sources into an administrator-controlled \
         policy store whose owner and replacement-chain DACLs deny write and replace \
         access to the workload user, or review the effective policy and set its digest \
         in MCP_WRIT_POLICY_APPROVAL_SHA256. MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 is the \
         audited legacy-compatibility downgrade",
        source.display()
    ))
}

/// Unix provenance without a digest: root must control every file the load
/// incorporated and every directory/link component that can replace it. The
/// workload itself must not be root either — otherwise no ownership class
/// separates operator bytes from workload bytes.
#[cfg(unix)]
fn require_operator_provenance(
    policy: &super::Policy,
    workload_uid: libc::uid_t,
) -> Result<(), PolicyError> {
    require_operator_provenance_as(policy, workload_uid)
}

#[cfg(unix)]
fn require_operator_provenance_as(
    policy: &super::Policy,
    workload_uid: libc::uid_t,
) -> Result<(), PolicyError> {
    if workload_uid == 0 {
        return Err(PolicyError::Validation(
            "cannot prove operator provenance for a file-backed policy: the workload runs as \
             uid 0, so Unix ownership cannot separate operator bytes from workload bytes. Run \
             the workload as an unprivileged user with root-controlled policy sources, or set \
             a review-time effective-policy digest in MCP_WRIT_POLICY_APPROVAL_SHA256"
                .to_string(),
        ));
    }
    require_operator_controlled_sources(policy)
}

#[cfg(unix)]
fn require_operator_controlled_sources(policy: &super::Policy) -> Result<(), PolicyError> {
    use std::os::unix::fs::MetadataExt;

    for source in policy.source_files() {
        let resolved = std::fs::canonicalize(&source).map_err(|e| {
            PolicyError::FileRead(std::io::Error::new(
                e.kind(),
                format!(
                    "policy source '{}' cannot be resolved: {e}",
                    source.display()
                ),
            ))
        })?;
        let meta = std::fs::metadata(&resolved).map_err(|e| {
            PolicyError::FileRead(std::io::Error::new(
                e.kind(),
                format!(
                    "policy source '{}' cannot be inspected: {e}",
                    source.display()
                ),
            ))
        })?;
        if meta.uid() != 0 {
            return Err(provenance_failure(
                &source,
                format!(
                    "it is owned by uid {} instead of root, and a sandboxed workload \
                     running as the launcher uid could have planted it",
                    meta.uid()
                ),
            ));
        }
        require_root_controlled_chain(&resolved, &source)
            .map_err(|e| provenance_failure(&source, e.to_string()))?;
        let spelled = if source.is_absolute() {
            source.clone()
        } else {
            std::env::current_dir()
                .map_err(PolicyError::FileRead)?
                .join(&source)
        };
        if spelled != resolved {
            require_root_controlled_chain(&spelled, &source)
                .map_err(|e| provenance_failure(&source, e.to_string()))?;
        }
    }
    Ok(())
}

/// Format a Unix policy-provenance refusal with the operator actions that
/// can establish provenance. `reason` already names the precise object or
/// ownership class that failed.
#[cfg(unix)]
fn provenance_failure(source: &std::path::Path, reason: String) -> PolicyError {
    PolicyError::Validation(format!(
        "cannot prove operator provenance for policy source '{}': {reason}. Move the \
         policy and its extends/include/@file sources into a root-controlled policy \
         store whose replacement chain is not writable by the workload uid, or review \
         the effective policy and set its digest in MCP_WRIT_POLICY_APPROVAL_SHA256. \
         MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 is the audited legacy-compatibility downgrade",
        source.display()
    ))
}

/// Walk one Unix path chain — including the leaf, lexical ancestors, and
/// symlink target chains — requiring root control at every component that
/// can alter or replace the policy source. This is deliberately stricter
/// than the generic trusted-source walk: the launcher's own uid is not
/// trusted here because admitted workloads execute under that uid.
#[cfg(unix)]
fn require_root_controlled_chain(
    path: &std::path::Path,
    origin: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let mut visited = std::collections::HashSet::new();
    let mut pending = vec![(path.to_path_buf(), 0u32)];
    while let Some((current, depth)) = pending.pop() {
        let current = current.components().collect::<std::path::PathBuf>();
        let path = current.as_path();
        if depth > 40 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "too many symlink hops in the replacement chain for '{}'",
                    origin.display()
                ),
            ));
        }
        if path.as_os_str().is_empty() || !visited.insert(path.to_path_buf()) {
            continue;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if meta.uid() != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "replacement-chain link '{}' is owned by uid {} instead of root",
                            path.display(),
                            meta.uid()
                        ),
                    ));
                }
                // XNU authorizes unlink against the victim vnode's own DELETE
                // ACE before the parent directory's DELETE_CHILD ACE, and
                // APFS can store an extended ACL on a symlink object. Root
                // ownership alone therefore does not prove a non-root
                // workload cannot remove this chain component.
                #[cfg(target_os = "macos")]
                if crate::fspriv::path_acl_grants_nonroot_write(path)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "replacement-chain link '{}' has an extended ACL write or control grant",
                            path.display()
                        ),
                    ));
                }
                let target = std::fs::read_link(path)?;
                let resolved = if target.is_absolute() {
                    target
                } else {
                    match path.parent() {
                        Some(base) if !base.as_os_str().is_empty() => base.join(&target),
                        _ => target,
                    }
                };
                pending.push((resolved, depth + 1));
            }
            Ok(meta) => {
                if meta.uid() != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "replacement-chain component '{}' is owned by uid {} instead of root",
                            path.display(),
                            meta.uid()
                        ),
                    ));
                }
                let mode = meta.mode() & 0o1777;
                if mode & 0o022 != 0 && (!meta.is_dir() || mode & 0o1000 == 0) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "replacement-chain component '{}' is group/world-writable without \
                             the sticky bit",
                            path.display()
                        ),
                    ));
                }
                #[cfg(target_os = "macos")]
                if crate::fspriv::path_acl_grants_nonroot_write(path)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "replacement-chain component '{}' has an extended ACL write or \
                             control grant",
                            path.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if let Some(parent) = path.parent() {
            pending.push((parent.to_path_buf(), depth));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_policy(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("policy.kdl");
        std::fs::write(&path, "policy version=1\n").unwrap();
        path
    }

    fn load_temp_policy() -> (tempfile::TempDir, super::super::Policy) {
        let dir = crate::testutil::real_tempdir().unwrap();
        let path = write_policy(dir.path());
        let policy = super::super::loader::load_policy(&path).unwrap();
        (dir, policy)
    }

    #[test]
    fn isolated_test_helper_strips_the_same_approval_variable() {
        assert_eq!(
            crate::testutil::ISOLATED_TEST_POLICY_APPROVAL_ENV,
            POLICY_APPROVAL_SHA256_ENV
        );
    }

    #[test]
    fn approval_digest_normalization_is_strict() {
        let hex = "a".repeat(64);
        assert_eq!(
            normalize_policy_approval(&format!("sha256:{hex}")).unwrap(),
            format!("sha256:{hex}")
        );
        assert_eq!(
            normalize_policy_approval(&format!("sha256:{}", hex.to_uppercase())).unwrap(),
            format!("sha256:{hex}")
        );
        for bad in [
            "",
            "sha256:",
            &hex,
            "sha256:xyz",
            &format!("sha256:{hex}00"),
            "sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(
                normalize_policy_approval(bad).is_err(),
                "malformed approval must fail closed: {bad:?}"
            );
        }
    }

    #[test]
    fn embedded_default_policy_needs_no_file_provenance() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::embedded_default_policy_needs_no_file_provenance",
        ) {
            return;
        }
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(POLICY_APPROVAL_SHA256_ENV, "not-a-digest");
        }
        require_native_launch_policy_authority(&super::super::default_policy())
            .expect("the embedded default has no file-backed source to authenticate");
    }

    fn policy_with_sources(paths: Vec<std::path::PathBuf>) -> super::super::Policy {
        let mut source_identities = std::collections::BTreeMap::new();
        for path in &paths {
            if let Ok(resolved) = std::fs::canonicalize(path)
                && let Ok(identity) = open_source_identity(&resolved)
            {
                source_identities.insert(path.clone(), vec![identity]);
                source_identities
                    .entry(resolved)
                    .or_insert_with(|| vec![identity]);
            }
        }
        let mut policy = super::super::default_policy();
        policy.provenance = Some(std::sync::Arc::new(
            super::super::provenance::PolicyProvenance {
                sources: paths,
                source_identities,
                ..Default::default()
            },
        ));
        policy
    }

    /// A workload left at uid 0 cannot be separated from operator bytes by
    /// Unix ownership. The uid is injected here so non-root CI still
    /// exercises the refusal branch.
    #[cfg(unix)]
    #[test]
    fn root_workload_cannot_use_digestless_file_provenance() {
        let policy = policy_with_sources(vec![std::path::PathBuf::from("/etc/passwd")]);
        let err = require_operator_provenance_as(&policy, 0)
            .expect_err("a root workload shares uid 0 with every file class");
        assert!(
            err.to_string().contains("the workload runs as uid 0"),
            "{err}"
        );
    }

    /// A launcher that starts as root may use digestless filesystem
    /// provenance only when the launch plan proves the workload is demoted
    /// to a non-root uid before execution.
    #[cfg(unix)]
    #[test]
    fn nonroot_workload_may_use_digestless_file_provenance() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::nonroot_workload_may_use_digestless_file_provenance",
        ) {
            return;
        }
        let path = std::path::PathBuf::from("/etc/passwd");
        if !path.exists() {
            crate::testutil::skip_unless_required("/etc/passwd is unavailable");
            return;
        }
        require_native_launch_policy_authority_for_workload(
            &policy_with_sources(vec![path]),
            65534,
        )
        .expect("root-controlled sources are operator provenance for a non-root workload");
    }

    /// A root-owned system file stands in for the source object: the check
    /// is path/ownership provenance, not KDL parsing, so it need not be a
    /// policy document. Root-launched test containers cannot exercise the
    /// non-root launcher contract and skip.
    #[cfg(unix)]
    #[test]
    fn root_controlled_system_source_is_accepted_for_an_unprivileged_launcher() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::root_controlled_system_source_is_accepted_for_an_unprivileged_launcher",
        ) {
            return;
        }
        if crate::fspriv::running_as_root() {
            crate::testutil::skip_unless_required(
                "root-launched test process cannot exercise non-root provenance",
            );
            return;
        }
        let path = std::path::PathBuf::from("/etc/passwd");
        if !path.exists() {
            crate::testutil::skip_unless_required("/etc/passwd is unavailable");
            return;
        }
        require_native_launch_policy_authority(&policy_with_sources(vec![path]))
            .expect("a root-controlled source chain carries operator provenance");
    }

    /// A root-owned target reached through a user-controlled symlink is not
    /// a root-controlled policy store: the same-uid workload can retarget
    /// or replace the chain even though the current target is root-owned.
    #[cfg(unix)]
    #[test]
    fn root_owned_target_under_user_controlled_chain_is_rejected() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::root_owned_target_under_user_controlled_chain_is_rejected",
        ) {
            return;
        }
        if crate::fspriv::running_as_root() {
            crate::testutil::skip_unless_required(
                "root-launched test process cannot exercise non-root provenance",
            );
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let link = dir.path().join("policy-link.kdl");
        if !crate::testutil::symlink_fixture_available(std::os::unix::fs::symlink(
            "/etc/passwd",
            &link,
        )) {
            return;
        }
        let err = require_native_launch_policy_authority(&policy_with_sources(vec![link]))
            .expect_err("a root-owned target behind a user-controlled chain is replaceable");
        assert!(
            err.to_string().contains("cannot prove operator provenance"),
            "{err}"
        );
    }

    /// Lexically collapsing `symlink/..` is not kernel path resolution:
    /// the symlink is resolved first and `..` is interpreted beneath its
    /// target. Validation must therefore inspect the operator spelling's
    /// real components rather than the collapsed, nonexistent pathname.
    #[cfg(unix)]
    #[test]
    fn dotdot_after_user_symlink_is_not_lexically_collapsed_away() {
        if crate::fspriv::running_as_root() {
            crate::testutil::skip_unless_required(
                "root-owned fixture links cannot exercise a user-controlled symlink",
            );
            return;
        }
        struct LinkGuard(std::path::PathBuf);
        impl Drop for LinkGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let link = std::path::PathBuf::from(format!(
            "/tmp/mcp-writ-dotdot-chain-{}",
            uuid::Uuid::new_v4().simple()
        ));
        if !crate::testutil::symlink_fixture_available(std::os::unix::fs::symlink("/tmp", &link)) {
            return;
        }
        let _guard = LinkGuard(link.clone());
        let spelled = std::path::PathBuf::from(format!("{}/../etc/passwd", link.display()));
        assert!(
            std::fs::metadata(&spelled).is_ok(),
            "fixture spelling must resolve through the symlink: {}",
            spelled.display()
        );
        let err = require_root_controlled_chain(&spelled, &spelled).expect_err(
            "the user-controlled symlink component must remain visible to chain validation",
        );
        assert!(
            err.to_string().contains(&format!(
                "replacement-chain link '{}' is owned by",
                link.display()
            )),
            "{err}"
        );
    }

    #[test]
    fn matching_approval_digest_authorizes_a_same_owner_policy() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::matching_approval_digest_authorizes_a_same_owner_policy",
        ) {
            return;
        }
        let (_dir, policy) = load_temp_policy();
        let digest = effective_hash_for_approval(&policy).unwrap();
        // Safety: this test executes in its own process; no sibling test can
        // observe the temporary process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(POLICY_APPROVAL_SHA256_ENV, digest);
        }
        require_native_launch_policy_authority(&policy)
            .expect("an exact operator-approved effective digest must authenticate the content");
    }

    #[test]
    fn mismatched_approval_digest_refuses_the_policy() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::mismatched_approval_digest_refuses_the_policy",
        ) {
            return;
        }
        let (_dir, policy) = load_temp_policy();
        // Safety: isolated test process; see the matching-digest test.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(
                POLICY_APPROVAL_SHA256_ENV,
                format!("sha256:{}", "0".repeat(64)),
            );
        }
        let err = require_native_launch_policy_authority(&policy)
            .expect_err("a different effective policy must not pass the approved digest");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    /// The approval digest binds the *effective* policy, including schema
    /// bytes inlined from an `@file` reference. Rewriting that referenced
    /// file must invalidate the approval even when the root KDL bytes are
    /// unchanged.
    #[test]
    fn approval_digest_covers_inlined_file_schemas() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::approval_digest_covers_inlined_file_schemas",
        ) {
            return;
        }
        let dir = crate::testutil::real_tempdir().unwrap();
        let schema = dir.path().join("schema.json");
        let policy_path = dir.path().join("policy.kdl");
        std::fs::write(&schema, "{\"type\":\"object\"}\n").unwrap();
        std::fs::write(
            &policy_path,
            "policy version=2\nserver \"svc\" {\n    tool \"read\" args_schema=\"@schema.json\"\n}\n",
        )
        .unwrap();
        let load = || {
            super::super::loader::load_policy(&policy_path)
                .unwrap()
                .bind_to_server(Some("svc"))
                .unwrap()
        };
        let policy = load();
        let digest = effective_hash_for_approval(&policy).unwrap();
        // Safety: isolated test process; see the matching-digest test.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(POLICY_APPROVAL_SHA256_ENV, digest);
        }
        require_native_launch_policy_authority(&policy)
            .expect("the initial effective schema content matches the approval");

        std::fs::write(
            &schema,
            "{\"type\":\"object\",\"additionalProperties\":false}\n",
        )
        .unwrap();
        let changed = load();
        let err = require_native_launch_policy_authority(&changed)
            .expect_err("changed @file schema bytes must leave the approved effective policy");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    /// An approval variable is a specific operator decision, not one
    /// provenance mechanism among several: once present, malformed or
    /// mismatched input must fail closed rather than silently fall back
    /// to the legacy downgrade.
    #[test]
    fn malformed_or_mismatched_approval_precedes_the_downgrade() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::malformed_or_mismatched_approval_precedes_the_downgrade",
        ) {
            return;
        }
        let (_dir, policy) = load_temp_policy();
        // Safety: isolated test process; see the matching-digest test.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
            std::env::set_var(POLICY_APPROVAL_SHA256_ENV, "not-a-digest");
        }
        let err = require_native_launch_policy_authority(&policy)
            .expect_err("malformed approval must not fall back to the downgrade");
        assert!(
            err.to_string().contains("must be sha256:<64 hex chars>"),
            "{err}"
        );

        // Safety: same isolated test process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(
                POLICY_APPROVAL_SHA256_ENV,
                format!("sha256:{}", "0".repeat(64)),
            );
        }
        let err = require_native_launch_policy_authority(&policy)
            .expect_err("mismatched approval must not fall back to the downgrade");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn same_uid_owned_policy_without_digest_or_downgrade_is_refused() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::same_uid_owned_policy_without_digest_or_downgrade_is_refused",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path());
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let policy = super::super::loader::load_policy(&path).unwrap();

        let err = require_native_launch_policy_authority(&policy)
            .expect_err("same-uid ownership is not operator provenance on Unix");
        assert!(
            err.to_string().contains("cannot prove operator provenance"),
            "{err}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn same_user_owned_policy_without_digest_or_downgrade_is_refused() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::same_user_owned_policy_without_digest_or_downgrade_is_refused",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path());
        let policy = super::super::loader::load_policy(&path).unwrap();

        let err = require_native_launch_policy_authority(&policy)
            .expect_err("same-user ownership is not operator provenance on Windows");
        assert!(
            err.to_string().contains("cannot prove operator provenance"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("administrator-controlled policy store"),
            "{err}"
        );
    }

    /// An administrator-owned system file stands in for the source object:
    /// the check is path/ownership/DACL provenance, not KDL parsing, so it
    /// need not be a policy document.
    #[cfg(windows)]
    #[test]
    fn admin_controlled_system_source_is_accepted() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::admin_controlled_system_source_is_accepted",
        ) {
            return;
        }
        let Some(path) = [r"C:\Windows\system.ini", r"C:\Windows\win.ini"]
            .iter()
            .map(std::path::PathBuf::from)
            .find(|path| path.is_file())
        else {
            crate::testutil::skip_unless_required("no administrator-owned Windows system file");
            return;
        };
        require_native_launch_policy_authority(&policy_with_sources(vec![path]))
            .expect("an administrator-controlled source chain carries operator provenance");
    }

    /// Filesystem validation must apply to the object whose bytes were
    /// incorporated, not merely to a later object reusing its pathname. The
    /// compatibility downgrade accepts replaceable locations, but it is not
    /// permission to validate a different object mid-launch.
    #[test]
    fn load_time_identity_rejects_a_replaced_source_object() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::load_time_identity_rejects_a_replaced_source_object",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path());
        let policy = super::super::loader::load_policy(&path).unwrap();
        let replacement = dir.path().join("replacement.kdl");
        std::fs::write(&replacement, "policy version=2\n").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        }

        let err = require_native_launch_policy_authority(&policy)
            .expect_err("pathname reuse must not stand in for the loaded object");
        assert!(
            err.to_string()
                .contains("no longer names the filesystem object whose bytes were loaded"),
            "{err}"
        );
    }

    /// `@file` schema documents incorporated into the effective policy
    /// carry the same load-time object identity as the root KDL source.
    #[test]
    fn load_time_identity_covers_inlined_schema_files() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::load_time_identity_covers_inlined_schema_files",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let schema = dir.path().join("schema.json");
        let policy_path = dir.path().join("policy.kdl");
        std::fs::write(&schema, "{\"type\":\"object\"}\n").unwrap();
        std::fs::write(
            &policy_path,
            "policy version=2\nserver \"svc\" {\n    tool \"read\" args_schema=\"@schema.json\"\n}\n",
        )
        .unwrap();
        let policy = super::super::loader::load_policy(&policy_path).unwrap();
        let replacement = dir.path().join("schema replacement.json");
        std::fs::write(&replacement, "{\"type\":\"object\"}\n").unwrap();
        std::fs::remove_file(&schema).unwrap();
        std::fs::rename(&replacement, &schema).unwrap();
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        }

        let err = require_native_launch_policy_authority(&policy)
            .expect_err("a replaced @file schema object must not validate by pathname");
        assert!(
            err.to_string()
                .contains("no longer names the filesystem object whose bytes were loaded")
                && err.to_string().contains("schema.json"),
            "{err}"
        );
    }

    /// Each recorded spelling carries the identity loaded through that
    /// spelling. Repointing a source link at another file that also
    /// participated in the composition must not satisfy validation with
    /// the wrong object's identity.
    #[cfg(unix)]
    #[test]
    fn load_time_identity_is_bound_to_each_source_spelling() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::load_time_identity_is_bound_to_each_source_spelling",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let incorporated = dir.path().join("incorporated.kdl");
        std::fs::write(&incorporated, "policy version=2\n").unwrap();
        let target = dir.path().join("target.kdl");
        std::fs::write(&target, "include \"incorporated.kdl\"\npolicy version=2\n").unwrap();
        let link = dir.path().join("policy-link.kdl");
        if !crate::testutil::symlink_fixture_available(std::os::unix::fs::symlink(&target, &link)) {
            return;
        }
        let policy = super::super::loader::load_policy(&link).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&incorporated, &link).unwrap();
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        }

        let err = require_native_launch_policy_authority(&policy)
            .expect_err("another incorporated object's identity must not validate this spelling");
        assert!(
            err.to_string()
                .contains("no longer names the filesystem object whose bytes were loaded"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn replaceable_paths_downgrade_preserves_legacy_acceptance() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::replaceable_paths_downgrade_preserves_legacy_acceptance",
        ) {
            return;
        }
        let Some(dir) = crate::testutil::restricted_tempdir() else {
            crate::testutil::skip_unless_required("no write-restricted root for policy fixture");
            return;
        };
        let path = write_policy(dir.path());
        let policy = super::super::loader::load_policy(&path).unwrap();
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        }
        require_native_launch_policy_authority(&policy)
            .expect("the documented replaceable-path downgrade keeps legacy source trust");
    }

    /// The audit inference names exactly the branch the fail-closed gate
    /// would have admitted: no file sources need none, a present approval
    /// variable means the digest matched (a mismatch aborts the launch
    /// first), the armed downgrade is what waived provenance, and
    /// otherwise operator-controlled filesystem provenance stood.
    #[test]
    fn authority_method_reports_the_admitting_branch() {
        if crate::testutil::run_in_isolated_test_process(
            "policy::authority::tests::authority_method_reports_the_admitting_branch",
        ) {
            return;
        }
        assert_eq!(
            authority_method(&super::super::default_policy()),
            None,
            "the embedded default has no file-backed source to authenticate"
        );
        let (_dir, policy) = load_temp_policy();
        assert_eq!(
            authority_method(&policy),
            Some("store"),
            "clean environment: operator-controlled provenance is what stood"
        );
        // Safety: isolated test process; no sibling test can observe this
        // process-environment mutation.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1");
        }
        assert_eq!(
            authority_method(&policy),
            Some("downgrade"),
            "an armed downgrade is the admitting branch even over a sound store"
        );
        // Safety: same isolated test process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            std::env::set_var(
                POLICY_APPROVAL_SHA256_ENV,
                format!("sha256:{}", "0".repeat(64)),
            );
        }
        assert_eq!(
            authority_method(&policy),
            Some("digest"),
            "the digest branch is evaluated first, so a present variable means it matched"
        );
    }
}
