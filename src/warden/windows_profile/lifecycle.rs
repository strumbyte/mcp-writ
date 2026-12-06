//! Profile teardown, deferred deletion, and grant revocation.

use super::acl::*;
use super::tree::*;
use super::*;

pub(super) fn revoke_objects(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
) -> Result<(), String> {
    let mut revoked = vec![false; grants.len()];
    let mut errors = Vec::new();
    for (grant, removed) in grants.iter().zip(&mut revoked).rev() {
        let lock = match lock_acl_with_timeout(timeout_ms) {
            Ok(lock) => lock,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
                break;
            }
        };
        match revoke_granted_aces(grant, sid, &lock) {
            Ok(()) => *removed = true,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
            }
        }
    }

    // An overlapping explicit grant may legitimately supply inherited ACEs
    // below another grant. Verify only after removing all own explicit ACEs.
    // Protected descendants are the one shape a root propagation retry cannot
    // repair by itself: once the root ACE is gone, Windows still refuses to
    // carry the removal across SE_DACL_PROTECTED. Give those regions one
    // object-local repair pass in the same cleanup invocation, then retry the
    // root propagation so ordinary unprotected descendants keep the normal
    // inheritance path. The retry is verification-gated — a repair/write
    // error matters only when the grant still cannot be proven clean.
    let mut repair_candidates = Vec::new();
    let mut initially_clean = vec![false; grants.len()];
    for (index, grant) in grants.iter().enumerate() {
        if !revoked[index] {
            continue;
        }
        if verify_propagated_revoke(grant, sid).is_err() {
            repair_candidates.push(index);
        } else {
            initially_clean[index] = true;
        }
    }
    let mut retry_details = vec![Vec::new(); grants.len()];
    for index in repair_candidates.into_iter().rev() {
        let grant = &grants[index];
        let lock = match lock_acl_with_timeout(timeout_ms) {
            Ok(lock) => lock,
            Err(e) => {
                retry_details[index].push(format!("protected ACE repair lock: {e}"));
                break;
            }
        };
        if let Err(e) = repair_protected_retained_aces(grant, sid, &lock) {
            retry_details[index].push(format!("protected ACE repair: {e}"));
        }
        if let Err(e) = revoke_granted_aces(grant, sid, &lock) {
            retry_details[index].push(format!("root revoke retry: {e}"));
        }
    }

    let mut remove = vec![false; grants.len()];
    for (index, grant) in grants.iter().enumerate() {
        if !revoked[index] {
            continue;
        }
        if initially_clean[index] {
            remove[index] = true;
            continue;
        }
        match verify_propagated_revoke(grant, sid) {
            Ok(()) => remove[index] = true,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
                for detail in &retry_details[index] {
                    errors.push(format!("{}: {detail}", grant.path.display()));
                }
            }
        }
    }
    let mut index = 0;
    grants.retain(|_| {
        let keep = !remove[index];
        index += 1;
        keep
    });
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}

/// Owns the original allocation and pinned objects after synchronous cleanup
/// encounters an obstruction. Only the cleanup worker can access them.
pub(super) struct DeferredProfile {
    pub(super) name: String,
    pub(super) sid: PSID,
    pub(super) grants: Vec<GrantedObject>,
}

// SAFETY: the SID is uniquely owned, immutable, and has no thread affinity.
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe impl Send for DeferredProfile {}

pub(super) fn delete_owned_profile(name: &str) -> Result<(), String> {
    // Windows also returns success for a profile that is already absent.
    // Every failure leaves its status undetermined and requires another try.
    // SAFETY: the name identifies this launch's uniquely owned profile.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { DeleteAppContainerProfile(&HSTRING::from(name)) }
        .map_err(|e| format!("DeleteAppContainerProfile('{name}'): {e}"))
}

impl DeferredProfile {
    pub(super) fn release_or_defer(self, foreground_wait: std::time::Duration) {
        let label = self.name.clone();
        let (first, observed) = std::sync::mpsc::channel();
        super::super::cleanup_executor::defer_windows_cleanup(move || {
            self.finish(Some(first));
        });
        if matches!(
            observed.recv_timeout(foreground_wait),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            tracing::warn!(
                "AppContainer '{label}' cleanup still pending after {foreground_wait:?}"
            );
        }
    }

    pub(super) fn finish(mut self, mut receipt: Option<std::sync::mpsc::Sender<()>>) -> bool {
        let mut previous = None;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut storage_error = None;
        let mut completed = false;
        loop {
            let result = revoke_objects(&mut self.grants, self.sid, 250)
                .and_then(|()| delete_owned_profile(&self.name));
            let Err(error) = result else {
                completed = true;
                break;
            };
            if previous.as_ref() != Some(&error) {
                tracing::error!("AppContainer '{}' cleanup deferred: {error}", self.name);
                previous = Some(error);
            }
            // A reported failure returns control to the caller. This worker
            // and its exit registration retain the SID and remaining grants.
            drop(receipt.take());
            if std::time::Instant::now() >= deadline && recovery::host_cli() {
                match recovery::record(&self) {
                    Ok(path) => {
                        eprintln!(
                            "AppContainer '{}' cleanup is unresolved and recorded for the next host invocation in {}",
                            self.name,
                            path.display()
                        );
                        super::super::cleanup_executor::record_durable_recovery();
                        break;
                    }
                    Err(e) => {
                        let error = e.to_string();
                        if storage_error.as_ref() != Some(&error) {
                            eprintln!(
                                "AppContainer '{}' cleanup must stay in this process: {error}",
                                self.name
                            );
                            storage_error = Some(error);
                        }
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        // SAFETY: the creator transferred its unique profile name and SID.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let _ = FreeSid(self.sid);
        }
        completed
    }
}

impl Drop for AppContainerSandbox {
    fn drop(&mut self) {
        if self.container_sid.0.is_null() {
            return;
        }
        if !self.profile_deleted || !self.granted_objects.is_empty() {
            self.take_profile_owner()
                .release_or_defer(std::time::Duration::from_secs(5));
            return;
        }

        // Safety: FreeSid releases the SID allocated by CreateAppContainerProfile.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if !self.container_sid.0.is_null() {
                let _ = FreeSid(self.container_sid);
            }
        }
    }
}
