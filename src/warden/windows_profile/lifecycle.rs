//! Profile teardown, deferred deletion, and grant revocation.

use super::acl::*;
use super::tree::*;
use super::*;

pub(super) fn revoke_objects(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
) -> Result<(), String> {
    revoke_objects_impl(grants, sid, timeout_ms, 0, false)
}

pub(super) fn revoke_objects_with_resource_overhead(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
    resource_overhead: usize,
) -> Result<(), String> {
    revoke_objects_impl(grants, sid, timeout_ms, resource_overhead, false)
}

/// Recovery records may contain a recursive root plus recursive evidence
/// directories inside it. Reuse only identities whose subtrees a completed
/// sweep/verification actually entered: entries outside that completed work
/// retain their independent moved-directory fallback.
pub(super) fn revoke_objects_reusing_completed_work(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
) -> Result<(), String> {
    revoke_objects_impl(grants, sid, timeout_ms, 0, true)
}

fn completed_work_covers(
    grant: &GrantedObject,
    coverage: &std::collections::HashSet<(u64, u64)>,
) -> bool {
    coverage.contains(&grant.identity)
        && grant
            .propagation_evidence
            .iter()
            .all(|identity| coverage.contains(identity))
}

fn revoke_objects_impl(
    grants: &mut Vec<GrantedObject>,
    sid: PSID,
    timeout_ms: u32,
    resource_overhead: usize,
    reuse_completed_work: bool,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for grant in grants.iter_mut() {
        if let Err(e) = recovery::unpark_propagated(grant, sid) {
            errors.push(format!("{}: {e}", grant.path.display()));
        }
    }
    let pin_count = grants.iter().map(|grant| grant.propagated.len()).sum();
    let mut resources =
        RetainedGrantResourceAccount::new(resource_overhead + grants.len(), pin_count);
    let mut revoked = vec![false; grants.len()];
    let mut removed_coverage = std::collections::HashSet::new();
    let mut verified_coverage = std::collections::HashSet::new();
    for (grant, removed) in grants.iter_mut().zip(&mut revoked).rev() {
        if reuse_completed_work
            && grant.propagates
            && completed_work_covers(grant, &removed_coverage)
        {
            *removed = true;
            continue;
        }
        let lock = match lock_acl_with_timeout(timeout_ms) {
            Ok(lock) => lock,
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
                break;
            }
        };
        let mut completed = std::collections::HashSet::new();
        let coverage = if reuse_completed_work {
            Some(&mut completed)
        } else {
            None
        };
        match revoke_granted_aces(grant, sid, &lock, coverage, &mut resources) {
            Ok(()) => {
                *removed = true;
                if reuse_completed_work && grant.propagates {
                    removed_coverage.extend(completed);
                    removed_coverage.insert(grant.identity);
                }
            }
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
    for (index, grant) in grants.iter().enumerate().rev() {
        if !revoked[index] {
            continue;
        }
        if reuse_completed_work
            && grant.propagates
            && completed_work_covers(grant, &verified_coverage)
        {
            initially_clean[index] = true;
            continue;
        }
        let mut completed = std::collections::HashSet::new();
        let coverage = if reuse_completed_work {
            Some(&mut completed)
        } else {
            None
        };
        if verify_propagated_revoke_with_coverage(grant, sid, coverage).is_err() {
            repair_candidates.push(index);
        } else {
            initially_clean[index] = true;
            if reuse_completed_work && grant.propagates {
                verified_coverage.extend(completed);
                verified_coverage.insert(grant.identity);
            }
        }
    }
    let mut retry_details = vec![Vec::new(); grants.len()];
    for index in repair_candidates.into_iter() {
        let grant = &mut grants[index];
        let lock = match lock_acl_with_timeout(timeout_ms) {
            Ok(lock) => lock,
            Err(e) => {
                retry_details[index].push(format!("protected ACE repair lock: {e}"));
                break;
            }
        };
        if let Err(e) = repair_protected_retained_aces(grant, sid, &lock, &mut resources) {
            retry_details[index].push(format!("protected ACE repair: {e}"));
        }
        if let Err(e) = revoke_granted_aces(grant, sid, &lock, None, &mut resources) {
            retry_details[index].push(format!("root revoke retry: {e}"));
        }
    }

    let mut remove = vec![false; grants.len()];
    for (index, grant) in grants.iter().enumerate().rev() {
        if !revoked[index] {
            continue;
        }
        if initially_clean[index]
            || (reuse_completed_work
                && grant.propagates
                && completed_work_covers(grant, &verified_coverage))
        {
            remove[index] = true;
            continue;
        }
        let mut completed = std::collections::HashSet::new();
        let coverage = if reuse_completed_work {
            Some(&mut completed)
        } else {
            None
        };
        match verify_propagated_revoke_with_coverage(grant, sid, coverage) {
            Ok(()) => {
                remove[index] = true;
                if reuse_completed_work && grant.propagates {
                    verified_coverage.extend(completed);
                    verified_coverage.insert(grant.identity);
                }
            }
            Err(e) => {
                errors.push(format!("{}: {e}", grant.path.display()));
                for detail in &retry_details[index] {
                    errors.push(format!("{}: {detail}", grant.path.display()));
                }
            }
        }
    }
    let mut index = 0;
    grants.retain(|grant| {
        let keep = !remove[index] || !grant.parked.is_empty();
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
    /// Holds `sid` where that is not a profile's.
    pub(super) grant_sid: Option<OwnedSid>,
    /// What this profile uses together with others. Let go of last.
    pub(super) shared: Vec<std::sync::Arc<SharedGrant>>,
    pub(super) grants: Vec<GrantedObject>,
    pub(super) journal: Option<journal::GrantJournal>,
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

const FIRST_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

/// How long one deferred cleanup pass may queue for the ACL mutex. The first
/// pass answers a waiting caller and stays short. Later ones keep their place
/// in the queue for what is left of the budget: giving up early and sleeping
/// can miss every turn while other launches use the mutex. A pass ends at its
/// first timed-out wait, so this does not add up over the grants.
fn deferred_lock_wait(first: bool, left: std::time::Duration) -> u32 {
    let wait = if first {
        FIRST_LOCK_WAIT
    } else {
        left.max(FIRST_LOCK_WAIT)
    };
    u32::try_from(wait.as_millis()).unwrap_or(ACL_LOCK_WAIT_TIMEOUT_MS)
}

impl DeferredProfile {
    pub(super) fn grantee(&self) -> recovery::Grantee<'_> {
        match &self.grant_sid {
            Some(sid) => recovery::Grantee::Sid(&sid.buffer),
            None => recovery::Grantee::Profile(&self.name),
        }
    }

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

    fn discard_journal(&mut self) {
        if let Some(journal) = self.journal.take() {
            journal.discard();
        }
    }

    /// Hand the remaining cleanup to the next host invocation. The record
    /// names everything the journal does, and the evidence cleanup has found
    /// since, so it replaces the journal.
    pub(super) fn record_for_next_launch(&mut self) -> std::io::Result<PathBuf> {
        let path = recovery::record(self)?;
        self.discard_journal();
        Ok(path)
    }

    pub(super) fn finish(mut self, mut receipt: Option<std::sync::mpsc::Sender<()>>) -> bool {
        let mut previous = None;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut storage_error = None;
        let mut completed = false;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let lock_wait = deferred_lock_wait(previous.is_none(), left);
            let result = revoke_objects(&mut self.grants, self.sid, lock_wait).and_then(|()| {
                match self.grant_sid {
                    Some(_) => Ok(()),
                    None => delete_owned_profile(&self.name),
                }
            });
            let Err(error) = result else {
                self.discard_journal();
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
                match self.record_for_next_launch() {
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
        // The last user of a shared grant defers its cleanup in turn.
        drop(std::mem::take(&mut self.shared));
        if self.grant_sid.is_none() {
            // SAFETY: the creator transferred its unique profile name and SID.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                let _ = FreeSid(self.sid);
            }
        }
        completed
    }
}

impl Drop for AppContainerSandbox {
    fn drop(&mut self) {
        if self.container_sid.0.is_null() {
            return;
        }
        if !self.profile_deleted || !self.granted_objects.is_empty() || self.journal.is_some() {
            self.take_profile_owner()
                .release_or_defer(std::time::Duration::from_secs(5));
            return;
        }

        // Safety: FreeSid releases the SID allocated by CreateAppContainerProfile.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if self.grant_sid.is_none() {
                let _ = FreeSid(self.container_sid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::deferred_lock_wait;
    use std::time::Duration;

    #[test]
    fn retries_queue_for_the_rest_of_the_cleanup_budget() {
        assert_eq!(deferred_lock_wait(true, Duration::from_secs(5)), 250);
        assert_eq!(deferred_lock_wait(false, Duration::from_millis(3700)), 3700);
        assert_eq!(deferred_lock_wait(false, Duration::ZERO), 250);
    }
}
