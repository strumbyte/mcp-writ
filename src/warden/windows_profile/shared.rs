//! File grants that the containers of one server use together.
//!
//! Each has a capability SID of its own. The entries name that SID, and it is
//! in the token of the containers that have the grant and of no other. So a
//! folder gets its entries once, however many processes use it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use super::*;
use crate::enforcement::FsAccess;
use crate::policy::isolation::carve::Piece;

/// What a grant gives. Grants that agree in all of it are one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::warden) struct GrantKey {
    /// Links resolved.
    pub(in crate::warden) path: PathBuf,
    pub(in crate::warden) access: FsAccess,
    /// What gets an entry, if not the whole range. A process that scans later
    /// may find more, and one with another deny may want less.
    pub(in crate::warden) pieces: Option<Vec<Piece>>,
}

/// What the report should say, and whether every entry was written.
pub(in crate::warden) type GrantNote = Option<(String, bool)>;

/// Revokes its entries when the last container lets go of it.
pub(in crate::warden) struct SharedGrant {
    /// Not touched before then.
    entries: AppContainerSandbox,
    /// A failed entry leaves its place closed, and is not tried again.
    note: Result<GrantNote, String>,
}

// SAFETY: the one raw pointer in it is the SID, which it owns, and which
// neither changes nor belongs to a thread. Everything else is only read while
// the grant is shared.
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe impl Send for SharedGrant {}
// SAFETY: as above.
// nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
unsafe impl Sync for SharedGrant {}

impl SharedGrant {
    pub(super) fn sid(&self) -> &OwnedSid {
        let sid = self.entries.grant_sid.as_ref();
        sid.expect("made by for_shared_grant and still in use")
    }

    pub(super) fn record_gap(&self) -> Option<String> {
        self.entries.record_gap.get().cloned()
    }
}

/// The shared grants of one session. It does not keep them: a grant goes with
/// the last process that uses it.
#[derive(Default)]
pub(crate) struct SharedGrants(Mutex<Vec<(GrantKey, Weak<SharedGrant>)>>);

impl SharedGrants {
    /// The grant for `key`, written now unless a running container has it.
    pub(super) fn obtain(
        &self,
        key: GrantKey,
        write: impl FnOnce(&mut AppContainerSandbox) -> Result<GrantNote, WardenError>,
    ) -> Result<(Arc<SharedGrant>, Result<GrantNote, String>), WardenError> {
        // Held while the entries are written: whoever wants the same grant
        // must not start before they are there.
        let mut known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        known.retain(|(_, grant)| grant.strong_count() > 0);
        if let Some(grant) = known
            .iter()
            .find(|(other, _)| *other == key)
            .and_then(|(_, grant)| grant.upgrade())
        {
            let note = grant.note.clone();
            return Ok((grant, note));
        }
        let mut entries = AppContainerSandbox::for_shared_grant()?;
        let note = match write(&mut entries) {
            Ok(note) => Ok(note),
            // The approved object is another one now: nothing may start.
            Err(
                e @ WardenError::SandboxSetup {
                    stage: SandboxStage::Policy,
                    ..
                },
            ) => return Err(e),
            Err(e) => Err(e.to_string()),
        };
        // The files must stay replaceable, as in a grant of one container.
        entries.park_propagated_pins();
        let grant = Arc::new(SharedGrant { entries, note });
        known.push((key, Arc::downgrade(&grant)));
        let note = grant.note.clone();
        Ok((grant, note))
    }
}

/// Let go of `grants`. Those that nobody else uses are revoked; what cannot
/// be revoked now is reported and retried in the background.
pub(super) fn release(grants: Vec<Arc<SharedGrant>>) -> Result<(), String> {
    let mut errors = Vec::new();
    for mut grant in grants.into_iter().filter_map(Arc::into_inner) {
        let entries = &mut grant.entries;
        if let Err(e) = entries
            .revoke_filesystem_grants()
            .and_then(|()| entries.delete_profile())
        {
            errors.push(e);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(", "))
    }
}
