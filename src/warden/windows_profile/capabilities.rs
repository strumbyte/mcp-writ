//! Capability SIDs and LPAC policy detection.

use super::*;
use crate::execution::TargetOs;
use crate::policy::isolation::network;

/// SE_GROUP_ENABLED attribute for SID_AND_ATTRIBUTES.
pub(super) const SE_GROUP_ENABLED: u32 = 0x0000_0004;

/// Maximum SID size for well-known SID allocation.
pub(super) const MAX_SID_SIZE: usize = 68;

/// Largest ACL length `InitializeAcl` can represent: `AclSize` is a u16
/// and the length passed to `InitializeAcl` must be DWORD-aligned.
pub(super) const MAX_DWORD_ALIGNED_ACL_SIZE: usize = (u16::MAX as usize) & !3;

/// Generic access rights for ACL manipulation.
pub(super) const GENERIC_READ: u32 = 0x8000_0000;

#[allow(dead_code)]
pub(super) const GENERIC_WRITE: u32 = 0x4000_0000;

pub(super) const GENERIC_EXECUTE: u32 = 0x2000_0000;

pub(super) const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;

pub(super) const FILE_TRAVERSE: u32 = 0x0000_0020;

pub(super) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;

pub(super) const FILE_WRITE_DATA: u32 = 0x0000_0002;

pub(super) const FILE_APPEND_DATA: u32 = 0x0000_0004;

pub(super) const FILE_WRITE_EA: u32 = 0x0000_0010;

pub(super) const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;

pub(super) const DELETE: u32 = 0x0001_0000;

pub(super) const SYNCHRONIZE: u32 = 0x0010_0000;

/// Data-plane write without WRITE_DAC / WRITE_OWNER (not GENERIC_ALL).
pub(super) const FILE_DATA_WRITE: u32 = GENERIC_READ
    | GENERIC_EXECUTE
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | SYNCHRONIZE;

/// Maps policy-level capability names to well-known SID types.
pub(super) struct CapabilityEntry {
    name: &'static str,
    sid_type: WELL_KNOWN_SID_TYPE,
}

/// Well-known AppContainer capabilities.
pub(super) const KNOWN_CAPABILITIES: &[CapabilityEntry] = &[
    CapabilityEntry {
        name: "internetClient",
        sid_type: WinCapabilityInternetClientSid,
    },
    CapabilityEntry {
        name: "internetClientServer",
        sid_type: WinCapabilityInternetClientServerSid,
    },
    CapabilityEntry {
        name: "privateNetworkClientServer",
        sid_type: WinCapabilityPrivateNetworkClientServerSid,
    },
];

/// Map a capability name to its well-known SID type.
pub(super) fn lookup_capability(name: &str) -> Option<WELL_KNOWN_SID_TYPE> {
    KNOWN_CAPABILITIES
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.sid_type)
}

/// Determine which capabilities a policy requires.
pub(in crate::warden) fn capabilities_for_policy(policy: &Policy) -> Vec<&'static str> {
    let mut caps = Vec::new();
    // With one it could go around its proxy.
    if network::proxied(policy, TargetOs::Windows) {
        return caps;
    }

    // Fine-grained host allowlists are not enforceable by AppContainer.
    // Validation rejects that combination on Windows; do not grant Internet
    // when deny_all_others is set, even if `allowed` is nonempty.
    // `deny_all_others` + `allow_listen` selects no network capability —
    // with no capability SIDs the container has no non-loopback network
    // access at all. This is capability SELECTION only, not launch support:
    // `spawn_sandboxed` refuses the combination because the only loopback
    // exemption this backend installs (`LoopbackExempt -a`) applies to
    // client-outbound loopback, not inbound host access to the listener,
    // and the direction-correct server-inbound mode is not implemented.
    if !policy.network.outbound.deny_all_others {
        caps.push("internetClient");
        // Windows has no client-only private-network capability: this SID
        // is inherently bidirectional, but it is also the only AppContainer
        // capability that keeps private-network outbound open on a
        // private-profile interface. This is capability selection only, not
        // an enforceable ingress boundary: `spawn_sandboxed` rejects
        // unrestricted egress when the policy forbids listening because no
        // client-only private-network capability or independent ingress
        // filter exists on this backend.
        caps.push("privateNetworkClientServer");
        if policy.network.inbound.allow_listen {
            caps.push("internetClientServer");
        }
    }

    caps
}

/// Revision 1, ten sub-authorities, authority 15, then 3 and 1024.
const GRANT_SID_HEAD: [u8; 16] = [1, 10, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 0, 4, 0, 0];

/// A heap-allocated SID buffer whose lifetime is managed by Rust.
///
/// Used for capability SIDs.
/// The backing `Vec<u8>` owns the memory; `as_psid()` returns a borrowed pointer.
pub(super) struct OwnedSid {
    pub(super) buffer: Vec<u8>,
}

impl OwnedSid {
    /// Create a well-known SID by type.
    pub(super) fn from_well_known(sid_type: WELL_KNOWN_SID_TYPE) -> Result<Self, WardenError> {
        let mut buffer = vec![0u8; MAX_SID_SIZE];
        let mut size = MAX_SID_SIZE as u32;

        // Safety: CreateWellKnownSid writes into our buffer up to `size` bytes.
        // We pre-allocate MAX_SID_SIZE which is the documented maximum.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CreateWellKnownSid(
                sid_type,
                None,
                Some(PSID(buffer.as_mut_ptr().cast())),
                &mut size,
            )
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("CreateWellKnownSid (call): {e}"),
                )
            })?;
        }

        buffer.truncate(size as usize);
        Ok(OwnedSid { buffer })
    }

    /// A capability no other launch has: `S-1-15-3-1024-` and 256 random
    /// bits. Windows derives the ones it makes from names in this form.
    pub(super) fn of_our_own() -> std::io::Result<Self> {
        let random = journal::random_bytes()?;
        Ok(OwnedSid {
            buffer: [&GRANT_SID_HEAD[..], &random].concat(),
        })
    }

    /// The SID [`Self::of_our_own`] made, read back from a record.
    pub(super) fn recorded(bytes: &[u8]) -> Option<Self> {
        let ours = bytes.len() == GRANT_SID_HEAD.len() + 32 && bytes.starts_with(&GRANT_SID_HEAD);
        ours.then(|| OwnedSid {
            buffer: bytes.to_vec(),
        })
    }

    /// The `S-1-…` form.
    #[cfg(test)]
    pub(super) fn text(&self) -> Option<String> {
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

        let mut text = windows::core::PWSTR::null();
        // SAFETY: `self` outlives the conversion; the returned PWSTR is a
        // LocalAlloc-owned buffer freed below.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            ConvertSidToStringSidW(self.as_psid(), &mut text).ok()?;
            let sid = text.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            sid
        }
    }

    /// Return a PSID pointer into this buffer.
    ///
    /// The pointer is valid as long as `self` is alive.
    pub(super) fn as_psid(&self) -> PSID {
        PSID(self.buffer.as_ptr() as *mut c_void)
    }
}

/// The string form of the well-known SID a capability name maps to, or
/// `None` when the name is not a known capability. Tests derive the
/// expected token-group SIDs from this production mapping rather than
/// hardcoding `S-1-15-3-*` strings, so the assertion and the launch can
/// never drift apart.
#[cfg(test)]
pub(in crate::warden) fn capability_sid_string(name: &str) -> Option<String> {
    OwnedSid::from_well_known(lookup_capability(name)?)
        .ok()?
        .text()
}

/// Whether LPAC mode is opted into — `MCP_WRIT_WINDOWS_LPAC` must equal
/// exactly `1`. Shared by the child-process configuration and the launch
/// report's `os.process` reason so the two cannot disagree.
pub(crate) fn lpac_enabled() -> bool {
    std::env::var("MCP_WRIT_WINDOWS_LPAC").as_deref() == Ok("1")
}
