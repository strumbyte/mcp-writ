//! Retain an obstructed host CLI cleanup across process exit. The held NTFS object supplies
//! its volume GUID and file reference. Recovery reopens by those identifiers
//! and checks the identity again before changing an ACL. Guest shares have no such proof.
use super::{
    DeferredProfile, GrantedObject, acl_object_identity, delete_owned_profile, revoke_objects,
};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::FreeSid;
use windows::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::HSTRING;

static HOST: AtomicBool = AtomicBool::new(false);
const MAX_RECORD: usize = 16 * 1024 * 1024;
const MAGIC: &[u8] = b"mcp-writ ACL recovery 1\n";

pub(super) fn host_cli() -> bool {
    HOST.load(Ordering::Relaxed)
}

fn private_directory(create: bool) -> io::Result<PathBuf> {
    // SAFETY: Shell32 returns an allocated NUL-terminated known-folder path.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let base = unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None)?;
        let base = std::ffi::OsString::from_wide(path.as_wide());
        CoTaskMemFree(Some(path.0.cast()));
        PathBuf::from(base)
    };
    let dir = base.join("mcp-writ-appcontainer-recovery");
    if !create && !dir.try_exists()? {
        return Err(io::ErrorKind::NotFound.into());
    }
    // The ordinary replaceable-path opt-out does not apply to this store.
    crate::fspriv::require_no_reparse_ancestors(&base)?;
    for parent in base.ancestors() {
        if !crate::fspriv::path_owner_is_trusted(parent, true)?
            || crate::fspriv::dir_dacl_grants_replace_rights(parent, true)?
        {
            return Err(io::Error::other(format!(
                "untrusted recovery ancestor {}",
                parent.display()
            )));
        }
    }
    if create {
        match std::fs::create_dir(&dir) {
            Ok(()) => crate::fspriv::restrict_owner_only(&dir)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    crate::fspriv::require_no_reparse_ancestors(&dir)?;
    let md = std::fs::symlink_metadata(&dir)?;
    if !md.is_dir()
        || md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || !crate::fspriv::path_owner_is_trusted(&dir, true)?
        || crate::fspriv::dir_dacl_grants_replace_rights(&dir, true)?
    {
        return Err(io::Error::other(
            "untrusted AppContainer recovery directory",
        ));
    }
    Ok(dir)
}

/// DPAPI binds the contents and their integrity check to this Windows user.
fn protect(input: &[u8], encode: bool) -> io::Result<Vec<u8>> {
    let data = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len()).map_err(io::Error::other)?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: data is read-only for both APIs, and the system-allocated result
    // stays live until copied. Both paths free it using LocalFree.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if encode {
            CryptProtectData(
                &data,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )?;
        } else {
            CryptUnprotectData(
                &data,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )?;
        }
        let bytes = if output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        LocalFree(Some(HLOCAL(output.pbData.cast())));
        Ok(bytes)
    }
}

#[derive(Clone, Debug)]
struct GrantId {
    volume: uuid::Uuid,
    identity: (u64, u64),
    propagates: bool,
}

fn verify_ntfs(file: &File, expected_serial: u64) -> io::Result<()> {
    let mut fs_name = [0u16; 32];
    let mut serial = 0;
    // SAFETY: the mounted volume and all fixed-size out buffers are live.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetVolumeInformationByHandleW(
            HANDLE(file.as_raw_handle()),
            None,
            Some(&mut serial),
            None,
            None,
            Some(&mut fs_name),
        )
    }?;
    let len = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    if u64::from(serial) != expected_serial || String::from_utf16_lossy(&fs_name[..len]) != "NTFS" {
        return Err(io::Error::other(
            "recovery requires the original local NTFS volume",
        ));
    }
    Ok(())
}

impl GrantId {
    fn from_pin(grant: &GrantedObject) -> io::Result<Self> {
        if acl_object_identity(&grant.file) != Some(grant.identity) {
            return Err(io::Error::other("original ACL pin identity is unavailable"));
        }
        verify_ntfs(&grant.file, grant.identity.0)?;
        let mut path = vec![0u16; 32768];
        // SAFETY: the buffer and original pin stay live through the query.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let len = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(grant.file.as_raw_handle()),
                &mut path,
                GETFINALPATHNAMEBYHANDLE_FLAGS(VOLUME_NAME_GUID.0 | FILE_NAME_OPENED.0),
            )
        } as usize;
        if len == 0 || len >= path.len() {
            return Err(io::Error::last_os_error());
        }
        let volume = String::from_utf16_lossy(&path[..len]);
        let guid = volume
            .strip_prefix(r"\\?\Volume{")
            .and_then(|p| p.split_once("}\\"))
            .map(|(id, _)| id)
            .ok_or_else(|| io::Error::other("grant has no local volume GUID"))?;
        Ok(Self {
            volume: guid.parse().map_err(io::Error::other)?,
            identity: grant.identity,
            propagates: grant.propagates,
        })
    }

    fn reopen(&self) -> io::Result<Option<GrantedObject>> {
        let path = PathBuf::from(format!(r"\\?\Volume{{{}}}\", self.volume));
        let volume = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
            .open(path)?;
        verify_ntfs(&volume, self.identity.0)?;
        let id = FILE_ID_DESCRIPTOR {
            dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: self.identity.1 as i64,
            },
        };
        // SAFETY: OpenFileById binds this NTFS file reference, including its
        // sequence number, on the checked volume. We own the returned handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let file = unsafe {
            match OpenFileById(
                HANDLE(volume.as_raw_handle()),
                &id,
                READ_CONTROL.0 | WRITE_DAC.0 | FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ) {
                Ok(handle) => File::from_raw_handle(handle.0),
                Err(e)
                    if e.code()
                        == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND.to_hresult() =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            }
        };
        if acl_object_identity(&file) != Some(self.identity) {
            return Err(io::Error::other("reopened ACL grant identity differs"));
        }
        let path = crate::fspriv::real_path_of(&file)?;
        Ok(Some(GrantedObject {
            file,
            path,
            identity: self.identity,
            propagates: self.propagates,
        }))
    }
}

pub(super) fn record(profile: &DeferredProfile) -> io::Result<PathBuf> {
    let mut data = MAGIC.to_vec();
    let name = profile.name.as_bytes();
    data.extend_from_slice(
        &u16::try_from(name.len())
            .map_err(io::Error::other)?
            .to_le_bytes(),
    );
    data.extend_from_slice(name);
    for grant in &profile.grants {
        let id = GrantId::from_pin(grant)?;
        data.extend_from_slice(id.volume.as_bytes());
        data.extend_from_slice(&id.identity.0.to_le_bytes());
        data.extend_from_slice(&id.identity.1.to_le_bytes());
        data.push(u8::from(id.propagates));
    }
    let protected = protect(&data, true)?;
    if protected.len() > MAX_RECORD {
        return Err(io::Error::other(
            "AppContainer recovery record exceeds supported size",
        ));
    }
    let directory = private_directory(true)?;
    let path = directory.join(format!("{}.acl", uuid::Uuid::new_v4()));
    crate::fspriv::write_file_atomic(&path, &protected)?;
    Ok(path)
}

fn restore(data: &[u8]) -> io::Result<()> {
    let mut data = data
        .strip_prefix(MAGIC)
        .ok_or_else(|| io::Error::other("invalid recovery record version"))?;
    let mut n = [0; 2];
    data.read_exact(&mut n)?;
    let name_len = usize::from(u16::from_le_bytes(n));
    let (name, grants) = data
        .split_at_checked(name_len)
        .ok_or_else(|| io::Error::other("truncated recovery profile"))?;
    let name = std::str::from_utf8(name).map_err(io::Error::other)?;
    let (grant_ids, trailing) = grants.as_chunks::<33>();
    if !name.starts_with("mcp-writ-")
        || name.contains('\0')
        || name.chars().count() > 50
        || !trailing.is_empty()
    {
        return Err(io::Error::other("invalid AppContainer recovery payload"));
    }
    let mut owned = Vec::new();
    for raw in grant_ids {
        let volume = uuid::Uuid::from_slice(&raw[..16]).map_err(io::Error::other)?;
        let serial = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let index = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        if raw[32] > 1 {
            return Err(io::Error::other("invalid ACL inheritance flag"));
        }
        let id = GrantId {
            volume,
            identity: (serial, index),
            propagates: raw[32] == 1,
        };
        if let Some(grant) = id.reopen()? {
            owned.push(grant);
        }
    }
    // SAFETY: this uniquely allocated SID is released after the attempt;
    // the authenticated record retains the name for any subsequent retry.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sid = unsafe { DeriveAppContainerSidFromAppContainerName(&HSTRING::from(name)) }?;
    let result = revoke_objects(&mut owned, sid, 250).and_then(|()| delete_owned_profile(name));
    // SAFETY: derivation succeeded and this function is the sole owner.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let _ = FreeSid(sid);
    }
    result.map_err(io::Error::other)
}

fn recover_one(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    file.try_lock().map_err(io::Error::other)?;
    if file.metadata()?.len() > MAX_RECORD as u64
        || !crate::fspriv::handle_owner_is_trusted(&file, true)?
        || crate::fspriv::handle_dacl_grants_file_write(&file, true)?
        || !crate::fspriv::opened_at_literal_path(&file, path)?
    {
        return Err(io::Error::other("untrusted AppContainer recovery record"));
    }
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_RECORD as u64 + 1)
        .read_to_end(&mut bytes)?;
    restore(&protect(&bytes, false)?)?;
    // Keep the file locked through deletion so a concurrent invocation cannot
    // mistake an in-flight retry for a completed cleanup.
    std::fs::remove_file(path)
}

/// Host-only: a guest runner's LocalAppData and volume references may disappear
/// when its entrypoint exits. The guest retains the original handles instead.
#[doc(hidden)]
pub fn recover_host_appcontainers() {
    HOST.store(true, Ordering::Relaxed);
    let directory = match private_directory(false) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!("cannot inspect AppContainer recovery store: {e}");
            return;
        }
    };
    let (done, outcome) = std::sync::mpsc::channel();
    let worker = std::thread::Builder::new()
        .name("acl-record-recovery".into())
        .spawn(move || {
            let attempt = (|| -> io::Result<()> {
                for entry in std::fs::read_dir(&directory)? {
                    let path = entry?.path();
                    if path.extension().is_some_and(|x| x == "acl")
                        && let Err(e) = recover_one(&path)
                    {
                        eprintln!(
                            "AppContainer cleanup remains unresolved in {}: {e}",
                            path.display()
                        );
                    }
                }
                let _ = std::fs::remove_dir(&directory);
                Ok(())
            })();
            let _ = done.send(attempt);
        });
    if let Err(e) = worker {
        eprintln!("cannot start AppContainer recovery: {e}");
        return;
    }
    match outcome.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("cannot inspect AppContainer recovery records: {e}"),
        Err(_) => eprintln!("AppContainer recovery is still pending; its records remain on disk"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_recovery_payload_fails_authentication() {
        let empty = protect(&[], true).unwrap();
        assert!(protect(&empty, false).unwrap().is_empty());
        assert!(restore(&[]).is_err());
        let mut record = protect(b"owned AppContainer recovery fixture", true).unwrap();
        assert_eq!(
            protect(&record, false).unwrap(),
            b"owned AppContainer recovery fixture"
        );
        let last = record.last_mut().unwrap();
        *last ^= 1;
        assert!(protect(&record, false).is_err());
    }
}
