//! Bounded reads and the atomic write: a file's bytes are only ever
//! taken from a handle whose open already proved what the object is
//! (no-follow, nonblocking, in-root where required), and a report is
//! installed by rename over a verified destination so a link at the
//! target is replaced rather than written through.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::handle::{open_no_follow, real_path_of};

/// Write `contents` to `path` atomically: an unpredictable sibling
/// temp file created with `create_new` (a planted link or file at the
/// temp name fails the open instead of being followed), synced, then
/// renamed over `path`. The rename replaces a symlink at `path`
/// outright — it never writes through to the link's target, which is
/// the difference between this and reopening `path` for `write` after
/// a caller-side validation.
///
/// Windows additionally pins the destination's *ancestry*: existing
/// ancestors must be real directories (no junction/mount substitution)
/// whose DACLs deny replace rights to broad principals, the temp file
/// gets an owner+SYSTEM DACL on its handle before the rename, and the
/// renamed handle's real path must equal the literal spelling — a
/// junction swapped into the chain after the checks fails the proof
/// instead of landing the report at a redirected location.
///
/// Unix pins the destination *directory* to an open handle and
/// performs the temp create, rename, and cleanup through `openat` /
/// `renameat` / `unlinkat` on it — the parent is never resolved by
/// name a second time, so replacing the directory between operations
/// cannot redirect where the report lands. The pinned directory must
/// be owned by this euid or root and carry no un-sticky group/other
/// write, and its ancestors pass the shared write-restriction walk;
/// `MCP_WRIT_ALLOW_REPLACEABLE_PATHS` waives those policy checks (not
/// the pinned-fd mechanics) for intentionally shared trees.
pub fn write_file_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_file_atomic_with(path, |file| {
        use std::io::Write;
        file.write_all(contents)
    })
}

/// Copy a regular file's bytes into `dest` through the same atomic
/// publication discipline as [`write_file_atomic`]. The source is opened
/// without following a final-component link and streamed from that same
/// handle, so an unbounded log never has to materialize in memory. The
/// copy is fixed to the source length observed after that open: later
/// appends do not make an actively written log unbounded, while
/// truncation fails instead of silently publishing a shorter snapshot.
/// The destination receives the atomic writer's restrictive permissions;
/// the source's mode is deliberately not carried over.
pub(crate) fn copy_file_atomic(source: &Path, dest: &Path) -> io::Result<u64> {
    use std::io::Read;

    let (mut input, _identity) = super::pinned::open_file_pinned(source)?;
    let source_len = input.metadata()?.len();
    let mut copied = 0u64;
    write_file_atomic_with(dest, |output| {
        copied = io::copy(&mut (&mut input).take(source_len), output)?;
        if copied != source_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("'{}' changed size during copy", source.display()),
            ));
        }
        Ok(())
    })?;
    Ok(copied)
}

fn write_file_atomic_with(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        write_file_atomic_pinned(path, write)
    }
    #[cfg(not(unix))]
    {
        write_file_atomic_rename(path, write)
    }
}

/// Unix publication through a pinned destination directory — see
/// [`write_file_atomic`].
#[cfg(unix)]
fn write_file_atomic_pinned(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    // A bare file name has a `Some("")` parent — that spelling opens
    // nothing under a dirfd, so normalize it (and a `None`) to `.`.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' has no final file name", path.display()),
        )
    })?;
    let (dir, _identity) = super::pinned::open_dir_pinned(parent)?;
    if !super::pinned::replaceable_permitted_for(path) {
        let meta = dir.metadata()?;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to publish '{}': directory '{}' is owned by a \
                     foreign principal — it controls where the report lands \
                     (set MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 to accept)",
                    path.display(),
                    parent.display()
                ),
            ));
        }
        let mode = meta.mode() & 0o1777;
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to publish '{}': directory '{}' is group/world-\
                     writable without the sticky bit — another principal \
                     could swap the destination (set \
                     MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1 to accept)",
                    path.display(),
                    parent.display()
                ),
            ));
        }
        super::pinned::require_parent_write_restricted(parent)?;
    }

    let mut tmp_os = std::ffi::OsString::from(".");
    tmp_os.push(name);
    tmp_os.push(format!(".tmp-{}", super::tempdir::unique_suffix()));
    let c_tmp = CString::new(tmp_os.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "temp name contains NUL"))?;
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' contains a NUL byte", path.display()),
        )
    })?;

    // `O_EXCL|O_NOFOLLOW` under the pinned dir: a planted entry at the
    // temp name fails the create instead of being opened through.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let result = (|| -> io::Result<()> {
        write(&mut file)?;
        file.sync_data()?;
        let ours = file.metadata()?;
        // Close before the name swap: virtiofs/9p bridges can fail to
        // resolve a just-renamed entry while its source fd is still
        // open. Rename does not need that fd, and `ours` has already
        // pinned the inode identity the post-rename check compares.
        drop(file);
        // Same-directory rename through the pinned handle — a name
        // swap at the destination replaces it outright (links are not
        // written through), and the parent cannot be re-pointed under
        // us because it is never resolved by path again.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                c_tmp.as_ptr(),
                dir.as_raw_fd(),
                c_name.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // Durability + identity proofs before success is reported:
        // fsync the pinned directory so the rename's directory entry
        // is durable with the contents, then prove the visible name
        // still names the file just written — an entry swapped under
        // it would carry a different inode.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::fsync(dir.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::fstatat(dir.as_raw_fd(), c_name.as_ptr(), &mut st, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // `dev_t` is `i32` on macOS — widen for the `u64` identity
        // compare (deliberate no-op cast on Linux).
        #[allow(clippy::unnecessary_cast)]
        let same_object = st.st_dev as u64 == ours.dev() && st.st_ino == ours.ino();
        if !same_object {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "'{}' was replaced during publication — the visible entry is not the verified file",
                    path.display()
                ),
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
    }
    result
}

/// The path-resolved rename implementation [`write_file_atomic`] uses
/// on Windows and any platform without `openat`-style pinning.
#[cfg(not(unix))]
fn write_file_atomic_rename(
    path: &Path,
    write: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        super::winsec::require_no_reparse_ancestors(path)?;
    }
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}", super::tempdir::unique_suffix()));
    let tmp = PathBuf::from(tmp_os);
    // `create_new` failing means the temp name is already taken (e.g.
    // planted) — that file is not ours to delete, so the cleanup below
    // only runs once this open succeeded.
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A report carries policy and path detail — pin a restrictive
        // mode instead of letting the process umask decide read access.
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
        // `restrict_handle_owner_only` calls `SetSecurityInfo` on this
        // handle — a plain write handle carries no DACL rights, so the
        // open must request WRITE_DAC alongside the data-write rights or
        // the rewrite fails ACCESS_DENIED.
        opts.access_mode((FILE_GENERIC_WRITE | WRITE_DAC).0);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(windows)]
    let mut renamed = false;
    let result = (|| -> io::Result<()> {
        #[cfg(windows)]
        {
            // Owner+SYSTEM protected DACL applied to the open handle —
            // an inherited broad DACL on the temp name is replaced
            // before the contents land at the destination. Under the
            // replaceable-paths opt-out a share that cannot store a
            // DACL runs untightened — the same documented downgrade.
            if let Err(e) = super::tempdir::restrict_handle_owner_only(&file)
                && !super::pinned::replaceable_permitted_for(path)
            {
                return Err(e);
            }
        }
        write(&mut file)?;
        file.sync_data()?;
        fs::rename(&tmp, path)?;
        #[cfg(windows)]
        {
            renamed = true;
            // The rename resolved the destination *parent* by name —
            // prove the handle's final path is the literal spelling so
            // a junction swapped into the chain between the checks and
            // the rename cannot redirect the report.
            if !super::winsec::opened_at_literal_path(&file, path)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "rename destination '{}' resolved outside its literal path",
                        path.display()
                    ),
                ));
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        #[cfg(windows)]
        {
            // Only once the rename has landed is `path` ours to remove —
            // a failure before it left any pre-existing destination
            // intact, and deleting it would destroy a file this write
            // never touched. After it, remove the placed file rather
            // than leave a report where a redirect check refused it.
            if renamed {
                let _ = fs::remove_file(path);
            }
        }
    }
    result
}

/// Read a whole file only when it fits within `limit` bytes — the read
/// is refused rather than truncated so analysis never silently runs on
/// a prefix. The open is no-follow and nonblocking so a FIFO, device,
/// or retargeted link can neither substitute bytes nor hang the read;
/// a file grown past the limit check is still cut at `limit` and
/// refused.
pub fn read_file_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let Some(file) = open_no_follow(path)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("'{}' is a link or non-regular entry", path.display()),
        ));
    };
    let mut bytes = Vec::new();
    let n = file.take(limit + 1).read_to_end(&mut bytes)?;
    if n as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds the {}-byte analysis limit",
                path.display(),
                limit
            ),
        ));
    }
    Ok(bytes)
}

/// [`read_file_bounded`] opened through `open_no_follow`: the
/// returned bytes provably come from the object `path` named at open
/// time, so a pathname raced to a link or a different file between a
/// caller's metadata check and the read cannot substitute bytes the
/// caller never validated. `Ok(None)` for links and other non-regular
/// entries.
pub fn read_no_follow_bounded(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(file) = open_no_follow(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    let n = file.take(limit + 1).read_to_end(&mut bytes)?;
    if n as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds the {}-byte analysis limit",
                path.display(),
                limit
            ),
        ));
    }
    Ok(Some(bytes))
}

/// [`read_no_follow_bounded`] plus handle-bound provenance: before a
/// single byte is read, the opened object itself is validated as a
/// trusted installation source through
/// [`super::pinned::require_trusted_open_source_file`] — leaf facts off
/// the open handle, ancestry off the handle's real path. The bytes
/// therefore provably stream from the artifact provenance
/// authenticated; a spelling raced or retargeted after the open cannot
/// bless a different object than the one read. `Ok(None)` for links
/// and other non-regular entries.
pub fn read_trusted_source_no_follow_bounded(
    path: &Path,
    limit: u64,
) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(file) = open_no_follow(path)? else {
        return Ok(None);
    };
    super::pinned::require_trusted_open_source_file(&file, path)?;
    let mut bytes = Vec::new();
    let n = file.take(limit + 1).read_to_end(&mut bytes)?;
    if n as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds the {}-byte analysis limit",
                path.display(),
                limit
            ),
        ));
    }
    Ok(Some(bytes))
}

/// [`read_no_follow_bounded`] for callers that explicitly want a prefix:
/// at most `limit` bytes are returned and a longer regular file is not an
/// error. The opened object is still the no-follow, nonblocking,
/// regular-file-only handle, so FIFOs, devices, and raced links neither
/// block nor substitute bytes. `Ok(None)` for links and other
/// non-regular entries.
pub fn read_no_follow_prefix(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(file) = open_no_follow(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// [`read_no_follow_prefix`] for callers whose input may legitimately
/// be spelled through a link (an operator-named command path, or a
/// linked entry whose bytes only feed a sniff rather than a trust
/// decision): links are followed, but the open is nonblocking and the
/// *opened object itself* must be a regular file before any byte is
/// read — a FIFO, device, or an entry raced into place after a
/// caller-side type check can neither stall the open nor supply the
/// prefix. `Ok(None)` when the resolved object is not a regular file.
pub fn read_prefix_follow_links(path: &Path, limit: u64) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = open_text_file(path)?;
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// Open `path` and read it as UTF-8 text under `limit` bytes — the
/// metadata length is checked before allocation and `take` bounds the
/// read itself, so a file growing between the two cannot overrun the
/// budget. Over-limit is `InvalidData`, never a silent truncation.
/// Symlinks are followed (a policy path may legitimately be linked), but
/// the open is nonblocking and the target must be a regular file so a
/// FIFO or device cannot stall the read.
pub fn read_text_bounded_follow_links(path: &Path, limit: u64) -> io::Result<String> {
    Ok(read_text_bounded_follow_links_resolved(path, limit)?.0)
}

/// [`read_text_bounded_follow_links`] plus the opened file's real
/// path and filesystem identity: identity and bytes come from the same
/// open handle, so a link repointed between an earlier canonicalization
/// and this read resolves to the object reported here.
pub fn read_text_bounded_follow_links_resolved(
    path: &Path,
    limit: u64,
) -> io::Result<(String, PathBuf, super::FileIdentity)> {
    let file = open_text_file(path)?;
    let real = real_path_of(&file)?;
    read_open_text_bounded(file, path, limit, real)
}

/// [`read_text_bounded_follow_links_resolved`] with the opened object's
/// real path proven against `expected_canonical` *before a single byte
/// is read*. A caller confining reads beneath a root validates the
/// canonical spelling first; without this proof an intermediate
/// directory swapped between that validation and the open would stream
/// out-of-root bytes across the boundary before the post-read
/// comparison could discard them. Here a retargeted open fails at the
/// handle and no byte of a swapped-in object is ever consumed. The
/// proof binds the spelled *path*, though — it cannot see that the
/// canonical target itself is hard-linked and shares its bytes with a
/// second name outside the root. The schema-file confinement this
/// serves accepts that residual deliberately: the bytes are inlined
/// into the effective policy the operator reviews and the approval
/// hash authenticates, so what they *are* is always visible in the
/// emitted contract — but they can have originated outside the tree,
/// which is why the review guidance is to inspect the emitted schema
/// text rather than assume its provenance.
pub fn read_text_bounded_follow_links_expecting(
    path: &Path,
    limit: u64,
    expected_canonical: &Path,
) -> io::Result<(String, PathBuf, super::FileIdentity)> {
    let file = open_text_file(path)?;
    let real = real_path_of(&file)?;
    if real != expected_canonical {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "file '{}' changed target while it was being opened; refusing a \
                 possible out-of-tree substitution",
                path.display()
            ),
        ));
    }
    read_open_text_bounded(file, path, limit, real)
}

/// The bounded regular-file read shared by the follow-links variants:
/// identity and metadata come off the already-open handle, the length
/// is checked before allocation, and `take` bounds the stream so a
/// file growing mid-read cannot overrun the budget.
fn read_open_text_bounded(
    file: fs::File,
    path: &Path,
    limit: u64,
    real: PathBuf,
) -> io::Result<(String, PathBuf, super::FileIdentity)> {
    use std::io::Read;
    let identity = super::file_identity(&file)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    if meta.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file '{}' exceeds the {}-byte limit", path.display(), limit),
        ));
    }
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text)?;
    if text.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file '{}' exceeds the {}-byte limit", path.display(), limit),
        ));
    }
    Ok((text, real, identity))
}

/// [`read_no_follow_bounded`] plus the containment proof
/// [`safe_copy_file`](super::copy::safe_copy_file) performs: the opened
/// object's real path must resolve inside `canonical_root`, checked on
/// the same open handle the bytes stream from. A link, non-regular
/// entry, out-of-root object, or oversized file is a hard error —
/// callers staging validated bytes never want a silent skip. Like
/// `safe_copy_file` the proof binds the *path* the object was opened
/// through; it cannot see a hard-linked object's second name outside
/// the root. That is acceptable for its callers — validated artifacts
/// whose bytes are digest-pinned downstream, and the cwd-scoped schema
/// read whose content feeds only validation — because no byte boundary
/// is crossed on the strength of the object's identity. Callers that
/// need tree membership of the *content* must account aliases the way
/// [`safe_copy_dir`](super::copy::safe_copy_dir) does.
pub fn read_no_follow_bounded_in(
    path: &Path,
    limit: u64,
    canonical_root: &Path,
) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = open_no_follow(path)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("'{}' is a link or non-regular entry", path.display()),
        )
    })?;
    let real = real_path_of(&file)?;
    if !real.starts_with(canonical_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to read '{}': resolves outside the staged root",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    let n = file.take(limit + 1).read_to_end(&mut bytes)?;
    if n as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds the {}-byte analysis limit",
                path.display(),
                limit
            ),
        ));
    }
    Ok(bytes)
}

/// [`read_file_bounded`] for text inputs — the UTF-8 failure is the
/// same `InvalidData` error `fs::read_to_string` raises.
pub fn read_text_bounded(path: &Path, limit: u64) -> io::Result<String> {
    let bytes = read_file_bounded(path, limit)?;
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Open `path` for [`read_text_bounded_follow_links`]: links are followed, but the
/// open never blocks on a special file. `O_NONBLOCK` makes a raced FIFO
/// return immediately; on Windows a path-level type check skips devices
/// and pipes before `CreateFile` could wait on them, and the caller's
/// post-open `is_file` still confirms the opened object.
#[cfg(unix)]
fn open_text_file(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(windows)]
fn open_text_file(path: &Path) -> io::Result<fs::File> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    fs::File::open(path)
}
