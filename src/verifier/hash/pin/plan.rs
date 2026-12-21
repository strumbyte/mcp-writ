//! The Unix exec plan for a pinned launch: the executable snapshots
//! its pinned bytes into an immutable object — a sealed memfd spelled
//! `/proc/self/fd/N` on Linux, an owner-only staged copy elsewhere —
//! while a payload-bound entrypoint script keeps its real path so the
//! interpreter's module resolution still works.

use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::policy::HashType;
use crate::verifier::hash::{VerifyError, format_sha256};

use super::spawn::SpawnPin;

impl SpawnPin {
    /// The exec plan for this pin (Unix): the *executable* — under a
    /// pin always the image the kernel maps, never a script payload —
    /// is snapshotted into an immutable object, a sealed memfd on
    /// Linux or an owner-only staged file elsewhere, whose bytes are
    /// re-hashed against the recorded digest. On Linux the exec target
    /// is the descriptor duplicated *with* `CLOEXEC`
    /// (`F_DUPFD_CLOEXEC`) and named through `/proc/self/fd`: the
    /// spawn clears `FD_CLOEXEC` inside the child's `pre_exec` so the
    /// descriptor survives that child's exec — and no concurrent
    /// sibling spawn can inherit it. Exec'ing the fd spelling makes
    /// the kernel map the held object itself: a pathname swap between
    /// verification and `execve` cannot reach the image, which is
    /// exactly the residual window `verify_spawn_path` can only narrow
    /// on a pathname exec.
    ///
    /// A payload-bound *entrypoint script* is deliberately NOT routed
    /// through the snapshot: it launches through its real path. An
    /// interpreter opens its main module by name, realpaths it, and
    /// resolves sibling and relative imports (and Node's
    /// `node_modules` ancestor walk) from that directory — the
    /// `/proc/self/fd/N` spelling realpaths to `/memfd:… (deleted)`
    /// and fails outright; a staged copy in an empty owner-only
    /// directory has no siblings either. The script's exec-time
    /// guarantee is the pin itself: `verify_spawn_path`'s
    /// same-object + stamp re-check is the last gate before the
    /// spawn, and the residual — the interpreter's `open(2)` after
    /// process creation — is closed by the trust contract
    /// `reverify_immediately_before_spawn` requires of the script's
    /// path on Unix: a root-controlled leaf and replacement chain under
    /// a non-root workload, so no admitted workload can swap the path
    /// nor rewrite the object in that window. The Linux namespaced
    /// route's copy mount is defense in depth only — host-side renames
    /// move the dentry a bind mount follows — and never substitutes for
    /// that permission contract. On Windows the session-held share-mode
    /// pin also makes the object at that path unswappable.
    ///
    /// Non-Linux Unix has no exec'able fd spelling (`/dev/fd/N` cannot
    /// be `execve`'d on macOS), so the exe plan names the staged
    /// copy's path in its fresh owner-only directory. The plan must
    /// stay alive until the child has exec'd: `snapshot_dirs` removal
    /// while a forked child sits between `pre_exec` and `execve` would
    /// unbind the target, so the launch paths keep the plan for the
    /// session rather than dropping it at `spawn()` return.
    ///
    /// Fail-closed: returns `Err` when a snapshot cannot be staged or a
    /// descriptor cannot be duplicated — the caller must not fall back
    /// to exec'ing the unresolved workload pathname after a pin was
    /// required.
    pub fn fd_exec_plan(
        &self,
        argv: &[String],
        resolved_exe: &Path,
    ) -> Result<FdExecPlan, VerifyError> {
        // A held fd still names the mutable inode on Unix, so without
        // the snapshot an in-place rewrite between verify and exec
        // could map unverified bytes; hashing the sealed/staged copy
        // proves the exec maps exactly the verified bytes.
        let (snap, staging) = immutable_snapshot(
            &self.exe,
            &self.exe_digest,
            HashType::Binary,
            "executable",
            resolved_exe,
        )?;
        let mut snapshot_dirs: Vec<PathBuf> = Vec::new();
        // Linux execs the sealed memfd through an inherited descriptor
        // spelled `/proc/self/fd/N`. Other Unixes have `/dev/fd` but
        // cannot `execve` it (macOS devfs fd entries are not exec'able
        // vnodes), so they name the staged file's path in its fresh
        // owner-only directory instead.
        let (exe_path, exe_held) = if cfg!(target_os = "linux") {
            use std::os::unix::io::AsRawFd;
            let dir = fd_dir().ok_or_else(|| VerifyError::UnboundWorkload {
                executable: resolved_exe.display().to_string(),
                reason: "fd-based exec needs /proc/self/fd; /proc is absent".into(),
            })?;
            let dup = dup_inheritable(&snap).map_err(|error| VerifyError::FileError {
                hash_type: HashType::Binary,
                target: resolved_exe.display().to_string(),
                error,
            })?;
            (
                PathBuf::from(format!("{dir}/{}", dup.as_raw_fd())),
                vec![std::sync::Arc::new(dup)],
            )
        } else {
            let (snap_dir, object) = staging.ok_or(VerifyError::FileError {
                hash_type: HashType::Binary,
                target: resolved_exe.display().to_string(),
                error: io::Error::other("snapshot did not produce a staged path"),
            })?;
            snapshot_dirs.push(snap_dir);
            drop(snap);
            (object, Vec::new())
        };
        // The pinned entrypoint keeps its real path — see the doc
        // above. `exec_argv` re-spells the payload argv position to the
        // resolved path so the spawned interpreter opens the object
        // `verify_spawn_path` re-checked, not a relocated snapshot it
        // cannot resolve from.
        let entrypoint = self.entrypoint_exec_arg(argv, resolved_exe)?;
        // On Linux a CLOEXEC dup of the entrypoint's pin also rides
        // the plan: the namespaced init re-hashes the bytes it reads
        // through this descriptor and mounts the verified copy over
        // the payload path inside its mount namespace — defense in
        // depth for the real-path spelling, not a replacement for the
        // root-controlled-path contract because host-side renames move
        // the dentry a bind mount follows. It is kept
        // separate from the exe's `_held` list so a non-namespaced
        // spawn never uncloaks it; other Unixes have no consumer.
        let entrypoint_fd = if cfg!(target_os = "linux") {
            match &self.entrypoint {
                Some(e) => Some(std::sync::Arc::new(dup_inheritable(&e.file).map_err(
                    |error| VerifyError::FileError {
                        hash_type: HashType::Entrypoint,
                        target: e.path.display().to_string(),
                        error,
                    },
                )?)),
                None => None,
            }
        } else {
            None
        };
        Ok(FdExecPlan {
            exe_path,
            entrypoint,
            entrypoint_digest: self.entrypoint.as_ref().map(|e| e.digest.clone()),
            entrypoint_fd,
            _held: exe_held,
            snapshot_dirs,
        })
    }
}

/// Copy the bytes `file` names into an object a local writer cannot
/// modify, hashing the stream as it is copied — one read produces both
/// the staged object and its digest, and a source rewritten between
/// the earlier verification and this snapshot produces a digest
/// mismatch that fails the launch closed. The staged object, not the
/// original pathname, is what the child execs. Only the *executable*
/// rides this path — a payload-bound entrypoint is an interpreted
/// script, and the interpreter must see its real path.
///
/// Linux uses a `memfd` sealed `WRITE|GROW|SHRINK|SEAL` — no principal,
/// not even this process, can change the bytes afterwards. Other Unix
/// targets stage into a fresh owner-only directory (a lower-trust
/// writer cannot reach inside) and keep the staged file open.
///
/// Returns `(snapshot, staging)` — `staging` is `Some((dir, object))`
/// only on the private-file path: the dir must outlive the child's
/// exec, and `object` is the exec/read spelling the plan hands to the
/// spawn on platforms without an exec'able fd directory.
fn immutable_snapshot(
    file: &std::fs::File,
    expected: &str,
    hash_type: HashType,
    label: &str,
    executable: &Path,
) -> Result<(std::fs::File, Option<(PathBuf, PathBuf)>), VerifyError> {
    let file_error = |error: io::Error| VerifyError::FileError {
        hash_type,
        target: label.to_string(),
        error,
    };
    // The digest rides out of the copy — the bytes the child will exec
    // hashed `expected` at the moment they were written, so no second
    // read of the staged object is needed to say so.
    let (snap, staging, copied) = snapshot_object(file, label).map_err(file_error)?;
    let starts_with_shebang = copied.starts_with_shebang;
    let validation_error = if copied.digest != expected {
        Some(VerifyError::Mismatch {
            hash_type,
            target: label.to_string(),
            expected: expected.to_string(),
            actual: copied.digest,
        })
    } else if starts_with_shebang {
        Some(VerifyError::UnboundWorkload {
            executable: executable.display().to_string(),
            reason: "the pinned bytes start with `#!`; a script is not a native \
                     executable image and the kernel would select an interpreter \
                     outside the hash boundary — pin the interpreter with binary-hash \
                     and the script with entrypoint-hash"
                .into(),
        })
    } else {
        None
    };
    if let Some(error) = validation_error {
        if let Some((dir, _)) = &staging {
            let _ = std::fs::remove_dir_all(dir);
        }
        return Err(error);
    }
    Ok((snap, staging))
}

const SHEBANG_PREFIX: [u8; 2] = *b"#!";

struct CopiedImage {
    digest: String,
    starts_with_shebang: bool,
}

/// Copy `source`'s bytes into `dest`, hashing the stream as it passes —
/// one traversal produces the staged object, the digest proving the
/// bytes copied are the pinned ones, and the shebang classification of
/// those exact bytes. `source` is a `try_clone` of the held pin: the
/// dup shares the held handle's file offset, so the rewind moves both —
/// every later read re-seeks, so nothing depends on preserving it.
fn copy_and_hash(source: &mut std::fs::File, dest: &mut std::fs::File) -> io::Result<CopiedImage> {
    use std::io::{Read, Write};

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut prefix = [0u8; SHEBANG_PREFIX.len()];
    let mut prefix_len = 0;
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if prefix_len < SHEBANG_PREFIX.len() {
            let take = (SHEBANG_PREFIX.len() - prefix_len).min(n);
            prefix[prefix_len..prefix_len + take].copy_from_slice(&buffer[..take]);
            prefix_len += take;
        }
        hasher.update(&buffer[..n]);
        dest.write_all(&buffer[..n])?;
    }
    Ok(CopiedImage {
        digest: format_sha256(hasher.finalize()),
        starts_with_shebang: prefix_len == SHEBANG_PREFIX.len() && prefix == SHEBANG_PREFIX,
    })
}

/// The staged snapshot: `(open snapshot file, staging, copied)` —
/// `staging` is `Some((dir, object))` only on the private-file path,
/// and `copied` is computed in [`copy_and_hash`] while the bytes are
/// copied.
type SnapshotObject = (std::fs::File, Option<(PathBuf, PathBuf)>, CopiedImage);

/// The Linux snapshot: a private `memfd` sealed against every write —
/// the object `/proc/self/fd/N` execs cannot change afterwards.
#[cfg(target_os = "linux")]
fn snapshot_object(file: &std::fs::File, label: &str) -> io::Result<SnapshotObject> {
    use std::io::{Seek, Write};
    use std::os::unix::io::FromRawFd;

    const MFD_CLOEXEC: u32 = 0x0001;
    const MFD_ALLOW_SEALING: u32 = 0x0002;
    let name = std::ffi::CString::new(format!("mcp-writ-{label}")).map_err(io::Error::other)?;
    // Born close-on-exec: the exec target is the `dup_inheritable`
    // copy, so the sealed original stays out of unrelated children.
    let fd =
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr(),
                MFD_CLOEXEC | MFD_ALLOW_SEALING,
            ) as i32
        };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut snap = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut source = file.try_clone()?;
    source.seek(io::SeekFrom::Start(0))?;
    let copied = copy_and_hash(&mut source, &mut snap)?;
    snap.flush()?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((snap, None, copied))
}

/// Non-Linux Unix has no sealed exec object and cannot exec an fd
/// spelling (`/dev/fd/N` is not an exec'able vnode on macOS): stage the
/// bytes into a fresh owner-only directory so a lower-trust principal
/// cannot reach the staged copy, and return its path — the child execs
/// the staged path itself, so the dir must outlive the child's exec
/// (the plan is held for the session).
#[cfg(all(unix, not(target_os = "linux")))]
fn snapshot_object(file: &std::fs::File, _label: &str) -> io::Result<SnapshotObject> {
    use std::io::{Seek, Write};

    let dir = crate::fspriv::create_private_tempdir("exec-snapshot")?;
    let path = dir.join("object");
    let staging = (|| -> io::Result<CopiedImage> {
        let mut source = file.try_clone()?;
        source.seek(io::SeekFrom::Start(0))?;
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let copied = copy_and_hash(&mut source, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        use std::os::unix::fs::PermissionsExt;
        // Only the executable snapshot is staged — it is exec'd through
        // its path, so it needs the owner execute bit. A payload-bound
        // entrypoint never comes through here: it launches by its real
        // path so the interpreter's module resolution keeps working.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500))?;
        Ok(copied)
    })();
    let copied = match staging {
        Ok(copied) => copied,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    let snap = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    Ok((snap, Some((dir, path)), copied))
}

/// The exec spellings for a pinned launch (Unix): the descriptor path
/// the child's `pre_exec` uncloaks for the executable snapshot, plus
/// the real path a pinned entrypoint script launches through. Holds
/// the duplicated `CLOEXEC` handles — the plan must outlive the
/// `Command::spawn` call it feeds.
pub struct FdExecPlan {
    /// The exec spelling for the pinned executable's immutable
    /// snapshot: `/proc/self/fd/N` on Linux, the staged file's path in
    /// its owner-only directory on other Unixes.
    exe_path: PathBuf,
    /// `(argv index, real path)` for the pinned entrypoint script —
    /// the script launches through its own resolved path so the
    /// interpreter's realpath and sibling/relative-import resolution
    /// keep working; the pin's `verify_spawn_path` re-check (run last
    /// before the spawn) is its exec-time guarantee.
    entrypoint: Option<(usize, PathBuf)>,
    /// The pinned entrypoint's `sha256:<hex>` — init's in-namespace
    /// re-hash of the fd's bytes must match before the staged copy is
    /// mounted (Linux only; travels the same env handoff as the fd).
    entrypoint_digest: Option<String>,
    /// CLOEXEC dup of the pinned entrypoint's file for the namespaced
    /// handoff (Linux only — `None` on other Unixes and when no
    /// entrypoint is pinned). Init reads the pinned object through
    /// this descriptor — the inode the parent verified, never the
    /// path — stages the bytes under the namespace's own tmpfs, and
    /// mounts the staged copy over the payload path (a direct
    /// `/proc/self/fd` bind cannot cross mount namespaces: the fd's
    /// vfsmount belongs to the parent's mount table). The descriptor
    /// number travels by env, not `uncloak_fds`, because only the
    /// init spawn uncloaks it — every other spawn path must leave the
    /// flag alone.
    entrypoint_fd: Option<std::sync::Arc<std::fs::File>>,
    /// The duplicated `CLOEXEC` handles keeping the fd spellings
    /// resolvable until the child uncloaks and inherits them (Linux
    /// only — a path-spelled exec holds no descriptors).
    _held: Vec<std::sync::Arc<std::fs::File>>,
    /// Owner-only staging directories holding non-memfd snapshots.
    /// On Linux removal after `spawn()` returns is safe — the inherited
    /// fds name the objects, not the paths. On fd-exec-less Unix the
    /// path *is* the exec spelling, so the plan must stay alive until
    /// the child has exec'd — callers keep it for the session.
    snapshot_dirs: Vec<PathBuf>,
}

impl Drop for FdExecPlan {
    fn drop(&mut self) {
        for dir in &self.snapshot_dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl FdExecPlan {
    /// Exec spelling for the pinned executable — pass to
    /// `Command::new`/`spawn_*_exe` in place of the resolved path.
    pub fn exe_path(&self) -> &Path {
        &self.exe_path
    }

    /// `argv` with the pinned entrypoint's payload spelling replaced by
    /// its resolved real path — the script launches through the object
    /// `verify_spawn_path` re-checked, never a snapshot spelling an
    /// interpreter could not resolve from. `argv[0]` is untouched — the
    /// child still reads the spelling the expanded argv heads with (the
    /// caller's `argv[0]`, or the interpreter token a `#!` expansion
    /// puts there; a venv `bin/python` keeps locating `pyvenv.cfg`). The
    /// caller's script spelling is preserved at the payload position
    /// only when no entrypoint pin binds it — a pinned script's own
    /// argument is the resolved real path, not the caller's spelling.
    pub fn exec_argv(&self, argv: &[String]) -> Vec<String> {
        let mut out = argv.to_vec();
        if let Some((index, path)) = &self.entrypoint
            && let Some(arg) = out.get_mut(*index)
        {
            *arg = path.display().to_string();
        }
        out
    }

    /// The exec method the plan gives the pinned *executable*, for the
    /// audit record: `fd` (Linux — a sealed memfd spelled
    /// `/proc/self/fd/N`) or `staged` (other Unix — the snapshot copy
    /// in its owner-only directory).
    pub fn exe_exec_mode(&self) -> &'static str {
        if cfg!(target_os = "linux") {
            "fd"
        } else {
            "staged"
        }
    }

    /// `Some("path")` when a payload-bound entrypoint rides this plan —
    /// the interpreter opens the verified script's real path because a
    /// snapshot spelling cannot carry module resolution. `None` when
    /// no entrypoint was pinned.
    pub fn entrypoint_exec_mode(&self) -> Option<&'static str> {
        self.entrypoint.as_ref().map(|_| "path")
    }

    /// Owner-only directories holding staged snapshots — the paths an
    /// exec/read spelling resolves through on fd-exec-less Unix. A
    /// sandboxed child needs the profile to grant read+exec on these
    /// (`SpawnOptions::exec_map_dirs`); empty on Linux where the
    /// spelling is a descriptor.
    pub fn staged_dirs(&self) -> &[PathBuf] {
        &self.snapshot_dirs
    }

    /// The duplicated descriptor numbers (Linux fd-exec only — empty
    /// where the exec spelling is a staged path). They carry
    /// `FD_CLOEXEC` (see `dup_inheritable`) — the spawn must clear the
    /// flag inside the child's `pre_exec`, never in the parent, so
    /// concurrent sibling spawns cannot inherit the pinned objects.
    /// The entrypoint's bind-mount dup is deliberately absent: only
    /// the namespaced init spawn uncloaks it.
    pub fn uncloak_fds(&self) -> Vec<std::os::fd::RawFd> {
        use std::os::unix::io::AsRawFd;
        self._held.iter().map(|f| f.as_raw_fd()).collect()
    }

    /// Shared ownership of the executable pin descriptors. Callers that
    /// queue a blocking spawn keep these clones in the worker-owned spawn
    /// config, so cancellation of the launch future cannot close the raw
    /// descriptor numbers before the worker's first use.
    #[cfg(target_os = "linux")]
    pub fn uncloak_fd_owners(&self) -> Vec<std::sync::Arc<std::fs::File>> {
        self._held.clone()
    }

    /// Shared ownership of the entrypoint pin descriptor for the same
    /// queued-worker lifetime contract.
    #[cfg(target_os = "linux")]
    pub fn entrypoint_bind_pin_owner(&self) -> Option<std::sync::Arc<std::fs::File>> {
        self.entrypoint_fd.clone()
    }

    /// `(fd, real path, sha256)` for the namespaced entrypoint
    /// handoff — `Some` only on Linux with a payload-bound pin. Init
    /// reads the pinned object through the descriptor (never the
    /// path), re-hashes it against `sha256`, and mounts the verified
    /// bytes read-only over the path inside its mount namespace: the
    /// interpreter's open then reaches the pinned content even if a
    /// host-side swap retargeted the pathname — or rewrote the object
    /// — after `verify_spawn_path`. Other routes ignore this — their
    /// pathname exec keeps the re-check guarantee.
    pub fn entrypoint_bind_pin(&self) -> Option<(std::os::fd::RawFd, &Path, &str)> {
        let fd = self.entrypoint_fd.as_ref()?;
        let (_, path) = self.entrypoint.as_ref()?;
        let digest = self.entrypoint_digest.as_deref()?;
        use std::os::unix::io::AsRawFd;
        Some((fd.as_raw_fd(), path.as_path(), digest))
    }
}

/// The fd-symlink directory an fd-exec spelling resolves through:
/// `/proc/self/fd` on Linux (the only Unix whose fd directory can be
/// `execve`'d — macOS/*BSD `/dev/fd` entries are devfs nodes that fail
/// `EACCES`/`EBADF` on exec, so non-Linux plans spell the staged path).
fn fd_dir() -> Option<&'static str> {
    ["/proc/self/fd", "/dev/fd"]
        .into_iter()
        .find(|dir| Path::new(dir).is_dir())
}

/// Duplicate `file` onto a descriptor *with* `FD_CLOEXEC`
/// (`F_DUPFD_CLOEXEC`), so an unrelated child spawned concurrently
/// cannot inherit the pin. Each spawn path clears the flag inside its
/// own `pre_exec` — only the target child keeps the descriptor through
/// exec, where it execs through `/proc/self/fd/<n>`. The minimum fd is
/// 3 so a dup can never clobber stdio in the child.
fn dup_inheritable(file: &std::fs::File) -> io::Result<std::fs::File> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    // Safety: F_DUPFD_CLOEXEC copies the descriptor and sets FD_CLOEXEC
    // on the copy; the returned fd is owned and wrapped immediately.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }
}
