//! Standalone failure recovery. A separate copy of this executable can
//! retain the original kernel objects after its launching process exits.
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::{fs::MetadataExt, net::UnixStream, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::verifier::hash::{FdExecPlan, SpawnPin};

pub(crate) trait PinHandles {
    fn retained_fds(&self) -> Vec<RawFd>;
}

impl PinHandles for (Option<SpawnPin>, Option<FdExecPlan>) {
    fn retained_fds(&self) -> Vec<RawFd> {
        let mut fds = self
            .0
            .as_ref()
            .map_or_else(Vec::new, SpawnPin::retained_fds);
        if let Some(plan) = &self.1 {
            fds.extend(plan.uncloak_fds());
            fds.extend(plan.entrypoint_bind_pin().map(|(fd, _, _)| fd));
        }
        fds
    }
}

pub(super) fn transfer(
    pids: &[RawFd],
    group: Option<RawFd>,
    pins: &impl PinHandles,
) -> io::Result<(Child, UnixStream)> {
    // Duplicates are CLOEXEC in all threads of the parent. Only our own
    // fork, just before exec, may expose these descriptors.
    let mut copies = Vec::new();
    for fd in pids.iter().copied().chain(group).chain(pins.retained_fds()) {
        // SAFETY: the caller holds each object for the transfer. A successful
        // fcntl returns a new owned descriptor above the standard streams.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: dup was just returned by F_DUPFD_CLOEXEC.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        copies.push(unsafe { OwnedFd::from_raw_fd(dup) });
    }
    let fds: Vec<_> = copies.iter().map(AsRawFd::as_raw_fd).collect();
    let group_arg = group.map_or(-1, |_| fds[pids.len()]);
    let (mut parent, endpoint) = UnixStream::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.env_clear()
        .env("MCP_WRIT_CUSTODY_GROUP", group_arg.to_string())
        .env(
            "MCP_WRIT_CUSTODY_PIDS",
            fds[..pids.len()]
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .stdin(Stdio::from(OwnedFd::from(endpoint)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(not(test))]
    cmd.arg(super::CUSTODY_SUBCOMMAND);
    #[cfg(test)]
    cmd.args([
        "--exact",
        "warden::namespaced::custody::tests::custody_entry",
        "--nocapture",
    ])
    .env("MCP_WRIT_TEST_CUSTODY", "1");
    let fd_limit = fs::read_to_string("/proc/sys/fs/nr_open")
        .ok()
        .and_then(|value| value.trim().parse::<RawFd>().ok());
    // SAFETY: use only scalar syscalls in the fork. The parent keeps copies
    // alive until after exec. CLOEXEC also preserves std's exec-error pipe.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                let error = io::Error::last_os_error();
                match (error.raw_os_error(), fd_limit) {
                    (Some(libc::ENOSYS | libc::EINVAL), Some(limit)) => {
                        for fd in 3..limit {
                            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                                && io::Error::last_os_error().raw_os_error() != Some(libc::EBADF)
                            {
                                return Err(io::Error::last_os_error());
                            }
                        }
                    }
                    _ => return Err(error),
                }
            }
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    let mut ready = [0];
    if let Err(error) = parent.read_exact(&mut ready).and_then(|_| {
        if ready == [1] {
            Ok(())
        } else {
            Err(io::Error::other("invalid custody receipt"))
        }
    }) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, parent))
}

fn observe() -> io::Result<()> {
    // SAFETY: getppid takes no arguments. Capture before acknowledging, while
    // the original supervisor still owns the other end of the Unix socket.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let parent = unsafe { libc::getppid() };
    let parse = |value: &str| value.parse::<RawFd>().map_err(io::Error::other);
    let group = parse(&std::env::var("MCP_WRIT_CUSTODY_GROUP").map_err(io::Error::other)?)?;
    let mut pids: Vec<_> = std::env::var("MCP_WRIT_CUSTODY_PIDS")
        .map_err(io::Error::other)?
        .split(',')
        .map(|v| {
            Ok(libc::pollfd {
                fd: parse(v)?,
                events: libc::POLLIN,
                revents: 0,
            })
        })
        .collect::<io::Result<_>>()?;
    if !(2..=3).contains(&pids.len())
        || pids.iter().any(|fd| fd.fd < 3)
        || (group != -1 && group < 3)
    {
        return Err(io::Error::other("invalid custody descriptors"));
    }
    let cg = (group >= 3).then(|| PathBuf::from(format!("/proc/self/fd/{group}")));
    let original = cg.as_ref().map(fs::read_link).transpose()?;
    let mut channel = io::stdin().lock();
    // SAFETY: fd 0 is the inherited Unix socket, held through this write.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::write(0, [1u8].as_ptr().cast(), 1) } != 1 {
        return Err(io::Error::last_os_error());
    }
    let mut byte = [0];
    loop {
        match channel.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    loop {
        // The guardian is not the parent of these processes. pidfd readiness
        // proves exit without consuming another parent's child status.
        // SAFETY: pids is an initialized, writable pollfd slice.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ready = unsafe { libc::poll(pids.as_mut_ptr(), pids.len() as _, 0) };
        if ready == pids.len() as i32
            && pids
                .iter()
                .all(|p| p.revents & (libc::POLLIN | libc::POLLHUP) != 0)
            && cg.as_deref().is_none_or(group_empty)
        {
            if let (Some(fd_path), Some(path)) = (&cg, &original)
                && path.parent() == Some(Path::new("/sys/fs/cgroup"))
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix(&format!("mcp-writ-ns-{parent}-")))
                    .and_then(|n| n.strip_suffix(crate::fspriv::HELD_SUFFIX))
                    .is_some_and(|nonce| nonce.parse::<u64>().is_ok())
                && let (Ok(held), Ok(named)) = (fs::metadata(fd_path), fs::symlink_metadata(path))
                && (held.dev(), held.ino()) == (named.dev(), named.ino())
            {
                let _ = fs::remove_dir(path);
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn group_empty(dir: &Path) -> bool {
    // Removal of the held cgroup also proves that its subtree was empty.
    fs::metadata(dir).is_ok_and(|meta| meta.nlink() == 0)
        || fs::read_to_string(dir.join("cgroup.events"))
            .is_ok_and(|text| text.lines().any(|line| line == "populated 0"))
}

pub(crate) fn owner_entry() -> i32 {
    match observe() {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardian_keeps_pin_objects_until_both_helpers_and_the_original_cgroup_are_done() {
        if crate::testutil::run_in_isolated_test_process(
            "warden::namespaced::custody::tests::guardian_keeps_pin_objects_until_both_helpers_and_the_original_cgroup_are_done",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("group");
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.events"), "populated 0\n").unwrap();
        let group = fs::File::open(&cg).unwrap();
        let exe = Path::new("/bin/true");
        let script = dir.path().join("script");
        fs::write(&script, b"fixture").unwrap();
        let pin = SpawnPin::for_test_with_entry(
            fs::File::open(exe).unwrap(),
            fs::File::open(&script).unwrap(),
            script.clone(),
        );
        let argv = vec![exe.display().to_string(), script.display().to_string()];
        let plan = pin.fd_exec_plan(&argv, exe).unwrap();
        let pins = (Some(pin), Some(plan));
        let mut first = Command::new("sleep").arg("20").spawn().unwrap();
        let mut second = Command::new("sleep").arg("20").spawn().unwrap();
        let a = super::super::open_pidfd(first.id()).unwrap();
        let b = super::super::open_pidfd(second.id()).unwrap();
        let fingerprint = |p: &Path| {
            let meta = fs::metadata(p).unwrap();
            (meta.dev(), meta.ino())
        };
        let mut expected: Vec<_> = pins
            .retained_fds()
            .into_iter()
            .chain([group.as_raw_fd()])
            .map(|fd| fingerprint(Path::new(&format!("/proc/self/fd/{fd}"))))
            .collect();
        let unrelated = tempfile::tempfile().unwrap();
        let unrelated_id = fingerprint(Path::new(&format!(
            "/proc/self/fd/{}",
            unrelated.as_raw_fd()
        )));
        // SAFETY: only this isolated fixture deliberately makes its own
        // unrelated file inheritable. The guardian must still exclude it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let rc = unsafe { libc::fcntl(unrelated.as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(rc, 0);
        let (mut guardian, contact) = transfer(
            &[a.as_raw_fd(), b.as_raw_fd()],
            Some(group.as_raw_fd()),
            &pins,
        )
        .unwrap();
        drop((pins, contact, group));
        // The independent process now owns the immutable Linux exec image,
        // the original executable and script, the script duplicate and the
        // directory open at transfer. Compare multiplicity as well as inode.
        let mut got: Vec<_> = fs::read_dir(format!("/proc/{}/fd", guardian.id()))
            .unwrap()
            .map(|e| fingerprint(&e.unwrap().path()))
            .collect();
        assert!(!got.contains(&unrelated_id));
        got.retain(|id| expected.contains(id));
        expected.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, expected);
        first.kill().unwrap();
        first.wait().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            guardian.try_wait().unwrap().is_none(),
            "second helper is alive"
        );
        fs::write(cg.join("cgroup.events"), "populated 1\n").unwrap();
        let actual = dir.path().join("original");
        fs::rename(&cg, &actual).unwrap();
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.events"), "populated 0\n").unwrap();
        second.kill().unwrap();
        second.wait().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            guardian.try_wait().unwrap().is_none(),
            "replacement directory cannot confirm the held cgroup"
        );
        fs::write(actual.join("cgroup.events"), "populated 0\n").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = guardian.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn custody_entry() {
        if std::env::var_os("MCP_WRIT_TEST_CUSTODY").is_some() {
            assert_eq!(super::owner_entry(), 0);
        }
    }
}
