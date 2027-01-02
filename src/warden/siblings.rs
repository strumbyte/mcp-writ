//! What keeps the processes of one server apart on the native route.
//!
//! Every worker has its own Landlock domain. That stops `ptrace`, and from
//! ABI 6 on signals and abstract sockets. Some capabilities pass such a
//! check, so a worker must not have them.

use crate::policy::Policy;

/// `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`,
/// `CAP_PERFMON` and `CAP_BPF`: each one opens the memory of another process
/// or of the kernel. `CAP_SYS_ADMIN` stands for the last two in the kernel's
/// own checks.
const REACHING: [i32; 6] = [16, 17, 19, 21, 38, 39];
const CAP_SETPCAP: i32 = 8;

/// The first Landlock ABI that can scope signals and abstract sockets.
const SCOPED_ABI: u8 = 6;

/// The payload of `capget(2)` and `capset(2)`, which libc does not export.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Caps {
    pub(super) effective: u32,
    pub(super) permitted: u32,
    pub(super) inheritable: u32,
}

#[repr(C)]
struct CapsHeader {
    version: u32,
    pid: i32,
}

const THIS_PROCESS: CapsHeader = CapsHeader {
    version: 0x2008_0522,
    pid: 0,
};

/// The capabilities of the calling thread. No allocation.
pub(super) fn caps() -> std::io::Result<[Caps; 2]> {
    let mut data = [Caps::default(); 2];
    // Safety: valid stack pointers; `capget` fills `data`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capget, &THIS_PROCESS, data.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(data)
}

/// The counterpart of [`caps`].
pub(super) fn set_caps(data: &[Caps; 2]) -> std::io::Result<()> {
    // Safety: valid stack pointers; `capset` reads `data`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capset, &THIS_PROCESS, data.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether an `execve` hands the bounding set on.
fn is_root() -> bool {
    // Safety: neither call can fail or touches memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::getuid() == 0 || libc::geteuid() == 0 }
}

fn in_bounding_set(cap: i32) -> bool {
    // Safety: a prctl without pointers. An unknown capability is an error.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) == 1 }
}

/// Gives up [`REACHING`] in the child, before `execve`. Raw system calls
/// only. `no_new_privs` keeps the program from getting them back.
pub(super) fn drop_reaching_caps() -> std::io::Result<()> {
    if is_root() {
        for cap in REACHING.into_iter().filter(|cap| in_bounding_set(*cap)) {
            // Safety: a prctl without pointers.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    let mut data = caps()?;
    for cap in REACHING {
        let (word, bit) = ((cap / 32) as usize, 1u32 << (cap % 32));
        data[word].effective &= !bit;
        data[word].permitted &= !bit;
        // The kernel takes it out of the ambient set with this one.
        data[word].inheritable &= !bit;
    }
    set_caps(&data)
}

/// Why two processes started here on the native route could reach each other.
pub(crate) fn native_refusal(policy: &Policy) -> Option<String> {
    refusal(policy, super::landlock_impl::kernel_abi(), can_drop())
}

/// Why a process started here could reach into its supervisor.
pub(crate) fn reaching_refusal() -> Option<String> {
    (!can_drop()).then(|| {
        "limiting the destinations of a process that runs as root needs CAP_SETPCAP, to take \
         capabilities away that reach into other processes; start the container with it, or as \
         another user"
            .to_string()
    })
}

/// Whether [`drop_reaching_caps`] would work.
fn can_drop() -> bool {
    !is_root()
        || !REACHING.into_iter().any(in_bounding_set)
        || caps().is_ok_and(|c| c[0].effective & (1 << CAP_SETPCAP) != 0)
}

fn refusal(policy: &Policy, abi: u8, can_drop: bool) -> Option<String> {
    if abi < SCOPED_ABI {
        return Some(format!(
            "running the tools in separate processes needs Landlock ABI {SCOPED_ABI} (Linux \
             6.12), which keeps them from signalling each other; this kernel has ABI {abi}"
        ));
    }
    let outbound = &policy.network.outbound;
    if outbound.deny_all_others && outbound.unix_allows().iter().any(|u| u.as_str() == "*") {
        return Some(
            "'unix \"*\"' lets the processes of the server connect to each other; name the \
             sockets the server needs, or use 'workers \"shared\"'"
                .to_string(),
        );
    }
    (!can_drop).then(|| {
        "running the tools in separate processes as root needs CAP_SETPCAP, to take \
         capabilities away that reach into other processes; start mcp-writ as another user"
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_condition_refuses_by_itself() {
        let policy = Policy::default();
        assert_eq!(refusal(&policy, 6, true), None);
        let old = refusal(&policy, 5, true).unwrap();
        assert!(old.contains("this kernel has ABI 5"), "{old}");
        assert!(refusal(&policy, 6, false).unwrap().contains("CAP_SETPCAP"));

        let mut open = policy;
        open.network.outbound.deny_all_others = true;
        open.network.outbound.egress_rules = vec![crate::policy::EgressRule {
            allow: true,
            dest: crate::policy::EgressDest::Unix("*".into()),
            port: None,
            proto: crate::policy::EgressProto::Any,
        }];
        assert!(refusal(&open, 6, true).unwrap().contains("unix"));
    }

    #[test]
    fn a_child_loses_the_capabilities_for_good() {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new("cat");
        cmd.arg("/proc/self/status");
        // Safety: raw system calls only.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { cmd.pre_exec(drop_reaching_caps) };
        let status = match cmd.output() {
            Ok(output) => String::from_utf8(output.stdout).unwrap(),
            Err(_) if native_refusal(&Policy::default()).is_some() => return,
            Err(e) => panic!("{e}"),
        };
        let reaching: u64 = REACHING.iter().map(|cap| 1u64 << cap).sum();
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
            let line = status.lines().find(|l| l.starts_with(set)).unwrap();
            let held = u64::from_str_radix(line[set.len()..].trim(), 16).unwrap();
            assert_eq!(held & reaching, 0, "{line}");
        }
    }
}
