//! Linux syscall names and numbers, and the classes this crate sorts them into.
//!
//! The analysis turns numbers into names, the policy draft writes the names,
//! and seccomp turns them back into numbers. All of them read this one table,
//! so a name the draft emits is one the filter can grant on the same
//! architecture.

use std::sync::LazyLock;

/// The syscalls of one architecture, sorted by number.
pub struct SyscallTable(LazyLock<Vec<(u16, &'static str)>>);

/// Read a list of names with consecutive numbers from 0 on. A number in the
/// list is that of the name after it.
fn numbered(list: &'static str) -> Vec<(u16, &'static str)> {
    let mut next = 0;
    let mut table = Vec::with_capacity(400);
    for word in list.split_ascii_whitespace() {
        if let Ok(number) = word.parse() {
            next = number;
        } else {
            table.push((next, word));
            next += 1;
        }
    }
    table
}

impl SyscallTable {
    /// The name of `number`, or `None` when the kernel version behind this
    /// table assigns none.
    pub fn name(&self, number: u64) -> Option<&'static str> {
        let number = u16::try_from(number).ok()?;
        let at = self.0.binary_search_by_key(&number, |&(nr, _)| nr).ok()?;
        Some(self.0[at].1)
    }

    /// The number of `name`, or `None` when this architecture has no such
    /// syscall.
    #[cfg(any(target_os = "linux", test))]
    pub fn number(&self, name: &str) -> Option<i64> {
        self.0
            .iter()
            .find(|&&(_, known)| known == name)
            .map(|&(nr, _)| i64::from(nr))
    }
}

/// The table of the architecture this program runs on.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub static HOST: &SyscallTable = &X86_64;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub static HOST: &SyscallTable = &AARCH64;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
pub static HOST: &SyscallTable = &SyscallTable(LazyLock::new(Vec::new));

/// Starting a program, or the process that will run it.
pub const PROCESS: &[&str] = &["execve", "execveat", "fork", "vfork", "clone", "clone3"];

/// Creating or using a socket. `getsockname` and `getpeername` are left out:
/// they only read the addresses of a socket that exists, and programs call
/// them on other descriptors to get `ENOTSOCK`, so a policy without network
/// access still needs them.
pub const NETWORK: &[&str] = &[
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "sendmsg",
    "recvmsg",
    "sendmmsg",
    "recvmmsg",
    "shutdown",
    "setsockopt",
    "getsockopt",
    "socketpair",
];

/// The part of [`NETWORK`] that UDP uses.
pub const DATAGRAM: &[&str] = &[
    "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg",
];

/// Reading files or looking them up by path. Calls that work on any open
/// descriptor (`read`, `fstat`, `lseek`) are left out: every program uses
/// them, on pipes too, so they say nothing about files.
pub const FILE_READ: &[&str] = &[
    "open",
    "openat",
    "openat2",
    "stat",
    "lstat",
    "newfstatat",
    "statx",
    "access",
    "faccessat",
    "faccessat2",
    "readlink",
    "readlinkat",
    "getdents",
    "getdents64",
    "pread64",
];

/// Changing files. The `open` calls are here because the analysis does not see
/// the mode they are given; `write` and `writev` are left out for the reason
/// given at [`FILE_READ`].
pub const FILE_WRITE: &[&str] = &[
    "open",
    "openat",
    "openat2",
    "creat",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "mkdir",
    "mkdirat",
    "rmdir",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "chmod",
    "fchmod",
    "fchmodat",
    "chown",
    "fchown",
    "fchownat",
    "lchown",
    "truncate",
    "ftruncate",
    "pwrite64",
];

/// Calls that reach other processes, the kernel or the host's configuration,
/// or that work around this sandbox. A policy can still allow them, but every
/// such grant is reported, and a draft never grants one by itself.
pub const DANGEROUS: &[&str] = &[
    // Other processes.
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "pidfd_getfd",
    "process_madvise",
    "kcmp",
    // Namespaces and mounts.
    "unshare",
    "setns",
    "chroot",
    "mount",
    "umount2",
    "pivot_root",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "move_mount",
    "open_tree",
    "mount_setattr",
    // Reach files past every path rule: by handle, or by watching a mount.
    "open_by_handle_at",
    "fanotify_init",
    // Operations submitted to a ring do not pass the seccomp filter again.
    // runtime/node.kdl leaves these out on purpose.
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    // Kernel interfaces with a record of privilege escalation.
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
    // The host itself.
    "create_module",
    "init_module",
    "finit_module",
    "delete_module",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    "quotactl",
    "quotactl_fd",
    "ioperm",
    "iopl",
    "sethostname",
    "setdomainname",
    "settimeofday",
    "clock_settime",
    "clock_adjtime",
    "adjtimex",
];

/// x86-64, Linux v6.12 (`arch/x86/entry/syscalls/syscall_64.tbl`), without the
/// x32 range. Numbers 336 to 423 are not assigned.
pub static X86_64: SyscallTable = SyscallTable(LazyLock::new(|| {
    numbered(
        "read write open close stat fstat lstat poll lseek mmap mprotect munmap brk \
    rt_sigaction rt_sigprocmask rt_sigreturn ioctl pread64 pwrite64 readv writev access \
    pipe select sched_yield mremap msync mincore madvise shmget shmat shmctl dup dup2 \
    pause nanosleep getitimer alarm setitimer getpid sendfile socket connect accept sendto \
    recvfrom sendmsg recvmsg shutdown bind listen getsockname getpeername socketpair \
    setsockopt getsockopt clone fork vfork execve exit wait4 kill uname semget semop \
    semctl shmdt msgget msgsnd msgrcv msgctl fcntl flock fsync fdatasync truncate \
    ftruncate getdents getcwd chdir fchdir rename mkdir rmdir creat link unlink symlink \
    readlink chmod fchmod chown fchown lchown umask gettimeofday getrlimit getrusage \
    sysinfo times ptrace getuid syslog getgid setuid setgid geteuid getegid setpgid \
    getppid getpgrp setsid setreuid setregid getgroups setgroups setresuid getresuid \
    setresgid getresgid getpgid setfsuid setfsgid getsid capget capset rt_sigpending \
    rt_sigtimedwait rt_sigqueueinfo rt_sigsuspend sigaltstack utime mknod uselib \
    personality ustat statfs fstatfs sysfs getpriority setpriority sched_setparam \
    sched_getparam sched_setscheduler sched_getscheduler sched_get_priority_max \
    sched_get_priority_min sched_rr_get_interval mlock munlock mlockall munlockall vhangup \
    modify_ldt pivot_root _sysctl prctl arch_prctl adjtimex setrlimit chroot sync acct \
    settimeofday mount umount2 swapon swapoff reboot sethostname setdomainname iopl ioperm \
    create_module init_module delete_module get_kernel_syms query_module quotactl \
    nfsservctl getpmsg putpmsg afs_syscall tuxcall security gettid readahead setxattr \
    lsetxattr fsetxattr getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr \
    removexattr lremovexattr fremovexattr tkill time futex sched_setaffinity \
    sched_getaffinity set_thread_area io_setup io_destroy io_getevents io_submit io_cancel \
    get_thread_area lookup_dcookie epoll_create epoll_ctl_old epoll_wait_old \
    remap_file_pages getdents64 set_tid_address restart_syscall semtimedop fadvise64 \
    timer_create timer_settime timer_gettime timer_getoverrun timer_delete clock_settime \
    clock_gettime clock_getres clock_nanosleep exit_group epoll_wait epoll_ctl tgkill \
    utimes vserver mbind set_mempolicy get_mempolicy mq_open mq_unlink mq_timedsend \
    mq_timedreceive mq_notify mq_getsetattr kexec_load waitid add_key request_key keyctl \
    ioprio_set ioprio_get inotify_init inotify_add_watch inotify_rm_watch migrate_pages \
    openat mkdirat mknodat fchownat futimesat newfstatat unlinkat renameat linkat \
    symlinkat readlinkat fchmodat faccessat pselect6 ppoll unshare set_robust_list \
    get_robust_list splice tee sync_file_range vmsplice move_pages utimensat epoll_pwait \
    signalfd timerfd_create eventfd fallocate timerfd_settime timerfd_gettime accept4 \
    signalfd4 eventfd2 epoll_create1 dup3 pipe2 inotify_init1 preadv pwritev \
    rt_tgsigqueueinfo perf_event_open recvmmsg fanotify_init fanotify_mark prlimit64 \
    name_to_handle_at open_by_handle_at clock_adjtime syncfs sendmmsg setns getcpu \
    process_vm_readv process_vm_writev kcmp finit_module sched_setattr sched_getattr \
    renameat2 seccomp getrandom memfd_create kexec_file_load bpf execveat userfaultfd \
    membarrier mlock2 copy_file_range preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free \
    statx io_pgetevents rseq uretprobe 424 pidfd_send_signal io_uring_setup io_uring_enter \
    io_uring_register open_tree move_mount fsopen fsconfig fsmount fspick pidfd_open \
    clone3 close_range openat2 pidfd_getfd faccessat2 process_madvise epoll_pwait2 \
    mount_setattr quotactl_fd landlock_create_ruleset landlock_add_rule \
    landlock_restrict_self memfd_secret process_mrelease futex_waitv \
    set_mempolicy_home_node cachestat fchmodat2 map_shadow_stack futex_wake futex_wait \
    futex_requeue statmount listmount lsm_get_self_attr lsm_set_self_attr lsm_list_modules \
    mseal",
    )
}));

/// AArch64, Linux v6.12: the kernel's generic table
/// (`include/uapi/asm-generic/unistd.h`) with the arm64 options applied
/// (`fstat`, `newfstatat`, `renameat`, `getrlimit`, `setrlimit`, `clone`) and
/// the 64-bit names (`fcntl`, `mmap`). Left out: 244 to 259, which arm64 does
/// not implement, and 403 to 423, which exist only for 32-bit programs.
pub static AARCH64: SyscallTable = SyscallTable(LazyLock::new(|| {
    numbered(
        "io_setup io_destroy io_submit io_cancel io_getevents setxattr lsetxattr fsetxattr \
    getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr removexattr lremovexattr \
    fremovexattr getcwd lookup_dcookie eventfd2 epoll_create1 epoll_ctl epoll_pwait dup \
    dup3 fcntl inotify_init1 inotify_add_watch inotify_rm_watch ioctl ioprio_set \
    ioprio_get flock mknodat mkdirat unlinkat symlinkat linkat renameat umount2 mount \
    pivot_root nfsservctl statfs fstatfs truncate ftruncate fallocate faccessat chdir \
    fchdir chroot fchmod fchmodat fchownat fchown openat close vhangup pipe2 quotactl \
    getdents64 lseek read write readv writev pread64 pwrite64 preadv pwritev sendfile \
    pselect6 ppoll signalfd4 vmsplice splice tee readlinkat newfstatat fstat sync fsync \
    fdatasync sync_file_range timerfd_create timerfd_settime timerfd_gettime utimensat \
    acct capget capset personality exit exit_group waitid set_tid_address unshare futex \
    set_robust_list get_robust_list nanosleep getitimer setitimer kexec_load init_module \
    delete_module timer_create timer_gettime timer_getoverrun timer_settime timer_delete \
    clock_settime clock_gettime clock_getres clock_nanosleep syslog ptrace sched_setparam \
    sched_setscheduler sched_getscheduler sched_getparam sched_setaffinity \
    sched_getaffinity sched_yield sched_get_priority_max sched_get_priority_min \
    sched_rr_get_interval restart_syscall kill tkill tgkill sigaltstack rt_sigsuspend \
    rt_sigaction rt_sigprocmask rt_sigpending rt_sigtimedwait rt_sigqueueinfo rt_sigreturn \
    setpriority getpriority reboot setregid setgid setreuid setuid setresuid getresuid \
    setresgid getresgid setfsuid setfsgid times setpgid getpgid getsid setsid getgroups \
    setgroups uname sethostname setdomainname getrlimit setrlimit getrusage umask prctl \
    getcpu gettimeofday settimeofday adjtimex getpid getppid getuid geteuid getgid getegid \
    gettid sysinfo mq_open mq_unlink mq_timedsend mq_timedreceive mq_notify mq_getsetattr \
    msgget msgctl msgrcv msgsnd semget semctl semtimedop semop shmget shmctl shmat shmdt \
    socket socketpair bind listen accept connect getsockname getpeername sendto recvfrom \
    setsockopt getsockopt shutdown sendmsg recvmsg readahead brk munmap mremap add_key \
    request_key keyctl clone execve mmap fadvise64 swapon swapoff mprotect msync mlock \
    munlock mlockall munlockall mincore madvise remap_file_pages mbind get_mempolicy \
    set_mempolicy migrate_pages move_pages rt_tgsigqueueinfo perf_event_open accept4 \
    recvmmsg 260 wait4 prlimit64 fanotify_init fanotify_mark name_to_handle_at \
    open_by_handle_at clock_adjtime syncfs setns sendmmsg process_vm_readv \
    process_vm_writev kcmp finit_module sched_setattr sched_getattr renameat2 seccomp \
    getrandom memfd_create bpf execveat userfaultfd membarrier mlock2 copy_file_range \
    preadv2 pwritev2 pkey_mprotect pkey_alloc pkey_free statx io_pgetevents rseq \
    kexec_file_load 424 pidfd_send_signal io_uring_setup io_uring_enter io_uring_register \
    open_tree move_mount fsopen fsconfig fsmount fspick pidfd_open clone3 close_range \
    openat2 pidfd_getfd faccessat2 process_madvise epoll_pwait2 mount_setattr quotactl_fd \
    landlock_create_ruleset landlock_add_rule landlock_restrict_self memfd_secret \
    process_mrelease futex_waitv set_mempolicy_home_node cachestat fchmodat2 \
    map_shadow_stack futex_wake futex_wait futex_requeue statmount listmount \
    lsm_get_self_attr lsm_set_self_attr lsm_list_modules mseal",
    )
}));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_and_name_each_syscall_once() {
        for (table, len) in [(&X86_64, 375), (&AARCH64, 318)] {
            assert_eq!(table.0.len(), len);
            assert!(table.0.windows(2).all(|w| w[0].0 < w[1].0));
            for &(nr, name) in table.0.iter() {
                assert_eq!(table.name(u64::from(nr)), Some(name));
                assert_eq!(table.number(name), Some(i64::from(nr)), "{name}");
            }
        }
    }

    #[test]
    fn each_architecture_has_its_own_numbers() {
        for (name, x86, arm) in [
            ("read", Some(0), Some(63)),
            ("open", Some(2), None),
            ("execve", Some(59), Some(221)),
            ("socket", Some(41), Some(198)),
            ("clone3", Some(435), Some(435)),
            ("fadvise64", Some(221), Some(223)),
            ("arch_prctl", Some(158), None),
        ] {
            assert_eq!(X86_64.number(name), x86, "{name}");
            assert_eq!(AARCH64.number(name), arm, "{name}");
        }
    }

    #[test]
    fn unassigned_numbers_have_no_name() {
        for nr in [336, 423, 463, 9999, 65536, 65536 + 59, u64::MAX] {
            assert_eq!(X86_64.name(nr), None, "{nr}");
        }
        for nr in [244, 259, 300, 410, 463, 9999, u64::MAX] {
            assert_eq!(AARCH64.name(nr), None, "{nr}");
        }
        assert_eq!(X86_64.number("no_such_call"), None);
    }

    /// A misspelled entry would silently never match.
    #[test]
    fn classes_hold_only_known_names() {
        for class in [PROCESS, NETWORK, DATAGRAM, FILE_READ, FILE_WRITE, DANGEROUS] {
            for name in class {
                assert!(
                    X86_64.number(name).is_some() || AARCH64.number(name).is_some(),
                    "{name}"
                );
            }
        }
        assert!(DATAGRAM.iter().all(|name| NETWORK.contains(name)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_numbers_match_libc() {
        for (name, nr) in [
            ("read", libc::SYS_read),
            ("openat", libc::SYS_openat),
            ("newfstatat", libc::SYS_newfstatat),
            ("execve", libc::SYS_execve),
            ("clone", libc::SYS_clone),
            ("connect", libc::SYS_connect),
            ("sendfile", libc::SYS_sendfile),
            ("umount2", libc::SYS_umount2),
            ("prlimit64", libc::SYS_prlimit64),
            ("fadvise64", libc::SYS_fadvise64),
            ("rseq", libc::SYS_rseq),
            ("io_uring_setup", libc::SYS_io_uring_setup),
            ("faccessat2", libc::SYS_faccessat2),
        ] {
            assert_eq!(HOST.number(name), Some(nr), "{name}");
        }
    }
}
