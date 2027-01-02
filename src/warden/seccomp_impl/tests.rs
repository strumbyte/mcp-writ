use super::*;
use crate::policy::Policy;

#[test]
fn go_runtime_syscalls_are_mapped_but_not_implicitly_allowed() {
    let policy = Policy::default();
    let baseline = compile_seccomp(&policy).unwrap();
    for (name, expected) in [
        ("gettid", libc::SYS_gettid),
        ("tgkill", libc::SYS_tgkill),
        ("eventfd2", libc::SYS_eventfd2),
    ] {
        assert_eq!(syscall_numbers(name), vec![expected]);
        assert!(
            !policy
                .syscalls
                .allowed
                .iter()
                .any(|allowed| allowed == name)
        );
        let mut opted_in = policy.clone();
        opted_in.syscalls.allowed.push(name.into());
        assert!(
            compile_seccomp(&opted_in).unwrap().len() > baseline.len(),
            "{name} must produce an actual rule"
        );
    }
}

#[test]
fn legacy_names_resolve_to_canonical_syscalls() {
    // On every arch, `open` must grant `openat` — that is the syscall
    // libc actually emits for open(2).
    assert!(syscall_numbers("open").contains(&libc::SYS_openat));
    assert!(syscall_numbers("stat").contains(&libc::SYS_newfstatat));
    // fstat is a native fd-based syscall on both arches (aarch64 nr
    // 80); it must not be swallowed by the stat->newfstatat alias.
    assert_eq!(syscall_numbers("fstat"), vec![libc::SYS_fstat]);
    assert!(syscall_numbers("access").contains(&libc::SYS_faccessat));
    assert!(syscall_numbers("access").contains(&libc::SYS_faccessat2));
    assert!(syscall_numbers("poll").contains(&libc::SYS_ppoll));
    assert!(syscall_numbers("fork").contains(&libc::SYS_clone));
    assert!(syscall_numbers("accept").contains(&libc::SYS_accept4));
}

fn wait_filtered_child(pid: libc::pid_t) -> Option<i32> {
    let mut status = 0i32;
    for _ in 0..50 {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            return libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, &mut status, 0);
    }
    None
}

#[test]
fn explicit_umask_allow_is_effective_in_the_installed_filter() {
    assert_eq!(syscall_numbers("umask"), vec![libc::SYS_umask]);
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["umask".to_string()];
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert!(
        rules
            .get(&libc::SYS_umask)
            .is_some_and(|rules| rules.is_empty()),
        "umask must compile to an unconditional allow rule"
    );

    for (allow_umask, expected) in [(true, 0), (false, 92)] {
        let mut policy = Policy::default();
        policy.syscalls.allowed = ["exit", "exit_group"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        if allow_umask {
            policy.syscalls.allowed.push("umask".to_string());
        }
        let program = compile_seccomp(&policy).unwrap();

        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            if set_no_new_privs().is_err() || apply_seccomp_program(&program).is_err() {
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { libc::_exit(90) };
            }
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let rc = unsafe { libc::syscall(libc::SYS_umask, 0o777 as libc::c_long) };
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(if rc >= 0 { 0 } else { 92 }) };
        }
        assert_eq!(
            wait_filtered_child(pid),
            Some(expected),
            "umask allow={allow_umask} must produce exit {expected}"
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_has_no_legacy_nr_but_aliases_cover_them() {
    // The operations a typical policy names must still produce rules
    // even though the legacy syscall nrs do not exist on aarch64.
    for name in [
        "open",
        "stat",
        "fstat",
        "lstat",
        "access",
        "readlink",
        "pipe",
        "dup2",
        "poll",
        "select",
        "epoll_wait",
        "mkdir",
        "unlink",
        "rmdir",
        "chmod",
        "chown",
        "link",
        "symlink",
        "fork",
        "vfork",
        "accept",
    ] {
        assert!(
            !syscall_numbers(name).is_empty(),
            "{name} must resolve on aarch64"
        );
    }
    // arch_prctl is genuinely x86_64-only — nothing to alias to.
    assert!(syscall_numbers("arch_prctl").is_empty());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x86_64_aliases_keep_the_native_nr() {
    // x86_64 keeps the legacy nr AND gains the canonical one libc
    // uses internally (glibc open() emits openat on x86_64 too).
    let nrs = syscall_numbers("open");
    assert!(nrs.contains(&libc::SYS_open));
    assert!(nrs.contains(&libc::SYS_openat));
}

#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_rename_resolves_renameat_only() {
    // aarch64 wires renameat at nr 38; libc emits renameat for
    // rename()/renameat() there — and only that nr must reach the
    // filter. renameat2's flag operations stay behind an explicit
    // "renameat2" entry.
    for name in ["rename", "renameat"] {
        let nrs = syscall_numbers(name);
        assert!(
            nrs.contains(&libc::SYS_renameat),
            "{name} must map to renameat"
        );
        assert!(
            !nrs.contains(&libc::SYS_renameat2),
            "{name} must not grant renameat2"
        );
    }
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["renameat".to_string()];
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert!(rules.contains_key(&libc::SYS_renameat));
    assert!(!rules.contains_key(&libc::SYS_renameat2));
    // The flagged variant stays reachable under its own name.
    policy.syscalls.allowed = vec!["renameat2".to_string()];
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert!(rules.contains_key(&libc::SYS_renameat2));
}

#[test]
fn fork_vfork_expand_to_flag_constrained_clone() {
    // fork/vfork grants must not become an unconstrained clone grant:
    // clone's flag word is pinned to the bits those operations need.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["fork".to_string(), "vfork".to_string()];
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    let clone_rules = rules
        .get(&libc::SYS_clone)
        .expect("fork/vfork must produce clone rules");
    assert_eq!(clone_rules.len(), 2, "one conditioned clone rule per name");

    // An explicit "clone" entry stays unconditional and is not
    // narrowed by fork/vfork expansion, in either policy order.
    for names in [["clone", "fork"], ["fork", "clone"]] {
        let mut policy = Policy::default();
        policy.syscalls.allowed = names.iter().map(|s| s.to_string()).collect();
        let rules =
            collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
        assert!(
            rules.get(&libc::SYS_clone).is_some_and(|r| r.is_empty()),
            "explicit clone must stay unconditional for {names:?}"
        );
    }
}

/// The names `syscalls.allowed` lists for a server that may start threads
/// and processes, in a policy that allows no child processes.
fn without_children() -> Policy {
    let names = [
        "fork", "vfork", "clone", "clone3", "execve", "read", "write",
    ];
    Policy {
        version: 4,
        runtime_process: Some(false),
        syscalls: crate::policy::SyscallPolicy {
            allowed: names.map(String::from).to_vec(),
            ..Default::default()
        },
        ..Policy::default()
    }
}

#[test]
fn a_policy_without_child_processes_leaves_only_threads() {
    let mut policy = without_children();
    let numbers = |policy: &Policy| {
        let names = allowed_syscall_names(policy, false);
        collect_syscall_rules(policy, &names, SocketRoute::Native).unwrap()
    };
    let rules = numbers(&policy);
    assert_eq!(rules.get(&libc::SYS_clone).map(Vec::len), Some(1));
    assert!(!rules.contains_key(&libc::SYS_clone3));
    #[cfg(target_arch = "x86_64")]
    for nr in [libc::SYS_fork, libc::SYS_vfork] {
        assert!(!rules.contains_key(&nr));
    }
    assert!(rules.contains_key(&libc::SYS_execve));

    // "fork" alone reaches SYS_clone on some architectures; it gives no
    // threads.
    policy.syscalls.allowed = vec!["fork".into(), "vfork".into()];
    assert!(numbers(&policy).is_empty());

    policy.syscalls.allowed = vec!["clone".into()];
    policy.syscalls.denied = vec!["clone".into()];
    assert!(numbers(&policy).is_empty(), "a deny still wins");

    policy = without_children();
    policy.runtime_process = Some(true);
    assert!(numbers(&policy)[&libc::SYS_clone].is_empty());
    policy.runtime_process = None;
    policy.version = 3;
    assert!(numbers(&policy)[&libc::SYS_clone].is_empty());
}

#[test]
fn the_report_says_that_child_processes_are_refused() {
    let grants = syscall_grant_intents(&without_children(), false, SocketRoute::Native);
    let grant = |wanted: &str| {
        let found = grants
            .iter()
            .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == wanted));
        let found = found.unwrap();
        (found.state, found.reason.clone().unwrap_or_default())
    };
    for (name, state, text) in [
        ("fork", ControlState::Skipped, "does not allow"),
        ("vfork", ControlState::Skipped, "does not allow"),
        ("clone", ControlState::Planned, "threads only"),
        ("clone3", ControlState::Planned, "not implemented"),
    ] {
        let (found, reason) = grant(name);
        assert_eq!(found, state, "{name}");
        assert!(reason.contains(text), "{name}: {reason}");
    }
}

#[test]
fn fork_pinned_reason_matches_clone_allowance() {
    let fork_grant = |names: &[&str]| {
        let mut policy = Policy::default();
        policy.syscalls.allowed = names.iter().map(|s| s.to_string()).collect();
        syscall_grant_intents(&policy, false, SocketRoute::Native)
            .into_iter()
            .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "fork"))
            .unwrap()
            .reason
    };
    // Without an explicit clone grant, SYS_clone's flag word is
    // pinned by the fork expansion.
    assert_eq!(
        fork_grant(&["fork"]).as_deref(),
        Some("clone(2) flag word pinned to the fork form")
    );
    // With clone allowed unconditionally the claim is false and the
    // reason is omitted.
    assert_eq!(fork_grant(&["fork", "clone"]), None);
}

#[test]
fn denied_alias_closes_the_shared_syscall_number() {
    // Deny-wins compares syscall numbers, not names: `fork` resolves
    // to SYS_clone on every supported arch, so `deny "fork"` must
    // also close an `allow "clone"` grant — and on x86_64 the native
    // SYS_fork nr along with it.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["clone".to_string(), "read".to_string()];
    policy.syscalls.denied = vec!["fork".to_string()];
    let allowed = allowed_syscall_names(&policy, false);
    let rules = collect_syscall_rules(&policy, &allowed, SocketRoute::Native).unwrap();
    assert!(
        !rules.contains_key(&libc::SYS_clone),
        "denied fork must close the SYS_clone an allowed clone grants"
    );
    #[cfg(target_arch = "x86_64")]
    assert!(!rules.contains_key(&libc::SYS_fork));
    assert!(rules.contains_key(&libc::SYS_read));

    // The grant report agrees: clone's only mapping is denied, so the
    // entry reports Skipped rather than Planned.
    let grant = syscall_grant_intents(&policy, false, SocketRoute::Native)
        .into_iter()
        .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "clone"))
        .expect("clone grant intent must still be reported");
    assert_eq!(grant.state, ControlState::Skipped);
    assert!(
        grant
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("denied by policy")),
        "clone skip reason must name the deny: {:?}",
        grant.reason
    );

    // A partially overlapping deny keeps the untouched numbers:
    // `deny "open"` closes SYS_openat for every alias (open IS openat
    // in libc), but an `access` grant keeps the faccessat nrs open
    // never mapped to.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["creat".to_string(), "access".to_string()];
    policy.syscalls.denied = vec!["open".to_string()];
    let allowed = allowed_syscall_names(&policy, false);
    let rules = collect_syscall_rules(&policy, &allowed, SocketRoute::Native).unwrap();
    assert!(
        !rules.contains_key(&libc::SYS_openat),
        "denied open must close the SYS_openat creat shares"
    );
    #[cfg(target_arch = "x86_64")]
    assert!(rules.contains_key(&libc::SYS_creat));
    assert!(rules.contains_key(&libc::SYS_faccessat));

    // execve denies refuse the spawn check through the same nr set.
    // The spawn entrypoint issues execve specifically (execvpe/execvp
    // land on SYS_execve on every supported libc), so an execveat-only
    // grant must NOT satisfy the check — the filter it selects would
    // block the child's startup exec.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["execve".to_string()];
    policy.syscalls.denied = vec!["execve".to_string()];
    assert!(!policy_allows_execve(&policy));
    let injected = allowed_syscall_names(&policy, true);
    assert!(
        !injected.iter().any(|s| s == "execve"),
        "denied execve must not be re-injected for startup"
    );
    assert!(
        injected.iter().any(|s| s == "execveat"),
        "non-denied execveat is still injected for startup"
    );

    policy.syscalls.allowed = vec!["execveat".to_string()];
    policy.syscalls.denied.clear();
    assert!(
        !policy_allows_execve(&policy),
        "an execveat-only grant cannot carry the spawn — the entrypoint issues execve"
    );

    policy.syscalls.allowed = vec!["execve".to_string(), "execveat".to_string()];
    assert!(
        policy_allows_execve(&policy),
        "an allowed, non-denied execve satisfies the spawn check"
    );
}

#[test]
fn execve_deny_refuses_spawn_even_under_allow_degraded() {
    // The degraded fallback tolerates a *missing* execve grant only:
    // an explicit `deny` resolves onto execve's nr, the startup filter
    // refuses to inject it, and the child's exec would fail at runtime
    // — so the spawn check must refuse first.
    let mut policy = Policy::default();
    policy.syscalls.denied = vec!["execve".to_string()];
    policy.sandbox.allow_degraded = true;
    assert!(execve_denied(&policy));
    assert!(
        require_execve_allowance(&policy).is_err(),
        "an explicit execve denial must refuse even with allow_degraded"
    );

    // A denied alias sharing execve's nr is the same verdict.
    policy.syscalls.allowed = vec!["execve".to_string()];
    assert!(
        require_execve_allowance(&policy).is_err(),
        "allow+deny still resolves to a denial (deny-wins)"
    );

    // The fallback still covers a merely missing grant.
    policy.syscalls.allowed.clear();
    policy.syscalls.denied.clear();
    assert!(!execve_denied(&policy));
    assert!(require_execve_allowance(&policy).is_ok());
}

/// Every name an analysis can put into a draft must become a rule on the
/// architecture it was measured on, or the server fails at run time.
#[test]
fn every_host_syscall_name_produces_a_rule() {
    let mut policy = Policy::default();
    policy.syscalls.allowed = (0..1000)
        .filter_map(|nr| HOST.name(nr))
        .map(str::to_string)
        .collect();
    assert!(policy.syscalls.allowed.len() > 300);
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    for name in &policy.syscalls.allowed {
        assert!(
            rules.contains_key(&HOST.number(name).unwrap()),
            "{name} has no rule"
        );
    }
    compile_seccomp(&policy).unwrap();
}

#[test]
fn unknown_syscall_name_produces_no_rule() {
    assert!(syscall_numbers("no_such_call").is_empty());
}

#[test]
fn io_uring_grants_are_surfaced_as_dangerous() {
    let mut policy = Policy::default();
    policy.syscalls.allowed = ["io_uring_setup", "io_uring_enter", "io_uring_register"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for name in ["io_uring_setup", "io_uring_enter", "io_uring_register"] {
        let grant = syscall_grant_intents(&policy, false, SocketRoute::Native)
            .into_iter()
            .find(|g| matches!(&g.subject, GrantSubject::Syscall { name: n } if n == name))
            .unwrap_or_else(|| panic!("missing grant for {name}"));
        assert_eq!(grant.state, ControlState::Planned);
        assert!(
            grant
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("dangerous syscall")),
            "{name} must carry the dangerous-syscall reason: {:?}",
            grant.reason
        );
    }
    // The mapping itself is intact: the names still produce rules.
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert!(rules.contains_key(&libc::SYS_io_uring_setup));
    assert!(rules.contains_key(&libc::SYS_io_uring_enter));
    assert!(rules.contains_key(&libc::SYS_io_uring_register));
}

#[test]
fn namespaced_socket_rule_pins_non_unix_domains() {
    // In namespaced mode the mountns shares the host filesystem and
    // Landlock cannot mediate AF_UNIX connect — socket() must deny
    // the unix domain regardless of the egress posture. An
    // unconditional allow (empty rule vec) would leave host daemon
    // sockets reachable.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["socket".to_string()];
    for deny_all in [true, false] {
        policy.network.outbound.deny_all_others = deny_all;
        let rules =
            collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Namespaced)
                .unwrap();
        let socket_rules = rules
            .get(&libc::SYS_socket)
            .expect("socket grant must produce a rule");
        // The AF_INET/AF_INET6 allowlist is expressed as OR'd
        // single-condition rules — one Eq condition on arg0 per
        // listed family — so exactly two rules, regardless of the
        // egress posture.
        assert_eq!(
            socket_rules.len(),
            2,
            "namespaced socket is pinned to the IP-family allowlist \
                 (deny_all={deny_all})"
        );
    }
    // PR-18: the native path pins the same way under deny-all —
    // AF_UNIX pathnames resolve on the shared host filesystem and
    // Landlock mediates neither path nor abstract sockets below
    // ABI v6/v9, so the family closes at socket() creation on both
    // routes. Under an open posture it stays unconditional.
    policy.network.outbound.deny_all_others = false;
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert!(
        rules.get(&libc::SYS_socket).is_some_and(|r| r.is_empty()),
        "native unrestricted socket stays unconditional"
    );
    policy.network.outbound.deny_all_others = true;
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert_eq!(
        rules.get(&libc::SYS_socket).map(|r| r.len()),
        Some(2),
        "native deny-all socket pins to the IP-family allowlist"
    );
}

/// Whether the filter lets this call through. Does what the kernel does, for
/// the instructions that the compiler uses.
fn lets_through(program: &BpfProgram, nr: i64, args: &[u64]) -> bool {
    let arch = match std::env::consts::ARCH {
        "x86_64" => 0xc000_003e_u32,
        _ => 0xc000_00b7,
    };
    let mut data = Vec::from((nr as i32).to_ne_bytes());
    data.extend(arch.to_ne_bytes());
    data.extend([0; 8]);
    for at in 0..6 {
        data.extend(args.get(at).unwrap_or(&0).to_ne_bytes());
    }
    let (words, _) = data.as_chunks::<4>();
    let mut value = 0;
    let mut at = 0;
    loop {
        let step = &program[at];
        at += 1;
        let (code, k) = (u32::from(step.code), step.k);
        let holds = match code {
            0x06 => return k == libc::SECCOMP_RET_ALLOW,
            0x05 => {
                at += k as usize;
                continue;
            }
            0x20 => {
                value = u32::from_ne_bytes(words[k as usize / 4]);
                continue;
            }
            0x54 => {
                value &= k;
                continue;
            }
            0x15 => value == k,
            0x25 => value > k,
            0x35 => value >= k,
            other => panic!("instruction {other:#x}"),
        };
        at += usize::from(if holds { step.jt } else { step.jf });
    }
}

/// Only sockets whose destinations the supervisor sees can be made.
#[test]
fn a_supervised_process_gets_tcp_and_udp_sockets_only() {
    let mut policy = Policy::default();
    policy.syscalls.allowed = ["socket", "setsockopt"].map(String::from).to_vec();
    for deny_all in [true, false] {
        policy.network.outbound.deny_all_others = deny_all;
        let filter = compile_seccomp_supervised(&policy, true).unwrap();
        for (domain, kind, protocol, opens) in [
            (libc::AF_INET, libc::SOCK_STREAM, 0, true),
            (
                libc::AF_INET6,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                true,
            ),
            (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP, true),
            (libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP, false),
            (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP, false),
            (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_MPTCP, false),
            (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP, false),
            (libc::AF_UNIX, libc::SOCK_STREAM, 0, false),
            (libc::AF_NETLINK, libc::SOCK_RAW, 0, false),
            (libc::AF_PACKET, libc::SOCK_DGRAM, 0, false),
            (libc::AF_VSOCK, libc::SOCK_STREAM, 0, false),
        ] {
            let args = [domain as u64, kind as u64, protocol as u64];
            let allowed = lets_through(&filter, libc::SYS_socket, &args);
            assert_eq!(allowed, opens, "{domain} {kind} {protocol}");
        }
        // These could send a packet by another way than its destination says.
        for (level, option, sets) in [
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE, true),
            (libc::IPPROTO_TCP, libc::TCP_NODELAY, true),
            (libc::IPPROTO_IP, libc::IP_TTL, true),
            (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, true),
            (libc::IPPROTO_IP, libc::IP_OPTIONS, false),
            (libc::IPPROTO_IPV6, libc::IPV6_RTHDR, false),
        ] {
            let args = [3, level as u64, option as u64];
            let allowed = lets_through(&filter, libc::SYS_setsockopt, &args);
            assert_eq!(allowed, sets, "{level} {option}");
        }
    }
}

#[test]
fn namespaced_socket_grant_reason_notes_af_unix_deny() {
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["socket".to_string()];
    let reason = syscall_grant_intents(&policy, false, SocketRoute::Namespaced)
        .into_iter()
        .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "socket"))
        .expect("socket grant")
        .reason
        .expect("namespaced socket grant carries a reason");
    assert!(reason.contains("AF_INET/AF_INET6"), "{reason}");
    assert!(reason.contains("AF_UNIX"), "{reason}");
    // deny_all_others does not relax the namespaced family pin.
    policy.network.outbound.deny_all_others = true;
    let reason_deny_all = syscall_grant_intents(&policy, false, SocketRoute::Namespaced)
        .into_iter()
        .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "socket"))
        .expect("socket grant")
        .reason
        .expect("namespaced socket grant carries a reason");
    assert_eq!(reason, reason_deny_all, "{reason_deny_all}");
    // PR-18: the native grant under deny-all names the same AF_UNIX
    // closure — the family pin exists on both routes now. Under an
    // open posture it pins nothing and claims no pin.
    let native_reason = syscall_grant_intents(&policy, false, SocketRoute::Native)
        .into_iter()
        .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "socket"))
        .expect("socket grant")
        .reason;
    assert!(
        native_reason
            .as_deref()
            .is_some_and(|r| r.contains("AF_UNIX")),
        "native deny-all socket must disclose the AF_UNIX closure: {native_reason:?}"
    );
    policy.network.outbound.deny_all_others = false;
    let native_open = syscall_grant_intents(&policy, false, SocketRoute::Native)
        .into_iter()
        .find(|g| matches!(&g.subject, GrantSubject::Syscall { name } if name == "socket"))
        .expect("socket grant")
        .reason;
    assert!(
        !native_open
            .as_deref()
            .is_some_and(|r| r.contains("AF_UNIX")),
        "open-posture native socket must not claim an AF_UNIX pin: {native_open:?}"
    );
}

#[test]
fn namespaced_socketpair_denies_unix_datagram_escape() {
    // The AF_UNIX+SOCK_DGRAM combination must be the only pair
    // refused: a datagram pair can sendto(2) any host unix pathname
    // over the shared mountns — the same escape the socket() family
    // pin closes. Or-rules accept a non-Unix domain or a
    // connection-bound type; PR-18 shares the denial with the
    // native route since socketpair's domain word sits outside the
    // socket() pin.
    let mut policy = Policy::default();
    policy.syscalls.allowed = vec!["socketpair".to_string()];
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Namespaced).unwrap();
    let pair_rules = rules
        .get(&libc::SYS_socketpair)
        .expect("socketpair grant must produce rules");
    assert_eq!(
        pair_rules.len(),
        3,
        "non-Unix domain, stream type or seqpacket type"
    );
    // PR-18: the native route carries the same datagram-pair
    // denial — socketpair's domain word is not covered by the
    // socket() family pin, so the sendto escape would stay open
    // without it. `allow unix="*"` lifts it with the family opt-in.
    let rules =
        collect_syscall_rules(&policy, &policy.syscalls.allowed, SocketRoute::Native).unwrap();
    assert_eq!(
        rules.get(&libc::SYS_socketpair).map(|r| r.len()),
        Some(3),
        "native socketpair denies the unix datagram pair too"
    );
    let mut star_policy = Policy::default();
    star_policy.network.outbound.egress_rules = vec![crate::policy::EgressRule {
        allow: true,
        dest: crate::policy::EgressDest::Unix("*".to_string()),
        proto: crate::policy::EgressProto::Tcp,
        port: None,
    }];
    star_policy.syscalls.allowed = vec!["socketpair".to_string()];
    let rules = collect_syscall_rules(
        &star_policy,
        &star_policy.syscalls.allowed,
        SocketRoute::Native,
    )
    .unwrap();
    assert!(
        rules
            .get(&libc::SYS_socketpair)
            .is_some_and(|r| r.is_empty()),
        "'allow unix=\"*\"' opens the family — socketpair stays unconditional"
    );

    // Live check: a forked child applies the namespaced filter and
    // proves the escape closed — socketpair(AF_UNIX, SOCK_DGRAM)
    // fails with the filter's EPERM so no sendto(2) can reach the
    // host pathname listener (bound outside /run by the parent),
    // while a connection-bound pair still works.
    policy.syscalls.allowed = ["socketpair", "sendto", "exit", "exit_group"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let program = compile_seccomp_inner_namespaced(&policy, false).unwrap();

    let dir = std::env::temp_dir().join(format!("mcp-writ-sp-{}", std::process::id())); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("listener.sock");
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let listener = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    assert!(
        listener >= 0,
        "listener socket: {}",
        std::io::Error::last_os_error()
    );
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    use std::os::unix::ffi::OsStrExt;
    let path_bytes = sock_path.as_os_str().as_bytes();
    assert!(path_bytes.len() < addr.sun_path.len());
    for (d, &b) in addr.sun_path.iter_mut().zip(path_bytes) {
        *d = b as libc::c_char;
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let rc = unsafe {
        libc::bind(
            listener,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "bind listener: {}", std::io::Error::last_os_error());

    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let _ = set_no_new_privs();
        if apply_seccomp_program(&program).is_err() {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(90) };
        }
        let mut sv = [-1i32; 2];
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) } == 0 {
            // The pair exists — the escape is open; prove the harm
            // by delivering a datagram to the host pathname, then
            // report failure.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::sendto(
                    sv[0],
                    b"x".as_ptr() as *const libc::c_void,
                    1,
                    0,
                    &addr as *const libc::sockaddr_un as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                );
                libc::_exit(91);
            }
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(92) };
        }
        // Connection-bound pairs stay usable — the pin is the
        // datagram type, not the family.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } != 0 {
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(93) };
        }
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(0) };
    }
    let mut status = 0i32;
    let mut done = false;
    for _ in 0..50 {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            done = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !done {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, &mut status, 0);
        }
    }
    std::fs::remove_dir_all(&dir).ok();
    assert!(done, "filtered child did not exit");
    assert!(
        libc::WIFEXITED(status),
        "child did not exit cleanly: {status:#x}"
    );
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "filtered child failed via exit {}",
        libc::WEXITSTATUS(status)
    );
    // And nothing arrived at the host pathname socket.
    let mut pfd = libc::pollfd {
        fd: listener,
        events: libc::POLLIN,
        revents: 0,
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(listener) };
    assert_eq!(
        n, 0,
        "a datagram reached the host pathname — the escape is open"
    );
}
