//! Which system calls of a process are reported to its supervisor.

use crate::warden::unotify::filter::{
    AUDIT_ARCH_NATIVE, BPF_ABS, BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W,
    X32_SYSCALL_BIT, jump, stmt,
};

/// The position of the address in `sendto` and `recvfrom`.
const ADDRESS_ARG: usize = 4;

/// Sends can name a destination. Received messages name their source, which
/// matters only if name lookups are redirected (`dns`). `sendmsg` and its
/// relatives keep the address behind a pointer, so all of them are reported.
pub(super) fn program(dns: bool) -> Vec<libc::sock_filter> {
    let mut out = vec![
        stmt(
            BPF_LD | BPF_W | BPF_ABS,
            std::mem::offset_of!(libc::seccomp_data, arch) as u32,
        ),
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        stmt(
            BPF_LD | BPF_W | BPF_ABS,
            std::mem::offset_of!(libc::seccomp_data, nr) as u32,
        ),
        jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
    ];
    let mut always = vec![libc::SYS_connect, libc::SYS_sendmsg, libc::SYS_sendmmsg];
    let mut with_address = vec![libc::SYS_sendto];
    if dns {
        always.extend([libc::SYS_recvmsg, libc::SYS_recvmmsg]);
        with_address.push(libc::SYS_recvfrom);
    }
    for nr in always {
        out.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 1));
        out.push(ret(libc::SECCOMP_RET_USER_NOTIF));
    }
    for nr in with_address {
        out.push(jump(BPF_JMP | BPF_JEQ | BPF_K, nr as u32, 0, 7));
        // Both halves of the pointer, each of which may be zero alone.
        for half in 0..2 {
            out.push(stmt(
                BPF_LD | BPF_W | BPF_ABS,
                (std::mem::offset_of!(libc::seccomp_data, args) + 8 * ADDRESS_ARG + 4 * half)
                    as u32,
            ));
            out.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
            out.push(ret(libc::SECCOMP_RET_USER_NOTIF));
        }
        out.push(ret(libc::SECCOMP_RET_ALLOW));
    }
    out.push(ret(libc::SECCOMP_RET_ALLOW));
    out
}

fn ret(action: u32) -> libc::sock_filter {
    stmt(BPF_RET | BPF_K, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the kernel would answer.
    fn run(program: &[libc::sock_filter], data: &libc::seccomp_data) -> u32 {
        // Safety: `data` is plain memory of that size.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let words: &[u32] = unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(data).cast(),
                size_of::<libc::seccomp_data>() / 4,
            )
        };
        let (mut at, mut loaded) = (0usize, 0u32);
        loop {
            let i = program[at];
            at += 1;
            match i.code {
                c if c == BPF_LD | BPF_W | BPF_ABS => loaded = words[i.k as usize / 4],
                c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                    at += usize::from(if loaded == i.k { i.jt } else { i.jf });
                }
                c if c == BPF_JMP | BPF_JGE | BPF_K => {
                    at += usize::from(if loaded >= i.k { i.jt } else { i.jf });
                }
                c if c == BPF_RET | BPF_K => return i.k,
                other => panic!("unexpected instruction {other:#x}"),
            }
        }
    }

    fn call(nr: libc::c_long, address: u64) -> libc::seccomp_data {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut data: libc::seccomp_data = unsafe { std::mem::zeroed() };
        data.nr = nr as i32;
        data.arch = AUDIT_ARCH_NATIVE;
        data.args[ADDRESS_ARG] = address;
        data
    }

    #[test]
    fn calls_that_can_name_an_address_are_reported() {
        const REPORTED: u32 = libc::SECCOMP_RET_USER_NOTIF;
        const ALLOWED: u32 = libc::SECCOMP_RET_ALLOW;
        for dns in [false, true] {
            let program = program(dns);
            let answer = |nr, address| run(&program, &call(nr, address));
            for nr in [libc::SYS_connect, libc::SYS_sendmsg, libc::SYS_sendmmsg] {
                assert_eq!(answer(nr, 0), REPORTED);
            }
            assert_eq!(answer(libc::SYS_sendto, 0), ALLOWED);
            assert_eq!(answer(libc::SYS_sendto, 0x1000), REPORTED);
            // A pointer whose lower half is zero is still a pointer.
            assert_eq!(answer(libc::SYS_sendto, 0x7f00_0000_0000), REPORTED);
            assert_eq!(answer(libc::SYS_read, 1), ALLOWED);
            let received = if dns { REPORTED } else { ALLOWED };
            assert_eq!(answer(libc::SYS_recvmsg, 0), received);
            assert_eq!(answer(libc::SYS_recvmmsg, 0), received);
            assert_eq!(answer(libc::SYS_recvfrom, 0x1000), received);
            assert_eq!(answer(libc::SYS_recvfrom, 0), ALLOWED);
        }
    }

    #[test]
    fn other_system_call_tables_end_the_process() {
        let program = program(true);
        let mut foreign = call(libc::SYS_read, 0);
        foreign.arch ^= 1;
        assert_eq!(run(&program, &foreign), libc::SECCOMP_RET_KILL_PROCESS);
        let x32 = call(libc::SYS_connect | 0x4000_0000, 0);
        assert_eq!(run(&program, &x32), libc::SECCOMP_RET_KILL_PROCESS);
    }
}
