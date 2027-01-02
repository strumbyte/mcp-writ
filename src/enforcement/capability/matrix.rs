use super::*;

// ---------------------------------------------------------------------------
// The mechanism catalog
// ---------------------------------------------------------------------------

/// Linux: Landlock + seccomp + `no_new_privs`. `auto` selects it only
/// when the namespaced route cannot run (probe unmet) and native
/// satisfies the policy — it is not the `run` default by preference.
pub const LINUX_NATIVE: MechanismCapability = MechanismCapability {
    id: "linux-native",
    os: "linux",
    selected_by: "run --linux-mechanism native, or `auto` when the namespaced \
                  route is unavailable and native satisfies the policy",
    status: "adopted",
    auto_candidate: true,
    controls: &[
        "os.privileges",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.syscalls",
        "os.ipc.unix",
        "os.ipc.signal",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: None,
            granularity: &[],
            transports: &[],
            note: "Landlock network rules bind a TCP port, not a destination — host \
                   rules are enforced by the Auditor's argument checks only; the \
                   `dns-gate` component can apply the same name rules to a \
                   workload that resolves through it, but it is not wired into \
                   this path",
        },
        LayerCapability {
            layer: "ip",
            os: Some("landlock netport (port-only)"),
            granularity: &["port"],
            transports: &["tcp"],
            note: "Landlock `ConnectTcp` netport rules narrow TCP connects to \
                   declared ports — a `*`-destination `port=` allow grants \
                   every host on that port and any other connect stays \
                   kernel-denied (ABI v4+); destination forms are \
                   inexpressible, so cidr and literal-IP host rules are \
                   enforced by the Auditor's argument checks only on this \
                   path; the opt-in `unotify-run` PoC supervises connect(2) \
                   destinations through seccomp user notification, and the \
                   opt-in `ebpf-run` route enforces them in-kernel through \
                   cgroup eBPF (needs privileges)",
        },
    ],
    transports: &["tcp"],
    requires: &[
        Requirement {
            id: "no-new-privs",
            detail: "PR_SET_NO_NEW_PRIVS is set unconditionally before the seccomp \
                     filter installs",
        },
        Requirement {
            id: "seccomp-bpf",
            detail: "the syscall allowlist filter must build and install — an \
                     install failure refuses the spawn",
        },
        Requirement {
            id: "landlock",
            detail: "kernel >= 5.13 for filesystem rules — a NotEnforced ruleset \
                     refuses the launch unless `sandbox allow_degraded`",
        },
    ],
    optional: &[
        Requirement {
            id: "landlock-abi-v4",
            detail: "kernel >= 6.7: ConnectTcp/BindTcp port rules — older kernels \
                     report PartiallyEnforced, tolerated only under `sandbox \
                     allow_degraded`",
        },
        Requirement {
            id: "landlock-abi-v6",
            detail: "kernel >= 6.12: Scope::AbstractUnixSocket + Scope::Signal — \
                     the IPC/signal containment baseline; below it the os.ipc.* \
                     controls report not_applied instead of claiming enforcement",
        },
        Requirement {
            id: "landlock-abi-v9",
            detail: "kernel >= 7.1: AccessFs::ResolveUnix — required by a \
                     path-bound `allow unix=` opt-in; the `unix=*` form needs \
                     no ABI and opens the family unscoped",
        },
    ],
    deficiencies: &[
        "no destination-IP egress narrowing — cidr rules and literal-IP host \
         rules stay Auditor-checked (`namespaced-run`/`unotify-run`/`ebpf-run` \
         close the IP layer on their opt-in paths)",
        "no destination-name egress narrowing — host rules stay Auditor-checked \
         (`dns-gate` can cover a workload pointed at it)",
        "no per-destination UDP control — deny-all removes UDP socket creation \
         outright",
        "inbound listen is never granted — Landlock BindTcp is not used",
        "kernel-level denies have no launch-time observation channel beyond the \
         child's errno — only the seccomp-audited denies emit an audit record",
        "AF_UNIX is contained by the seccomp socket() family pin only under \
         deny-all — an open posture leaves pathname and datagram unix sockets \
         unrestricted (abstract sockets still scoped on ABI v6+)",
        "abstract-AF_UNIX connects and cross-domain signals are unmediated on \
         kernels below Landlock ABI v6 (kernel 6.12)",
        "AF_UNIX pathname connects are not Landlock-mediated below ABI v9 — \
         the family pin plus `allow unix=` opt-ins carry the surface; unix \
         datagram `sendto` to a pathname is scoped only where ResolveUnix \
         exists",
        "device ioctls (AccessFs::IoctlDev, ABI v5) are not handled — a \
         granted fs tree keeps its device ioctls; handling it would deny \
         /dev/tty and ptmx ioctls every terminal workload needs",
    ],
    select: "the default native Linux Warden — fs/syscall/landing enforcement \
             whenever a policy needs them, with destination egress rules left \
             Auditor-checked",
    refuse: &[
        "a `deny` beneath an allowed fs parent — rejected at policy load",
        "the syscall allowlist omits a usable execve (execveat cannot carry the \
         spawn) — the spawn refuses unless `sandbox allow_degraded`",
        "the Landlock ruleset reports NotEnforced/PartiallyEnforced — refused \
         unless `sandbox allow_degraded`",
        "the command does not resolve or the sandbox apply fails — the spawn \
         aborts, never running unsandboxed",
    ],
};

/// Linux PoC: seccomp user-notification supervision of `connect(2)`.
pub const LINUX_UNOTIFY: MechanismCapability = MechanismCapability {
    id: "linux-unotify",
    os: "linux",
    selected_by: "unotify-run (opt-in PoC)",
    status: "poc",
    auto_candidate: false,
    controls: &[
        "os.privileges",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.syscalls",
        "os.ipc.unix",
        "os.ipc.signal",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("dns-gate (optional, external)"),
            granularity: &["fqdn"],
            transports: &["dns"],
            note: "host rules are name-layer; the dns-gate resolver enforces them \
                   for workloads pointed at it, and its allowlist export feeds \
                   this supervisor's grant source",
        },
        LayerCapability {
            layer: "ip",
            os: Some("seccomp-user-notif (PoC)"),
            granularity: &["cidr", "literal-ip"],
            transports: &["tcp"],
            note: "connect(2) destinations evaluated against cidr rules, IP-literal \
                   host rules, and live DNS-grant entries, then emulated on a \
                   dup'd socket fd; connect-only scope + supervisor-lifetime \
                   limits apply (see report limitations)",
        },
    ],
    transports: &["tcp"],
    requires: &[
        Requirement {
            id: "native-arch",
            detail: "x86_64 or aarch64 — the filter's audit arch is per-arch and \
                     compat tasks are killed rather than supervised",
        },
        Requirement {
            id: "seccomp-user-notif",
            detail: "seccomp(SECCOMP_GET_NOTIF_SIZES) answers with the expected \
                     ABI struct sizes (kernel >= 5.0)",
        },
        Requirement {
            id: "notif-continue",
            detail: "a live SECCOMP_USER_NOTIF_FLAG_CONTINUE round trip succeeds \
                     (kernel >= 5.5)",
        },
    ],
    optional: &[Requirement {
        id: "dns-gate",
        detail: "an external `dns-gate` with `--allowlist` export feeds \
                 TTL-scoped IP grants for allowed names",
    }],
    deficiencies: &[
        "connect(2) only — sendto/sendmsg, MSG_FASTOPEN, io_uring connect, fd \
         passing, and non-socket channels are outside this layer",
        "no UDP coverage at all",
        "no name-layer enforcement without the optional dns-gate pairing",
        "PoC scope — supervisor-lifetime enforcement, not the product route",
        "AF_UNIX/signal containment follows the native baseline — the \
         socket() family pin under deny-all plus Landlock scopes on ABI v6+; \
         below v6 abstract sockets and cross-domain signals are unmediated",
    ],
    select: "explicit opt-in PoC — per-destination IP enforcement on TCP \
             connect(2) without privileges, for evaluating the IP layer where \
             the namespaced route's requirements are unmet",
    refuse: &[
        "the capability probe reports an unmet requirement — refused, never \
         silently substituting the native path",
        "an allow rule carries a `port=` qualifier — unexpressible at this \
         layer, refused at the IP-layer projection",
        "`logging fail_closed` without a writable `--audit-log`",
    ],
};

/// Linux: private userns+netns whose only egress is a TUN-fed
/// userspace proxy + embedded DNS gate (PR-16 product route).
pub const LINUX_NAMESPACED: MechanismCapability = MechanismCapability {
    id: "linux-namespaced",
    os: "linux",
    selected_by: "run --linux-mechanism namespaced, or `auto` when the host \
                  probe is capable and the route satisfies the policy; the \
                  `namespaced-run` PoC launcher stays as a compatibility path",
    status: "adopted",
    auto_candidate: true,
    controls: &[
        "os.privileges",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.syscalls",
        "os.ipc.unix",
        "os.ipc.signal",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("embedded-dns-gate"),
            granularity: &["fqdn"],
            transports: &["dns"],
            note: "DNS (UDP+TCP port 53) is intercepted and answered by the \
                   embedded policy gate; allowed names mint TTL-scoped grants \
                   into the ip layer — DoT/DoH bypasses name evaluation \
                   (documented gap)",
        },
        LayerCapability {
            layer: "ip",
            os: Some("tun-userspace-proxy"),
            granularity: &["cidr", "literal-ip", "proto", "port"],
            transports: &["tcp", "udp"],
            note: "every flow traverses the TUN-fed userspace proxy: TCP is \
                   policy-checked at connect, UDP per datagram, with proto/port \
                   qualifiers; IPv4+IPv6 (PR-26a) — v6 extension chains, \
                   fragments, ICMPv6, and non-TCP/UDP protocols are dropped",
        },
    ],
    transports: &["tcp", "udp", "dns"],
    requires: &[
        Requirement {
            id: "userns",
            detail: "CLONE_NEWUSER unshares from a single-threaded process",
        },
        Requirement {
            id: "netns",
            detail: "CLONE_NEWNET creates the private network namespace",
        },
        Requirement {
            id: "mountns",
            detail: "CLONE_NEWNS creates the private mount namespace",
        },
        Requirement {
            id: "pidns",
            detail: "CLONE_NEWPID is granted by the same single unshare the \
                     probe measures — a failed unshare refuses",
        },
        Requirement {
            id: "pidfd_open",
            detail: "pidfd_open binds namespace helpers to stable kernel identities; waitid(P_PIDFD) and post-reap pidfd evidence confirm collection",
        },
        Requirement {
            id: "uid_gid_map",
            detail: "setgroups=deny + uid_map/gid_map writes map the launcher's \
                     euid to namespace-root",
        },
        Requirement {
            id: "proc_mount",
            detail: "remounting /proc inside the new user+pid namespace — the \
                     kernel requires a fully-visible /proc in the inherited \
                     mount namespace; a container or nested userns with masked \
                     /proc entries refuses EPERM",
        },
        Requirement {
            id: "tun",
            detail: "/dev/net/tun opens inside the fresh netns (IFF_TUN|IFF_NO_PI)",
        },
        Requirement {
            id: "loopback_up",
            detail: "rtnetlink brings the namespace's loopback up",
        },
        Requirement {
            id: "default_route_via_tun",
            detail: "rtnetlink adds the workload v4 address and default route \
                     via the TUN device",
        },
        Requirement {
            id: "ipv6_route_via_tun",
            detail: "rtnetlink adds the workload v6 address and v6 default \
                     route via the TUN device — required only when the kernel \
                     exposes an IPv6 stack (AF_INET6 socket creation \
                     succeeds); a kernel with no v6 at all runs the route \
                     v4-only instead of failing",
        },
    ],
    optional: &[],
    deficiencies: &[
        "v6 uninspectable elements stay dropped (extension-header chains, \
         fragments, ICMPv6 incl. Packet-Too-Big); a v6 destination the host \
         cannot dial fails closed per flow",
        "no IP-fragment reassembly; non-TCP/UDP protocols (ICMP, GRE, raw) are \
         dropped",
        "DoT/DoH bypasses name-layer enforcement — IP rules still apply",
        "name resolves that return shared/CDN IPs carry the usual \
         shared-IP ambiguity — the grant names the literal answer",
        "AF_UNIX is closed absolutely — the socket() pin admits only \
         AF_INET/AF_INET6 and /run is masked; `allow unix=` opt-ins refuse \
         at selection (signals stay confined by the pid namespace; the \
         Landlock scope adds the ABI v6 belt)",
    ],
    select: "the mechanism the design's `auto` Linux egress-selection prefers — \
             full TCP/UDP destination name+IP enforcement inside a private \
             netns without privileges, and the explicit \
             `--linux-mechanism namespaced` route",
    refuse: &[
        "any probe stage unmet — userns/netns/mountns/pidns/uid_gid_map/\
         proc_mount/tun/loopback_up/default_route_via_tun, and \
         ipv6_route_via_tun when the kernel exposes a v6 stack — refused, \
         never falls back",
        "an IPv6-scoped allow the host cannot route — a destination the \
         host has no v6 route to is dead policy, refused at selection",
        "`--upstream` missing or not an IP literal — the embedded gate refuses \
         to start",
        "a runtime proxy/DNS/audit failure — the launch stops rather than \
         weakening enforcement",
    ],
};

/// Linux, in a container or virtual machine: a supervisor beside the process
/// makes its network calls, where it cannot have a network namespace.
pub const LINUX_DESTINATIONS: MechanismCapability = MechanismCapability {
    id: "linux-destinations",
    os: "linux",
    selected_by: "the runner of a container or Linux virtual machine, for each process of a \
                  version 4 policy whose network rules Landlock cannot keep",
    status: "adopted",
    auto_candidate: false,
    controls: &[
        "os.privileges",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.syscalls",
        "os.ipc.unix",
        "os.ipc.signal",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("name-server-per-process"),
            granularity: &["fqdn"],
            transports: &["dns"],
            note: "where a rule names a host, or every destination is allowed, what a process \
                   sends to port 53 (UDP and TCP) goes to a name server of its own, which \
                   answers by its rules; an allowed name opens the addresses it has, for this \
                   process only and as long as the answer is valid; otherwise port 53 is like \
                   any other",
        },
        LayerCapability {
            layer: "ip",
            os: Some("seccomp-user-notif"),
            granularity: &["cidr", "literal-ip", "proto", "port"],
            transports: &["tcp", "udp"],
            note: "every call that can name a destination is reported to a supervisor, which \
                   judges the address it read and makes the call itself on the socket of the \
                   process: TCP at connect, UDP for every datagram; IPv4 and IPv6",
        },
    ],
    transports: &["tcp", "udp", "dns"],
    requires: &[
        Requirement {
            id: "seccomp-user-notif",
            detail: "kernel >= 5.19, x86_64 or aarch64",
        },
        Requirement {
            id: "pidfd_getfd",
            detail: "a container engine allows it with `--cap-add SYS_PTRACE`, which `run-image` \
                     adds where a policy needs it; the workload does not get the capability",
        },
        Requirement {
            id: "process_vm_readv",
            detail: "reads the addresses, and the data of UDP, from the memory of the process",
        },
    ],
    optional: &[],
    deficiencies: &[
        "DoT/DoH bypasses name-layer enforcement — IP rules still apply",
        "several names can share an address — a name opens the addresses it has",
        "no io_uring, raw sockets, MPTCP or TCP Fast Open; `allow unix=` opt-ins refuse",
        "no inbound listen",
        "every datagram and every `sendmsg` costs a switch to the supervisor; `read` and `write` \
         on a connected socket do not",
    ],
    select: "destination limits for each tool inside a container or virtual machine",
    refuse: &[
        "`pidfd_getfd`, `process_vm_readv` or seccomp notifications are not available — refused, \
         with how to start the container",
        "a rule names a Unix socket, or port 53 beside a rule with a name",
        "a rule allows a name, or denies one while the process could ask a name server by \
         itself, and no name server of /etc/resolv.conf can be reached",
        "the supervisor ends while the process runs — the process is stopped",
    ],
};

/// Linux opt-in: cgroup-eBPF socket-addr hooks (privileged).
pub const LINUX_EBPF: MechanismCapability = MechanismCapability {
    id: "linux-ebpf",
    os: "linux",
    selected_by: "ebpf-run (opt-in, privileged)",
    status: "opt-in",
    auto_candidate: false,
    controls: &[
        "os.privileges",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.syscalls",
        "os.ipc.unix",
        "os.ipc.signal",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("dns-gate (optional, external)"),
            granularity: &["fqdn"],
            transports: &["dns"],
            note: "host rules are name-layer; the dns-gate resolver enforces them \
                   for workloads pointed at it, and its allowlist export feeds \
                   this route's grant maps",
        },
        LayerCapability {
            layer: "ip",
            os: Some("cgroup-ebpf INET4/6_CONNECT + UDP4/6_SENDMSG"),
            granularity: &["cidr", "literal-ip", "proto", "port"],
            transports: &["tcp", "udp"],
            note: "connect(2) and UDP sendto/sendmsg destinations enforced \
                   in-kernel against cidr rules, IP-literal host rules, and \
                   dynamic grants with proto/port scope; cgroup-scoped \
                   coverage applies (see report limitations)",
        },
    ],
    transports: &["tcp", "udp"],
    requires: &[
        Requirement {
            id: "cgroup-v2",
            detail: "a unified cgroup2 hierarchy mounted at /sys/fs/cgroup",
        },
        Requirement {
            id: "cap-bpf-or-sys-admin",
            detail: "CAP_BPF or CAP_SYS_ADMIN for bpf() program/map ops",
        },
        Requirement {
            id: "cap-net-admin",
            detail: "CAP_NET_ADMIN for cgroup program attach",
        },
        Requirement {
            id: "cgroup-writable",
            detail: "write access on the cgroup v2 hierarchy to create the \
                     private cgroup",
        },
        Requirement {
            id: "bpf-syscall",
            detail: "bpf(BPF_MAP_CREATE) succeeds — not blocked by \
                     unprivileged_bpf_disabled or LSM policy",
        },
        Requirement {
            id: "cgroup-bpf-connect",
            detail: "a CGROUP_SOCK_ADDR/INET4_CONNECT program loads — \
                     CONFIG_CGROUP_BPF and the socket-addr attach type exist",
        },
    ],
    optional: &[Requirement {
        id: "dns-gate",
        detail: "an external `dns-gate` with `--allowlist` export feeds \
                 TTL-scoped IP grants for allowed names",
    }],
    deficiencies: &[
        "connect(2)/UDP sendmsg destinations only — MSG_FASTOPEN, io_uring, fd \
         passing, and non-socket channels are outside",
        "IPv4/IPv6 only — other families do not reach the socket-addr hooks",
        "cgroup-scoped — a workload moved out of the private cgroup escapes the \
         hooks",
        "privileged route — needs CAP_BPF/CAP_SYS_ADMIN + CAP_NET_ADMIN + a \
         writable cgroup v2 hierarchy",
        "AF_UNIX/signal containment follows the native baseline — the \
         socket() family pin under deny-all plus Landlock scopes on ABI v6+; \
         below v6 abstract sockets and cross-domain signals are unmediated",
    ],
    select: "explicit opt-in — in-kernel per-destination IP enforcement where \
             privileges allow and the namespaced route's isolation is not \
             needed",
    refuse: &[
        "the capability probe reports an unmet requirement — refused, never \
         silently substituting the native path",
        "the policy's rule set exceeds the generated-program bound — refused \
         rather than silently dropping rules",
        "a filesystem write grant overlapping /sys/fs/cgroup — the workload \
         could migrate out of the enforced cgroup",
    ],
};

/// macOS: `sandbox-exec` + generated SBPL profile — the `run` default.
pub const MACOS_SBPL: MechanismCapability = MechanismCapability {
    id: "macos-sbpl",
    os: "macos",
    selected_by: "run (default native Warden)",
    status: "adopted",
    auto_candidate: false,
    controls: &[
        "os.sandbox",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.process",
        "os.syscalls",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: None,
            granularity: &[],
            transports: &[],
            note: "the SBPL profile can only express localhost TCP destinations — \
                   host rules are enforced by the Auditor's argument checks only; \
                   the `dns-gate` component can apply the same name rules to a \
                   workload that resolves through it, but it is not wired into \
                   this path",
        },
        LayerCapability {
            layer: "ip",
            os: Some("sbpl remote-tcp (loopback port-only)"),
            granularity: &["port"],
            transports: &["tcp"],
            note: "the SBPL profile expresses only `localhost:port` remote-TCP \
                   rules — cidr allow rules are enforced by the Auditor's \
                   argument checks only, and a remote `host=` allow under \
                   deny-all refuses the spawn rather than mapping it to \
                   localhost",
        },
    ],
    transports: &["tcp"],
    requires: &[Requirement {
        id: "sandbox-exec",
        detail: "the sandbox-exec binary must exist and launch — a missing or \
                 rejected launch fails the spawn",
    }],
    optional: &[],
    deficiencies: &[
        "no destination egress expressible — only loopback TCP ports \
         (`macos-connect-proxy` adds name+IP destination enforcement)",
        "no syscall allowlist mechanism on macOS",
        "deprecated mechanism — sandbox-exec exposes no kernel-acceptance query, \
         so the per-domain controls stay unobserved",
        "per-tool filesystem is Auditor-only — OS rules cover the global lists \
         only",
    ],
    select: "the only native macOS mechanism — legacy sandbox-exec + generated \
             SBPL profile",
    refuse: &[
        "a remote hostname under deny-all — the spawn fails rather than mapping \
         it to localhost",
        "sandbox-exec missing, or the generated profile rejected — the spawn \
         fails",
    ],
};

/// macOS: SBPL loopback pin + CONNECT proxy destination control.
pub const MACOS_CONNECT_PROXY: MechanismCapability = MechanismCapability {
    id: "macos-connect-proxy",
    os: "macos",
    selected_by: "run (a version 4 process with limited destinations), or macos-proxy-run",
    status: "opt-in",
    auto_candidate: false,
    controls: &[
        "os.sandbox",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.process",
        "os.syscalls",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("connect-proxy"),
            granularity: &["fqdn"],
            transports: &["tcp"],
            note: "CONNECT authority names evaluated by the proxy against \
                   allow/deny host rules (deny wins, deny_all_others applies); \
                   allowed names are resolved outside the sandbox and mint \
                   fixed-cap grants into the IP layer under the covering rules' \
                   proto/port qualifiers",
        },
        LayerCapability {
            layer: "ip",
            os: Some("connect-proxy + sbpl loopback pin"),
            granularity: &["cidr", "literal-ip", "port"],
            transports: &["tcp"],
            note: "SBPL pins outbound TCP connects to the loopback proxy, except \
                   for a port of this machine that the policy names, which is \
                   reached directly and not counted by the proxy; the proxy \
                   enforces cidr/IP-literal rules, deny rules, and minted \
                   grants per flow before dialing outward",
        },
    ],
    transports: &["tcp"],
    requires: &[
        Requirement {
            id: "sandbox-exec",
            detail: "the sandbox-exec binary must exist and launch — the loopback \
                     pin depends on it",
        },
        Requirement {
            id: "loopback-bind",
            detail: "a loopback TCP listener binds for the proxy — its address \
                     is injected into the profile",
        },
    ],
    optional: &[],
    deficiencies: &[
        "TCP only — the profile denies all UDP egress outright",
        "programs that have trustd of macOS verify certificates, such as those in \
         Go, verify no server unless the policy says `system-certificate-check \
         allow=#true`; that opens a way around the proxy, because trustd fetches \
         what the URLs in a certificate name, from any web server and for any \
         process that asks",
        "a client that ignores the injected proxy env gets out only through the \
         library that `run` loads into it, which programs of macOS itself and \
         some signed ones do not load; without it, and under `macos-proxy-run`, \
         it has no egress (fail-closed)",
        "the proxy is trusted code in the launcher process — a launcher \
         compromise voids the mechanism",
        "minted name->IP grants use a fixed 5-minute cap — getaddrinfo exposes \
         no TTL",
        "the pin relies on deprecated sandbox-exec — same kernel-observability \
         gap as the native path",
    ],
    select: "`run` picks it for each process of a version 4 policy that may reach \
             only some destinations beyond ports of this machine, or all but those \
             of a host or CIDR `deny` — not for one with `allow host=\"*\"` for \
             every port and no `deny`; the opt-in `macos-proxy-run` uses it for \
             every policy before version 4",
    refuse: &[
        "the proxy cannot bind/listen or the SBPL build fails — refused; never \
         silently substitutes the native-only path",
    ],
};

/// Windows: an AppContainer without network capabilities + CONNECT proxy
/// destination control.
pub const WINDOWS_CONNECT_PROXY: MechanismCapability = MechanismCapability {
    id: "windows-connect-proxy",
    os: "windows",
    selected_by: "run (a version 4 process with limited destinations)",
    status: "adopted",
    auto_candidate: false,
    controls: WINDOWS_APPCONTAINER.controls,
    layers: [
        LayerCapability {
            layer: "name",
            os: Some("connect-proxy"),
            granularity: &["fqdn"],
            transports: &["tcp"],
            note: "CONNECT authority names evaluated by the proxy against \
                   allow/deny host rules (deny wins, deny_all_others applies); \
                   allowed names are resolved outside the sandbox and mint \
                   fixed-cap grants into the IP layer under the covering rules' \
                   proto/port qualifiers",
        },
        LayerCapability {
            layer: "ip",
            os: Some("connect-proxy + appcontainer without network capabilities"),
            granularity: &["cidr", "literal-ip", "port"],
            transports: &["tcp"],
            note: "without network capabilities the process reaches only \
                   listeners of its own package, such as the one the proxy \
                   opened under the package's identity; the proxy enforces \
                   cidr/IP-literal rules, ports of this machine, deny rules, \
                   and minted grants per flow before dialing outward",
        },
    ],
    transports: &["tcp"],
    requires: &[
        Requirement {
            id: "appcontainer-api",
            detail: "CreateAppContainerProfile, and CreateAppContainerToken to \
                     listen under the identity of the package — in-box Windows \
                     APIs",
        },
        Requirement {
            id: "loopback-bind",
            detail: "a TCP listener on 127.0.0.1 and, where there is IPv6, on \
                     ::1 binds for the proxy",
        },
    ],
    optional: &[],
    deficiencies: &[
        "TCP only — without network capabilities there is no UDP egress",
        "a client that ignores the injected proxy env has no egress (fail-closed)",
        "the proxy is trusted code in the launcher process — a launcher \
         compromise voids the mechanism",
        "minted name->IP grants use a fixed 5-minute cap — getaddrinfo exposes \
         no TTL",
    ],
    select: "`run` picks it under AppContainer for each process of a version 4 \
             policy that may connect anywhere, unless it may connect to every \
             destination and accept connections too",
    refuse: &[
        "the proxy cannot listen, or the token of the suspended process has a \
         network capability — refused; never silently substitutes the \
         all-or-none path",
        "LPAC (`MCP_WRIT_WINDOWS_LPAC=1`), where programs cannot use sockets — \
         refused",
    ],
};

/// Windows: AppContainer + Job Object + DACL grants — the `run` default.
pub const WINDOWS_APPCONTAINER: MechanismCapability = MechanismCapability {
    id: "windows-appcontainer",
    os: "windows",
    selected_by: "run (default), or --windows-mechanism appcontainer",
    status: "adopted",
    auto_candidate: false,
    controls: &[
        "os.process",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.net.loopback",
        "os.syscalls",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: None,
            granularity: &[],
            transports: &[],
            note: "AppContainer capabilities are all-or-none — host rules are \
                   enforced by the Auditor's argument checks only; for a \
                   version 4 policy `windows-connect-proxy` limits names, \
                   otherwise that needs a network broker in front of the \
                   sandbox or a guest network (--isolation windows-sandbox, \
                   --engine wslc)",
        },
        LayerCapability {
            layer: "ip",
            os: None,
            granularity: &[],
            transports: &[],
            note: "AppContainer capabilities cannot bind a destination address — \
                   cidr rules and literal-IP host rules are enforced by the \
                   Auditor's argument checks only",
        },
    ],
    transports: &[],
    requires: &[
        Requirement {
            id: "appcontainer-api",
            detail: "CreateAppContainerProfile + capability SIDs — in-box \
                     Windows APIs",
        },
        Requirement {
            id: "job-object",
            detail: "a kill-on-close Job Object the child is assigned to",
        },
    ],
    optional: &[],
    deficiencies: &[
        "no per-destination egress by itself — network capabilities are \
         all-or-none (`windows-connect-proxy` adds name+IP destination \
         enforcement for a version 4 policy; the opt-in \
         `--windows-mechanism psec` path expresses IPv4 destination rules)",
        "no syscall allowlist mechanism on Windows",
        "ambient read access via ALL_APPLICATION_PACKAGES stays ambient — only \
         explicit ACL grants are enumerated",
    ],
    select: "the default native Windows mechanism — AppContainer profile + \
             capability SIDs + DACL grants + Job Object",
    refuse: &[
        "deny-all plus a nonempty `allow` list before version 4 — \
         unexpressible as capabilities, rejected at load",
        "profile or capability setup failure — the spawn fails",
    ],
};

/// Windows conditional: PSEC v1.0 security environment — opt-in.
pub const WINDOWS_PSEC: MechanismCapability = MechanismCapability {
    id: "windows-psec",
    os: "windows",
    selected_by: "--windows-mechanism psec (opt-in, conditional)",
    status: "adopted-conditional",
    auto_candidate: false,
    controls: &[
        "os.process",
        "os.fs",
        "os.net.outbound",
        "os.net.inbound",
        "os.net.loopback",
        "os.syscalls",
    ],
    layers: [
        LayerCapability {
            layer: "name",
            os: None,
            granularity: &[],
            transports: &[],
            note: "PSEC cannot express a destination name — host rules are \
                   enforced by the Auditor's argument checks only, and no \
                   native-Windows name layer exists to wire them to: PSEC \
                   v1.0 has no loopback exemption, so a loopback DNS gate \
                   or CONNECT proxy cannot be reached by the workload; \
                   name-based egress needs a network broker in front of the \
                   sandbox or a guest network (--isolation windows-sandbox, \
                   --engine wslc)",
        },
        LayerCapability {
            layer: "ip",
            os: Some("psec"),
            granularity: &["literal-ip"],
            transports: &["any"],
            note: "PSEC v1.0 encodes literal IPv4 destination /32 egress rules \
                   — IPv6, non-/32 prefixes, and port-qualified destinations \
                   are refused at policy load",
        },
    ],
    transports: &["any"],
    requires: &[
        Requirement {
            id: "x86-64",
            detail: "the capability probe refuses ARM64 and other architectures \
                     — the verified surface is x86-64 only",
        },
        Requirement {
            id: "processmodel-psec-1.x",
            detail: "processmodel.dll exports resolve and \
                     IsProcessSecurityEnvironmentVersionSupported accepts the \
                     1.x schema — probed per launch",
        },
    ],
    optional: &[],
    deficiencies: &[
        "IPv4 /32 literal destinations only — no IPv6, no prefixes, no port \
         qualifiers, no names",
        "no ingress section and no loopback exemption — inbound listen and HTTP \
         transports refuse",
        "the child environment is mechanism-managed — allow lists and TMPDIR \
         overrides refuse",
        "preview contract — conditional status, x86-64 verified surface only",
    ],
    select: "explicit opt-in — real per-destination IPv4 egress on native \
             Windows where AppContainer has none",
    refuse: &[
        "the capability probe fails — refused, never falls back to AppContainer",
        "a policy the spec cannot express — non-IPv4 destinations, hostnames, \
         env allow lists, unrestricted egress, inbound listen, HTTP transport \
         — refused at the policy-check stage",
    ],
};

/// Any other OS: no OS sandbox mechanism — the honest `none` row.
pub const GENERIC_NONE: MechanismCapability = MechanismCapability {
    id: "generic-none",
    os: "other",
    selected_by: "run (fallback — no OS sandbox exists)",
    status: "none",
    auto_candidate: false,
    controls: &["os.sandbox"],
    layers: [
        LayerCapability {
            layer: "name",
            os: None,
            granularity: &[],
            transports: &[],
            note: "no OS sandbox mechanism exists on this platform — host rules \
                   are enforced by the Auditor's argument checks only",
        },
        LayerCapability {
            layer: "ip",
            os: None,
            granularity: &[],
            transports: &[],
            note: "no OS sandbox mechanism exists on this platform — cidr rules \
                   are enforced by the Auditor's argument checks only",
        },
    ],
    transports: &[],
    requires: &[],
    optional: &[],
    deficiencies: &[
        "no OS sandbox mechanism — every OS-layer control is NotApplied and \
         the Auditor surface alone applies",
    ],
    select: "unrecognized host OS — the launch continues unsandboxed with a \
             warning rather than refusing",
    refuse: &[],
};

/// Every mechanism row, in catalog order.
pub const MECHANISMS: &[MechanismCapability] = &[
    LINUX_NATIVE,
    LINUX_UNOTIFY,
    LINUX_NAMESPACED,
    LINUX_EBPF,
    LINUX_DESTINATIONS,
    MACOS_SBPL,
    MACOS_CONNECT_PROXY,
    WINDOWS_APPCONTAINER,
    WINDOWS_CONNECT_PROXY,
    WINDOWS_PSEC,
    GENERIC_NONE,
];

/// The launch + RPC controls every mechanism shares — the
/// OS-independent enforcement surface.
pub const COMMON_CONTROLS: &[CommonControl] = &[
    CommonControl {
        id: "launch.identity",
        layer: "launch",
        mechanism: "verifier allowlist",
        note: "hash-pinned payload identity verified before spawn on every OS",
    },
    CommonControl {
        id: "launch.env",
        layer: "launch",
        mechanism: "spawn env",
        note: "the restricted child environment is applied at launch on every \
               OS, including --dry-run and skip-sandbox runs",
    },
    CommonControl {
        id: "rpc.tools",
        layer: "rpc",
        mechanism: "auditor",
        note: "per-tool allowlist on tools/call",
    },
    CommonControl {
        id: "rpc.tools_list",
        layer: "rpc",
        mechanism: "auditor",
        note: "tools/list shape enforcement",
    },
    CommonControl {
        id: "rpc.secret_overlay",
        layer: "rpc",
        mechanism: "auditor",
        note: "secret values overlaid on RPC arguments",
    },
    CommonControl {
        id: "rpc.trajectory",
        layer: "rpc",
        mechanism: "auditor",
        note: "opt-in trajectory rules",
    },
    CommonControl {
        id: "rpc.confused_deputy",
        layer: "rpc",
        mechanism: "auditor",
        note: "opt-in confused-deputy protection",
    },
];

/// The `--isolation` boundaries — coarser substrates the mechanism rows
/// do not cover.
pub const BOUNDARIES: &[BoundaryCapability] = &[
    BoundaryCapability {
        kind: IsolationKind::Container,
        host: "any host with a resolvable engine",
        engines: &["docker", "podman", "wslc"],
        status: "adopted",
        note: "the default run-image isolation — a normal OCI container; `--engine \
               wslc` is a Windows-only explicit engine whose session VM is \
               substrate plumbing, not the boundary",
    },
    BoundaryCapability {
        kind: IsolationKind::Kata,
        host: "linux",
        engines: &["docker"],
        status: "adopted-conditional",
        note: "needs a kata runtime registered with dockerd plus /dev/kvm and \
               /dev/vhost-vsock — a dedicated QEMU VM per launch",
    },
    BoundaryCapability {
        kind: IsolationKind::AppleContainer,
        host: "macos arm64",
        engines: &["container"],
        status: "adopted-conditional",
        note: "Apple's `container` tool — one Virtualization.framework Linux VM \
               per container; needs `container system` running",
    },
    BoundaryCapability {
        kind: IsolationKind::HyperV,
        host: "windows x86-64",
        engines: &["docker"],
        status: "adopted-conditional",
        note: "a Hyper-V isolated Windows container — needs OSType=windows plus \
               vmcompute/hns; the image's OS build must not exceed the host's",
    },
    BoundaryCapability {
        kind: IsolationKind::WindowsSandbox,
        host: "windows x86-64",
        engines: &["wsb"],
        status: "adopted-conditional",
        note: "the Store `wsb` CLI behind the relay — one disposable VM per `run` \
               launch (never `run-image`)",
    },
];
