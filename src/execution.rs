//! Where a policy workload actually runs.
//!
//! These are leaf value types (layer 0 — see `docs/modules.md`): they must
//! not depend on `policy`, `runtime`, `warden`, or `container`. Policy
//! validation, launch planning, and reporting all decide against the
//! *workload* target recorded here, never against the CLI host's build OS.

/// Operating system the workload will run under.
///
/// `Other` exists so [`TargetOs::host`] can describe hosts without dedicated
/// policy semantics; it is intentionally not reachable through
/// [`TargetOs::parse`] — an unrecognized target name is an explicit error,
/// never a silent default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetOs {
    Windows,
    Linux,
    MacOs,
    /// An OS with no dedicated policy semantics. Generic checks still run
    /// and path handling falls back to POSIX rules (`/` separators,
    /// case-sensitive components).
    Other(&'static str),
}

impl TargetOs {
    /// The OS this process was built for.
    pub fn host() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other(std::env::consts::OS)
        }
    }

    /// Parse an explicit target OS name. Unknown names are rejected — the
    /// caller must not fall back to the host OS when the user asked for a
    /// target we cannot reason about.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "windows" => Ok(Self::Windows),
            "linux" => Ok(Self::Linux),
            "macos" | "darwin" => Ok(Self::MacOs),
            other => Err(format!(
                "unknown target OS '{other}' (supported: windows, linux, macos)"
            )),
        }
    }

    /// Stable lowercase name for diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Other(name) => name,
        }
    }

    /// Whether `\` separates path components on this target.
    ///
    /// POSIX targets treat `\` as a literal filename character, so a pattern
    /// such as `a\b` must not be reinterpreted as `a/b`.
    pub fn separates_backslash(self) -> bool {
        matches!(self, Self::Windows)
    }

    /// Whether filesystem path components compare case-insensitively on
    /// this target's default filesystem (NTFS / default APFS).
    pub fn paths_case_insensitive(self) -> bool {
        matches!(self, Self::Windows | Self::MacOs)
    }
}

/// CPU architecture the workload will run on.
///
/// Carried on [`ExecutionTarget`] for reporting and future arch-dependent
/// rules; policy validation currently does not branch on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetArch {
    X86_64,
    Aarch64,
    /// Any other architecture — `std::env::consts::ARCH` on the host, or
    /// the image-reported architecture for container workloads
    /// (`amd64`, `arm/v7`, …). Owned so the recorded name is not lost.
    Other(String),
}

impl TargetArch {
    /// The architecture this process was built for.
    pub fn host() -> Self {
        match std::env::consts::ARCH {
            "x86_64" => Self::X86_64,
            "aarch64" => Self::Aarch64,
            other => Self::Other(other.to_string()),
        }
    }

    /// Stable name for diagnostics.
    pub fn name(&self) -> &str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Other(name) => name.as_str(),
        }
    }

    /// The OCI image-platform spelling of this arch (`amd64`, `arm64`,
    /// …) — the value image inspect reports and `--platform` selectors
    /// take. `Other` names are already image-reported spellings and pass
    /// through unchanged.
    pub fn oci_name(&self) -> &str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
            Self::Other(name) => name.as_str(),
        }
    }
}

/// How the workload is executed relative to this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionSubstrate {
    /// Spawned directly on this machine's OS.
    Native,
    /// Runs inside a container image (the in-guest `mcp-secure-runner`).
    Container,
    /// Runs inside a VM or stronger sandbox boundary (future work).
    Vm,
}

impl ExecutionSubstrate {
    /// Stable name for diagnostics and reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Container => "container",
            Self::Vm => "vm",
        }
    }
}

/// The isolation method a launch selects — the vocabulary `--isolation`,
/// the backend registry, and the launch report all share.
///
/// A name being listed here is not a claim it is implemented:
/// `container::backends` resolves a kind to a backend or refuses it
/// explicitly. Engine selection (`--engine`) and isolation selection are
/// separate axes — the engine is the CLI the substrate is driven
/// through, the isolation is the boundary the workload gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsolationKind {
    /// A normal OCI container on the resolved engine — the existing
    /// `run-image` default.
    Container,
    /// Kata Containers via the docker engine's registered `kata`
    /// runtime — `docker run --runtime kata` gives one QEMU-backed VM
    /// per launch (Linux host; see docs/validation/kata.md).
    Kata,
    /// Apple's `container` tool — one Virtualization.framework Linux VM
    /// per container on a macOS arm64 host (see
    /// docs/validation/apple-container.md).
    AppleContainer,
    /// A Hyper-V isolated Windows container (implemented by a later PR).
    HyperV,
    /// Windows Sandbox (implemented by a later PR).
    WindowsSandbox,
}

impl IsolationKind {
    /// Parse an `--isolation` value. Recognized names parse even when no
    /// backend implements them yet — resolution refuses them explicitly
    /// rather than letting an unrecognized name alias to a weaker
    /// boundary.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "container" => Ok(Self::Container),
            "kata" => Ok(Self::Kata),
            "apple-container" | "apple" => Ok(Self::AppleContainer),
            "hyperv" | "hyper-v" => Ok(Self::HyperV),
            "windows-sandbox" => Ok(Self::WindowsSandbox),
            other => Err(format!(
                "unknown isolation method '{other}' \
                 (known: container, kata, apple-container, hyperv, windows-sandbox)"
            )),
        }
    }

    /// Stable lowercase name for reports and diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Kata => "kata",
            Self::AppleContainer => "apple-container",
            Self::HyperV => "hyperv",
            Self::WindowsSandbox => "windows-sandbox",
        }
    }

    /// The coarse execution substrate this isolation produces — the
    /// value [`ExecutionTarget::substrate`] records.
    pub fn substrate(self) -> ExecutionSubstrate {
        match self {
            Self::Container => ExecutionSubstrate::Container,
            _ => ExecutionSubstrate::Vm,
        }
    }

    /// The isolation unit granularity a launch gets — what one unit of
    /// the boundary isolates (a container vs a dedicated VM).
    pub fn unit(self) -> IsolationUnit {
        match self {
            Self::Container => IsolationUnit::Container,
            _ => IsolationUnit::Vm,
        }
    }

    /// The workload OS this isolation method is designed to carry — what
    /// `plan`'s recorded target reports. Windows-scoped methods (Hyper-V
    /// isolated containers, Windows Sandbox) carry a Windows guest; the
    /// OCI-family methods carry the Linux guest contract.
    pub fn guest_os(self) -> TargetOs {
        match self {
            Self::HyperV | Self::WindowsSandbox => TargetOs::Windows,
            _ => TargetOs::Linux,
        }
    }
}

/// The native-process sandbox mechanism a Windows launch applies — the
/// vocabulary `--windows-mechanism` selects from.
///
/// This is the mechanism axis of the *native* Windows launch path only:
/// it is orthogonal to [`IsolationKind`] (the boundary axis — native
/// process vs container vs VM) and to the container backends. Selecting
/// `Psec` requests a child created with a Process Security Environment
/// (`processmodel.dll`, `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`)
/// instead of an AppContainer profile; the selection is fail-closed —
/// an unavailable or unexpressible configuration refuses the launch and
/// never falls back to AppContainer.
///
/// PSEC is integrated at **conditional** status: the public schema is
/// provisional (the upstream `ProcessSecurityEnvironment.fbs` changed
/// shape across releases), the measured host contract covers schema
/// v1.0 only, custom process-environment delivery is impossible
/// (a PSEC child gets a mechanism-managed environment; `lpEnvironment`
/// is rejected at `CreateProcessW`), and the verified surface is
/// x86-64 machines only — the capability probe refuses other
/// architectures rather than claiming unverified support. Defaulting
/// was evaluated and rejected (PR-12): the mechanism stays opt-in
/// until the gaps named in `docs/validation/windows-isolation.md`
/// close. See that document for the evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WindowsNativeMechanism {
    /// AppContainer profile + capability SIDs + DACL grants + Job
    /// Object — the established default native Windows path.
    #[default]
    AppContainer,
    /// Process Security Environment (conditional status): policy fs
    /// deny/read-only/read-write lists and an egress deny-all posture
    /// encoded as a PSEC v1.0 spec; no custom child environment block.
    Psec,
}

impl WindowsNativeMechanism {
    /// Parse a `--windows-mechanism` value. Unknown names are an explicit
    /// error — the mechanism must never silently alias to the default.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "appcontainer" => Ok(Self::AppContainer),
            "psec" => Ok(Self::Psec),
            other => Err(format!(
                "unknown windows mechanism '{other}' \
                 (known: appcontainer, psec)"
            )),
        }
    }

    /// Stable lowercase name for reports and diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::AppContainer => "appcontainer",
            Self::Psec => "psec",
        }
    }
}

/// `--linux-mechanism` — the requested native Linux egress mechanism
/// mode (`auto`, `namespaced`, `native`).
///
/// `auto` (the default) is capability-based selection, not a fallback
/// chain: it prefers the `namespaced` route (userns+netns+mountns +
/// TUN + in-process TCP/UDP egress proxy) when the host probe is
/// capable *and* the route can express the whole requested policy,
/// selects the plain Landlock+seccomp route only when namespaced is
/// unavailable *and* native demonstrably satisfies the policy, and
/// refuses when neither does. An explicit `namespaced` or `native`
/// request is fail-closed — it never silently runs the other
/// mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LinuxMechanismRequest {
    /// Select the best mechanism that fully satisfies the policy.
    #[default]
    Auto,
    /// Require the namespaced TUN-proxy route; refuse on any unmet
    /// host capability or policy requirement.
    Namespaced,
    /// Require the plain Landlock+seccomp route; refuse when the
    /// policy exceeds what it can express/enforce.
    Native,
}

impl LinuxMechanismRequest {
    /// Parse a `--linux-mechanism` value. Unknown names are an explicit
    /// error — a misspelled mechanism must never alias to `auto`.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "namespaced" => Ok(Self::Namespaced),
            "native" => Ok(Self::Native),
            other => Err(format!(
                "unknown linux mechanism '{other}' \
                 (known: auto, namespaced, native)"
            )),
        }
    }

    /// Stable lowercase name for reports and diagnostics.
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Namespaced => "namespaced",
            Self::Native => "native",
        }
    }

    /// The mechanism an explicit request binds (`auto` binds nothing —
    /// it resolves at selection time).
    pub fn as_native(self) -> Option<LinuxNativeMechanism> {
        match self {
            Self::Auto => None,
            Self::Namespaced => Some(LinuxNativeMechanism::Namespaced),
            Self::Native => Some(LinuxNativeMechanism::Native),
        }
    }
}

/// The resolved native Linux mechanism — what a launch actually
/// applies. `auto` resolves to one of these; explicit requests map
/// one-to-one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinuxNativeMechanism {
    /// `userns+netns+mountns` + TUN + in-process TCP/UDP egress proxy
    /// with an embedded DNS gate (the PR-09 mechanism, productized).
    Namespaced,
    /// Plain Landlock (fs + V4 netport) + seccomp — the pre-PR-16
    /// native Linux path.
    Native,
}

impl LinuxNativeMechanism {
    /// Stable lowercase name for `target.native_linux_mechanism`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Namespaced => "namespaced",
            Self::Native => "native",
        }
    }

    /// The `linux-*` capability-catalog row id this mechanism reports
    /// as `target.sandbox_mechanism` and `mechanism.selected`.
    pub fn capability_id(self) -> &'static str {
        match self {
            Self::Namespaced => "linux-namespaced",
            Self::Native => "linux-native",
        }
    }
}

/// Per-stage capability evidence from the `namespaced-probe` helper —
/// the same stages `namespaced-init` must complete. Serialized as the
/// `probe` member of [`MechanismSelection`]; mirrors
/// `warden::namespaced::ProbeReport` (which is linux-gated) into a
/// platform-neutral report type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamespacedProbeEvidence {
    pub userns: bool,
    pub netns: bool,
    pub mountns: bool,
    /// `CLONE_NEWPID` was granted by the same single `unshare` as the
    /// namespace bools above — lands in `missing` as `pidns`.
    pub pidns: bool,
    pub pidfd_open: bool,
    /// `uid_gid_map` writes succeeded (report field name `id_map`).
    pub id_map: bool,
    /// The `/proc` remount init's pidns-init child performs succeeded
    /// inside the probe's fresh pid namespace (PR-35 / D-10). `false`
    /// names the masked-`/proc` environment constraint — a container
    /// or nested user namespace whose `/proc` is not fully visible —
    /// and lands in `missing` as `proc_mount`.
    pub proc_mount: bool,
    pub tun: bool,
    pub loopback_up: bool,
    /// `default_route_via_tun` (report field name `route`).
    pub route: bool,
    /// The kernel exposes an IPv6 stack at all (an `AF_INET6` socket
    /// creation succeeded). `false` means the host lacks v6 entirely
    /// — the route is v4-only by environment and
    /// `ipv6_route_via_tun` is not a missing requirement.
    pub ipv6_stack: bool,
    /// `ipv6_route_via_tun` — in-netns v6 address + default route
    /// configured (PR-26a).
    pub ipv6: bool,
    /// Stage that failed, when one did.
    pub failed_stage: Option<String>,
    pub detail: Option<String>,
}

/// Counters the namespaced TUN proxy accumulated over the session —
/// attached to the mechanism record at report-finalize time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamespacedProxyStats {
    pub tcp_accepted: u64,
    pub tcp_denied: u64,
    /// Flows refused at the global TCP/DNS-over-TCP admission caps —
    /// saturation counted separately from policy denials.
    pub tcp_saturated: u64,
    pub udp_flows: u64,
    pub udp_datagrams: u64,
    pub udp_denied: u64,
    /// Audit events the UDP path suppressed under its emission budget.
    pub udp_audit_suppressed: u64,
    pub dns_queries: u64,
    pub dropped_packets: u64,
    /// Frames whose version nibble is neither IPv4 nor IPv6.
    pub dropped_non_ip: u64,
    /// IPv6 frames the classifier cannot inspect (extension chains,
    /// ICMPv6, non-TCP/UDP next-headers).
    pub dropped_v6_ext: u64,
    pub dropped_fragment: u64,
    pub dropped_proto: u64,
    pub bytes_to_workload: u64,
    pub bytes_from_workload: u64,
}

/// Facts a live namespaced session recorded after the plan was cut —
/// serialized as the `namespaced` member of [`MechanismSelection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamespacedSession {
    /// `SANDBOXED` handshake outcome: `Some(true)` when init applied
    /// Landlock+seccomp inside the namespace before exec.
    pub sandbox_applied: Option<bool>,
    /// The egress proxy ended while the workload was still running —
    /// the fail-closed supervision loss that terminates the workload.
    pub proxy_lost: bool,
    /// Live proxy counters, filled when the report finalizes.
    pub stats: Option<NamespacedProxyStats>,
}

/// What the CONNECT proxy of one process counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectProxyStats {
    pub accepted: u64,
    /// Refused by the rules for host names, or for addresses.
    pub denied: u64,
    /// Loopback, link-local and multicast addresses, which no rule opens.
    pub denied_protected: u64,
    /// Not a `CONNECT` with the credential of this process.
    pub rejected_requests: u64,
    pub resolve_failed: u64,
    pub dial_failed: u64,
    /// Refused because of a limit of the proxy, or without a working audit log.
    pub refused_by_limits: u64,
    pub bytes_to_workload: u64,
    pub bytes_from_workload: u64,
}

/// Serialized as the `connect_proxy` member of [`MechanismSelection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectProxySession {
    /// The proxy ended while the process was still running, which stops it.
    pub proxy_lost: bool,
    pub stats: ConnectProxyStats,
}

/// What the supervisor of one process in a container counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DestinationStats {
    pub tcp_allowed: u64,
    pub tcp_denied: u64,
    /// Destinations a socket sent datagrams to.
    pub udp_flows: u64,
    pub udp_denied: u64,
    /// Refused datagrams that were not recorded, because of a limit.
    pub udp_audit_suppressed: u64,
    /// Calls for port 53, which its own name server gets.
    pub name_server_calls: u64,
}

/// Serialized as the `destinations` member of [`MechanismSelection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationSession {
    /// The supervisor ended while the process was still running, which stops
    /// the process.
    pub supervisor_lost: bool,
    pub stats: DestinationStats,
}

/// The mechanism-selection record for a native Linux launch, for a process
/// whose destinations are limited in a container, or for a process
/// behind the CONNECT proxy on macOS or Windows — what was requested, what was
/// picked (or refused), and the evidence behind both. Attached to the
/// enforcement plan as its `mechanism` member so `plan`, `--report`, and the
/// JSONL enforcement digest all read the same facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MechanismSelection {
    /// Requested mode: `auto` | `namespaced` | `native`.
    pub requested: &'static str,
    /// The capability row id of the mechanism the launch is bound to
    /// (`linux-namespaced`/`linux-native`), or `None` when the
    /// selection refused — a refused selection binds no mechanism.
    pub selected: Option<&'static str>,
    /// One-line rationale: the auto pick's basis, or the refusal's
    /// primary cause.
    pub reason: Option<String>,
    /// `linux-namespaced` `requires` ids unmet on this host — probe
    /// stage ids, plus `workload_masked:<root>` tokens for each tree
    /// init masks that a workload path resolves under (PR-05: the
    /// route is unavailable *for this workload*, not the host).
    /// Empty when the probe passed and no workload path is masked.
    pub missing: Vec<String>,
    /// Requirements a mechanism could not express or enforce —
    /// policy-shape violations and failed rule builds.
    pub violations: Vec<String>,
    /// The DNS upstream the embedded gate would forward to
    /// (namespaced route only).
    pub dns_upstream: Option<String>,
    /// Per-stage host evidence from the capability probe — `Some`
    /// whenever the probe ran, `None` when it could not execute.
    pub probe: Option<NamespacedProbeEvidence>,
    /// Session facts a namespaced launch recorded (`sandbox_applied`,
    /// proxy counters) — `Some` only on the namespaced route.
    pub namespaced: Option<NamespacedSession>,
    /// Only with the CONNECT proxy of macOS or Windows, once the process has ended.
    pub connect_proxy: Option<ConnectProxySession>,
    /// The same of a process whose destinations are limited in a container.
    pub destinations: Option<DestinationSession>,
}

/// The granularity of the boundary one launch gets — recorded so a
/// per-container and a per-VM isolation are never conflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsolationUnit {
    /// One container's namespace/cgroup boundary per launch.
    Container,
    /// A dedicated VM boundary per launch.
    Vm,
}

impl IsolationUnit {
    /// Stable name for reports.
    pub fn name(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Vm => "vm",
        }
    }
}

/// Container engine identity as a leaf value.
///
/// Conversion to and from `container::EngineKind` lives in the `container`
/// module so this module stays a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EngineName {
    Docker,
    Podman,
    Buildah,
    /// Apple's `container` CLI — not an OCI engine a `--engine` flag can
    /// select, but the substrate driver the `apple-container` backend
    /// launches through; the recorded identity names which CLI drove
    /// the launch.
    AppleContainer,
    /// WSL Containers' `wslc` CLI — the engine an explicit `--engine
    /// wslc` selection resolves to on a Windows host (validated wslc
    /// 3.0.x line, linux/amd64 guest in the shared session VM); the
    /// recorded identity names which CLI drove the launch. WSLC also
    /// ships a `container.exe` alias — that bare `container` name still
    /// resolves to [`Self::AppleContainer`] (the substrate context, not
    /// the file name, is the identity).
    Wslc,
}

impl EngineName {
    /// Parse an engine CLI name (`docker`, `podman`, `buildah`,
    /// `container`, `wslc`). Unknown engines return `None` — the identity is
    /// optional context, not a gate.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "docker" => Some(Self::Docker),
            "podman" => Some(Self::Podman),
            "buildah" => Some(Self::Buildah),
            // Apple's CLI is named `container`; `apple-container` is the
            // identity's own spelling (the isolation method's name) so
            // either name resolves to the same driver identity. WSLC's
            // `container.exe` alias is deliberately not mapped — a bare
            // `container` name is Apple's driver identity, and the wslc
            // CLI answers to `wslc` only.
            "container" | "apple-container" => Some(Self::AppleContainer),
            "wslc" => Some(Self::Wslc),
            _ => None,
        }
    }

    /// Engine CLI name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Buildah => "buildah",
            Self::AppleContainer => "apple-container",
            Self::Wslc => "wslc",
        }
    }
}

/// The execution context a policy is validated and applied for.
///
/// Distinguishes the CLI host OS, the execution-infrastructure OS, and the
/// workload's own OS/architecture so that, for example, a Windows host can
/// validate a policy for a Linux container guest without applying
/// Windows-specific restrictions to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionTarget {
    /// OS of the machine running this CLI process.
    pub host_os: TargetOs,
    /// OS of the substrate the workload is launched through (container
    /// engine host, VM monitor, …). For native runs this is `host_os`.
    pub substrate_os: TargetOs,
    /// OS the workload itself runs under. Policy representability and
    /// target-path semantics are decided against this value.
    pub workload_os: TargetOs,
    /// Workload CPU architecture.
    pub workload_arch: TargetArch,
    /// Execution method (native child, container, VM).
    pub substrate: ExecutionSubstrate,
    /// Container engine identity when `substrate == Container`.
    pub engine: Option<EngineName>,
    /// The native-Windows sandbox mechanism the launch selects — the
    /// policy validator consults it because mechanism expressibility
    /// differs (e.g. per-destination egress rules are inexpressible
    /// under AppContainer but exist as IP-subnet rules under PSEC).
    /// `None` means "the platform default mechanism" — AppContainer —
    /// which is also what non-Windows targets and non-native substrates
    /// carry: the field is only read when `substrate == Native` and
    /// `workload_os == Windows`.
    pub native_windows_mechanism: Option<WindowsNativeMechanism>,
    /// The native-Linux mechanism the launch is bound to — only ever
    /// the selection's resolved value. `None` means "no Linux mechanism
    /// bound": the `auto` request, a refused selection, a skipped
    /// sandbox, or a non-Linux/non-native target — the selection record
    /// (`plan.mechanism`) carries the details. A refused request never
    /// stamps its name here: the record must not claim a mechanism
    /// that will not run (see `linux_selection_refused`).
    pub native_linux_mechanism: Option<LinuxNativeMechanism>,
    /// The Linux egress selection ran and refused — distinguishes a
    /// refused `native_linux_mechanism: None` (no mechanism may be
    /// reported, `sandbox_mechanism` is null) from an unselected one
    /// (the legacy default still names `linux-native`).
    pub linux_selection_refused: bool,
}

impl ExecutionTarget {
    /// The workload runs directly on this machine's OS — the context every
    /// native (non-container) launch and compatibility wrapper uses.
    pub fn native() -> Self {
        Self {
            host_os: TargetOs::host(),
            substrate_os: TargetOs::host(),
            workload_os: TargetOs::host(),
            workload_arch: TargetArch::host(),
            substrate: ExecutionSubstrate::Native,
            engine: None,
            // `None` = platform default (AppContainer); the
            // `--windows-mechanism` selector installs the explicit value.
            native_windows_mechanism: None,
            // `None` = `auto` — the Linux egress selection resolves the
            // mechanism before launch.
            native_linux_mechanism: None,
            linux_selection_refused: false,
        }
    }

    /// The same native target with an explicitly selected native Windows
    /// sandbox mechanism — `--windows-mechanism`. On a non-Windows host
    /// the field is recorded (and reported) but the spawn path refuses
    /// the mechanism that does not exist there.
    pub fn with_native_windows_mechanism(self, mechanism: WindowsNativeMechanism) -> Self {
        Self {
            native_windows_mechanism: Some(mechanism),
            ..self
        }
    }

    /// The same native target bound to a resolved native Linux
    /// mechanism — the selection's pick only. A refused selection
    /// takes [`Self::with_linux_selection_refused`] instead: stamping
    /// the requested name would claim a mechanism that never runs.
    pub fn with_native_linux_mechanism(self, mechanism: LinuxNativeMechanism) -> Self {
        Self {
            native_linux_mechanism: Some(mechanism),
            linux_selection_refused: false,
            ..self
        }
    }

    /// The same target after a *refused* Linux egress selection — no
    /// mechanism binds, so `sandbox_mechanism` must report null rather
    /// than fall back to the native default.
    pub fn with_linux_selection_refused(self) -> Self {
        Self {
            native_linux_mechanism: None,
            linux_selection_refused: true,
            ..self
        }
    }

    /// The mechanism that would actually sandbox a native Windows child:
    /// the explicit selection when present, the platform default
    /// (AppContainer) for a native Windows target, `None` anywhere else
    /// (non-Windows, or a VM/container substrate whose in-guest runner
    /// makes its own mechanism choice).
    pub fn effective_windows_mechanism(&self) -> Option<WindowsNativeMechanism> {
        if self.substrate != ExecutionSubstrate::Native || self.workload_os != TargetOs::Windows {
            return None;
        }
        Some(self.native_windows_mechanism.unwrap_or_default())
    }

    /// The workload runs inside a Linux container guest — the existing
    /// contract of `wrap`, `containerize`, and `run-image` (the embedded
    /// `mcp-secure-runner` is a Linux ELF; the guest OS is Linux regardless
    /// of the host OS).
    ///
    /// `substrate_os` is the *engine's* host OS as reported by the caller:
    /// Docker Desktop or a remote engine runs containers on its own host,
    /// not on the CLI host. `None` records that the engine's OS could not
    /// be determined — it never silently claims the CLI host's OS.
    pub fn linux_container(engine: Option<EngineName>, substrate_os: Option<TargetOs>) -> Self {
        Self {
            host_os: TargetOs::host(),
            substrate_os: substrate_os.unwrap_or(TargetOs::Other("unknown")),
            workload_os: TargetOs::Linux,
            // The container contract runs same-arch images; arch-specific
            // rules would need the image platform, which is out of scope.
            workload_arch: TargetArch::host(),
            substrate: ExecutionSubstrate::Container,
            engine,
            native_windows_mechanism: None,
            native_linux_mechanism: None,
            linux_selection_refused: false,
        }
    }

    /// The workload runs inside a Windows guest behind a VM boundary —
    /// the Hyper-V isolated container contract. The in-guest
    /// `mcp-secure-runner` is a Windows PE; policy validation sees the
    /// *guest's* OS (`windows`), never the CLI host's.
    ///
    /// `workload_arch` records the architecture the image declared. amd64
    /// is the only architecture the Windows runner contract ships — a
    /// different arch is refused by the runner-format check before
    /// launch, but the recorded target must still describe the image
    /// accurately until then.
    pub fn windows_vm_guest(
        engine: Option<EngineName>,
        substrate_os: Option<TargetOs>,
        workload_arch: TargetArch,
    ) -> Self {
        Self {
            host_os: TargetOs::host(),
            substrate_os: substrate_os.unwrap_or(TargetOs::Other("unknown")),
            workload_os: TargetOs::Windows,
            workload_arch,
            substrate: ExecutionSubstrate::Vm,
            engine,
            native_windows_mechanism: None,
            native_linux_mechanism: None,
            linux_selection_refused: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_target_matches_build_cfg() {
        let expected = if cfg!(windows) {
            TargetOs::Windows
        } else if cfg!(target_os = "linux") {
            TargetOs::Linux
        } else if cfg!(target_os = "macos") {
            TargetOs::MacOs
        } else {
            TargetOs::Other(std::env::consts::OS)
        };
        assert_eq!(TargetOs::host(), expected);
    }

    #[test]
    fn parse_known_target_names() {
        assert_eq!(TargetOs::parse("windows").unwrap(), TargetOs::Windows);
        assert_eq!(TargetOs::parse(" Linux ").unwrap(), TargetOs::Linux);
        assert_eq!(TargetOs::parse("MACOS").unwrap(), TargetOs::MacOs);
        assert_eq!(TargetOs::parse("darwin").unwrap(), TargetOs::MacOs);
    }

    #[test]
    fn parse_rejects_unknown_target_names() {
        for name in ["", "win32", "freebsd", "plan9"] {
            let err = TargetOs::parse(name).unwrap_err();
            assert!(err.contains("unknown target OS"), "got: {err}");
            assert!(err.contains(name) || name.is_empty(), "got: {err}");
        }
    }

    #[test]
    fn native_target_uses_host_os() {
        let target = ExecutionTarget::native();
        assert_eq!(target.workload_os, TargetOs::host());
        assert_eq!(target.host_os, TargetOs::host());
        assert_eq!(target.substrate_os, TargetOs::host());
        assert_eq!(target.substrate, ExecutionSubstrate::Native);
        assert_eq!(target.engine, None);
    }

    #[test]
    fn linux_container_target_is_linux_workload() {
        let target =
            ExecutionTarget::linux_container(Some(EngineName::Docker), Some(TargetOs::Linux));
        assert_eq!(target.workload_os, TargetOs::Linux);
        assert_eq!(target.substrate, ExecutionSubstrate::Container);
        assert_eq!(target.engine, Some(EngineName::Docker));
        assert_eq!(target.host_os, TargetOs::host());
        assert_eq!(target.substrate_os, TargetOs::Linux);
    }

    #[test]
    fn linux_container_unknown_engine_os_is_not_host() {
        // An engine whose OS could not be probed must not report the CLI
        // host's OS as its substrate.
        let target = ExecutionTarget::linux_container(Some(EngineName::Podman), None);
        assert_eq!(target.substrate_os, TargetOs::Other("unknown"));
        assert_ne!(target.substrate_os, TargetOs::host());
    }

    #[test]
    fn engine_name_round_trip() {
        for (name, expected) in [
            ("docker", EngineName::Docker),
            ("Podman", EngineName::Podman),
            ("buildah", EngineName::Buildah),
            // Apple's substrate CLI is literally named `container`.
            ("container", EngineName::AppleContainer),
            ("apple-container", EngineName::AppleContainer),
            ("wslc", EngineName::Wslc),
        ] {
            assert_eq!(EngineName::from_name(name), Some(expected));
            assert_eq!(EngineName::from_name(expected.name()), Some(expected));
        }
        // WSLC's `container.exe` alias never maps to the wslc identity —
        // a bare `container` name stays Apple's driver.
        assert_ne!(EngineName::from_name("container"), Some(EngineName::Wslc));
        assert_eq!(EngineName::from_name("containerd"), None);
    }

    #[test]
    fn target_arch_oci_names() {
        assert_eq!(TargetArch::X86_64.oci_name(), "amd64");
        assert_eq!(TargetArch::Aarch64.oci_name(), "arm64");
        assert_eq!(
            TargetArch::Other("ppc64le".to_string()).oci_name(),
            "ppc64le"
        );
    }

    #[test]
    fn path_semantics_per_target() {
        assert!(TargetOs::Windows.separates_backslash());
        assert!(TargetOs::Windows.paths_case_insensitive());
        assert!(!TargetOs::Linux.separates_backslash());
        assert!(!TargetOs::Linux.paths_case_insensitive());
        assert!(TargetOs::MacOs.paths_case_insensitive());
        assert!(!TargetOs::Other("freebsd").separates_backslash());
        assert!(!TargetOs::Other("freebsd").paths_case_insensitive());
    }

    #[test]
    fn isolation_kind_parse_round_trip() {
        for (name, expected) in [
            ("container", IsolationKind::Container),
            ("kata", IsolationKind::Kata),
            ("apple-container", IsolationKind::AppleContainer),
            ("hyperv", IsolationKind::HyperV),
            ("windows-sandbox", IsolationKind::WindowsSandbox),
        ] {
            assert_eq!(
                IsolationKind::parse(name).unwrap(),
                expected,
                "parse {name}"
            );
            assert_eq!(
                IsolationKind::parse(expected.name()).unwrap(),
                expected,
                "name() round trip for {name}"
            );
        }
        // Aliases normalize to the canonical kind.
        assert_eq!(IsolationKind::parse(" KATA ").unwrap(), IsolationKind::Kata);
        assert_eq!(
            IsolationKind::parse("hyper-v").unwrap(),
            IsolationKind::HyperV
        );
    }

    #[test]
    fn isolation_kind_parse_rejects_unknown() {
        let err = IsolationKind::parse("firecracker").unwrap_err();
        assert!(err.contains("unknown isolation method"), "got: {err}");
        assert!(err.contains("firecracker"), "got: {err}");
        assert!(IsolationKind::parse("").is_err());
        // `sandbox` is not an alias for windows-sandbox — the bare word
        // collides with the OS-sandbox (warden) vocabulary, so it is
        // refused rather than guessed.
        assert!(IsolationKind::parse("sandbox").is_err());
    }

    #[test]
    fn isolation_kind_maps_to_substrate_and_unit() {
        assert_eq!(
            IsolationKind::Container.substrate(),
            ExecutionSubstrate::Container
        );
        assert_eq!(IsolationKind::Container.unit(), IsolationUnit::Container);
        for kind in [
            IsolationKind::Kata,
            IsolationKind::AppleContainer,
            IsolationKind::HyperV,
            IsolationKind::WindowsSandbox,
        ] {
            assert_eq!(kind.substrate(), ExecutionSubstrate::Vm, "{}", kind.name());
            assert_eq!(kind.unit(), IsolationUnit::Vm, "{}", kind.name());
        }
    }

    #[test]
    fn isolation_kind_guest_os_matches_method_scope() {
        for (kind, expected) in [
            (IsolationKind::Container, TargetOs::Linux),
            (IsolationKind::Kata, TargetOs::Linux),
            (IsolationKind::AppleContainer, TargetOs::Linux),
            (IsolationKind::HyperV, TargetOs::Windows),
            (IsolationKind::WindowsSandbox, TargetOs::Windows),
        ] {
            assert_eq!(kind.guest_os(), expected, "{}", kind.name());
        }
    }
}
