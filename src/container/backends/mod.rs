//! The additional-isolation backend contract.
//!
//! An isolation *backend* is the concrete way an [`IsolationKind`] is
//! provided on this host: the OCI container path in [`oci`], the Kata
//! Containers VM path in [`kata`], the Apple `container` per-unit VM
//! path in [`apple`], the Hyper-V utility-VM path in [`hyperv`], and
//! the command/payload path in [`windows_sandbox`]. The contract is
//! deliberately minimal: a backend declares
//! what it can run and observe ([`BackendCapabilities`]), checks a typed
//! [`LaunchSpec`] against them, and produces an [`IsolationHandle`] the
//! shared session driver owns. Interfaces only some substrates can
//! express — OCI `build`, image inspect — stay on
//! [`crate::container::engine::ContainerEngine`], not on this contract.
//!
//! The lifecycle split is fixed here so every backend shares it:
//! `check` confirms the isolation the launch will actually get (never a
//! different one — [`ensure_confirmed`] refuses a mismatch), `launch`
//! starts the workload, and [`drive_stdio_session`] owns relay / wait /
//! interrupt / cleanup uniformly on top of the handle.

use std::fmt;
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::container::engine::{BoxFuture, ContainerEngine, EngineError, EngineKind};
use crate::execution::{IsolationKind, IsolationUnit, TargetArch, TargetOs};
use crate::stop_signal::{StopSignal, StopSignals};

pub mod apple;
pub mod hyperv;
pub mod kata;
pub mod oci;
pub mod windows_sandbox;
pub use apple::AppleContainerBackend;
pub use hyperv::HypervBackend;
pub use kata::KataBackend;
pub use oci::OciBackend;

/// Bound on the post-exit stdout drain in the shared session driver:
/// the workload's exit does not guarantee its pipe closed (a detached
/// child can inherit the descriptor), so the drain cannot wait forever.
const STDOUT_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// What a backend declares it can provide. This is the *declared*
/// capability set — kept distinct from what a particular launch
/// verified; a launch is refused when the spec requires something the
/// declaration does not cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Host OSs the backend can run on.
    pub host_os: &'static [TargetOs],
    /// Workload OSs the backend can launch.
    pub guest_os: &'static [TargetOs],
    /// Accepts an OCI image reference as the workload definition.
    pub oci_image: bool,
    /// Accepts a host command line as the workload definition.
    pub argv_command: bool,
    /// Interactive stdin/stdout pipes — the MCP relay needs both.
    pub stdio_pipes: bool,
    /// The launch can be asked to terminate, not only awaited.
    pub terminate: bool,
    /// Host paths can be shared into the guest — the policy mount, the
    /// log mount, and the guest-report channel all depend on it.
    pub host_shares: bool,
    /// Resource limits can be requested (cpu/memory).
    pub resource_limits: bool,
    /// Observation channels the backend exposes — stable tags like
    /// `"guest-report-mount"` or `"unit-id-file"`.
    pub observations: &'static [&'static str],
}

/// One content-pinned regular file inside a directory share. Directory
/// identities do not change when a child file is replaced or rewritten,
/// so input-bearing directory shares carry a flat manifest of the files
/// staged into them; verification re-opens each child without following
/// a final link, compares its object identity, and rehashes its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharePinEntry {
    /// Path relative to the shared directory. The staging callers use
    /// flat directories, so this is a single file name in production.
    pub relative_path: PathBuf,
    pub identity: crate::fspriv::FileIdentity,
    /// Lowercase hex SHA-256 of the file bytes captured at staging.
    pub sha256: String,
}

/// The object/content identity a share must continue to present until
/// the substrate has resolved its mount. Directory pins cover path
/// replacement of the directory itself. Input-bearing staging
/// directories additionally carry a complete immediate-file manifest in
/// `entries`: verification rejects added, removed, replaced, or
/// rewritten children rather than letting an unauthenticated file ride
/// into the guest. File pins cover both rename replacement and in-place
/// content modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharePin {
    Directory {
        identity: crate::fspriv::FileIdentity,
        /// `Some` is the complete immediate input-file manifest;
        /// `None` marks an output directory whose contents may change.
        entries: Option<Vec<SharePinEntry>>,
    },
    File {
        identity: crate::fspriv::FileIdentity,
        sha256: String,
    },
}

/// A host→guest shared path in a [`LaunchSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareMount {
    /// Absolute host path (canonicalized by the caller).
    pub host: PathBuf,
    /// Guest-visible mount point, in the *guest's* path syntax — a Linux
    /// guest mount is a `/`-path regardless of the host OS.
    pub guest: String,
    /// Writable share (`false` mounts read-only).
    pub writable: bool,
    /// The object/content pin the caller captured before building the
    /// spec. A backend that writes into the share or turns it into an
    /// engine mapping re-opens `host` and compares identities first, so
    /// a renamed-away staging object cannot redirect the mount; pinned
    /// input files are also rehashed so an in-place rewrite is refused.
    pub pin: Option<SharePin>,
}

/// The typed launch conditions handed to a backend. The backend turns
/// it into its own argument shape — and refuses combinations it cannot
/// express (the OCI runner contract is a Linux guest; a Windows guest
/// never inherits the Linux entrypoint).
#[derive(Debug)]
pub struct LaunchSpec {
    /// The isolation method the launch requires — `check` must confirm
    /// exactly this kind or refuse.
    pub isolation: IsolationKind,
    /// OCI image reference, when the workload is defined by an image.
    /// Backends without `oci_image` reject `Some(..)`; image backends
    /// reject `None`.
    pub image: Option<String>,
    /// Descriptor digest the caller's initial image inspection and policy
    /// check authorized. Backends whose CLI cannot spell a local image by
    /// digest verify the created unit against this value; they never
    /// re-inspect the mutable tag at launch time to derive it.
    pub authorized_image_digest: Option<String>,
    /// Guest command for a payload backend. Image backends reject this field.
    pub command: Option<Vec<String>>,
    /// Workload OS the spec requires in the guest.
    pub guest_os: TargetOs,
    /// Workload CPU architecture. Whether `check` must verify it is each
    /// backend's own contract: the OCI engine negotiates image platform
    /// at run time (record only), while a substrate whose guest kernel
    /// is pinned to the host arch — the kata VM — must refuse a foreign
    /// arch rather than launch into a certain exec failure.
    pub guest_arch: TargetArch,
    /// The image's recorded OS version (`OsVersion` — Windows images
    /// only, e.g. `10.0.26100.33438`). Backends whose guest build must
    /// satisfy a host-side compatibility rule — the Hyper-V guest build
    /// may not be newer than the host's — gate on it; others ignore it.
    pub image_os_version: Option<String>,
    /// Host→guest path shares (policy read-only, logs/report writable).
    pub shares: Vec<ShareMount>,
    /// Channel env vars the backend must set for the workload.
    pub env: Vec<(String, String)>,
    /// Where the substrate records the unit identifier
    /// (`--cidfile`-equivalent); `None` when the launch does not need to
    /// recover the id for interrupted cleanup.
    pub unit_id_file: Option<PathBuf>,
    /// A caller-generated, caller-known unit name (`--name`). The
    /// substrate-assigned id only reaches the host through `unit_id_file`,
    /// which is written after creation — a launch cancelled in that gap
    /// leaves a detached unit nobody can name. The caller-known name
    /// closes the gap: teardown can `rm`/`inspect` the unit by name even
    /// when the id was never published.
    pub unit_name: Option<String>,
    /// Lets the runner take descriptors from the processes it starts, which
    /// limiting their destinations needs. It keeps the capability to itself.
    pub allow_ptrace: bool,
}

/// What a backend confirmed it can apply for one specific launch — the
/// `check` result, kept distinct from the configured request.
#[derive(Debug)]
pub struct IsolationCheck {
    /// The isolation the backend will actually apply; [`ensure_confirmed`]
    /// requires this to equal `spec.isolation` before launch.
    pub verified: IsolationKind,
    /// The isolation unit granularity the launch gets.
    pub unit: IsolationUnit,
    /// Backend detail (runtime name/version, refusal context).
    pub detail: Option<String>,
}

/// Backend failure modes.
#[derive(Debug)]
pub enum BackendError {
    /// The requested isolation kind or a spec combination is not
    /// supported by this backend — including kinds no backend in this
    /// build implements.
    Unsupported(String),
    /// The backend confirmed a different isolation than the spec
    /// requires — refusal is the only allowed outcome; there is no
    /// degrade to a weaker boundary.
    IsolationMismatch {
        /// The isolation the launch required.
        requested: &'static str,
        /// The isolation the backend confirmed it would apply.
        confirmed: &'static str,
    },
    /// The workload could not be launched or awaited.
    LaunchFailed(String),
    /// The unit's teardown could not be confirmed — the substrate may
    /// still hold the isolated unit. Cleanup failure is a distinct
    /// failure mode, not silent success.
    CleanupFailed(String),
    /// IO error talking to the substrate.
    Io(std::io::Error),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(msg) => write!(f, "unsupported isolation: {msg}"),
            Self::IsolationMismatch {
                requested,
                confirmed,
            } => write!(
                f,
                "isolation mismatch: requested {requested} but the backend confirmed {confirmed}"
            ),
            Self::LaunchFailed(msg) => write!(f, "isolated launch failed: {msg}"),
            Self::CleanupFailed(msg) => write!(f, "isolation cleanup failed: {msg}"),
            Self::Io(e) => write!(f, "isolation backend IO error: {e}"),
        }
    }
}

impl std::error::Error for BackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BackendError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<EngineError> for BackendError {
    fn from(e: EngineError) -> Self {
        match e {
            EngineError::CleanupFailed(msg) => Self::CleanupFailed(msg),
            other => Self::LaunchFailed(other.to_string()),
        }
    }
}

/// An isolation backend — the concrete provider of an [`IsolationKind`]
/// on this host. Implementations stay thin: they declare capabilities,
/// check a typed spec against them, and produce a launch handle. The
/// shared session driver owns relay/wait/interrupt semantics on top.
pub trait IsolationBackend: Send + Sync {
    /// The isolation method this backend implements.
    fn kind(&self) -> IsolationKind;

    /// The declared capability set — what the backend can express, not
    /// what a particular launch verified.
    fn capabilities(&self) -> BackendCapabilities;

    /// Check that `spec` can be satisfied on this host; the returned
    /// record is what the launch will actually get. `Err` refuses the
    /// launch before anything starts — a spec the backend cannot
    /// satisfy is never silently degraded.
    fn check<'a>(
        &'a self,
        spec: &'a LaunchSpec,
    ) -> BoxFuture<'a, Result<IsolationCheck, BackendError>>;

    /// Start the workload. A returned handle owns every resource the
    /// launch created; a failed launch leaves nothing running behind.
    fn launch<'a>(
        &'a self,
        spec: &'a LaunchSpec,
    ) -> BoxFuture<'a, Result<Box<dyn IsolationHandle>, BackendError>>;
}

/// The stdio pipes a session relay drives.
pub struct SessionStdio {
    /// Workload stdin (write end) — dropping it signals stdin-EOF.
    pub stdin: Box<dyn AsyncWrite + Send + Unpin>,
    /// Workload stdout (read end).
    pub stdout: Box<dyn AsyncRead + Send + Unpin>,
}

/// A running isolated workload — the launch handle the driver owns.
///
/// `terminate` and `cleanup` must tolerate an already-exited unit, and
/// `cleanup` must be idempotent: every session end — normal exit,
/// interruption, partial launch failure — finishes in `cleanup`.
pub trait IsolationHandle: Send {
    /// The substrate-assigned identifier of the isolation unit
    /// (container id, VM name); `None` when the substrate did not expose
    /// one for this launch.
    fn unit_id(&self) -> Option<String>;

    /// Take the workload's stdio pipes — once.
    fn take_stdio(&mut self) -> Result<SessionStdio, BackendError>;

    /// Wait for the workload to exit; returns the observed exit code.
    fn wait_exit(&mut self) -> BoxFuture<'_, Result<i32, BackendError>>;

    /// Ask the backend to terminate the workload (kill/stop semantics).
    fn terminate(&mut self) -> BoxFuture<'_, Result<(), BackendError>>;

    /// Release every resource the launch holds. Idempotent — safe to
    /// call after `terminate` or a natural exit.
    fn cleanup(&mut self) -> BoxFuture<'_, Result<(), BackendError>>;
}

/// The way a driven session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    /// The workload exited on its own; carries the observed exit code.
    Exited(i32),
    /// A termination request ended the session — the backend
    /// was asked to terminate and clean up before this was returned.
    Interrupted(&'static StopSignal),
}

/// One implemented backend's registry entry. [`IMPLEMENTED`] is the
/// single list every lookup shares — the `run-image` pre-engine refusal
/// gate, `plan`'s backend check, the recorded-target engine contract,
/// and resolution itself — so an early refusal can never drift from
/// what resolution would actually provide.
struct BackendEntry {
    /// The isolation kind this entry implements.
    kind: IsolationKind,
    /// Its declared capability set.
    capabilities: BackendCapabilities,
    /// Whether the backend drives a host container engine — engine-backed
    /// kinds keep the engine identity on the recorded execution target;
    /// an engine-less method records none.
    engine_backed: bool,
    /// The backend constructor. Every entry receives the resolved engine;
    /// an engine-less backend ignores it.
    build: fn(Box<dyn ContainerEngine>) -> Box<dyn IsolationBackend>,
}

/// The isolation backends implemented in this build — `container` (the
/// OCI engine path), `kata` (`docker run --runtime kata` is still an
/// engine-driven launch), `apple-container` (the `container` CLI
/// drives Apple's per-unit VM substrate directly — the driver is
/// substrate-owned, not an `--engine` choice), and `hyperv`
/// (`docker run --isolation=hyperv` — engine-driven like kata, one
/// Hyper-V utility VM per launch on a Windows host).
const IMPLEMENTED: &[BackendEntry] = &[
    BackendEntry {
        kind: IsolationKind::Container,
        capabilities: oci::OCI_CAPABILITIES,
        engine_backed: true,
        build: |engine| Box::new(OciBackend::new(engine)),
    },
    BackendEntry {
        kind: IsolationKind::Kata,
        capabilities: kata::KATA_CAPABILITIES,
        engine_backed: true,
        build: |engine| Box::new(KataBackend::new(engine)),
    },
    BackendEntry {
        kind: IsolationKind::AppleContainer,
        capabilities: apple::APPLE_CAPABILITIES,
        engine_backed: false,
        build: |engine| Box::new(AppleContainerBackend::new(engine)),
    },
    BackendEntry {
        kind: IsolationKind::HyperV,
        capabilities: hyperv::HYPERV_CAPABILITIES,
        engine_backed: true,
        build: |engine| Box::new(HypervBackend::new(engine)),
    },
    BackendEntry {
        kind: IsolationKind::WindowsSandbox,
        capabilities: windows_sandbox::CAPABILITIES,
        engine_backed: false,
        build: |_| Box::new(windows_sandbox::WindowsSandboxBackend),
    },
];

/// Comma-separated names of the implemented methods, for refusal
/// diagnostics.
pub(crate) fn implemented_names() -> String {
    IMPLEMENTED
        .iter()
        .map(|e| e.kind.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The declared capabilities of the backend that would serve `kind` —
/// `None` when no backend in this build implements it. Callers inspect
/// the declaration without an engine instance (the pre-engine refusal
/// gate, `plan`'s `isolation.backend` check); `check` still probes the
/// real prerequisites at launch.
pub(crate) fn capabilities_for(kind: IsolationKind) -> Option<BackendCapabilities> {
    IMPLEMENTED
        .iter()
        .find(|e| e.kind == kind)
        .map(|e| e.capabilities)
}

/// Whether `kind`'s backend drives a host container engine — true for
/// `container` and `kata` (`docker run --runtime kata` is an
/// engine-driven launch). Engine-backed kinds keep the engine identity
/// on the recorded execution target; an engine-less method's substrate
/// driver, when it has one, is recorded through the same field.
pub(crate) fn engine_backed(kind: IsolationKind) -> bool {
    IMPLEMENTED
        .iter()
        .find(|e| e.kind == kind)
        .is_some_and(|e| e.engine_backed)
}

/// Whether an explicitly requested `--engine` kind can drive
/// `isolation`'s backend. The only binding today is wslc →
/// `container`: the wslc engine is bound to the container substrate it
/// was validated on and is never a substitute for the engine-backed VM
/// methods' own engine contract (kata/hyperv resolve through docker).
/// Engine-less kinds refuse `--engine` through the `engine_backed`
/// gate instead — this predicate is only consulted on the
/// engine-driven path.
pub(crate) fn engine_kind_applies(kind: EngineKind, isolation: IsolationKind) -> bool {
    kind != EngineKind::Wslc || isolation == IsolationKind::Container
}

/// The substrate driver for an implemented kind that is not driven
/// through an `--engine` container engine — Apple's `container` CLI for
/// `apple-container`. `None` for engine-backed kinds and for kinds with
/// no substrate driver at all.
pub(crate) fn substrate_engine(
    kind: IsolationKind,
) -> Option<Result<Box<dyn ContainerEngine>, EngineError>> {
    match kind {
        IsolationKind::AppleContainer => Some(apple::resolve_engine()),
        _ => None,
    }
}

/// Render `spec` into the launching CLI's `run` options — each backend
/// prepends its substrate selector (kata's `--runtime`, apple's
/// `--platform` pin) to the shared spec options; the OCI path renders
/// them alone.
pub(crate) fn run_options(spec: &LaunchSpec) -> Vec<String> {
    match spec.isolation {
        IsolationKind::Kata => kata::run_options(spec),
        IsolationKind::AppleContainer => apple::run_options(spec),
        IsolationKind::HyperV => hyperv::run_options(spec),
        _ => oci::spec_run_options(spec),
    }
}

/// Resolve an isolation kind to its backend on this host.
///
/// `engine` is consumed only by kinds whose substrate is driven through
/// a resolved CLI (the OCI container engine path, the Kata VM path's
/// `docker run --runtime kata`, and the apple path's `container` CLI
/// driver). An unimplemented kind is an explicit refusal —
/// never a fallback to the normal container or native path.
/// `run-image`'s entry gate already refuses kinds no backend implements
/// (and kinds this host OS cannot run) before any engine work; this
/// refusal is deliberately repeated here so the contract holds for any
/// caller that reaches resolution directly.
pub fn resolve_backend(
    kind: IsolationKind,
    engine: Box<dyn ContainerEngine>,
) -> Result<Box<dyn IsolationBackend>, BackendError> {
    match IMPLEMENTED.iter().find(|e| e.kind == kind) {
        Some(entry) => Ok((entry.build)(engine)),
        None => Err(BackendError::Unsupported(format!(
            "isolation method '{}' is not implemented in this build \
             (implemented: {})",
            kind.name(),
            implemented_names()
        ))),
    }
}

fn hash_open_file(file: &mut std::fs::File) -> std::io::Result<String> {
    use sha2::Digest;
    use std::io::Read;

    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

fn pin_file_object(
    path: &std::path::Path,
) -> std::io::Result<(crate::fspriv::FileIdentity, String)> {
    let (mut file, identity) = crate::fspriv::open_file_pinned(path)?;
    let sha256 = hash_open_file(&mut file)?;
    Ok((identity, sha256))
}

/// Pin a share mounted as one regular file, including a content digest.
/// The digest is what makes an in-place rewrite visible; the object
/// identity covers rename replacement even when the bytes are restored.
pub(crate) fn pin_file_share(path: &std::path::Path) -> std::io::Result<SharePin> {
    let (identity, sha256) = pin_file_object(path)?;
    Ok(SharePin::File { identity, sha256 })
}

/// Pin only the directory object itself. This is the right shape for
/// output handoff directories (logs/reports), whose contents are meant
/// to change after launch and therefore cannot carry an input manifest.
pub(crate) fn pin_output_directory_share(path: &std::path::Path) -> std::io::Result<SharePin> {
    let (_handle, identity) = crate::fspriv::open_dir_pinned(path)?;
    Ok(SharePin::Directory {
        identity,
        entries: None,
    })
}

/// Pin a staging directory plus every immediate regular file currently
/// inside it. The launch-owned policy and Windows runner staging dirs
/// are flat by construction; a subdirectory, link, or other non-file is
/// refused rather than silently left outside the input manifest.
pub(crate) fn pin_input_directory_share(path: &std::path::Path) -> std::io::Result<SharePin> {
    let (_handle, identity) = crate::fspriv::open_dir_pinned(path)?;
    let mut entries = Vec::new();
    for item in std::fs::read_dir(path)? {
        let item = item?;
        let file_type = item.file_type()?;
        if !file_type.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "input share '{}' contains non-file entry '{}'",
                    path.display(),
                    item.path().display()
                ),
            ));
        }
        let (file_identity, sha256) = pin_file_object(&item.path())?;
        entries.push(SharePinEntry {
            relative_path: item.file_name().into(),
            identity: file_identity,
            sha256,
        });
    }
    entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(SharePin::Directory {
        identity,
        entries: Some(entries),
    })
}

/// Open one Windows directory as a share-path lock. `FILE_SHARE_READ`
/// without write/delete sharing means the directory itself cannot be
/// renamed, deleted, or replaced while the handle lives; entries inside
/// it remain writable, which output handoff directories require. The
/// reparse point itself is opened and rejected so a junction cannot be
/// mistaken for the pinned directory.
#[cfg(windows)]
pub(crate) fn lock_share_directory(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    lock_share_directory_impl(path, false)
}

/// [`lock_share_directory`] for an output handoff leaf. Creating and
/// rename-publishing files underneath a directory is write-shaped access
/// to that directory on Windows; read-only sharing would break the
/// report/log channel the mount exists for. Write sharing still closes
/// delete sharing, so the directory itself remains unrenameable and
/// undeletable while the handle lives.
#[cfg(windows)]
fn lock_output_share_directory(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    lock_share_directory_impl(path, true)
}

#[cfg(windows)]
fn lock_share_directory_impl(
    path: &std::path::Path,
    share_write: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let mut sharing = FILE_SHARE_READ.0;
    if share_write {
        sharing |= FILE_SHARE_WRITE.0;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(std::io::Error::other("not an ordinary directory"));
    }
    Ok(file)
}

/// Open one Windows input file as a content/path lock. Read sharing is
/// preserved for the engine and for verification re-reads, but write
/// and delete sharing stay closed: while the handle lives the pinned
/// bytes cannot be rewritten, renamed, deleted, or replaced through any
/// hardlink to the same object. A reparse point is opened as itself and
/// refused rather than locking whatever it points at.
#[cfg(windows)]
fn lock_share_input_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(std::io::Error::other("not an ordinary input file"));
    }
    Ok(file)
}

/// Hold Windows pathname/content locks for every pinned share in `spec`.
///
/// Engine CLIs spell mounts by pathname, so the launch cannot pass the
/// already-pinned objects by handle. Locking every ancestor directory —
/// root excluded unless it is itself the share — keeps that spelled
/// resolution chain from being repointed while the launch owns it.
/// Pinned input files are locked as objects as well, closing not only
/// the rename-and-restore window but also in-place rewrites through the
/// spelled path or another hardlink. Output directory contents stay
/// unlocked: the guest must be able to create and write reports/logs.
///
/// The returned handles are the lock; dropping them releases it. This
/// is prevention rather than the Linux watch's after-the-fact detection,
/// but it is still host-user containment, not a boundary against a host
/// compromise that can manipulate or terminate this process itself.
#[cfg(windows)]
pub(crate) fn lock_share_paths(spec: &LaunchSpec) -> Result<Vec<std::fs::File>, BackendError> {
    let mut seen_directories = std::collections::HashSet::new();
    let mut seen_files = std::collections::HashSet::new();
    let mut guards = Vec::new();
    for share in spec.shares.iter().filter(|s| s.pin.is_some()) {
        if !share.host.is_absolute() {
            return Err(BackendError::LaunchFailed(
                "pinned share requires an absolute path".into(),
            ));
        }
        let ancestors: Vec<_> = share.host.ancestors().collect();
        // A file share's leaf is locked as a file below; only its parent
        // chain is a directory chain. A directory share includes its own
        // leaf in the directory chain.
        let file_leaf = matches!(&share.pin, Some(SharePin::File { .. }));
        for path in ancestors.into_iter().skip(usize::from(file_leaf)).rev() {
            if path.parent().is_none() && path != share.host
                || !seen_directories.insert(path.to_path_buf())
            {
                continue;
            }
            let output_leaf = path == share.host
                && matches!(&share.pin, Some(SharePin::Directory { entries: None, .. }));
            let opened = if output_leaf {
                lock_output_share_directory(path)
            } else {
                lock_share_directory(path)
            };
            let file = opened.map_err(|e| {
                BackendError::LaunchFailed(format!(
                    "could not lock share directory '{}': {e}",
                    path.display()
                ))
            })?;
            guards.push(file);
        }
        let input_files: Vec<PathBuf> = match &share.pin {
            Some(SharePin::File { .. }) => vec![share.host.clone()],
            Some(SharePin::Directory {
                entries: Some(entries),
                ..
            }) => entries
                .iter()
                .map(|entry| share.host.join(&entry.relative_path))
                .collect(),
            _ => Vec::new(),
        };
        for path in input_files {
            if !seen_files.insert(path.clone()) {
                continue;
            }
            let file = lock_share_input_file(&path).map_err(|e| {
                BackendError::LaunchFailed(format!(
                    "could not lock share input '{}': {e}",
                    path.display()
                ))
            })?;
            guards.push(file);
        }
    }
    Ok(guards)
}

/// Re-verify every share that carries a caller pin: the pinned object
/// is re-opened without following reparse and compared against the
/// identity recorded at staging, so a path renamed away between staging
/// and launch cannot mount a replacement into the guest. Pinned input
/// files are rehashed as well, making an in-place rewrite visible even
/// when the object identity survives; input directory pins additionally
/// require the exact staged immediate-file manifest, so a planted DLL
/// or config cannot enter through a wholesale directory mount.
/// Engine-backed backends (`oci`/`kata`/`hyperv`) and the apple driver
/// run this at the top of `launch`, before the share spelling reaches
/// the substrate CLI; `windows_sandbox` performs the same check inside
/// its own launch body. A share with no pin needs no verification —
/// only identities the caller asserted are checked. `runner` pins the
/// exported policy, staged runner/CRT inputs, guest-report handoff, and
/// operator-supplied log directory; the exact pin shape is recorded at
/// each `ShareMount` construction.
///
/// Engine CLIs accept only path spellings — no fd/handle mount
/// mechanism exists (a `/proc/<pid>/fd/<n>` source is refused by the
/// runtime's bind-mount call), so the verified object cannot be bound
/// by identity through engine resolution. The OCI and Kata launches
/// therefore verify twice — once here, just before the engine is
/// spawned, and again after `attach` — and keep a [`SharePinWatch`]
/// armed across the whole window so a repoint-and-restore the path
/// checks would miss is still detected before the session proceeds.
/// VM-mediated backends re-check at the point their substrate is about
/// to resolve the spelling (`apple` again immediately before `start`;
/// `hyperv` locks the pinned directory paths across the Windows engine
/// launch and rechecks the identity before returning the session).
/// A post-create check cannot prove which object an already-running VM
/// bound, so it is evidence only while still before startup. Even after a
/// successful check the substrate mounts the live host object rather than a
/// byte snapshot; a host-side in-place rewrite after the final watch window
/// is the documented residual, not something this verification claims to
/// exclude.
pub(crate) fn verify_share_pins(spec: &LaunchSpec) -> Result<(), BackendError> {
    for share in &spec.shares {
        let Some(expected) = &share.pin else { continue };
        match expected {
            SharePin::Directory { identity, entries } => {
                let (_handle, actual) =
                    crate::fspriv::open_dir_pinned(&share.host).map_err(|e| {
                        BackendError::LaunchFailed(format!(
                            "share '{}' could not be re-verified: {e}",
                            share.host.display()
                        ))
                    })?;
                if actual != *identity {
                    return Err(BackendError::LaunchFailed(format!(
                        "share '{}' was replaced since staging",
                        share.host.display()
                    )));
                }
                if let Some(entries) = entries {
                    verify_input_directory_manifest(&share.host, entries)?;
                    for entry in entries {
                        verify_file_pin_entry(share, entry)?;
                    }
                }
            }
            SharePin::File { identity, sha256 } => {
                verify_file_pin(
                    &share.host,
                    *identity,
                    sha256,
                    &format!("share '{}'", share.host.display()),
                )?;
            }
        }
    }
    Ok(())
}

fn verify_input_directory_manifest(
    path: &std::path::Path,
    entries: &[SharePinEntry],
) -> Result<(), BackendError> {
    let mut expected = std::collections::BTreeSet::new();
    for entry in entries {
        expected.insert(entry.relative_path.clone());
    }
    let mut actual = std::collections::BTreeSet::new();
    let items = std::fs::read_dir(path).map_err(|e| {
        BackendError::LaunchFailed(format!(
            "share '{}' input manifest could not be read: {e}",
            path.display()
        ))
    })?;
    for item in items {
        let item = item.map_err(|e| {
            BackendError::LaunchFailed(format!(
                "share '{}' input manifest could not be read: {e}",
                path.display()
            ))
        })?;
        let file_type = item.file_type().map_err(|e| {
            BackendError::LaunchFailed(format!(
                "share '{}' input entry '{}' could not be typed: {e}",
                path.display(),
                item.path().display()
            ))
        })?;
        if !file_type.is_file() {
            return Err(BackendError::LaunchFailed(format!(
                "share '{}' input entry '{}' is not a regular file",
                path.display(),
                item.path().display()
            )));
        }
        actual.insert(std::path::PathBuf::from(item.file_name()));
    }
    if actual != expected {
        return Err(BackendError::LaunchFailed(format!(
            "share '{}' input entries changed since staging",
            path.display()
        )));
    }
    Ok(())
}

fn verify_file_pin_entry(share: &ShareMount, entry: &SharePinEntry) -> Result<(), BackendError> {
    let path = share.host.join(&entry.relative_path);
    verify_file_pin(
        &path,
        entry.identity,
        &entry.sha256,
        &format!(
            "share '{}' input '{}'",
            share.host.display(),
            entry.relative_path.display()
        ),
    )
}

fn verify_file_pin(
    path: &std::path::Path,
    expected_identity: crate::fspriv::FileIdentity,
    expected_sha256: &str,
    label: &str,
) -> Result<(), BackendError> {
    let (mut file, actual) = crate::fspriv::open_file_pinned(path).map_err(|e| {
        BackendError::LaunchFailed(format!("{label} could not be re-verified: {e}"))
    })?;
    if actual != expected_identity {
        return Err(BackendError::LaunchFailed(format!(
            "{label} was replaced since staging"
        )));
    }
    let actual_sha = hash_open_file(&mut file)
        .map_err(|e| BackendError::LaunchFailed(format!("{label} could not be rehashed: {e}")))?;
    if actual_sha != expected_sha256 {
        return Err(BackendError::LaunchFailed(format!(
            "{label} content changed since staging"
        )));
    }
    Ok(())
}

/// A window-wide repoint detector for pinned shares.
///
/// A path check — before `engine.run` or after `attach` — compares the
/// object `share.host` names at that instant. An attacker who renames
/// the verified directory away and restores it inside the
/// verify→mount-resolve window leaves no trace a path check can see.
/// The parent directory's event stream records every move/create/
/// delete on the leaf regardless of the final state, so watching it
/// from before verification until the session takes stdio covers the
/// entire window — including the gap where `attach` returns before
/// the substrate has finished creating the unit.
///
/// Linux implements this over inotify. Every directory on the spelled
/// path is watched — each ancestor up to `/` for events on the next
/// component's name, plus the self-events that fire when a watched
/// directory itself moves, is deleted, or unmounts — so a repoint of
/// any component, not just the leaf, is detected (a watch on the leaf's
/// parent alone follows the renamed object and misses an ancestor
/// swap). File shares and pinned input files inside a directory share
/// are also watched for modify/close-write events: the digest
/// re-check proves the bytes at each verification point, while the
/// event stream catches a rewrite-and-restore made through the watched
/// spelling between those points. A same-uid writer using another
/// hardlink outside that spelling remains part of the documented
/// host-compromise residual rather than something inotify can prove away.
/// Other hosts have no watch — [`begin_share_pin_watch`]
/// returns an empty detector and the pre/post `verify_share_pins`
/// checks remain the coverage there.
pub(crate) struct SharePinWatch {
    /// The first drain failure, retained so the refusal cannot be
    /// cleared by draining again after the triggering events were
    /// already consumed.
    failed: Option<String>,
    #[cfg(target_os = "linux")]
    watches: Vec<PinWatchLinux>,
}

/// Arm watches for every pinned share and its pinned input files. Call before
/// [`verify_share_pins`] so the covered window spans the entire launch;
/// a spec with no pins — or a host without inotify — yields an empty
/// detector whose drains always pass.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub(crate) fn begin_share_pin_watch(spec: &LaunchSpec) -> Result<SharePinWatch, BackendError> {
    #[cfg(target_os = "linux")]
    {
        let mut watches = Vec::new();
        for share in &spec.shares {
            let entries = match &share.pin {
                Some(SharePin::Directory { entries, .. }) => entries.as_deref().unwrap_or(&[]),
                _ => &[],
            };
            if share.pin.is_some() {
                watches.push(PinWatchLinux::begin(&share.host, entries)?);
            }
        }
        Ok(SharePinWatch {
            failed: None,
            watches,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(SharePinWatch { failed: None })
    }
}

impl SharePinWatch {
    /// Fail if any component on a pinned share's spelled path saw a
    /// repoint event — or an event-stream anomaly that could hide one —
    /// since the watch was armed. The first failure is retained: every
    /// later drain returns it, even after the triggering events were
    /// consumed.
    pub(crate) fn drain(&mut self) -> Result<(), BackendError> {
        if let Some(msg) = &self.failed {
            return Err(BackendError::LaunchFailed(msg.clone()));
        }
        #[cfg(target_os = "linux")]
        for watch in &mut self.watches {
            if let Err(e) = watch.drain() {
                self.failed = Some(e.to_string());
                return Err(e);
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct PinWatchLinux {
    fd: std::os::unix::io::RawFd,
    /// watch-descriptor → the next component name that watch's
    /// directory must not see touched.
    names: Vec<(i32, std::ffi::OsString)>,
    share: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl PinWatchLinux {
    /// Watch every directory on `share`'s spelled path: each ancestor
    /// for events naming the component below it, and every watched
    /// directory for self-events — rename-away, delete, unmount, or
    /// queue overflow — that would make the stream unable to prove the
    /// path stayed put. The spelled (lexically absolutized) path is
    /// walked rather than the canonical one, because the spelled
    /// spelling is what the engine resolves — including any symlink
    /// an attacker could swap mid-window. `entries` additionally names
    /// the input files pinned inside a directory share, so content
    /// rewrites of those files are observed on the leaf directory itself.
    fn begin(share: &std::path::Path, entries: &[SharePinEntry]) -> Result<Self, BackendError> {
        use std::os::unix::ffi::OsStrExt;
        let share_abs = crate::fsoverlap::absolutize_lexical(share);
        // (directory to watch, component name that must stay put)
        let mut pairs: Vec<(std::path::PathBuf, std::ffi::OsString)> = Vec::new();
        let mut cur = share_abs.clone();
        while let Some(name) = cur.file_name().map(|n| n.to_os_string()) {
            let dir = match cur.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => std::path::PathBuf::from("/"),
            };
            pairs.push((dir.clone(), name));
            cur = dir;
        }
        if pairs.is_empty() {
            return Err(BackendError::LaunchFailed(format!(
                "share '{}' has no path components to watch",
                share.display()
            )));
        }
        for entry in entries {
            let mut components = entry.relative_path.components();
            if let (Some(name), None) = (components.next(), components.next())
                && matches!(name, std::path::Component::Normal(_))
            {
                pairs.push((share_abs.clone(), name.as_os_str().to_os_string()));
            }
        }
        // Safety: inotify_init1 has no preconditions; CLOEXEC|NONBLOCK
        // keep the fd out of spawned children and make drain reads
        // poll-style rather than blocking.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(BackendError::LaunchFailed(format!(
                "cannot watch share '{}': {}",
                share.display(),
                std::io::Error::last_os_error()
            )));
        }
        let mask = libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO
            | libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF;
        let mut names = Vec::with_capacity(pairs.len());
        for (dir, component) in pairs {
            let c_dir = match std::ffi::CString::new(dir.as_os_str().as_bytes()) {
                Ok(c) => c,
                Err(_) => {
                    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                    unsafe { libc::close(fd) };
                    return Err(BackendError::LaunchFailed(format!(
                        "share ancestor '{}' is not watchable",
                        dir.display()
                    )));
                }
            };
            // Safety: fd is a live inotify fd; c_dir outlives the call.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let wd = unsafe { libc::inotify_add_watch(fd, c_dir.as_ptr(), mask) };
            if wd < 0 {
                let e = std::io::Error::last_os_error();
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { libc::close(fd) };
                return Err(BackendError::LaunchFailed(format!(
                    "cannot watch share ancestor '{}': {e}",
                    dir.display()
                )));
            }
            names.push((wd, component));
        }
        Ok(Self {
            fd,
            names,
            share: share.to_path_buf(),
        })
    }

    fn drain(&mut self) -> Result<(), BackendError> {
        use std::os::unix::ffi::OsStrExt;
        #[repr(align(8))]
        struct Aligned([u8; 8192]);
        let mut buf = Aligned([0u8; 8192]);
        loop {
            // Safety: fd is a live NONBLOCK inotify fd and buf is a
            // valid writable region of its size.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let n = unsafe { libc::read(self.fd, buf.0.as_mut_ptr().cast(), buf.0.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                return Err(BackendError::LaunchFailed(format!(
                    "share watch on '{}' failed: {e}",
                    self.share.display()
                )));
            }
            if n == 0 {
                return Ok(());
            }
            let mut off = 0usize;
            while off + std::mem::size_of::<libc::inotify_event>() <= n as usize {
                // Safety: buf is 8-aligned and inotify_event is
                // 4-aligned, so this pointer is validly aligned; the
                // bounds check above keeps the read inside the buffer.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let ev = unsafe { &*(buf.0.as_ptr().add(off) as *const libc::inotify_event) };
                let name_len = ev.len as usize;
                // A declared name length running past the bytes read is
                // a stream anomaly — the same lost proof a queue
                // overflow is — and must not reach the slice below.
                if off + 16 + name_len > n as usize {
                    return Err(BackendError::LaunchFailed(format!(
                        "share watch on '{}' returned a truncated event",
                        self.share.display()
                    )));
                }
                let hit = if ev.mask
                    & (libc::IN_Q_OVERFLOW
                        | libc::IN_MOVE_SELF
                        | libc::IN_DELETE_SELF
                        | libc::IN_UNMOUNT
                        | libc::IN_IGNORED)
                    != 0
                {
                    // Lost events — or a watched directory itself
                    // moved, was deleted, or unmounted — mean the
                    // stream can no longer prove the path stayed put.
                    true
                } else {
                    let name = &buf.0[off + 16..off + 16 + name_len];
                    let trimmed = match name.iter().position(|&b| b == 0) {
                        Some(z) => &name[..z],
                        None => name,
                    };
                    !trimmed.is_empty()
                        && self.names.iter().any(|(wd, expected)| {
                            *wd == ev.wd
                                && std::ffi::OsStr::from_bytes(trimmed) == expected.as_os_str()
                        })
                };
                if hit {
                    return Err(BackendError::LaunchFailed(format!(
                        "share '{}' was repointed or modified while the mount resolved",
                        self.share.display()
                    )));
                }
                off += 16 + name_len;
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for PinWatchLinux {
    fn drop(&mut self) {
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(self.fd) };
    }
}

/// The request/observation gate: the backend's confirmed isolation must
/// equal the spec's requirement. A mismatch refuses the launch — a
/// weaker boundary is never applied in place of the requested one.
pub fn ensure_confirmed(spec: &LaunchSpec, check: &IsolationCheck) -> Result<(), BackendError> {
    if check.verified != spec.isolation {
        return Err(BackendError::IsolationMismatch {
            requested: spec.isolation.name(),
            confirmed: check.verified.name(),
        });
    }
    Ok(())
}

/// Drive one isolated session end-to-end on the host's own stdio:
/// relay stdin to the workload and its stdout back, wait for exit or a
/// stop signal, and release the backend's resources on every
/// path — normal exit, interruption, partial launch failure, and wait
/// errors all end in `cleanup`.
pub async fn drive_stdio_session(
    handle: &mut dyn IsolationHandle,
    stop: &mut StopSignals,
) -> Result<SessionEnd, BackendError> {
    drive_session_io(handle, tokio::io::stdin(), tokio::io::stdout(), stop.recv()).await
}

/// [`drive_stdio_session`] split for testability: `input`, `output`,
/// and `interrupt` are the host-side endpoints — production passes host
/// stdin/stdout and the registered stop signals; tests drive the same code
/// with in-memory channels and a scripted interrupt.
async fn drive_session_io<I, O, F>(
    handle: &mut dyn IsolationHandle,
    input: I,
    output: O,
    interrupt: F,
) -> Result<SessionEnd, BackendError>
where
    I: AsyncRead + Send + Unpin + 'static,
    O: AsyncWrite + Send + Unpin + 'static,
    F: Future<Output = &'static StopSignal>,
{
    let mut interrupt = std::pin::pin!(interrupt);
    // A signal held since the launch ends the session before the pipes are
    // taken: that waits for the unit, which never appears when the signal
    // reached the engine CLI too, as Ctrl-C in a terminal does.
    let held = tokio::select! {
        biased;
        signal = &mut interrupt => Some(signal),
        () = std::future::ready(()) => None,
    };
    if let Some(signal) = held {
        return interrupt_session(handle, signal).await;
    }

    // Taking the pipes is part of the launch surface: when the backend
    // cannot hand them over the session fails — and still releases the
    // resources the launch created.
    let stdio = match handle.take_stdio() {
        Ok(s) => s,
        Err(e) => {
            return Err(cleanup_after_error(handle, e).await);
        }
    };
    let SessionStdio {
        mut stdin,
        mut stdout,
    } = stdio;

    // Host input → workload stdin. When the input ends, the write half
    // drops with the task — that drop is the workload's stdin-EOF.
    let mut input = input;
    let stdin_task = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut input, &mut stdin).await;
    });
    // Workload stdout → host output.
    let mut output = output;
    let mut stdout_task = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut output).await;
    });

    enum Outcome {
        Exited(i32),
        Interrupted(&'static StopSignal),
        WaitFailed(BackendError),
    }
    let outcome = tokio::select! {
        res = handle.wait_exit() => match res {
            Ok(code) => Outcome::Exited(code),
            Err(e) => Outcome::WaitFailed(e),
        },
        signal = &mut interrupt => Outcome::Interrupted(signal),
    };
    match outcome {
        Outcome::Exited(code) => {
            stdin_task.abort();
            // Drain whatever the workload emitted before exiting —
            // bounded: a pipe descriptor held open past exit (e.g. by a
            // detached grandchild) must not hang the session's cleanup.
            if tokio::time::timeout(STDOUT_DRAIN_TIMEOUT, &mut stdout_task)
                .await
                .is_err()
            {
                stdout_task.abort();
            }
            confirm_session_cleanup(handle).await?;
            Ok(SessionEnd::Exited(code))
        }
        Outcome::WaitFailed(e) => {
            stdin_task.abort();
            stdout_task.abort();
            Err(cleanup_after_error(handle, e).await)
        }
        Outcome::Interrupted(signal) => {
            stdin_task.abort();
            stdout_task.abort();
            interrupt_session(handle, signal).await
        }
    }
}

async fn interrupt_session(
    handle: &mut dyn IsolationHandle,
    signal: &'static StopSignal,
) -> Result<SessionEnd, BackendError> {
    if let Err(error) = handle.terminate().await {
        return Err(cleanup_after_error(handle, error).await);
    }
    confirm_session_cleanup(handle).await?;
    Ok(SessionEnd::Interrupted(signal))
}

async fn confirm_session_cleanup(handle: &mut dyn IsolationHandle) -> Result<(), BackendError> {
    handle.cleanup().await.map_err(|error| match error {
        BackendError::CleanupFailed(_) => error,
        other => BackendError::CleanupFailed(other.to_string()),
    })
}

async fn cleanup_after_error(
    handle: &mut dyn IsolationHandle,
    error: BackendError,
) -> BackendError {
    match handle.cleanup().await {
        Ok(()) => error,
        Err(cleanup) => {
            BackendError::CleanupFailed(format!("{error}; unit cleanup failed: {cleanup}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stop_signal::INTERRUPT;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::watch;

    /// The lifecycle events a scripted fake records, in order.
    type Events = Arc<Mutex<Vec<&'static str>>>;

    /// A fake backend/handle pair: the "workload" exits with `exit_code`
    /// once its stdin sees EOF (or when `terminate` is asked), writes
    /// `canned_stdout` on the stdout pipe, and records lifecycle events.
    struct FakeBackend {
        kind: IsolationKind,
        /// The isolation `check` reports as confirmed — may differ from
        /// `kind` to script a request/observation mismatch.
        confirms: IsolationKind,
        launches: Arc<AtomicUsize>,
        handle: Mutex<Option<FakeHandle>>,
    }

    struct FakeHandle {
        stdin_end: Option<DuplexStream>,
        stdout_src: Option<DuplexStream>,
        exit_rx: watch::Receiver<Option<i32>>,
        exit_tx: watch::Sender<Option<i32>>,
        events: Events,
        cleanups: Arc<AtomicUsize>,
        unit_id: Option<String>,
        fail_stdio: bool,
        fail_wait: bool,
        fail_cleanup: bool,
    }

    struct FakeOpts {
        exit_code: Option<i32>,
        canned_stdout: Vec<u8>,
        unit_id: Option<String>,
        fail_stdio: bool,
        fail_wait: bool,
        /// Where the fake workload stores everything it read from stdin
        /// before exiting — lets tests observe the relayed bytes.
        stdin_sink: Option<Arc<Mutex<Vec<u8>>>>,
    }

    impl Default for FakeOpts {
        fn default() -> Self {
            Self {
                exit_code: Some(0),
                canned_stdout: Vec::new(),
                unit_id: Some("fake-unit-1".to_string()),
                fail_stdio: false,
                fail_wait: false,
                stdin_sink: None,
            }
        }
    }

    fn fake_backend(kind: IsolationKind, opts: FakeOpts) -> (FakeBackend, Events) {
        let events: Events = Arc::new(Mutex::new(Vec::new()));
        let (stdin_end, mut stdin_read) = tokio::io::duplex(1024);
        let (mut stdout_write, stdout_src) = tokio::io::duplex(1024);
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);
        if let Some(code) = opts.exit_code {
            // The "workload": exits once stdin reaches EOF.
            let tx = exit_tx.clone();
            let sink = opts.stdin_sink.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stdin_read.read_to_end(&mut buf).await;
                if let Some(sink) = sink {
                    *sink.lock().unwrap() = buf;
                }
                let _ = tx.send(Some(code));
            });
        }
        if !opts.canned_stdout.is_empty() {
            let canned = opts.canned_stdout.clone();
            tokio::spawn(async move {
                let _ = stdout_write.write_all(&canned).await;
                let _ = stdout_write.shutdown().await;
            });
        }
        (
            FakeBackend {
                kind,
                confirms: kind,
                launches: Arc::new(AtomicUsize::new(0)),
                handle: Mutex::new(Some(FakeHandle {
                    stdin_end: Some(stdin_end),
                    stdout_src: Some(stdout_src),
                    exit_rx,
                    exit_tx,
                    events: events.clone(),
                    cleanups: Arc::new(AtomicUsize::new(0)),
                    unit_id: opts.unit_id,
                    fail_stdio: opts.fail_stdio,
                    fail_wait: opts.fail_wait,
                    fail_cleanup: false,
                })),
            },
            events,
        )
    }

    impl FakeBackend {
        fn handle(&self) -> FakeHandle {
            self.handle.lock().unwrap().take().expect("one handle")
        }
    }

    impl IsolationBackend for FakeBackend {
        fn kind(&self) -> IsolationKind {
            self.kind
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities {
                host_os: &[TargetOs::Linux],
                guest_os: &[TargetOs::Linux],
                oci_image: false,
                argv_command: true,
                stdio_pipes: true,
                terminate: true,
                host_shares: false,
                resource_limits: false,
                observations: &["unit-id-file"],
            }
        }
        fn check<'a>(
            &'a self,
            spec: &'a LaunchSpec,
        ) -> BoxFuture<'a, Result<IsolationCheck, BackendError>> {
            Box::pin(async move {
                if spec.isolation != self.kind {
                    return Err(BackendError::Unsupported(format!(
                        "fake backend provides {} only",
                        self.kind.name()
                    )));
                }
                Ok(IsolationCheck {
                    verified: self.confirms,
                    unit: self.confirms.unit(),
                    detail: None,
                })
            })
        }
        fn launch<'a>(
            &'a self,
            _spec: &'a LaunchSpec,
        ) -> BoxFuture<'a, Result<Box<dyn IsolationHandle>, BackendError>> {
            Box::pin(async move {
                self.launches.fetch_add(1, Ordering::SeqCst);
                let handle = self
                    .handle
                    .lock()
                    .unwrap()
                    .take()
                    .expect("fake launched more than once");
                Ok(Box::new(handle) as Box<dyn IsolationHandle>)
            })
        }
    }

    impl IsolationHandle for FakeHandle {
        fn unit_id(&self) -> Option<String> {
            self.unit_id.clone()
        }
        fn take_stdio(&mut self) -> Result<SessionStdio, BackendError> {
            if self.fail_stdio {
                return Err(BackendError::LaunchFailed(
                    "fake stdio capture failed".to_string(),
                ));
            }
            Ok(SessionStdio {
                stdin: Box::new(self.stdin_end.take().expect("stdio taken once")),
                stdout: Box::new(self.stdout_src.take().expect("stdio taken once")),
            })
        }
        fn wait_exit(&mut self) -> BoxFuture<'_, Result<i32, BackendError>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("wait");
                if self.fail_wait {
                    return Err(BackendError::LaunchFailed("fake wait failed".to_string()));
                }
                let mut rx = self.exit_rx.clone();
                let code = rx
                    .wait_for(|v| v.is_some())
                    .await
                    .map(|r| r.unwrap())
                    .map_err(|_| BackendError::LaunchFailed("exit channel closed".to_string()))?;
                Ok(code)
            })
        }
        fn terminate(&mut self) -> BoxFuture<'_, Result<(), BackendError>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("terminate");
                let _ = self.exit_tx.send(Some(137));
                Ok(())
            })
        }
        fn cleanup(&mut self) -> BoxFuture<'_, Result<(), BackendError>> {
            Box::pin(async move {
                self.events.lock().unwrap().push("cleanup");
                self.cleanups.fetch_add(1, Ordering::SeqCst);
                if self.fail_cleanup {
                    return Err(BackendError::LaunchFailed("fake cleanup failed".into()));
                }
                Ok(())
            })
        }
    }

    fn spec_for(kind: IsolationKind) -> LaunchSpec {
        LaunchSpec {
            isolation: kind,
            image: Some("img@sha256:0".to_string()),
            authorized_image_digest: None,
            command: None,
            guest_os: TargetOs::Linux,
            guest_arch: TargetArch::X86_64,
            image_os_version: None,
            shares: Vec::new(),
            env: Vec::new(),
            unit_id_file: None,
            unit_name: None,
            allow_ptrace: false,
        }
    }

    // -- share pins: file identity, input content, and watch events ----

    fn pinned_share(host: PathBuf, pin: SharePin) -> ShareMount {
        ShareMount {
            host,
            guest: "/share".to_string(),
            writable: false,
            pin: Some(pin),
        }
    }

    /// A file-mounted policy/runner input must fail closed when its
    /// bytes are rewritten in place: the object identity still matches,
    /// so only the content digest can catch the substitution.
    #[test]
    fn file_share_pin_detects_in_place_content_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy.kdl");
        std::fs::write(&file, b"policy-v1").unwrap();
        let pin = pin_file_share(&file).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(file.clone(), pin));
        verify_share_pins(&spec).expect("the untouched staged file verifies");

        std::fs::write(&file, b"policy-v2").unwrap();
        let err = verify_share_pins(&spec).expect_err("rewritten bytes must refuse");
        assert!(
            err.to_string().contains("content changed"),
            "unexpected refusal: {err}"
        );
    }

    /// The identity half remains necessary even when the replacement
    /// carries identical bytes: the path no longer names the object the
    /// launch staged, so the mount decision is refused rather than
    /// re-anchored silently.
    #[test]
    fn file_share_pin_detects_same_content_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("runner.bin");
        std::fs::write(&file, b"same bytes").unwrap();
        let pin = pin_file_share(&file).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(file.clone(), pin));

        std::fs::rename(&file, dir.path().join("runner-original")).unwrap();
        std::fs::write(&file, b"same bytes").unwrap();
        let err = verify_share_pins(&spec).expect_err("a replaced object must refuse");
        assert!(
            err.to_string().contains("was replaced"),
            "unexpected refusal: {err}"
        );
    }

    /// Input-bearing directory shares pin their flat file manifest:
    /// modifying one staged child leaves the directory identity intact,
    /// so verification must rehash the child and refuse.
    #[test]
    fn input_directory_share_pin_detects_child_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("runner-stage");
        std::fs::create_dir(&share).unwrap();
        let child = share.join("runner.bin");
        std::fs::write(&child, b"runner-v1").unwrap();
        let pin = pin_input_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));
        verify_share_pins(&spec).expect("the untouched input directory verifies");

        std::fs::write(&child, b"runner-v2").unwrap();
        let err = verify_share_pins(&spec).expect_err("a child rewrite must refuse");
        assert!(
            err.to_string().contains("content changed"),
            "unexpected refusal: {err}"
        );
    }

    /// The input manifest is complete, not just a list of files to
    /// sample: a newly planted DLL/config in a wholesale-mounted staging
    /// directory must refuse even though every original file still
    /// verifies byte-for-byte.
    #[test]
    fn input_directory_share_pin_detects_added_input_file() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("runner-stage");
        std::fs::create_dir(&share).unwrap();
        std::fs::write(share.join("runner.bin"), b"runner-v1").unwrap();
        let pin = pin_input_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));
        verify_share_pins(&spec).expect("the exact staged input set verifies");

        std::fs::write(share.join("planted.dll"), b"planted").unwrap();
        let err = verify_share_pins(&spec).expect_err("an added input file must refuse");
        assert!(
            err.to_string().contains("input entries changed"),
            "unexpected refusal: {err}"
        );
    }

    /// Linux's window watch sees content modification as well as
    /// repointing. A write-and-restore could otherwise leave both the
    /// object identity and final bytes looking plausible at the next
    /// path check.
    #[cfg(target_os = "linux")]
    #[test]
    fn share_watch_detects_file_content_modification() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy.kdl");
        std::fs::write(&file, b"policy-v1").unwrap();
        let pin = pin_file_share(&file).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(file.clone(), pin));

        let mut watch = begin_share_pin_watch(&spec).unwrap();
        std::fs::write(&file, b"policy-v2").unwrap();
        assert!(
            watch.drain().is_err(),
            "an in-place write to a pinned file must poison the launch window"
        );
    }

    /// The directory-input extension watches the pinned child names in
    /// the leaf directory, not just the directory object's own path.
    #[cfg(target_os = "linux")]
    #[test]
    fn share_watch_detects_input_directory_child_modification() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("runner-stage");
        std::fs::create_dir(&share).unwrap();
        let child = share.join("runner.bin");
        std::fs::write(&child, b"runner-v1").unwrap();
        let pin = pin_input_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));

        let mut watch = begin_share_pin_watch(&spec).unwrap();
        std::fs::write(&child, b"runner-v2").unwrap();
        assert!(
            watch.drain().is_err(),
            "an in-place write to a pinned input child must poison the launch window"
        );
    }

    /// Windows turns the launch-window race into filesystem enforcement
    /// for a file-mounted input: reads remain available to the engine and
    /// verifier, while write/delete sharing is closed for the lock's
    /// lifetime.
    #[cfg(windows)]
    #[test]
    fn windows_share_lock_blocks_file_input_rewrite_and_repoint() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy.kdl");
        std::fs::write(&file, b"policy-v1").unwrap();
        let pin = pin_file_share(&file).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(file.clone(), pin));

        let guards = lock_share_paths(&spec).unwrap();
        assert!(!guards.is_empty());
        assert_eq!(std::fs::read(&file).unwrap(), b"policy-v1");
        assert!(
            std::fs::OpenOptions::new().write(true).open(&file).is_err(),
            "the pinned input must not open for write while locked"
        );
        assert!(
            std::fs::rename(&file, dir.path().join("policy-away")).is_err(),
            "the pinned input must not rename while locked"
        );
        verify_share_pins(&spec).expect("the locked original still verifies");
        drop(guards);
        std::fs::write(&file, b"policy-v2").unwrap();
    }

    /// Input-bearing directory shares extend the same object lock to each
    /// pinned child; locking only the directory object would leave the
    /// runner/CRT bytes rewritable in place.
    #[cfg(windows)]
    #[test]
    fn windows_share_lock_blocks_input_directory_child_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("runner-stage");
        std::fs::create_dir(&share).unwrap();
        let child = share.join("runner.bin");
        std::fs::write(&child, b"runner-v1").unwrap();
        let pin = pin_input_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));

        let guards = lock_share_paths(&spec).unwrap();
        assert_eq!(std::fs::read(&child).unwrap(), b"runner-v1");
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&child)
                .is_err(),
            "a pinned input child must not open for write while locked"
        );
        verify_share_pins(&spec).expect("the locked input directory verifies");
        drop(guards);
        std::fs::write(&child, b"runner-v2").unwrap();
    }

    /// The pathname the engine receives is protected component by
    /// component: an ancestor swap must fail, not merely fail verification
    /// after the fact.
    #[cfg(windows)]
    #[test]
    fn windows_share_lock_blocks_ancestor_directory_repoint() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer");
        let share = outer.join("input");
        std::fs::create_dir_all(&share).unwrap();
        std::fs::write(share.join("runner.bin"), b"runner").unwrap();
        let pin = pin_input_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));

        let guards = lock_share_paths(&spec).unwrap();
        assert!(
            std::fs::rename(&outer, dir.path().join("outer-away")).is_err(),
            "a locked share ancestor must not rename"
        );
        verify_share_pins(&spec).expect("the unrepointed path verifies");
        drop(guards);
    }

    /// Output handoffs need their path stabilized without freezing their
    /// contents: the guest creates and rewrites report/log files inside
    /// the locked directory throughout the session.
    #[cfg(windows)]
    #[test]
    fn windows_share_lock_keeps_output_directory_contents_writable() {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("report");
        std::fs::create_dir(&share).unwrap();
        let pin = pin_output_directory_share(&share).unwrap();
        let mut spec = spec_for(IsolationKind::Container);
        spec.shares.push(pinned_share(share.clone(), pin));

        let guards = lock_share_paths(&spec).unwrap();
        let output = share.join("report.json");
        std::fs::write(&output, b"{}").unwrap();
        std::fs::write(&output, b"ready-again").unwrap();
        // Guest reports publish by rename, including a final rename over
        // the startup report. That is write-shaped directory access the
        // lock must still permit while continuing to block a repoint of
        // the directory itself.
        let pending = share.join("report.pending.json");
        std::fs::write(&pending, b"startup").unwrap();
        std::fs::rename(&pending, &output).unwrap();
        std::fs::write(&pending, b"final").unwrap();
        std::fs::rename(&pending, &output).unwrap();
        // The one-shot report key is staged in the same output handoff
        // directory and the runner must consume it before the workload
        // exists. Deleting a child must remain possible while the output
        // directory itself stays pinned.
        let key = share.join("report.key");
        std::fs::write(&key, b"key").unwrap();
        std::fs::remove_file(&key).unwrap();
        assert!(
            std::fs::rename(&share, dir.path().join("report-away")).is_err(),
            "even an output share's directory path must stay pinned"
        );
        verify_share_pins(&spec).expect("the output directory still verifies");
        drop(guards);
    }

    // -- contract: normal exit, stdin EOF, exit code -------------------

    /// A workload that reads stdin to EOF and exits drives the session
    /// to `Exited` with its code; the driver releases the backend's
    /// resources exactly once.
    #[tokio::test]
    async fn session_exited_code_and_cleanup() {
        let (backend, events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                exit_code: Some(42),
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        let cleanups = handle.cleanups.clone();
        // Empty host input: the relay copies nothing and the write half
        // drops — stdin-EOF is what ends the fake workload.
        let end = drive_session_io(
            &mut handle,
            tokio::io::empty(),
            Vec::new(),
            std::future::pending(),
        )
        .await
        .expect("session drives to exit");
        assert_eq!(end, SessionEnd::Exited(42));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1, "cleanup runs once");
        let events = events.lock().unwrap().clone();
        assert_eq!(events.last(), Some(&"cleanup"), "events: {events:?}");
        assert_eq!(handle.unit_id().as_deref(), Some("fake-unit-1"));
    }

    /// Bytes on the host input reach the workload's stdin before EOF —
    /// the fake records what it read, and its canned stdout comes back
    /// through the output sink.
    #[tokio::test]
    async fn session_relays_stdin_bytes_and_stdout_back() {
        let stdin_sink = Arc::new(Mutex::new(Vec::new()));
        let (backend, _events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                exit_code: Some(0),
                canned_stdout: b"workload-output".to_vec(),
                stdin_sink: Some(stdin_sink.clone()),
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        // The output sink must outlive the spawned relay task — a duplex
        // pipe stands in for host stdout.
        let (out_w, mut out_r) = tokio::io::duplex(1024);
        let end = drive_session_io(
            &mut handle,
            &b"client-input"[..],
            out_w,
            std::future::pending(),
        )
        .await
        .expect("session drives to exit");
        assert_eq!(end, SessionEnd::Exited(0));
        let mut buf = Vec::new();
        out_r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"workload-output", "stdout relayed to the sink");
        assert_eq!(
            stdin_sink.lock().unwrap().as_slice(),
            b"client-input",
            "stdin bytes reached the workload before EOF"
        );
    }

    // -- contract: interrupt / cancel ----------------------------------

    /// An interruption terminates the workload and cleans up, in that
    /// order, instead of waiting for a natural exit.
    #[tokio::test]
    async fn session_interrupt_terminates_then_cleans_up() {
        let (backend, events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                exit_code: None, // the workload never exits on its own
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        let cleanups = handle.cleanups.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let driver = tokio::spawn(async move {
            drive_session_io(&mut handle, tokio::io::empty(), Vec::new(), async move {
                let _ = rx.await;
                &INTERRUPT
            })
            .await
        });
        // Let the driver reach the wait, then interrupt.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = tx.send(());
        let end = driver.await.unwrap().expect("interrupted session");
        assert_eq!(end, SessionEnd::Interrupted(&INTERRUPT));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
        let events = events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec!["wait", "terminate", "cleanup"],
            "interrupt order: {events:?}"
        );
    }

    /// A signal that arrived during the launch ends the session at once,
    /// without waiting for the unit's stdio.
    #[tokio::test]
    async fn session_held_interrupt_skips_the_stdio_wait() {
        let (backend, events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                exit_code: None,
                fail_stdio: true, // taking the pipes would fail the session
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        let end = drive_session_io(
            &mut handle,
            tokio::io::empty(),
            Vec::new(),
            std::future::ready(&INTERRUPT),
        )
        .await
        .expect("interrupted session");
        assert_eq!(end, SessionEnd::Interrupted(&INTERRUPT));
        assert_eq!(*events.lock().unwrap(), vec!["terminate", "cleanup"]);
    }

    // -- contract: partial launch failure ------------------------------

    /// When the backend cannot hand over stdio, the session fails and
    /// the launch's resources are still released.
    #[tokio::test]
    async fn session_stdio_capture_failure_cleans_up() {
        let (backend, events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                fail_stdio: true,
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        let cleanups = handle.cleanups.clone();
        let err = drive_session_io(
            &mut handle,
            tokio::io::empty(),
            Vec::new(),
            std::future::pending(),
        )
        .await
        .expect_err("stdio failure is an error");
        assert!(err.to_string().contains("stdio capture failed"));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(events.lock().unwrap().as_slice(), ["cleanup"]);
    }

    /// A wait failure releases resources too — the session never leaves
    /// a launched unit behind.
    #[tokio::test]
    async fn session_wait_failure_cleans_up() {
        let (backend, _events) = fake_backend(
            IsolationKind::Container,
            FakeOpts {
                fail_wait: true,
                ..Default::default()
            },
        );
        let mut handle = backend.handle();
        let cleanups = handle.cleanups.clone();
        let err = drive_session_io(
            &mut handle,
            tokio::io::empty(),
            Vec::new(),
            std::future::pending(),
        )
        .await
        .expect_err("wait failure is an error");
        assert!(err.to_string().contains("fake wait failed"));
        assert_eq!(cleanups.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn session_cleanup_failure_prevents_success_or_interrupted_result() {
        for interrupt in [false, true] {
            let (backend, _) = fake_backend(
                IsolationKind::WindowsSandbox,
                FakeOpts {
                    exit_code: if interrupt { None } else { Some(0) },
                    ..Default::default()
                },
            );
            let mut handle = backend.handle();
            handle.fail_cleanup = true;
            let error = drive_session_io(&mut handle, tokio::io::empty(), Vec::new(), async move {
                if !interrupt {
                    std::future::pending::<()>().await;
                }
                &INTERRUPT
            })
            .await
            .expect_err("cleanup must be confirmed before reporting completion");
            assert!(matches!(error, BackendError::CleanupFailed(detail)
                if detail.contains("fake cleanup failed")));
        }
    }

    #[tokio::test]
    async fn stdio_and_wait_failures_report_unconfirmed_cleanup() {
        for fail_stdio in [true, false] {
            let (backend, _) = fake_backend(
                IsolationKind::Container,
                FakeOpts {
                    fail_stdio,
                    fail_wait: !fail_stdio,
                    ..Default::default()
                },
            );
            let mut handle = backend.handle();
            handle.fail_cleanup = true;
            let error = drive_session_io(
                &mut handle,
                tokio::io::empty(),
                Vec::new(),
                std::future::pending(),
            )
            .await
            .unwrap_err();
            let original = if fail_stdio {
                "fake stdio capture failed"
            } else {
                "fake wait failed"
            };
            assert!(matches!(error, BackendError::CleanupFailed(detail)
                if detail.contains("fake cleanup failed") && detail.contains(original)));
        }
    }

    #[tokio::test]
    async fn hyperv_refusal_reports_unconfirmed_cleanup_with_its_cause() {
        for fail_cleanup in [false, true] {
            let (backend, events) = fake_backend(IsolationKind::HyperV, FakeOpts::default());
            let mut handle = backend.handle();
            handle.fail_cleanup = fail_cleanup;
            let refusal = BackendError::LaunchFailed("applied isolation unavailable".into());
            let result = hyperv::refuse_unit(&mut handle, refusal).await;
            assert_eq!(*events.lock().unwrap(), ["terminate", "cleanup"]);
            if fail_cleanup {
                assert!(matches!(result, BackendError::CleanupFailed(s)
                    if s.contains("applied isolation unavailable") && s.contains("fake cleanup failed")));
            } else {
                assert!(
                    matches!(result, BackendError::LaunchFailed(s) if s == "applied isolation unavailable")
                );
            }
        }
    }

    // -- contract: repeated termination / cleanup is tolerated ---------

    /// `terminate`/`cleanup` after a session already ended must not
    /// error — teardown is idempotent by contract.
    #[tokio::test]
    async fn repeated_cleanup_is_tolerated() {
        let (backend, _events) = fake_backend(IsolationKind::Container, FakeOpts::default());
        let mut handle = backend.handle();
        let cleanups = handle.cleanups.clone();
        let end = drive_session_io(
            &mut handle,
            tokio::io::empty(),
            Vec::new(),
            std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(end, SessionEnd::Exited(0));
        // A second terminate/cleanup pair is a no-op, not an error.
        handle.terminate().await.unwrap();
        handle.cleanup().await.unwrap();
        handle.cleanup().await.unwrap();
        assert_eq!(cleanups.load(Ordering::SeqCst), 3);
    }

    // -- contract: request vs observation mismatch ---------------------

    /// A backend that confirms a different isolation than the spec
    /// requires is refused before launch — no degrade, no launch.
    #[tokio::test]
    async fn mismatched_confirmation_refuses_launch() {
        let (mut backend, _events) = fake_backend(IsolationKind::Container, FakeOpts::default());
        backend.confirms = IsolationKind::Container;
        let spec = spec_for(IsolationKind::Kata);
        // check() refuses a foreign kind outright.
        let err = backend.check(&spec).await.unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "got: {err}");
        // And a backend that *claims* a different kind fails the gate.
        let check = IsolationCheck {
            verified: IsolationKind::Container,
            unit: IsolationUnit::Container,
            detail: None,
        };
        let err = ensure_confirmed(&spec, &check).unwrap_err();
        match err {
            BackendError::IsolationMismatch {
                requested,
                confirmed,
            } => {
                assert_eq!(requested, "kata");
                assert_eq!(confirmed, "container");
            }
            other => panic!("expected IsolationMismatch, got: {other}"),
        }
        assert_eq!(
            backend.launches.load(Ordering::SeqCst),
            0,
            "a refused check never launches"
        );
    }

    // -- resolution ----------------------------------------------------

    /// Every implemented kind resolves to its own backend — never a
    /// silent fallback.
    #[test]
    fn resolve_backend_selects_or_refuses() {
        use crate::container::engine::BuildahEngine;
        // The engine-driven backends wrap the resolved engine; the apple
        // backend wraps its substrate driver identically (driver identity
        // is gated by the backend's own `check`, not by resolution).
        for kind in [
            IsolationKind::Container,
            IsolationKind::Kata,
            IsolationKind::AppleContainer,
            IsolationKind::HyperV,
            IsolationKind::WindowsSandbox,
        ] {
            let backend = resolve_backend(kind, Box::new(BuildahEngine::for_test("buildah")))
                .unwrap_or_else(|e| panic!("{} resolves: {e}", kind.name()));
            assert_eq!(backend.kind(), kind);
        }
        let caps = capabilities_for(IsolationKind::WindowsSandbox).unwrap();
        assert!(caps.argv_command && !caps.oci_image);
        assert!(!engine_backed(IsolationKind::WindowsSandbox));
    }

    /// wslc is bound to the `container` substrate it was validated on —
    /// a `--engine wslc` request refuses the engine-backed VM methods;
    /// every other engine kind applies to every isolation here (the
    /// backend's own `check` gates its engine contract further).
    #[test]
    fn engine_kind_applies_binds_wslc_to_container() {
        assert!(engine_kind_applies(
            crate::container::engine::EngineKind::Wslc,
            IsolationKind::Container
        ));
        for kind in [
            IsolationKind::Kata,
            IsolationKind::HyperV,
            IsolationKind::AppleContainer,
            IsolationKind::WindowsSandbox,
        ] {
            assert!(
                !engine_kind_applies(crate::container::engine::EngineKind::Wslc, kind),
                "wslc must not apply to {}",
                kind.name()
            );
        }
        for kind in [IsolationKind::Kata, IsolationKind::HyperV] {
            assert!(engine_kind_applies(
                crate::container::engine::EngineKind::Docker,
                kind
            ));
            assert!(engine_kind_applies(
                crate::container::engine::EngineKind::Podman,
                kind
            ));
        }
    }
}
