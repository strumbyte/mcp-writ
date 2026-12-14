//! Shared, content-addressed build cache for the `open_path_server`
//! rustc fixture. The cache is test infrastructure only: validation is
//! fail-closed, publication is atomic, and damaged entries are never
//! executed.
#![allow(dead_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub const OPEN_PATH_FIXTURE_CACHE_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_CACHE";

const SCHEMA: &str = "mcp-writ-open-path-fixture-v2";
const FIXTURE_FLAGS: &str = "-O";
const ARTIFACT_BASENAME: &str = "open_path_server";
static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);
static CACHE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct OpenPathFixtureIdentity {
    source_sha256: String,
    source_bytes: Vec<u8>,
    rustc_vv: Vec<u8>,
    target: String,
    flags: String,
    compiler: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    macos_deployment_target: Option<std::ffi::OsString>,
    fingerprint: String,
}

impl OpenPathFixtureIdentity {
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPathFixtureOrigin {
    CacheHit,
    CacheBuilt,
    PrivateFallback,
}

#[derive(Clone, Debug)]
pub struct OpenPathFixture {
    pub path: PathBuf,
    pub origin: OpenPathFixtureOrigin,
    pub fingerprint: String,
    _cleanup: Option<Arc<FixtureCleanup>>,
}

#[derive(Clone, Debug)]
pub enum OpenPathFixtureError {
    Prerequisite(String),
    CompileFailed(String),
    CacheUnavailable(String),
}

impl OpenPathFixtureError {
    pub fn is_compile_failure(&self) -> bool {
        matches!(self, Self::CompileFailed(_))
    }
}

impl fmt::Display for OpenPathFixtureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prerequisite(msg) => {
                write!(f, "open-path fixture prerequisite unavailable: {msg}")
            }
            Self::CompileFailed(msg) => write!(f, "open-path fixture compile failed: {msg}"),
            Self::CacheUnavailable(msg) => write!(f, "open-path fixture cache unavailable: {msg}"),
        }
    }
}

impl std::error::Error for OpenPathFixtureError {}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn sha256_bytes(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn sha256_reader(mut reader: impl Read) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read artifact for hashing: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn fingerprint_for(
    source_sha256: &str,
    rustc_vv: &[u8],
    target: &str,
    flags: &str,
    deployment_target_key: Option<&[u8]>,
) -> String {
    let mut hasher = Sha256::new();
    len_prefixed(&mut hasher, SCHEMA.as_bytes());
    len_prefixed(&mut hasher, source_sha256.as_bytes());
    len_prefixed(&mut hasher, rustc_vv);
    len_prefixed(&mut hasher, target.as_bytes());
    len_prefixed(&mut hasher, flags.as_bytes());
    if let Some(key) = deployment_target_key {
        len_prefixed(&mut hasher, key);
    }
    hex(&hasher.finalize())
}

#[cfg(target_os = "macos")]
fn macos_deployment_target_key(value: Option<&std::ffi::OsString>) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;

    match value {
        Some(value) => {
            let mut key = b"set\0".to_vec();
            key.extend_from_slice(value.as_os_str().as_bytes());
            key
        }
        None => b"unset".to_vec(),
    }
}

fn identity_from_parts(
    source_bytes: &[u8],
    rustc_vv: Vec<u8>,
    target: String,
    flags: &str,
    compiler: Option<PathBuf>,
) -> OpenPathFixtureIdentity {
    let source_sha256 = sha256_bytes(source_bytes);
    #[cfg(target_os = "macos")]
    let macos_deployment_target = std::env::var_os("MACOSX_DEPLOYMENT_TARGET");
    #[cfg(target_os = "macos")]
    let deployment_target_key = Some(macos_deployment_target_key(
        macos_deployment_target.as_ref(),
    ));
    #[cfg(not(target_os = "macos"))]
    let deployment_target_key: Option<Vec<u8>> = None;
    let fingerprint = fingerprint_for(
        &source_sha256,
        &rustc_vv,
        &target,
        flags,
        deployment_target_key.as_deref(),
    );
    OpenPathFixtureIdentity {
        source_sha256,
        source_bytes: source_bytes.to_vec(),
        rustc_vv,
        target,
        flags: flags.to_owned(),
        compiler,
        #[cfg(target_os = "macos")]
        macos_deployment_target,
        fingerprint,
    }
}

pub fn open_path_fixture_identity_for_test(
    source_material: &[u8],
    rustc_vv: &[u8],
    target: &str,
    flags: &str,
) -> OpenPathFixtureIdentity {
    identity_from_parts(
        source_material,
        rustc_vv.to_vec(),
        target.to_owned(),
        flags,
        None,
    )
}

fn rustc_executable_name() -> String {
    format!("rustc{}", std::env::consts::EXE_SUFFIX)
}

#[cfg(unix)]
fn rustc_candidate_is_executable(candidate: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(candidate)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn rustc_candidate_is_executable(candidate: &Path) -> bool {
    candidate.is_file()
}

fn resolve_path_rustc() -> Result<PathBuf, OpenPathFixtureError> {
    let executable = rustc_executable_name();
    let Some(path) = std::env::var_os("PATH") else {
        return Err(OpenPathFixtureError::Prerequisite(
            "cannot resolve rustc: PATH is unset".to_owned(),
        ));
    };
    for dir in std::env::split_paths(&path) {
        let candidate = if dir.as_os_str().is_empty() {
            PathBuf::from(".").join(&executable)
        } else {
            dir.join(&executable)
        };
        if rustc_candidate_is_executable(&candidate) {
            return std::path::absolute(&candidate).map_err(|e| {
                OpenPathFixtureError::Prerequisite(format!(
                    "resolve rustc candidate {}: {e}",
                    candidate.display()
                ))
            });
        }
    }
    Err(OpenPathFixtureError::Prerequisite(format!(
        "cannot resolve {executable} in PATH"
    )))
}

fn rustup_toolchain_compiler(rustc: &Path) -> Option<PathBuf> {
    let output = Command::new(rustc)
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    let sysroot = PathBuf::from(text.trim());
    let in_toolchains = sysroot
        .parent()
        .and_then(|parent| parent.file_name())
        .is_some_and(|name| name == "toolchains");
    if !in_toolchains {
        return None;
    }
    let compiler = sysroot.join("bin").join(rustc_executable_name());
    (compiler.is_absolute() && rustc_candidate_is_executable(&compiler)).then_some(compiler)
}

fn resolve_fixture_compiler() -> Result<PathBuf, OpenPathFixtureError> {
    let rustc = resolve_path_rustc()?;
    Ok(rustup_toolchain_compiler(&rustc).unwrap_or(rustc))
}

fn rustc_verbose_version(compiler: &Path) -> Result<Vec<u8>, OpenPathFixtureError> {
    let output = Command::new(compiler)
        .arg("-vV")
        .output()
        .map_err(|e| OpenPathFixtureError::Prerequisite(format!("cannot spawn rustc -vV: {e}")))?;
    if !output.status.success() || output.stdout.is_empty() {
        return Err(OpenPathFixtureError::Prerequisite(format!(
            "rustc -vV exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output.stdout)
}

fn rustc_target(rustc_vv: &[u8]) -> Result<String, OpenPathFixtureError> {
    let text = std::str::from_utf8(rustc_vv).map_err(|_| {
        OpenPathFixtureError::Prerequisite("rustc -vV output is not UTF-8".to_owned())
    })?;
    text.lines()
        .find_map(|line| {
            line.strip_prefix("host: ")
                .map(str::trim)
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            OpenPathFixtureError::Prerequisite("rustc -vV output has no host line".to_owned())
        })
}

fn fixture_source() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mcp_servers/open_path_server.rs")
}

fn current_identity(source: &Path) -> Result<OpenPathFixtureIdentity, OpenPathFixtureError> {
    let source_bytes = fs::read(source).map_err(|e| {
        OpenPathFixtureError::Prerequisite(format!("cannot read {}: {e}", source.display()))
    })?;
    let compiler = resolve_fixture_compiler()?;
    let rustc_vv = rustc_verbose_version(&compiler)?;
    let target = rustc_target(&rustc_vv)?;
    Ok(identity_from_parts(
        &source_bytes,
        rustc_vv,
        target,
        FIXTURE_FLAGS,
        Some(compiler),
    ))
}

fn artifact_name() -> String {
    format!("{ARTIFACT_BASENAME}{}", std::env::consts::EXE_SUFFIX)
}

#[cfg(not(windows))]
fn plain_spelling(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[cfg(windows)]
fn plain_spelling(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }
    fn starts_with_ascii_case_insensitive(value: &[u16], prefix: &[u16]) -> bool {
        fn ascii_lower(value: u16) -> u16 {
            if (u16::from(b'A')..=u16::from(b'Z')).contains(&value) {
                value + 32
            } else {
                value
            }
        }
        value.len() >= prefix.len()
            && value
                .iter()
                .zip(prefix)
                .all(|(a, b)| ascii_lower(*a) == ascii_lower(*b))
    }

    let value: Vec<u16> = path.as_os_str().encode_wide().collect();
    let verbatim_unc = wide(r"\\?\UNC\");
    if starts_with_ascii_case_insensitive(&value, &verbatim_unc) {
        let mut out = wide(r"\\");
        out.extend_from_slice(&value[verbatim_unc.len()..]);
        return PathBuf::from(std::ffi::OsString::from_wide(&out));
    }
    let verbatim = wide(r"\\?\");
    if starts_with_ascii_case_insensitive(&value, &verbatim) {
        return PathBuf::from(std::ffi::OsString::from_wide(&value[verbatim.len()..]));
    }
    path.to_path_buf()
}

fn validate_cache_root_locality(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        // A leading double separator reaches the Windows object manager
        // through the device/UNC namespace after separator normalization. A network
        // server controls both the bytes and the security metadata it
        // reports, so the cache's local-owner validation cannot establish
        // trust there. This also rejects `\\?\` and `\\.\` spellings; use
        // the ordinary fixed-drive spelling for a local override instead.
        let normalized = path.to_string_lossy().replace('/', "\\");
        if normalized.starts_with(r"\\") {
            return Err(format!(
                "fixture cache root {} is a UNC or device-namespace path; use a local fixed-drive directory",
                path.display()
            ));
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

#[cfg(windows)]
fn metadata_is_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn metadata_is_reparse(_meta: &fs::Metadata) -> bool {
    false
}

fn validate_private_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat fixture directory {}: {e}", path.display()))?;
    if !meta.is_dir() || meta.file_type().is_symlink() || metadata_is_reparse(&meta) {
        return Err(format!(
            "fixture directory {} is not a plain directory",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        let uid = meta.uid();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let euid = unsafe { libc::geteuid() };
        if uid != euid && uid != 0 {
            return Err(format!(
                "fixture directory {} is owned by uid {uid}, not euid {euid} or root",
                path.display()
            ));
        }
        if mode & 0o022 != 0 {
            return Err(format!(
                "fixture directory {} is group/other writable (mode {mode:o})",
                path.display()
            ));
        }
        #[cfg(target_os = "macos")]
        if mcp_writ::fspriv::path_acl_grants_untrusted_write(path)
            .map_err(|e| format!("inspect fixture directory ACL {}: {e}", path.display()))?
        {
            return Err(format!(
                "fixture directory {} has an ACL entry granting write or control access to an untrusted principal",
                path.display()
            ));
        }
    }
    #[cfg(windows)]
    {
        if !mcp_writ::fspriv::path_owner_is_trusted(path, true)
            .map_err(|e| format!("inspect fixture directory owner {}: {e}", path.display()))?
        {
            return Err(format!(
                "fixture directory {} is owned by an untrusted principal",
                path.display()
            ));
        }
        if mcp_writ::fspriv::dir_dacl_grants_content_write(path, true)
            .map_err(|e| format!("inspect fixture directory ACL {}: {e}", path.display()))?
        {
            return Err(format!(
                "fixture directory {} grants write access to an untrusted principal",
                path.display()
            ));
        }
    }
    Ok(())
}

fn validate_write_restricted_ancestry(path: &Path) -> Result<(), String> {
    let probe = path.join("probe");
    mcp_writ::fspriv::require_parent_write_restricted(&probe).map_err(|e| {
        format!(
            "fixture directory {} does not have write-restricted ancestry: {e}",
            path.display()
        )
    })?;
    #[cfg(windows)]
    for anc in probe.ancestors().skip(1) {
        match fs::symlink_metadata(anc) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "inspect fixture directory ancestor {}: {e}",
                    anc.display()
                ));
            }
        }
        if !mcp_writ::fspriv::path_owner_is_trusted(anc, true).map_err(|e| {
            format!(
                "inspect fixture directory ancestor owner {}: {e}",
                anc.display()
            )
        })? {
            return Err(format!(
                "fixture directory ancestor {} is owned by an untrusted principal",
                anc.display()
            ));
        }
    }
    Ok(())
}

fn validate_or_restrict_private_dir(path: &Path) -> Result<(), String> {
    if validate_private_dir(path).is_ok() {
        return Ok(());
    }
    mcp_writ::fspriv::restrict_owner_only(path)
        .map_err(|e| format!("restrict fixture directory {}: {e}", path.display()))?;
    validate_private_dir(path)
}

#[cfg(target_os = "linux")]
fn validate_executable_mount(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;

    let text = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("fixture cache root {} contains NUL", path.display()))?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statvfs(text.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "statvfs fixture cache root {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let flags = unsafe { stat.assume_init() }.f_flag;
    if flags & libc::ST_NOEXEC != 0 {
        return Err(format!(
            "fixture cache root {} is on a noexec mount",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_executable_mount(path: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;

    let text = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("fixture cache root {} contains NUL", path.display()))?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::statfs(text.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "statfs fixture cache root {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let flags = unsafe { stat.assume_init() }.f_flags;
    if flags & (libc::MNT_NOEXEC as u32) != 0 {
        return Err(format!(
            "fixture cache root {} is on a noexec mount",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn validate_executable_mount(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn nearest_existing_ancestor(path: &Path) -> Result<PathBuf, String> {
    let mut cursor = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&cursor) {
            Ok(_) => {
                let canonical = cursor.canonicalize().map_err(|e| {
                    format!(
                        "canonicalize existing fixture cache ancestor {}: {e}",
                        cursor.display()
                    )
                })?;
                return Ok(plain_spelling(&canonical));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = cursor.parent().map(Path::to_path_buf) else {
                    return Err(format!(
                        "fixture cache path {} has no existing ancestor",
                        path.display()
                    ));
                };
                if parent == cursor {
                    return Err(format!(
                        "fixture cache path {} has no existing ancestor",
                        path.display()
                    ));
                }
                cursor = parent;
            }
            Err(e) => {
                return Err(format!(
                    "inspect fixture cache ancestor {} before create: {e}",
                    cursor.display()
                ));
            }
        }
    }
}

fn validate_precreation_ancestry(path: &Path) -> Result<(), String> {
    validate_write_restricted_ancestry(path).map_err(|e| {
        format!(
            "spelled fixture cache ancestry is unsafe before creating {}: {e}",
            path.display()
        )
    })?;
    let existing = nearest_existing_ancestor(path)?;
    validate_cache_root_locality(&existing)?;
    validate_write_restricted_ancestry(&existing).map_err(|e| {
        format!(
            "existing fixture cache ancestor {} is unsafe before creating {}: {e}",
            existing.display(),
            path.display()
        )
    })?;
    validate_executable_mount(&existing).map_err(|e| {
        format!(
            "existing fixture cache ancestor {} is not executable storage before creating {}: {e}",
            existing.display(),
            path.display()
        )
    })
}

fn create_dir_all_owner_private(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "inspect fixture cache directory {} before create: {e}",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent()
        && parent != path
    {
        create_dir_all_owner_private(parent)?;
    }
    match mcp_writ::fspriv::create_owner_private_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!(
            "create private fixture cache directory {}: {e}",
            path.display()
        )),
    }
}

fn prepare_cache_root(candidate: &Path) -> Result<PathBuf, String> {
    validate_cache_root_locality(candidate)?;
    if !candidate.is_absolute() {
        return Err(format!(
            "fixture cache root {} is not absolute",
            candidate.display()
        ));
    }
    validate_precreation_ancestry(candidate)?;
    create_dir_all_owner_private(candidate)?;
    let initial = fs::symlink_metadata(candidate)
        .map_err(|e| format!("stat fixture cache root {}: {e}", candidate.display()))?;
    if initial.file_type().is_symlink() || metadata_is_reparse(&initial) {
        return Err(format!(
            "fixture cache root {} is a link/reparse point",
            candidate.display()
        ));
    }
    let canonical = candidate.canonicalize().map_err(|e| {
        format!(
            "canonicalize fixture cache root {}: {e}",
            candidate.display()
        )
    })?;
    let root = plain_spelling(&canonical);
    validate_cache_root_locality(&root)?;
    validate_private_dir(&root)?;
    validate_write_restricted_ancestry(&root)?;
    validate_executable_mount(&root)?;
    Ok(root)
}

fn private_parent_candidates() -> Vec<PathBuf> {
    let mut candidates = vec![std::env::temp_dir()]; // nosemgrep: rust.lang.security.temp-dir.temp-dir
    for var in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(var).map(PathBuf::from)
            && !candidates.contains(&home)
        {
            candidates.push(home);
        }
    }
    let mut real = Vec::new();
    for base in candidates {
        let Ok(canonical) = base.canonicalize() else {
            continue;
        };
        let base = plain_spelling(&canonical);
        #[cfg(windows)]
        if base.to_string_lossy().starts_with(r"\\") {
            continue;
        }
        if !real.contains(&base) {
            real.push(base);
        }
    }
    real
}

fn unique_suffix(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let label: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    format!(
        "{}-{}-{nanos}-{seq}",
        if label.is_empty() { "fixture" } else { &label },
        std::process::id()
    )
}

fn create_private_child(parent: &Path, label: &str) -> Result<PathBuf, String> {
    let mut last_err = String::new();
    for _ in 0..16 {
        let dir = parent.join(format!("mcp-writ-open-path-{}", unique_suffix(label)));
        match mcp_writ::fspriv::create_owner_private_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!(
        "create unique private fixture directory under {}: {last_err}",
        parent.display()
    ))
}

fn create_write_restricted_private_dir_with_options(
    label: &str,
    require_executable_mount: bool,
) -> Result<PathBuf, String> {
    let mut errors = Vec::new();
    for base in private_parent_candidates() {
        let dir = match create_private_child(&base, label) {
            Ok(dir) => dir,
            Err(e) => {
                errors.push(format!("{}: {e}", base.display()));
                continue;
            }
        };
        let validation = validate_or_restrict_private_dir(&dir)
            .and_then(|()| validate_write_restricted_ancestry(&dir))
            .and_then(|()| {
                if require_executable_mount {
                    validate_executable_mount(&dir)
                } else {
                    Ok(())
                }
            });
        match validation {
            Ok(()) => return Ok(dir),
            Err(e) => {
                remove_owned_dir(&dir);
                errors.push(format!("{}: {e}", base.display()));
            }
        }
    }
    Err(format!(
        "no write-restricted private fixture directory ({})",
        errors.join("; ")
    ))
}

pub fn create_write_restricted_private_dir(label: &str) -> Result<PathBuf, String> {
    create_write_restricted_private_dir_with_options(label, false)
}

pub fn create_write_restricted_executable_private_dir(label: &str) -> Result<PathBuf, String> {
    create_write_restricted_private_dir_with_options(label, true)
}

fn compile_fixture(
    out: &Path,
    src: &Path,
    identity: &OpenPathFixtureIdentity,
) -> Result<(), String> {
    let compiler = identity
        .compiler
        .as_deref()
        .ok_or_else(|| "fixture identity does not carry a compiler".to_owned())?;
    let mut command = Command::new(compiler);
    command.arg(FIXTURE_FLAGS).arg("-o").arg(out).arg(src);
    #[cfg(target_os = "macos")]
    match &identity.macos_deployment_target {
        Some(target) => {
            command.env("MACOSX_DEPLOYMENT_TARGET", target);
        }
        None => {
            command.env_remove("MACOSX_DEPLOYMENT_TARGET");
        }
    }
    let output = command.output().map_err(|e| format!("spawn rustc: {e}"))?;
    if output.status.success() && out.is_file() {
        return Ok(());
    }
    Err(format!(
        "rustc exited with {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    ))
}

fn set_file_readonly(path: &Path, executable: bool) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o500 } else { 0o400 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("set readonly mode on {}: {e}", path.display()))?;
    }
    #[cfg(windows)]
    {
        let _ = executable;
        let mut perms = fs::metadata(path)
            .map_err(|e| format!("stat {} for readonly: {e}", path.display()))?
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
            .map_err(|e| format!("set readonly attribute on {}: {e}", path.display()))?;
    }
    Ok(())
}

fn set_output_files_readonly(dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read fixture output dir: {e}"))? {
        let entry = entry.map_err(|e| format!("read fixture output entry: {e}"))?;
        let path = entry.path();
        let meta = entry
            .metadata()
            .map_err(|e| format!("stat fixture output {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "fixture output {} is not a regular file",
                path.display()
            ));
        }
        let executable = path
            .file_name()
            .is_some_and(|name| name == artifact_name().as_str());
        set_file_readonly(&path, executable)?;
    }
    Ok(())
}

fn validate_output_files_readonly(dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read cached fixture dir: {e}"))? {
        let entry = entry.map_err(|e| format!("read cached fixture entry: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("stat cached output {}: {e}", path.display()))?;
        if !meta.is_file() || meta.file_type().is_symlink() || metadata_is_reparse(&meta) {
            return Err(format!(
                "cached output {} is not a plain file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode() & 0o777;
            if mode & 0o222 != 0 {
                return Err(format!(
                    "cached output {} is writable (mode {mode:o})",
                    path.display()
                ));
            }
            #[cfg(target_os = "macos")]
            if mcp_writ::fspriv::path_acl_grants_write(&path)
                .map_err(|e| format!("inspect cached output ACL {}: {e}", path.display()))?
            {
                return Err(format!(
                    "cached output {} has an ACL entry granting write or control access",
                    path.display()
                ));
            }
        }
        #[cfg(windows)]
        {
            if !meta.permissions().readonly() {
                return Err(format!("cached output {} is not readonly", path.display()));
            }
            if !mcp_writ::fspriv::path_owner_is_trusted(&path, true)
                .map_err(|e| format!("inspect cached output owner {}: {e}", path.display()))?
            {
                return Err(format!(
                    "cached output {} is owned by an untrusted principal",
                    path.display()
                ));
            }
            if mcp_writ::fspriv::file_dacl_grants_write(&path, true)
                .map_err(|e| format!("inspect cached output ACL {}: {e}", path.display()))?
            {
                return Err(format!(
                    "cached output {} grants write access to an untrusted principal",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn read_plain_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() || meta.file_type().is_symlink() || metadata_is_reparse(&meta) {
        return Err(format!("{} is not a plain file", path.display()));
    }
    fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}

fn validate_artifact_file(path: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat artifact {}: {e}", path.display()))?;
    if !meta.is_file() || meta.file_type().is_symlink() || metadata_is_reparse(&meta) {
        return Err(format!("artifact {} is not a plain file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        let uid = meta.uid();
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let euid = unsafe { libc::geteuid() };
        if uid != euid && uid != 0 {
            return Err(format!(
                "artifact {} is owned by uid {uid}, not euid {euid} or root",
                path.display()
            ));
        }
        if mode & 0o222 != 0 {
            return Err(format!(
                "artifact {} is writable (mode {mode:o})",
                path.display()
            ));
        }
        if uid == euid && mode & 0o100 == 0 {
            return Err(format!(
                "artifact {} lacks owner execute permission (mode {mode:o})",
                path.display()
            ));
        }
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("artifact {} contains NUL", path.display()))?;
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let access = unsafe {
            libc::faccessat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                libc::X_OK,
                libc::AT_EACCESS,
            )
        };
        if access != 0 {
            return Err(format!(
                "artifact {} is not executable by euid {euid} (mode {mode:o}): {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        #[cfg(target_os = "macos")]
        if mcp_writ::fspriv::path_acl_grants_write(path)
            .map_err(|e| format!("inspect artifact ACL {}: {e}", path.display()))?
        {
            return Err(format!(
                "artifact {} has an ACL entry granting write or control access",
                path.display()
            ));
        }
    }
    #[cfg(windows)]
    if !meta.permissions().readonly() {
        return Err(format!("artifact {} is not readonly", path.display()));
    }
    mcp_writ::fspriv::require_trusted_source_file(path).map_err(|e| {
        format!(
            "artifact {} fails the trusted-file check: {e}",
            path.display()
        )
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_deployment_target_manifest_value(identity: &OpenPathFixtureIdentity) -> String {
    use std::os::unix::ffi::OsStrExt;

    match &identity.macos_deployment_target {
        Some(target) => format!("hex:{}", hex(target.as_os_str().as_bytes())),
        None => "unset".to_owned(),
    }
}

#[cfg(not(target_os = "macos"))]
fn macos_deployment_target_manifest_value(_identity: &OpenPathFixtureIdentity) -> String {
    "not-applicable".to_owned()
}

fn manifest_text(identity: &OpenPathFixtureIdentity, artifact_hash: &str, len: u64) -> String {
    format!(
        "schema={SCHEMA}\nsource_sha256=sha256:{}\ntarget={}\nflags={}\nmacos_deployment_target={}\nartifact_sha256=sha256:{artifact_hash}\nartifact_len={len}\n",
        identity.source_sha256,
        identity.target,
        identity.flags,
        macos_deployment_target_manifest_value(identity)
    )
}

fn write_identity_files(dir: &Path, identity: &OpenPathFixtureIdentity) -> Result<(), String> {
    let artifact = dir.join(artifact_name());
    let file = File::open(&artifact).map_err(|e| format!("open built artifact: {e}"))?;
    let len = file
        .metadata()
        .map_err(|e| format!("stat built artifact: {e}"))?
        .len();
    let hash = sha256_reader(file)?;
    fs::write(
        dir.join("identity.txt"),
        manifest_text(identity, &hash, len),
    )
    .map_err(|e| format!("write fixture identity: {e}"))?;
    fs::write(dir.join("rustc-vv.txt"), &identity.rustc_vv)
        .map_err(|e| format!("write fixture compiler identity: {e}"))?;
    set_file_readonly(&dir.join("identity.txt"), false)?;
    set_file_readonly(&dir.join("rustc-vv.txt"), false)?;
    Ok(())
}

fn manifest_artifact_pin(
    dir: &Path,
    identity: &OpenPathFixtureIdentity,
) -> Result<(String, u64), String> {
    let text = String::from_utf8(read_plain_file(&dir.join("identity.txt"))?)
        .map_err(|_| "fixture identity is not UTF-8".to_owned())?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 7
        || lines[0] != format!("schema={SCHEMA}")
        || lines[1] != format!("source_sha256=sha256:{}", identity.source_sha256)
        || lines[2] != format!("target={}", identity.target)
        || lines[3] != format!("flags={}", identity.flags)
        || lines[4]
            != format!(
                "macos_deployment_target={}",
                macos_deployment_target_manifest_value(identity)
            )
    {
        return Err(
            "fixture identity does not match source/toolchain/flags/deployment target".to_owned(),
        );
    }
    let hash = lines[5]
        .strip_prefix("artifact_sha256=sha256:")
        .ok_or_else(|| "fixture identity lacks artifact_sha256".to_owned())?
        .to_owned();
    let len = lines[6]
        .strip_prefix("artifact_len=")
        .ok_or_else(|| "fixture identity lacks artifact_len".to_owned())?
        .parse::<u64>()
        .map_err(|_| "fixture identity artifact_len is invalid".to_owned())?;
    Ok((hash, len))
}

fn validate_completed_dir(
    dir: &Path,
    identity: &OpenPathFixtureIdentity,
) -> Result<PathBuf, String> {
    validate_private_dir(dir)?;
    validate_write_restricted_ancestry(dir)?;
    let artifact = dir.join(artifact_name());
    validate_artifact_file(&artifact)?;
    let (expected_hash, expected_len) = manifest_artifact_pin(dir, identity)?;
    let file = File::open(&artifact).map_err(|e| format!("open cached artifact: {e}"))?;
    let len = file
        .metadata()
        .map_err(|e| format!("stat cached artifact handle: {e}"))?
        .len();
    if len != expected_len {
        return Err(format!(
            "cached artifact length {len} does not match identity {expected_len}"
        ));
    }
    let hash = sha256_reader(file)?;
    if hash != expected_hash {
        return Err("cached artifact hash does not match identity".to_owned());
    }
    if read_plain_file(&dir.join("rustc-vv.txt"))? != identity.rustc_vv {
        return Err("cached compiler identity does not match rustc -vV".to_owned());
    }
    validate_output_files_readonly(dir)?;
    Ok(artifact)
}

#[derive(Debug)]
struct FixtureCleanup {
    dir: PathBuf,
}

static CLEANUP_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static REGISTER_ATEXIT: Once = Once::new();

extern "C" fn cleanup_registered_fixture_dirs() {
    let dirs = {
        let Ok(mut guard) = CLEANUP_DIRS.try_lock() else {
            return;
        };
        std::mem::take(&mut *guard)
    };
    for dir in dirs {
        remove_owned_dir(&dir);
    }
}

fn register_cleanup_dir(dir: &Path) {
    REGISTER_ATEXIT.call_once(|| {
        // The fixture path must survive test processes that cache it in a
        // process-lifetime OnceLock; this exit hook is the process-end owner.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _ = unsafe { libc::atexit(cleanup_registered_fixture_dirs) };
    });
    let mut guard = CLEANUP_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.iter().any(|registered| registered == dir) {
        guard.push(dir.to_path_buf());
    }
}

fn unregister_cleanup_dir(dir: &Path) {
    let mut guard = CLEANUP_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(index) = guard.iter().position(|registered| registered == dir) {
        guard.remove(index);
    }
}

impl Drop for FixtureCleanup {
    fn drop(&mut self) {
        unregister_cleanup_dir(&self.dir);
        remove_owned_dir(&self.dir);
    }
}

fn cleanup_owner(dir: &Path) -> Option<Arc<FixtureCleanup>> {
    register_cleanup_dir(dir);
    Some(Arc::new(FixtureCleanup {
        dir: dir.to_path_buf(),
    }))
}

#[allow(clippy::permissions_set_readonly_false)]
fn make_writable_for_removal(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || metadata_is_reparse(&meta) {
        return;
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_writable_for_removal(&entry.path());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            if meta.uid() == unsafe { libc::geteuid() } {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            }
        }
    }
    #[cfg(windows)]
    {
        let multiply_linked = meta.is_file() && number_of_links(path) != Some(1);
        if multiply_linked && meta.permissions().readonly() {
            let _ = delete_readonly_link_preserving_attributes(path);
        } else {
            let mut permissions = meta.permissions();
            permissions.set_readonly(false);
            let _ = fs::set_permissions(path, permissions);
        }
    }
}

#[cfg(windows)]
fn delete_readonly_link_preserving_attributes(path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
        FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfoEx, SetFileInformationByHandle,
    };

    let file = fs::OpenOptions::new()
        .access_mode(DELETE.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        SetFileInformationByHandle(
            HANDLE(file.as_raw_handle() as _),
            FileDispositionInfoEx,
            (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    }
    .map_err(|e| std::io::Error::other(format!("mark readonly file for deletion: {e}")))?;
    Ok(())
}

#[cfg(windows)]
fn number_of_links(path: &Path) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };

    let file = fs::File::open(path).ok()?;
    let mut info = FILE_STANDARD_INFO::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle() as _),
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .ok()?;
    Some(info.NumberOfLinks)
}

fn remove_owned_dir(dir: &Path) {
    make_writable_for_removal(dir);
    let _ = fs::remove_dir_all(dir);
}

fn populate_fixture_dir<F>(
    dir: &Path,
    identity: &OpenPathFixtureIdentity,
    build: F,
) -> Result<PathBuf, OpenPathFixtureError>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    let artifact = dir.join(artifact_name());
    let source_snapshot = dir.join(format!("{ARTIFACT_BASENAME}.rs"));
    fs::write(&source_snapshot, &identity.source_bytes).map_err(|e| {
        OpenPathFixtureError::CacheUnavailable(format!(
            "write fixture source snapshot {}: {e}",
            source_snapshot.display()
        ))
    })?;
    build(&artifact, &source_snapshot).map_err(OpenPathFixtureError::CompileFailed)?;
    if !artifact.is_file() {
        return Err(OpenPathFixtureError::CompileFailed(format!(
            "compiler completed without creating {}",
            artifact.display()
        )));
    }
    set_output_files_readonly(dir).map_err(OpenPathFixtureError::CacheUnavailable)?;
    write_identity_files(dir, identity).map_err(OpenPathFixtureError::CacheUnavailable)?;
    validate_completed_dir(dir, identity).map_err(OpenPathFixtureError::CacheUnavailable)
}

fn lock_file(root: &Path, fingerprint: &str) -> Result<File, OpenPathFixtureError> {
    let path = root.join(format!("{fingerprint}.lock"));
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| {
            OpenPathFixtureError::CacheUnavailable(format!(
                "open fixture cache lock {}: {e}",
                path.display()
            ))
        })
}

fn lock_cache_entry(lock: &File) -> Result<(), OpenPathFixtureError> {
    const TIMEOUT: Duration = Duration::from_secs(30);
    const RETRY: Duration = Duration::from_millis(25);

    let started = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= TIMEOUT {
                    return Err(OpenPathFixtureError::CacheUnavailable(format!(
                        "lock fixture cache entry: timed out after {}s",
                        TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(RETRY);
            }
            Err(TryLockError::Error(error)) => {
                return Err(OpenPathFixtureError::CacheUnavailable(format!(
                    "lock fixture cache entry: {error}"
                )));
            }
        }
    }
}

fn cache_owned_entry_dir(root: &Path, dir: &Path) -> bool {
    if dir.parent() != Some(root) {
        return false;
    }
    validate_private_dir(dir).is_ok()
}

fn move_invalid_entry_aside(root: &Path, final_dir: &Path, fingerprint: &str) -> Option<PathBuf> {
    if !cache_owned_entry_dir(root, final_dir) {
        return None;
    }
    for _ in 0..16 {
        let aside = root.join(format!("{fingerprint}-invalid-{}", unique_suffix("entry")));
        match fs::rename(final_dir, &aside) {
            Ok(()) => return Some(aside),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

fn cache_fixture_for_consumer(
    path: PathBuf,
    origin: OpenPathFixtureOrigin,
    identity: &OpenPathFixtureIdentity,
    lease_for_consumer: bool,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let fixture = OpenPathFixture {
        path,
        origin,
        fingerprint: identity.fingerprint.clone(),
        _cleanup: None,
    };
    if lease_for_consumer {
        lease_cache_fixture(&fixture, identity).map_err(OpenPathFixtureError::CacheUnavailable)
    } else {
        Ok(fixture)
    }
}

fn ensure_in_cache_root_inner<F>(
    root: &Path,
    identity: &OpenPathFixtureIdentity,
    build: F,
    lease_for_consumer: bool,
) -> Result<OpenPathFixture, OpenPathFixtureError>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    let root = prepare_cache_root(root).map_err(OpenPathFixtureError::CacheUnavailable)?;
    let final_dir = root.join(&identity.fingerprint);
    let _process_guard = CACHE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lock = lock_file(&root, &identity.fingerprint)?;
    lock_cache_entry(&lock)?;

    if let Ok(path) = validate_completed_dir(&final_dir, identity) {
        return cache_fixture_for_consumer(
            path,
            OpenPathFixtureOrigin::CacheHit,
            identity,
            lease_for_consumer,
        );
    }

    let staging = create_private_child(&root, &format!("{}-build", identity.fingerprint))
        .map_err(OpenPathFixtureError::CacheUnavailable)?;
    let staged = match populate_fixture_dir(&staging, identity, build) {
        Ok(path) => path,
        Err(e) => {
            remove_owned_dir(&staging);
            return Err(e);
        }
    };

    if fs::symlink_metadata(&final_dir).is_err() && fs::rename(&staging, &final_dir).is_ok() {
        let path = final_dir.join(artifact_name());
        return cache_fixture_for_consumer(
            path,
            OpenPathFixtureOrigin::CacheBuilt,
            identity,
            lease_for_consumer,
        );
    }
    if let Ok(path) = validate_completed_dir(&final_dir, identity) {
        remove_owned_dir(&staging);
        return cache_fixture_for_consumer(
            path,
            OpenPathFixtureOrigin::CacheHit,
            identity,
            lease_for_consumer,
        );
    }

    if let Some(aside) = move_invalid_entry_aside(&root, &final_dir, &identity.fingerprint) {
        if fs::rename(&staging, &final_dir).is_ok() {
            remove_owned_dir(&aside);
            let path = final_dir.join(artifact_name());
            return cache_fixture_for_consumer(
                path,
                OpenPathFixtureOrigin::CacheBuilt,
                identity,
                lease_for_consumer,
            );
        }
        let _ = fs::rename(&aside, &final_dir);
    }

    Ok(OpenPathFixture {
        path: staged,
        origin: OpenPathFixtureOrigin::PrivateFallback,
        fingerprint: identity.fingerprint.clone(),
        _cleanup: cleanup_owner(&staging),
    })
}

fn ensure_in_cache_root_with<F>(
    root: &Path,
    identity: &OpenPathFixtureIdentity,
    build: F,
) -> Result<OpenPathFixture, OpenPathFixtureError>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    ensure_in_cache_root_inner(root, identity, build, false)
}

pub fn ensure_open_path_fixture_at_root_with_test_build<F>(
    root: &Path,
    identity: &OpenPathFixtureIdentity,
    build: F,
) -> Result<OpenPathFixture, OpenPathFixtureError>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    ensure_in_cache_root_with(root, identity, build)
}

pub fn ensure_open_path_fixture_at_root_with_test_artifact(
    root: &Path,
    identity: &OpenPathFixtureIdentity,
    artifact_bytes: &[u8],
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    ensure_open_path_fixture_at_root_with_test_build(root, identity, |out, _src| {
        fs::write(out, artifact_bytes).map_err(|e| format!("write test artifact: {e}"))
    })
}

fn push_unique(paths: &mut Vec<PathBuf>, path: PathBuf) {
    if path.is_absolute() && !paths.contains(&path) {
        paths.push(path);
    }
}

fn default_cache_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            push_unique(&mut roots, local.join("mcp-writ").join("open-path-fixture"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            push_unique(
                &mut roots,
                profile
                    .join("AppData")
                    .join("Local")
                    .join("mcp-writ")
                    .join("open-path-fixture"),
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            push_unique(
                &mut roots,
                home.join("Library")
                    .join("Caches")
                    .join("mcp-writ")
                    .join("open-path-fixture"),
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from) {
            push_unique(&mut roots, xdg.join("mcp-writ").join("open-path-fixture"));
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            push_unique(
                &mut roots,
                home.join(".cache")
                    .join("mcp-writ")
                    .join("open-path-fixture"),
            );
        }
    }
    roots
}

fn build_private_fallback(
    identity: &OpenPathFixtureIdentity,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let dir = create_write_restricted_executable_private_dir("fallback")
        .map_err(OpenPathFixtureError::Prerequisite)?;
    match populate_fixture_dir(&dir, identity, |out, src| {
        compile_fixture(out, src, identity)
    }) {
        Ok(path) => Ok(OpenPathFixture {
            path,
            origin: OpenPathFixtureOrigin::PrivateFallback,
            fingerprint: identity.fingerprint.clone(),
            _cleanup: cleanup_owner(&dir),
        }),
        Err(e) => {
            remove_owned_dir(&dir);
            Err(e)
        }
    }
}

#[derive(Default)]
struct CacheRootAttempts {
    root_notes: Vec<String>,
    compile_diagnostics: Vec<String>,
    availability_diagnostics: Vec<String>,
}

fn ensure_cache_roots_with_identity(
    identity: &OpenPathFixtureIdentity,
    lease_for_consumer: bool,
) -> Result<OpenPathFixture, CacheRootAttempts> {
    let mut roots = Vec::new();
    let mut attempts = CacheRootAttempts::default();
    if let Some(custom) = std::env::var_os(OPEN_PATH_FIXTURE_CACHE_ENV).map(PathBuf::from) {
        if custom.is_absolute() {
            push_unique(&mut roots, custom);
        } else {
            let note = format!(
                "{OPEN_PATH_FIXTURE_CACHE_ENV}={} is not absolute",
                custom.display()
            );
            attempts.root_notes.push(note.clone());
            attempts.availability_diagnostics.push(note);
        }
    }
    for root in default_cache_roots() {
        push_unique(&mut roots, root);
    }
    for root in roots {
        match ensure_in_cache_root_inner(
            &root,
            identity,
            |out, src| compile_fixture(out, src, identity),
            lease_for_consumer,
        ) {
            Ok(fixture) => return Ok(fixture),
            Err(e @ OpenPathFixtureError::CompileFailed(_)) => {
                attempts
                    .compile_diagnostics
                    .push(format!("{}: {e}", root.display()));
                attempts.root_notes.push(format!("{}: {e}", root.display()));
            }
            Err(e) => {
                let note = format!("{}: {e}", root.display());
                attempts.root_notes.push(note.clone());
                attempts.availability_diagnostics.push(note);
            }
        }
    }
    Err(attempts)
}

fn finish_with_private_fallback(
    identity: &OpenPathFixtureIdentity,
    attempts: CacheRootAttempts,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let fallback = match build_private_fallback(identity) {
        Err(e)
            if !attempts.compile_diagnostics.is_empty()
                || !attempts.availability_diagnostics.is_empty() =>
        {
            let mut text = match &e {
                OpenPathFixtureError::Prerequisite(msg)
                | OpenPathFixtureError::CompileFailed(msg)
                | OpenPathFixtureError::CacheUnavailable(msg) => msg.clone(),
            };
            if !attempts.compile_diagnostics.is_empty() {
                text.push_str(&format!(
                    "\nprevious cache-root compiler diagnostics:\n{}",
                    attempts.compile_diagnostics.join("\n")
                ));
            }
            if !attempts.availability_diagnostics.is_empty() {
                text.push_str(&format!(
                    "\nprevious cache-root availability diagnostics:\n{}",
                    attempts.availability_diagnostics.join("\n")
                ));
            }
            if !attempts.compile_diagnostics.is_empty() {
                Err(OpenPathFixtureError::CompileFailed(text))
            } else {
                Err(match e {
                    OpenPathFixtureError::Prerequisite(_) => {
                        OpenPathFixtureError::Prerequisite(text)
                    }
                    OpenPathFixtureError::CompileFailed(_) => {
                        OpenPathFixtureError::CompileFailed(text)
                    }
                    OpenPathFixtureError::CacheUnavailable(_) => {
                        OpenPathFixtureError::CacheUnavailable(text)
                    }
                })
            }
        }
        other => other,
    };
    if fallback.is_ok() && !attempts.root_notes.is_empty() {
        eprintln!(
            "open-path fixture cache unavailable; using a private fixture: {}",
            attempts.root_notes.join("; ")
        );
    }
    fallback
}

struct PrivateFixtureState {
    current: Option<OpenPathFixture>,
    retired: Vec<Arc<FixtureCleanup>>,
}

static PRIVATE_FIXTURE: Mutex<PrivateFixtureState> = Mutex::new(PrivateFixtureState {
    current: None,
    retired: Vec::new(),
});

fn validate_fixture_artifact_path(
    path: &Path,
    identity: &OpenPathFixtureIdentity,
) -> Result<(), String> {
    let Some(dir) = path.parent() else {
        return Err(format!("fixture artifact {} has no parent", path.display()));
    };
    validate_executable_mount(dir)?;
    let validated = validate_completed_dir(dir, identity)?;
    if validated != path {
        return Err(format!(
            "fixture artifact {} does not match validated path {}",
            path.display(),
            validated.display()
        ));
    }
    Ok(())
}

fn validate_private_fixture(
    fixture: &OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
) -> Result<(), String> {
    if fixture.origin != OpenPathFixtureOrigin::PrivateFallback {
        return Err(format!(
            "fixture origin {:?} is not a private fallback",
            fixture.origin
        ));
    }
    validate_fixture_artifact_path(&fixture.path, identity)
}

fn private_fixture_is_usable(
    fixture: &OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
) -> bool {
    validate_private_fixture(fixture, identity).is_ok()
}

#[derive(Clone)]
struct CacheLease {
    path: PathBuf,
    fingerprint: String,
    cleanup: Arc<FixtureCleanup>,
}

struct CacheLeaseState {
    current: Option<CacheLease>,
    retired: Vec<Arc<FixtureCleanup>>,
}

static CACHE_LEASE: Mutex<CacheLeaseState> = Mutex::new(CacheLeaseState {
    current: None,
    retired: Vec::new(),
});

fn copy_required_cache_file(
    source_dir: &Path,
    dest_dir: &Path,
    canonical_root: &Path,
    name: &str,
) -> Result<(), String> {
    let source = source_dir.join(name);
    let dest = dest_dir.join(name);
    match mcp_writ::fspriv::safe_copy_file(&source, &dest, canonical_root) {
        Ok(mcp_writ::fspriv::SafeCopyOutcome::Copied(_)) => Ok(()),
        Ok(mcp_writ::fspriv::SafeCopyOutcome::Skipped) => Err(format!(
            "cache entry file {} is not a regular file",
            source.display()
        )),
        Err(e) => Err(format!(
            "copy validated cache file {} for the consumer lease: {e}",
            source.display()
        )),
    }
}

fn copy_cache_entry_for_lease(source_dir: &Path, dest_dir: &Path) -> Result<(), String> {
    let canonical_root = mcp_writ::fspriv::canonical_root(source_dir).map_err(|e| {
        format!(
            "resolve validated cache entry {} for the consumer lease: {e}",
            source_dir.display()
        )
    })?;
    for name in [
        artifact_name(),
        "identity.txt".to_owned(),
        "rustc-vv.txt".to_owned(),
    ] {
        copy_required_cache_file(source_dir, dest_dir, &canonical_root, &name)?;
    }
    Ok(())
}

fn cache_lease_fixture(
    cache_fixture: &OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
    lease: &CacheLease,
) -> OpenPathFixture {
    OpenPathFixture {
        path: lease.path.clone(),
        origin: cache_fixture.origin,
        fingerprint: identity.fingerprint.clone(),
        _cleanup: Some(lease.cleanup.clone()),
    }
}

fn lease_cache_fixture(
    cache_fixture: &OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
) -> Result<OpenPathFixture, String> {
    let source_dir = cache_fixture.path.parent().ok_or_else(|| {
        format!(
            "cache artifact {} has no parent",
            cache_fixture.path.display()
        )
    })?;
    let mut state = CACHE_LEASE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(lease) = state.current.as_ref()
        && lease.fingerprint == identity.fingerprint
        && validate_fixture_artifact_path(&lease.path, identity).is_ok()
    {
        return Ok(cache_lease_fixture(cache_fixture, identity, lease));
    }
    if let Some(retired) = state.current.take() {
        // A previously returned lease path can still be in use by this process.
        // Keep its cleanup owner alive even though new lookups must not reuse
        // the invalid generation.
        state.retired.push(retired.cleanup);
    }

    let dir = create_write_restricted_executable_private_dir("cache-lease")?;
    let lease_path = dir.join(artifact_name());
    let prepare = copy_cache_entry_for_lease(source_dir, &dir)
        .and_then(|()| validate_fixture_artifact_path(&lease_path, identity));
    if let Err(e) = prepare {
        remove_owned_dir(&dir);
        return Err(format!("prepare validated cache consumer lease: {e}"));
    }
    let cleanup =
        cleanup_owner(&dir).ok_or_else(|| "register cache consumer lease cleanup".to_owned())?;
    let lease = CacheLease {
        path: lease_path,
        fingerprint: identity.fingerprint.clone(),
        cleanup,
    };
    state.current = Some(lease.clone());
    Ok(cache_lease_fixture(cache_fixture, identity, &lease))
}

fn private_fixture_from_guard(
    state: &mut PrivateFixtureState,
    identity: &OpenPathFixtureIdentity,
) -> Option<OpenPathFixture> {
    let usable = state
        .current
        .as_ref()
        .is_some_and(|fixture| private_fixture_is_usable(fixture, identity));
    if usable {
        return state.current.as_ref().cloned();
    }
    if let Some(retired) = state.current.take()
        && let Some(cleanup) = retired._cleanup
    {
        state.retired.push(cleanup);
    }
    None
}

fn validated_private_fixture(identity: &OpenPathFixtureIdentity) -> Option<OpenPathFixture> {
    let mut guard = PRIVATE_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    private_fixture_from_guard(&mut guard, identity)
}

fn invalid_private_fixture(reason: String) -> OpenPathFixtureError {
    OpenPathFixtureError::CacheUnavailable(format!(
        "private fixture failed final validation: {reason}"
    ))
}

fn retain_private_fixture(
    fixture: OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let mut guard = PRIVATE_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = private_fixture_from_guard(&mut guard, identity) {
        return Ok(existing);
    }
    if let Err(reason) = validate_private_fixture(&fixture, identity) {
        return Err(invalid_private_fixture(reason));
    }
    guard.current = Some(fixture.clone());
    Ok(fixture)
}

fn private_fallback_fixture(
    identity: &OpenPathFixtureIdentity,
    attempts: CacheRootAttempts,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let mut guard = PRIVATE_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = private_fixture_from_guard(&mut guard, identity) {
        return Ok(existing);
    }
    let fixture = finish_with_private_fallback(identity, attempts)?;
    if fixture.origin != OpenPathFixtureOrigin::PrivateFallback {
        return Ok(fixture);
    }
    if let Err(reason) = validate_private_fixture(&fixture, identity) {
        return Err(invalid_private_fixture(reason));
    }
    guard.current = Some(fixture.clone());
    Ok(fixture)
}

pub fn compiled_open_path_fixture_detailed() -> Result<OpenPathFixture, OpenPathFixtureError> {
    static IDENTITY: OnceLock<Result<OpenPathFixtureIdentity, OpenPathFixtureError>> =
        OnceLock::new();
    let identity = IDENTITY
        .get_or_init(|| {
            let source = fixture_source();
            current_identity(&source)
        })
        .clone()?;
    if let Some(fixture) = validated_private_fixture(&identity) {
        return Ok(fixture);
    }
    match ensure_cache_roots_with_identity(&identity, true) {
        Ok(fixture) if fixture.origin == OpenPathFixtureOrigin::PrivateFallback => {
            retain_private_fixture(fixture, &identity)
        }
        Ok(fixture) => Ok(fixture),
        Err(attempts) => private_fallback_fixture(&identity, attempts),
    }
}
