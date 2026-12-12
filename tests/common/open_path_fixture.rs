//! Shared, content-addressed build cache for the `open_path_server`
//! rustc fixture. The cache is test infrastructure only: validation is
//! fail-closed, publication is atomic, and damaged entries are never
//! executed.
#![allow(dead_code)]

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

pub const OPEN_PATH_FIXTURE_CACHE_ENV: &str = "MCP_WRIT_OPEN_PATH_FIXTURE_CACHE";

const SCHEMA: &str = "mcp-writ-open-path-fixture-v1";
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

fn fingerprint_for(source_sha256: &str, rustc_vv: &[u8], target: &str, flags: &str) -> String {
    let mut hasher = Sha256::new();
    len_prefixed(&mut hasher, SCHEMA.as_bytes());
    len_prefixed(&mut hasher, source_sha256.as_bytes());
    len_prefixed(&mut hasher, rustc_vv);
    len_prefixed(&mut hasher, target.as_bytes());
    len_prefixed(&mut hasher, flags.as_bytes());
    hex(&hasher.finalize())
}

fn identity_from_parts(
    source_bytes: &[u8],
    rustc_vv: Vec<u8>,
    target: String,
    flags: &str,
) -> OpenPathFixtureIdentity {
    let source_sha256 = sha256_bytes(source_bytes);
    let fingerprint = fingerprint_for(&source_sha256, &rustc_vv, &target, flags);
    OpenPathFixtureIdentity {
        source_sha256,
        source_bytes: source_bytes.to_vec(),
        rustc_vv,
        target,
        flags: flags.to_owned(),
        fingerprint,
    }
}

pub fn open_path_fixture_identity_for_test(
    source_material: &[u8],
    rustc_vv: &[u8],
    target: &str,
    flags: &str,
) -> OpenPathFixtureIdentity {
    identity_from_parts(source_material, rustc_vv.to_vec(), target.to_owned(), flags)
}

fn rustc_verbose_version() -> Result<Vec<u8>, OpenPathFixtureError> {
    let output = Command::new("rustc")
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
    let rustc_vv = rustc_verbose_version()?;
    let target = rustc_target(&rustc_vv)?;
    Ok(identity_from_parts(
        &source_bytes,
        rustc_vv,
        target,
        FIXTURE_FLAGS,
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
    }
    #[cfg(windows)]
    if mcp_writ::fspriv::dir_shared_writable(path)
        .map_err(|e| format!("inspect fixture directory ACL {}: {e}", path.display()))?
    {
        return Err(format!(
            "fixture directory {} grants a non-owner write principal",
            path.display()
        ));
    }
    Ok(())
}

fn validate_write_restricted_ancestry(path: &Path) -> Result<(), String> {
    mcp_writ::fspriv::require_parent_write_restricted(&path.join("probe")).map_err(|e| {
        format!(
            "fixture directory {} does not have write-restricted ancestry: {e}",
            path.display()
        )
    })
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

#[cfg(not(target_os = "linux"))]
fn validate_executable_mount(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn prepare_cache_root(candidate: &Path) -> Result<PathBuf, String> {
    if !candidate.is_absolute() {
        return Err(format!(
            "fixture cache root {} is not absolute",
            candidate.display()
        ));
    }
    fs::create_dir_all(candidate)
        .map_err(|e| format!("create fixture cache root {}: {e}", candidate.display()))?;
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
        match fs::create_dir(&dir) {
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

fn compile_fixture(out: &Path, src: &Path) -> Result<(), String> {
    let output = Command::new("rustc")
        .arg(FIXTURE_FLAGS)
        .arg("-o")
        .arg(out)
        .arg(src)
        .output()
        .map_err(|e| format!("spawn rustc: {e}"))?;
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
        }
        #[cfg(windows)]
        if !meta.permissions().readonly() {
            return Err(format!("cached output {} is not readonly", path.display()));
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
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        let uid = meta.uid();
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
        if mode & 0o111 == 0 {
            return Err(format!(
                "artifact {} is not executable (mode {mode:o})",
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

fn manifest_text(identity: &OpenPathFixtureIdentity, artifact_hash: &str, len: u64) -> String {
    format!(
        "schema={SCHEMA}\nsource_sha256=sha256:{}\ntarget={}\nflags={}\nartifact_sha256=sha256:{artifact_hash}\nartifact_len={len}\n",
        identity.source_sha256, identity.target, identity.flags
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
    if lines.len() != 6
        || lines[0] != format!("schema={SCHEMA}")
        || lines[1] != format!("source_sha256=sha256:{}", identity.source_sha256)
        || lines[2] != format!("target={}", identity.target)
        || lines[3] != format!("flags={}", identity.flags)
    {
        return Err("fixture identity does not match source/toolchain/flags".to_owned());
    }
    let hash = lines[4]
        .strip_prefix("artifact_sha256=sha256:")
        .ok_or_else(|| "fixture identity lacks artifact_sha256".to_owned())?
        .to_owned();
    let len = lines[5]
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
    if meta.file_type().is_symlink() {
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
        let mut permissions = meta.permissions();
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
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

fn ensure_in_cache_root_with<F>(
    root: &Path,
    identity: &OpenPathFixtureIdentity,
    build: F,
) -> Result<OpenPathFixture, OpenPathFixtureError>
where
    F: FnOnce(&Path, &Path) -> Result<(), String>,
{
    let root = prepare_cache_root(root).map_err(OpenPathFixtureError::CacheUnavailable)?;
    let final_dir = root.join(&identity.fingerprint);
    let _process_guard = CACHE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lock = lock_file(&root, &identity.fingerprint)?;
    lock.lock().map_err(|e| {
        OpenPathFixtureError::CacheUnavailable(format!("lock fixture cache entry: {e}"))
    })?;

    if let Ok(path) = validate_completed_dir(&final_dir, identity) {
        return Ok(OpenPathFixture {
            path,
            origin: OpenPathFixtureOrigin::CacheHit,
            fingerprint: identity.fingerprint.clone(),
            _cleanup: None,
        });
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
        return Ok(OpenPathFixture {
            path,
            origin: OpenPathFixtureOrigin::CacheBuilt,
            fingerprint: identity.fingerprint.clone(),
            _cleanup: None,
        });
    }
    if let Ok(path) = validate_completed_dir(&final_dir, identity) {
        remove_owned_dir(&staging);
        return Ok(OpenPathFixture {
            path,
            origin: OpenPathFixtureOrigin::CacheHit,
            fingerprint: identity.fingerprint.clone(),
            _cleanup: None,
        });
    }

    if let Some(aside) = move_invalid_entry_aside(&root, &final_dir, &identity.fingerprint) {
        if fs::rename(&staging, &final_dir).is_ok() {
            remove_owned_dir(&aside);
            let path = final_dir.join(artifact_name());
            return Ok(OpenPathFixture {
                path,
                origin: OpenPathFixtureOrigin::CacheBuilt,
                fingerprint: identity.fingerprint.clone(),
                _cleanup: None,
            });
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
    match populate_fixture_dir(&dir, identity, compile_fixture) {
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
}

fn ensure_cache_roots_with_identity(
    identity: &OpenPathFixtureIdentity,
) -> Result<OpenPathFixture, CacheRootAttempts> {
    let mut roots = Vec::new();
    let mut attempts = CacheRootAttempts::default();
    if let Some(custom) = std::env::var_os(OPEN_PATH_FIXTURE_CACHE_ENV).map(PathBuf::from) {
        if custom.is_absolute() {
            push_unique(&mut roots, custom);
        } else {
            attempts.root_notes.push(format!(
                "{OPEN_PATH_FIXTURE_CACHE_ENV}={} is not absolute",
                custom.display()
            ));
        }
    }
    for root in default_cache_roots() {
        push_unique(&mut roots, root);
    }
    for root in roots {
        match ensure_in_cache_root_with(&root, identity, compile_fixture) {
            Ok(fixture) => return Ok(fixture),
            Err(e @ OpenPathFixtureError::CompileFailed(_)) => {
                attempts
                    .compile_diagnostics
                    .push(format!("{}: {e}", root.display()));
                attempts.root_notes.push(format!("{}: {e}", root.display()));
            }
            Err(e) => attempts.root_notes.push(format!("{}: {e}", root.display())),
        }
    }
    Err(attempts)
}

fn finish_with_private_fallback(
    identity: &OpenPathFixtureIdentity,
    attempts: CacheRootAttempts,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    let fallback = match build_private_fallback(identity) {
        Err(e) if !attempts.compile_diagnostics.is_empty() => {
            let fallback_diagnostic = match &e {
                OpenPathFixtureError::CompileFailed(msg) => msg.clone(),
                other => other.to_string(),
            };
            Err(OpenPathFixtureError::CompileFailed(format!(
                "{fallback_diagnostic}\nprevious cache-root compiler diagnostics:\n{}",
                attempts.compile_diagnostics.join("\n")
            )))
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

fn ensure_open_path_fixture_with_identity(
    identity: &OpenPathFixtureIdentity,
) -> Result<OpenPathFixture, OpenPathFixtureError> {
    match ensure_cache_roots_with_identity(identity) {
        Ok(fixture) => Ok(fixture),
        Err(attempts) => finish_with_private_fallback(identity, attempts),
    }
}

pub fn ensure_open_path_fixture() -> Result<OpenPathFixture, OpenPathFixtureError> {
    let source = fixture_source();
    let identity = current_identity(&source)?;
    ensure_open_path_fixture_with_identity(&identity)
}

static PRIVATE_FIXTURE: Mutex<Option<OpenPathFixture>> = Mutex::new(None);

fn private_fixture_is_usable(
    fixture: &OpenPathFixture,
    identity: &OpenPathFixtureIdentity,
) -> bool {
    if fixture.origin != OpenPathFixtureOrigin::PrivateFallback {
        return false;
    }
    let Some(dir) = fixture.path.parent() else {
        return false;
    };
    validate_executable_mount(dir).is_ok()
        && validate_completed_dir(dir, identity).is_ok_and(|path| path == fixture.path)
}

fn validated_private_fixture(identity: &OpenPathFixtureIdentity) -> Option<OpenPathFixture> {
    let mut guard = PRIVATE_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let fixture = guard.as_ref()?;
    if private_fixture_is_usable(fixture, identity) {
        Some(fixture.clone())
    } else {
        *guard = None;
        None
    }
}

fn retain_private_fixture(fixture: &OpenPathFixture) {
    let mut guard = PRIVATE_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(fixture.clone());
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
    let fixture = match ensure_cache_roots_with_identity(&identity) {
        Ok(fixture) => fixture,
        Err(attempts) => {
            if let Some(fixture) = validated_private_fixture(&identity) {
                return Ok(fixture);
            }
            finish_with_private_fallback(&identity, attempts)?
        }
    };
    if fixture.origin == OpenPathFixtureOrigin::PrivateFallback {
        if let Some(fixture) = validated_private_fixture(&identity) {
            return Ok(fixture);
        }
        retain_private_fixture(&fixture);
    }
    Ok(fixture)
}
