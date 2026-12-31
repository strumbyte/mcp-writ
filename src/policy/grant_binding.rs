//! One native launch's interpretation of the effective filesystem policy.
//! The digest authenticates the snapshot; backends consume these same
//! handles/paths. The cwd shown to the reviewer is the root of relative
//! grants. An absolute grant explicitly names an independent authority.
use std::collections::BTreeMap;
#[cfg(any(unix, test))]
use std::fs;
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::fspriv::real_path_of;
use crate::fspriv::{FileIdentity, file_identity};
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn real_path_of(_: &File) -> io::Result<PathBuf> {
    Err(io::Error::other("cannot verify grant handles on this OS"))
}
use sha2::{Digest, Sha256};

mod generation;
#[cfg(test)]
mod tests;
#[cfg(windows)]
pub(crate) mod windows;

#[derive(Debug, PartialEq, Eq)]
pub struct GrantBindings {
    pub(crate) cwd: BoundGrant,
    /// Whether a wildcard can stand for a part of a name (version 4).
    partial_names: bool,
    pub(crate) entries: BTreeMap<String, BoundGrant>,
    /// What only other processes of the server may use, as the policy spells
    /// it and links resolved. No grant of the policy these belong to.
    pub(crate) elsewhere: BTreeMap<String, String>,
    pub(crate) scans: super::isolation::carve::ScanCache,
}

#[derive(Clone, Debug)]
pub(crate) struct BoundGrant {
    /// Canonical literal prefix, including any not-yet-created tail.
    pub(crate) resolved: PathBuf,
    pub(crate) suffix: Option<String>,
    pub(crate) identity: Option<FileIdentity>,
    /// Pin the nearest existing ancestor for a missing target. Never
    /// install the ancestor as a substitute for the missing grant!
    pub(crate) pin: Arc<File>,
    pub(crate) anchor: PathBuf,
    anchor_id: FileIdentity,
    relative: bool,
    #[cfg(windows)]
    direct: bool,
}

impl PartialEq for BoundGrant {
    fn eq(&self, other: &Self) -> bool {
        self.resolved == other.resolved
            && self.suffix == other.suffix
            && self.identity == other.identity
            && self.anchor == other.anchor
            && self.anchor_id == other.anchor_id
            && self.relative == other.relative
    }
}
impl Eq for BoundGrant {}

/// Defaults plus every enabled tool, including the legacy mode-less list.
/// The KDL hash covers the modes, server, tool assignments and deny rules.
fn spellings(policy: &super::Policy) -> impl Iterator<Item = &String> {
    let fs = &policy.fs;
    fs.read_only
        .iter()
        .chain(&fs.read_write)
        .chain(&fs.executable)
        .chain(&fs.denied_paths)
        .chain(policy.server_runtime_fs().flat_map(|fs| {
            fs.read_only
                .iter()
                .chain(&fs.read_write)
                .chain(&fs.executable)
                .chain(&fs.denied_paths)
        }))
        .chain(
            policy
                .tools
                .iter()
                .filter(|t| t.allowed)
                .filter_map(|t| t.fs.as_ref())
                .flat_map(|fs| {
                    fs.allowed_paths
                        .iter()
                        .chain(&fs.read_only_paths)
                        .chain(&fs.read_write_paths)
                        .chain(&fs.denied_paths)
                        .chain(fs.scoped.iter().map(|s| &s.path))
                }),
        )
}

impl GrantBindings {
    pub(crate) fn capture(policy: &super::Policy) -> Result<Option<Arc<Self>>, String> {
        let mut paths = spellings(policy).peekable();
        if paths.peek().is_none() {
            return Ok(None);
        }
        let cwd = current_root()?;
        let partial_names = policy.uses_isolation();
        let mut entries = BTreeMap::new();
        for spelling in paths {
            if !entries.contains_key(spelling) {
                let grant = bind(spelling, &cwd.resolved, partial_names)?;
                entries.insert(spelling.clone(), grant);
            }
        }
        let result = Self {
            cwd,
            partial_names,
            entries,
            elsewhere: BTreeMap::new(),
            scans: Default::default(),
        };
        result.check_overlaps(policy)?;
        Ok(Some(Arc::new(result)))
    }

    /// The part of the snapshot that `policy` names, for one of the processes
    /// of the policy it was taken of. A name that is not in it stays unbound.
    /// `others` are the policies of the processes beside it.
    pub(crate) fn only_for<'a>(
        &self,
        policy: &super::Policy,
        others: impl Iterator<Item = &'a super::Policy>,
    ) -> Option<Arc<Self>> {
        let entries: BTreeMap<_, _> = spellings(policy)
            .filter_map(|spelling| Some((spelling.clone(), self.get(spelling)?.clone())))
            .collect();
        let own: Vec<_> = policy.fs.allows().collect();
        let elsewhere: BTreeMap<_, _> = others
            .flat_map(|other| other.fs.allows())
            .filter(|spelling| !own.contains(spelling))
            .filter_map(|spelling| Some((spelling.clone(), self.get(spelling)?.resolved_pattern())))
            .collect();
        if entries.is_empty() && elsewhere.is_empty() {
            return None;
        }
        Some(Arc::new(Self {
            cwd: self.cwd.clone(),
            partial_names: self.partial_names,
            entries,
            elsewhere,
            scans: Default::default(),
        }))
    }

    pub(crate) fn get(&self, spelling: &str) -> Option<&BoundGrant> {
        self.entries.get(spelling)
    }

    /// Recheck the names before any rules or ACLs are installed. Never
    /// substitute the newly opened handles for the approved ones.
    pub(crate) fn verify(&self) -> Result<(), String> {
        self.verify_cwd()?;
        for (spelling, expected) in &self.entries {
            if bind(spelling, &self.cwd.resolved, self.partial_names)? != *expected {
                return Err(format!(
                    "filesystem grant '{spelling}' changed after approval"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn verify_cwd(&self) -> Result<(), String> {
        // Confirm that the original cwd handle still names the root.
        if real_path_of(&self.cwd.pin).map_err(|e| e.to_string())? != self.cwd.resolved {
            return Err("working directory moved after filesystem approval".into());
        }
        if current_root()? != self.cwd {
            return Err("working directory changed after filesystem approval".into());
        }
        Ok(())
    }

    pub(crate) fn approved_pattern(&self, spelling: &str) -> Result<String, String> {
        let grant = self
            .get(spelling)
            .ok_or_else(|| format!("unbound policy path '{spelling}'"))?;
        // Do not let a new object at the same name inherit an approved
        // root. A missing tail can be created under its pinned ancestor.
        let now = bind(spelling, &self.cwd.resolved, self.partial_names)?;
        if now.resolved != grant.resolved
            || (grant.identity.is_some() && *grant != now)
            || (grant.identity.is_none() && !grant.anchor_unchanged()?)
        {
            return Err(format!(
                "filesystem grant '{spelling}' changed after approval"
            ));
        }
        Ok(grant.resolved_pattern())
    }

    /// An operator-controlled store authenticates absolute names. It has
    /// no assertion about the caller's cwd or a mutable redirect.
    pub(crate) fn require_static(&self, guest_root: Option<&Path>) -> Result<(), String> {
        for (spelling, grant) in &self.entries {
            let rooted;
            let name = if grant.relative
                && guest_root.is_some_and(|root| same_guest_root(root, &self.cwd.resolved))
            {
                rooted = self.cwd.resolved.join(spelling);
                rooted.to_str().ok_or("invalid guest grant encoding")?
            } else {
                spelling
            };
            if !Path::new(name).is_absolute() || !grant.static_path(name, self.partial_names)? {
                return Err(format!(
                    "filesystem grant '{spelling}' depends on the working directory or a mutable link; review 'policy resolve --format json' and set {} for this launch",
                    super::authority::POLICY_APPROVAL_SHA256_ENV
                ));
            }
        }
        Ok(())
    }

    /// The reviewer exits before launch. Only the in-process and sealed
    /// init handoffs can rely on the original pins remaining open.
    pub(crate) fn approval_digest(&self, document: &str) -> Result<String, String> {
        self.approval_digest_with(document, generation::read)
    }

    /// Whether the approval authenticates the working directory's object
    /// identity. Only a relative grant spelling resolves against the cwd —
    /// `cwd.join("/absolute")` is the absolute path itself at every rebind,
    /// in `bind`, in `approved_pattern`, and in the sandbox backends —
    /// so for an absolute-only policy the cwd object is state no
    /// enforcement decision depends on. Binding it there would force
    /// review and launch into the same directory (and the same cwd
    /// generation) without authenticating anything the launch actually
    /// reads. With at least one relative spelling the cwd object is the
    /// root those spellings resolve against, and the approval must pin
    /// exactly which object that root was.
    pub(crate) fn binds_cwd(&self) -> bool {
        self.entries.values().any(|grant| grant.relative)
    }

    fn approval_digest_with(
        &self,
        document: &str,
        generation: impl Fn(&File) -> io::Result<[u8; 32]>,
    ) -> Result<String, String> {
        let mut h = Sha256::new();
        h.update(b"mcp-writ/native-filesystem-approval/v2");
        h.update(self.digest(document));
        let cwd = self.binds_cwd().then_some(&self.cwd);
        for grant in cwd.into_iter().chain(self.entries.values()) {
            // Use the existing handle, including the ancestor of a missing
            // target. Reopening here would mix identities across a rename.
            h.update(generation(&grant.pin).map_err(|e| {
                format!(
                    "cannot establish an object generation for '{}': {e}",
                    grant.anchor.display()
                )
            })?);
        }
        Ok(super::kdl_canon::format_sha256_digest(h.finalize()))
    }

    pub(crate) fn digest(&self, document: &str) -> String {
        // Length-prefix arbitrary strings (including newlines). Paths
        // must round-trip as UTF-8, as required by the KDL/Auditor API.
        fn field(h: &mut Sha256, s: &str) {
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        fn object(h: &mut Sha256, g: &BoundGrant) {
            field(h, g.resolved.to_str().expect("checked at capture"));
            field(h, g.anchor.to_str().expect("checked at capture"));
            h.update(g.anchor_id.device.to_le_bytes());
            h.update(g.anchor_id.index.to_le_bytes());
            h.update([u8::from(g.identity.is_some()), u8::from(g.relative)]);
            field(h, g.suffix.as_deref().unwrap_or(""));
        }
        let mut h = Sha256::new();
        field(&mut h, "mcp-writ/native-filesystem-approval/v1");
        field(&mut h, std::env::consts::OS);
        field(&mut h, document);
        if self.binds_cwd() {
            object(&mut h, &self.cwd);
        }
        for (spelling, grant) in &self.entries {
            field(&mut h, spelling);
            object(&mut h, grant);
        }
        super::kdl_canon::format_sha256_digest(h.finalize())
    }

    fn check_overlaps(&self, policy: &super::Policy) -> Result<(), String> {
        // The target-aware validator has already checked the spellings.
        // A link can additionally make a code root and data root coincide.
        let writes = policy.fs.read_write.iter().chain(
            policy
                .tools
                .iter()
                .filter(|t| t.allowed)
                .filter_map(|t| t.fs.as_ref())
                .flat_map(|fs| &fs.read_write_paths),
        );
        for exec in &policy.fs.executable {
            let code = &self.entries[exec];
            for write in writes.clone() {
                let data = &self.entries[write];
                if code.overlaps(data) {
                    return Err(format!(
                        "executable grant '{exec}' overlaps writable path '{write}' after resolution"
                    ));
                }
            }
        }
        Ok(())
    }
}

impl BoundGrant {
    fn overlaps(&self, other: &Self) -> bool {
        // The common prefix of e.g. "users/*/bin" and "users/*/data"
        // is not itself granted. Keep the validator's pattern semantics.
        let interior_glob = |grant: &Self| {
            grant
                .suffix
                .as_deref()
                .is_some_and(|suffix| suffix.split('/').any(|part| !matches!(part, "*" | "**")))
        };
        // The Windows resolver already expanded the existing components
        // (including short names). Never enumerate them again by name.
        if cfg!(windows) || interior_glob(self) || interior_glob(other) {
            let left = self.resolved_pattern();
            let right = other.resolved_pattern();
            return super::validator::covers_or_same(&left, &right)
                || super::validator::covers_or_same(&right, &left);
        }
        crate::fsoverlap::path_covers(&self.resolved, &other.resolved)
            || crate::fsoverlap::path_covers(&other.resolved, &self.resolved)
            || (self.identity.is_some() && self.identity == other.identity)
    }

    pub(crate) fn identity_label(&self) -> String {
        let prefix = if self.identity.is_none() {
            "ancestor "
        } else {
            ""
        };
        format!("{prefix}{}:{}", self.anchor_id.device, self.anchor_id.index)
    }

    pub(crate) fn resolved_pattern(&self) -> String {
        let mut name = crate::pathutil::to_match_string(&self.resolved);
        if let Some(suffix) = &self.suffix {
            if !name.ends_with('/') {
                name.push('/');
            }
            name.push_str(suffix);
        }
        name
    }

    fn anchor_unchanged(&self) -> Result<bool, String> {
        #[cfg(windows)]
        let file = {
            let (anchor, file, tail, direct) =
                windows::resolve(&self.anchor).map_err(|e| e.to_string())?;
            if !direct || !tail.is_empty() || anchor != self.anchor {
                return Ok(false);
            }
            file
        };
        #[cfg(unix)]
        let file = pin(&self.anchor).map_err(|e| e.to_string())?;
        Ok(file_identity(&file).map_err(|e| e.to_string())? == self.anchor_id)
    }

    fn static_path(&self, spelling: &str, partial_names: bool) -> Result<bool, String> {
        #[cfg(windows)]
        {
            let _ = partial_names;
            // The same handle walk that selected the target must prove
            // there was no reparse hop. A second name lookup can race.
            Ok(Path::new(spelling).is_absolute() && self.direct)
        }
        #[cfg(unix)]
        {
            let (path, _) = split(spelling, partial_names)?;
            // Predict the exact canonical target from literal components
            // and only aliases whose complete chain is operator controlled.
            // A separate lstat walk followed by realpath could observe two
            // different trees under a same-uid rename.
            let mut cursor = PathBuf::new();
            for c in path.components() {
                if c == Component::ParentDir {
                    cursor.pop();
                    continue;
                }
                cursor.push(c);
                match fs::symlink_metadata(&cursor) {
                    Ok(m) if m.is_symlink() => {
                        // Preserve system aliases such as /lib and /tmp.
                        if crate::fspriv::require_root_controlled_chain(&cursor, &path).is_err() {
                            return Ok(false);
                        }
                        cursor = fs::canonicalize(&cursor).map_err(|e| e.to_string())?;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("cannot inspect '{}': {e}", cursor.display())),
                }
            }
            Ok(cursor == self.resolved)
        }
    }
}

/// The host can approve guest paths, but cannot attest a guest inode.
/// Only the guest layout's fixed app directory can anchor portable
/// relative paths. Refuse image-selected cwd and mutable redirects.
pub fn bind_guest(policy: &mut super::Policy, app_dir: &Path) -> Result<(), String> {
    policy.grant_bindings = None;
    let bindings = GrantBindings::capture(policy)?;
    if let Some(b) = bindings.as_deref() {
        b.require_static(Some(app_dir)).map_err(|e| format!(
            "{e}. Guest exports require absolute paths or direct paths under the guest application directory '{}'", app_dir.display()
        ))?;
    }
    policy.grant_bindings = bindings;
    Ok(())
}

fn same_guest_root(expected: &Path, actual: &Path) -> bool {
    #[cfg(windows)]
    {
        crate::pathutil::paths_equal(
            &crate::pathutil::to_match_string(expected),
            &crate::pathutil::to_match_string(actual),
        )
    }
    #[cfg(unix)]
    {
        expected == actual
    }
}

fn current_root() -> Result<BoundGrant, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cwd unavailable: {e}"))?;
    let root = capture_path(&cwd, None, false).map_err(|e| format!("cannot pin cwd: {e}"))?;
    if root.identity.is_none() {
        return Err("working directory is missing".into());
    }
    // The name returned by getcwd may have been replaced before the open.
    #[cfg(unix)]
    if file_identity(&pin(Path::new(".")).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?
        != root.anchor_id
    {
        return Err("cwd changed during filesystem approval".into());
    }
    Ok(root)
}

/// Split before the first wildcard. Up to version 3 that is a whole
/// component: foo* is a filename on Unix. Preserve the drive-root
/// separator in C:/*.
fn split(spelling: &str, partial_names: bool) -> Result<(PathBuf, Option<String>), String> {
    if spelling.is_empty() || spelling.contains('\0') {
        return Err("empty or NUL-containing filesystem grant".into());
    }
    #[cfg(windows)]
    let unified = spelling.replace('\\', "/");
    #[cfg(windows)]
    let spelling = unified.as_str();
    let mut start = 0;
    for part in spelling.split('/') {
        let verbatim = cfg!(windows) && start == 2 && spelling.starts_with("//?/");
        let wildcard = matches!(part, "*" | "**")
            || ((cfg!(windows) || partial_names) && part.contains(['*', '?']) && !verbatim);
        if wildcard {
            let suffix = &spelling[start..];
            if suffix.split('/').any(|s| s == "..") {
                return Err(format!(
                    "ambiguous parent component after wildcard in '{spelling}'"
                ));
            }
            let prefix = if start == 0 { "." } else { &spelling[..start] };
            #[cfg(windows)]
            let prefix = prefix.replace('/', "\\");
            return Ok((PathBuf::from(prefix), Some(suffix.into())));
        }
        start += part.len() + 1;
    }
    #[cfg(windows)]
    let spelling = spelling.replace('/', "\\");
    Ok((PathBuf::from(spelling), None))
}

fn bind(spelling: &str, cwd: &Path, partial_names: bool) -> Result<BoundGrant, String> {
    let (path, suffix) = split(spelling, partial_names)?;
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if let Some(Component::Prefix(prefix)) = path.components().next()
            && (!matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                || !path.has_root())
        {
            return Err(format!(
                "unsupported network, device or drive-relative grant '{spelling}'"
            ));
        }
    }
    let relative = !path.is_absolute();
    #[cfg(windows)]
    let absolute = if relative {
        // A canonical cwd carries the extended prefix. Inheriting it
        // would make an ordinary relative name like "report.txt."
        // literal. Resolve it with the same Win32 rules as a drive path.
        let base = crate::pathutil::to_match_string(cwd);
        Path::new(&base).join(&path)
    } else {
        path.clone()
    };
    #[cfg(unix)]
    let absolute = cwd.join(&path);
    let capture = |p: &Path| {
        capture_path(p, suffix.clone(), relative)
            .map_err(|e| format!("cannot resolve filesystem grant '{spelling}': {e}"))
    };
    let grant = capture(&absolute)?;
    // The matcher collapses parents lexically. Refuse only those '..'
    // traversals for which that would select a different object.
    if path.components().any(|c| c == Component::ParentDir) {
        let lexical = crate::pathutil::lexical_normalize_path(&absolute)?;
        if capture(&lexical)? != grant {
            return Err(format!(
                "ambiguous parent traversal in filesystem grant '{spelling}'"
            ));
        }
    }
    if relative {
        // On Windows a rooted spelling without a drive (e.g. /workspace)
        // explicitly selects the current volume's root. Like a cwd-relative
        // spelling it requires review, including its actual drive and ID.
        let root = if path.has_root() {
            cwd.ancestors().last().ok_or("missing drive root")?
        } else {
            cwd
        };
        if !grant.resolved.starts_with(root) {
            return Err(format!(
                "filesystem grant '{spelling}' resolves outside the approved root '{}'",
                root.display()
            ));
        }
    }
    Ok(grant)
}

#[cfg(unix)]
fn resolve(path: &Path) -> io::Result<(PathBuf, File, Vec<std::ffi::OsString>)> {
    // Do not let a trailing separator in 'link/**' make lstat follow
    // a dangling link and confuse it with a missing output directory.
    let trimmed;
    let mut current = if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        trimmed = parent.join(name);
        trimmed.as_path()
    } else {
        path
    };
    let mut tail = Vec::new();
    let anchor = loop {
        match fs::canonicalize(current) {
            Ok(path) => break path,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // A dangling link is not an absent output path.
                match fs::symlink_metadata(current) {
                    Err(missing) if missing.kind() == io::ErrorKind::NotFound => {}
                    Err(other) => return Err(other),
                    Ok(_) => return Err(io::Error::other("dangling link or unstable path")),
                }
                tail.push(
                    current
                        .file_name()
                        .ok_or_else(|| io::Error::other("unresolved grant root"))?
                        .to_owned(),
                );
                current = current.parent().ok_or(e)?;
            }
            Err(e) => return Err(e),
        }
    };
    let file = pin(&anchor)?;
    tail.reverse();
    Ok((anchor, file, tail))
}

fn capture_path(path: &Path, suffix: Option<String>, relative: bool) -> io::Result<BoundGrant> {
    #[cfg(windows)]
    let (anchor, file, tail, direct) = windows::resolve(path)?;
    #[cfg(unix)]
    let (anchor, file, tail) = resolve(path)?;
    let pin = Arc::new(file);
    let actual = real_path_of(&pin)?;
    if actual != anchor || (!tail.is_empty() && !pin.metadata()?.is_dir()) {
        return Err(io::Error::other("grant target changed while opening"));
    }
    let anchor_id = file_identity(&pin)?;
    let identity = tail.is_empty().then_some(anchor_id);
    let mut resolved = anchor.clone();
    for part in &tail {
        resolved.push(part);
    }
    if resolved.to_str().is_none() {
        return Err(io::Error::other("non-UTF-8 grant target"));
    }
    if resolved
        .components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("*" | "**")))
    {
        return Err(io::Error::other(
            "literal grant target would be interpreted as a wildcard",
        ));
    }
    Ok(BoundGrant {
        resolved,
        suffix,
        identity,
        pin,
        anchor,
        anchor_id,
        relative,
        #[cfg(windows)]
        direct,
    })
}

/// Open `path` to name its object, not to read it.
#[cfg(unix)]
fn pin(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let open = |flags| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
    };
    #[cfg(target_os = "linux")]
    let file = open(libc::O_PATH)?;
    // `O_EVTONLY` alone asks to read, which an automount directory such as
    // `/home` refuses or answers late, so ask only to search a directory.
    // It stays in both: the handle must not keep a volume from unmounting.
    #[cfg(target_os = "macos")]
    let file = match open(libc::O_EVTONLY | libc::O_SEARCH) {
        // Not a directory, or one that can be read but not searched.
        // Opening a FIFO must not wait for its writer.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::EACCES)) => {
            open(libc::O_EVTONLY | libc::O_NONBLOCK)?
        }
        opened => opened?,
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let file = open(libc::O_NONBLOCK)?;
    if file.metadata()?.is_symlink() {
        return Err(io::Error::other("grant became a symbolic link"));
    }
    Ok(file)
}
