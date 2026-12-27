//! The one runtime whose directories may be granted whole although
//! administrators can write to them: python.org's CPython on macOS.
//!
//! Its installer leaves `/Library/Frameworks/Python.framework` writable by the
//! `admin` group, and it holds far more files than a seatbelt profile can name
//! one by one. Location, version, code signature, ownership and mode must all
//! match; anything else keeps the ordinary refusal. Another administrator can
//! still add a file during the launch, which [`SharedRuntime::watch`] lets the
//! caller notice afterwards but cannot prevent.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use super::collapse::CarvePlan;
use crate::fspriv::TreeSnapshot;

const FRAMEWORK: &str = "/Library/Frameworks/Python.framework";
/// Developer ID certificates of the Python Software Foundation's team.
#[cfg(target_os = "macos")]
const SIGNED_BY_PSF: &str = "=anchor apple generic \
     and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
     and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
     and certificate leaf[subject.OU] = \"BMM5U3QVKW\"";
#[cfg(target_os = "macos")]
const CODESIGN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The version directory of `framework` that `image` runs from.
fn version_root(framework: &Path, image: &Path) -> Option<PathBuf> {
    let versions = framework.join("Versions");
    let mut rest = image.strip_prefix(&versions).ok()?.components();
    let version = rest.next()?.as_os_str().to_str()?;
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (major, minor) = version.split_once('.')?;
    rest.next()?;
    (numeric(major) && numeric(minor)).then(|| versions.join(version))
}

/// Every program file the interpreter's start uses: the launched image, the
/// framework library, and the application the image re-executes. Installed
/// packages change the framework, so only the code itself can be checked, not
/// the resources beside it.
fn programs(root: &Path, image: &Path) -> [PathBuf; 3] {
    [
        image.to_path_buf(),
        root.join("Python"),
        root.join("Resources/Python.app"),
    ]
}

#[cfg(target_os = "macos")]
fn verify_signatures(programs: &[PathBuf]) -> Result<(), String> {
    programs.iter().try_for_each(|code| verify_signature(code))
}

#[cfg(target_os = "macos")]
fn verify_signature(code: &Path) -> Result<(), String> {
    use std::io::Read;
    let fail = |detail: String| format!("code signature of '{}': {detail}", code.display());
    let mut child = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--ignore-resources", "-R", SIGNED_BY_PSF])
        .arg(code)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| fail(format!("cannot run codesign: {e}")))?;
    let deadline = std::time::Instant::now() + CODESIGN_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(fail(match outcome {
                    Err(e) => format!("cannot wait for codesign: {e}"),
                    _ => "codesign did not finish".to_owned(),
                }));
            }
        }
    };
    if status.success() {
        return Ok(());
    }
    let mut detail = String::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(4096).read_to_string(&mut detail);
    }
    Err(fail(format!(
        "not the Python Software Foundation's: {}",
        detail.trim()
    )))
}

type VerifySignatures = fn(&[PathBuf]) -> Result<(), String>;

struct Proof {
    /// Directories that may still not be granted whole.
    refused: HashSet<PathBuf>,
    /// The program files from before their signatures were checked.
    programs: TreeSnapshot,
}

/// The launched interpreter's own version directory, if it qualifies. The
/// proof runs on first use, so a plan that fits exactly never pays for it.
pub(super) struct SharedRuntime {
    framework: PathBuf,
    admin_gid: u32,
    verify: VerifySignatures,
    image: PathBuf,
    root: Option<PathBuf>,
    directories: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    /// `None` inside when the runtime does not qualify.
    proven: OnceCell<Option<Proof>>,
}

impl SharedRuntime {
    /// `plan` must still hold every scanned entry, before any collapse.
    #[cfg(target_os = "macos")]
    pub(super) fn for_launch(image: Option<&Path>, plan: &CarvePlan) -> Self {
        Self::new(
            Path::new(FRAMEWORK),
            crate::fspriv::MACOS_ADMIN_GID,
            verify_signatures,
            image,
            plan,
        )
    }

    fn new(
        framework: &Path,
        admin_gid: u32,
        verify: VerifySignatures,
        image: Option<&Path>,
        plan: &CarvePlan,
    ) -> Self {
        // Only the real file's own location counts, never a link's.
        let image = image
            .filter(|image| std::fs::canonicalize(image).is_ok_and(|real| real == **image))
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let root = version_root(framework, &image);
        let beneath = |paths: &BTreeSet<PathBuf>| match &root {
            Some(root) => paths
                .iter()
                .filter(|p| p.starts_with(root))
                .cloned()
                .collect(),
            None => BTreeSet::new(),
        };
        Self {
            directories: beneath(&plan.directories),
            files: beneath(&plan.files),
            framework: framework.to_path_buf(),
            admin_gid,
            verify,
            image,
            root,
            proven: OnceCell::new(),
        }
    }

    /// Whether `dir` may be granted whole despite its administrators.
    pub(super) fn permits(&self, dir: &Path) -> bool {
        let Some(root) = &self.root else {
            return false;
        };
        dir.starts_with(root)
            && self
                .proven
                .get_or_init(|| match self.prove(root) {
                    Ok(proof) => Some(proof),
                    Err(detail) => {
                        tracing::warn!(
                            "the Python in '{}' does not qualify for whole-directory \
                             read access: {detail}",
                            root.display()
                        );
                        None
                    }
                })
                .as_ref()
                .is_some_and(|proof| !proof.refused.contains(dir))
    }

    fn require_shared(&self, dir: &Path) -> Result<(), String> {
        crate::fspriv::require_writable_by_admins_at_most(dir, self.admin_gid)
            .map_err(|e| e.to_string())
    }

    fn prove(&self, root: &Path) -> Result<Proof, String> {
        let frameworks = self.framework.parent().unwrap_or(&self.framework);
        crate::fspriv::require_parent_write_restricted(frameworks).map_err(|e| e.to_string())?;
        for dir in root.ancestors().take_while(|a| a.starts_with(frameworks)) {
            self.require_shared(dir)?;
        }
        let files = programs(root, &self.image);
        let programs = TreeSnapshot::take(&files).map_err(|e| format!("program files: {e}"))?;
        (self.verify)(&files)?;
        // A directory anyone else can write to seals itself and everything
        // that contains it, and exposes what it contains.
        let mut refused = HashSet::new();
        for dir in &self.directories {
            if let Err(detail) = self.require_shared(dir) {
                tracing::debug!("{detail}");
                refused.extend(
                    dir.ancestors()
                        .take_while(|a| a.starts_with(root))
                        .map(Path::to_path_buf),
                );
                refused.extend(
                    self.directories
                        .range(dir.clone()..)
                        .take_while(|d| d.starts_with(dir))
                        .cloned(),
                );
            }
        }
        Ok(Proof { refused, programs })
    }

    /// Record the granted trees of a qualifying runtime for a comparison after
    /// the launch. `Err` names an entry the scan did not see, or
    /// a directory that others can write to by now.
    pub(super) fn watch(&self, collapsed: &[PathBuf]) -> Result<TreeSnapshot, PathBuf> {
        let (Some(root), Some(Some(proof))) = (&self.root, self.proven.get()) else {
            return Ok(TreeSnapshot::default());
        };
        let trees: Vec<_> = collapsed
            .iter()
            .filter(|dir| dir.starts_with(root))
            .cloned()
            .collect();
        if trees.is_empty() {
            return Ok(TreeSnapshot::default());
        }
        let mut snapshot = TreeSnapshot::take(&trees).map_err(|_| root.clone())?;
        let unseen = snapshot
            .directories()
            .find(|dir| !self.directories.contains(*dir))
            .or_else(|| snapshot.files().find(|file| !self.files.contains(*file)))
            // Permissions may have changed since the proof. Checking them after
            // the snapshot leaves no gap: a later change shows up against it.
            .or_else(|| {
                snapshot
                    .directories()
                    .find(|dir| self.require_shared(dir).is_err())
            })
            .map(Path::to_path_buf);
        match unseen {
            Some(path) => Err(path),
            None => {
                snapshot.include(proof.programs.clone());
                Ok(snapshot)
            }
        }
    }
}

#[cfg(test)]
mod tests;
