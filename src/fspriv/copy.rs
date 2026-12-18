//! Copy primitives that cannot be raced out of a staged source tree:
//! every copied file is opened without following a final-component
//! link and proven to resolve inside the canonicalized source root,
//! and the bytes stream from that same open handle — a pathname
//! swapped for a link mid-copy can never redirect the read to an
//! out-of-tree target. The tree walk additionally accounts hard links:
//! a pathname containment proof cannot see that the object it opened
//! carries a second name outside the tree, so [`safe_copy_dir`] defers
//! every multiply-linked file until the walk has counted its in-tree
//! names and admits it only when the tree accounts for *every* alias.
//! Entry and byte budgets make the traversal's cost bounded rather
//! than attacker-proportional.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::FileIdentity;
use super::handle::{open_dir_handle, open_no_follow, real_path_of};
use super::pinned::{file_identity, link_count};

/// What [`safe_copy_file`] did with one source entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafeCopyOutcome {
    /// Bytes copied from the verified open file.
    Copied(u64),
    /// A link or other non-regular entry — never followed, never copied.
    Skipped,
}

/// Deepest directory nesting [`safe_copy_dir`] recurses into before
/// refusing outright — a swapped link could otherwise loop the walk.
const MAX_COPY_DEPTH: usize = 64;

/// Open `src` without following a final-component link and copy it to
/// `dst`, but only while the opened object provably resolves inside
/// `canonical_root` (a `fs::canonicalize`d source directory).
///
/// The containment proof and the copy act on the same open handle, so a
/// pathname swapped for a link between the check and the read can never
/// pull in an out-of-tree file: the handle still names the object that
/// was verified. The proof binds the *path* the object was opened
/// through, though — it cannot see a hard-linked object's second name
/// outside the root — so this single-file form is for operands whose
/// bytes are validated or digest-pinned downstream (staged artifacts),
/// not for deciding whether content belongs to a tree. Tree copies
/// that must refuse out-of-tree-aliased bytes go through
/// [`safe_copy_dir`], which accounts every alias. `Ok(SafeCopyOutcome::Skipped)`
/// for links, devices, pipes and other non-regular entries.
pub fn safe_copy_file(
    src: &Path,
    dst: &Path,
    canonical_root: &Path,
) -> io::Result<SafeCopyOutcome> {
    let Some(file) = open_verified_source(src, canonical_root)? else {
        return Ok(SafeCopyOutcome::Skipped);
    };
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut from = file;
    let mut out = fs::File::create(dst)?;
    let bytes = io::copy(&mut from, &mut out)?;
    // Carry the source mode (executables must stay executable).
    fs::set_permissions(dst, from.metadata()?.permissions())?;
    Ok(SafeCopyOutcome::Copied(bytes))
}

/// [`safe_copy_file`] with a hard source byte ceiling: at most
/// `max_bytes` are ever read from the verified handle, so a file grown
/// or swapped by a local actor after any metadata pre-check cannot
/// push more than the caller's remaining budget into `dst`. When the
/// source exceeds `max_bytes` the partial destination is removed and
/// an error is returned.
pub fn safe_copy_file_bounded(
    src: &Path,
    dst: &Path,
    canonical_root: &Path,
    max_bytes: u64,
) -> io::Result<SafeCopyOutcome> {
    let Some(file) = open_verified_source(src, canonical_root)? else {
        return Ok(SafeCopyOutcome::Skipped);
    };
    Ok(SafeCopyOutcome::Copied(copy_stream_bounded(
        file, src, dst, max_bytes,
    )?))
}

/// Stream at most `max_bytes` from an already-verified open handle into
/// `dst`, enforcing the ceiling on the bytes actually read: a source
/// that still yields data past `max_bytes` grew beyond its allowance —
/// the partial destination is removed and the copy fails. The source's
/// mode is carried over so executables stay executable.
fn copy_stream_bounded(file: fs::File, src: &Path, dst: &Path, max_bytes: u64) -> io::Result<u64> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut from = io::Read::take(file, max_bytes);
    let mut out = fs::File::create(dst)?;
    let bytes = io::copy(&mut from, &mut out)?;
    // Probe one byte past the ceiling: a source that still yields data
    // grew past the budget — drop the partial copy and refuse.
    let mut extra = [0u8; 1];
    let mut from = from.into_inner();
    if io::Read::read(&mut from, &mut extra)? != 0 {
        drop(out);
        let _ = fs::remove_file(dst);
        return Err(io::Error::new(
            io::ErrorKind::QuotaExceeded,
            format!(
                "refusing to copy '{}': exceeds the remaining staging budget ({max_bytes} bytes)",
                src.display()
            ),
        ));
    }
    fs::set_permissions(dst, from.metadata()?.permissions())?;
    Ok(bytes)
}

/// The open + in-root containment proof shared by the copy variants —
/// the returned handle names the object that was verified.
fn open_verified_source(src: &Path, canonical_root: &Path) -> io::Result<Option<fs::File>> {
    let Some(file) = open_no_follow(src)? else {
        return Ok(None);
    };
    let real = real_path_of(&file)?;
    if !real.starts_with(canonical_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to copy '{}': resolves outside the staged root",
                src.display()
            ),
        ));
    }
    Ok(Some(file))
}

/// Aggregate staging budget shared across one [`safe_copy_dir`] walk.
/// Every enumerated directory entry decrements `entries_left`, every
/// byte actually streamed decrements `bytes_left`, and each single
/// file may use at most `per_file` bytes — the ceiling is enforced by
/// the limiting copy itself, so a file grown after any metadata check
/// still cannot exceed its allowance. Exhaustion aborts the walk with
/// an error; the caller's context cleanup removes the partial tree.
pub struct CopyBudget {
    entries_left: u64,
    bytes_left: u64,
    per_file: u64,
}

impl CopyBudget {
    pub fn new(max_entries: u64, max_bytes: u64, per_file: u64) -> Self {
        Self {
            entries_left: max_entries,
            bytes_left: max_bytes,
            per_file,
        }
    }

    fn take_entry(&mut self, what: &Path) -> io::Result<()> {
        match self.entries_left.checked_sub(1) {
            Some(rest) => {
                self.entries_left = rest;
                Ok(())
            }
            None => Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                format!("staging entry budget exceeded at '{}'", what.display()),
            )),
        }
    }
}

/// Hard-link alias accounting shared across one [`safe_copy_dir`] walk.
/// A pathname containment proof cannot see that the object it opened
/// carries further names — a hard-linked file can spell inside the tree
/// while sharing its bytes with a name outside it — so multiply-linked
/// files are not copied on sight. Every encounter at an in-tree,
/// non-skipped name is counted per object identity, the copy itself is
/// escrowed, and the object is admitted only when the tree accounts for
/// *every* name it carries: all of its bytes are then genuinely in-tree
/// content. Single-linked files — the overwhelming majority — have no
/// second name anywhere by definition and copy inline as before.
#[derive(Default)]
struct AliasEscrow {
    /// Object identity → number of in-tree, non-skipped names counted.
    counts: HashMap<FileIdentity, u64>,
    /// Files whose copy awaits the end-of-walk accounting.
    deferred: Vec<DeferredCopy>,
}

/// One multiply-linked file held back until the walk completes.
/// `identity` and `links` were read off the handle the walk opened;
/// both are re-proved on the fresh handle the copy streams from.
struct DeferredCopy {
    src: PathBuf,
    dst: PathBuf,
    identity: FileIdentity,
    links: u64,
}

/// Recursively copy `src_dir`'s regular files into `dst_dir`, never
/// following links. Every leaf is verified and byte-limited through
/// [`copy_stream_bounded`]: a directory swapped for a link mid-walk
/// cannot smuggle an out-of-tree file in — its children fail the
/// per-file containment proof even when the enumeration itself was
/// redirected — and a file grown after enumeration cannot exceed the
/// shared byte budget. Multiply-linked files copy only after the walk's
/// alias accounting proves every name the object carries lives inside
/// the tree — a hard link planted to a file outside the tree (a byte
/// channel the pathname containment proof cannot see) fails the staging
/// outright instead of streaming out-of-tree bytes into the copy.
/// `skip_name` filters basenames (e.g. `should_skip_build_entry`);
/// skipped names never count as in-tree aliases, so a hard link
/// sharing bytes with a filtered entry (a planted `visible.txt` naming
/// `.env`'s object) is refused rather than laundered past the filter.
/// `budget` makes entry, aggregate-byte, and per-file limits mandatory
/// rather than caller-optional.
pub fn safe_copy_dir(
    src_dir: &Path,
    dst_dir: &Path,
    canonical_root: &Path,
    depth: usize,
    skip_name: &dyn Fn(&str) -> bool,
    budget: &mut CopyBudget,
) -> io::Result<()> {
    let mut escrow = AliasEscrow::default();
    copy_dir_level(
        src_dir,
        dst_dir,
        canonical_root,
        depth,
        skip_name,
        budget,
        &mut escrow,
    )?;
    copy_deferred_files(&escrow, canonical_root, budget)
}

/// The recursive body of [`safe_copy_dir`]: copies single-linked files
/// inline and escrows multiply-linked ones for the post-walk accounting.
#[expect(clippy::too_many_arguments)]
fn copy_dir_level(
    src_dir: &Path,
    dst_dir: &Path,
    canonical_root: &Path,
    depth: usize,
    skip_name: &dyn Fn(&str) -> bool,
    budget: &mut CopyBudget,
    escrow: &mut AliasEscrow,
) -> io::Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "directory nesting exceeds {MAX_COPY_DEPTH}: '{}'",
                src_dir.display()
            ),
        ));
    }
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        // Enumeration itself is attacker-proportional work — count
        // every entry, not just the files that end up copied.
        budget.take_entry(&entry.path())?;
        if skip_name(&name.to_string_lossy()) {
            continue;
        }
        let kind = entry.file_type()?;
        let src = entry.path();
        let dst = dst_dir.join(&name);
        if kind.is_dir() {
            copy_dir_level(
                &src,
                &dst,
                canonical_root,
                depth + 1,
                skip_name,
                budget,
                escrow,
            )?;
        } else if kind.is_file() {
            let Some(file) = open_verified_source(&src, canonical_root)? else {
                continue;
            };
            let links = link_count(&file)?;
            if links <= 1 {
                // A single name exists anywhere — no alias inside or
                // outside the tree is possible, so the containment
                // proof on this handle is the whole story.
                let allowance = budget.per_file.min(budget.bytes_left);
                budget.bytes_left -= copy_stream_bounded(file, &src, &dst, allowance)?;
            } else {
                let identity = file_identity(&file)?;
                *escrow.counts.entry(identity).or_insert(0) += 1;
                escrow.deferred.push(DeferredCopy {
                    src,
                    dst,
                    identity,
                    links,
                });
            }
        }
        // Anything else — links, sockets, devices — is never followed.
    }
    Ok(())
}

/// Admit or refuse the walk's escrowed multiply-linked files. An object
/// whose in-tree, non-skipped name count does not equal its link count
/// carries at least one name outside the staged tree — its bytes are
/// shared with that out-of-tree object, so the copy fails closed. An
/// admitted file is re-opened through the same containment proof and
/// re-checked for the identity and link count the walk recorded, so a
/// mid-walk substitution cannot slip different bytes into the copy.
fn copy_deferred_files(
    escrow: &AliasEscrow,
    canonical_root: &Path,
    budget: &mut CopyBudget,
) -> io::Result<()> {
    for deferred in &escrow.deferred {
        let seen = escrow.counts.get(&deferred.identity).copied().unwrap_or(0);
        if seen != deferred.links {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to copy '{}': the object carries {} names but only {} \
                     resolve inside the staged tree — a hard link to out-of-tree bytes \
                     would smuggle them into the copy; replace it with a fresh regular \
                     copy if the content belongs in the tree",
                    deferred.src.display(),
                    deferred.links,
                    seen
                ),
            ));
        }
        let Some(file) = open_verified_source(&deferred.src, canonical_root)? else {
            continue;
        };
        if file_identity(&file)? != deferred.identity || link_count(&file)? != deferred.links {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to copy '{}': the object was substituted while the tree \
                     was being staged",
                    deferred.src.display()
                ),
            ));
        }
        let allowance = budget.per_file.min(budget.bytes_left);
        budget.bytes_left -= copy_stream_bounded(file, &deferred.src, &deferred.dst, allowance)?;
    }
    Ok(())
}

/// Resolve `dir` for use as the `canonical_root` argument of the
/// safe-copy functions.
///
/// The root is resolved through the same handle-based primitive
/// `real_path_of` uses, so the containment `starts_with` compares
/// paths on one normalization basis. On Windows `fs::canonicalize`
/// expands 8.3 short-name components while `GetFinalPathNameByHandle`
/// keeps the spelling used at open — mixing the two either refuses
/// every copy or misjudges containment. Following links here is
/// correct: the user-supplied root resolves to its target, and every
/// leaf opened beneath it resolves through the same junction.
pub fn canonical_root(dir: &Path) -> io::Result<PathBuf> {
    let root = open_dir_handle(dir)?;
    real_path_of(&root)
}

/// Names that must never be copied into a generated image context.
pub fn should_skip_build_entry(name: &str) -> bool {
    name.starts_with('.')
        || name == "node_modules"
        || name == "__pycache__"
        || name == "target"
        || name == ".git"
        || name == ".env"
        || name == ".venv"
        || name == "venv"
}
