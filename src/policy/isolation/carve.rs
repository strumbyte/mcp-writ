//! Denying a part of an allowed range.
//!
//! Landlock and AppContainer can only add grants. A folder that holds a
//! denied place therefore gets no grant for its whole range: each thing in
//! it at launch gets one of its own. Seatbelt and PSEC take the denies as
//! they are, but still need to know which places cannot be denied by name:
//! folders that cannot be listed, and files with a second name.
//!
//! One scan serves all of them. It records what it saw together with the
//! file's identity, and whoever adds the grant opens the place again and
//! compares, so nothing that was swapped in meanwhile receives one.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::execution::TargetOs;
use crate::fspriv::FileIdentity;

mod fsops;
pub(crate) mod pattern;

use fsops::{Closed, Kind, Opened};
use pattern::{DenyPattern, State};

/// Bounds of one pass over the file system.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanLimits {
    pub(crate) entries: usize,
    pub(crate) time: Duration,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            entries: MAX_SCAN_ENTRIES,
            time: MAX_SCAN_TIME,
        }
    }
}

pub(crate) const MAX_SCAN_ENTRIES: usize = 262_144;
pub(crate) const MAX_SCAN_TIME: Duration = Duration::from_secs(10);

/// How often a denied link may lead to another denied link.
const MAX_LINK_ROUNDS: usize = 8;

/// Folders whose content the kernel makes up. Granting their entries one by
/// one would cut a process off from its own `/proc/self`.
const KERNEL_DIRS: &[&str] = &["/proc", "/sys"];

pub(crate) fn kernel_dirs(os: TargetOs) -> &'static [&'static str] {
    if os == TargetOs::Linux {
        KERNEL_DIRS
    } else {
        &[]
    }
}

/// The kernel folder `path` names or lies in.
pub(crate) fn kernel_dir(path: &str, os: TargetOs) -> Option<&'static str> {
    kernel_dirs(os)
        .iter()
        .find(|dir| {
            path.strip_prefix(**dir)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
        .copied()
}

#[derive(Debug)]
pub(crate) enum ScanError {
    /// Folders with the most entries come first.
    TooMany {
        limit: usize,
        busiest: Vec<(PathBuf, usize)>,
    },
    TooSlow {
        limit: Duration,
        entries: usize,
        busiest: Vec<(PathBuf, usize)>,
    },
    Read {
        path: PathBuf,
        error: io::Error,
    },
    /// A denied file has a second name the server could read it by.
    HardLink {
        denied: PathBuf,
        alias: PathBuf,
    },
    /// A denied file has a second name, and an allowed folder that cannot be
    /// listed may hold it.
    HiddenNames {
        denied: PathBuf,
        folder: PathBuf,
    },
    Links {
        path: PathBuf,
    },
}

pub(crate) fn busiest_text(busiest: &[(PathBuf, usize)]) -> String {
    busiest
        .iter()
        .map(|(path, count)| format!("'{}' ({count})", path.display()))
        .collect::<Vec<_>>()
        .join(", ")
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooMany { limit, busiest } => write!(
                f,
                "the allowed range with a denied part has more than {limit} entries; allow a \
                 smaller range, or move what is denied out of it. Folders with the most entries: {}",
                busiest_text(busiest)
            ),
            Self::TooSlow {
                limit,
                entries,
                busiest,
            } => write!(
                f,
                "the allowed range with a denied part was not read within {} seconds ({entries} \
                 entries so far); allow a smaller range, or move what is denied out of it. \
                 Folders with the most entries: {}",
                limit.as_secs(),
                busiest_text(busiest)
            ),
            Self::Read { path, error } => write!(
                f,
                "cannot read '{}' to find denied places: {error}",
                path.display()
            ),
            Self::HardLink { denied, alias } => write!(
                f,
                "the denied file '{}' can also be read as '{}', a hard link in the allowed range; \
                 remove the link, or deny that name too",
                denied.display(),
                alias.display()
            ),
            Self::HiddenNames { denied, folder } => write!(
                f,
                "the denied file '{}' has more than one name, and the allowed folder '{}', where \
                 another one may be, cannot be listed; make the folder readable, or deny it",
                denied.display(),
                folder.display()
            ),
            Self::Links { path } => write!(
                f,
                "too many links lead from the denied place '{}'",
                path.display()
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildState {
    /// Granted as a whole.
    Whole,
    /// A folder with its own entry in [`Scan::carved`].
    Carved,
    /// Denied, a link, or left out because it cannot be inspected.
    Nothing,
}

#[derive(Debug)]
struct Child {
    name: OsString,
    kind: Kind,
    state: ChildState,
    identity: Option<FileIdentity>,
}

#[derive(Debug)]
struct Carved {
    identity: FileIdentity,
    children: Vec<Child>,
}

/// One grant that replaces the grant for a whole range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Piece {
    pub(crate) path: PathBuf,
    pub(crate) identity: FileIdentity,
    pub(crate) kind: PieceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PieceKind {
    /// Only the names in this folder.
    List,
    /// The folder and everything below it.
    Tree,
    File,
}

/// What an allowed path turns into.
#[derive(Debug)]
pub(crate) enum Coverage {
    /// No deny reaches into it.
    Whole,
    /// A deny covers all of it, or it cannot be inspected.
    Nothing,
    Pieces(Vec<Piece>),
}

/// A place a deny matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeniedPlace {
    pub(crate) path: PathBuf,
    pub(crate) is_dir: bool,
    /// Index into the denies of the scan.
    pub(crate) deny: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Scan {
    denies: Vec<DenyPattern>,
    carved: HashMap<PathBuf, Carved>,
    /// Existing denied places in the allowed ranges, and existing places a
    /// deny without wildcards names anywhere.
    pub(crate) denied: Vec<DeniedPlace>,
    /// Folders taken out of the allowed ranges because the server could
    /// reach things in them that the scan cannot see.
    pub(crate) excluded: BTreeSet<PathBuf>,
    /// Other users' folders that neither this process nor the server can
    /// enter. Left in the allowed range.
    pub(crate) foreign: BTreeSet<PathBuf>,
    /// Denied folders that could not be searched for hard links.
    pub(crate) unverified: BTreeSet<PathBuf>,
    /// Kernel folders a wildcard deny would have reached.
    pub(crate) kernel: BTreeSet<PathBuf>,
    /// What denied links point at, denied like the links.
    pub(crate) link_targets: Vec<(PathBuf, PathBuf)>,
    /// The denied files with more than one name.
    pub(crate) linked: HashMap<FileIdentity, PathBuf>,
    /// Entries read in the pass that looked for denied places.
    pub(crate) entries: usize,
}

struct Budget {
    limits: ScanLimits,
    started: Instant,
    entries: usize,
    busiest: Vec<(PathBuf, usize)>,
}

const NAMED_FOLDERS: usize = 3;

impl Budget {
    fn new(limits: ScanLimits) -> Self {
        Self {
            limits,
            started: Instant::now(),
            entries: 0,
            busiest: Vec::new(),
        }
    }

    fn restart(&mut self) {
        self.entries = 0;
        self.busiest.clear();
    }

    fn note(&mut self, folder: &Path, count: usize) {
        if self.busiest.len() == NAMED_FOLDERS && self.busiest.last().is_some_and(|l| l.1 >= count)
        {
            return;
        }
        self.busiest.push((folder.to_path_buf(), count));
        self.busiest
            .sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        self.busiest.truncate(NAMED_FOLDERS);
    }

    fn spend(&mut self, folder: &Path, in_folder: usize) -> Result<(), ScanError> {
        self.entries += 1;
        if self.entries > self.limits.entries {
            self.note(folder, in_folder);
            return Err(ScanError::TooMany {
                limit: self.limits.entries,
                busiest: std::mem::take(&mut self.busiest),
            });
        }
        // Reading the clock costs as much as reading an entry.
        if self.entries.is_multiple_of(256) {
            self.check_time(folder, in_folder)?;
        }
        Ok(())
    }

    fn check_time(&mut self, folder: &Path, in_folder: usize) -> Result<(), ScanError> {
        if self.started.elapsed() <= self.limits.time {
            return Ok(());
        }
        self.note(folder, in_folder);
        Err(ScanError::TooSlow {
            limit: self.limits.time,
            entries: self.entries,
            busiest: std::mem::take(&mut self.busiest),
        })
    }
}

type Live = Vec<(usize, State)>;

/// A folder whose entries were read and whose subfolders are being visited.
struct Frame {
    path: PathBuf,
    /// Its place among the entries of the folder above.
    slot: usize,
    identity: FileIdentity,
    children: Vec<Child>,
    /// Subfolders still to visit: index into `children`, and what can match
    /// below them.
    todo: Vec<(usize, Live)>,
    /// Something in here must not be granted.
    split: bool,
}

enum Visit {
    Frame(Frame),
    Closed(Closed),
    Gone,
}

/// Scan `grants`, absolute paths with their links resolved, for places that
/// `denies` match.
pub(crate) fn scan(
    grants: &[PathBuf],
    denies: Vec<DenyPattern>,
    limits: ScanLimits,
) -> Result<Scan, ScanError> {
    let mut denies = denies;
    let mut link_targets: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut budget = Budget::new(limits);
    for _ in 0..MAX_LINK_ROUNDS {
        budget.restart();
        let mut scan = Scan {
            denies: denies.clone(),
            ..Scan::default()
        };
        let links = scan.find_denied(grants, &mut budget)?;
        scan.entries = budget.entries;
        let before = link_targets.len();
        for (link, target) in links {
            let text = crate::pathutil::to_match_string(&target);
            if denies.iter().any(|deny| deny.covers(&text)) {
                continue;
            }
            // It stays below the component bound unless it is absurd.
            match DenyPattern::literal(&text, TargetOs::host()) {
                Ok(deny) => denies.push(deny),
                Err(_) => return Err(ScanError::Links { path: link }),
            }
            link_targets.push((link, target));
        }
        if link_targets.len() == before {
            scan.link_targets = link_targets;
            scan.refuse_hard_links(grants, &mut budget)?;
            tracing::debug!(
                "searched {} entries for denied places in {} ms",
                scan.entries,
                budget.started.elapsed().as_millis()
            );
            return Ok(scan);
        }
    }
    Err(ScanError::Links {
        path: link_targets.pop().map(|(link, _)| link).unwrap_or_default(),
    })
}

/// How long the steps of one launch may share a scan.
const SHARED_FOR: Duration = Duration::from_secs(10);

/// The last scan of a launch. Choosing the mechanism, building the report
/// and starting the process each need it, moments apart. Whoever adds the
/// grants still compares every place with what the scan saw.
#[derive(Default)]
pub(crate) struct ScanCache(Mutex<Option<CachedScan>>);

struct CachedScan {
    grants: Vec<PathBuf>,
    denies: Vec<DenyPattern>,
    finished: Instant,
    scan: Arc<Scan>,
}

impl ScanCache {
    /// The next user scans again: the last scan belongs to an earlier step.
    pub(crate) fn forget(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The flag tells whether the scan is a new one.
    pub(crate) fn scan(
        &self,
        grants: &[PathBuf],
        denies: Vec<DenyPattern>,
        limits: ScanLimits,
    ) -> Result<(Arc<Scan>, bool), ScanError> {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(known) = last.as_ref()
            && known.finished.elapsed() < SHARED_FOR
            && known.grants == grants
            && known.denies == denies
        {
            return Ok((known.scan.clone(), false));
        }
        let found = Arc::new(scan(grants, denies.clone(), limits)?);
        *last = Some(CachedScan {
            grants: grants.to_vec(),
            denies,
            finished: Instant::now(),
            scan: found.clone(),
        });
        Ok((found, true))
    }
}

impl fmt::Debug for ScanCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScanCache")
    }
}

/// A cache is no part of what the grants are.
impl PartialEq for ScanCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for ScanCache {}

/// Count the files and folders in `grants` that `scan` leaves readable.
pub(crate) fn count_objects(
    scan: &Scan,
    grants: &[PathBuf],
    limits: ScanLimits,
) -> Result<usize, ScanError> {
    let mut budget = Budget::new(limits);
    let mut count = 0;
    scan.walk_allowed(grants, &mut budget, &mut |seen| {
        count += usize::from(matches!(seen, Seen::Object(_)));
        Ok(())
    })?;
    Ok(count)
}

/// What a walk through the allowed ranges comes to.
enum Seen<'a> {
    Object(&'a Path),
    /// A folder that cannot be listed, though the server could open files in
    /// it by name.
    Unlisted(&'a Path),
}

impl Scan {
    /// `grants` without those that a walk from another one comes to.
    fn outermost<'a>(&self, grants: &'a [PathBuf]) -> Vec<&'a PathBuf> {
        let sorted: BTreeSet<&PathBuf> = grants.iter().collect();
        let mut out: Vec<&PathBuf> = Vec::new();
        for grant in sorted {
            // No walk enters these folders.
            let shut = |outer: &Path| {
                self.excluded
                    .iter()
                    .chain(&self.foreign)
                    .any(|dir| dir.starts_with(outer) && grant != dir && grant.starts_with(dir))
            };
            if !out
                .iter()
                .any(|outer| grant.starts_with(outer) && !shut(outer))
            {
                out.push(grant);
            }
        }
        out
    }

    fn live_at(&self, path: &Path) -> Result<Live, ()> {
        let text = crate::pathutil::to_match_string(path);
        let mut live = Live::new();
        for (index, deny) in self.denies.iter().enumerate() {
            if let Some(state) = deny.descend(&text)? {
                live.push((index, state));
            }
        }
        Ok(live)
    }

    /// Advance every live deny by one name. `Err` holds the deny that
    /// matched.
    fn step(&self, live: &Live, name: &str) -> Result<Live, usize> {
        let mut next = Live::new();
        for (index, state) in live {
            let deny = &self.denies[*index];
            let state = deny.step(*state, name);
            if deny.accepts(state) {
                return Err(*index);
            }
            if state != 0 {
                next.push((*index, state));
            }
        }
        Ok(next)
    }

    fn is_kernel_dir(&self, path: &Path) -> bool {
        path.to_str()
            .is_some_and(|p| kernel_dir(p, TargetOs::host()).is_some())
    }

    /// Fill [`Self::carved`] and the lists beside it. Returns the denied
    /// links with their targets.
    fn find_denied(
        &mut self,
        grants: &[PathBuf],
        budget: &mut Budget,
    ) -> Result<Vec<(PathBuf, PathBuf)>, ScanError> {
        let mut links = Vec::new();
        let mut sorted: Vec<&PathBuf> = grants.iter().collect();
        sorted.sort();
        sorted.dedup();
        let mut scanned: Vec<&PathBuf> = Vec::new();
        for grant in sorted {
            let inside = scanned.iter().any(|outer| grant.starts_with(outer));
            // The outer scan stopped at a folder it could not list, but this
            // path names something in it.
            let unseen = self.excluded.iter().any(|dir| grant.starts_with(dir))
                || self.foreign.iter().any(|dir| grant.starts_with(dir));
            if inside && !unseen {
                continue;
            }
            scanned.push(grant);
            let Ok(live) = self.live_at(grant) else {
                // It gets no grant, but may be open by its own permissions
                // or have a second name, as any other denied place.
                let text = crate::pathutil::to_match_string(grant);
                if let Some(deny) = self.denies.iter().position(|deny| deny.covers(&text)) {
                    self.note_denied(grant.clone(), deny)?;
                }
                continue;
            };
            if live.is_empty() {
                continue;
            }
            if self.is_kernel_dir(grant) {
                self.kernel.insert(grant.clone());
                continue;
            }
            self.scan_tree(grant, live, budget, &mut links)?;
        }
        for index in 0..self.denies.len() {
            let deny = &self.denies[index];
            if deny.shape() != pattern::DenyShape::Literal {
                continue;
            }
            let path = pattern::native_path(&deny.pattern);
            if self.denied.iter().any(|place| place.path == path) {
                continue;
            }
            self.note_denied(path, index)?;
        }
        Ok(links)
    }

    /// Record the place at `path`, which the deny at `deny` covers, if there
    /// is one.
    fn note_denied(&mut self, path: PathBuf, deny: usize) -> Result<(), ScanError> {
        match fsops::object(&path) {
            Ok(object) if object.kind != Kind::Link => self.denied.push(DeniedPlace {
                path,
                is_dir: object.kind == Kind::Dir,
                deny,
            }),
            Ok(_) => {}
            Err(e) if fsops::is_absent(&e) => {}
            // Whatever hides it from this process hides it from the server,
            // or it is reported as unverified below.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                self.unverified.insert(path);
            }
            Err(error) => return Err(ScanError::Read { path, error }),
        }
        Ok(())
    }

    fn scan_tree(
        &mut self,
        root: &Path,
        live: Live,
        budget: &mut Budget,
        links: &mut Vec<(PathBuf, PathBuf)>,
    ) -> Result<(), ScanError> {
        let mut stack: Vec<Frame> = Vec::new();
        match self.enter(root.to_path_buf(), live, budget, links)? {
            Visit::Frame(frame) => stack.push(frame),
            Visit::Closed(Closed::Reachable) => {
                self.excluded.insert(root.to_path_buf());
            }
            Visit::Closed(Closed::Foreign) => {
                self.foreign.insert(root.to_path_buf());
            }
            Visit::Gone => {}
        }
        while let Some(frame) = stack.last_mut() {
            if let Some((child, live)) = frame.todo.pop() {
                let path = frame.path.join(&frame.children[child].name);
                if self.is_kernel_dir(&path) {
                    self.kernel.insert(path);
                    continue;
                }
                match self.enter(path.clone(), live, budget, links)? {
                    Visit::Frame(mut next) => {
                        next.slot = child;
                        stack.push(next);
                    }
                    Visit::Closed(Closed::Reachable) => {
                        self.excluded.insert(path);
                        frame.children[child].state = ChildState::Nothing;
                        frame.split = true;
                    }
                    Visit::Closed(Closed::Foreign) => {
                        self.foreign.insert(path);
                    }
                    Visit::Gone => frame.children[child].state = ChildState::Nothing,
                }
                continue;
            }
            let Some(done) = stack.pop() else { break };
            let (split, identity) = (done.split, done.identity);
            if let Some(parent) = stack.last_mut() {
                let child = &mut parent.children[done.slot];
                child.identity = Some(identity);
                if split {
                    child.state = ChildState::Carved;
                    parent.split = true;
                }
            }
            if split {
                self.carve(done)?;
            }
        }
        Ok(())
    }

    /// Record a folder that gets grants for its entries, with the identity
    /// of each.
    fn carve(&mut self, frame: Frame) -> Result<(), ScanError> {
        let mut children = Vec::with_capacity(frame.children.len());
        for mut child in frame.children {
            if child.state == ChildState::Nothing {
                continue;
            }
            if child.identity.is_none() {
                let path = frame.path.join(&child.name);
                match fsops::object(&path) {
                    Ok(object) if object.kind == child.kind => {
                        child.identity = Some(object.identity);
                    }
                    // Replaced or removed since it was listed.
                    Ok(_) => continue,
                    Err(e) if fsops::is_absent(&e) => continue,
                    Err(error) => return Err(ScanError::Read { path, error }),
                }
            }
            children.push(child);
        }
        children.sort_by(|a, b| a.name.cmp(&b.name));
        self.carved.insert(
            frame.path,
            Carved {
                identity: frame.identity,
                children,
            },
        );
        Ok(())
    }

    /// List one folder and decide about each entry by name.
    fn enter(
        &mut self,
        path: PathBuf,
        live: Live,
        budget: &mut Budget,
        links: &mut Vec<(PathBuf, PathBuf)>,
    ) -> Result<Visit, ScanError> {
        let listing = match fsops::open(&path) {
            Ok(Opened::Dir(listing)) => listing,
            Ok(Opened::Closed(closed)) => return Ok(Visit::Closed(closed)),
            // A file: nothing below it can match.
            Ok(Opened::Gone) => return Ok(Visit::Gone),
            Err(error) => return Err(ScanError::Read { path, error }),
        };
        let identity = listing.identity;
        let mut children: Vec<Child> = Vec::new();
        let mut todo = Vec::new();
        let mut denied: Vec<DeniedPlace> = Vec::new();
        let mut split = live
            .iter()
            .any(|(index, state)| self.denies[*index].denies_all_children(*state));
        // Denies without wildcards that would match a child created later.
        let mut awaited: Vec<(&DenyPattern, &str)> = live
            .iter()
            .filter_map(|(index, state)| {
                let deny = &self.denies[*index];
                Some((deny, deny.awaited_name(*state)?))
            })
            .collect();
        let mut count = 0;
        let read = listing.for_each(&path, |entry| {
            count += 1;
            budget.spend(&path, count)?;
            let name = entry.name.to_string_lossy();
            let state = match self.step(&live, &name) {
                Err(deny) => {
                    split = true;
                    let place = path.join(&entry.name);
                    if entry.kind == Kind::Link {
                        // Reading the link's target by its own name must
                        // not get around the deny.
                        if let Some(target) = denied_target(&place) {
                            links.push((place.clone(), target));
                        }
                    }
                    denied.push(DeniedPlace {
                        path: place,
                        is_dir: entry.kind == Kind::Dir,
                        deny,
                    });
                    ChildState::Nothing
                }
                Ok(next) => {
                    if entry.kind == Kind::Dir && !next.is_empty() {
                        todo.push((children.len(), next));
                    }
                    if entry.kind == Kind::Link {
                        ChildState::Nothing
                    } else {
                        ChildState::Whole
                    }
                }
            };
            awaited.retain(|(deny, expected)| !deny.same_name(expected, &name));
            drop(name);
            children.push(Child {
                name: entry.name,
                kind: entry.kind,
                state,
                identity: None,
            });
            Ok(())
        })?;
        if let Err(error) = read {
            return Err(ScanError::Read { path, error });
        }
        split |= !awaited.is_empty();
        budget.note(&path, count);
        self.denied.append(&mut denied);
        Ok(Visit::Frame(Frame {
            path,
            slot: 0,
            identity,
            children,
            todo,
            split,
        }))
    }

    /// What the allowed `path` turns into.
    pub(crate) fn coverage(&self, path: &Path) -> Coverage {
        if self.live_at(path).is_err() || self.excluded.contains(path) {
            return Coverage::Nothing;
        }
        if !self.carved.contains_key(path) {
            return Coverage::Whole;
        }
        let mut pieces = Vec::new();
        let mut stack = vec![path.to_path_buf()];
        while let Some(folder) = stack.pop() {
            let Some(carved) = self.carved.get(&folder) else {
                continue;
            };
            pieces.push(Piece {
                path: folder.clone(),
                identity: carved.identity,
                kind: PieceKind::List,
            });
            for child in &carved.children {
                let path = folder.join(&child.name);
                match (child.state, child.identity) {
                    (ChildState::Carved, _) => stack.push(path),
                    (ChildState::Whole, Some(identity)) => pieces.push(Piece {
                        path,
                        identity,
                        kind: if child.kind == Kind::Dir {
                            PieceKind::Tree
                        } else {
                            PieceKind::File
                        },
                    }),
                    _ => {}
                }
            }
        }
        Coverage::Pieces(pieces)
    }

    /// Whether the grant for `root` reaches `path`, unless a deny covers it.
    /// It does not reach what lies in a folder that had to be taken out.
    #[cfg(any(windows, test))]
    pub(crate) fn reaches(&self, root: &Path, path: &Path) -> bool {
        path.starts_with(root)
            && !path
                .ancestors()
                .take_while(|folder| folder.starts_with(root))
                .any(|folder| self.excluded.contains(folder))
    }

    /// The folders granted entry by entry, with the number of grants each
    /// needs, in path order.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub(crate) fn split_folders(&self) -> BTreeMap<&Path, usize> {
        self.carved
            .iter()
            .map(|(path, carved)| {
                let whole = carved
                    .children
                    .iter()
                    .filter(|c| c.state == ChildState::Whole)
                    .count();
                (path.as_path(), whole + 1)
            })
            .collect()
    }

    pub(crate) fn denies(&self) -> &[DenyPattern] {
        &self.denies
    }

    fn is_denied(&self, path: &Path) -> bool {
        let text = crate::pathutil::to_match_string(path);
        self.denies.iter().any(|deny| deny.covers(&text))
    }

    /// Visit every file and folder the grants still reach.
    fn walk_allowed(
        &self,
        grants: &[PathBuf],
        budget: &mut Budget,
        each: &mut dyn FnMut(Seen<'_>) -> Result<(), ScanError>,
    ) -> Result<(), ScanError> {
        for root in self.outermost(grants) {
            let Ok(live) = self.live_at(root) else {
                continue;
            };
            each(Seen::Object(root))?;
            let mut stack = vec![(root.clone(), live)];
            while let Some((folder, live)) = stack.pop() {
                if self.excluded.contains(&folder) || self.is_kernel_dir(&folder) {
                    continue;
                }
                let listing = match fsops::open(&folder) {
                    Ok(Opened::Dir(listing)) => listing,
                    Ok(Opened::Closed(Closed::Reachable)) => {
                        each(Seen::Unlisted(&folder))?;
                        continue;
                    }
                    Ok(_) => continue,
                    Err(error) => {
                        return Err(ScanError::Read {
                            path: folder,
                            error,
                        });
                    }
                };
                let mut count = 0;
                let read = listing.for_each(&folder, |entry| {
                    count += 1;
                    budget.spend(&folder, count)?;
                    let Ok(next) = self.step(&live, &entry.name.to_string_lossy()) else {
                        return Ok(());
                    };
                    if entry.kind == Kind::Link {
                        return Ok(());
                    }
                    let path = folder.join(&entry.name);
                    each(Seen::Object(&path))?;
                    if entry.kind == Kind::Dir {
                        stack.push((path, next));
                    }
                    Ok(())
                })?;
                if let Err(error) = read {
                    return Err(ScanError::Read {
                        path: folder,
                        error,
                    });
                }
                budget.note(&folder, count);
            }
        }
        Ok(())
    }

    /// The denied file that `path` is a second name of.
    #[cfg(any(windows, test))]
    pub(crate) fn denied_name_of(&self, path: &Path) -> Option<&Path> {
        if self.linked.is_empty() {
            return None;
        }
        let object = fsops::object(&path.canonicalize().ok()?).ok()?;
        self.linked.get(&object.identity).map(PathBuf::as_path)
    }

    /// Visit every denied file and folder, and all that lies below one.
    /// Returns the folders that could not be listed.
    fn walk_denied(
        &self,
        budget: &mut Budget,
        each: &mut dyn FnMut(&Path) -> Result<(), ScanError>,
    ) -> Result<BTreeSet<PathBuf>, ScanError> {
        let mut unlisted = BTreeSet::new();
        let mut folders = Vec::new();
        for place in &self.denied {
            each(&place.path)?;
            if place.is_dir {
                folders.push(place.path.clone());
            }
        }
        while let Some(folder) = folders.pop() {
            if self.is_kernel_dir(&folder) {
                continue;
            }
            let listing = match fsops::open(&folder) {
                Ok(Opened::Dir(listing)) => listing,
                Ok(Opened::Gone) => continue,
                Ok(Opened::Closed(_)) => {
                    unlisted.insert(folder);
                    continue;
                }
                Err(error) => {
                    return Err(ScanError::Read {
                        path: folder,
                        error,
                    });
                }
            };
            let mut count = 0;
            let read = listing.for_each(&folder, |entry| {
                count += 1;
                budget.spend(&folder, count)?;
                if entry.kind == Kind::Link {
                    return Ok(());
                }
                let path = folder.join(&entry.name);
                each(&path)?;
                if entry.kind == Kind::Dir {
                    folders.push(path);
                }
                Ok(())
            })?;
            if let Err(error) = read {
                return Err(ScanError::Read {
                    path: folder,
                    error,
                });
            }
            budget.note(&folder, count);
        }
        Ok(unlisted)
    }

    /// Visit what the grant for `path` reaches. Returns the folders in it that
    /// cannot be listed, though the server could open files in them by name.
    #[cfg(windows)]
    pub(crate) fn each_allowed(
        &self,
        path: &Path,
        limits: ScanLimits,
        mut each: impl FnMut(&Path),
    ) -> Result<Vec<PathBuf>, ScanError> {
        let mut unlisted = Vec::new();
        self.walk_allowed(
            &[path.to_path_buf()],
            &mut Budget::new(limits),
            &mut |seen| {
                match seen {
                    Seen::Object(path) => each(path),
                    Seen::Unlisted(folder) => unlisted.push(folder.to_path_buf()),
                }
                Ok(())
            },
        )?;
        Ok(unlisted)
    }

    /// [`walk_denied`](Self::walk_denied) for whoever adds the grants.
    #[cfg(windows)]
    pub(crate) fn each_denied(
        &self,
        limits: ScanLimits,
        mut each: impl FnMut(&Path),
    ) -> Result<BTreeSet<PathBuf>, ScanError> {
        self.walk_denied(&mut Budget::new(limits), &mut |path| {
            each(path);
            Ok(())
        })
    }

    /// Refuse when a denied file has another name in the allowed ranges.
    /// The ranges are searched only if some denied file has two names.
    fn refuse_hard_links(
        &mut self,
        grants: &[PathBuf],
        budget: &mut Budget,
    ) -> Result<(), ScanError> {
        let (linked, unlisted) = self.second_names(grants, None, budget)?;
        self.unverified.extend(unlisted);
        self.unverified.extend(self.excluded.iter().cloned());
        self.linked = linked;
        Ok(())
    }

    /// Refuse when a file in one of `places`, which other rules than the
    /// denies close, has another name that stays readable in `grants`.
    /// `closed` tells whether those rules close a path. Returns the folders
    /// that could not be searched.
    #[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
    pub(crate) fn refuse_names_outside(
        &self,
        places: impl Iterator<Item = PathBuf>,
        grants: &[PathBuf],
        closed: &dyn Fn(&Path) -> bool,
        limits: ScanLimits,
    ) -> Result<BTreeSet<PathBuf>, ScanError> {
        let mut scan = Self {
            denies: self.denies.clone(),
            excluded: self.excluded.clone(),
            foreign: self.foreign.clone(),
            ..Self::default()
        };
        for place in places {
            scan.note_denied(place, 0)?;
        }
        let (_, unlisted) = scan.second_names(grants, Some(closed), &mut Budget::new(limits))?;
        scan.unverified.extend(unlisted);
        Ok(scan.unverified)
    }

    /// The files in the denied places that have more than one name, and the
    /// folders there that cannot be listed. An error when `grants` reach
    /// another name. With `closed`, only what it names counts as denied
    /// there, and it keeps other names closed as a deny does.
    fn second_names(
        &self,
        grants: &[PathBuf],
        closed: Option<&dyn Fn(&Path) -> bool>,
        budget: &mut Budget,
    ) -> Result<(HashMap<FileIdentity, PathBuf>, BTreeSet<PathBuf>), ScanError> {
        budget.restart();
        let mut linked: HashMap<FileIdentity, PathBuf> = HashMap::new();
        let unlisted = self.walk_denied(budget, &mut |path| {
            if let Some(object) = object_at(path)?
                && object.kind == Kind::File
                && object.links > 1
                && closed.is_none_or(|closed| closed(path))
            {
                linked.insert(object.identity, path.to_path_buf());
            }
            Ok(())
        })?;
        let Some(first) = linked.values().min().cloned() else {
            return Ok((linked, unlisted));
        };
        let closed = |path: &Path| closed.is_some_and(|closed| closed(path));
        budget.restart();
        // The index a listing reports can differ from the file's own on
        // stacked file systems, so every file is asked.
        self.walk_allowed(grants, budget, &mut |seen| {
            let path = match seen {
                Seen::Object(path) => path,
                Seen::Unlisted(folder) if closed(folder) => return Ok(()),
                Seen::Unlisted(folder) => {
                    return Err(ScanError::HiddenNames {
                        denied: first.clone(),
                        folder: folder.to_path_buf(),
                    });
                }
            };
            let Some(object) = object_at(path)? else {
                return Ok(());
            };
            match linked.get(&object.identity) {
                Some(denied) if !self.is_denied(path) && !closed(path) => {
                    Err(ScanError::HardLink {
                        denied: denied.clone(),
                        alias: path.to_path_buf(),
                    })
                }
                _ => Ok(()),
            }
        })?;
        Ok((linked, unlisted))
    }
}

/// What is at `path`, or `None` when it is gone.
fn object_at(path: &Path) -> Result<Option<fsops::Object>, ScanError> {
    match fsops::object(path) {
        Ok(object) => Ok(Some(object)),
        Err(e) if fsops::is_absent(&e) => Ok(None),
        Err(error) => Err(ScanError::Read {
            path: path.to_path_buf(),
            error,
        }),
    }
}

/// What a denied link leads to, if that is a file or folder of its own.
/// Pointing a denied name at a device such as `/dev/null` is a common way
/// to empty it, and must not deny the device.
fn denied_target(link: &Path) -> Option<PathBuf> {
    let target = std::fs::canonicalize(link).ok()?;
    let meta = std::fs::metadata(&target).ok()?;
    (meta.is_file() || meta.is_dir()).then_some(target)
}

#[cfg(test)]
mod tests;
