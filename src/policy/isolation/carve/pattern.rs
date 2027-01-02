//! Deny patterns, matched one path component at a time so that a tree walk
//! carries the match state down instead of comparing whole paths.
//!
//! `*` stands for one component and `**` for any number of them. In a longer
//! name, `*` stands for any characters and `?` for one. A trailing `/**`
//! adds nothing: denying a place denies everything below it.

use crate::execution::TargetOs;
use crate::pathutil::wildcard_name_matches;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Name(String),
    /// A name with a wildcard in it: `*.pem`.
    Glob(String),
    One,
    Any,
}

/// The positions of a pattern a walk has reached, one bit each.
pub(crate) type State = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DenyPattern {
    /// The rule as the policy spells it.
    pub(crate) spelling: String,
    /// The absolute pattern: links in the part before the first wildcard
    /// are resolved.
    pub(crate) pattern: String,
    parts: Vec<Part>,
    ignore_case: bool,
}

/// When a deny also holds for places that appear after the launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DenyShape {
    /// No wildcard.
    Literal,
    /// Only the last name decides: `/**/.env`, `/dir/*.pem`.
    LastName,
    /// The name of a folder on the way decides too: `/**/secrets/*`.
    MiddleName,
}

fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// The place a pattern without wildcards names, spelled as the walk and the
/// grants spell it: canonical paths start with `\\?\` on Windows.
pub(super) fn native_path(pattern: &str) -> std::path::PathBuf {
    if cfg!(windows) {
        format!(r"\\?\{}", pattern.replace('/', r"\")).into()
    } else {
        pattern.into()
    }
}

impl DenyPattern {
    /// `pattern` is absolute and uses `/`.
    pub(crate) fn new(spelling: &str, pattern: &str, os: TargetOs) -> Result<Self, String> {
        let mut parts: Vec<Part> = Vec::new();
        for component in components(pattern) {
            let part = match component {
                "*" => Part::One,
                "**" => Part::Any,
                name if name.contains(['*', '?']) => Part::Glob(name.to_string()),
                name => Part::Name(name.to_string()),
            };
            // `**/**` says no more than `**`.
            if part != Part::Any || parts.last() != Some(&Part::Any) {
                parts.push(part);
            }
        }
        while parts.last() == Some(&Part::Any) {
            parts.pop();
        }
        Self::from_parts(spelling, pattern, parts, os)
    }

    /// The deny of one place that exists: no name in `path` is a wildcard.
    pub(super) fn literal(path: &str, os: TargetOs) -> Result<Self, String> {
        let names = components(path).map(|name| Part::Name(name.to_string()));
        Self::from_parts(path, path, names.collect(), os)
    }

    fn from_parts(
        spelling: &str,
        pattern: &str,
        parts: Vec<Part>,
        os: TargetOs,
    ) -> Result<Self, String> {
        if parts.len() >= State::BITS as usize {
            return Err(format!(
                "deny path '{spelling}' has more than {} components",
                State::BITS - 1
            ));
        }
        Ok(Self {
            spelling: spelling.to_string(),
            pattern: pattern.to_string(),
            parts,
            ignore_case: os.paths_case_insensitive(),
        })
    }

    /// Resolve `spelling` on this machine.
    pub(crate) fn resolve(spelling: &str) -> Result<Self, String> {
        let parts = crate::fsoverlap::resolve_deny_names_parts(spelling)
            .ok_or_else(|| format!("deny path '{spelling}' cannot be resolved"))?;
        let mut pattern = crate::pathutil::to_match_string(&parts.literal_prefix);
        if let Some(suffix) = parts.wildcard_suffix {
            pattern.push('/');
            if cfg!(windows) {
                pattern.push_str(&suffix.replace('\\', "/"));
            } else {
                pattern.push_str(&suffix);
            }
        }
        Self::new(spelling, &pattern, TargetOs::host())
    }

    #[cfg(unix)]
    pub(crate) fn parts(&self) -> &[Part] {
        &self.parts
    }

    #[cfg(unix)]
    pub(crate) fn ignores_case(&self) -> bool {
        self.ignore_case
    }

    pub(crate) fn shape(&self) -> DenyShape {
        match self
            .parts
            .iter()
            .position(|part| !matches!(part, Part::Name(_)))
        {
            None => DenyShape::Literal,
            // `/**/.env`: nothing but the last name is compared. `/dir/*`
            // depends on the name `dir`, but a rename of `dir` is what the
            // literal prefix rules guard against.
            Some(first) if first + 1 >= self.parts.len() => DenyShape::LastName,
            Some(first) if first + 2 == self.parts.len() && self.parts[first] == Part::Any => {
                DenyShape::LastName
            }
            Some(_) => DenyShape::MiddleName,
        }
    }

    fn close(&self, mut state: State) -> State {
        for (index, part) in self.parts.iter().enumerate() {
            if state & (1 << index) != 0 && *part == Part::Any {
                state |= 1 << (index + 1);
            }
        }
        state
    }

    pub(crate) fn start(&self) -> State {
        self.close(1)
    }

    pub(crate) fn step(&self, state: State, name: &str) -> State {
        let mut next = 0;
        for (index, part) in self.parts.iter().enumerate() {
            if state & (1 << index) == 0 {
                continue;
            }
            match part {
                Part::Any => next |= 1 << index,
                Part::One => next |= 1 << (index + 1),
                Part::Name(expected) if self.same_name(expected, name) => next |= 1 << (index + 1),
                Part::Glob(pattern)
                    if wildcard_name_matches(pattern, name, self.ignore_case, false) =>
                {
                    next |= 1 << (index + 1);
                }
                Part::Name(_) | Part::Glob(_) => {}
            }
        }
        self.close(next)
    }

    pub(crate) fn accepts(&self, state: State) -> bool {
        state & (1 << self.parts.len()) != 0
    }

    pub(super) fn same_name(&self, a: &str, b: &str) -> bool {
        if self.ignore_case {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    /// The one child a folder in `state` must not gain: the next name of a
    /// deny without wildcards.
    pub(super) fn awaited_name(&self, state: State) -> Option<&str> {
        if self.shape() != DenyShape::Literal {
            return None;
        }
        match self.parts.get(state.trailing_zeros() as usize) {
            Some(Part::Name(name)) => Some(name),
            _ => None,
        }
    }

    /// Whether every child of a folder in `state` is denied, by a pattern
    /// such as `/dir/*` whose folder is spelled out.
    pub(super) fn denies_all_children(&self, state: State) -> bool {
        let last = self.parts.len().wrapping_sub(1);
        self.parts.get(last) == Some(&Part::One)
            && state & (1 << last) != 0
            && self.parts[..last]
                .iter()
                .all(|part| matches!(part, Part::Name(_)))
    }

    /// Whether the pattern denies `path` or a folder above it.
    pub(crate) fn covers(&self, path: &str) -> bool {
        let mut state = self.start();
        if self.accepts(state) {
            return true;
        }
        for name in components(path) {
            state = self.step(state, name);
            if self.accepts(state) {
                return true;
            }
            if state == 0 {
                return false;
            }
        }
        false
    }

    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn covers_path(&self, path: &std::path::Path) -> bool {
        self.covers(&crate::pathutil::to_match_string(path))
    }

    /// The state after the folders of `path`, `None` once nothing below it
    /// can match, or `Err` when `path` is itself denied.
    pub(super) fn descend(&self, path: &str) -> Result<Option<State>, ()> {
        let mut state = self.start();
        if self.accepts(state) {
            return Err(());
        }
        for name in components(path) {
            state = self.step(state, name);
            if self.accepts(state) {
                return Err(());
            }
            if state == 0 {
                return Ok(None);
            }
        }
        Ok(Some(state))
    }
}
