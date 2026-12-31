//! Seatbelt rules that keep the denied places of a version 4 worker closed.
//!
//! The last matching rule wins, so these come after every allow. A place is
//! matched by its path: a server that may write to a folder on the way
//! could rename it and read what is below under the new name. Folders whose
//! names a deny depends on can therefore be neither renamed nor removed.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::error::{SandboxStage, WardenError};
use crate::policy::isolation::carve::Scan;
use crate::policy::isolation::carve::pattern::{DenyPattern, DenyShape, Part};

pub(crate) const CLOSED: &str = "file-read* file-write* file-map-executable process-exec";

/// Escape a path for embedding in an SBPL string literal.
///
/// Only produces escapes that SBPL (TinyScheme) actually supports:
/// `\\`, `\"`, `\n`, `\r`, `\t`. Returns an error if the path contains
/// control characters that SBPL cannot represent (NUL or 0x01–0x1F
/// other than `\n`, `\r`, `\t`), since emitting unsupported escapes
/// would cause the sandbox rule to match a different path than intended.
pub(crate) fn escape_sbpl_path(path: &str) -> Result<String, WardenError> {
    let mut result = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if (c as u32) <= 0x1F || (c as u32) == 0x7F => {
                return Err(WardenError::sandbox_setup(
                    SandboxStage::Policy,
                    format!(
                        "escape_sbpl_path: path contains control character U+{:04X} \
                         which SBPL cannot represent",
                        c as u32
                    ),
                ));
            }
            c => result.push(c),
        }
    }
    Ok(result)
}

fn push_name(out: &mut String, name: &str, ignore_case: bool) {
    for c in name.chars() {
        if ignore_case && c.is_ascii_alphabetic() {
            out.push('[');
            out.push(c.to_ascii_lowercase());
            out.push(c.to_ascii_uppercase());
            out.push(']');
            continue;
        }
        if c.is_ascii_punctuation() && !matches!(c, '-' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
}

/// `*` and `?` in a name, neither of which reaches the next folder. A
/// letter with an accent can take several bytes, or be a plain letter and
/// the accent after it, so what is not ASCII may follow the one character
/// of a `?`.
fn push_glob(out: &mut String, name: &str, ignore_case: bool) {
    for piece in name.split_inclusive(['*', '?']) {
        push_name(out, piece.trim_end_matches(['*', '?']), ignore_case);
        if piece.ends_with('*') {
            out.push_str("[^/]*");
        } else if piece.ends_with('?') {
            out.push_str("[^/][^ -~]*");
        }
    }
}

/// The denied place and everything below it, as a regular expression.
fn regex(deny: &DenyPattern) -> String {
    let mut out = String::from("^/");
    let last = deny.parts().len().saturating_sub(1);
    for (index, part) in deny.parts().iter().enumerate() {
        match part {
            // Never the last one.
            Part::Any => {
                out.push_str("(.*/)?");
                continue;
            }
            Part::One => out.push_str("[^/]+"),
            Part::Name(name) => push_name(&mut out, name, deny.ignores_case()),
            Part::Glob(name) => push_glob(&mut out, name, deny.ignores_case()),
        }
        if index < last {
            out.push('/');
        }
    }
    out.push_str("(/.*)?$");
    out
}

/// The folders above the first wildcard, outermost first. For a deny
/// without one, those above the denied place.
fn named_folders(deny: &DenyPattern) -> Vec<PathBuf> {
    let names = deny.parts().iter().map_while(|part| match part {
        Part::Name(name) => Some(name),
        _ => None,
    });
    let mut path = PathBuf::from("/");
    let mut out: Vec<PathBuf> = names
        .map(|name| {
            path.push(name);
            path.clone()
        })
        .collect();
    if deny.shape() == DenyShape::Literal {
        out.pop();
    }
    out
}

fn text(path: &Path) -> Result<String, WardenError> {
    escape_sbpl_path(&path.to_string_lossy())
}

/// What a rule for `deny` applies to.
pub(crate) fn place_filter(deny: &DenyPattern) -> Result<String, WardenError> {
    let filter = format!("(regex \"{}\")", escape_sbpl_path(&regex(deny))?);
    if deny.shape() != DenyShape::Literal {
        return Ok(filter);
    }
    // The resolved spelling as it is, beside the one that ignores the case
    // of its letters.
    let path = escape_sbpl_path(&deny.pattern)?;
    Ok(format!("(subpath \"{path}\") {filter}"))
}

/// The rules for what `scan` found denied. `writable` are the ranges the
/// worker may write to, links resolved.
pub(crate) fn deny_rules(scan: &Scan, writable: &[PathBuf]) -> Result<String, WardenError> {
    let mut out = String::new();
    let mut fixed: BTreeSet<PathBuf> = BTreeSet::new();
    for deny in scan.denies() {
        out.push_str(&format!("(deny {CLOSED} {})\n", place_filter(deny)?));
        fixed.extend(named_folders(deny));
    }
    for folder in &scan.excluded {
        out.push_str(&format!(
            "(deny {CLOSED} (subpath \"{}\"))\n",
            text(folder)?
        ));
    }
    let found = scan
        .denied
        .iter()
        .filter(|place| scan.denies()[place.deny].shape() == DenyShape::MiddleName)
        .map(|place| &place.path)
        .chain(&scan.excluded);
    for place in found {
        fixed.extend(place.ancestors().skip(1).map(Path::to_path_buf));
    }
    for folder in fixed {
        if writable.iter().any(|range| folder.starts_with(range)) {
            out.push_str(&format!(
                "(deny file-write-unlink (literal \"{}\"))\n",
                text(&folder)?
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
