//! Header checks that run before `goblin` parses a binary.
//!
//! The file-size cap does not bound the work of a parse: goblin follows
//! counts, offsets, and lengths taken from the file, so a small or sparse
//! file can make it allocate gigabytes or read one region once per header.
//! Each check reads only fixed-size headers and refuses a layout that costs
//! more than the file it describes. No linker writes such a file and the
//! platform loaders reject most of them, so a refusal is a parse error, not
//! a partial result. A header that cannot be read is left to goblin, which
//! fails on it before reaching the work bounded here.

use goblin::container::Ctx;
use goblin::elf::dynamic::Dynamic;
use goblin::elf::program_header::{PT_DYNAMIC, PT_INTERP, ProgramHeader};
use goblin::elf::section_header::{SHN_XINDEX, SHT_SYMTAB, SectionHeader};
use goblin::elf::{Elf, dynamic};
use goblin::mach::MachO;
use goblin::mach::load_command as lc;

use crate::error::InspectorError;

/// Entries in all string tables goblin indexes. It keeps 24 bytes for each,
/// and a run of NULs makes every byte an entry. A 512 MiB binary with
/// 60-byte symbol names stays below this.
const MAX_STRING_TABLE_ENTRIES: usize = 8 * 1024 * 1024;

/// Dynamic entries times program headers: goblin maps each dynamic address
/// through the whole program header table. Real files stay in the thousands.
const MAX_DYNAMIC_LOOKUPS: usize = 64 * 1024 * 1024;

fn refuse(detail: impl Into<String>) -> InspectorError {
    InspectorError::ParseError(detail.into())
}

/// `goblin::elf::Elf::parse` behind the size checks.
pub(crate) fn parse_elf(bytes: &[u8]) -> Result<Elf<'_>, InspectorError> {
    check_elf(bytes)?;
    Elf::parse(bytes).map_err(|e| InspectorError::ParseError(format!("{e}")))
}

/// `goblin::mach::MachO::parse` behind the layout checks.
pub(crate) fn parse_macho(bytes: &[u8]) -> Result<MachO<'_>, InspectorError> {
    check_macho(bytes)?;
    MachO::parse(bytes, 0).map_err(|e| InspectorError::ParseError(format!("{e}")))
}

fn check_elf(bytes: &[u8]) -> Result<(), InspectorError> {
    let Ok(header) = Elf::parse_header(bytes) else {
        return Ok(());
    };
    let (Ok(container), Ok(endian)) = (header.container(), header.endianness()) else {
        return Ok(());
    };
    let ctx = Ctx::new(container, endian);
    let Ok(segments) =
        ProgramHeader::parse(bytes, header.e_phoff as usize, header.e_phnum as usize, ctx)
    else {
        return Ok(());
    };
    // Every PT_INTERP is read in full.
    let interp_bytes = segments
        .iter()
        .filter(|p| p.p_type == PT_INTERP)
        .fold(0u64, |sum, p| sum.saturating_add(p.p_filesz));
    if interp_bytes > bytes.len() as u64 {
        return Err(refuse("ELF interpreter segments exceed the file size"));
    }

    let mut table = StringTables { bytes, entries: 0 };
    let Ok(sections) =
        SectionHeader::parse(bytes, header.e_shoff as usize, header.e_shnum as usize, ctx)
    else {
        return Ok(());
    };
    let names = match header.e_shstrndx as usize {
        idx if idx == SHN_XINDEX as usize => sections.first().map_or(0, |s| s.sh_link as usize),
        idx => idx,
    };
    let symbol_names = sections
        .iter()
        .rfind(|s| s.sh_type == SHT_SYMTAB)
        .map(|s| s.sh_link as usize);
    for section in [Some(names), symbol_names]
        .into_iter()
        .flatten()
        .filter_map(|idx| sections.get(idx))
    {
        table.count(section.sh_offset, section.sh_size)?;
    }

    // Goblin reads the first PT_DYNAMIC only.
    let Some(dynamic) = segments.iter().find(|p| p.p_type == PT_DYNAMIC) else {
        return Ok(());
    };
    let entry_size = if container.is_big() {
        dynamic::dyn64::SIZEOF_DYN
    } else {
        dynamic::dyn32::SIZEOF_DYN
    };
    let entries = (dynamic.p_filesz.min(bytes.len() as u64) as usize) / entry_size;
    if entries.saturating_mul(segments.len()) > MAX_DYNAMIC_LOOKUPS {
        return Err(refuse(format!(
            "ELF dynamic section of {entries} entries with {} program headers is too large \
             to analyze",
            segments.len()
        )));
    }
    if let Ok(Some(parsed)) = Dynamic::parse(bytes, &segments, ctx) {
        table.count(parsed.info.strtab as u64, parsed.info.strsz as u64)?;
    }
    Ok(())
}

struct StringTables<'a> {
    bytes: &'a [u8],
    entries: usize,
}

impl StringTables<'_> {
    /// Add the entries of the table at `offset`. An out-of-range table adds
    /// none: goblin rejects it. A table small enough to stay under the bound
    /// whatever it holds is not read.
    fn count(&mut self, offset: u64, size: u64) -> Result<(), InspectorError> {
        let range = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(size).ok())
            .and_then(|(start, len)| Some(start..start.checked_add(len)?));
        if let Some(table) = range.and_then(|r| self.bytes.get(r)) {
            self.entries += match table.len() {
                len if self.entries + len < MAX_STRING_TABLE_ENTRIES => len + 1,
                _ => table.iter().filter(|b| **b == 0).count() + 1,
            };
        }
        if self.entries > MAX_STRING_TABLE_ENTRIES {
            return Err(refuse(format!(
                "ELF string tables hold more than {MAX_STRING_TABLE_ENTRIES} entries"
            )));
        }
        Ok(())
    }
}

/// Require each load command to contain what it declares: a dylib or rpath
/// name and the section table of a segment. dyld demands the same. Goblin
/// does not look at `cmdsize`, so many small commands could otherwise share
/// one large name or one large section table.
fn check_macho(bytes: &[u8]) -> Result<(), InspectorError> {
    const MH_MAGIC: u32 = 0xfeed_face;
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    let read = |at: usize, little: bool| -> Option<u32> {
        let raw = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    let Some((little, is_64)) =
        [true, false]
            .into_iter()
            .find_map(|little| match read(0, little)? {
                MH_MAGIC => Some((little, false)),
                MH_MAGIC_64 => Some((little, true)),
                _ => None,
            })
    else {
        return Ok(());
    };
    let mut at = if is_64 { 32usize } else { 28 };
    let count = read(16, little).unwrap_or(0);
    for index in 0..count {
        let (Some(cmd), Some(size)) = (read(at, little), read(at + 4, little)) else {
            return Ok(());
        };
        let malformed = |what: &str| Err(refuse(format!("Mach-O load command {index}: {what}")));
        let Some(end) = at.checked_add(size as usize).filter(|e| *e <= bytes.len()) else {
            return malformed("extends past the end of the file");
        };
        if size < 8 {
            return malformed("is smaller than its own header");
        }
        match cmd {
            lc::LC_LOAD_DYLIB
            | lc::LC_ID_DYLIB
            | lc::LC_LOAD_WEAK_DYLIB
            | lc::LC_REEXPORT_DYLIB
            | lc::LC_LAZY_LOAD_DYLIB
            | lc::LC_LOAD_UPWARD_DYLIB
            | lc::LC_RPATH => {
                let name = read(at + 8, little)
                    .and_then(|offset| at.checked_add(offset as usize))
                    .and_then(|start| bytes.get(start..end));
                if !name.is_some_and(|n| n.contains(&0)) {
                    return malformed("name is not terminated inside the command");
                }
            }
            lc::LC_SEGMENT | lc::LC_SEGMENT_64 => {
                let (nsects_at, header, section) = if cmd == lc::LC_SEGMENT_64 {
                    (64, 72u64, 80u64)
                } else {
                    (48, 56, 68)
                };
                let nsects = u64::from(read(at + nsects_at, little).unwrap_or(0));
                if header + nsects * section > u64::from(size) {
                    return malformed("sections do not fit in the segment command");
                }
            }
            _ => {}
        }
        at = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
