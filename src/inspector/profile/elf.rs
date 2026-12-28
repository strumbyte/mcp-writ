//! Which bytes of an ELF file are code, and whether all of them were decoded.

use crate::inspector::disasm::is_x86_entry_pattern;
use crate::inspector::slicer::ResolvedSyscall;
use crate::inspector::target::{
    AnalysisState, AnalysisTarget, CodeRegion, ElfClass, Endianness, Isa, ReasonCode, SyscallAbi,
};
use crate::inspector::text_section::section_bytes;
use goblin::elf::program_header::PT_LOAD;
use goblin::elf::section_header::{SHT_NOBITS, SHT_NULL};

use super::regions::{self, Region, clip};

/// Executable ranges recorded and decoded per file, and the bytes of their
/// names: thousands of headers can all index one long name.
const MAX_CODE_REGIONS: usize = 4096;
const MAX_CODE_REGION_NAME_BYTES: usize = 1 << 20;

/// Decode every executable section and resolve its syscalls.
///
/// Returns the target with its code regions recorded, the analysis state,
/// and the resolved sites. `Analyzed` means every executable byte of this
/// file was decoded, holds no syscall instruction, or is data by its section
/// header, which the detail then says; code that is known and was not decoded
/// is `Partial`.
pub(super) fn resolve_syscalls(
    elf_bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    mut target: AnalysisTarget,
) -> (AnalysisTarget, AnalysisState, Vec<ResolvedSyscall>) {
    let mut gaps = record_code_regions(elf, &mut target);
    if let Some(state) = unsupported_gate(&target) {
        return (target, state, Vec::new());
    }

    let mut order: Vec<usize> = (0..target.code_regions.len()).collect();
    order.sort_by_key(|&i| target.code_regions[i].file_offset);
    let mut decodable: Vec<Region<'_>> = Vec::new();
    let mut covered: Vec<(usize, usize)> = Vec::new();
    let mut malformed: Option<String> = None;
    let mut overlapping = 0usize;
    for index in order {
        let record = &mut target.code_regions[index];
        if record.size == 0 {
            record.analyzed = true;
            continue;
        }
        let bytes = match section_bytes(elf_bytes, record.file_offset, record.size) {
            Ok(bytes) => bytes,
            Err(e) => {
                malformed.get_or_insert_with(|| format!("{}: {e}", clip(&record.name)));
                continue;
            }
        };
        let start = record.file_offset as usize;
        // Crafted headers can point thousands of regions at the same bytes.
        // The later one is dropped whole: clipping it could start the decode
        // inside an instruction.
        if covered.last().is_some_and(|&(_, end)| start < end) {
            overlapping += 1;
            continue;
        }
        covered.push((start, start + bytes.len()));
        decodable.push(Region {
            index,
            vaddr: record.vaddr,
            bytes,
        });
    }

    if let Some(detail) = malformed {
        if decodable.is_empty() {
            let state = AnalysisState::failed(ReasonCode::MalformedInput, detail);
            return (target, state, Vec::new());
        }
        gaps.push(detail);
    }
    if overlapping > 0 {
        gaps.push(format!(
            "{overlapping} executable range(s) overlapping an earlier one were not decoded"
        ));
    }
    let undecoded = undecoded(elf_bytes, elf, &covered, target.isa);
    if undecoded.entries > 0 {
        gaps.push(format!(
            "{} possible syscall instruction(s) in executable segment bytes outside every section",
            undecoded.entries
        ));
    }
    let (mut state, syscalls) = regions::decode(&mut target, &decodable, gaps);
    if undecoded.data_bytes > 0 {
        let note = format!(
            "{} byte(s) of data sections are mapped executable and were not decoded",
            undecoded.data_bytes
        );
        regions::add_detail(&mut state, &note);
    }
    (target, state, syscalls)
}

/// Record the executable sections, or the executable segments when no
/// section header names any code. Returns the code that has no record.
fn record_code_regions(elf: &goblin::elf::Elf<'_>, target: &mut AnalysisTarget) -> Vec<String> {
    let mut gaps = Vec::new();
    let mut name_budget = MAX_CODE_REGION_NAME_BYTES;
    let mut skipped = 0usize;
    let mut record = |name: &str, file_offset, size, vaddr| {
        if target.code_regions.len() >= MAX_CODE_REGIONS {
            skipped += 1;
            return;
        }
        // Over-budget names are dropped whole rather than sliced —
        // metadata only, never an analyzer input.
        let name = if name.len() <= name_budget {
            name_budget -= name.len();
            name
        } else {
            name_budget = 0;
            ""
        };
        target.code_regions.push(CodeRegion {
            name: name.to_string(),
            file_offset,
            slice_offset: None,
            size,
            vaddr,
            analyzed: false,
        });
    };

    let mut sections = 0usize;
    let mut without_content = 0usize;
    for sh in elf.section_headers.iter().filter(|sh| sh.is_executable()) {
        if sh.sh_type == SHT_NOBITS {
            without_content += usize::from(sh.sh_size > 0);
            continue;
        }
        sections += 1;
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
        record(name, sh.sh_offset, sh.sh_size, sh.sh_addr);
    }
    if sections == 0 {
        let mut segments = 0usize;
        for (i, ph) in elf.program_headers.iter().enumerate() {
            if ph.p_type == PT_LOAD && ph.is_executable() && ph.p_filesz > 0 {
                segments += 1;
                record(
                    &format!("segment {i}"),
                    ph.p_offset,
                    ph.p_filesz,
                    ph.p_vaddr,
                );
            }
        }
        if segments > 0 {
            gaps.push(format!(
                "no section header marks code; {segments} executable segment(s) decoded without \
                 knowing where code starts"
            ));
        }
    }
    if skipped > 0 {
        gaps.push(format!("{skipped} executable range(s) past the bound"));
    }
    if without_content > 0 {
        gaps.push(format!(
            "{without_content} executable section(s) have no content in the file"
        ));
    }
    gaps
}

/// What executable segments map outside every decoded range.
#[derive(Debug, Default, PartialEq)]
struct Undecoded {
    /// Syscall instructions, by byte pattern, in bytes no section names.
    entries: usize,
    /// Bytes the section table marks as data.
    data_bytes: usize,
}

/// The section table is only a claim: the loader maps segments. Bytes that no
/// section names have no reason to hold a syscall instruction, so they are
/// searched. Linkers put read-only data next to the code, where the pattern
/// occurs by chance; those bytes are only counted.
fn undecoded(
    elf_bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    decoded: &[(usize, usize)],
    isa: Isa,
) -> Undecoded {
    let clamp = |v: u64| v.min(elf_bytes.len() as u64) as usize;
    let range = |offset: u64, size: u64| (clamp(offset), clamp(offset.saturating_add(size)));
    let mut mapped: Vec<(usize, usize)> = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD && ph.is_executable())
        .map(|ph| range(ph.p_offset, ph.p_filesz))
        .collect();
    mapped.sort_unstable();
    let code = decoded.iter().map(|&(start, end)| (start, end, false));
    let data = elf.section_headers.iter().filter_map(|sh| {
        let (start, end) = range(sh.sh_offset, sh.sh_size);
        let named = !matches!(sh.sh_type, SHT_NULL | SHT_NOBITS) && !sh.is_executable();
        (named && start < end).then_some((start, end, true))
    });
    let mut sections: Vec<(usize, usize, bool)> = code.chain(data).collect();
    sections.sort_unstable();

    // `at` never moves back, so each byte is counted once however many
    // segments map it or sections name it.
    let mut found = Undecoded::default();
    let mut at = 0usize;
    let mut sections = sections.into_iter().peekable();
    for (start, end) in mapped {
        at = at.max(start);
        while at < end {
            while sections.next_if(|s| s.1 <= at).is_some() {}
            let (gap_end, next, is_data) = match sections.peek() {
                Some(&(s, e, is_data)) if s < end => (s.max(at), e.min(end), is_data),
                _ => (end, end, false),
            };
            found.entries += count_entries(elf_bytes, at, gap_end, isa);
            if is_data {
                found.data_bytes += next - gap_end;
            }
            at = next;
        }
    }
    found
}

/// Syscall-instruction patterns that start in `start..end`.
fn count_entries(bytes: &[u8], start: usize, end: usize, isa: Isa) -> usize {
    match isa {
        Isa::X86_64 => bytes[start..(end + 1).min(bytes.len())]
            .windows(2)
            .filter(|w| is_x86_entry_pattern(w))
            .count(),
        // `svc #imm16`; instructions are 4-byte aligned in the file too,
        // because a segment keeps its offset congruent to its address.
        _ => bytes[start.next_multiple_of(4).min(end)..end]
            .as_chunks()
            .0
            .iter()
            .filter(|w| u32::from_le_bytes(**w) & 0xFFE0_001F == 0xD400_0001)
            .count(),
    }
}

/// Returns the `Unsupported`/`NotApplicable` state when the target cannot be
/// decoded by this build, or `None` when a Linux syscall analysis applies.
fn unsupported_gate(target: &AnalysisTarget) -> Option<AnalysisState> {
    // Only ELF64 little-endian is wired to decoder backends today.
    if target.elf_class != Some(ElfClass::Elf64) || target.endianness != Endianness::Little {
        return Some(AnalysisState::unsupported(
            ReasonCode::UnsupportedVariant,
            format!(
                "class={} endianness={}",
                target.elf_class.map(|c| c.as_str()).unwrap_or("unknown"),
                target.endianness.as_str()
            ),
        ));
    }

    match target.isa {
        Isa::X86_64 | Isa::AArch64 => match target.abi {
            SyscallAbi::Linux => None,
            SyscallAbi::Unknown => Some(AnalysisState::unsupported(
                ReasonCode::UnknownAbi,
                format!(
                    "{} ELF with non-Linux/unknown EI_OSABI; syscall numbers not \
                     mapped to Linux names",
                    target.isa.as_str()
                ),
            )),
            // An ELF carrying a Darwin-identified ABI (e.g. embedded slice
            // metadata) has no ELF/Darwin convention to decode against.
            SyscallAbi::Darwin => Some(AnalysisState::unsupported(
                ReasonCode::UnknownAbi,
                format!(
                    "{} ELF with Darwin ABI identification; no ELF/Darwin syscall \
                     convention exists",
                    target.isa.as_str()
                ),
            )),
        },
        Isa::Other | Isa::Unknown => Some(AnalysisState::unsupported(
            ReasonCode::UnsupportedIsa,
            format!(
                "e_machine={} has no decoder backend",
                target
                    .machine
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::target::{AnalysisStatus, BinaryFormat};

    /// Minimal ELF64 (LE, x86-64) with two executable PROGBITS sections
    /// whose names come from one shared shstrtab, plus the null and
    /// shstrtab headers goblin needs to parse it.
    fn elf64_with_two_exec_sections(name1: &[u8], name2: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        // e_ident: magic, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, OSABI none
        buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&2u16.to_le_bytes()); // e_type: ET_EXEC
        buf.extend_from_slice(&62u16.to_le_bytes()); // e_machine: EM_X86_64
        buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff (patched below)
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&4u16.to_le_bytes()); // e_shnum
        buf.extend_from_slice(&3u16.to_le_bytes()); // e_shstrndx

        let strtab_off = buf.len() as u64;
        let mut strtab = vec![0u8];
        let name1_off = strtab.len() as u32;
        strtab.extend_from_slice(name1);
        strtab.push(0);
        let name2_off = strtab.len() as u32;
        strtab.extend_from_slice(name2);
        strtab.push(0);
        let strtab_len = strtab.len() as u64;
        buf.extend_from_slice(&strtab);

        let shoff = buf.len() as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());

        let mut push_sh = |name: u32, sh_type: u32, flags: u64, off: u64, size: u64| {
            buf.extend_from_slice(&name.to_le_bytes()); // sh_name
            buf.extend_from_slice(&sh_type.to_le_bytes()); // sh_type
            buf.extend_from_slice(&flags.to_le_bytes()); // sh_flags
            buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
            buf.extend_from_slice(&off.to_le_bytes()); // sh_offset
            buf.extend_from_slice(&size.to_le_bytes()); // sh_size
            buf.extend_from_slice(&0u32.to_le_bytes()); // sh_link
            buf.extend_from_slice(&0u32.to_le_bytes()); // sh_info
            buf.extend_from_slice(&1u64.to_le_bytes()); // sh_addralign
            buf.extend_from_slice(&0u64.to_le_bytes()); // sh_entsize
        };
        const SHT_PROGBITS: u32 = 1;
        const SHT_STRTAB: u32 = 3;
        // goblin's `is_executable` requires SHF_ALLOC | SHF_EXECINSTR.
        const SHF_ALLOC_EXEC: u64 = 0x6;
        push_sh(0, 0, 0, 0, 0); // null section
        push_sh(name1_off, SHT_PROGBITS, SHF_ALLOC_EXEC, strtab_off, 16);
        push_sh(name2_off, SHT_PROGBITS, SHF_ALLOC_EXEC, strtab_off, 16);
        push_sh(0, SHT_STRTAB, 0, strtab_off, strtab_len);
        buf
    }

    fn linux_x86_target() -> AnalysisTarget {
        AnalysisTarget {
            format: BinaryFormat::Elf,
            isa: Isa::X86_64,
            abi: SyscallAbi::Linux,
            endianness: Endianness::Little,
            elf_class: Some(ElfClass::Elf64),
            slice: None,
            machine: Some(62),
            slices: Vec::new(),
            platform: None,
            code_regions: Vec::new(),
        }
    }

    #[test]
    fn section_name_budget_drops_oversized_names_whole() {
        // The aggregate name budget is 1 MiB: the first 700 KiB name
        // fits, the second does not — it must be dropped whole, never
        // sliced mid-name or duplicated per region.
        let big1 = "A".repeat(700 * 1024);
        let big2 = "B".repeat(700 * 1024);
        let elf = elf64_with_two_exec_sections(big1.as_bytes(), big2.as_bytes());
        let parsed = goblin::elf::Elf::parse(&elf).expect("test ELF parses");
        let (target, _state, _sites) = resolve_syscalls(&elf, &parsed, linux_x86_target());
        assert_eq!(target.code_regions.len(), 2);
        assert_eq!(target.code_regions[0].name, big1);
        assert!(
            target.code_regions[1].name.is_empty(),
            "over-budget name must be dropped, got {} bytes",
            target.code_regions[1].name.len()
        );
    }

    #[test]
    fn section_name_budget_keeps_small_names() {
        let elf = elf64_with_two_exec_sections(b".text.exec", b".init");
        let parsed = goblin::elf::Elf::parse(&elf).expect("test ELF parses");
        let (target, _state, _sites) = resolve_syscalls(&elf, &parsed, linux_x86_target());
        assert_eq!(target.code_regions.len(), 2);
        assert_eq!(target.code_regions[0].name, ".text.exec");
        assert_eq!(target.code_regions[1].name, ".init");
    }

    const X: u32 = 5; // PF_R | PF_X
    /// `mov eax, 1; syscall`
    const WRITE: [u8; 7] = [0xB8, 1, 0, 0, 0, 0x0F, 0x05];

    /// ELF64 with `code` at offset 0x200, whose segments are
    /// `(p_type, p_flags, offset, size)` and whose sections are
    /// `(name, sh_type, sh_flags, offset, size)`. No sections, no table.
    fn image(
        segments: &[(u32, u32, u64, u64)],
        sections: &[(&str, u32, u64, u64, u64)],
        code: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 0x200];
        buf[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&(segments.len() as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        for (i, (p_type, flags, off, size)) in segments.iter().enumerate() {
            let at = 64 + i * 56;
            buf[at..at + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            for (field, value) in [(8, off), (16, off), (24, off), (32, size), (40, size)] {
                buf[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        buf.extend_from_slice(code);
        if sections.is_empty() {
            return buf;
        }
        let names_at = buf.len() as u64;
        let mut names = vec![0u8];
        let mut table = vec![(0u32, 0u32, 0u64, 0u64, 0u64)];
        for (name, sh_type, flags, off, size) in sections {
            table.push((names.len() as u32, *sh_type, *flags, *off, *size));
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        table.push((0, 3, 0, names_at, names.len() as u64));
        buf.extend_from_slice(&names);
        let shoff = buf.len() as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[60..62].copy_from_slice(&(table.len() as u16).to_le_bytes());
        buf[62..64].copy_from_slice(&(table.len() as u16 - 1).to_le_bytes());
        for (name, sh_type, flags, off, size) in table {
            let mut sh = [0u8; 64];
            sh[..4].copy_from_slice(&name.to_le_bytes());
            sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
            for (field, value) in [(8, flags), (16, off), (24, off), (32, size)] {
                sh[field..field + 8].copy_from_slice(&value.to_le_bytes());
            }
            buf.extend_from_slice(&sh);
        }
        buf
    }

    fn resolve(elf: &[u8]) -> (AnalysisTarget, AnalysisState, Vec<ResolvedSyscall>) {
        let parsed = goblin::elf::Elf::parse(elf).expect("test ELF parses");
        resolve_syscalls(elf, &parsed, linux_x86_target())
    }

    fn assert_partial(state: &AnalysisState, needle: &str) {
        assert_eq!(state.reason, Some(ReasonCode::PartialCoverage), "{state:?}");
        let detail = state.detail.as_deref().unwrap_or_default();
        assert!(detail.contains(needle), "{detail}");
    }

    #[test]
    fn every_executable_section_is_decoded() {
        let code = [WRITE, WRITE, WRITE].concat();
        let elf = image(
            &[(PT_LOAD, X, 0x200, 21)],
            // Out of file order, and only one is called .text.
            &[
                (".fini", 1, 6, 0x20E, 7),
                (".init", 1, 6, 0x200, 7),
                (".text", 1, 6, 0x207, 7),
            ],
            &code,
        );
        let (target, state, sites) = resolve(&elf);
        assert_eq!(state, AnalysisState::analyzed());
        assert!(target.code_regions.iter().all(|r| r.analyzed));
        let at: Vec<u64> = sites.iter().map(|s| s.site.address).collect();
        assert_eq!(at, [0x205, 0x20C, 0x213]);
    }

    #[test]
    fn code_without_section_headers_is_decoded_but_partial() {
        let elf = image(&[(PT_LOAD, X, 0x200, 7)], &[], &WRITE);
        let (target, state, sites) = resolve(&elf);
        assert_partial(&state, "no section header marks code");
        assert_eq!(target.code_regions[0].name, "segment 0");
        assert_eq!(sites[0].syscall_name.as_deref(), Some("write"));
    }

    #[test]
    fn syscall_in_a_segment_outside_its_sections_is_partial() {
        let code = [WRITE, WRITE].concat();
        let sections = [(".text", 1, 6, 0x200, 7), (".rodata", 1, 2, 0x207, 7)];
        // Repeated segments must not count the same bytes again.
        let segments = [(PT_LOAD, X, 0x200, 14), (PT_LOAD, X, 0x200, 14)];
        let (_, state, sites) = resolve(&image(&segments, &sections[..1], &code));
        assert_eq!(sites.len(), 1);
        assert_partial(&state, "1 possible syscall instruction(s) in executable");

        // A section that says data: matches there are chance, so only noted.
        let (_, state, sites) = resolve(&image(&segments, &sections, &code));
        assert_eq!(sites.len(), 1);
        assert_eq!(state.status, AnalysisStatus::Analyzed);
        let detail = state.detail.as_deref().unwrap_or_default();
        assert!(detail.starts_with("7 byte(s) of data sections"), "{detail}");

        // The same bytes in a segment without execute permission are data.
        let segments = [(PT_LOAD, X, 0x200, 7), (PT_LOAD, 4, 0x207, 7)];
        let (_, state, _) = resolve(&image(&segments, &sections, &code));
        assert_eq!(state, AnalysisState::analyzed());
    }

    #[test]
    fn unreadable_or_overlapping_code_is_partial() {
        let segments = [(PT_LOAD, X, 0x200, 7)];
        let text = (".text", 1, 6, 0x200, 7);
        let beyond = (".init", 1, 6, 0x9000, 7);
        let (_, state, sites) = resolve(&image(&segments, &[text, beyond], &WRITE));
        assert_eq!(sites.len(), 1);
        assert_partial(&state, ".init: ");

        let inside = (".fini", 1, 6, 0x202, 2);
        let (_, state, _) = resolve(&image(&segments, &[text, inside], &WRITE));
        assert_partial(&state, "1 executable range(s) overlapping");

        let bss = (".jit", SHT_NOBITS, 7, 0x200, 0x1000);
        let (_, state, _) = resolve(&image(&segments, &[text, bss], &WRITE));
        assert_partial(&state, "1 executable section(s) have no content");
    }

    #[test]
    fn aarch64_entries_outside_sections_match_aligned_words_only() {
        let svc = 0xD400_0001u32.to_le_bytes();
        let mut bytes = svc.to_vec();
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&svc);
        assert_eq!(count_entries(&bytes, 0, bytes.len(), Isa::AArch64), 1);
        assert_eq!(count_entries(&bytes, 1, bytes.len(), Isa::AArch64), 0);
        assert_eq!(count_entries(&bytes, 3, 3, Isa::AArch64), 0);
    }
}
