//! Decoding of executable regions, shared by the ELF and Mach-O paths.

use crate::inspector::disasm::{MAX_NONSTANDARD_SVC, MAX_SYSCALL_SITES};
use crate::inspector::slicer::{self, ResolvedSyscall};
use crate::inspector::target::{AnalysisState, AnalysisTarget, Isa, ReasonCode, SyscallAbi};

/// One executable byte range to decode.
pub(super) struct Region<'a> {
    /// Position of its record in `AnalysisTarget::code_regions`.
    pub index: usize,
    pub vaddr: u64,
    pub bytes: &'a [u8],
}

/// Decode `regions` under the target's ISA and ABI, flag each record that
/// decoded completely, and state how much of the code was covered.
///
/// `gaps` names executable code the caller already knows is not in
/// `regions`; any entry makes the state `Partial`. The site bound is per
/// analysis, so the regions share it: a region past it is never decoded and
/// keeps `analyzed: false`.
pub(super) fn decode(
    target: &mut AnalysisTarget,
    regions: &[Region<'_>],
    mut gaps: Vec<String>,
) -> (AnalysisState, Vec<ResolvedSyscall>) {
    let mut syscalls: Vec<ResolvedSyscall> = Vec::new();
    let mut nonstandard: Vec<(u64, Option<u16>)> = Vec::new();
    let (mut words, mut trailing, mut hidden, mut compat) = (0u64, 0u64, 0u64, 0u64);
    let mut first_gap: Option<String> = None;
    let (mut sites_cut, mut aux_cut) = (false, false);

    for region in regions {
        let (resolved, scan) = match target.isa {
            Isa::X86_64 => slicer::resolve_syscalls(region.bytes, region.vaddr),
            Isa::AArch64 => {
                slicer::resolve_syscalls_aarch64(region.bytes, region.vaddr, target.abi)
            }
            // The callers' gates pass only the ISAs above.
            Isa::Other | Isa::Unknown => {
                let state = AnalysisState::failed(
                    ReasonCode::UnsupportedIsa,
                    "decoder gate passed an ISA with no backend",
                );
                return (state, Vec::new());
            }
        };
        let room = MAX_SYSCALL_SITES - syscalls.len();
        sites_cut |= scan.site_truncated || resolved.len() > room;
        syscalls.extend(resolved.into_iter().take(room));
        let room = MAX_NONSTANDARD_SVC - nonstandard.len();
        aux_cut |= scan.aux_truncated || scan.nonstandard_svc.len() > room;
        nonstandard.extend(scan.nonstandard_svc.iter().copied().take(room));

        let record = &mut target.code_regions[region.index];
        record.analyzed = scan.is_complete();
        if let Some(offset) = scan.first_uninterpreted {
            first_gap.get_or_insert_with(|| format!("{}+0x{offset:x}", clip(&record.name)));
        }
        words += scan.uninterpreted_words;
        hidden += scan.hidden_entries;
        trailing += scan.trailing_bytes;
        compat += scan.compat_entries;
        if sites_cut {
            break;
        }
    }

    let at = first_gap.map_or_else(String::new, |f| format!(" (first at {f})"));
    if hidden > 0 {
        gaps.push(format!(
            "{hidden} possible syscall instruction(s) next to bytes that do not decode{at}"
        ));
    }
    if words > 0 || trailing > 0 {
        gaps.push(format!(
            "{words} word(s) not decoded{at}, {trailing} trailing byte(s)"
        ));
    }
    if compat > 0 {
        gaps.push(format!(
            "{compat} int 0x80/sysenter instruction(s) use the 32-bit syscall numbers and were \
             not resolved"
        ));
    }
    if sites_cut {
        gaps.push(format!(
            "syscall-site bound reached ({} site(s) retained)",
            syscalls.len()
        ));
    }

    let mut state = if gaps.is_empty() {
        AnalysisState::analyzed()
    } else {
        gaps.push("the syscall list is a lower bound".to_string());
        AnalysisState::partial(gaps.join("; "))
    };
    if regions.is_empty() && gaps.is_empty() {
        add_detail(&mut state, "no executable code regions present");
    }
    if aux_cut {
        // Auxiliary diagnostics are not findings: a cut list is a detail,
        // not a partial analysis.
        add_detail(
            &mut state,
            "auxiliary nonstandard-svc diagnostic bound reached; the list is a subset",
        );
    }
    if !nonstandard.is_empty() {
        add_detail(&mut state, &nonstandard_note(&nonstandard, target.abi));
    }
    (state, syscalls)
}

/// `svc` immediates other than the ABI's own stay visible: Linux dispatches
/// on x8 whatever the immediate, Darwin enters the kernel with `#0x80` only.
fn nonstandard_note(found: &[(u64, Option<u16>)], abi: SyscallAbi) -> String {
    let mut listed: Vec<String> = found
        .iter()
        .take(4)
        .map(|(off, imm)| match imm {
            Some(imm) => format!("svc #0x{imm:x} at +0x{off:x}"),
            None => format!("svc at +0x{off:x}"),
        })
        .collect();
    if found.len() > listed.len() {
        listed.push("...".to_string());
    }
    let (count, listed) = (found.len(), listed.join(", "));
    if abi == SyscallAbi::Darwin {
        format!(
            "{count} svc instruction(s) with an immediate other than #0x80 ({listed}) are not \
             syscall entries under the Darwin ABI and were not resolved"
        )
    } else {
        format!(
            "{count} svc instruction(s) with nonzero immediate ({listed}) resolved via x8; the \
             immediate does not select a different ABI under Linux"
        )
    }
}

/// Append to the human-facing detail without changing the status.
pub(super) fn add_detail(state: &mut AnalysisState, note: &str) {
    state.detail = Some(match state.detail.take() {
        Some(existing) => format!("{existing}; {note}"),
        None => note.to_string(),
    });
}

/// A name taken from the file, short enough for a one-line detail.
pub(super) fn clip(name: &str) -> String {
    const MAX_CHARS: usize = 64;
    match name.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => format!("{}...", &name[..end]),
        None => name.to_string(),
    }
}
