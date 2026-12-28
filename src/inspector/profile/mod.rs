use crate::error::InspectorError;
use crate::inspector::elf_parser::{self, RiskFlags, SymbolProfile};
use crate::inspector::macho_parser;
use crate::inspector::slicer::ResolvedSyscall;
use crate::inspector::strings::{self, StringFindings};
use crate::inspector::target::{
    AnalysisReport, AnalysisState, AnalysisStatus, AnalysisTarget, BinaryFormat, CodeRegion,
    MachOPlatform, ReasonCode, SyscallAbi,
};

mod elf;
mod format;
mod regions;
mod score;
#[cfg(test)]
pub(crate) mod test_support;

pub(crate) use format::format_json_internal;
pub use format::{format_human, format_json, format_kdl};

/// Integrated capability profile summarizing a binary's detected capabilities.
#[derive(Debug, Clone)]
pub struct CapabilityProfile {
    /// Target metadata + per-component analysis states.
    ///
    /// IMPORTANT: `syscalls`/`symbols`/`strings` findings are only
    /// trustworthy to the extent the matching `analysis` state is
    /// `Analyzed`. An empty `syscalls` vector under any other status means
    /// "not analyzed", never "no syscalls present".
    pub analysis: AnalysisReport,
    /// ELF symbol analysis results.
    pub symbols: SymbolProfile,
    /// Detected syscalls with resolved numbers.
    pub syscalls: Vec<ResolvedSyscall>,
    /// String analysis results.
    pub strings: StringFindings,
    /// Overall risk score (0–100).
    pub risk_score: u32,
    /// Human-readable risk summary lines.
    pub risk_summary: Vec<String>,
}

impl CapabilityProfile {
    /// Empty profile used when native ELF analysis is skipped (interpreters).
    pub fn empty() -> Self {
        Self {
            analysis: AnalysisReport::not_applicable(),
            symbols: SymbolProfile {
                libraries: vec![],
                imports: vec![],
                risk_flags: RiskFlags::default(),
                is_stripped: false,
            },
            syscalls: vec![],
            strings: StringFindings::default(),
            risk_score: 0,
            risk_summary: vec![],
        }
    }
}

/// Analyze raw ELF bytes and produce an integrated `CapabilityProfile`.
///
/// Orchestrates all inspector sub-modules:
/// 1. Target identification (format/ISA/ABI/endianness)
/// 2. ELF symbol parsing
/// 3. Syscall site detection
/// 4. Syscall number resolution (backward slicing)
/// 5. String extraction and classification
///
/// Non-ELF inputs produce a profile whose analysis states are all
/// `Unsupported` — never a silently empty successful result.
pub fn analyze(elf_bytes: &[u8]) -> Result<CapabilityProfile, InspectorError> {
    let target = crate::inspector::target::identify(elf_bytes)?;

    match target.format {
        BinaryFormat::Elf => {}
        BinaryFormat::MachO => return Ok(analyze_macho(elf_bytes, target)),
        _ => return Ok(non_elf_profile(target)),
    }

    #[cfg(feature = "measure")]
    crate::measure::incr(&crate::measure::INSPECT_ELF_PARSE_CALLS, 1);
    let elf = crate::inspector::preflight::parse_elf(elf_bytes)?;
    let (symbols, imports_cut) = elf_parser::symbol_profile_from_elf(&elf);
    let string_findings = strings::extract_strings_from_elf(elf_bytes, &elf);

    let (target, mut syscall_state, syscalls) = elf::resolve_syscalls(elf_bytes, &elf, target);
    let mut loaded = elf.libraries.clone();
    loaded.extend(elf.interpreter);
    note_shared_libraries(&mut syscall_state, &loaded);

    let analysis = AnalysisReport {
        target,
        symbols: if imports_cut {
            AnalysisState::partial("import or library list cut off by its bound")
        } else {
            AnalysisState::analyzed()
        },
        // A resource bound cutting extraction short is Partial —
        // never a silently complete result.
        strings: if string_findings.truncated {
            AnalysisState::partial(
                "string extraction cut off by aggregate resource bounds; \
                 findings are a subset"
                    .to_string(),
            )
        } else if let Some(detail) = strings::unread_elf_strings(elf_bytes, &elf) {
            AnalysisState::partial(detail)
        } else {
            AnalysisState::analyzed()
        },
        syscalls: syscall_state,
    };

    let risk_score =
        score::compute_risk_score(&symbols, &syscalls, &string_findings, &analysis.syscalls);
    let risk_summary =
        score::build_risk_summary(&symbols, &syscalls, &string_findings, &analysis.syscalls);

    Ok(CapabilityProfile {
        analysis,
        symbols,
        syscalls,
        strings: string_findings,
        risk_score,
        risk_summary,
    })
}

/// A dynamically linked program makes most of its syscalls inside its
/// libraries, and the loader makes more before `main`. None of them are in
/// this file, so a complete decode of it is still a partial answer.
fn note_shared_libraries(state: &mut AnalysisState, loaded: &[impl AsRef<str>]) {
    if loaded.is_empty() {
        return;
    }
    let mut listed: Vec<String> = loaded
        .iter()
        .take(4)
        .map(|name| regions::clip(name.as_ref()))
        .collect();
    if loaded.len() > listed.len() {
        listed.push("...".to_string());
    }
    let note = format!(
        "syscalls made by the shared libraries it loads ({}) are not in this file",
        listed.join(", "),
    );
    match state.status {
        AnalysisStatus::Analyzed => {
            state.status = AnalysisStatus::Partial;
            state.reason = Some(ReasonCode::SharedLibraries);
        }
        // Undecoded code is the more specific reason, so it stays.
        AnalysisStatus::Partial => {}
        _ => return,
    }
    regions::add_detail(state, &note);
}

/// Profile for recognized-but-unsupported container formats: every
/// component is marked `Unsupported` so consumers cannot mistake the empty
/// findings for a clean bill of health.
fn non_elf_profile(target: AnalysisTarget) -> CapabilityProfile {
    let detail = format!(
        "{} container format is not analyzable",
        target.format.as_str()
    );
    let state = AnalysisState::unsupported(ReasonCode::UnsupportedFormat, detail);

    let symbols = SymbolProfile {
        libraries: vec![],
        imports: vec![],
        risk_flags: RiskFlags::default(),
        is_stripped: false,
    };
    let strings = StringFindings::default();
    let syscalls: Vec<ResolvedSyscall> = Vec::new();

    let risk_score = score::compute_risk_score(&symbols, &syscalls, &strings, &state);
    let risk_summary = score::build_risk_summary(&symbols, &syscalls, &strings, &state);

    CapabilityProfile {
        analysis: AnalysisReport {
            target,
            symbols: state.clone(),
            strings: state.clone(),
            syscalls: state,
        },
        symbols,
        syscalls,
        strings,
        risk_score,
        risk_summary,
    }
}

/// Analyze a Mach-O input (thin or fat).
///
/// Slice handling: `identify` already enumerated `target.slices` and marked
/// the analyzable arm64 slice (`selected`). Exactly one slice is analyzed;
/// every other slice keeps its own `Unsupported` state in the report, so a
/// fat binary never looks validated end to end when only arm64 was
/// decoded. Symbols/strings are ISA-agnostic metadata and are extracted
/// from the parsed slice even when syscall decoding is unsupported.
fn analyze_macho(bytes: &[u8], mut target: AnalysisTarget) -> CapabilityProfile {
    // A fat header whose arch table could not be enumerated leaves
    // `slices` empty — there is nothing trustworthy to parse.
    if target.slices.is_empty() {
        let state = AnalysisState::failed(
            ReasonCode::MalformedInput,
            "Mach-O slice table unreadable or truncated",
        );
        return macho_profile(
            target,
            SymbolProfile::empty(),
            StringFindings::default(),
            Vec::new(),
            state.clone(),
            state.clone(),
            state,
        );
    }

    // The slice we parse for metadata: the selected arm64 slice, else the
    // first slice (symbols/strings carry over even when no slice is
    // analyzable for syscalls).
    let idx = target.slices.iter().position(|s| s.selected).unwrap_or(0);
    let slice = target.slices[idx].clone();
    let Some(slice_bytes) = bytes
        .get(slice.offset as usize..(slice.offset as usize).saturating_add(slice.size as usize))
    else {
        let state = AnalysisState::failed(
            ReasonCode::MalformedInput,
            format!(
                "slice {} range 0x{:x}..+0x{:x} outside input ({} bytes)",
                slice.arch,
                slice.offset,
                slice.size,
                bytes.len()
            ),
        );
        return macho_profile(
            target,
            SymbolProfile::empty(),
            StringFindings::default(),
            Vec::new(),
            state.clone(),
            state.clone(),
            state,
        );
    };

    let macho = match macho_parser::parse_slice(slice_bytes) {
        Ok(m) => m,
        Err(e) => {
            let state = AnalysisState::failed(
                ReasonCode::MalformedInput,
                format!("Mach-O slice parse failed: {e}"),
            );
            return macho_profile(
                target,
                SymbolProfile::empty(),
                StringFindings::default(),
                Vec::new(),
                state.clone(),
                state.clone(),
                state,
            );
        }
    };

    target.platform = Some(macho_parser::detect_platform(&macho));

    // ISA-agnostic metadata: libraries, imports, symbols, strings.
    let (symbols, sym_partial) = macho_parser::symbol_profile(slice_bytes, &macho);
    let symbols_state = match sym_partial {
        Some(detail) => AnalysisState::partial(detail),
        None => AnalysisState::analyzed(),
    };
    let (strings, strings_state) = match macho_parser::string_findings(&macho) {
        Ok(f) if f.truncated => (
            f,
            AnalysisState::partial(
                "string extraction cut off by aggregate resource bounds; \
                 findings are a subset"
                    .to_string(),
            ),
        ),
        Ok(f) => (f, AnalysisState::analyzed()),
        Err(e) => (
            StringFindings::default(),
            AnalysisState::failed(ReasonCode::MalformedInput, format!("{e}")),
        ),
    };

    // Executable code regions; file_offset is file-absolute inside the
    // container, slice_offset stays slice-relative — never conflated.
    let (syscalls_state, syscalls) = match macho_parser::executable_sections(&macho, slice.size) {
        Ok((regions, regions_note)) => {
            for r in &regions {
                target.code_regions.push(CodeRegion {
                    name: r.name.clone(),
                    file_offset: slice.offset + r.slice_offset,
                    slice_offset: Some(r.slice_offset),
                    size: r.bytes.len() as u64,
                    vaddr: r.vaddr,
                    analyzed: false,
                });
            }
            let (mut state, syscalls) = analyze_macho_syscalls(&macho, &mut target, &regions);
            // Coalesced or budget-cut section declarations mean the
            // decoded set is a subset of what the file claims — Partial
            // when decoding ran, but never downgrade an Unsupported or
            // Failed gate that already explains why nothing decoded.
            if let Some(note) = regions_note
                && matches!(
                    state.status,
                    AnalysisStatus::Analyzed | AnalysisStatus::Partial
                )
            {
                state = AnalysisState::partial(match state.detail.take() {
                    Some(existing) => format!("{existing}; {note}"),
                    None => note,
                });
            }
            note_shared_libraries(&mut state, &symbols.libraries);
            (state, syscalls)
        }
        Err(e) => (
            AnalysisState::failed(
                ReasonCode::MalformedInput,
                format!("Mach-O sections unreadable: {e}"),
            ),
            Vec::new(),
        ),
    };

    macho_profile(
        target,
        symbols,
        strings,
        syscalls,
        symbols_state,
        strings_state,
        syscalls_state,
    )
}

/// Decode the selected slice's executable regions under the Darwin ABI.
/// `regions` must be in the order of `target.code_regions`.
fn analyze_macho_syscalls(
    macho: &goblin::mach::MachO<'_>,
    target: &mut AnalysisTarget,
    regions: &[macho_parser::MachOCodeRegion<'_>],
) -> (AnalysisState, Vec<ResolvedSyscall>) {
    // --- gates: the slice must be analyzable and the ABI convention known ---
    let Some(slice) = target.slices.iter().find(|s| s.selected) else {
        // No analyzable slice: report the skip state of the slice nearest
        // to analyzable — an arm64-family variant (arm64e/arm64_32)
        // explains the gap better than a foreign ISA — so the aggregate
        // state never depends on fat arch-table order. Every skipped
        // slice keeps its own state in the report.
        use goblin::mach::constants::cputype;
        let representative = target
            .slices
            .iter()
            .find(|s| {
                s.state.is_some()
                    && matches!(
                        s.cputype,
                        cputype::CPU_TYPE_ARM64 | cputype::CPU_TYPE_ARM64_32
                    )
            })
            .or_else(|| target.slices.iter().find(|s| s.state.is_some()));
        let state = representative
            .and_then(|s| s.state.clone())
            .unwrap_or_else(|| {
                AnalysisState::unsupported(
                    ReasonCode::UnsupportedIsa,
                    "no analyzable arm64 slice present",
                )
            });
        return (state, Vec::new());
    };
    let _ = slice;
    if let Err(detail) = macho_parser::supported_slice_variant(macho) {
        return (
            AnalysisState::unsupported(ReasonCode::UnsupportedVariant, detail),
            Vec::new(),
        );
    }
    if let Some(MachOPlatform::Other(p)) = target.platform {
        return (
            AnalysisState::unsupported(
                ReasonCode::UnsupportedVariant,
                format!("unrecognized Darwin platform {p}; ABI convention unverified"),
            ),
            Vec::new(),
        );
    }
    // The target's ABI selects the decode convention. `identify` sets
    // Darwin for every Mach-O, but gate explicitly so a future ABI value
    // can never silently decode under the wrong convention.
    if target.abi != SyscallAbi::Darwin {
        return (
            AnalysisState::unsupported(
                ReasonCode::UnknownAbi,
                format!(
                    "Mach-O slice carries {} syscall ABI; only the Darwin \
                     convention is decodable",
                    target.abi.as_str()
                ),
            ),
            Vec::new(),
        );
    }

    let regions: Vec<regions::Region<'_>> = regions
        .iter()
        .enumerate()
        .map(|(index, r)| regions::Region {
            index,
            vaddr: r.vaddr,
            bytes: r.bytes,
        })
        .collect();
    regions::decode(target, &regions, Vec::new())
}

/// Assemble a `CapabilityProfile` for a Mach-O target.
fn macho_profile(
    target: AnalysisTarget,
    symbols: SymbolProfile,
    strings: StringFindings,
    syscalls: Vec<ResolvedSyscall>,
    symbols_state: AnalysisState,
    strings_state: AnalysisState,
    syscalls_state: AnalysisState,
) -> CapabilityProfile {
    let analysis = AnalysisReport {
        target,
        symbols: symbols_state,
        strings: strings_state,
        syscalls: syscalls_state,
    };
    let risk_score = score::compute_risk_score(&symbols, &syscalls, &strings, &analysis.syscalls);
    let risk_summary = score::build_risk_summary(&symbols, &syscalls, &strings, &analysis.syscalls);
    CapabilityProfile {
        analysis,
        symbols,
        syscalls,
        strings,
        risk_score,
        risk_summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_libraries_make_a_complete_decode_partial() {
        let mut state = AnalysisState::analyzed();
        note_shared_libraries(&mut state, &[] as &[&str]);
        assert_eq!(state, AnalysisState::analyzed());

        let long = "x".repeat(1000);
        note_shared_libraries(&mut state, &["libc.so.6", &long, "a", "b", "c"]);
        assert_eq!(state.status, AnalysisStatus::Partial);
        assert_eq!(state.reason, Some(ReasonCode::SharedLibraries));
        let detail = state.detail.unwrap();
        assert!(detail.contains("(libc.so.6, xxx") && detail.contains("..., a, b, ...)"));
        assert!(detail.len() < 300, "{detail}");

        // Undecoded code stays the reason, and a state that says nothing was
        // analyzed is left alone.
        let mut state = AnalysisState::partial("gap");
        note_shared_libraries(&mut state, &["libc.so.6"]);
        assert_eq!(state.reason, Some(ReasonCode::PartialCoverage));
        assert!(state.detail.unwrap().starts_with("gap; "));
        let mut state = AnalysisState::unsupported(ReasonCode::UnknownAbi, "abi");
        note_shared_libraries(&mut state, &["libc.so.6"]);
        assert_eq!(state.detail.as_deref(), Some("abi"));
    }

    #[test]
    fn shared_libraries_are_summarized_but_not_scored() {
        let profile =
            test_support::make_profile(vec![], vec![], vec![], vec![], vec![], vec![], false);
        let mut state = AnalysisState::analyzed();
        note_shared_libraries(&mut state, &["libc.so.6"]);
        let score = |state: &AnalysisState| {
            score::compute_risk_score(&profile.symbols, &[], &profile.strings, state)
        };
        assert_eq!(score(&state), 0);
        assert_eq!(score(&AnalysisState::partial("gap")), 10);
        let summary = score::build_risk_summary(&profile.symbols, &[], &profile.strings, &state);
        assert!(summary[0].contains("shared_libraries"), "{summary:?}");
    }
}
