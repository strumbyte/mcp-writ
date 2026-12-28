use std::collections::HashSet;

use crate::inspector::text_section;

/// Findings from string analysis of a binary.
#[derive(Debug, Clone, Default)]
pub struct StringFindings {
    pub urls: Vec<String>,
    pub paths: Vec<String>,
    pub env_vars: Vec<String>,
    /// A resource bound cut the extraction or the findings off — the
    /// collections are a subset, never the complete picture.
    pub truncated: bool,
}

/// Extract string findings from an already parsed ELF. The integrated
/// analyzer owns the shared parse; this view keeps all section/name
/// lifetimes tied to the same input bytes without reparsing them.
pub(crate) fn extract_strings_from_elf(
    elf_bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
) -> StringFindings {
    extract_strings_from_elf_with_limits(
        elf_bytes,
        elf,
        MAX_SECTION_CANDIDATES,
        MAX_STRING_SCAN_BYTES,
    )
}

fn extract_strings_from_elf_with_limits(
    elf_bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    max_section_candidates: usize,
    max_scanned_bytes: u64,
) -> StringFindings {
    let mut classifier = StringClassifier::new(false);
    let mut raw_count = 0usize;
    // Bounds on the *scan*, not just the findings: every matching section
    // would otherwise be rescanned in full, so overlapping `.rodata`/`.data`
    // declarations pointing at one large string-free region could multiply
    // work past the input bound without ever reaching `MAX_RAW_STRINGS`.
    // Exact duplicates share one `(offset, size)` range and are scanned once;
    // distinct-range count and cumulative scanned bytes are both capped, and
    // either bound marks the findings truncated rather than silently narrowing.
    let mut seen_ranges = HashSet::new();
    let mut scanned_bytes = 0u64;

    for section in &elf.section_headers {
        let name = match elf.shdr_strtab.get_at(section.sh_name) {
            Some(n) => n,
            None => continue,
        };

        if !STRING_SECTIONS.contains(&name) {
            continue;
        }

        let offset = section.sh_offset;
        let size = section.sh_size;
        let Ok(section_data) = text_section::section_bytes(elf_bytes, offset, size) else {
            continue;
        };
        if section_data.is_empty() {
            continue;
        }
        if !seen_ranges.insert((offset, size)) {
            continue;
        }
        let next_scanned_bytes = scanned_bytes.saturating_add(section_data.len() as u64);
        if seen_ranges.len() > max_section_candidates || next_scanned_bytes > max_scanned_bytes {
            classifier.mark_truncated();
            break;
        }
        scanned_bytes = next_scanned_bytes;

        let buf_truncated = scan_strings_from_bytes(section_data, |s| {
            if raw_count < MAX_RAW_STRINGS {
                raw_count += 1;
                classifier.push(s);
            } else {
                classifier.mark_truncated();
            }
            if raw_count >= MAX_RAW_STRINGS {
                // Reaching the aggregate bound is itself Partial, even
                // when the input ended exactly at it — the batch
                // implementation used the same `>=` rule.
                classifier.mark_truncated();
            }
        });
        if buf_truncated {
            classifier.mark_truncated();
        }
        if raw_count >= MAX_RAW_STRINGS {
            break;
        }
    }

    classifier.finish()
}

/// Why string extraction could not see the file's data, if it could not.
///
/// Only the section table says where `.rodata` and `.data` are, so a file
/// that loads data without one, or places them outside itself, was not read.
pub(crate) fn unread_elf_strings(elf_bytes: &[u8], elf: &goblin::elf::Elf<'_>) -> Option<String> {
    use goblin::elf::{program_header::PT_LOAD, section_header::SHT_NOBITS};
    if elf.section_headers.is_empty() {
        let loads = elf.program_headers.iter().any(|ph| ph.p_type == PT_LOAD);
        return loads.then(|| "no section headers; .rodata and .data were not located".into());
    }
    let unreadable = elf.section_headers.iter().any(|sh| {
        sh.sh_type != SHT_NOBITS
            && elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .is_some_and(|name| STRING_SECTIONS.contains(&name))
            && text_section::section_bytes(elf_bytes, sh.sh_offset, sh.sh_size).is_err()
    });
    unreadable.then(|| "a .rodata or .data section extends beyond the file".into())
}

/// Section names that contain interesting string data.
const STRING_SECTIONS: &[&str] = &[".rodata", ".data"];

/// Distinct string-section ranges tracked for deduplication. The bound
/// mirrors the Mach-O parser's candidate budget: high enough for real
/// binaries, small enough that a hostile section table cannot turn declarations
/// into unbounded analyzer-owned state.
const MAX_SECTION_CANDIDATES: usize = 16 * 1024;

/// Cumulative bytes ELF string analysis rescans. Under the command-line input
/// cap, disjoint valid ranges cannot reach this budget, so it normally bites
/// when overlapping declarations multiply logical scan work; it also covers
/// direct callers passing buffers larger than the command-line input cap.
const MAX_STRING_SCAN_BYTES: u64 = crate::inspector::MAX_ANALYZED_FILE_BYTES;

/// Aggregate bound on raw strings handed to classification — an
/// attacker-sized section set cannot grow the retained collection
/// without limit.
pub(crate) const MAX_RAW_STRINGS: usize = 300_000;

/// Per-buffer bound on collected strings.
const MAX_STRINGS_PER_BUFFER: usize = 100_000;

/// Bound on one extracted string — a run of printable bytes is cut at
/// this length so a hostile section cannot grow a single "string" to
/// section size.
const MAX_STRING_BYTES: usize = 8 * 1024;

/// Bound on retained findings per kind.
const MAX_FINDINGS_PER_KIND: usize = 20_000;

/// Minimum string length for extraction.
const MIN_STRING_LEN: usize = 4;

/// Scan printable NULL-terminated strings and emit each valid UTF-8
/// string as soon as it is complete. The scan rules are the extraction
/// contract shared by ELF and Mach-O; callers choose whether to collect
/// the strings or classify them incrementally.
pub(crate) fn scan_strings_from_bytes<F>(data: &[u8], mut emit: F) -> bool
where
    F: FnMut(&str),
{
    fn flush<F>(
        count: &mut usize,
        current: &mut Vec<u8>,
        run_capped: &mut bool,
        truncated: &mut bool,
        emit: &mut F,
    ) where
        F: FnMut(&str),
    {
        if current.len() >= MIN_STRING_LEN {
            if *count < MAX_STRINGS_PER_BUFFER {
                // A byte-capped run can end mid UTF-8 sequence — back up
                // to the last valid boundary and keep the prefix rather
                // than dropping the whole string.
                let bytes = match std::str::from_utf8(current) {
                    Ok(_) => &current[..],
                    Err(e) => &current[..e.valid_up_to()],
                };
                if bytes.len() >= MIN_STRING_LEN
                    && let Ok(s) = std::str::from_utf8(bytes)
                {
                    emit(s);
                    *count += 1;
                }
            } else {
                *truncated = true;
            }
        }
        if *run_capped {
            *truncated = true;
            *run_capped = false;
        }
        current.clear();
    }

    let mut count = 0usize;
    let mut truncated = false;
    let mut run_capped = false;
    let mut current = Vec::new();

    for &byte in data {
        if count >= MAX_STRINGS_PER_BUFFER {
            truncated = true;
            break;
        }
        if byte == 0 {
            flush(
                &mut count,
                &mut current,
                &mut run_capped,
                &mut truncated,
                &mut emit,
            );
        } else if byte.is_ascii_graphic() || byte == b' ' || byte >= 0x80 {
            // Graphic ASCII, space, and potential UTF-8 multi-byte lead/
            // continuation bytes accumulate; the run itself is bounded.
            if current.len() < MAX_STRING_BYTES {
                current.push(byte);
            } else {
                // A byte past MAX_STRING_BYTES is ignored until the run ends.
                run_capped = true;
            }
        } else {
            // Non-printable ASCII control character — end the current string.
            flush(
                &mut count,
                &mut current,
                &mut run_capped,
                &mut truncated,
                &mut emit,
            );
        }
    }

    // Handle data that doesn't end with NULL.
    flush(
        &mut count,
        &mut current,
        &mut run_capped,
        &mut truncated,
        &mut emit,
    );

    truncated
}

/// Compiler / linker artifact prefixes to filter out.
const NOISE_PREFIXES: &[&str] = &[
    "__libc_",
    "_GLOBAL_OFFSET_TABLE_",
    "_ITM_",
    "_Jv_",
    "__gmon_",
    "__cxa_",
    "__gcc_",
    "__gnu_",
    "__stack_chk",
    "__do_global",
    "__libc_csu",
    "_DYNAMIC",
    "_PROCEDURE_LINKAGE_TABLE_",
    "GCC_",
    ".text",
    ".data",
    ".bss",
    ".rodata",
    ".symtab",
    ".strtab",
    ".shstrtab",
    ".rel.",
    ".rela.",
    ".plt",
    ".got",
    ".init",
    ".fini",
    ".comment",
    ".note",
    ".debug_",
    ".eh_frame",
    ".dynstr",
    ".dynsym",
    ".interp",
    ".hash",
    ".gnu.",
];

/// The next `http://…` or `https://…` in `s` at or after `from`. It runs to
/// the next ASCII whitespace, quote, or NUL.
fn next_url(s: &str, from: usize) -> Option<&str> {
    let mut at = from;
    loop {
        let start = at + s[at..].find("http")?;
        at = start + "http".len();
        let rest = &s[at..];
        let Some(rest) = rest.strip_prefix('s').unwrap_or(rest).strip_prefix("://") else {
            continue;
        };
        let len = rest
            .bytes()
            .position(|b| matches!(b, b'\t'..=b'\r' | b' ' | b'"' | b'\'' | 0))
            .unwrap_or(rest.len());
        if len > 0 {
            return Some(&s[start..s.len() - rest.len() + len]);
        }
    }
}

/// The next `/` in `s` at or after `from` with at least one more character of
/// a plain path.
fn next_path(s: &str, from: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut at = from;
    loop {
        let start = at + bytes[at..].iter().position(|&b| b == b'/')?;
        let end = bytes[start + 1..]
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-')))
            .map_or(bytes.len(), |len| start + 1 + len);
        if end > start + 1 {
            return Some(&s[start..end]);
        }
        at = end;
    }
}

/// `PATH`, `API_KEY`: at least three characters, all of them upper-case
/// letters, digits, or `_`, the first a letter.
fn is_env_name(s: &str) -> bool {
    s.len() >= 3
        && s.as_bytes()[0].is_ascii_uppercase()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Every match of `next`, one after the other.
fn matches<'s>(
    s: &'s str,
    next: fn(&'s str, usize) -> Option<&'s str>,
) -> impl Iterator<Item = &'s str> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let found = next(s, from)?;
        from = found.as_ptr() as usize - s.as_ptr() as usize + found.len();
        Some(found)
    })
}

/// Incremental classifier state for extracted strings. Feeding strings
/// as they are scanned avoids materializing the attacker-sized raw
/// collection while preserving the batch classifier's ordering,
/// deduplication, and cap semantics.
pub(crate) struct StringClassifier {
    urls: Vec<String>,
    seen_urls: HashSet<String>,
    paths: Vec<String>,
    seen_paths: HashSet<String>,
    env_vars: Vec<String>,
    seen_env: HashSet<String>,
    truncated: bool,
}

impl StringClassifier {
    pub(crate) fn new(input_truncated: bool) -> Self {
        Self {
            urls: Vec::new(),
            seen_urls: HashSet::new(),
            paths: Vec::new(),
            seen_paths: HashSet::new(),
            env_vars: Vec::new(),
            seen_env: HashSet::new(),
            truncated: input_truncated,
        }
    }

    pub(crate) fn push(&mut self, s: &str) {
        if is_noise(s) {
            return;
        }

        // URL extraction: find all URL patterns in the string.
        let mut has_url = false;
        for url_str in matches(s, next_url) {
            has_url = true;
            if !self.seen_urls.contains(url_str) {
                if self.urls.len() >= MAX_FINDINGS_PER_KIND {
                    self.truncated = true;
                    break;
                }
                let url = url_str.to_string();
                self.seen_urls.insert(url.clone());
                self.urls.push(url);
            }
        }

        // Path extraction: only if NOT a URL (avoid extracting path part of URLs).
        if !has_url {
            for p in matches(s, next_path) {
                if p.len() >= 3 && !is_noise(p) && !self.seen_paths.contains(p) {
                    if self.paths.len() >= MAX_FINDINGS_PER_KIND {
                        self.truncated = true;
                        break;
                    }
                    let p_owned = p.to_string();
                    self.seen_paths.insert(p_owned.clone());
                    self.paths.push(p_owned);
                }
            }
        }

        // Environment variable name: must be the entire string.
        if is_env_name(s) && !self.seen_env.contains(s) {
            if self.env_vars.len() >= MAX_FINDINGS_PER_KIND {
                self.truncated = true;
                return;
            }
            let e = s.to_string();
            self.seen_env.insert(e.clone());
            self.env_vars.push(e);
        }
    }

    pub(crate) fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    pub(crate) fn finish(self) -> StringFindings {
        StringFindings {
            urls: self.urls,
            paths: self.paths,
            env_vars: self.env_vars,
            truncated: self.truncated,
        }
    }
}

/// Check whether a string is compiler/linker noise.
fn is_noise(s: &str) -> bool {
    if s.len() < 3 {
        return true;
    }
    for prefix in NOISE_PREFIXES {
        if s.starts_with(prefix) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ELF64 (LE, x86-64) carrying `.rodata` PROGBITS section
    /// declarations over caller-selected file ranges. The section data is
    /// appended immediately after the ELF header, so offset 64 is the first
    /// data byte.
    fn elf64_with_rodata_sections(ranges: &[(u64, u64)], data: &[u8]) -> Vec<u8> {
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
        let section_count = ranges.len() + 2; // null + .rodata sections + .shstrtab
        buf.extend_from_slice(&(section_count as u16).to_le_bytes()); // e_shnum
        buf.extend_from_slice(&((section_count - 1) as u16).to_le_bytes()); // e_shstrndx

        assert_eq!(buf.len(), 64, "ELF64 header length");
        buf.extend_from_slice(data);

        let strtab_off = buf.len() as u64;
        let mut strtab = vec![0u8];
        let rodata_name = strtab.len() as u32;
        strtab.extend_from_slice(b".rodata\0");
        let shstrtab_name = strtab.len() as u32;
        strtab.extend_from_slice(b".shstrtab\0");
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
        const SHF_ALLOC: u64 = 0x2;
        push_sh(0, 0, 0, 0, 0); // null section
        for &(off, size) in ranges {
            push_sh(rodata_name, SHT_PROGBITS, SHF_ALLOC, off, size);
        }
        push_sh(shstrtab_name, SHT_STRTAB, 0, strtab_off, strtab_len);
        buf
    }

    fn extract_strings_from_bytes(data: &[u8]) -> (Vec<String>, bool) {
        let mut results = Vec::new();
        let truncated = scan_strings_from_bytes(data, |s| results.push(s.to_string()));
        (results, truncated)
    }

    fn classify_strings(raw: &[String], input_truncated: bool) -> StringFindings {
        let mut classifier = StringClassifier::new(input_truncated);
        for s in raw {
            classifier.push(s);
        }
        classifier.finish()
    }

    // ---------------------------------------------------------------
    // extract_strings_from_bytes tests (pure function, no ELF needed)
    // ---------------------------------------------------------------

    #[test]
    fn test_extract_urls() {
        let data = b"https://example.com\0http://evil.org/payload\0abc\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert_eq!(findings.urls.len(), 2);
        assert!(findings.urls.contains(&"https://example.com".to_string()));
        assert!(
            findings
                .urls
                .contains(&"http://evil.org/payload".to_string())
        );
    }

    #[test]
    fn test_extract_paths() {
        let data = b"/etc/passwd\0/usr/local/bin/tool\0short\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert_eq!(findings.paths.len(), 2);
        assert!(findings.paths.contains(&"/etc/passwd".to_string()));
        assert!(findings.paths.contains(&"/usr/local/bin/tool".to_string()));
    }

    #[test]
    fn test_extract_env_vars() {
        let data = b"HOME\0PATH\0AWS_SECRET_KEY\0TERM\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert!(findings.env_vars.contains(&"HOME".to_string()));
        assert!(findings.env_vars.contains(&"PATH".to_string()));
        assert!(findings.env_vars.contains(&"AWS_SECRET_KEY".to_string()));
        assert!(findings.env_vars.contains(&"TERM".to_string()));
    }

    #[test]
    fn test_deduplication() {
        let data = b"https://dup.com\0https://dup.com\0/etc/hosts\0/etc/hosts\0HOME\0HOME\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert_eq!(findings.urls.len(), 1);
        assert_eq!(findings.paths.len(), 1);
        assert_eq!(findings.env_vars.len(), 1);
    }

    #[test]
    fn test_noise_filter() {
        let data = b"__libc_start_main\0_GLOBAL_OFFSET_TABLE_\0.text\0.rodata\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert!(findings.urls.is_empty());
        assert!(findings.paths.is_empty());
        assert!(findings.env_vars.is_empty());
    }

    #[test]
    fn test_empty_data() {
        let data: &[u8] = b"";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert!(findings.urls.is_empty());
        assert!(findings.paths.is_empty());
        assert!(findings.env_vars.is_empty());
    }

    #[test]
    fn test_short_strings_filtered() {
        let data = b"ab\0cd\0long_enough\0";
        let (strings, _) = extract_strings_from_bytes(data);

        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0], "long_enough");
    }

    #[test]
    fn test_url_path_not_double_extracted() {
        // A URL contains a path-like component; it should appear as URL only.
        let data = b"https://example.com/api/v1/resource\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert_eq!(findings.urls.len(), 1);
        assert!(findings.paths.is_empty());
    }

    #[test]
    fn test_mixed_content() {
        let data = b"https://api.example.com\0/var/log/syslog\0SECRET_KEY\0normal string\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert_eq!(findings.urls.len(), 1);
        assert_eq!(findings.paths.len(), 1);
        assert_eq!(findings.env_vars.len(), 1);
        assert_eq!(findings.urls[0], "https://api.example.com");
        assert_eq!(findings.paths[0], "/var/log/syslog");
        assert_eq!(findings.env_vars[0], "SECRET_KEY");
    }

    #[test]
    fn test_non_null_terminated() {
        let data = b"LONG_ENV_VAR_NAME";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert!(findings.env_vars.contains(&"LONG_ENV_VAR_NAME".to_string()));
    }

    #[test]
    fn test_section_names_excluded() {
        let data = b".debug_info\0.eh_frame_hdr\0.gnu.hash\0.plt.got\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);

        assert!(findings.paths.is_empty());
        assert!(findings.env_vars.is_empty());
    }

    // ---------------------------------------------------------------
    // Aggregate resource bounds (attacker-sized inputs)
    // ---------------------------------------------------------------

    #[test]
    fn test_section_candidate_cap_marks_analysis_partial() {
        // Distinct string-section ranges past the candidate bound stop the
        // scan, and the cut surfaces as Partial rather than an unbounded walk.
        let section_count = MAX_SECTION_CANDIDATES + 1;
        let mut data = Vec::new();
        let mut ranges = Vec::new();
        for i in 0..section_count {
            let start = 64 + data.len() as u64;
            let bytes = format!("ENVVAR_{i:05}\0").into_bytes();
            ranges.push((start, bytes.len() as u64));
            data.extend_from_slice(&bytes);
        }
        let elf = elf64_with_rodata_sections(&ranges, &data);
        let profile = crate::inspector::profile::analyze(&elf).expect("test ELF analyzes");
        assert_eq!(
            profile.analysis.strings.status,
            crate::inspector::target::AnalysisStatus::Partial,
            "excess string-section declarations must not report complete analysis"
        );
        assert_eq!(profile.strings.env_vars.len(), MAX_SECTION_CANDIDATES);
        let last_retained = format!("ENVVAR_{:05}", MAX_SECTION_CANDIDATES - 1);
        let first_dropped = format!("ENVVAR_{:05}", MAX_SECTION_CANDIDATES);
        assert!(
            profile
                .strings
                .env_vars
                .iter()
                .any(|name| name == &last_retained)
        );
        assert!(
            !profile
                .strings
                .env_vars
                .iter()
                .any(|name| name == &first_dropped)
        );
    }

    #[test]
    fn test_duplicate_string_sections_scan_once() {
        // The duplicate consumes neither another candidate slot nor another
        // scan-byte allotment: both limits are exactly satisfied by one scan.
        // The shared range still yields its findings, so coverage is complete.
        let data = b"https://dup-range.example\0".to_vec();
        let size = data.len() as u64;
        let ranges = [(64, size), (64, size)];
        let elf_bytes = elf64_with_rodata_sections(&ranges, &data);
        let parsed = goblin::elf::Elf::parse(&elf_bytes).expect("test ELF parses");
        let findings = extract_strings_from_elf_with_limits(&elf_bytes, &parsed, 1, size);
        assert!(
            !findings.truncated,
            "an exact duplicate section range must be scanned only once"
        );
        assert_eq!(findings.urls, vec!["https://dup-range.example".to_string()]);
    }

    #[test]
    fn test_overlapping_string_sections_cumulative_byte_budget() {
        // Distinct overlapping declarations are separate coverage, but their
        // logical sizes share one cumulative scan budget. The over-budget
        // declaration is not scanned and the retained evidence is Partial.
        let mut data = vec![0u8; 16];
        data[..5].copy_from_slice(b"HOME\0");
        let ranges = [(64, 8), (68, 8)];
        let elf_bytes = elf64_with_rodata_sections(&ranges, &data);
        let parsed = goblin::elf::Elf::parse(&elf_bytes).expect("test ELF parses");
        let findings = extract_strings_from_elf_with_limits(&elf_bytes, &parsed, 8, 8);
        assert!(findings.truncated);
        assert_eq!(findings.env_vars, vec!["HOME".to_string()]);
    }

    #[test]
    fn test_string_run_capped_at_max_bytes() {
        // A single unterminated run of printable bytes is cut at
        // MAX_STRING_BYTES — a hostile section cannot grow one "string"
        // to section size.
        let data = vec![b'A'; MAX_STRING_BYTES + 4096];
        let (strings, truncated) = extract_strings_from_bytes(&data);
        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0].len(), MAX_STRING_BYTES);
        assert!(truncated, "a byte-capped run must report truncation");
    }

    #[test]
    fn test_utf8_boundary_split_keeps_valid_prefix() {
        // A multibyte character straddling MAX_STRING_BYTES must not
        // discard the string — the run backs up to the last complete
        // sequence and reports the truncation.
        let mut data = vec![b'a'; MAX_STRING_BYTES - 1];
        data.extend_from_slice("é".as_bytes()); // 2-byte char split by the cap
        data.extend_from_slice(&[b'b'; 16]);
        data.push(0);
        let (strings, truncated) = extract_strings_from_bytes(&data);
        assert_eq!(strings.len(), 1);
        assert_eq!(strings[0].len(), MAX_STRING_BYTES - 1);
        assert!(strings[0].bytes().all(|b| b == b'a'));
        assert!(truncated);
    }

    #[test]
    fn test_strings_per_buffer_capped() {
        let mut data = Vec::new();
        for _ in 0..MAX_STRINGS_PER_BUFFER + 10 {
            data.extend_from_slice(b"abcd\0");
        }
        let (strings, truncated) = extract_strings_from_bytes(&data);
        assert_eq!(strings.len(), MAX_STRINGS_PER_BUFFER);
        assert!(truncated, "a count-capped buffer must report truncation");
    }

    #[test]
    fn test_findings_cap_sets_truncated() {
        let raw: Vec<String> = (0..MAX_FINDINGS_PER_KIND + 5)
            .map(|i| format!("ENVVAR_{i}"))
            .collect();
        let findings = classify_strings(&raw, false);
        assert_eq!(findings.env_vars.len(), MAX_FINDINGS_PER_KIND);
        assert!(findings.truncated);
    }

    #[test]
    fn test_input_truncated_flag_propagates() {
        let findings = classify_strings(&["/etc/passwd".to_string()], true);
        assert!(findings.truncated);
        assert_eq!(findings.paths.len(), 1);
    }

    #[test]
    fn test_normal_input_not_truncated() {
        let data = b"HOME\0";
        let (strings, _) = extract_strings_from_bytes(data);
        let findings = classify_strings(&strings, false);
        assert!(!findings.truncated);
    }

    #[test]
    fn data_without_a_section_table_is_reported_unread() {
        let mut elf = vec![0u8; 64 + 56];
        elf[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        elf[16] = 2; // ET_EXEC
        elf[18] = 62; // EM_X86_64
        elf[20] = 1; // EV_CURRENT
        elf[32] = 64; // e_phoff
        elf[52] = 64; // e_ehsize
        elf[54] = 56; // e_phentsize
        elf[58] = 64; // e_shentsize
        let parse = |bytes: &[u8]| {
            let parsed = goblin::elf::Elf::parse(bytes).expect("test ELF parses");
            unread_elf_strings(bytes, &parsed)
        };
        assert_eq!(parse(&elf), None);
        elf[56] = 1; // e_phnum
        elf[64] = 1; // PT_LOAD
        assert!(parse(&elf).is_some_and(|d| d.contains("no section headers")));
    }

    /// The hand-written scans find what these expressions find.
    #[test]
    fn scans_agree_with_their_expressions() {
        use regex_lite::Regex;
        let url = Regex::new(r#"https?://[^\s"'\x00]+"#).unwrap();
        let path = Regex::new(r"/[a-zA-Z0-9._/-]+").unwrap();
        let env = Regex::new(r"^[A-Z][A-Z0-9_]{2,}$").unwrap();
        let parts = [
            "http", "https", "s", "://", ":/", "/", "//", "a", "Z9", "_", ".", "-", " ", "\t",
            "\u{b}", "\n", "\"", "'", "\0", "é", "\u{a0}", "AB", "h",
        ];
        let mut state = 1u32;
        for _ in 0..200_000 {
            let mut s = String::new();
            for _ in 0..(state >> 8) % 9 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                s.push_str(parts[(state >> 16) as usize % parts.len()]);
            }
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let found = |re: &Regex| -> Vec<String> {
                re.find_iter(&s).map(|m| m.as_str().to_string()).collect()
            };
            assert_eq!(
                matches(&s, next_url).collect::<Vec<_>>(),
                found(&url),
                "{s:?}"
            );
            assert_eq!(
                matches(&s, next_path).collect::<Vec<_>>(),
                found(&path),
                "{s:?}"
            );
            assert_eq!(is_env_name(&s), env.is_match(&s), "{s:?}");
        }
    }
}
