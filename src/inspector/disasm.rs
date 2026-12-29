use crate::inspector::decoder::{aarch64, x86};
use crate::inspector::target::SyscallAbi;

/// A location where a syscall-entry instruction was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallSite {
    /// Virtual address of the syscall instruction.
    pub address: u64,
    /// Byte offset within the analyzed code region.
    pub offset_in_section: u64,
}

/// Aggregate bound on collected syscall sites per scan. Site count is the
/// analysis work/output budget as well as the collection size: every site
/// costs a bounded backward decode at resolution time, so capping here
/// bounds both. A syscall-dense input returns `truncated` — findings are a
/// subset, never a silently short list.
pub const MAX_SYSCALL_SITES: usize = 65_536;

/// Bound on the auxiliary `nonstandard_svc` diagnostic list.
pub const MAX_NONSTANDARD_SVC: usize = 1024;

/// Result of scanning one code region for syscall entries, on either ISA.
#[derive(Debug, Clone, Default)]
pub struct CodeScan {
    /// Syscall entries under the scan convention: `syscall` on x86-64,
    /// every `svc` under Linux, only `svc #0x80` under Darwin.
    pub sites: Vec<SyscallSite>,
    /// `svc` instructions whose immediate is not the convention's
    /// conventional one, as `(offset_in_section, immediate)` auxiliary
    /// info. Under Linux the immediate does not change dispatch; under
    /// Darwin a non-`#0x80` `svc` is not a syscall entry at all.
    pub nonstandard_svc: Vec<(u64, Option<u16>)>,
    /// `int 0x80` / `sysenter` in x86-64 code. They enter the kernel with
    /// the 32-bit call numbers, which no table here resolves.
    pub compat_entries: u64,
    /// Syscall-entry byte patterns the x86-64 sweep read as the inside of
    /// another instruction just after bytes that do not decode. There the
    /// sweep may have lost the instruction boundaries.
    pub hidden_entries: u64,
    /// AArch64 words that failed to decode or carry an unallocated encoding
    /// (literal pools, unknown extensions, corrupt bytes).
    pub uninterpreted_words: u64,
    /// Bytes left over when an AArch64 region is not a multiple of 4.
    pub trailing_bytes: u64,
    /// Offset of the first hidden entry or uninterpreted word.
    pub first_uninterpreted: Option<u64>,
    /// `sites` hit its collection bound — findings are a subset;
    /// callers must surface a partial-analysis state rather than
    /// report the short list as complete.
    pub site_truncated: bool,
    /// `nonstandard_svc` hit its collection bound — the auxiliary
    /// diagnostic list is a subset; syscall-site findings are
    /// unaffected, so callers report a detail note rather than a
    /// partial-analysis state.
    pub aux_truncated: bool,
}

impl CodeScan {
    /// True when no syscall entry can have been missed.
    pub fn is_complete(&self) -> bool {
        self.uninterpreted_words == 0 && self.trailing_bytes == 0 && self.hidden_entries == 0
    }
}

/// How far after undecodable bytes the x86-64 sweep is not trusted. It
/// normally falls back in step within a few instructions.
const RESYNC_BYTES: u64 = 64;

/// True when two bytes start an x86-64 instruction that enters the kernel:
/// `syscall`, `sysenter`, or `int 0x80`.
pub(crate) fn is_x86_entry_pattern(bytes: &[u8]) -> bool {
    matches!(bytes, [0x0F, 0x05 | 0x34] | [0xCD, 0x80])
}

/// Scan raw x86-64 code bytes for `syscall` instructions.
///
/// `code_bytes` is the raw content of a code region (e.g. `.text`);
/// `region_vaddr` is the virtual address where it is loaded. Decoding
/// covers the whole region; only the collection is bounded
/// ([`MAX_SYSCALL_SITES`]).
///
/// ELF dispatch (format/ISA/ABI gating) lives in `inspector::profile` and
/// `inspector::target` — callers must not feed non-x86-64 bytes here.
pub fn scan_syscalls_in_code(code_bytes: &[u8], region_vaddr: u64) -> CodeScan {
    let mut scan = CodeScan::default();
    let mut untrusted_until = 0u64;
    x86::for_each_insn(code_bytes, region_vaddr, |insn| {
        // `vaddr` is untrusted input (ELF sh_addr): near u64::MAX the
        // decoder ip wraps, so keep both fields consistent mod 2^64 —
        // the offset stays the true in-region offset.
        let offset = insn.address().wrapping_sub(region_vaddr);
        if insn.is_invalid() {
            untrusted_until = offset + RESYNC_BYTES;
        }
        if offset < untrusted_until {
            // From the second byte on, up to a pattern that starts in the
            // last one.
            let start = offset as usize + 1;
            let end = (start + insn.len() as usize).min(code_bytes.len());
            let hidden = code_bytes[start..end]
                .windows(2)
                .position(is_x86_entry_pattern);
            if let Some(at) = hidden {
                scan.hidden_entries += 1;
                scan.first_uninterpreted
                    .get_or_insert(offset + 1 + at as u64);
            }
        }
        if insn.is_compat_syscall_entry() {
            scan.compat_entries += 1;
        } else if insn.is_syscall_entry() {
            if scan.sites.len() >= MAX_SYSCALL_SITES {
                scan.site_truncated = true;
                return;
            }
            scan.sites.push(SyscallSite {
                address: insn.address(),
                offset_in_section: offset,
            });
        }
    });
    scan
}

/// Scan raw AArch64 code bytes for `svc` syscall-entry instructions under
/// the given ABI convention.
///
/// `code_bytes` is the raw content of a code region (e.g. `.text`);
/// `region_vaddr` is the virtual address where it is loaded. AArch64 is
/// fixed-width: every 4-byte word is decoded independently, so a word that
/// fails to decode cannot hide a `svc` behind misalignment — it is recorded
/// as uninterpreted instead. `abi` selects
/// the entry convention: `Linux` treats every `svc` as an entry dispatched
/// on `x8`; `Darwin` treats only `svc #0x80` as an entry dispatched on
/// `x16`. Any other ABI yields an empty scan — callers must gate before
/// decoding.
///
/// Dispatch (format/ISA/ABI gating) lives in `inspector::profile` and
/// `inspector::target` — callers must not feed non-AArch64 bytes here.
pub fn scan_syscalls_in_code_aarch64(
    code_bytes: &[u8],
    region_vaddr: u64,
    abi: SyscallAbi,
) -> CodeScan {
    let convention = match abi {
        SyscallAbi::Linux => aarch64::SyscallConvention::Linux,
        SyscallAbi::Darwin => aarch64::SyscallConvention::Darwin,
        _ => return CodeScan::default(),
    };
    let cov = aarch64::scan_region(
        code_bytes,
        convention,
        MAX_SYSCALL_SITES,
        MAX_NONSTANDARD_SVC,
    );
    CodeScan {
        sites: cov
            .sites
            .iter()
            .map(|off| SyscallSite {
                // `vaddr` is untrusted input (section addr): wrap rather
                // than panic when vaddr+off leaves u64 range.
                address: region_vaddr.wrapping_add(*off),
                offset_in_section: *off,
            })
            .collect(),
        nonstandard_svc: cov.nonstandard_svc,
        compat_entries: 0,
        hidden_entries: 0,
        uninterpreted_words: cov.uninterpreted_words,
        trailing_bytes: cov.trailing_bytes,
        first_uninterpreted: cov.first_uninterpreted,
        site_truncated: cov.site_truncated,
        aux_truncated: cov.aux_truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Low-level scan_syscalls_in_code tests ----

    #[test]
    fn test_scan_single_syscall() {
        // nop; syscall; nop
        let code: &[u8] = &[
            0x90, // nop
            0x0F, 0x05, // syscall
            0x90, // nop
        ];
        let sites = scan_syscalls_in_code(code, 0x1000).sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].address, 0x1001);
        assert_eq!(sites[0].offset_in_section, 1);
    }

    #[test]
    fn test_scan_multiple_syscalls() {
        // syscall; nop; nop; syscall
        let code: &[u8] = &[
            0x0F, 0x05, // syscall at offset 0
            0x90, // nop
            0x90, // nop
            0x0F, 0x05, // syscall at offset 4
        ];
        let sites = scan_syscalls_in_code(code, 0x2000).sites;
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].address, 0x2000);
        assert_eq!(sites[0].offset_in_section, 0);
        assert_eq!(sites[1].address, 0x2004);
        assert_eq!(sites[1].offset_in_section, 4);
    }

    #[test]
    fn test_scan_no_syscalls() {
        let code: &[u8] = &[0x90, 0x90, 0x90, 0x90];
        let sites = scan_syscalls_in_code(code, 0x3000).sites;
        assert!(sites.is_empty());
    }

    #[test]
    fn test_scan_empty_code() {
        let sites = scan_syscalls_in_code(&[], 0x4000).sites;
        assert!(sites.is_empty());
    }

    #[test]
    fn test_scan_syscall_among_real_instructions() {
        // mov rax, 0x3b; syscall; ret
        let code: &[u8] = &[
            0x48, 0xC7, 0xC0, 0x3B, 0x00, 0x00, 0x00, // mov rax, 0x3b
            0x0F, 0x05, // syscall
            0xC3, // ret
        ];
        let sites = scan_syscalls_in_code(code, 0x5000).sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].address, 0x5007);
        assert_eq!(sites[0].offset_in_section, 7);
    }

    #[test]
    fn test_scan_vaddr_zero() {
        let code: &[u8] = &[0x0F, 0x05];
        let sites = scan_syscalls_in_code(code, 0x0).sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].address, 0);
        assert_eq!(sites[0].offset_in_section, 0);
    }

    #[test]
    fn test_scan_high_vaddr() {
        let code: &[u8] = &[0x0F, 0x05];
        let sites = scan_syscalls_in_code(code, 0x7FFF_FFFF_0000).sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].address, 0x7FFF_FFFF_0000);
    }

    #[test]
    fn test_scan_does_not_match_sysenter() {
        // sysenter is 0F 34, not syscall (0F 05)
        let code: &[u8] = &[
            0x0F, 0x34, // sysenter
            0x90, // nop
        ];
        let sites = scan_syscalls_in_code(code, 0x6000).sites;
        assert!(sites.is_empty());
    }

    #[test]
    fn test_scan_consecutive_syscalls() {
        let code: &[u8] = &[
            0x0F, 0x05, // syscall
            0x0F, 0x05, // syscall
            0x0F, 0x05, // syscall
        ];
        let sites = scan_syscalls_in_code(code, 0x7000).sites;
        assert_eq!(sites.len(), 3);
        assert_eq!(sites[0].offset_in_section, 0);
        assert_eq!(sites[1].offset_in_section, 2);
        assert_eq!(sites[2].offset_in_section, 4);
    }

    #[test]
    fn test_scan_invalid_bytes_do_not_panic() {
        // Invalid encodings produce INVALID instructions; scanning continues.
        let code: &[u8] = &[0xFF, 0xFF, 0x0F, 0x05];
        let sites = scan_syscalls_in_code(code, 0x8000).sites;
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].offset_in_section, 2);
    }

    #[test]
    fn test_scan_site_cap_reports_truncated() {
        // A syscall-dense region must stop collecting at the bound and
        // say so — every site costs a backward decode at resolution
        // time, so the collection cap is also the work/output budget.
        let code = [0x0F, 0x05].repeat(MAX_SYSCALL_SITES + 64);
        let CodeScan {
            sites,
            site_truncated: truncated,
            ..
        } = scan_syscalls_in_code(&code, 0x1000);
        assert_eq!(sites.len(), MAX_SYSCALL_SITES);
        assert!(truncated, "a capped collection must report truncation");
    }

    #[test]
    fn x86_scan_reports_entries_it_cannot_resolve() {
        // int 0x80; sysenter; int3
        let scan = scan_syscalls_in_code(&[0xCD, 0x80, 0x0F, 0x34, 0xCC], 0x1000);
        assert_eq!(scan.compat_entries, 2);
        assert!(scan.sites.is_empty());

        // `06 90` does not decode in 64-bit mode; the `syscall` that follows
        // is read as the immediate of `mov eax, imm32`.
        let hidden = [0x06, 0x90, 0xB8, 0x0F, 0x05, 0x00, 0x00, 0xC3];
        let scan = scan_syscalls_in_code(&hidden, 0x1000);
        assert_eq!(scan.hidden_entries, 1);
        assert_eq!(scan.first_uninterpreted, Some(3));
        assert!(!scan.is_complete());

        // Without undecodable bytes before it, that is a plain immediate,
        // and bytes that do not decode are harmless on their own.
        assert!(scan_syscalls_in_code(&hidden[2..], 0x1000).is_complete());
        assert!(scan_syscalls_in_code(&[0x06, 0x90, 0xC3], 0x1000).is_complete());
    }

    #[test]
    fn test_scan_below_cap_not_truncated() {
        let code: &[u8] = &[0x0F, 0x05];
        let CodeScan {
            sites,
            site_truncated: truncated,
            ..
        } = scan_syscalls_in_code(code, 0x1000);
        assert_eq!(sites.len(), 1);
        assert!(!truncated);
    }

    #[test]
    fn test_syscall_site_equality() {
        let a = SyscallSite {
            address: 0x1000,
            offset_in_section: 0,
        };
        let b = SyscallSite {
            address: 0x1000,
            offset_in_section: 0,
        };
        let c = SyscallSite {
            address: 0x2000,
            offset_in_section: 0,
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
