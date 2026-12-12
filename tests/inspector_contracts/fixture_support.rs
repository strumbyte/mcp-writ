//! Shared binary fixture builders for the Inspector contract tests.
//!
//! The ELF64 builder keeps the section-string-table placement explicit. The
//! former P4 inputs fit the compact `0x180` layout, while the Linux AArch64
//! backward-window input needs the extended `0x1b0` layout; neither constant
//! is silently applied to the other module.

/// Build a minimal ELF64 image with an optional executable `.text` section.
pub(crate) fn elf64_with_text(
    machine: u16,
    osabi: u8,
    text: Option<(&[u8], u64)>,
    text_size_override: Option<u64>,
    shstrtab_off: u64,
) -> Vec<u8> {
    elf64_with_section(
        machine,
        osabi,
        ".text",
        0x6,
        text,
        text_size_override,
        shstrtab_off,
    )
}

/// Build a minimal ELF64 image with an optional named section.
///
/// Layout: ehdr(64) | pad to 0x100 | section | .shstrtab at
/// `shstrtab_off` | pad to 0x200 | shdrs. `text_size_override` lets tests
/// declare a section larger than its content (out-of-bounds malformed input).
/// `section_flags` is the raw `sh_flags` value (0x6 = SHF_ALLOC|SHF_EXECINSTR).
pub(crate) fn elf64_with_section(
    machine: u16,
    osabi: u8,
    section_name: &str,
    section_flags: u64,
    text: Option<(&[u8], u64)>,
    text_size_override: Option<u64>,
    shstrtab_off: u64,
) -> Vec<u8> {
    let text_off: u64 = 0x100;
    let shoff: u64 = 0x200;
    let shnum: u16 = if text.is_some() { 3 } else { 2 };

    // shstrtab: \0 <section_name>\0 .shstrtab\0
    let mut shstrtab: Vec<u8> = vec![0];
    let section_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(section_name.as_bytes());
    shstrtab.push(0);
    let shstrtab_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab");
    shstrtab.push(0);

    if let Some((bytes, _)) = text {
        let text_end = text_off + bytes.len() as u64;
        assert!(
            text_end <= shstrtab_off,
            "section bytes end at 0x{text_end:x} and overlap .shstrtab at 0x{shstrtab_off:x}"
        );
    }
    assert!(
        shstrtab_off + shstrtab.len() as u64 <= shoff,
        ".shstrtab at 0x{shstrtab_off:x} overlaps section headers at 0x{shoff:x}"
    );

    let mut b = vec![0u8; 0x400];
    // e_ident
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1; // EV_CURRENT
    b[7] = osabi;
    // e_type=ET_EXEC, e_machine, e_version
    b[16..18].copy_from_slice(&2u16.to_le_bytes());
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_entry, e_phoff=0, e_shoff
    let entry = text.map(|(_, v)| v).unwrap_or(0);
    b[24..32].copy_from_slice(&entry.to_le_bytes());
    b[32..40].copy_from_slice(&0u64.to_le_bytes());
    b[40..48].copy_from_slice(&shoff.to_le_bytes());
    // e_ehsize, e_phentsize, e_phnum=0, e_shentsize, e_shnum, e_shstrndx
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&shnum.to_le_bytes());
    b[62..64].copy_from_slice(&(shnum - 1).to_le_bytes());

    if let Some((bytes, _)) = text {
        b[text_off as usize..text_off as usize + bytes.len()].copy_from_slice(bytes);
    }
    b[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(&shstrtab);

    #[allow(clippy::too_many_arguments)]
    fn shdr(
        b: &mut [u8],
        idx: usize,
        shoff: usize,
        name: u32,
        ty: u32,
        flags: u64,
        addr: u64,
        off: u64,
        size: u64,
    ) {
        let base = shoff + idx * 64;
        b[base..base + 4].copy_from_slice(&name.to_le_bytes());
        b[base + 4..base + 8].copy_from_slice(&ty.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&flags.to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&addr.to_le_bytes());
        b[base + 24..base + 32].copy_from_slice(&off.to_le_bytes());
        b[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
        b[base + 48..base + 56].copy_from_slice(&1u64.to_le_bytes()); // addralign
    }

    let shoff_usize = shoff as usize;
    if let Some((bytes, vaddr)) = text {
        let size = text_size_override.unwrap_or(bytes.len() as u64);
        // SHT_PROGBITS=1
        shdr(
            &mut b,
            1,
            shoff_usize,
            section_name_off,
            1,
            section_flags,
            vaddr,
            text_off,
            size,
        );
        shdr(
            &mut b,
            2,
            shoff_usize,
            shstrtab_name_off,
            3,
            0,
            0,
            shstrtab_off,
            shstrtab.len() as u64,
        );
    } else {
        shdr(
            &mut b,
            1,
            shoff_usize,
            shstrtab_name_off,
            3,
            0,
            0,
            shstrtab_off,
            shstrtab.len() as u64,
        );
    }
    b
}
