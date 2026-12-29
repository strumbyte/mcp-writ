use super::*;
use crate::inspector::macho_parser;

fn u32s(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn macho(commands: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
    let body = commands.concat();
    let mut out = u32s(&[
        0xfeed_facf,
        0x0100_000c,
        0,
        2,
        commands.len() as u32,
        body.len() as u32,
        0,
        0,
    ]);
    out.extend(body);
    out.extend_from_slice(tail);
    out
}

fn segment(nsects: u32) -> Vec<u8> {
    let mut out = u32s(&[lc::LC_SEGMENT_64, 72]);
    out.extend(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    out.extend([0u8; 32]);
    out.extend(u32s(&[5, 5, nsects, 0]));
    out
}

fn dylib(name: &str) -> Vec<u8> {
    let size = (24 + name.len() + 1).next_multiple_of(8);
    let mut out = u32s(&[lc::LC_LOAD_DYLIB, size as u32, 24, 0, 0, 0]);
    out.extend(name.as_bytes());
    out.resize(size, 0);
    out
}

fn symtab(symoff: u32, nsyms: u32, stroff: u32) -> Vec<u8> {
    u32s(&[lc::LC_SYMTAB, 24, symoff, nsyms, stroff, 0])
}

fn undefined_symbol(name_at: u32) -> Vec<u8> {
    let mut out = u32s(&[name_at]);
    out.extend([1, 0, 0, 0]);
    out.extend([0u8; 8]);
    out
}

/// A Mach-O image with one library and `ops` as its bind stream.
fn with_binds(ops: &[u8]) -> Vec<u8> {
    let lib = dylib("/usr/lib/libSystem.B.dylib");
    let ops_at = (32 + lib.len() + 72 + 48) as u32;
    let mut info = u32s(&[lc::LC_DYLD_INFO_ONLY, 48, 0, 0, ops_at, ops.len() as u32]);
    info.resize(48, 0);
    macho(&[lib, segment(0), info], ops)
}

fn imports(bytes: &[u8]) -> (Vec<(String, Option<String>)>, Option<String>) {
    let parsed = parse_macho(bytes).expect("parses");
    let (profile, partial) = macho_parser::symbol_profile(bytes, &parsed);
    let names = profile
        .imports
        .into_iter()
        .map(|i| (i.name, i.library))
        .collect();
    (names, partial)
}

fn assert_refused<T>(result: Result<T, InspectorError>, want: &str) {
    match result {
        Err(e) => assert!(e.to_string().contains(want), "{e}"),
        Ok(_) => panic!("accepted; expected: {want}"),
    }
}

#[test]
fn bind_repeat_count_is_one_import() {
    // Bind `_socket` 2^62 times.
    let mut ops = b"\x11\x40_socket\0\x70\x00\xc0".to_vec();
    ops.extend([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x40, 0x00]);
    let (names, partial) = imports(&with_binds(&ops));
    let library = Some("/usr/lib/libSystem.B.dylib".to_string());
    assert_eq!(names, [("_socket".to_string(), library)]);
    assert_eq!(partial, None);
}

#[test]
fn bind_ordinal_without_a_library_keeps_the_import() {
    let (names, partial) = imports(&with_binds(b"\x1f\x40_socket\0\x70\x00\x90"));
    assert_eq!(names, [("_socket".to_string(), None)]);
    assert_eq!(partial, None);
}

#[test]
fn truncated_bind_stream_is_partial() {
    let (names, partial) = imports(&with_binds(b"\x11\x40_socket\0\x90\x70\x80"));
    assert_eq!(names.len(), 1);
    assert!(partial.unwrap().contains("bind/dyld info"));
}

#[test]
fn symbol_count_past_the_file_end_stops_there() {
    let names_at = 32 + 24 + 16;
    let mut tail = undefined_symbol(1);
    tail.extend(b"\0_fork\0");
    let bytes = macho(&[symtab(56, u32::MAX, names_at)], &tail);
    let (names, partial) = imports(&bytes);
    assert_eq!(names, [("_fork".to_string(), None)]);
    assert!(partial.is_some());
}

#[test]
fn symbols_sharing_one_name_are_one_import() {
    let mut tail = undefined_symbol(1).repeat(3);
    let names_at = 56 + tail.len() as u32;
    tail.extend(b"\0_fork\0");
    let (names, partial) = imports(&macho(&[symtab(56, 3, names_at)], &tail));
    assert_eq!(names, [("_fork".to_string(), None)]);
    assert_eq!(partial, None);
}

#[test]
fn macho_command_contents_must_fit_the_command() {
    assert!(parse_macho(&macho(&[segment(0), dylib("/a")], &[])).is_ok());
    assert_refused(
        parse_macho(&macho(&[segment(1)], &[0; 80])),
        "sections do not fit",
    );
    assert_refused(
        parse_macho(&macho(&[segment(u32::MAX)], &[])),
        "sections do not fit",
    );
    // The name lies outside the command.
    let shared = u32s(&[lc::LC_LOAD_DYLIB, 24, 24, 0, 0, 0]);
    assert_refused(
        parse_macho(&macho(&[shared], b"/lib\0")),
        "name is not terminated",
    );
    let empty = u32s(&[lc::LC_UUID, 0]);
    assert_refused(parse_macho(&macho(&[empty], &[])), "smaller than");
    let long = u32s(&[lc::LC_UUID, 4096]);
    assert_refused(parse_macho(&macho(&[long], &[])), "past the end");
}

/// `(type, offset, size)` program headers and section headers.
fn elf(segments: &[(u32, u64, u64)], sections: &[(u32, u64, u64)], shstrndx: u16) -> Vec<u8> {
    let phoff = 64u64;
    let shoff = phoff + 56 * segments.len() as u64;
    let mut out = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    out.extend(2u16.to_le_bytes());
    out.extend(62u16.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for v in [0, phoff, shoff] {
        out.extend(v.to_le_bytes());
    }
    out.extend(0u32.to_le_bytes());
    for v in [
        64,
        56,
        segments.len() as u16,
        64,
        sections.len() as u16,
        shstrndx,
    ] {
        out.extend(v.to_le_bytes());
    }
    for &(kind, offset, size) in segments {
        out.extend(u32s(&[kind, 4]));
        for v in [offset, offset, offset, size, size, 1] {
            out.extend(v.to_le_bytes());
        }
    }
    for &(kind, offset, size) in sections {
        out.extend(u32s(&[0, kind]));
        for v in [0, 0, offset, size] {
            out.extend(v.to_le_bytes());
        }
        out.extend(u32s(&[0, 0]));
        for v in [1u64, 0] {
            out.extend(v.to_le_bytes());
        }
    }
    out
}

const SHT_STRTAB: u32 = 3;

#[test]
fn elf_with_an_oversized_string_table_is_refused() {
    let table = |size: usize| {
        let mut bytes = elf(&[], &[(0, 0, 0), (SHT_STRTAB, 4096, size as u64)], 1);
        bytes.resize(4096 + size, 0);
        bytes
    };
    assert!(parse_elf(&table(64)).is_ok());
    assert_refused(
        parse_elf(&table(MAX_STRING_TABLE_ENTRIES)),
        "string tables hold more than",
    );
}

#[test]
fn elf_with_repeated_interpreter_segments_is_refused() {
    let build = |count: usize| {
        let mut bytes = elf(&vec![(PT_INTERP, 4096, 4096); count], &[], 0);
        bytes.resize(4096, 0);
        bytes.extend([b'a'; 4095]);
        bytes.push(0);
        bytes
    };
    assert!(parse_elf(&build(1)).is_ok());
    assert_refused(parse_elf(&build(20)), "interpreter segments");
}

#[test]
fn elf_with_dynamic_entries_times_segments_too_large_is_refused() {
    let dynamic_size = 16 * 40_000u64;
    let build = |segments: usize| {
        let mut headers = vec![(1, 0, 0); segments];
        headers[0] = (PT_DYNAMIC, 0, dynamic_size);
        let mut bytes = elf(&headers, &[], 0);
        bytes.resize(bytes.len() + dynamic_size as usize, 0);
        bytes
    };
    assert!(check_elf(&build(2)).is_ok());
    assert_refused(check_elf(&build(2000)), "dynamic section");
}
