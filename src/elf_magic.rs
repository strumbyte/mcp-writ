use std::path::Path;

/// Returns `true` when the file at `path` starts with the ELF magic
/// bytes (`\x7fELF`). Non-existent files, files shorter than 4 bytes,
/// and non-ELF files all return `false` (never an error). Links are
/// followed (a command path may legitimately be linked), but the open
/// is nonblocking and the opened object must be a regular file: an
/// entry raced to a FIFO between the caller's type check and this open
/// cannot stall the scan waiting for a writer.
pub fn looks_like_elf(path: &Path) -> bool {
    let Ok(Some(bytes)) = crate::fspriv::read_prefix_follow_links(path, 4) else {
        return false;
    };
    bytes == [0x7f, b'E', b'L', b'F']
}
