use std::fs;
use std::path::Path;

/// Write a stand-in for the Linux `mcp-secure-runner` of this host's
/// architecture: the smallest static ELF, plus `marker` after its header.
/// Image preparation accepts only a static ELF for the image's architecture;
/// nothing in these suites executes the file.
pub fn write_fake_linux_runner(path: &Path, marker: &[u8]) {
    let machine: u16 = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    // ELF64, little-endian, current version.
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    elf.extend_from_slice(&[0; 8]);
    elf.extend_from_slice(&2u16.to_le_bytes()); // e_type: ET_EXEC
    elf.extend_from_slice(&machine.to_le_bytes());
    elf.extend_from_slice(&1u32.to_le_bytes()); // e_version
    elf.extend_from_slice(&[0; 28]); // no entry point, headers or flags
    // e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    for size in [64u16, 56, 0, 64, 0, 0] {
        elf.extend_from_slice(&size.to_le_bytes());
    }
    assert_eq!(elf.len(), 64);
    elf.extend_from_slice(marker);
    fs::write(path, elf).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}
