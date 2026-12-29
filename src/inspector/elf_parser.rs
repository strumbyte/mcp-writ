/// A single imported symbol with its risk classification.
#[derive(Debug, Clone)]
pub struct ImportSymbol {
    pub name: String,
    pub library: Option<String>,
    pub category: RiskCategory,
}

/// Risk categories for imported symbols.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskCategory {
    Network,
    FileSystem,
    Process,
    Crypto,
    Memory,
    Safe,
}

/// Aggregated risk flags derived from symbol analysis.
#[derive(Debug, Clone, Default)]
pub struct RiskFlags {
    pub network: bool,
    pub file_system: bool,
    pub process: bool,
    pub crypto: bool,
    pub memory: bool,
}

/// The result of analyzing an ELF binary's dynamic symbols.
#[derive(Debug, Clone)]
pub struct SymbolProfile {
    pub libraries: Vec<String>,
    pub imports: Vec<ImportSymbol>,
    pub risk_flags: RiskFlags,
    pub is_stripped: bool,
}

impl SymbolProfile {
    /// Empty profile for inputs whose symbols were never read (malformed
    /// slices, unsupported formats). Must be paired with a non-`Analyzed`
    /// symbol state so the empty lists are not mistaken for findings.
    pub(crate) fn empty() -> Self {
        Self {
            libraries: vec![],
            imports: vec![],
            risk_flags: RiskFlags::default(),
            is_stripped: false,
        }
    }
}

/// Functions that start a program, or the process that will run it.
const EXEC_SYMBOLS: &[&str] = &[
    "execve",
    "execv",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execveat",
    "fexecve",
    "fork",
    "vfork",
    "clone",
    "clone3",
    "system",
    "popen",
    "posix_spawn",
    "posix_spawnp",
];

/// True when importing `name` is evidence that the program can start others.
/// Narrower than [`RiskCategory::Process`], which also holds functions that
/// only change this process or signal another one.
pub(crate) fn starts_process(name: &str) -> bool {
    EXEC_SYMBOLS.contains(&name)
}

/// Classify a symbol name into a risk category.
///
/// A category is read as evidence of a capability, so a function that nearly
/// every program imports, or that works on any open descriptor (`poll`,
/// `read`, `mmap`), stays `Safe`.
///
/// Also used by the Mach-O parser: symbol names classify identically on
/// both platforms once the Mach-O `_` prefix is stripped.
pub(crate) fn classify_symbol(name: &str) -> RiskCategory {
    // Network-related symbols
    const NETWORK_SYMBOLS: &[&str] = &[
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "accept4",
        "send",
        "sendto",
        "sendmsg",
        "sendmmsg",
        "recv",
        "recvfrom",
        "recvmsg",
        "recvmmsg",
        "getaddrinfo",
        "gethostbyname",
        "gethostbyname2",
        "setsockopt",
        "getsockopt",
        "shutdown",
    ];

    // File system-related symbols
    const FS_SYMBOLS: &[&str] = &[
        "open",
        "open64",
        "openat",
        "openat64",
        "creat",
        "creat64",
        // What a fortified build calls in place of `open` and `openat`.
        "__open_2",
        "__open64_2",
        "__openat_2",
        "__openat64_2",
        "fopen",
        "fopen64",
        "freopen",
        "freopen64",
        "pread",
        "pread64",
        "pwrite",
        "pwrite64",
        "ftruncate",
        "ftruncate64",
        "truncate",
        "truncate64",
        "unlink",
        "unlinkat",
        "remove",
        "rename",
        "renameat",
        "renameat2",
        "mkdir",
        "mkdirat",
        "rmdir",
        "stat",
        "stat64",
        "lstat",
        "lstat64",
        "fstatat",
        "fstatat64",
        "statx",
        // `stat` and `lstat` before glibc 2.33.
        "__xstat",
        "__xstat64",
        "__lxstat",
        "__lxstat64",
        "chmod",
        "fchmod",
        "chown",
        "fchown",
        "symlink",
        "readlink",
        "link",
        "linkat",
        "opendir",
        "readdir",
        "readdir64",
        "access",
        "faccessat",
    ];

    // Process-related symbols (high risk), next to `EXEC_SYMBOLS`
    const PROCESS_SYMBOLS: &[&str] = &[
        "kill",
        "ptrace",
        "prctl",
        "setuid",
        "setgid",
        "seteuid",
        "setegid",
        "chroot",
        "pivot_root",
        "mount",
        "umount",
        "umount2",
        "unshare",
    ];

    // Crypto-related symbols
    const CRYPTO_PREFIXES: &[&str] = &[
        "SSL_", "TLS_", "EVP_", "RAND_", "RSA_", "EC_", "AES_", "DES_", "SHA1", "SHA256", "SHA512",
        "MD5", "HMAC_", "PKCS", "X509_", "BIO_", "PEM_", "OPENSSL_", "CRYPTO_",
    ];

    // Memory-related symbols (potential exploitation)
    const MEMORY_SYMBOLS: &[&str] = &["dlopen", "dlsym", "dlclose", "mprotect", "madvise"];

    if NETWORK_SYMBOLS.contains(&name) {
        return RiskCategory::Network;
    }

    if FS_SYMBOLS.contains(&name) {
        return RiskCategory::FileSystem;
    }

    if starts_process(name) || PROCESS_SYMBOLS.contains(&name) {
        return RiskCategory::Process;
    }

    if MEMORY_SYMBOLS.contains(&name) {
        return RiskCategory::Memory;
    }

    for prefix in CRYPTO_PREFIXES {
        if name.starts_with(prefix) {
            return RiskCategory::Crypto;
        }
    }

    RiskCategory::Safe
}

/// Build aggregated risk flags from a list of import symbols.
pub(crate) fn build_risk_flags(imports: &[ImportSymbol]) -> RiskFlags {
    let mut flags = RiskFlags::default();
    for sym in imports {
        match sym.category {
            RiskCategory::Network => flags.network = true,
            RiskCategory::FileSystem => flags.file_system = true,
            RiskCategory::Process => flags.process = true,
            RiskCategory::Crypto => flags.crypto = true,
            RiskCategory::Memory => flags.memory = true,
            RiskCategory::Safe => {}
        }
    }
    flags
}

/// Build the symbol profile from an already parsed ELF. Keeping the
/// goblin parse at the orchestration boundary lets the integrated
/// analyzer share one parse across symbols, strings, and syscall
/// resolution without changing this module's output contract. The flag is
/// true when a bound cut the library or import list.
pub(crate) fn symbol_profile_from_elf(elf: &goblin::elf::Elf<'_>) -> (SymbolProfile, bool) {
    use crate::inspector::macho_parser::{MAX_IMPORT_NAME_BYTES, MAX_IMPORTED_LIBS, MAX_IMPORTS};

    // Extract dynamic libraries — DT_NEEDED count is attacker-chosen,
    // so the retained list is capped like every derived collection.
    let mut name_bytes = 0usize;
    let mut truncated = false;
    let mut libraries: Vec<String> = Vec::new();
    for &s in elf.libraries.iter() {
        if libraries.len() >= MAX_IMPORTED_LIBS || name_bytes + s.len() > MAX_IMPORT_NAME_BYTES {
            truncated = true;
            break;
        }
        name_bytes += s.len();
        libraries.push(s.to_string());
    }

    // Library-hint table resolved once: scanning `libraries` per symbol
    // would be O(symbols × libs) — quadratic on a crafted .dynsym.
    let hints = LibHints::resolve(&libraries);

    // Extract import symbols from .dynsym
    let mut imports = Vec::new();
    for sym in &elf.dynsyms {
        // Skip non-import symbols:
        // - Undefined symbols (st_shndx == SHN_UNDEF) with a name are imports
        // - Skip symbols with empty names
        if sym.st_shndx != 0 {
            continue;
        }
        let name = match elf.dynstrtab.get_at(sym.st_name) {
            Some(n) if !n.is_empty() => n,
            _ => continue,
        };
        if imports.len() >= MAX_IMPORTS || name_bytes + name.len() > MAX_IMPORT_NAME_BYTES {
            truncated = true;
            break;
        }

        let category = classify_symbol(name);
        let lib = hints.find(name).map(str::to_string);

        name_bytes += name.len();
        imports.push(ImportSymbol {
            name: name.to_string(),
            library: lib,
            category,
        });
    }

    // Detect stripped binary: no .symtab section means stripped
    let is_stripped = elf.syms.is_empty();

    let risk_flags = build_risk_flags(&imports);

    let profile = SymbolProfile {
        libraries,
        imports,
        risk_flags,
        is_stripped,
    };
    (profile, truncated)
}

/// Library-hint table resolved once per file: the four pattern classes
/// each pick their first matching DT_NEEDED entry up front, so every
/// symbol lookup is O(1) instead of rescanning the whole list.
struct LibHints<'a> {
    ssl: Option<&'a str>,
    crypto: Option<&'a str>,
    pthread: Option<&'a str>,
    dl: Option<&'a str>,
}

impl<'a> LibHints<'a> {
    fn resolve(libraries: &'a [String]) -> Self {
        Self {
            ssl: libraries
                .iter()
                .find(|l| l.contains("libssl"))
                .map(String::as_str),
            crypto: libraries
                .iter()
                .find(|l| l.contains("libcrypto"))
                .map(String::as_str),
            pthread: libraries
                .iter()
                .find(|l| l.contains("libpthread"))
                .map(String::as_str),
            dl: libraries
                .iter()
                .find(|l| l.contains("libdl"))
                .map(String::as_str),
        }
    }

    /// Heuristic: try to associate a symbol with a library based on
    /// common naming patterns.
    fn find(&self, name: &str) -> Option<&'a str> {
        if name.starts_with("SSL_") || name.starts_with("TLS_") {
            return self.ssl;
        }
        if name.starts_with("EVP_")
            || name.starts_with("RAND_")
            || name.starts_with("RSA_")
            || name.starts_with("OPENSSL_")
            || name.starts_with("CRYPTO_")
        {
            return self.crypto;
        }
        if name.starts_with("pthread_") {
            return self.pthread;
        }
        if name == "dlopen" || name == "dlsym" || name == "dlclose" {
            return self.dl;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::InspectorError;

    fn parse_elf(data: &[u8]) -> Result<SymbolProfile, InspectorError> {
        let elf = crate::inspector::preflight::parse_elf(data)?;
        Ok(symbol_profile_from_elf(&elf).0)
    }

    // Helper: build a minimal valid ELF64 binary in memory.
    // This creates the smallest possible valid ELF with no sections/symbols.
    fn minimal_elf64() -> Vec<u8> {
        let mut buf = Vec::new();

        // ELF magic
        buf.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
        // EI_CLASS: ELFCLASS64
        buf.push(2);
        // EI_DATA: ELFDATA2LSB
        buf.push(1);
        // EI_VERSION: EV_CURRENT
        buf.push(1);
        // EI_OSABI: ELFOSABI_NONE
        buf.push(0);
        // EI_ABIVERSION + padding (8 bytes)
        buf.extend_from_slice(&[0u8; 8]);

        // e_type: ET_EXEC (2)
        buf.extend_from_slice(&2u16.to_le_bytes());
        // e_machine: EM_X86_64 (62)
        buf.extend_from_slice(&62u16.to_le_bytes());
        // e_version: EV_CURRENT (1)
        buf.extend_from_slice(&1u32.to_le_bytes());
        // e_entry: 0
        buf.extend_from_slice(&0u64.to_le_bytes());
        // e_phoff: 0 (no program headers)
        buf.extend_from_slice(&0u64.to_le_bytes());
        // e_shoff: 0 (no section headers)
        buf.extend_from_slice(&0u64.to_le_bytes());
        // e_flags: 0
        buf.extend_from_slice(&0u32.to_le_bytes());
        // e_ehsize: 64
        buf.extend_from_slice(&64u16.to_le_bytes());
        // e_phentsize: 56
        buf.extend_from_slice(&56u16.to_le_bytes());
        // e_phnum: 0
        buf.extend_from_slice(&0u16.to_le_bytes());
        // e_shentsize: 64
        buf.extend_from_slice(&64u16.to_le_bytes());
        // e_shnum: 0
        buf.extend_from_slice(&0u16.to_le_bytes());
        // e_shstrndx: 0
        buf.extend_from_slice(&0u16.to_le_bytes());

        buf
    }

    #[test]
    fn test_parse_minimal_elf() {
        let data = minimal_elf64();
        let profile = parse_elf(&data).expect("should parse minimal ELF");
        assert!(profile.libraries.is_empty());
        assert!(profile.imports.is_empty());
        assert!(profile.is_stripped);
        assert!(!profile.risk_flags.network);
        assert!(!profile.risk_flags.file_system);
        assert!(!profile.risk_flags.process);
        assert!(!profile.risk_flags.crypto);
    }

    #[test]
    fn test_classify_network_symbols() {
        assert_eq!(classify_symbol("socket"), RiskCategory::Network);
        assert_eq!(classify_symbol("connect"), RiskCategory::Network);
        assert_eq!(classify_symbol("bind"), RiskCategory::Network);
        assert_eq!(classify_symbol("listen"), RiskCategory::Network);
        assert_eq!(classify_symbol("send"), RiskCategory::Network);
        assert_eq!(classify_symbol("recv"), RiskCategory::Network);
        assert_eq!(classify_symbol("getaddrinfo"), RiskCategory::Network);
    }

    #[test]
    fn test_classify_filesystem_symbols() {
        assert_eq!(classify_symbol("open"), RiskCategory::FileSystem);
        assert_eq!(classify_symbol("fopen64"), RiskCategory::FileSystem);
        assert_eq!(classify_symbol("unlink"), RiskCategory::FileSystem);
        assert_eq!(classify_symbol("rename"), RiskCategory::FileSystem);
        assert_eq!(classify_symbol("mkdir"), RiskCategory::FileSystem);
        assert_eq!(classify_symbol("chmod"), RiskCategory::FileSystem);
    }

    #[test]
    fn test_classify_process_symbols() {
        assert_eq!(classify_symbol("execve"), RiskCategory::Process);
        assert_eq!(classify_symbol("fork"), RiskCategory::Process);
        assert_eq!(classify_symbol("clone"), RiskCategory::Process);
        assert_eq!(classify_symbol("system"), RiskCategory::Process);
        assert_eq!(classify_symbol("popen"), RiskCategory::Process);
        assert_eq!(classify_symbol("ptrace"), RiskCategory::Process);
        assert_eq!(classify_symbol("mount"), RiskCategory::Process);
    }

    /// Nearly every program imports these, so they prove no capability.
    #[test]
    fn common_imports_are_not_evidence() {
        for name in [
            "abort",
            "raise",
            "poll",
            "select",
            "epoll_wait",
            "inet_ntop",
            "read",
            "write",
            "close",
            "mmap",
        ] {
            assert_eq!(classify_symbol(name), RiskCategory::Safe, "{name}");
        }
    }

    #[test]
    fn only_program_starters_count_as_execution() {
        for name in EXEC_SYMBOLS {
            assert!(starts_process(name));
            assert_eq!(classify_symbol(name), RiskCategory::Process, "{name}");
        }
        for name in ["kill", "prctl", "setuid", "pclose"] {
            assert!(!starts_process(name), "{name}");
        }
    }

    #[test]
    fn test_classify_crypto_symbols() {
        assert_eq!(classify_symbol("SSL_connect"), RiskCategory::Crypto);
        assert_eq!(classify_symbol("EVP_EncryptInit"), RiskCategory::Crypto);
        assert_eq!(classify_symbol("RAND_bytes"), RiskCategory::Crypto);
        assert_eq!(classify_symbol("RSA_sign"), RiskCategory::Crypto);
        assert_eq!(classify_symbol("OPENSSL_init"), RiskCategory::Crypto);
    }

    #[test]
    fn test_classify_memory_symbols() {
        assert_eq!(classify_symbol("dlopen"), RiskCategory::Memory);
        assert_eq!(classify_symbol("dlsym"), RiskCategory::Memory);
        assert_eq!(classify_symbol("mprotect"), RiskCategory::Memory);
    }

    #[test]
    fn test_classify_safe_symbols() {
        assert_eq!(classify_symbol("printf"), RiskCategory::Safe);
        assert_eq!(classify_symbol("strlen"), RiskCategory::Safe);
        assert_eq!(classify_symbol("memcpy"), RiskCategory::Safe);
        assert_eq!(classify_symbol("__libc_start_main"), RiskCategory::Safe);
    }

    #[test]
    fn test_build_risk_flags() {
        let imports = vec![
            ImportSymbol {
                name: "socket".to_string(),
                library: None,
                category: RiskCategory::Network,
            },
            ImportSymbol {
                name: "open".to_string(),
                library: None,
                category: RiskCategory::FileSystem,
            },
            ImportSymbol {
                name: "printf".to_string(),
                library: None,
                category: RiskCategory::Safe,
            },
        ];
        let flags = build_risk_flags(&imports);
        assert!(flags.network);
        assert!(flags.file_system);
        assert!(!flags.process);
        assert!(!flags.crypto);
        assert!(!flags.memory);
    }

    #[test]
    fn test_build_risk_flags_empty() {
        let imports: Vec<ImportSymbol> = vec![];
        let flags = build_risk_flags(&imports);
        assert!(!flags.network);
        assert!(!flags.file_system);
        assert!(!flags.process);
        assert!(!flags.crypto);
        assert!(!flags.memory);
    }

    #[test]
    fn test_find_library_for_symbol_crypto() {
        let libs = vec![
            "libssl.so.3".to_string(),
            "libcrypto.so.3".to_string(),
            "libc.so.6".to_string(),
        ];
        let hints = LibHints::resolve(&libs);
        assert_eq!(hints.find("SSL_connect"), Some("libssl.so.3"));
        assert_eq!(hints.find("EVP_EncryptInit"), Some("libcrypto.so.3"));
    }

    #[test]
    fn test_find_library_for_symbol_no_match() {
        let libs = vec!["libc.so.6".to_string()];
        assert_eq!(LibHints::resolve(&libs).find("printf"), None);
    }

    #[test]
    fn test_stripped_binary_detection() {
        let data = minimal_elf64();
        let profile = parse_elf(&data).expect("should parse");
        // Our minimal ELF has no .symtab, so it's "stripped"
        assert!(profile.is_stripped);
    }

    #[test]
    fn test_parse_elf_invalid_data() {
        let data = b"not an elf file at all";
        let result = parse_elf(data);
        assert!(result.is_err());
        let InspectorError::ParseError(msg) = result.unwrap_err();
        assert!(!msg.is_empty());
    }

    #[test]
    fn test_parse_elf_truncated() {
        // Just the ELF magic, truncated
        let data = &[0x7f, b'E', b'L', b'F'];
        let result = parse_elf(data);
        assert!(result.is_err());
    }
}
