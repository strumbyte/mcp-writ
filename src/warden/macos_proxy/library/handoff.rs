//! How a program has to be started so that the library stays with it. Shared by
//! mcp-writ, which starts the server, and the library, which is asked by the
//! server's own processes before they start another. Only `std`.
//!
//! macOS takes `DYLD_INSERT_LIBRARIES` away from the programs it ships, and
//! from whatever these start: from `/usr/bin/env` in the first line of a
//! script, and from `/bin/sh`, through which `npx` and others start a server.
//! [`keep_library`] goes past `env`, goes past the shell where it has only to
//! start one program, and else has the shell set the variable again.
//!
//! Where a program of macOS looks for another on the `PATH`, as `env` does in
//! such a shell, it finds a relay first: a script of mcp-writ that sets the
//! variable and starts the real one. Here the real one is taken at once.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The name of the library's file, by which its place in [`VARIABLE`] is
/// recognized.
pub(crate) const FILE: &str = "libmcp-writ-dialer.dylib";

/// Where the system reads what to load. Linux serves to test.
pub(crate) const VARIABLE: &str = if cfg!(target_os = "macos") {
    "DYLD_INSERT_LIBRARIES"
} else {
    "LD_PRELOAD"
};

/// The folder of the relays, beside the library.
pub(crate) const RELAYS: &str = "bin";

/// What macOS has here only finds the real Python and starts it.
pub(crate) const PYTHON: &str = "/usr/bin/python3";
const REAL_PYTHON: &str = "/Library/Developer/CommandLineTools/usr/bin/python3";

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Launch {
    pub program: PathBuf,
    /// With the name of the program as the first.
    pub args: Vec<OsString>,
}

/// What a start depends on beside the program and its arguments.
pub(crate) struct Around<'a> {
    /// The value of [`VARIABLE`] for the new program.
    pub libraries: &'a OsStr,
    /// The `PATH` of the new program.
    pub path: Option<&'a OsStr>,
    /// Whether its environment names a file that a shell runs first.
    pub shell_file: bool,
    /// Whether it starts in the folder of the process that asks, so that a
    /// relative path means the same to both.
    pub same_folder: bool,
}

impl Around<'_> {
    fn relays(&self) -> Option<PathBuf> {
        let mut libraries = self.libraries.as_bytes().split(|b| *b == b':');
        let ours = libraries.find(|library| library.ends_with(FILE.as_bytes()))?;
        Some(Path::new(OsStr::from_bytes(ours)).with_file_name(RELAYS))
    }
}

/// How `launch` has to be changed for the library to stay, if it has to be and
/// can be. What is not understood stays as it is.
pub(crate) fn keep_library(launch: &Launch, around: &Around) -> Option<Launch> {
    let mut now = launch.clone();
    // A script may start a shell that starts a script.
    for _ in 0..8 {
        let (next, last) = if now.program.parent() == around.relays().as_deref() {
            (behind_relay(&now, around), false)
        } else if now.program == Path::new(PYTHON) {
            (behind_python(&now), false)
        } else if is_env(&now.program) {
            (behind_env(&now, around), false)
        } else if is_shell(&now.program) {
            match behind_shell(&now, around) {
                Some(next) => (Some(next), false),
                None => (with_export(&now, around), true),
            }
        } else {
            (by_interpreter(&now), false)
        };
        match next {
            Some(next) => now = next,
            None => break,
        }
        if last {
            break;
        }
    }
    (now != *launch).then_some(now)
}

/// Programs from here never load the library.
pub(crate) fn is_system(program: &Path) -> bool {
    [
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/libexec",
        "/System",
    ]
    .iter()
    .any(|folder| program.starts_with(folder))
}

fn is_env(program: &Path) -> bool {
    is_system(program) && program.ends_with("env")
}

/// A program of macOS that only starts another.
fn leads_on(program: &Path) -> bool {
    is_env(program) || is_shell(program) || program == Path::new(PYTHON)
}

pub(crate) fn is_shell(program: &Path) -> bool {
    let name = program.file_name().and_then(OsStr::to_str);
    is_system(program) && matches!(name, Some("sh" | "bash" | "dash" | "zsh" | "ksh"))
}

/// The words after `#!`. macOS gives the interpreter each as an argument.
fn first_line(program: &Path) -> Option<Vec<OsString>> {
    let mut head = Vec::new();
    let file = std::fs::File::open(program).ok()?;
    file.take(512).read_to_end(&mut head).ok()?;
    let rest = head.strip_prefix(b"#!")?;
    let line = &rest[..rest.iter().position(|b| *b == b'\n')?];
    plain_words(line)
}

/// Divided at blanks, if nothing in it has a meaning of its own.
fn plain_words(text: &[u8]) -> Option<Vec<OsString>> {
    if text.iter().any(|b| b"'\"\\$#\r".contains(b)) {
        return None;
    }
    let words = text.split(|b| matches!(b, b' ' | b'\t'));
    let words: Vec<_> = words
        .filter(|word| !word.is_empty())
        .map(|word| OsString::from_vec(word.to_vec()))
        .collect();
    (!words.is_empty()).then_some(words)
}

/// A script whose interpreter would lose the library: the start that the
/// system makes of it.
fn by_interpreter(launch: &Launch) -> Option<Launch> {
    let mut args = first_line(&launch.program)?;
    let program = PathBuf::from(&args[0]);
    if !leads_on(&program) {
        return None;
    }
    args.push(launch.program.clone().into());
    args.extend(launch.args.iter().skip(1).cloned());
    Some(Launch { program, args })
}

/// The program that the relay would start.
fn behind_relay(launch: &Launch, around: &Around) -> Option<Launch> {
    Some(Launch {
        program: find(launch.program.file_name()?, around)?,
        args: launch.args.clone(),
    })
}

/// The real Python, if the library helps there. It goes by its own name.
fn behind_python(launch: &Launch) -> Option<Launch> {
    let program = real_python()?;
    let mut args = launch.args.clone();
    *args.first_mut()? = program.into();
    Some(Launch {
        program: program.into(),
        args,
    })
}

pub(crate) fn real_python() -> Option<&'static Path> {
    let python = Path::new(REAL_PYTHON);
    (fit_of_program(python) == Fit::Loads).then_some(python)
}

/// The program that `env` would start.
fn behind_env(launch: &Launch, around: &Around) -> Option<Launch> {
    let mut words = launch.args.get(1..)?.to_vec();
    if words.first()? == "-S" {
        words.remove(0);
        let split = plain_words(words.first()?.as_bytes())?;
        words.splice(..1, split);
    }
    let name = words.first()?;
    if name.as_bytes().starts_with(b"-") || name.as_bytes().contains(&b'=') {
        return None;
    }
    let program = find(name, around).filter(|program| needs_no_shell(program))?;
    Some(Launch {
        program,
        args: words,
    })
}

/// Whether the system starts `program` by itself. A text that does not name its
/// interpreter is run by the shell, or by what stands in for it in `env`.
fn needs_no_shell(program: &Path) -> bool {
    const IMAGES: [&[u8]; 4] = [
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
        b"\x7fELF",
    ];
    let mut head = Vec::new();
    let file = std::fs::File::open(program);
    file.is_ok_and(|file| file.take(4).read_to_end(&mut head).is_ok())
        && (head.starts_with(b"#!") || IMAGES.contains(&&*head))
}

/// The program that the shell would start, if that is all it has to do.
fn behind_shell(launch: &Launch, around: &Around) -> Option<Launch> {
    let [_, flag, command, ..] = &launch.args[..] else {
        return None;
    };
    // `zsh` reads files of the user before anything else.
    if flag != "-c" || around.shell_file || launch.program.file_name()? == "zsh" {
        return None;
    }
    let args = one_command(command.as_bytes())?;
    let program = find(&args[0], around)?;
    let gains = (!is_system(&program) || leads_on(&program)) && needs_no_shell(&program);
    gains.then_some(Launch { program, args })
}

/// The shell sets the variable before it does anything else. `None` also where
/// it already does.
fn with_export(launch: &Launch, around: &Around) -> Option<Launch> {
    let mut at = 1;
    let plain = |arg: &OsStr, more: &[u8]| {
        let letters = arg.as_bytes().strip_prefix(b"-").unwrap_or_default();
        let known = |b: &u8| b"aefhluvx".contains(b) || more.contains(b);
        !letters.is_empty() && letters.iter().all(known)
    };
    while plain(launch.args.get(at)?, b"") {
        at += 1;
    }
    let mut export = export(around.libraries);
    export.extend(b"; ");
    let mut args = launch.args.clone();
    if plain(&args[at], b"c") {
        let command = args.get_mut(at + 1)?;
        if command.as_bytes().starts_with(&export) {
            return None;
        }
        export.extend(command.as_bytes());
        *command = OsString::from_vec(export);
    } else {
        let script = args[at].as_bytes();
        // Without a slash, `.` would look for it on the PATH alone.
        if script.starts_with(b"-") || script.starts_with(b"+") || !script.contains(&b'/') {
            return None;
        }
        // To the script, `$0` and its arguments are what they would be.
        export.extend(b". \"$0\"");
        args.splice(at..at, ["-c".into(), OsString::from_vec(export)]);
    }
    Some(Launch {
        program: launch.program.clone(),
        args,
    })
}

/// Has a shell set [`VARIABLE`].
pub(crate) fn export(libraries: &OsStr) -> Vec<u8> {
    let mut out = format!("export {VARIABLE}=").into_bytes();
    out.extend(quoted(libraries.as_bytes()));
    out
}

pub(crate) fn quoted(text: &[u8]) -> Vec<u8> {
    let mut out = vec![b'\''];
    for byte in text {
        match byte {
            b'\'' => out.extend(b"'\\''"),
            byte => out.push(*byte),
        }
    }
    out.push(b'\'');
    out
}

/// What a shell does by itself, whatever is on the PATH. Those that are also
/// programs of the system are left out: they gain nothing.
const OF_THE_SHELL: &[&str] = &[
    "!", ".", ":", "[", "[[", "alias", "bg", "bind", "break", "builtin", "caller", "case", "cd",
    "command", "compgen", "complete", "continue", "coproc", "declare", "dirs", "disown", "do",
    "done", "echo", "elif", "else", "enable", "esac", "eval", "exec", "exit", "export", "false",
    "fc", "fg", "fi", "for", "function", "getopts", "hash", "help", "history", "if", "in", "jobs",
    "kill", "let", "local", "logout", "popd", "printf", "pushd", "pwd", "read", "readonly",
    "return", "select", "set", "shift", "shopt", "source", "suspend", "test", "then", "time",
    "times", "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset", "until",
    "wait", "while",
];

/// The words of `command`, if it is one program with its arguments and nothing
/// for the shell to work out.
fn one_command(command: &[u8]) -> Option<Vec<OsString>> {
    let mut words: Vec<OsString> = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut bytes = command.iter().copied();
    while let Some(byte) = bytes.next() {
        match byte {
            b' ' | b'\t' => words.extend(word.take().map(OsString::from_vec)),
            b'\'' | b'"' => {
                let word = word.get_or_insert_default();
                loop {
                    match bytes.next()? {
                        end if end == byte => break,
                        b'$' | b'`' | b'\\' if byte == b'"' => return None,
                        inside => word.push(inside),
                    }
                }
            }
            b'\\' => match bytes.next()? {
                b'\n' => return None,
                next => word.get_or_insert_default().push(next),
            },
            // An assignment, if it comes before the program.
            b'=' if words.is_empty() => return None,
            b if b.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&b) || b >= 0x80 => {
                word.get_or_insert_default().push(b);
            }
            _ => return None,
        }
    }
    words.extend(word.map(OsString::from_vec));
    if words.first()? == "exec" {
        words.remove(0);
    }
    let name = words.first()?;
    let own = OF_THE_SHELL.iter().any(|own| name == own);
    (!own && !name.is_empty() && !name.as_bytes().starts_with(b"-")).then_some(words)
}

pub(crate) fn can_start(path: &Path) -> bool {
    let found = std::fs::metadata(path);
    found.is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
}

/// Where the program `name` is, as `execvp` looks for it, and never a relay.
pub(crate) fn find(name: &OsStr, around: &Around) -> Option<PathBuf> {
    let relays = around.relays();
    let knows = |path: &Path| path.is_absolute() || around.same_folder;
    if name.as_bytes().contains(&b'/') {
        let path = PathBuf::from(name);
        return (knows(&path) && can_start(&path)).then_some(path);
    }
    for folder in around.path?.as_bytes().split(|b| *b == b':') {
        let folder = Path::new(OsStr::from_bytes(match folder {
            b"" => b".",
            folder => folder,
        }));
        if Some(folder) == relays.as_deref() {
            continue;
        }
        // The program may be in a folder that cannot be looked at from here.
        if !knows(folder) {
            return None;
        }
        let path = folder.join(name);
        if can_start(&path) {
            return Some(path);
        }
    }
    None
}

/// What becomes of a program that is started with the library.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Fit {
    Loads,
    /// It runs as if there were none.
    Ignores,
    /// The system ends it, because it has to load the library and cannot.
    Dies,
}

pub(crate) fn fit(launch: &Launch) -> Fit {
    fit_of_program(&launch.program)
}

pub(crate) fn fit_of_program(program: &Path) -> Fit {
    let interpreter = first_line(program).map(|words| PathBuf::from(&words[0]));
    let image = interpreter.as_deref().unwrap_or(program);
    if is_system(image) {
        return Fit::Ignores;
    }
    let own = match std::env::consts::ARCH {
        "aarch64" => ARM64,
        _ => X86_64,
    };
    let file = std::fs::File::open(image).ok();
    file.and_then(|mut file| fit_of(&mut file, own))
        .unwrap_or(Fit::Ignores)
}

const ARM64: u32 = 0x0100_000c;
const X86_64: u32 = 0x0100_0007;

trait Image: Read + Seek {
    fn part(&mut self, at: u64, len: u64) -> Option<Vec<u8>> {
        self.seek(SeekFrom::Start(at)).ok()?;
        let mut bytes = Vec::new();
        self.take(len).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 == len).then_some(bytes)
    }
}
impl<T: Read + Seek> Image for T {}

fn little(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn big(bytes: &[u8], at: usize) -> Option<u32> {
    little(bytes, at).map(u32::swap_bytes)
}

/// Reads as much of a program as says whether it loads a library made for
/// `own`, the kind of processor. `None` if it is no program for macOS.
pub(crate) fn fit_of(image: &mut (impl Read + Seek), own: u32) -> Option<Fit> {
    let head = image.part(0, 8)?;
    let parts = match big(&head, 0)? {
        magic @ (0xcafe_babe | 0xcafe_babf) => {
            let count = big(&head, 4)?;
            // A Java class starts like this too, with its version here.
            if count > 30 {
                return None;
            }
            let wide = magic == 0xcafe_babf;
            let size = if wide { 32 } else { 20 };
            let table = image.part(8, u64::from(count) * size as u64)?;
            let mut parts = Vec::new();
            for entry in table.chunks_exact(size) {
                let at = match wide {
                    true => u64::from(big(entry, 8)?) << 32 | u64::from(big(entry, 12)?),
                    false => big(entry, 8)?.into(),
                };
                parts.push(at);
            }
            parts
        }
        _ => vec![0],
    };
    let mut found = None;
    for start in parts {
        let head = image.part(start, 32)?;
        if little(&head, 0)? != 0xfeed_facf {
            return None;
        }
        if little(&head, 4)? != own {
            continue;
        }
        // The kinds of ARM64 after the first two (arm64e) sign pointers. The
        // system prefers such a part to one of the others.
        let signs_pointers = own == ARM64 && little(&head, 8)? & 0xff_ffff > 1;
        if signs_pointers || found.is_none() {
            found = Some((start, head, signs_pointers));
        }
    }
    match found {
        Some((start, head, signs_pointers)) => fit_of_part(image, start, &head, signs_pointers),
        None => Some(Fit::Dies),
    }
}

/// With `signs_pointers`, the process takes no library that does not sign them
/// too, whatever its own signature allows.
fn fit_of_part(
    image: &mut impl Image,
    start: u64,
    head: &[u8],
    signs_pointers: bool,
) -> Option<Fit> {
    let size = little(head, 20)?.min(1 << 20);
    let commands = image.part(start + 32, size.into())?;
    let mut at = 0;
    let signature = loop {
        match (little(&commands, at), little(&commands, at + 4)) {
            (Some(0x1d), _) => break start + u64::from(little(&commands, at + 8)?),
            (Some(_), Some(size)) if size >= 8 => at += size as usize,
            _ if signs_pointers => return Some(Fit::Dies),
            _ => return Some(Fit::Loads),
        }
    };
    let head = image.part(signature, 12)?;
    if big(&head, 0)? != 0xfade_0cc0 {
        return None;
    }
    let count = big(&head, 8)?.min(64);
    let index = image.part(signature + 12, u64::from(count) * 8)?;
    let (mut flags, mut entitlements) = (0, String::new());
    for entry in index.as_chunks::<8>().0 {
        let part = signature + u64::from(big(entry, 4)?);
        match big(entry, 0)? {
            0 => flags = big(&image.part(part, 16)?, 12)?,
            5 => {
                let size = big(&image.part(part, 8)?, 4)?.clamp(8, 1 << 20);
                let text = image.part(part + 8, u64::from(size) - 8)?;
                entitlements = String::from_utf8_lossy(&text).into_owned();
            }
            _ => {}
        }
    }
    let may = |what: &str| {
        let key = format!("<key>com.apple.security.{what}</key>");
        let after = entitlements.split_once(&key);
        after.is_some_and(|(_, after)| after.trim_start().starts_with("<true/>"))
    };
    const RESTRICT: u32 = 0x800;
    const ONLY_SAME_SIGNER: u32 = 0x2000;
    const HARDENED: u32 = 0x1_0000;
    let asks = may("cs.allow-dyld-environment-variables") || may("get-task-allow");
    Some(if flags & (RESTRICT | HARDENED) != 0 && !asks {
        Fit::Ignores
    } else if signs_pointers
        || flags & (ONLY_SAME_SIGNER | HARDENED) != 0 && !may("cs.disable-library-validation")
    {
        Fit::Dies
    } else {
        Fit::Loads
    })
}
