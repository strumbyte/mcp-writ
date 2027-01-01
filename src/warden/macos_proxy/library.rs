//! The library for programs that know no proxy (`library/dialer.rs`), which
//! mcp-writ carries and loads into the process of a worker with a proxy.

pub(crate) mod handoff;

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::error::{SandboxStage, WardenError};
use crate::warden::macos_sandbox::PrivateTmpDir;
use handoff::{Around, Fit, Launch};

/// What `build.rs` built. Empty if it could not, which only a build on another
/// system leaves so.
#[cfg(target_os = "macos")]
const IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dialer.dylib"));
#[cfg(not(target_os = "macos"))]
const IMAGE: &[u8] = b"a library";

/// The file of the library for one process, and the relays to the programs on
/// its `PATH` (see [`handoff`]). The process must not write to them. Gone when
/// this is dropped.
pub(crate) struct Library {
    folder: PrivateTmpDir,
    search_path: Option<OsString>,
}

impl Library {
    /// `None` if this build carries none. `path` is the `PATH` of the process,
    /// if it may start others.
    pub(crate) fn write(path: Option<&OsStr>) -> Result<Option<Self>, WardenError> {
        if IMAGE.is_empty() {
            tracing::warn!("this build cannot take programs that know no proxy to theirs");
            return Ok(None);
        }
        let mut library = Self {
            folder: PrivateTmpDir::create("lib")?,
            search_path: None,
        };
        let failed = |e| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("writing the library for the CONNECT proxy: {e}"),
            )
        };
        write_new(&library.path(), 0o400, IMAGE).map_err(failed)?;
        if let Some(path) = path {
            let programs = programs_on(path, |program| {
                handoff::fit_of_program(program) == Fit::Loads
            });
            library.search_path = write_relays(&library.path(), path, &programs).map_err(failed)?;
        }
        Ok(Some(library))
    }

    /// The `PATH` with the relays, if there are any.
    pub(crate) fn search_path(&self) -> Option<&OsStr> {
        self.search_path.as_deref()
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.folder.path().join(handoff::FILE)
    }
}

fn write_new(path: &Path, mode: u32, text: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(mode);
    std::io::Write::write_all(&mut options.open(path)?, text)
}

/// The programs that a name alone finds on `path` and that load the library,
/// each with its name.
fn programs_on(path: &OsStr, loads: impl Fn(&Path) -> bool) -> Vec<(OsString, PathBuf)> {
    let mut found = Vec::new();
    let mut names = std::collections::HashSet::new();
    let mut of_macos: Vec<&Path> = Vec::new();
    for folder in path.as_bytes().split(|b| *b == b':') {
        let folder = Path::new(OsStr::from_bytes(folder));
        // What is found there depends on the folder of the process, and comes
        // before all that follows.
        if !folder.is_absolute() {
            break;
        }
        if handoff::is_system(folder) {
            of_macos.push(folder);
            let python = Path::new(handoff::PYTHON);
            let name = python.file_name().expect("a name");
            if folder.join(name) == python
                && let Some(real) = handoff::real_python()
                && names.insert(name.to_owned())
            {
                found.push((name.to_owned(), real.to_path_buf()));
            }
            continue;
        }
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let (name, program) = (entry.file_name(), entry.path());
            if names.contains(&name)
                || !handoff::can_start(&program)
                || of_macos.iter().any(|folder| folder.join(&name).exists())
            {
                continue;
            }
            if loads(&program) {
                found.push((name.clone(), program));
            }
            names.insert(name);
        }
    }
    found
}

/// Scripts that start `programs` with `library`, and the `PATH` on which they
/// come first. `None` if there is nothing to relay to.
fn write_relays(
    library: &Path,
    path: &OsStr,
    programs: &[(OsString, PathBuf)],
) -> std::io::Result<Option<OsString>> {
    let folder = library.with_file_name(handoff::RELAYS);
    if programs.is_empty() || folder.as_os_str().as_bytes().contains(&b':') {
        return Ok(None);
    }
    std::fs::DirBuilder::new().mode(0o700).create(&folder)?;
    // With `-p` it reads no file of the user first.
    let mut start = b"#!/bin/bash -p\n".to_vec();
    start.extend(handoff::export(library.as_os_str()));
    for (name, program) in programs {
        let mut text = start.clone();
        text.extend(b"\nexec ");
        text.extend(handoff::quoted(program.as_os_str().as_bytes()));
        text.extend(b" \"$@\"\n");
        match write_new(&folder.join(name), 0o500, &text) {
            // To a disk that ignores case, two names can be one. The program
            // that comes first is the one to be found.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            written => written?,
        }
    }
    let mut all = folder.into_os_string().into_vec();
    all.push(b':');
    all.extend(path.as_bytes());
    Ok(Some(OsString::from_vec(all)))
}

/// The library of a launch that is only looked at.
pub(crate) fn planned_path() -> PathBuf {
    // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let folder = std::env::temp_dir().join("mcp-writ-lib-<launch>"); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    folder.join(handoff::FILE)
}

/// How to start `program` so that it, or what it starts, loads `library`, and
/// whether to name the library to it at all. `env` is the environment that it
/// gets, and `same_folder` says that it starts in the folder of mcp-writ.
pub(crate) fn launch_with(
    library: &Path,
    program: &Path,
    command: &str,
    args: &[String],
    env: &[(OsString, OsString)],
    same_folder: bool,
) -> (Launch, bool) {
    let value = |name: &str| env.iter().find(|(key, _)| key == name).map(|(_, v)| &**v);
    let given = Launch {
        program: program.to_path_buf(),
        args: std::iter::once(command)
            .chain(args.iter().map(String::as_str))
            .map(OsString::from)
            .collect(),
    };
    let around = Around {
        libraries: library.as_os_str(),
        path: value("PATH"),
        shell_file: value("BASH_ENV").or(value("ENV")).is_some(),
        same_folder,
    };
    let launch = handoff::keep_library(&given, &around).unwrap_or(given);
    let without = |why: &str| {
        tracing::warn!(
            "'{}' {why}: of its connections, only those that follow the proxy settings \
             (HTTPS_PROXY) reach the destinations allowed",
            launch.program.display()
        );
    };
    let named = match handoff::fit(&launch) {
        // It hands the library on.
        Fit::Ignores if handoff::is_shell(&launch.program) => true,
        Fit::Loads => true,
        Fit::Ignores => {
            without("is a program that macOS loads no library into");
            true
        }
        Fit::Dies => {
            without("cannot load the library of mcp-writ");
            false
        }
    };
    // dyld divides the variable at colons.
    let named = named && !OsStr::as_encoded_bytes(library.as_os_str()).contains(&b':');
    (launch, named)
}

/// The library, built for this system and ready to be loaded.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn build_for_tests(folder: &Path) -> PathBuf {
    let library = folder.join(handoff::FILE);
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/warden/macos_proxy/library/dialer.rs");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = std::process::Command::new(rustc)
        .args(["--edition=2024", "--crate-type=cdylib", "-Dwarnings", "-o"])
        .args([&library, &source])
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&built.stderr);
    assert!(built.status.success(), "{errors}");
    library
}

#[cfg(test)]
mod tests;
