//! The library for programs that know no proxy (`library/dialer.rs`), which
//! mcp-writ carries and loads into the process of a worker with a proxy.

pub(crate) mod handoff;

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::OpenOptionsExt;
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

/// The file of the library for one process, which must not write to it. Gone
/// when this is dropped.
pub(crate) struct Library {
    folder: PrivateTmpDir,
}

impl Library {
    /// `None` if this build carries none.
    pub(crate) fn write() -> Result<Option<Self>, WardenError> {
        if IMAGE.is_empty() {
            tracing::warn!("this build cannot take programs that know no proxy to theirs");
            return Ok(None);
        }
        let library = Self {
            folder: PrivateTmpDir::create("lib")?,
        };
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(library.path())
            .and_then(|mut file| std::io::Write::write_all(&mut file, IMAGE))
            .map_err(|e| {
                WardenError::sandbox_setup(
                    SandboxStage::Prepare,
                    format!("writing the library for the CONNECT proxy: {e}"),
                )
            })?;
        Ok(Some(library))
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.folder.path().join(handoff::FILE)
    }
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
