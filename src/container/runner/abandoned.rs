//! Launches whose guard ended without removing them: killed with SIGKILL,
//! or unable to confirm their own cleanup.
//!
//! A launch stages its files in a held directory (see
//! [`crate::fspriv::create_held_tempdir`]) that names its engine and launch
//! id. Once the guard is gone the lock is free, and whoever takes it
//! removes the container named after the launch, then the directory: the
//! next launch with the same engine and `TMPDIR`, and on macOS the guard's
//! cleanup owner (see [`crate::stop_signal::owner`]) as soon as the guard
//! has ended. Linux needs no owner: the kernel signals the engine CLI when
//! the guard ends, and the CLI passes the signal on to the container; a
//! container that misses, because its CLI was killed too, waits for the
//! next launch.

use std::path::Path;

use crate::container::backends;
use crate::container::engine::ContainerEngine;

/// The label a launch of `engine` stages its files under.
pub(super) fn staging_label(engine: &str, launch_id: uuid::Uuid) -> String {
    format!("{}{}", label_prefix(engine), launch_id.simple())
}

fn label_prefix(engine: &str) -> String {
    format!("run-image-{engine}-")
}

/// The start of the name of every directory
/// [`crate::fspriv::create_held_tempdir`] makes for a [`staging_label`] of
/// `engine`.
fn staging_prefix(engine: &str) -> String {
    format!("mcp-writ-{}", label_prefix(engine))
}

/// Remove the containers and the staged files of `engine`'s launches whose
/// guard is gone.
pub(super) fn remove_abandoned_launches(engine: &dyn ContainerEngine) {
    let temp = std::env::temp_dir(); // nosemgrep: rust.lang.security.temp-dir.temp-dir
    let prefix = staging_prefix(engine.name());
    for (dir, _held) in crate::fspriv::abandoned_dirs(&temp, &prefix) {
        if !remove_launch(engine, &prefix, &dir) {
            // An engine that does not answer is slow to fail.
            break;
        }
    }
}

/// Remove the container of the launch staged in `dir`, whose lock the
/// caller holds, then `dir`. `false` when the engine could not prove the
/// container gone: the files then stay for the next launch.
fn remove_launch(engine: &dyn ContainerEngine, prefix: &str, dir: &Path) -> bool {
    // Any program of this user can create such a directory, so it may name
    // nothing but a launch's container.
    let Some(launch_id) = dir
        .file_name()
        .and_then(|name| name.to_str()?.strip_prefix(prefix)?.split('-').next())
        .and_then(|id| uuid::Uuid::try_parse(id).ok())
    else {
        return true;
    };
    if !backends::oci::remove_unit(engine, &super::unit_name(launch_id)) {
        eprintln!(
            "[run-image] a killed launch's container may still run; its files stay at {}",
            dir.display()
        );
        return false;
    }
    if let Err(e) = std::fs::remove_dir_all(dir) {
        eprintln!("[run-image] cannot remove {}: {e}", dir.display());
    }
    true
}

/// The kind of a cleanup owner record that names a staged launch: its
/// engine and the name of its staging directory.
#[cfg(target_os = "macos")]
pub(crate) const LEFT_LAUNCH: &str = "launch";

/// Have the cleanup owner remove the launch staged in `dir` should the
/// guard end first. macOS sends the engine CLI no signal when the guard
/// ends, so nothing else would end a container whose server ignores the
/// end of its input, or remove the stopped unit Apple's `container` keeps.
#[cfg(target_os = "macos")]
pub(super) fn leave_to_cleanup_owner(engine: &str, dir: &Path) {
    let recorded = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| std::io::Error::other("the staging directory has no name"))
        .and_then(|name| crate::stop_signal::owner::after_guard(&[LEFT_LAUNCH, engine, name]));
    if let Err(e) = recorded {
        eprintln!(
            "[run-image] warning: cannot start the process that cleans up after a SIGKILL: {e}; \
             only the next launch would remove the container"
        );
    }
}

/// The cleanup owner's part of a [`LEFT_LAUNCH`] record, once the guard
/// has ended: remove the launch as the next launch would. The guard's own
/// cleanup removes the directory, which leaves nothing to do.
#[cfg(target_os = "macos")]
pub(crate) fn remove_left_launch(fields: &[String]) {
    use std::time::{Duration, Instant};
    let [engine, name] = fields else {
        return;
    };
    let prefix = staging_prefix(engine);
    // It names a staging directory in the temporary directory, nothing else.
    if !name.starts_with(&prefix)
        || !name.ends_with(crate::fspriv::HELD_SUFFIX)
        || name.contains('/')
    {
        return;
    }
    let dir = std::env::temp_dir().join(name); // nosemgrep: rust.lang.security.temp-dir.temp-dir

    // The kernel can close the pipe before it drops the guard's lock, and
    // another launch may be removing the directory.
    let deadline = Instant::now() + Duration::from_secs(10);
    let _held = loop {
        if let Some(held) = crate::fspriv::take_abandoned(&dir) {
            break held;
        }
        if std::fs::symlink_metadata(&dir).is_err() || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // An engine that cannot be resolved, or that cannot prove the container
    // gone, leaves the launch to the next one.
    if let Ok(engine) = engine_named(engine) {
        remove_launch(engine.as_ref(), &prefix, &dir);
    }
}

/// Resolve again the engine whose [`ContainerEngine::name`] is `name`.
#[cfg(target_os = "macos")]
fn engine_named(
    name: &str,
) -> Result<Box<dyn ContainerEngine>, crate::container::engine::EngineError> {
    use crate::execution::{EngineName, IsolationKind};
    if EngineName::from_name(name) == Some(EngineName::AppleContainer) {
        return backends::substrate_engine(IsolationKind::AppleContainer)
            .unwrap_or(Err(crate::container::engine::EngineError::NotFound));
    }
    crate::container::engine::resolve_engine(Some(name.parse()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prefix_starts_the_name_of_every_staging_directory() {
        let launch_id = uuid::Uuid::new_v4();
        let name = format!("mcp-writ-{}-1-2-3.held", staging_label("docker", launch_id));
        let prefix = staging_prefix("docker");
        assert_eq!(prefix, "mcp-writ-run-image-docker-");
        let rest = name.strip_prefix(&prefix).unwrap();
        assert_eq!(
            rest.split('-').next(),
            Some(&*launch_id.simple().to_string())
        );
        assert!(!name.starts_with(&staging_prefix("container")));
    }
}
