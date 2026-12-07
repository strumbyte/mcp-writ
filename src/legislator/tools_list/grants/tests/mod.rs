//! Unit tests for grant-carve planning internals.

#[cfg(target_os = "macos")]
mod byte_collapse;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod identity_merge;
