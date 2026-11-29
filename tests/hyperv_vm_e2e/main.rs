//! Real-machine validation of the Hyper-V isolated Windows container
//! path (PR-20).
//!
//! Drives the same stdio MCP contract as `container_e2e.rs` /
//! `kata_vm_e2e.rs`, but the workload runs inside a Windows container
//! launched with `docker run --isolation=hyperv`: each launch gets a
//! dedicated utility VM running the *image's* kernel. Assertions split
//! evidence by layer — engine-level (`.HostConfig.Isolation`, `vmwp.exe`
//! worker process), guest-kernel-level (`os.version`
//! differs from the host build under Hyper-V isolation), guest-OS-level
//! (AppContainer token + DACL + capability denies produced by the
//! in-guest Windows warden), and RPC-level (auditor denies).
//!
//! Prerequisites (any missing → skip, or fail with
//! `MCP_WRIT_REQUIRE_HYPERV_TESTS=1`; see
//! `docs/validation/windows-hyperv.md`):
//!   - a Windows host (the fixture compiles a windows/amd64 binary and
//!     binds host directories into the guest)
//!   - a running Docker engine with `OSType=windows` (Docker Desktop
//!     "Switch to Windows containers", or a native Windows `dockerd`)
//!   - `rustc` to compile `tests/fixtures/hyperv/hyperv_probe_server.rs`
//!   - a Windows PE `mcp-secure-runner` (a Windows cargo build is enough)
//!   - network for the first Server Core pull; the base image is pinned
//!     by digest below
//!   - Podman only for the non-Docker engine-refusal leg. Without Podman
//!     that single leg is reported through `skip_hyperv_test` while the
//!     Docker-backed validation still runs; a full required run therefore
//!     needs a working Podman installation capable of loading the fixture
//!     image into its own store.
//!
//! This test never substitutes process isolation: a launch whose
//! recorded isolation is not `hyperv` fails — the whole point is that
//! the guest ran behind a second kernel boundary, not on the host one.

// The repo-wide test helpers stay in `tests/common/mod.rs`; from this
// nested root they are reached by path. Cargo maps this `main.rs` to the
// same `hyperv_vm_e2e` integration-test target the single file provided.
#[path = "../common/mod.rs"]
mod common;
mod support;

mod run_image;
mod session;
