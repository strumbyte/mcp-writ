# Development and verification

## Development setup

Install Rust through rustup and use the toolchain in `rust-toolchain.toml`.
The integration fixtures also need Python 3.9 or later (`python3` on Unix,
`py -3` on Windows). The real MCP server fixtures additionally need Python
3.10 or later (the `mcp` SDK's floor), plus Node.js, `npm`, and `git` on
`PATH`, and network access for the first fetch.
Windows AppContainer tests need a normal user environment that can
create and remove AppContainer profiles; a restricted agent sandbox may not
provide those permissions.

Source files use UTF-8 without BOM and LF line endings, as configured by
`.editorconfig` and `.gitattributes`. Preserve Japanese text when editing it.
If an encoding problem is suspected, make a backup before editing and compare
against the original source instead of reconstructing the text.

## Dependency and FFI policy

Pursue Pure Rust and minimize dependencies across the entire project, including
application logic, analysis, policy handling, runtime integration, and build and
test support. This policy is not limited to the disassembler.
Required functionality, correctness, security properties, platform support, and
performance are acceptance conditions. Do not reduce them to remove a dependency
or avoid FFI. The same conditions apply to an FFI-based replacement.

Prefer the standard library and existing dependencies, then consider a focused
Rust implementation or a minimal Pure Rust dependency. Remove unused dependencies,
redundant versions, and unnecessary features where verification shows they are
not needed. Review direct and transitive dependencies, target-specific features,
build and development dependencies, and native libraries and tools. A smaller
direct dependency count alone does not demonstrate a smaller dependency footprint.
Replacing a dependency with handwritten code must pass the same quality and
performance checks as any other implementation.

FFI is a last resort when the requirements cannot be met by the evaluated Rust
approaches. Record the concrete unmet requirement, alternatives and attempted
remedies, supporting measurements or tests, and evidence that the FFI option
meets the requirements. Convenience, a shorter implementation, or familiarity
with a library is not enough to justify FFI. A safe Rust wrapper or static linking
does not make a native implementation Pure Rust.

Apply this necessity check to existing OS bindings as well. Where required OS
functionality needs a native API boundary, retain the smallest binding that
provides it and keep the boundary inside the responsible platform module.
This does not justify native dependencies elsewhere. Preserve sandbox guarantees
when reducing bindings, and avoid adding raw FFI where an existing safe API suffices.

Before changing a dependency, record the affected behavior and performance
baseline on representative workloads and supported targets. Check latency,
throughput, memory use, and startup cost as applicable; also record build time
and artifact size. Set measurement conditions and a method for identifying noise
before comparison. Do not accept a measured performance regression or lost
functionality in exchange for fewer dependencies or Pure Rust. Missing evidence
means the change is not ready; lowering the requirements is not a completion path.

For the current dependency review and ARM64 work, see the
[work plan](archive/arm64-security-plan.ja.md) and [execution procedure](archive/arm64-security-runbook.ja.md).

## Verification

Run these commands from a source checkout:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo doc --locked --no-deps
```

Markdown encoding, local-link and anchor checks run as part of `cargo test`
(`tests/docs_check.rs`).

### Refactoring measurement targets

The `bench/` workspace member (excluded from `default-members`, so the
commands above never build it) holds the RF00 comparison targets —
`m1_check_request`, `m3_audit`, `m4_allowlist`, `m5_launch`, `ab_run`.
They are `[[bin]]` targets on the stable toolchain, not `[[bench]]` or
`[[test]]`, so `cargo test --locked` stays the standard gate. Build and
run them explicitly:

```sh
cargo build --release --locked --manifest-path bench/Cargo.toml
target/release/m1_check_request --iterations 20 --out report.json
```

The package depends on `mcp-writ` with `features = ["measure", "fuzzing"]`:
`src/measure.rs` compiles only under `measure` and every instrumented
site is `#[cfg]`-gated, so default builds keep their API, behavior, and
performance. Comparison procedure, fixed inputs, and evidence layout are
defined in `docs/refactoring-pr-guide-2026-11.ja.md` §1.4/RF00; run
evidence lives under `.local/refactoring/RF00/<run>/` (gitignored).

CI also treats rustdoc warnings as errors (`RUSTDOCFLAGS="-D warnings"`).
When modifying platform-specific code, run the relevant tests on that OS;
cross-target `cargo check` does not execute its sandbox implementation.

### Platform sandbox verification

The OS sandbox applies inside the spawned child, so `cargo test --lib` mostly
covers rule *construction*; real application is exercised by tests that spawn a
sandboxed child. Current coverage and known gaps:

| OS | Verified environment | What is exercised | Not covered |
|---|---|---|---|
| Linux | `ubuntu-latest` CI (x86-64 unit/integration tests incl. `linux_mechanism_e2e`), `linux-tests` workflow (`ubuntu-24.04-arm`, real AArch64 hardware), `go-runtime` workflow (sandboxed Go fixture) | Landlock ruleset/seccomp compile, spawn-path checks, sandboxed fixture execution incl. the sandboxed path-resolution and environment e2e on aarch64 | Kernels without Landlock and ABI-difference coverage (V1–V4) are not CI targets; `sandbox.allow_degraded` is an opt-in some integration fixtures enable so they still run on weaker kernels — those tests verify the guarded run, not the enforcement level, so degraded enforcement itself is not a tested configuration |
| macOS | `macos-latest` CI, local Apple Silicon (macOS 26.6.2) | `generate_sbpl` string tests plus real `sandbox-exec` spawns: write denial, private `TMPDIR`, loopback denial (`warden::` tests); all integration targets incl. the sandboxed path-resolution e2e on the local machine | SBPL is not a stable third-party contract ([Apple DTS](https://developer.apple.com/forums/thread/661939)); behavior on OS versions other than the current runner image and the recorded local version is unverified |
| Windows | `windows-latest` CI, `go-runtime` workflow (sandboxed Go fixture), local Windows 11 (builds 26200, 26300) | AppContainer profile create/delete, capability and DACL grant paths, sandboxed spawn tests, and a spawned descendant's containment (same AppContainer token and Job, write denial, outbound-connect denial — `spawned_descendant_inherits_appcontainer_job_and_denials`) | Other Windows builds/editions; hosts where the user cannot create AppContainer profiles |

Required permissions: Windows tests need a user environment that can create and
remove AppContainer profiles (a restricted agent sandbox may not allow it). The
spawn tests probe that prerequisite once per binary — a throwaway profile
create/delete (`testutil::require_appcontainer`) — and every affected test
reports its absence through `skip_unless_required`: its own `SKIP` line
normally, a failure under `MCP_WRIT_REQUIRE_E2E_TESTS=1`. Tests that need a
fixture symlink go through `testutil::symlink_fixture_available` the same way:
only a missing privilege or an unsupported filesystem is a skip, any other
creation error fails the test. Once the probe
passes, any spawn, wait, or response failure fails the test — a green run on a
host without the permission shows the probes as skipped, so it is unverified
for OS enforcement rather than verified. macOS tests need `sandbox-exec` on
`PATH`. No test may widen its privileges to pass.

After a macOS upgrade, re-run `cargo test --locked --lib warden::` on the target
host and record the OS version on which `sandbox-exec` enforcement was last
verified; do not treat a green result from an older release as evidence for a
new one.

Container tests normally print a skip message when Docker or a fixture build
is unavailable. To require them to execute, use a Linux environment with a
running Docker daemon and run:

```sh
cargo build --locked --bins
MCP_WRIT_REQUIRE_CONTAINER_TESTS=1 cargo test --locked \
  --test container_e2e --test containerize_e2e --test wrap_image_e2e -- --nocapture
```

The container fixtures build and remove temporary test images. The full
container runtime fixture uses Debian trixie (glibc 2.41), so its GNU
runner must be built against a glibc no newer than the base image's; the
container workflow uses Ubuntu 22.04 for that reason. On a host whose
glibc is newer than the base's, `get_linux_runner` detects the runner's
`GLIBC_m.n` requirement (`required_glibc`) and falls back to the
in-Docker bookworm toolchain build.
The fixture policy carries no blanket `sandbox allow_degraded`: the
`copy_test_policy` helper in `container_e2e.rs` appends
`sandbox allow_degraded=#true` to its policy copy only when the
container engine's kernel — reported by `docker info` / `podman info`,
which can differ from the CLI host's kernel on a remote engine —
predates Landlock ABI V4 (< 6.7, e.g. WSL2); newer kernels run the
fixture unmodified — fully enforced only where Landlock ABI V4 is
actually available. A kernel version alone does not prove that:
Landlock can be compiled out (`CONFIG_SECURITY_LANDLOCK`), excluded
from the `lsm=` list, or filtered by a runtime seccomp profile, so this
gate expresses policy intent rather than a measured enforcement level.
Kernel-level enforcement depth is covered separately by the Linux
tests workflow and the `warden::` unit tests.

#### Disk hygiene for container tests

The container suites are disk-heavy: `cargo test` rebuilds `target/`
(several GiB), the fixtures `docker build`/`container build` real
images, and an in-Docker `cargo build --release` grows the engine's
builder cache. Check free space *before* a heavy build or test run —
`df -h /`; with less than 40 GiB free, run `cargo clean` first
(`target/` is fully regenerable).

Tagged test images are removed when a test finishes, but an
interrupted or failed run leaves them — and builder cache accumulates
on *every* run even on success (it is not tied to the tagged images;
check `docker system df`, not `docker images`). An interrupted run can
also orphan a `docker build`/`container build` CLI that keeps writing
detached — build invocations now `kill_on_drop`, but a killed test
process still detaches its children.

To reclaim test artifacts after a run — test-tagged images
(`mcp-writ-test-*`, `mcp-writ-ctrz-e2e-*`, `mcp-writ-kata-*`,
`mcp-writ-apple-*`, `mcp-writ-hyperv-*` — the Windows-daemon tags are
reached through `docker.exe` when it answers in Windows mode — plus
`mcp-writ-wslc-*` units/images through `wslc`/`wslc.exe` when the CLI
answers), leaked
`apple-e2e-*` units, the e2e's pinned
distroless base pull, orphaned test builds, and builder cache — run:

```sh
scripts/clean-test-container-artifacts.sh
```

It deletes only test-identifiable objects via tool-native commands
(`docker image rm`/`builder prune`, `container rm`/`container image rm`,
`wslc rm`/`wslc image rm` on `mcp-writ-wslc-*` only — it never runs
`wslc system session terminate`, `wsl --shutdown`, or touches a foreign
distro/session)
— never a broad `system prune -a`/`image prune`, and never store
directories by hand. A
Docker VM's disk file (`Docker.raw`) is sparse and may not shrink
after pruning — a Docker restart compacts it; anything beyond that is
a manual decision, not a test-cleanup step.

The `wslc` validation adds two owned scratch roots the same rule covers:
`MCP_WRIT_WSLC_TEST_ROOT` (scratch/session dirs — validate job's `work/`
else `target/wslc-tests/`) and `MCP_WRIT_WSLC_SESSION_ROOT` (dedicated
`wslc` session VHDs — `work/session-storage/`). Both are fully
test-owned and deleted by the validate run's verified-path cleanup;
`%LOCALAPPDATA%\wslc` (the *default* session's store) is measured but
never deleted — it belongs to the user.

`wslc_container_e2e` resolves the CLI with the product's own precedence —
`MCP_WRIT_WSLC_EXE`, then PATH, then the stock install dir
`C:\Program Files\WSL\wslc.exe` — so the suite runs on a stock install
that never exported PATH. The `product.rs` legs drive the real
`run-image --engine wslc`/`plan --engine wslc` product path (report
identity, entrypoint refusal, external SIGINT teardown); the other
modules measure the raw substrate contract.

### Open-path fixture cache

The `open_path_server` rustc fixture is shared across integration-test
binaries through a content-addressed, per-user cache. The cache key covers
the fixture source, the exact `rustc -vV` output and host triple, the
`-O` compile flags, and the captured `MACOSX_DEPLOYMENT_TARGET` state on
macOS. Entries are built in a private staging directory,
validated, made read-only, and published by directory rename under a
cross-process file lock; partial or corrupted entries are never executed.
The process-facing helper copies a validated entry into a process-private
lease before returning its path, so cache repair cannot remove an image a
test has already accepted. Consumers that apply OS-sandbox ACLs or tamper
with the image copy that leased artifact first.

When `MCP_WRIT_OPEN_PATH_FIXTURE_CACHE` is unset, the helper uses the
OS per-user cache (`%LOCALAPPDATA%\mcp-writ\open-path-fixture`,
`$XDG_CACHE_HOME/mcp-writ/open-path-fixture` or `$HOME/.cache/...`, and
`$HOME/Library/Caches/...` on macOS). When it is set, the absolute directory
is a preferred override that is tried first, not a pinned location: it must
pass validation, and the loader can still fall back to another cache root or a
private fixture. On Windows the override must use an ordinary local fixed-drive
spelling; UNC and device-namespace paths are rejected before creation or use,
including paths whose canonical form resolves onto a network share. For an
isolated run, set the variable to an absolute directory owned by the test run,
prebuild once, and confirm that the prebuild published a content-addressed
entry in the selected directory before continuing. Remove
that directory only after every test binary has exited:

```powershell
$cache = Join-Path $env:LOCALAPPDATA ("mcp-writ-rf-cache-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $cache | Out-Null
$env:MCP_WRIT_OPEN_PATH_FIXTURE_CACHE = $cache
cargo test --locked --test open_path_fixture_cache prebuilds_shared_open_path_fixture -- --exact --nocapture
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$published = Get-ChildItem -LiteralPath $cache -Directory |
    Where-Object { $_.Name -match '^[0-9a-f]{64}$' }
if (-not $published) { throw "prebuild did not publish a content-addressed entry in $cache" }
# Run the remaining test binaries before cleanup. After every test binary has exited:
# Remove-Item -LiteralPath $cache -Recurse -Force
```

The helper keeps the cache directory owner-controlled and non-shared-writable,
and validates the artifact's write-restricted ancestry on every use. On
Windows, cache, staging, and lease directories are created with a protected
owner+SYSTEM DACL in the directory creation call itself, so inheritable parent
ACEs never apply to those directories even transiently. Each Windows owner or
DACL check opens the target object once with extended-length path spelling
and then reads or replaces security metadata on that handle, so the checks
are not limited to the legacy MAX_PATH length and are not re-resolved by the
name-based security APIs. DACL replacement uses a reparse-aware open and
refuses a final link/reparse object rather than rewriting its target. The
MSVC linker can still reject a rustc output path far beyond MAX_PATH; that
toolchain limit is separate from cache security validation.
On macOS those checks also inspect extended ACLs: write/control grants to
untrusted principals make
directories and ancestry fail closed, while cached output files reject any
write/control ACE because an allow ACE can bypass the read-only permission
bits. An inherited extended ACL that would violate the owner-only boundary
therefore makes a new cache, staging, or lease directory unusable instead of
being silently trusted. Executable-storage selection uses `statvfs(ST_NOEXEC)`
on Linux and `statfs(MNT_NOEXEC)` on macOS. If cache validation or publication
cannot be used safely, tests replace cache-owned invalid entries when possible
and otherwise fall back to a private trusted fixture build. When no fixture
location succeeds, the terminal error retains both the private-fallback
failure and the cache-root diagnostics; a rustc compile failure is a fixture
regression and fails loudly rather than counting as a skip.

Default-cache entries are small and intentionally retained so later runs
are cache hits; deleting a shared cache while tests may still execute its
image is not safe.

The evidence e2e tests (`path_resolution_e2e`, `environment_e2e`,
`workload_hash_e2e`, `denial_audit_e2e`) skip when a prerequisite is
missing: no `rustc` for the `open_path_server` fixture, no interpreter, a
sandboxed spawn the host cannot perform, or unavailable symlink/junction
creation. On Linux a supervised native launch needs a writable cgroup v2
hierarchy mounted at `/sys/fs/cgroup`; the CI workflows delegate it, while a
cgroup v1 or hybrid host skips those legs. To require them to execute — so
a skipped test is never counted as verification evidence — run with
`MCP_WRIT_REQUIRE_E2E_TESTS=1`. The CI, Platform tests, and Linux tests
workflows set it.

### Denial-audit regression

`tests/denial_audit_e2e.rs` pins the v0.3 denial-visibility contract end
to end — see [denial-audit.md](validation/denial-audit.md) for the
scenario definitions and recorded runs:

```sh
cargo test --locked --test denial_audit_e2e -- --nocapture
```

It covers the denied-RPC legs (`tool_call.denied`/`mcp_message.denied`
with the refused client response), the `unotify-run` IP-layer refusal of a
direct `:443` connect (`sandbox.network_denied` `layer=ip`), the real
`dns-gate` binary's name refusals (`layer=name`, REFUSED and NXDOMAIN
shapes), and — Linux only — the kernel-internal denials that are
**unobservable by specification**: `kernel_deny_probe` reports the
EACCES/EPERM under `enforcement.backend=landlock+seccomp` while the audit
log correctly carries no `sandbox.*_denied` record. A leg that cannot
prove the denial happened (no `rustc`, no user notification, a spawn the
host's Landlock cannot perform) skips rather than passing by absence;
`MCP_WRIT_REQUIRE_E2E_TESTS=1` turns that into a failure.

### Real MCP server verification

`tests/real_servers_e2e.rs` exercises four pinned, real MCP servers end to
end — `@modelcontextprotocol/server-filesystem` and
`@modelcontextprotocol/server-memory` (Node), `mcp-server-time` and
`mcp-server-git` (Python) — rather than fixture binaries. Install them once
with the idempotent fetch scripts; they land in
`tests/fixtures/real_servers/` and are ignored by Git:

```sh
tests/fixtures/real_servers/setup.sh    # Linux/macOS
tests\fixtures\real_servers\setup.ps1   # Windows
```

Each server test runs six stages: live discovery, a dry-run handshake, a
sandboxed allowed call, an Auditor-layer denial, an OS-layer denial, and
tools-list hash pinning (correct and corrupted hashes). The pinned tool
counts and `tools-list-hash` values live in the test source. Run them with:

```sh
MCP_WRIT_REQUIRE_SERVER_TESTS=1 cargo test --locked --test real_servers_e2e
```

```powershell
$env:MCP_WRIT_REQUIRE_SERVER_TESTS = '1'
cargo test --locked --test real_servers_e2e
```

`MCP_WRIT_REQUIRE_SERVER_TESTS=1` turns prerequisite skips into failures —
the MCP server verification workflow sets it. On Windows the tests are
serialized: concurrent guards restore DACLs on the shared fixture trees when
they exit, which would race. The Windows runs also use two accommodations
recorded in [stdio-hardening-results.ja.md](archive/stdio-hardening-results.ja.md):
a fixture `win-realpath-stub.cjs` for Node's `fs.realpath` (AppContainer
returns `EPERM` for it on every path), and a pinned MinGit for
`mcp-server-git` (a `git.exe` under `Program Files` is neither grantable by
a non-admin nor covered by package ACEs, and its cwd resolution is denied).

Some Windows CI images also deny AppContainers read/write access to the
`NUL` device. Git opens it unconditionally in `sanitize_stdfds()`, including
when all standard streams are valid; redirecting streams or retrying cannot
fix this host prerequisite. The Git test checks access using the sandboxed
Python token and reports a device denial explicitly. GitPython itself is
not patched by the test harness.

Git's cwd lookup can also fall back to `GetLongPathNameW`, which requires
directory listing rights on the temporary path's ancestors. Traverse and
attribute rights alone are insufficient. The Windows CI workflow requires
a sandboxed probe of this fallback even when the primary lookup succeeds.

On an isolated, elevated Windows test host, run:

```powershell
$env:MCP_WRIT_REQUIRE_SERVER_TESTS = '1'
$env:MCP_WRIT_REQUIRE_GIT_CWD_FALLBACK = '1'
& ./scripts/with-windows-null-device.ps1 -IncludeTempAncestors -Command {
    cargo test --locked --test real_servers_e2e
    if ($LASTEXITCODE -ne 0) { throw "Real-server tests failed ($LASTEXITCODE)" }
}
```

The MCP server verification and platform test workflows use this helper on
their disposable Windows runners. It adds a non-inherited read/write ACE for
`ALL APPLICATION PACKAGES` on the NUL device. With `-IncludeTempAncestors`,
it also grants list/traverse/read-attribute/synchronize access on the temporary
directory and each ancestor, without propagating the grant to children.
The synchronize right is required for synchronous directory enumeration;
listing rights alone still cause `GetLongPathNameW` to fail with access denied.
It retains existing ACEs and restores the original DACLs in `finally`,
including on test failure. The private Git fixture root is separately
readable; the protected denied repository still exercises OS enforcement.
Do not run concurrent ACL editors on that host; forced process termination
cannot run the cleanup, so the CI runner must remain disposable.

`scripts/check-server.sh` and `scripts/check-server.ps1` verify one real
server against one policy without Cargo — a dry-run handshake plus
`tools/list`, the same exchange sandboxed, and an optional sandboxed
`tools/call`. They exist to sanity-check a server before writing or
deploying its policy:

```sh
scripts/check-server.sh --policy host.kdl \
  --call '{"name":"read_file","arguments":{"path":"/srv/data/marker.txt"}}' \
  -- node server-filesystem.js /srv/data
```

```powershell
# No `--` separator on PowerShell; everything past the named parameters is
# the server command. Windows launches preload `win-realpath-stub.cjs` and
# disable symlink resolution — the same startup shape as the real-server
# e2e tests and the MCP server verification workflow.
.\scripts\check-server.ps1 -Policy host.kdl `
  -Call '{"name":"read_file","arguments":{"path":"C:/srv/data/marker.txt"}}' `
  node.exe --preserve-symlinks-main --preserve-symlinks `
  --require (Resolve-Path tests\fixtures\real_servers\node\win-realpath-stub.cjs).Path `
  server-filesystem.js C:\srv\data
```

Both print the JSON-RPC responses per stage and the last 20 audit-log lines,
then exit non-zero if any response lacks `result`, carries `error`, or a
call response reports `isError`.

### VM isolation validation (manual)

Each adopted VM method has an owned validation job — a script plus a
`workflow_dispatch`-only leg of `vm-tests.yml` on a self-hosted
virtualization runner (see [manual-ci.md](validation/manual-ci.md) for
the shared evidence model and runner setup):

```sh
scripts/validate-kata.sh              # Linux + docker + kata runtime, /dev/kvm, /dev/vhost-vsock
scripts/validate-apple-container.sh   # macOS arm64 + Apple `container` system running
scripts/validate-hyperv.ps1           # Windows + Windows-mode dockerd (OSType=windows)
scripts/validate-windows-sandbox.ps1 -Vm
scripts/validate-wslc.ps1             # Windows x86-64 interactive + WSL >= 2.9.3 + wslc
```

`scripts/validate-macos-workers.sh` needs only a Mac with Rust. It tests what
`policy version=4` does there with several processes, and that a server of an
older version sees no other process. No VM is involved.

The Windows native-mechanism job is not a VM method — it evaluates the
AppContainer baseline and the opt-in PSEC path (plus Insider-lab
candidate surfaces) and records a verdict per mechanism. It is the
`windows-isolation` leg of `vm-tests.yml` on `[self-hosted, windows,
winiso]`:

```powershell
scripts\validate-windows-isolation.ps1        # Windows x86-64 interactive + rustc + internet
scripts\validate-windows-isolation.ps1 -Lab   # + Insider/preview lab legs (gated)
```

It runs the `windows_isolation_e2e` target — the golden contract layer
runs anywhere; the live legs need Windows + rustc: the `winiso_probe`
fixture legs plus the product legs (`mcp-writ run --windows-mechanism
appcontainer|psec` — launch report mechanism/`os.process`/`result`, audit
log, the JSONL `enforcement` member on `server.connected` (`backend` plus
`psec` state with the pinned schema version only on the PSEC launch), and
the named-env-allowlist refusal under PSEC). Hosts lacking a
candidate record `unavailable`, not a pass. See
[windows-isolation.md](validation/windows-isolation.md).

Every job sets its `MCP_WRIT_REQUIRE_*_TESTS=1` gate, fails on a missing
prerequisite, an unexpected executed-test count, or missing evidence,
and leaves `.local/<method>-validation/<run>/` (kept evidence plus
`result.json`) for the workflow artifact upload. Record each run —
pass, fail, or `environment unavailable` — in
[test-matrix.md](test-matrix.md).

## Workflow responsibilities

Pull requests and ordinary branch pushes do not start verification workflows.

| Workflow | When it runs | Checks |
|---|---|---|
| CI | Manual runs, releases | x86-64 Linux formatting, Clippy, rustdoc, unit and protocol/policy tests, incl. the namespaced mechanism e2e |
| Platform tests | Manual runs, releases | Windows/macOS Clippy and unit/protocol/policy tests |
| Container tests | Manual runs, releases | Docker E2E tests with missing prerequisites treated as failures |
| Go MCP runtime compatibility | Manual runs, releases | Direct and sandboxed Go fixture execution on Linux/Windows |
| Linux tests | Manual runs only | Linux unit/integration tests on real AArch64 (`ubuntu-24.04-arm`); x86-64 Linux, incl. the namespaced mechanism e2e, is owned by CI |
| MCP server verification | Manual runs only | Pinned real MCP servers on Ubuntu/macOS/Windows: six-stage e2e plus `check-server` against the filesystem server |
| VM tests | Manual dispatch only, self-hosted virtualization runners | Per-method `scripts/validate-*` jobs (Kata, Apple `container`, Hyper-V, Windows Sandbox, WSLC, Windows native mechanisms); evidence bundles uploaded as artifacts; never called by Release |
| Release | A pushed `v*` tag | Runs all four verification workflows before building and publishing artifacts |

Release verification checks the same commit as the release tag. Per-test
workflow ownership, the registration procedure for new tests, and the
execution-evidence format live in the [test matrix](test-matrix.md).

See [Releasing](releasing.md) for repository setup and binary publication.
