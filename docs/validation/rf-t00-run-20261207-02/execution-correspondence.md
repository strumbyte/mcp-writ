# RF-T00 execution correspondence — macOS and Linux aarch64 supplemental run

This table maps each measured selector to the guarantee area it exercises. `--list` rows are registrations only and are not represented as executions. Compile rows intentionally execute zero tests. All commands ran at HEAD `23d0fab7f4bb30b5d630d79a44da4d0a8a2b6ec0` with a clean tracked worktree at measurement start; require gates were unset in measured child processes.

## Linux aarch64 container execution map

| selector | guarantee area | selected | pass | fail | ignored | filtered out | SKIP diagnostics | wall s | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `warm-kdl-common-all` | common KDL lexer/block-boundary guarantees duplicated into integration targets | 261 | 261 | 0 | 0 | 3584 | 0 | 5.384 | 261 registrations across 29 targets; duplicate registrations, not independent integration scenarios |
| `warm-denial-classification` | denial_classification target, currently dominated by common KDL duplicate registrations | 10 | 10 | 0 | 0 | 0 | 0 | 0.679 | 10/10; owner/CI placement remains a RF-T01 decision recorded in the prior run note |
| `warm-lib-trajectory` | policy KDL loader trajectory/no-op duplicate guarantee family | 38 | 38 | 0 | 0 | 2973 | 0 | 1.040 | 38 lib tests selected by trajectory filter |
| `warm-lib-apply-sandbox` | deprecated apply_sandbox no-op behavior | 1 | 1 | 0 | 0 | 3010 | 0 | 2.456 | Linux has 1 selected test; the second macOS test is cfg(non_linux) and is absent by design |
| `warm-lib-additional-properties` | schema additionalProperties rejection/acceptance behavior | 12 | 12 | 0 | 0 | 2999 | 0 | 1.606 | 12 lib tests |
| `warm-policy-targets` | RF-T01 impacted policy/check/manifest/module targets | 106 | 106 | 0 | 0 | 0 | 0 | 7.668 | 106/106 |
| `warm-inspector` | inspector fixture guarantee matrix | 72 | 72 | 0 | 0 | 0 | 0 | 0.965 | 72/72 |
| `warm-self-test-integration` | self_test integration target | 6 | 6 | 0 | 0 | 0 | 0 | 2.278 | Linux registers and runs 6 integration tests |
| `warm-self-test-lib` | self-test library unit tests | 22 | 22 | 0 | 0 | 2989 | 0 | 0.906 | 22/22 |
| `warm-go-runtime-policy` | Go runtime policy integration target | 7 | 7 | 0 | 0 | 0 | 0 | 0.694 | 7/7 even though the Go toolchain itself is absent; these tests do not require it |
| `warm-go-runtime-linux-lib` | Linux-only Go runtime filter in lib | 1 | 1 | 0 | 0 | 3010 | 0 | 0.556 | 1/1 |
| `warm-open-path-combined` | diagnostics + path_resolution + workload_hash + self_test open_path consumers | 49 | 49 | 0 | 0 | 0 | 1 | 12.764 | 49/49; root-run SKIP diagnostic for chmod-000 path, resolved by supplementary uid1000 run |
| `warm-open-path-diagnostics` | diagnostics_e2e consumer alone | 14 | 14 | 0 | 0 | 0 | 1 | 2.021 | 14/14 in root run with one SKIP diagnostic; uid1000 supplementary run 14/14 with no SKIP diagnostic |
| `warm-open-path-path-resolution` | path_resolution_e2e consumer alone | 13 | 13 | 0 | 0 | 0 | 0 | 1.493 | 13/13 |
| `warm-open-path-workload-hash` | workload_hash_e2e consumer alone under Node v22.23.5 | 16 | 16 | 0 | 0 | 0 | 0 | 4.725 | 16/16; no SKIP diagnostics |
| `warm-open-path-self-test` | self_test consumer alone | 6 | 6 | 0 | 0 | 0 | 0 | 1.193 | 6/6; no fixture compile directory in isolated run |

### Linux aarch64 supplementary permission run

| run | user | result | wall note |
|---|---|---|---|
| `supplement-uid1000-diagnostics-e2e` | uid/gid 1000 | 14 passed / 0 failed / 0 ignored / 0 SKIP diagnostics | outer wall includes Apple Container startup; inner harness finished in 0.65 s |

The root container run emitted `SKIP: root bypasses the 0o000 mode — cannot exercise child EACCES`. This is a harness-level diagnostic rather than a Rust ignored test. The supplementary uid1000 run validates the intended child-side EACCES path. No Linux aarch64 failure, timeout, zero-selected impacted selector, Landlock/cgroup/namespace skip, or missing-Go failure was observed in the measured selectors.

## Linux aarch64 M8 rows

| step | rc | wall s | interpretation |
|---|---:|---:|---|
| `compile-default` | 0 | 336.607 | empty dedicated target-dir compile/link; zero tests executed |
| `list-default` | 0 | 2.431 | registration list only |
| `compile-fuzzing` | 0 | 599.400 | empty dedicated target-dir compile/link; zero tests executed |
| `list-fuzzing` | 0 | 8.257 | registration list only |

Linux container resources for the accepted run were explicitly 8 CPUs / 12 GiB, CAP_SYS_ADMIN, linux/arm64, Apple Container virtiofs workspace mount, Debian 13 trixie, kernel 6.18.35, Rust/Cargo 1.99.0, Python 3.13.5, Node v22.23.5. Go was absent. Earlier 1 GiB and 6 GiB attempts were resource-capped invalid measurements and are preserved separately, not used as baselines.

Open-path fixture compilation counts in the accepted Linux run: combined 3 fixture build dirs; diagnostics/path-resolution/workload-hash single-consumer runs 1 each; self_test isolated run 0. Fixture artifact hashes are in `raw/all-summary.json`.

## macOS execution map

The macOS inventory and per-command table are in `macos/inventory.md` and `macos/raw/all-summary.json`. Key differences from Linux aarch64 are platform cfg counts: default 3,639 registrations (unit 2,854 / integration 785), fuzzing 3,643, common KDL duplicates 243 across 27 targets, self_test integration 5, diagnostics 13, and apply_sandbox 2 because the non-Linux cfg test is present. All measured macOS warm selectors passed with zero failures and zero SKIP diagnostics. macOS peak memory was not measured.

## Artifact completeness and exclusions

The zip artifact contains raw logs, summaries, generated inventories, environment records, scripts, container image build evidence, invalid resource-capped attempt notes/logs, permission-run evidence, and cleanup logs. It excludes regenerable cargo target dirs, cargo-home cache, temporary fixture outputs, Python bytecode, and the downloaded Node tar.xz; the exact Node version and official SHA256 are recorded in `linux-aarch64-container/image/Dockerfile` and build logs. The earlier documented run directory `run-20261207-01` is absent on this machine, so this artifact does not claim to include it.
