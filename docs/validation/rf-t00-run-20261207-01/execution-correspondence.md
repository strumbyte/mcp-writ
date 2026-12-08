# RF-T00 execution correspondence — Windows x86_64 host and Linux x86_64 container run

This table maps each measured selector to the guarantee area it exercises. `--list` rows are registrations only and are not represented as executions. Compile rows intentionally execute zero tests. All commands ran at HEAD `186dc18062e1b650366125aa512a0cfa46999c08` with a clean tracked worktree at measurement start; the Linux x86_64 container used the preserved `git archive` of the same HEAD. require gates were unset in measured child processes. Row numbers in this document are read from the recorded `raw/*.summary.json` and `linux-container/raw/*.summary.json` files by `generate_execution_correspondence.py`; no macOS or Linux aarch64 values are copied or interpolated here (those platforms are covered by the separate run-20261207-02 correspondence).

## Windows x86_64 host execution map

Windows 11 `10.0.26300` AMD64, `x86_64-pc-windows-msvc`, rustc/cargo 1.99.0, warm executions against the prebuilt default-features target dir with run-local temp. Registration inventory: default 3,533 (unit 2,774 / integration 759), fuzzing 3,537, common KDL duplicates 234 across 26 targets.

| selector | guarantee area | pass | fail | ignored | filtered out | SKIP diag lines | wall s | fixture dirs | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `warm-kdl-filter` | common KDL lexer/block-boundary guarantees duplicated into integration targets | 234 | 0 | 0 | 3299 | 0 | 11.588 | 0 | 234 registrations across 26 targets (9 cases each); duplicate registrations, not independent integration scenarios |
| `warm-denial-classification` | denial_classification target, currently dominated by common KDL duplicate registrations | 10 | 0 | 0 | 0 | 0 | 6.078 | 0 | 10/10; owner/CI placement decision is recorded in denial-classification-owner-review.md |
| `warm-t01-targets` | RF-T01 impacted policy/check/manifest targets (kdl_policy_e2e + policy_check_e2e + manifest_fixtures) | 105 | 1 | 0 | 0 | 0 | 9.589 | 0 | rc=101 with 105 pass / 1 fail; the single failure is the unresolved baseline failure below |
| `warm-lib-trajectory` | policy KDL loader trajectory/no-op duplicate guarantee family | 38 | 0 | 0 | 2735 | 0 | 0.282 | 0 | 38 lib tests selected by trajectory_ filter |
| `warm-lib-apply-sandbox` | deprecated apply_sandbox no-op behavior | 2 | 0 | 0 | 2771 | 0 | 0.246 | 0 | 2 selected on Windows; the cfg(non_linux) case exists here and is absent on Linux by design |
| `warm-lib-additional-properties` | schema additionalProperties rejection/acceptance behavior | 12 | 0 | 0 | 2761 | 0 | 0.238 | 0 | 12 lib tests |
| `warm-inspector` | inspector fixture guarantee matrix | 72 | 0 | 0 | 0 | 0 | 0.470 | 0 | 72/72 across inspector_arm64_p4 (13), inspector_arm64_p5 (24), inspector_macho_p6 (35) |
| `warm-self-integration` | self_test integration target | 5 | 0 | 0 | 0 | 0 | 0.465 | 0 | Windows registers and runs 5 integration tests |
| `warm-lib-self` | self-test library unit tests | 22 | 0 | 0 | 2751 | 0 | 0.311 | 0 | 22/22 |
| `warm-openpath-combined` | diagnostics + path_resolution + workload_hash + self_test open_path consumers | 47 | 0 | 0 | 0 | 0 | 6.163 | 3 | 47/47 with 3 open_path fixture build dirs |
| `warm-diagnostics-single` | diagnostics_e2e consumer alone | 12 | 0 | 0 | 0 | 0 | 1.113 | 1 | 12/12 (9 common KDL duplicates + 3 target-own); Linux registers 14 because cfg(unix) `child_eperm` and cfg(linux) `sandbox_policy_stage_failure` are not compiled on Windows |
| `warm-path-resolution-single` | path_resolution_e2e consumer alone | 15 | 0 | 0 | 0 | 0 | 1.124 | 1 | 15/15 |
| `warm-workload-hash-single` | workload_hash_e2e consumer alone | 15 | 0 | 0 | 0 | 0 | 3.978 | 1 | 15/15 (9 common KDL duplicates + 6 target-own); cfg(linux) `pinned_unsandboxed_host_refuses_without_executing` is not compiled on Windows |
| `warm-self-single` | self_test consumer alone | 5 | 0 | 0 | 0 | 0 | 0.440 | 0 | 5/5; no fixture compile directory in the isolated run |
| `warm-go-runtime-policy` | Go runtime policy integration target | 7 | 0 | 0 | 0 | 0 | 0.281 | 0 | 7/7; these cases do not invoke the Go toolchain itself |
| `warm-lib-windows-sandbox` | Windows sandbox warden unit-test guarantee coverage | 19 | 0 | 0 | 2754 | 0 | 1.234 | 0 | 19/19 selected by the warden::windows_sandbox::tests filter; Windows-only lib coverage |
| `warm-lib-carve` | tools-list carving lib guarantee family | 10 | 0 | 0 | 2763 | 0 | 0.336 | 0 | 10/10 selected by carve_ filter |
| `warm-lib-runner-symlink` | container runner log-share symlink refusal (Windows-only case) | 1 | 0 | 0 | 2772 | 0 | 0.269 | 0 | 1/1; RF-T02 relevant symlink skip unification case |

### Windows baseline failure rows

`policy_check_e2e::check_tools_list_match_and_mismatch` fails with `server closed stdout without responding` in the combined target run, the target-alone run, and the single-test isolation runs under both project and system temp. The staged Python runtime and fixture script answer a manual initialize request, but the sandboxed fetch path fails in this local environment. RF-T00 makes no product change, so this is preserved as an unresolved baseline failure with raw logs, not reclassified.

| selector | guarantee area | pass | fail | ignored | filtered out | SKIP diag lines | wall s | fixture dirs | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `warm-policy-check-single` | policy_check_e2e target alone, baseline failure reproduction | 42 | 1 | 0 | 0 | 0 | 1.398 | 0 | rc=101; check_tools_list_match_and_mismatch fails with `server closed stdout without responding` |
| `warm-policy-check-tools-list-rerun` | single failing test isolation, project temp | 0 | 1 | 0 | 42 | 0 | 3.056 | 0 | rc=101; same failure with run-local temp, 1 selected / 42 filtered out |
| `warm-policy-check-tools-list-systemtemp` | single failing test isolation, system temp | 0 | 1 | 0 | 42 | 0 | 1.027 | 0 | rc=101; same failure with system temp, 1 selected / 42 filtered out |

### Windows zero-selected evidence row

| selector | result | interpretation |
|---|---|---|
| `warm-go-runtime-linux-filter-windows` | rc=0; pass=0; fail=0; 2,773 filtered out; 0.256 s | Linux-only `go_runtime_syscalls_are_mapped_but_not_implicitly_allowed` filter invoked on Windows selects zero tests. Kept as mis-invocation evidence and not counted as a success. The same filter was compiled (55.271 s, rc=0) and executed (0.514 s, rc=0, 1 passed / 3,009 filtered out) on WSL2 Ubuntu instead; see `linux-go-runtime-baseline.md`. |

## Windows x86_64 M8 rows

| step | rc | wall s | interpretation |
|---|---:|---:|---|
| `compile-default` | 0 | 94.926 | empty dedicated target-dir compile/link; zero tests executed; first attempt hit rustc ICE/STATUS_STACK_BUFFER_OVERRUN (rc=101, 70.932 s) and is preserved in `raw/m8-clean-test-compile-default.attempt1-ice.stdout` |
| `compile-fuzzing` | 0 | 94.405 | empty dedicated target-dir compile/link with `--features fuzzing`; zero tests executed |
| `list-default` | 0 | 11.633 | registration list only |
| `list-fuzzing` | 0 | 6.782 | registration list only |

Windows compile measurements used a warmed dependency registry cache on the host; download time is not included. Open-path fixture compilation counts on Windows: combined 3 fixture build dirs; diagnostics/path-resolution/workload-hash single-consumer runs 1 each; self_test isolated run 0.

## Linux x86_64 container execution map

Docker `linux/amd64`, image `rust:1.99.0-bookworm`, Docker Desktop/WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`, rustc/cargo 1.99.0, privileged disposable container with a writable cgroup v2 hierarchy. Registration inventory: default 3,844 (unit 3,011 / integration 833), fuzzing 3,848, common KDL duplicates 261 across 29 targets. Accepted rows:

| selector | guarantee area | pass | fail | ignored | filtered out | SKIP diag lines | wall s | fixture dirs | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `privileged-warm-kdl-filter` | common KDL lexer/block-boundary guarantees duplicated into integration targets | 261 | 0 | 0 | 3583 | 0 | 1.996 | 0 | 261 registrations across 29 targets (9 cases each); duplicate registrations, not independent integration scenarios |
| `privileged-warm-denial-classification` | denial_classification target, currently dominated by common KDL duplicate registrations | 10 | 0 | 0 | 0 | 0 | 0.078 | 0 | 10/10 |
| `privileged-warm-t01-targets` | RF-T01 impacted policy/check/manifest targets | 106 | 0 | 0 | 0 | 0 | 6.240 | 0 | 106/106; the Windows baseline failure did not reproduce in this container |
| `privileged-warm-lib-trajectory` | policy KDL loader trajectory/no-op duplicate guarantee family | 38 | 0 | 0 | 2972 | 0 | 0.099 | 0 | 38 lib tests |
| `privileged-warm-lib-apply-sandbox` | deprecated apply_sandbox no-op behavior | 1 | 0 | 0 | 3009 | 0 | 0.077 | 0 | 1 selected on Linux; the second Windows case is cfg(non_linux) and absent by design |
| `privileged-warm-lib-additional-properties` | schema additionalProperties rejection/acceptance behavior | 12 | 0 | 0 | 2998 | 0 | 0.077 | 0 | 12 lib tests |
| `privileged-warm-inspector` | inspector fixture guarantee matrix | 72 | 0 | 0 | 0 | 0 | 0.194 | 0 | 72/72 |
| `privileged-warm-self-integration` | self_test integration target | 6 | 0 | 0 | 0 | 0 | 0.371 | 1 | Linux registers and runs 6 integration tests |
| `privileged-warm-lib-self` | self-test library unit tests | 22 | 0 | 0 | 2988 | 0 | 0.090 | 0 | 22/22 |
| `privileged-warm-go-runtime-policy` | Go runtime policy integration target | 7 | 0 | 0 | 0 | 0 | 0.096 | 0 | 7/7 even though the Go toolchain itself is absent; these tests do not require it |
| `privileged-warm-go-runtime-linux-filter` | Linux-only Go runtime filter in lib | 1 | 0 | 0 | 3009 | 0 | 0.076 | 0 | 1/1 |
| `privileged-node-warm-openpath-combined-r2` | diagnostics + path_resolution + workload_hash + self_test open_path consumers under Node v22.23.5 | 49 | 0 | 0 | 0 | 1 | 8.973 | 4 | 49/49 with 1 SKIP diagnostic; root bypasses the chmod-000 mode, resolved by the supplementary uid1000 rows; 4 open_path fixture build dirs |
| `privileged-node-warm-workload-hash-single` | workload_hash_e2e consumer alone under Node v22.23.5 | 16 | 0 | 0 | 0 | 0 | 7.694 | 1 | 16/16 with no SKIP diagnostics |
| `privileged-nonroot-node-warm-diagnostics-single` | diagnostics_e2e consumer alone as uid/gid 1000 | 14 | 0 | 0 | 0 | 0 | 0.636 | 1 | 14/14 with no SKIP diagnostics; exercises the child-side EACCES path root cannot |
| `privileged-nonroot-node-warm-path-resolution-single` | path_resolution_e2e consumer alone as uid/gid 1000 | 13 | 0 | 0 | 0 | 0 | 0.620 | 1 | 13/13 |

### Linux x86_64 additional passing rows

These rows also passed but are not the accepted evidence for their path, because a later Node-aware or uid1000 row supersedes them or covers the same guarantee with fewer skips.

| selector | guarantee area | pass | fail | ignored | filtered out | SKIP diag lines | wall s | fixture dirs | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `privileged-warm-diagnostics-single` | diagnostics_e2e consumer alone, root privileged run before Node was added | 14 | 0 | 0 | 0 | 1 | 0.438 | 1 | 14/14 with 1 SKIP diagnostic line for the root chmod-000 bypass; the uid1000 row is the accepted evidence for that path |
| `privileged-warm-path-resolution-single` | path_resolution_e2e consumer alone, root privileged run | 13 | 0 | 0 | 0 | 0 | 0.499 | 1 | 13/13 |
| `privileged-warm-self-single` | self_test consumer alone, root privileged run | 6 | 0 | 0 | 0 | 0 | 0.386 | 1 | 6/6 |
| `privileged-nonroot-node-warm-workload-hash-single` | workload_hash_e2e consumer alone as uid/gid 1000 | 16 | 0 | 0 | 0 | 5 | 0.855 | 1 | 16/16 with 5 SKIP diagnostic lines |

### Linux x86_64 superseded and environment-evidence rows

These rows are preserved as evidence but are not accepted measurements, per the classification in `linux-container/linux-container-baseline.md`. Failures here are environment or measurement-procedure artifacts, not product regressions.

| selector | guarantee area | pass | fail | ignored | filtered out | SKIP diag lines | wall s | fixture dirs | notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `warm-openpath-combined` | non-privileged container first attempt | 48 | 1 | 0 | 0 | 6 | 3.884 | 4 | rc=101 with 48 pass / 1 fail / 6 SKIP diagnostic lines; `/sys/fs/cgroup` was read-only so the self_test spawn path failed. Environment evidence, not a product regression |
| `warm-self-integration` | non-privileged container first attempt | 5 | 1 | 0 | 0 | 0 | 0.634 | 1 | rc=101 with 5 pass / 1 fail; same read-only cgroup environment limitation |
| `warm-self-single` | non-privileged container first attempt | 5 | 1 | 0 | 0 | 0 | 0.471 | 1 | rc=101 with 5 pass / 1 fail; same read-only cgroup environment limitation |
| `privileged-warm-openpath-combined` | privileged root run before Node was added | 49 | 0 | 0 | 0 | 3 | 2.203 | 4 | rc=0 with 49 pass but 3 SKIP diagnostic lines including the missing-Node cases; superseded by the Node-aware rerun |
| `privileged-warm-workload-hash-single` | privileged root run before Node was added | 16 | 0 | 0 | 0 | 2 | 1.119 | 1 | rc=0 with 16 pass but 2 SKIP diagnostic lines for the Node cases; superseded by the Node-aware rerun |
| `privileged-node-warm-openpath-combined` | Node-aware combined first attempt | 48 | 1 | 0 | 0 | 1 | 7.295 | 4 | rc=101 with 48 pass / 1 fail; measurement-procedure artifact from mixed root/uid1000 ownership of the shared temp, discarded and re-measured with root-owned temp as -r2 |
| `privileged-nonroot-node-warm-openpath-combined` | uid1000 combined attempt | 48 | 1 | 0 | 0 | 5 | 4.585 | 4 | rc=101 with 48 pass / 1 fail / 5 SKIP diagnostic lines; the uid1000 self_test spawn path itself fails with permission denied, so the cgroup/self-test baseline is taken from the root privileged run rather than claiming one container identity satisfies both constraints |
| `privileged-nonroot-node-warm-self-single` | uid1000 self_test attempt | 5 | 1 | 0 | 0 | 0 | 0.433 | 1 | rc=101 with 5 pass / 1 fail; same uid1000 spawn-path permission constraint |

The remaining non-privileged first-attempt rows not shown above (`warm-kdl-filter`, `warm-lib-trajectory`, `warm-lib-apply-sandbox`, `warm-lib-additional-properties`, `warm-inspector`, `warm-t01-targets`, `warm-go-runtime-policy`, `warm-go-runtime-linux-filter`, `warm-path-resolution-single`, `warm-diagnostics-single`, `warm-workload-hash-single`) exited rc=0 in the non-privileged container as well, some carrying pre-Node or root-bypass SKIP diagnostic lines; they are duplicated by the privileged accepted rows and are not listed again. No non-privileged `warm-denial-classification` row exists. Raw logs are preserved in `linux-container/raw/`.

## Linux x86_64 M8 rows

| step | rc | wall s | interpretation |
|---|---:|---:|---|
| `compile-default` | 0 | 98.541 | empty dedicated target-dir compile/link; zero tests executed |
| `list-default` | 0 | 0.734 | registration list only |
| `compile-fuzzing` | 0 | 107.202 | empty dedicated target-dir compile/link with `--features fuzzing`; zero tests executed |
| `list-fuzzing` | 0 | 0.827 | registration list only |

Open-path fixture compilation counts in the accepted Linux runs: combined 4 entries (3 consumer fixture dirs plus the self_test Linux binary); single-consumer runs 1 each.

## Artifact completeness and exclusions

The zip artifact contains raw logs, summaries, generated inventories and analyses, environment records, CI baseline capture, measurement and analysis scripts, the guarantee correspondence table (`guarantee-map.md`), and the pinned measurement-record guide diff (`186dc18` to `23d0fab`). It excludes the regenerable measurement target dirs, the per-run `tmp/` fixture and staged-Python outputs, and the `src-186dc180.tar` source archive, which is reproducible with `git archive` at HEAD `186dc18062e1b650366125aa512a0cfa46999c08`. CI rows come from recent GitHub Actions runs whose head SHAs mostly do not match the measurement HEAD; no new CI was triggered because the Actions quota is exhausted, and that is an intentional state. macOS and Linux aarch64 evidence is not part of this run; it is covered by run-20261207-02 and must not be interpolated from the values here.
