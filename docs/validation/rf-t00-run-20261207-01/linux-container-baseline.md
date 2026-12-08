# Linux x86_64 container baseline (RF-T00)

Environment: Docker `linux/amd64`, image `rust:1.99.0-bookworm`, kernel is Docker Desktop/WSL2 (`6.18.58.1-microsoft-standard-WSL2`), rustc/cargo 1.99.0. Source is the preserved `git archive` of `186dc18062e1b650366125aa512a0cfa46999c08`; `MCP_WRIT_REQUIRE_*` was unset. Detailed environment: `linux-container/environment.json`.

## Registration inventory

- default: 3844 tests (unit 3011, integration 833), 44 target sections. zero-test targets: bin:mcp-secure-runner, bin:mcp-writ-wsb-relay, macos_proxy_e2e.
- fuzzing: 3848 tests (unit 3015, integration 833). The four added tests are the `fuzz::tests` façade cases.
- common KDL duplicate registrations: 261 across 29 targets (29×9).
- target table: `linux-container/linux-target-inventory.md`; machine data: `linux-container/linux-inventory-analysis.json`.

## Command summary

| record | result |
|---|---|
| `m8-clean-test-compile-default` | rc=0; pass=0; fail=0; skipdiag=0; wall=98.541s; openpath=0 |
| `list-default` | rc=0; pass=0; fail=0; skipdiag=0; wall=0.734s; openpath=0 |
| `m8-clean-test-compile-fuzzing` | rc=0; pass=0; fail=0; skipdiag=0; wall=107.202s; openpath=0 |
| `list-fuzzing` | rc=0; pass=0; fail=0; skipdiag=0; wall=0.827s; openpath=0 |
| `privileged-warm-kdl-filter` | rc=0; pass=261; fail=0; skipdiag=0; wall=1.996s; openpath=0 |
| `privileged-warm-denial-classification` | rc=0; pass=10; fail=0; skipdiag=0; wall=0.078s; openpath=0 |
| `privileged-warm-t01-targets` | rc=0; pass=106; fail=0; skipdiag=0; wall=6.24s; openpath=0 |
| `privileged-warm-lib-trajectory` | rc=0; pass=38; fail=0; skipdiag=0; wall=0.099s; openpath=0 |
| `privileged-warm-lib-apply-sandbox` | rc=0; pass=1; fail=0; skipdiag=0; wall=0.077s; openpath=0 |
| `privileged-warm-lib-additional-properties` | rc=0; pass=12; fail=0; skipdiag=0; wall=0.077s; openpath=0 |
| `privileged-warm-inspector` | rc=0; pass=72; fail=0; skipdiag=0; wall=0.194s; openpath=0 |
| `privileged-warm-self-integration` | rc=0; pass=6; fail=0; skipdiag=0; wall=0.371s; openpath=1 |
| `privileged-warm-lib-self` | rc=0; pass=22; fail=0; skipdiag=0; wall=0.09s; openpath=0 |
| `privileged-node-warm-openpath-combined-r2` | rc=0; pass=49; fail=0; skipdiag=1; wall=8.973s; openpath=4 |
| `privileged-node-warm-workload-hash-single` | rc=0; pass=16; fail=0; skipdiag=0; wall=7.694s; openpath=1 |
| `privileged-nonroot-node-warm-diagnostics-single` | rc=0; pass=14; fail=0; skipdiag=0; wall=0.636s; openpath=1 |
| `privileged-nonroot-node-warm-path-resolution-single` | rc=0; pass=13; fail=0; skipdiag=0; wall=0.62s; openpath=1 |
| `privileged-warm-go-runtime-policy` | rc=0; pass=7; fail=0; skipdiag=0; wall=0.096s; openpath=0 |
| `privileged-warm-go-runtime-linux-filter` | rc=0; pass=1; fail=0; skipdiag=0; wall=0.076s; openpath=0 |

## Environment classification

The first non-privileged container pass built and listed successfully, but `self_test::v3_policy_self_test_still_spawns` failed because `/sys/fs/cgroup` was read-only and no writable cgroup v2 lifetime boundary existed. A privileged disposable container made the cgroup hierarchy writable; in that environment all privileged warm selectors above passed. The non-privileged failure is preserved in `warm-self-*.stdout` as environment evidence, not counted as a product regression.

`diagnostics_e2e::child_eperm_is_tool_error_not_warden_denial` cannot run as root because root bypasses chmod-000. A separate privileged container run delegated the private cgroup hierarchy to uid/gid 1000 and ran the open-path selectors as uid 1000. In that run the diagnostics target passed 14/14 with no skip diagnostics. The uid-1000 `self_test` spawn path itself failed with permission denied, so the cgroup/self-test baseline is taken from the root privileged run rather than claiming one container identity satisfies both constraints.

The initial root container lacked `node`; `workload_hash_e2e` then skipped two Node cases. `node` v22.23.5 was copied from the local `node:22-slim` image into the measurement volume and the Node-aware rerun is recorded as `privileged-node-*`.
