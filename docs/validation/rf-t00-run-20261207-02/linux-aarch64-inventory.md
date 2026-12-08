# RF-T00 linux supplemental inventory

- generated UTC: 2026-12-07T15:26:59Z
- require gates were removed from each measured child process; `TMPDIR` for warm selectors is run-local.
- peak memory is unmeasured; wall and child-process CPU deltas are recorded per command.

## Registration inventory

- default: 3845 total (unit 3012, integration 833)
- fuzzing: 3849 total (unit 3016, integration 833)
- fuzzing-only registrations: 4
- common KDL duplicate registrations: 261 across 29 integration targets
- denial_classification registrations: 10

## Command summary

| step | rc | wall s | selected | pass | fail | ignored | filtered out | SKIP diag | fixture dirs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `compile-default` | 0 | 336.607 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `list-default` | 0 | 2.431 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `compile-fuzzing` | 0 | 599.400 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `list-fuzzing` | 0 | 8.257 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `warm-kdl-common-all` | 0 | 5.384 | 261 | 261 | 0 | 0 | 3584 | 0 | 0 |
| `warm-denial-classification` | 0 | 0.679 | 10 | 10 | 0 | 0 | 0 | 0 | 0 |
| `warm-lib-trajectory` | 0 | 1.040 | 38 | 38 | 0 | 0 | 2973 | 0 | 0 |
| `warm-lib-apply-sandbox` | 0 | 2.456 | 1 | 1 | 0 | 0 | 3010 | 0 | 0 |
| `warm-lib-additional-properties` | 0 | 1.606 | 12 | 12 | 0 | 0 | 2999 | 0 | 0 |
| `warm-policy-targets` | 0 | 7.668 | 106 | 106 | 0 | 0 | 0 | 0 | 0 |
| `warm-inspector` | 0 | 0.965 | 72 | 72 | 0 | 0 | 0 | 0 | 0 |
| `warm-self-test-integration` | 0 | 2.278 | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| `warm-self-test-lib` | 0 | 0.906 | 22 | 22 | 0 | 0 | 2989 | 0 | 0 |
| `warm-go-runtime-policy` | 0 | 0.694 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| `warm-go-runtime-linux-lib` | 0 | 0.556 | 1 | 1 | 0 | 0 | 3010 | 0 | 0 |
| `warm-open-path-combined` | 0 | 12.764 | 49 | 49 | 0 | 0 | 0 | 1 | 3 |
| `warm-open-path-diagnostics` | 0 | 2.021 | 14 | 14 | 0 | 0 | 0 | 1 | 1 |
| `warm-open-path-path-resolution` | 0 | 1.493 | 13 | 13 | 0 | 0 | 0 | 0 | 1 |
| `warm-open-path-workload-hash` | 0 | 4.725 | 16 | 16 | 0 | 0 | 0 | 0 | 1 |
| `warm-open-path-self-test` | 0 | 1.193 | 6 | 6 | 0 | 0 | 0 | 0 | 0 |

## Failures and skip diagnostics

### warm-open-path-combined
- rc: 0
- SKIP lines:
  - `SKIP: root bypasses the 0o000 mode — cannot exercise child EACCEStest common::kdl::tests::block_open_allows_trivia_between_name_and_brace ... ok`

### warm-open-path-diagnostics
- rc: 0
- SKIP lines:
  - `SKIP: root bypasses the 0o000 mode — cannot exercise child EACCEStest common::kdl::tests::block_open_from_offset_stays_in_enclosing_block ... ok`

## Target directory sizes

- `/work/.local/refactoring/RF-T00/run-20261207-02-macos-linux-aarch64/linux-aarch64-container/cargo-target-default`: 9192903755 bytes
- `/work/.local/refactoring/RF-T00/run-20261207-02-macos-linux-aarch64/linux-aarch64-container/cargo-target-fuzzing`: 9198406481 bytes
