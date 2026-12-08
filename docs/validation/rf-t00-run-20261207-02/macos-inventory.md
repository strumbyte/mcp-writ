# RF-T00 macos supplemental inventory

- generated UTC: 2026-12-07T14:51:53Z
- require gates were removed from each measured child process; `TMPDIR` for warm selectors is run-local.
- peak memory is unmeasured; wall and child-process CPU deltas are recorded per command.

## Registration inventory

- default: 3639 total (unit 2854, integration 785)
- fuzzing: 3643 total (unit 2858, integration 785)
- fuzzing-only registrations: 4
- common KDL duplicate registrations: 243 across 27 integration targets
- denial_classification registrations: 10

## Command summary

| step | rc | wall s | selected | pass | fail | ignored | filtered out | SKIP diag | fixture dirs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `compile-default` | 0 | 57.276 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `list-default` | 0 | 20.286 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `compile-fuzzing` | 0 | 56.144 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `list-fuzzing` | 0 | 19.922 | 0 | 0 | 0 | 0 | 0 | 0 |  |
| `warm-kdl-common-all` | 0 | 0.885 | 243 | 243 | 0 | 0 | 3396 | 0 | 0 |
| `warm-denial-classification` | 0 | 0.292 | 10 | 10 | 0 | 0 | 0 | 0 | 0 |
| `warm-lib-trajectory` | 0 | 0.284 | 38 | 38 | 0 | 0 | 2815 | 0 | 0 |
| `warm-lib-apply-sandbox` | 0 | 0.232 | 2 | 2 | 0 | 0 | 2851 | 0 | 0 |
| `warm-lib-additional-properties` | 0 | 0.180 | 12 | 12 | 0 | 0 | 2841 | 0 | 0 |
| `warm-policy-targets-rerun-clean` | 0 | 55.530 | 106 | 106 | 0 | 0 | 0 | 0 | 0 |
| ~~`warm-policy-targets`（不採用）~~ | 0 | 60.897 | 106 | 106 | 0 | 0 | 0 | 0 | 0 |
| `warm-inspector` | 0 | 2.544 | 72 | 72 | 0 | 0 | 0 | 0 | 0 |
| `warm-self-test-integration` | 0 | 0.312 | 5 | 5 | 0 | 0 | 0 | 0 | 0 |
| `warm-self-test-lib` | 0 | 0.323 | 22 | 22 | 0 | 0 | 2831 | 0 | 0 |
| `warm-go-runtime-policy` | 0 | 0.313 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| `warm-open-path-combined` | 0 | 7.483 | 47 | 47 | 0 | 0 | 0 | 0 | 3 |
| `warm-open-path-diagnostics` | 0 | 1.357 | 13 | 13 | 0 | 0 | 0 | 0 | 1 |
| `warm-open-path-path-resolution` | 0 | 1.581 | 13 | 13 | 0 | 0 | 0 | 0 | 1 |
| `warm-open-path-workload-hash` | 0 | 5.907 | 16 | 16 | 0 | 0 | 0 | 0 | 1 |
| `warm-open-path-self-test` | 0 | 0.320 | 5 | 5 | 0 | 0 | 0 | 0 | 0 |

## Failures and skip diagnostics

No failures, nonzero exits, or SKIP diagnostics were recorded.

## Measurement validity note

`warm-policy-targets` の初回 60.897s は、ディスク枯渇回避のための container builder 停止・削除および dangling image prune の I/O と一部重なったため、M8比較用の値としては不採用とする。同一target dir・同一selectorで再測定した `warm-policy-targets-rerun-clean`（55.530s、106/106 pass）を採用する。初回ログと再測定ログは両方 `raw/` に残す。compile-default/compile-fuzzingはcleanup開始前に終了している。

## Target directory sizes

- `/Users/yuzame/Projects/mcp-writ/.local/refactoring/RF-T00/run-20261207-02-macos-linux-aarch64/macos/cargo-target-default`: 3055488787 bytes
- `/Users/yuzame/Projects/mcp-writ/.local/refactoring/RF-T00/run-20261207-02-macos-linux-aarch64/macos/cargo-target-fuzzing`: 3057900219 bytes
