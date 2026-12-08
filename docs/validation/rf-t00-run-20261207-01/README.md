# RF-T00 Windows x86_64 / Linux x86_64 container run

- run dir: `.local/refactoring/RF-T00/run-20261207-01`
- measured: 2026-12-07 at HEAD `186dc18062e1b650366125aa512a0cfa46999c08` with a clean tracked worktree
- purpose: RF-T00 inventory, guarantee correspondence, execution, and M8 baseline evidence for the Windows x86_64 host and the Linux x86_64 Docker container; no macOS or Linux aarch64 values are copied or interpolated (those platforms are covered by the separate run-20261207-02 evidence)
- layout: `raw/` holds Windows host raw logs and summaries, `linux-container/raw/` holds Linux x86_64 container raw logs and summaries, top-level markdown/json files are the generated inventories, analyses, correspondence tables, environment records, and scripts
- regenerable exclusions: the measurement target dirs, per-run `tmp/` fixture and staged-Python outputs, and `src-186dc180.tar` (reproducible with `git archive` at the same HEAD) are not included
- git mutation: none during measurement (read-only git commands only)