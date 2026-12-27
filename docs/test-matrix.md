# Test execution matrix

Which workflow owns each integration test target, how a new test gets an
owner, and how execution evidence is recorded. Local commands are in
[Development](development.md); the release procedure is in
[Releasing](releasing.md).

## Workflow inventory

All verification workflows are manual (`workflow_dispatch`) or callable
(`workflow_call`) — except PR checks, the single Linux job that runs on
every pull request touching code, tests, or docs (D-1, added in PR-17 so
a guard-rail regression cannot merge untested). Three workflows also run
on a weekly `schedule` against the default branch (PR-07, D-10 — see the
Schedule column). Do not convert the remaining manual triggers into
automatic PR triggers.

| Workflow | File | Trigger | Called by Release | Runners | Unexecuted-is-failure gate | Schedule |
|---|---|---|---|---|---|---|
| PR checks | [pr-checks.yml](../.github/workflows/pr-checks.yml) | `pull_request` (path-filtered) / dispatch | no | `ubuntu-latest` | `MCP_WRIT_REQUIRE_E2E_TESTS=1` | — |
| CI | [ci.yml](../.github/workflows/ci.yml) | dispatch / call | yes (`verify` job) | `ubuntu-latest` (x86-64) | `MCP_WRIT_REQUIRE_E2E_TESTS=1` | weekly, Mon 03:17 UTC |
| Platform tests | [platform-tests.yml](../.github/workflows/platform-tests.yml) | dispatch / call | yes | `windows-latest`, `macos-latest` | `MCP_WRIT_REQUIRE_E2E_TESTS=1` | — (Release-called) |
| Linux tests | [linux-tests.yml](../.github/workflows/linux-tests.yml) | dispatch / call | no — dispatch on the release commit | `ubuntu-24.04-arm` (AArch64) | `MCP_WRIT_REQUIRE_E2E_TESTS=1` | weekly, Mon 03:17 UTC |
| Container tests | [container-tests.yml](../.github/workflows/container-tests.yml) | dispatch / call | yes | `ubuntu-22.04` (requires a Docker daemon) | `MCP_WRIT_REQUIRE_CONTAINER_TESTS=1` | — (Release-called) |
| MCP server verification | [mcp-servers.yml](../.github/workflows/mcp-servers.yml) | dispatch | no — dispatch on the release commit | `ubuntu-24.04`, `macos-latest`, `windows-latest` | `MCP_WRIT_REQUIRE_SERVER_TESTS=1` | weekly, Mon 03:17 UTC |
| Go MCP runtime compatibility | [go-runtime.yml](../.github/workflows/go-runtime.yml) | dispatch / call | yes | `ubuntu-24.04`, `windows-latest` | none (fixture build + probe compare always run) | — (Release-called) |
| Fuzz | [fuzz.yml](../.github/workflows/fuzz.yml) | dispatch | no | `ubuntu-latest` | none (per-target coverage gates inside each run; a target that only sees trivial input fails its own gate) | — |
| VM tests | [vm-tests.yml](../.github/workflows/vm-tests.yml) | dispatch only (per-method input) | no — self-hosted virtualization hosts only | `[self-hosted, linux, kata]`, `[self-hosted, macos, apple-container]`, `[self-hosted, windows, hyperv]`, `[self-hosted, windows, windows-sandbox]`, `[self-hosted, windows, wslc]`, `[self-hosted, windows, winiso]` | `MCP_WRIT_REQUIRE_{KATA,APPLE,HYPERV,WSB,WSLC,WINISO}_TESTS=1` set inside each `scripts/validate-*` job | — (self-hosted) |
| Release | [release.yml](../.github/workflows/release.yml) | pushed `v*` tag | — | packaging runners | — | — |

Release calls CI, Platform tests, Container tests, and Go runtime before
building artifacts. Linux tests and MCP server verification stay
manual-dispatch on the release commit (see [Releasing](releasing.md)),
and the real-server fixture versions stay pinned by their setup scripts.

The weekly `schedule` runs (`cron '17 3 * * 1'`, Monday 03:17 UTC) on
CI, Linux tests, and MCP server verification target the default branch —
`schedule` accepts no branch selector, so every run leaves evidence for
the unreleased `main` tip (R-06: the report found no CI run for
`66e08c9`). Detect a missing run by looking, not by notification — none
is sent for a run that never started: each week, confirm the latest
`schedule`-event run of each of the three workflows is this week's —
any returned run is only evidence if its `createdAt` matches the
latest expected Monday 03:17 UTC slot, allowing for scheduling delay
(`gh run list --workflow <file> --event schedule --limit 1 --json
createdAt`). GitHub also disables scheduled workflows after 60 days
of repository inactivity; re-enable a disabled workflow from its
Actions page or with `gh workflow enable <file>` before the cadence
lapses. The scheduled
Linux tests run also carries the real-AArch64 leg, which needs no
self-hosted runner: `ubuntu-24.04-arm` is a hosted
image free for public repositories. MCP server verification is
scheduled at the same cadence by PR-07's call: the pinned servers and
toolchains still drift against the hosted runner images, and surfacing
that breakage weekly is the point of B-01 — keeping it manual would
only defer the same failure to release-preflight. Platform tests,
Container tests, and Go runtime stay unscheduled because Release
already calls them through `workflow_call` on every tag — a weekly run
would duplicate the release path's evidence at double the runner cost;
manual dispatch still covers them between releases. VM tests stays
dispatch-only on self-hosted virtualization hosts, and PR checks
already runs on every PR. Scheduled failures are expected to surface
through GitHub Actions notifications: a scheduled run's failure
notifies the user who last edited its cron line — or, once a disabled
workflow is re-enabled, the user who re-enabled it — and only when
that recipient has Actions notifications enabled and actually monitors
failures, so notification is a prerequisite, not a guarantee. Confirm
the current notification recipient monitors scheduled failures, or
document a separate reliable alert path (for example, a named reviewer
checking the scheduled runs each week). No issue is auto-filed (D-10),
and no README badge is added — the badge would merge scheduled and
Release-called runs of the same workflow into one status.
VM tests is dispatch-only on self-hosted virtualization hosts and is
never invoked by Release — a published archive does not imply VM-method
acceptance. Each method job runs `scripts/validate-<method>.*`, which
fixes the tested commit and environment in `result.json`, keeps the
run's scratch and evidence under `.local/<method>-validation/<run>/`,
and uploads that bundle as a workflow artifact even on failure.

## Linux hosted verification ownership (RF-T05b)

RF-T05b assigns the two hosted Linux responsibilities by architecture
instead of reusing another workflow's result. Neither workflow skips
work because a different workflow may already have run: a manual
dispatch executes every check owned by that workflow on the run's
immutable head SHA. A single CI matrix was not chosen because Release
calls CI and must not acquire the manually dispatched real-AArch64 leg
as an in-workflow Release job dependency; exact-SHA manual evidence for
that leg remains a preflight requirement. The split removes the
duplicate x86-64 leg from the weekly schedules while keeping both weekly
cadences and their distinct environments.

| Workflow | Trigger, caller, tested SHA | Runner / architecture | Rust, features, gates | Owned checks and target inventory | Host setup | Artifacts | Required status and release dependency |
|---|---|---|---|---|---|---|---|
| CI | dispatch on the selected ref; `workflow_call` — Release calls it as `verify` on the tag commit; weekly schedule on the default-branch tip. The run's head SHA is fixed when the run is created. | `ubuntu-latest`; the job asserts `runner.os=Linux` and `runner.arch=X64` | Rust 1.99.0 (`clippy`, `rustfmt`); `--features fuzzing` for `--lib --bins`; `MCP_WRIT_REQUIRE_E2E_TESTS=1` | fmt, clippy, fuzz-package clippy, rustdoc, lib/bins, doc tests, the 32 shared targets listed below, plus `linux_mechanism_e2e` | cgroup-v2 delegation, userns enable + exact-shape probe, noexec fixture mount, `modprobe tun` | none | workflow `CI`, job `Test (Linux)` if a required status is configured; Release `verify` job |
| Linux tests | dispatch on the selected ref; `workflow_call` is available but Release does not call it; weekly schedule on the default-branch tip; release preflight requires a successful run on the exact release commit | `ubuntu-24.04-arm`; the job asserts `runner.os=Linux` and `runner.arch=ARM64` | Rust 1.99.0 (`clippy`, `rustfmt`); `--features fuzzing` for `--lib --bins`; `MCP_WRIT_REQUIRE_E2E_TESTS=1`; no fuzz-package clippy leg | fmt, clippy, rustdoc, lib/bins, doc tests, the 32 shared targets listed below | cgroup-v2 delegation, userns enable + exact-shape probe, noexec fixture mount | none | workflow `Linux tests`, job `Test (ubuntu-24.04-arm)` if a required status is configured; manual exact-SHA release evidence, not a Release job |

| Linux inventory row | Targets |
|---|---|
| shared x86-64/AArch64 inventory (32) | `integration`, `kdl_policy_e2e`, `protocol_versions`, `mcp_wire_e2e`, `tool_enforcement_e2e`, `self_test`, `go_runtime_policy`, `open_path_fixture_cache`, `path_resolution_e2e`, `diagnostics_e2e`, `environment_e2e`, `workload_hash_e2e`, `inspector_contracts`, `docs_check`, `module_layering`, `manifest_fixtures`, `capability_matrix`, `common_kdl`, `plan_report_e2e`, `windows_probe_e2e`, `audit_durability_e2e`, `audit_reopen_e2e`, `dns_gate_e2e`, `dns_gate_policy_authority_e2e`, `unotify_e2e`, `denial_audit_e2e`, `policy_check_e2e`, `denial_classification`, `policy_provenance_e2e`, `windows_policy_provenance_e2e`, `filesystem_approval_e2e`, `guest_runner_report_channel` |
| CI x86-64 addition | `linux_mechanism_e2e` — the namespaced route adopted for Linux x86-64 |
| Linux tests AArch64 addition | none beyond the shared inventory; the distinct real-AArch64 execution environment is the coverage |

Because this design does not reuse cross-workflow evidence, it has no
evidence-matching or fallback path: missing, failed, skipped, cancelled,
or different-SHA validation simply is not verification for either
workflow, and a standalone dispatch still executes the checks that
workflow owns. The workflow files do not define required statuses;
branch protection and rulesets live in repository settings outside this
tree. When configuring or auditing a required status, identify the
originating workflow/check suite as well as the job context — CI and PR
checks both display the job name `Test (Linux)`, so the unqualified job
name is ambiguous. Linux tests keeps its one-entry matrix so the
existing `Test (ubuntu-24.04-arm)` check name stays stable. At the
RF-T05b transition, the retired `Test (ubuntu-latest)` Linux-tests check
was not a configured required status in this repository when verified
through the API (branch protection 404, rulesets empty); a fork that did
require it must point that rule at the CI x86-64 check rather than
accepting the removal as a bypass.

Platform tests, PR checks, Go MCP runtime compatibility, and Release keep
their existing triggers and responsibilities. Platform tests still owns
the Windows/macOS native legs, Go runtime still repeats
`go_runtime_policy` beside the Go fixture and uploads its probe artifacts
with `if: always()`, and Release still calls CI, Platform tests,
Container tests, and Go runtime — but not Linux tests. Guard-rail targets
such as `docs_check` and `capability_matrix` remain in the CI x86-64 leg
and the Linux tests AArch64 leg deliberately: their presence makes each
dispatched leg self-contained and, for `capability_matrix`, exercises the
native architecture row.

## Test target ownership

Every `tests/*.rs` integration target appears below with its owning
workflow(s) or an explicit reason it is not run there. `tests/common/`
and `tests/fixtures/` are shared helpers, not targets. Non-`--test`
checks (fmt, clippy, `cargo doc`, `--lib --bins`, doc tests, the Go
fixture build, `check-server`) run as part of each workflow's job and are
not listed per target.

| Test target | Owning workflow(s) | Prerequisites / why there |
|---|---|---|
| `apple_container_vm_e2e` | VM tests `apple-container` job / `scripts/validate-apple-container.sh` (manual; see `docs/validation/apple-container.md`) — `container run` stdio session on the digest-pinned distroless base, SIGINT teardown, `--os windows` refusal + rosetta-emulation record, plus the product `run-image --isolation apple-container` path (stdio session with launch-report VM assertions, SIGINT teardown, `--engine` refusal) over a `container build` wrapped image | macOS arm64 host, Apple `container` CLI with `container system` running, network for the distroless pulls, rustc + cargo musl targets (`aarch64-unknown-linux-musl` session, `x86_64-unknown-linux-musl` emulation leg); `MCP_WRIT_REQUIRE_APPLE_TESTS` |
| `audit_durability_e2e` | CI, Platform tests, Linux tests | re-execs the test binary as an audit-emitter child and force-kills it: SIGKILL tail-loss measurement (High-severity prefix survives, buffered tail shed), `--audit-sync` zero-loss, per-mode drain latency; no prerequisites — cannot skip |
| `audit_reopen_e2e` | CI, Platform tests, Linux tests | PR-27 rotation/disk-full fixture — Unix only (`#![cfg(unix)]`; empty target on Windows, real legs on Linux/macOS): re-execs the test binary as a sink-owning child; the rotate leg proves a real SIGUSR1 reopen makes `audit.reopened` the new file's first record and continues the stream there, the disk-full leg proves an `RLIMIT_FSIZE` (EFBIG) write fault latches `writer_failed` fail-closed and stays latched after the limit lifts; no prerequisites — cannot skip |
| `bench/bench_targets/` (5 targets) | none — manual measurement targets (RF00 baseline), not test targets | refactoring-comparison baselines — `m1_check_request` (framing drain + `check_request`/fs-target/host-or-URL passes over `tests/fixtures/refactoring/rf00/m1_requests.jsonl`, verdict vector + `measure` counters), `m3_audit` (sustained `log_ordered` load held `--busy-secs` past the 5 s periodic deadline on the product file writer — enqueue/drain/reopen times, `audit.sync.start_delay.ns` starvation signal), `m4_allowlist` (`DynamicAllowList` churn — scans, lock hold, the RF02 capacity-1 duplicate-reservation reproducer input), `m5_launch` (`mcp-writ --version` process-spawn latency), `ab_run` (A/A·A/B driver alternating two already-built targets, warmup + interleaved pairs, p50 ratio). `[[bin]]` targets in a sibling workspace package excluded from `default-members` (opt-in builds only, shared root lockfile — same isolation shape as `fuzz/`); the package builds `mcp-writ` with `features = ["measure", "fuzzing"]` so reports include internal counters (parse/dup-key/schema/regex counts, DNS scan sizes/lock hold, audit queue/sync/flush/reopen) without changing the default build's API, behavior, or performance. Reports are JSON lines consumed by `.local/refactoring/RF00/<run>/`; fixtures for RF01–RF03 reproductions live under `tests/fixtures/refactoring/rfNN/` |
| `capability_matrix` | CI, Platform tests, Linux tests | host-independent catalog/doc drift check (PR-13): `mcp-writ capability-matrix` emits the mechanism/boundary/common-control catalog JSON; `docs/capability-matrix.json` must match `enforcement::capability` output byte-for-byte (modulo trailing newline); plan `egress_layers` on the native host must equal the catalog row's own strings; `os: null` layers must attribute enforcement to the Auditor and claim no OS-evaluated granularity/transports; `mechanism_for` covers every native target and is `None` for non-native substrates; no prerequisites — cannot skip |
| `common_kdl` | CI, Platform tests, Linux tests | host-independent contract tests for the shared KDL block-edit helpers (`tests/common/kdl.rs`); the helper itself carries no `#[cfg(test)]` module, so the nine cases register once here instead of inside every consumer target; no prerequisites — cannot skip |
| `container_e2e` | Container tests | Docker daemon; `MCP_WRIT_REQUIRE_CONTAINER_TESTS` |
| `containerize_e2e` | Container tests | Docker daemon; `MCP_WRIT_REQUIRE_CONTAINER_TESTS` |
| `wrap_image_e2e` | Container tests | Docker daemon; `MCP_WRIT_REQUIRE_CONTAINER_TESTS` |
| `denial_audit_e2e` | CI, Platform tests, Linux tests | PR-08 denial-audit scenario regression (improvement plan §1.6/§5.4) — Scenario A: denied `tools/call`/`resources/read` over the `scripted_stdio` fixture leave `tool_call.denied`/`mcp_message.denied` (request-id correlated, `action=denied`, `reason=no-rule`) beside the refused client responses; Scenario B: the real `unotify-run` command refuses a literal `192.0.2.1:443` `connect` (EACCES) and audits `sandbox.network_denied` `layer=ip`; the real `dns-gate` binary refuses `deny host=`/unlisted names (REFUSED and `--refuse-rcode nxdomain`) and audits `sandbox.network_denied` `layer=name`; the Landlock/seccomp legs pin kernel-internal denials as **unobservable by specification** — `kernel_deny_probe` reports EACCES/EPERM under `enforcement.backend=landlock+seccomp` while no `sandbox.*_denied` record exists (absence asserted as spec, never as "nothing denied"). `python3`/`py` for Scenario A; rustc fixture builds, `unotify::check_support`, and a Landlock-capable kernel for the Linux legs — skips route `MCP_WRIT_REQUIRE_E2E_TESTS`; evidence: [denial-audit.md](validation/denial-audit.md) |
| `denial_classification` | CI, Platform tests, Linux tests | RF01 typed-refusal classification regression corpus: user-controlled path spellings must not steer audit event kinds or correction-candidate selection; uses a write-restricted temporary root and serializes the process-wide cwd inside the dedicated target; skips route `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `diagnostics_e2e` | CI, Platform tests, Linux tests | spawns the built binary and uses the shared rustc fixture artifact; `MCP_WRIT_SKIP_SANDBOX` selects the unsandboxed vs sandboxed legs |
| `dns_gate_e2e` | CI, Platform tests, Linux tests | in-process `dnsgate` server on loopback against a scripted mock upstream — allow/deny/wildcard/CNAME-chain observation, deny-all posture vs `allow host="*"` open posture, chain-min-TTL grants, malformed/size bounds, upstream timeout/mismatch, TCP connection capacity, `sandbox.network_denied`/`sandbox.network_resolved` audit emission, fail-closed audit gating; no external resolver or privileges needed — cannot skip |
| `dns_gate_policy_authority_e2e` | CI, Platform tests, Linux tests | spawns the real `dns-gate` command against a user-owned resolver policy: digestless launch refuses before listener startup, a mismatched effective digest refuses before listener startup even though the resolver has no workload uid, and the exact digest lets execution reach the deliberately occupied UDP bind step (proving authority passed without contacting external DNS). Uses `common::restricted_tempdir`; skips route `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `docs_check` | CI, Platform tests, Linux tests | repository docs hygiene (UTF-8/LF/links/anchors) |
| `ebpf_e2e` | manual — privileged Linux host (not in `linux-tests.yml`: the GitHub-hosted matrix runners are unprivileged, and `MCP_WRIT_REQUIRE_E2E_TESTS=1` would fail the capability skip rather than pass unexecuted; run `MCP_WRIT_REQUIRE_E2E_TESTS=1 cargo test --locked --test ebpf_e2e` where the prerequisites below hold) | Linux-only (`#![cfg(target_os = "linux")]`); drives the real `ebpf-run` command — rustc-compiled `connect_probe` fixture, `BPF_CGROUP_INET4_CONNECT`/`INET6_CONNECT` in-kernel deny (`EPERM`) + `sandbox.network_denied` `layer=ip` audit over the ring buffer, deny-all posture, static CIDR rules, IPv6 deny, dynamic allowlist grant and TTL expiry, private-cgroup lifecycle (join in `pre_exec`, removed after exit), `--report` capability (`cgroup-ebpf`, hooks, kernel release)/egress layers/limitations/drain stats, and the unprivileged launch refusal (positive assertion when `CAP_BPF`/`CAP_SYS_ADMIN` are absent, skip-assert when present). Skips via `common::skip_e2e_test` when `ebpf::check_support` refuses — the same probe the command runs; `MCP_WRIT_REQUIRE_E2E_TESTS=1` fails the skip instead of passing unexecuted. Requires a privileged Linux environment (CAP_BPF or CAP_SYS_ADMIN, CAP_NET_ADMIN, writable cgroup v2, kernel cgroup-BPF with the socket-addr hooks); verified on WSL2 kernel 6.18 in a privileged container (9/9) |
| `environment_e2e` | CI, Platform tests, Linux tests | `python3`/`py` fixture; includes a real sandboxed spawn per OS; `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `fuzz/fuzz_targets/` (4 targets) | Fuzz | boundary fuzzing — `framing` (`read_line_bounded`/`read_frame_bounded` incl. the `--max-frame-bytes` edge), `jsonrpc` (`protocol` line/response/tools-list parsers), `namespaced_packet` (namespaced proxy TCP/UDP/DNS packet classify + NAT tuple table, Linux-only code), `dnsgate_wire` (query/response/chain parsing). `noprop`-driven `cargo run --bin` targets in a sibling workspace package excluded from `default-members` (opt-in builds only, shared root lockfile); deterministic seeded runs bounded by case budget + a `timeout` kill (~8 min sweep; `namespaced_packet` runs a 20 k budget — cap-reaching SYN floods make a case ~1000× heavier); a failing target leaves the exact input + replay recipe in `fuzz-artifacts/` — the input is also rewritten per case under `<target>.inflight/`, so a killed target leaves its in-flight input without clobbering a finished run's crash pair, and an abandoned in-flight directory is renamed to `<target>.inflight.prev` in one rename on the next run (the pair inside cannot split across generations) — uploaded as the `fuzz-evidence` artifact; inputs carry a format tag (`FRM1`/`DNS1`), so a stale `.bin` from an older layout fails loudly instead of decoding into a shifted input; each target asserts a coverage gate so trivial inputs cannot pass silently; found bugs become hand-minimized unit-test fixtures in a follow-up PR — never fixed in the foundation PR |
| `go_runtime_policy` | CI, Platform tests, Linux tests; also Go runtime | in-process policy/auditor checks; the Go runtime job repeats it next to the Go fixture checks |
| `hyperv_vm_e2e` | VM tests `hyperv` job / `scripts/validate-hyperv.ps1` (manual; see `docs/validation/windows-hyperv.md`) — `docker run --isolation hyperv` stdio session on the digest-pinned Server Core base, `docker kill` teardown, child-exit unwind, `--isolation=process` refusal for the build-mismatched image, `wrap-image` product path, plus the product `run-image --isolation hyperv` path (stdio session with launch-report VM assertions, external unit-kill teardown, non-docker refusal) | Windows x86-64 host, Docker engine in Windows mode (`OSType=windows`) with the Hyper-V stack (`vmcompute`/`hns`), rustc fixture build, Windows PE `mcp-secure-runner`, network for the Server Core pull; `MCP_WRIT_REQUIRE_HYPERV_TESTS` |
| `inspector_contracts` | CI, Platform tests, Linux tests | host-independent in-memory ELF/Mach-O analysis (the 72 consolidated analysis-state, Linux AArch64, and Mach-O cases); see note below |
| `integration` | CI, Platform tests, Linux tests | spawns the built binary unsandboxed (`MCP_WRIT_SKIP_SANDBOX=1`) |
| `kdl_policy_e2e` | CI, Platform tests, Linux tests | spawns the built binary unsandboxed (`MCP_WRIT_SKIP_SANDBOX=1`) |
| `kata_vm_e2e` | VM tests `kata` job / `scripts/validate-kata.sh` (manual; see `docs/validation/kata.md`) — the direct `docker run --runtime kata` harness plus the product `run-image --isolation kata` path (stdio session, SIGINT teardown, non-docker refusal) | Docker daemon with a registered `kata` runtime, `/dev/kvm`, `/dev/vhost-vsock`, rustc fixture build; `MCP_WRIT_REQUIRE_KATA_TESTS` |
| `linux_mechanism_e2e` | CI (Linux x86-64 — the namespaced route is adopted on Linux x86-64 in the capability matrix; the workflow step disables Ubuntu's `kernel.apparmor_restrict_unprivileged_userns` and asserts `/dev/net/tun` before running, since unprivileged GA runners deny userns by default and `MCP_WRIT_REQUIRE_E2E_TESTS=1` turns a capability skip into a failure) | Linux-only (`#![cfg(target_os = "linux")]`, empty elsewhere): drives the real `run` command on a capable kernel — rustc-compiled `net_probe` fixture (`tests/fixtures/namespaced/`); `auto` selects `linux-namespaced` for a destination-scoped UDP allow, and a flag-absent `run` records `requested="auto"` while preferring namespaced even for a native-satisfiable port-scoped TCP allow; namespaced per-datagram UDP allow/deny and per-flow TCP allow/deny carry `udp_datagrams`/`udp_denied`/`tcp_accepted`/`tcp_denied` stats plus `sandbox.network_allowed`/`network_denied` audit; `native` refuses a dead-policy UDP allow before spawn (no `server.connected`); explicit `namespaced` refuses a `/run`-masked fs grant without fallback; injected proxy end mid-`udp-loop` is a fail-closed supervision loss (nonzero exit, `proxy_lost=true`, `reason=supervision_lost`). PR-26a dual-stack legs: v6 DNS/AAAA through the embedded gate mints a grant that then authorizes the v6 connect (`basis=allowlist-grant` audit) via a mock resolver on `[::1]`; `deny host=<v6>` drops the datagram and audits the verdict; an open-posture v6 allow on a host without the route fails the flow closed (allow verdict + durable record, then dial reset); a v6-scoped allow the host cannot route is a selection refusal; and one env-dependent leg exercises a real v6 splice to a host-owned routable v6 address, skipping silently where none exists. Configured-NAT64 legs declare the v3 translation prefix, prove the endpoint-keyed DNS grant authorizes the written v6 flow (`basis=allowlist-grant`), and prove an IPv4 CIDR deny drops the translation spelling (`decision=deny-cidr`); launch artifacts are rooted outside the namespace's `/tmp`/`/run` masks so the inherited working directory resolves. Skips via `common::skip_e2e_test` when rustc, a non-loopback IPv4, or the `namespaced-probe` capability verdict is missing — `MCP_WRIT_REQUIRE_E2E_TESTS=1` fails the skip instead of passing unexecuted |
| `manifest_fixtures` | CI, Platform tests, Linux tests | host-independent fixture parsing; plus the public-server `tools/list` corpus (`tests/fixtures/manifest_corpus/`, captured by `cargo run --example capture_manifest_corpus`) scanned with all CC-001–015 rules against `expected-findings.json`; see note below |
| `macos_proxy_e2e` | Platform tests (macOS host) | macOS-only (`#![cfg(target_os = "macos")]`, empty elsewhere): drives the real `macos-proxy-run` command — CONNECT allow via host-interface echo listener + splice + `sandbox.network_allowed`, `deny cidr=` → 403 + `sandbox.network_denied` `layer=ip`, `deny host=` → `layer=name`, protected-dest (SSRF) loopback refusal under an allow rule, missing-credential 407, workload-side direct/loopback egress kernel-denied (loopback pin), UDP `sendto` + in-sandbox `getaddrinfo` denied, pipelined-bytes relay, oversized head → 431, `--listen` port reported, unresolvable allowed name → 502 + `decision=resolve-error`, allowed-but-refused name flow leaves no `sandbox.network_allowed` (the event means "established"), WHATWG-number authority judged as its folded IP literal, SIGTERM forwarded to the sandboxed workload group (exit 143), `--report` capability/egress-layers/proxy stats, native `run` unaffected. Target is the host's own non-loopback interface address — no internet required. Skips via `common::skip_e2e_test` when `sandbox-exec`/`/usr/bin/python3`/a non-loopback interface is absent — `MCP_WRIT_REQUIRE_E2E_TESTS=1` fails the skip instead of passing unexecuted. Evidence: [macos-connect-proxy.md](validation/macos-connect-proxy.md) |
| `mcp_wire_e2e` | CI, Platform tests, Linux tests | `python3`/`py` scripted stdio fixture; spawns the built binary unsandboxed (`MCP_WRIT_SKIP_SANDBOX=1`); `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `module_layering` | CI, Platform tests, Linux tests | host-independent `src/` scan; see note below |
| `namespaced-run` manual legs | manual (PR-09 PoC validation; see `docs/validation/linux-namespaced-proxy.md` for the command recipe and recorded evidence) — the real `namespaced-run` command on a capable kernel: capability probe, DNS-gate intercept + TTL grants, TCP allow/deny + `sandbox.network_denied`, UDP per-datagram allow/deny, IPv6/fragment/non-TCP-UDP drops, `/run` AF_UNIX hiding, pidns monitor isolation, `setns`/`unshare`/`io_uring` seccomp denials, supervisor-SIGKILL pdeathsig teardown, `--report` capability/layers | Linux host with unprivileged userns + `/dev/net/tun` (verified on WSL2 kernel 6.18); not yet a `cargo test` target — a committed e2e harness is future work |
| `--linux-mechanism` selection legs (PR-16) | the `run`-side product legs are committed as `linux_mechanism_e2e` (above); the remaining `plan` matrix stays manual (see `docs/validation/linux-namespaced-proxy.md` → *PR-16 product integration* for the command recipe and recorded evidence): `plan` selection matrix over `auto`/`namespaced`/`native` × deny-all/IP-allow/name-allow/UDP-allow/IPv6-allow policies, embedded-DNS-gate intercept with injected `resolv.conf`, and `plan.mechanism` ⇔ `--report` ⇔ JSONL evidence agreement. The `decide()` verdict table itself is covered by `warden::select` unit tests (lib suite) | Linux host with unprivileged userns + `/dev/net/tun` (verified on WSL2 kernel 6.18) |
| `open_path_fixture_cache` | CI, Platform tests, Linux tests | shared `open_path_server` fixture cache contract: one real prebuild plus synthetic cache-key, in-process and marker-checked cross-process parallel-first-build, interrupted-publication, cache-hit, corruption, write-restriction, diagnostics-preservation, and executable-mount legs; Windows rejects UNC/device-namespace cache roots, verifies creation-time protected DACLs under inherit-only parent grants, and exercises owner/DACL validation plus reparse-safe owner-only restriction through object handles below a cache root longer than MAX_PATH; macOS includes extended-ACL write grants on cache roots/ancestors/output files, inherit-only ACL regression legs, and a deny-only availability leg, while Linux/macOS validate noexec storage and the Linux host-dependent noexec legs use the `MCP_WRIT_REQUIRE_E2E_TESTS` fail-instead-of-skip gate; requires rustc, uses the shared cache when a write-restricted per-user root is available, and otherwise accepts the private fallback — compile failure fails loudly |
| `path_resolution_e2e` | CI, Platform tests, Linux tests | shared rustc fixture artifact, sandboxed spawn using a per-test copy, symlink/junction; `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `plan_report_e2e` | CI, Platform tests, Linux tests | spawns the built binary for `plan` (four fixed statuses/exit codes, no workload launch, nonexistent-path command check, default `fail_closed` audit warn, `hash.identity` role check — a content-only pin set fails rather than counting as a process binding) and `run --report` (dry-run session, launch-id ↔ audit correlation, stdout stays JSON-RPC, unwritable report fails before spawn, `server.connected`/`server.error` carry the `enforcement` member — backend/`dry_run`/per-control states checked against the report's own plan+observations) |
| `policy_check_e2e` | CI, Platform tests, Linux tests | spawns the built binary for `check` (PR-14): `clean`/`drifted`/`invalid`/`error` statuses and exit codes, per-pin `verified`/`mismatch`/`unreadable`/`unverified` outcomes for file pins, `-- <command>` launch binding re-checks (binary pin binds the resolved exe / off-argv binary and entrypoint pins report `mismatch` / a payload-bound entrypoint with no interpreter `binary-hash` reports `mismatch` / a payload-bound entrypoint on an unmodeled exe reports `mismatch` / unresolvable argv0 reports `unverified`), `tools-list-hash` match/mismatch against a live `mcp_2025_11_25.py` fixture fetch, `docker-manifest-hash` reporting `unverified`/`unreadable` regardless of engine availability, unresolved `REVIEW` markers as in-band drift (env `refuse` does not make `check` fail the load), `--server` binding for multi-server policies, `--report` file vs stdout separation plus `report_write_failed` `error`, and the `MCP_WRIT_REVIEW_MODE` load gate via `plan` (warn default / refuse → `policy_invalid` / off). `python3`/`py` for the tools-list leg — skips route `MCP_WRIT_REQUIRE_E2E_TESTS`; the docker leg needs no engine — cannot skip |
| `policy_provenance_e2e` | CI, Platform tests, Linux tests | Unix-only (`#![cfg(unix)]`, empty elsewhere): spawns the real `run` command against a mode-0644 current-user-owned policy under a write-restricted root — refusal before the workload creates its sentinel — proves the same project-local bytes launch when the bound effective digest is pinned in `MCP_WRIT_POLICY_APPROVAL_SHA256`, proves a mismatched digest refuses and a malformed digest precedes the legacy downgrade, accepts a CI-provisioned root-controlled policy fixture (`MCP_WRIT_ROOT_STORE_POLICY_FIXTURE`) for a non-root workload, and runs the full two-session attack shape: an approved first policy grants a tree, its `/bin/sh` workload plants a mode-0644 future policy there, and the second launch selecting that file refuses before it becomes launch authority. Uses `common::restricted_tempdir`; skips route `MCP_WRIT_REQUIRE_E2E_TESTS` |
| `windows_policy_provenance_e2e` | CI, Platform tests, Linux tests | Windows-only (`#![cfg(windows)]`, empty elsewhere): spawns the real native `run` command in dry-run against a current-user-owned policy — refusal before the workload writes its sentinel because AppContainer file ownership still carries the launching user SID — and proves the exact reviewed effective digest allows the same bytes to execute. The positive leg uses the Python fixture interpreter and skips route `MCP_WRIT_REQUIRE_E2E_TESTS` when Python or a write-restricted root is unavailable |
| `filesystem_approval_e2e` | CI, Platform tests, Linux tests | Unix and Windows: the digest an operator copies from `policy resolve` admits a native `run` only while its filesystem grants still name the reviewed objects — a replaced directory, a retargeted link, another project directory, and a grant redirected outside the project are refused |
| `guest_runner_report_channel` | CI, Platform tests, Linux tests | Spawns `mcp-secure-runner` directly: write grants covering the guest report channel or the audit sink are refused before the workload exists, an early abort still publishes the audit snapshot, and a report key supplied only through the environment is rejected |
| `protocol_versions` | CI, Platform tests, Linux tests | `python3`/`py` fixture servers against the in-process legislator client |
| `real_servers_e2e` | MCP server verification | pinned servers via `tests/fixtures/real_servers/setup.*`, Node + Python; `MCP_WRIT_REQUIRE_SERVER_TESTS` |
| `self_test` | CI, Platform tests, Linux tests | Linux leg uses the shared rustc fixture artifact (`python3`/`py` fallback only when the compiler/trusted-storage prerequisite is absent; compile failure fails) and runs Warden probes incl. on AArch64; non-Linux asserts the skipped verdict |
| `tool_enforcement_e2e` | CI, Platform tests, Linux tests | spawns the built binary unsandboxed (`MCP_WRIT_SKIP_SANDBOX=1`) |
| `unotify_e2e` | CI, Platform tests, Linux tests | Linux-only (`#![cfg(target_os = "linux")]`, empty elsewhere): drives the real `unotify-run` command — rustc-compiled `connect_probe` fixture, seccomp user-notification round-trip, CIDR deny + `sandbox.network_denied` audit, allow-side `sandbox.network_allowed` record, deny-all posture, dynamic allowlist grant and TTL expiry, `defaults.environment` restriction on the supervised child, `binary-hash` pin match/mismatch, dropped-listener ENOSYS fail-close, fail-closed audit-log requirement, SIGTERM teardown, `--report` capability/layers. Skips via `common::skip_e2e_test` when the kernel lacks user notification or `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (< 5.5) — `MCP_WRIT_REQUIRE_E2E_TESTS=1` fails the skip instead of passing unexecuted |
| `windows_probe_e2e` | CI, Platform tests, Linux tests | rustc fixture build (`tests/fixtures/windows_probe_stub.rs` plays `wsl`/`wslc`/`reg`/`powershell` from a `scenario.txt` next to the exe via `MCP_WRIT_*_EXE` overrides); drives `plan --engine wslc` on any host: legacy/inbox WSL, below-floor WSL (< 2.9.3), `wslc` absent, disabled feature, unparseable version, UTF-16 output, and the non-Windows proof that native plans spawn no Windows tools |
| `windows_isolation_e2e` | VM tests `windows-isolation` job / `scripts/validate-windows-isolation.ps1` (see `docs/validation/windows-isolation.md`); golden contract layer runs in any `cargo test` | PR-30 mechanism comparison + PR-32 product legs: `tests/fixtures/windows_isolation/winiso_probe.rs` (std-only, `rustc -O`, raw-dylib only) legs `facts`/`contracts`/`attempts`/`ac-run[--lpac --net]`/`psec-run`/`psec-spec-test`; golden JSONs pin the contract and the fail-closed evidence classification (denied/refused/filtered/unavailable) plus per-candidate dispositions; live legs on Windows assert the AppContainer baseline (fs deny, ACL restore, profile cleanup, job kill-on-close) and PSEC v1.0 enforcement (create/spawn/fs+egress deny/env non-inheritance/close); `winiso_live_product_run` launches `mcp-writ run --windows-mechanism <m>` itself — report mechanism/`os.process`/`result`, audit log, and the named env allow-list refusal under PSEC; PR-08 additionally parses the JSONL `enforcement` member on `server.connected` — `backend` matching the requested mechanism, `psec` state (pinned `schema_version` + egress disposition) only on the PSEC launch, and no `server.connected` claiming `appcontainer` on a refused PSEC run | Windows x86-64 host, interactive session, rustc; golden layer is host-independent. Live legs degrade to recorded `unavailable` on hosts without a candidate — never a pass-by-absence. `MCP_WRIT_REQUIRE_WINISO_TESTS` |
| `windows_sandbox_vm_e2e` | `platform-tests` Windows job runs the filtered cargo target (14 local tests; same selection as `scripts/validate-windows-sandbox.ps1`); manual host validation uses `-Vm` (all 21 tests: 14 local, 3 prototype VM, 4 product VM) — also the VM tests `windows-sandbox` job on a `[self-hosted, windows, windows-sandbox]` runner. See `docs/validation/windows-sandbox.md` and `docs/validation/windows-sandbox-product.md`. Covers authenticated/bounded relay, runner/Warden, owned-ID management, product command/payload sessions, v2/MRTR gates, audit/report failure and restart | Windows x86-64, rustc, PE runner and required app-local CRT DLLs; VM tier additionally needs `Containers-DisposableClientVM`, ID-based `wsb` CLI, interactive logon and Default Switch IPv4. `MCP_WRIT_REQUIRE_WSB_TESTS=1` is mandatory in both script modes |
| `workload_hash_e2e` | CI, Platform tests, Linux tests | shared rustc fixture artifact (copied per test before pinning/tampering) + `python3`/`py`; spawns the built binary; `MCP_WRIT_REQUIRE_E2E_TESTS`; `run --report` `code_identity` records each pin's role and which check points (`initial` / `bind_*` / `pre_spawn_*`) passed, on success and on a tampered launch |
| `wslc_container_e2e` | VM tests `wslc` job / `scripts/validate-wslc.ps1` (manual; see `docs/validation/wslc.md`) — `wslc run` capability map (required args honored, docker-isms refused), stdio contract (bidirectional, EOF, exit codes, non-TTY), session model (default + owned dedicated sessions), virtiofs share semantics (RO/RW/unicode/case/reparse), Consommé network semantics (DNS/host-loopback/`none`/`-p`), the runner-wrapped secure-image session (same leg set as Kata/Apple), `kill`/CLI-death/launch-failure lifecycle, storage layout, and the PR-29 *product* legs (`product.rs`): `run-image --engine wslc` end-to-end + report identity, unwrapped-image refusal, external SIGINT teardown, `plan --engine wslc` diagnostics | Windows x86-64 host, interactive logon session, WSL product ≥ 2.9.3 with `wslc` resolvable (`MCP_WRIT_WSLC_EXE` or `C:\Program Files\WSL\wslc.exe` — PATH is never trusted), rustc + `x86_64-unknown-linux-musl`, cargo musl runner build, network for the digest-pinned `ubuntu:24.04` pull; `MCP_WRIT_REQUIRE_WSLC_TESTS` |

### Coverage notes

- `inspector_contracts` analyzes fixture bytes in memory — the
  AArch64/Mach-O cases describe the analyzed format, not a required host
  (the fixtures are never executed). It is host-independent, so the
  consolidated target remains registered in Linux tests: every dispatched
  leg carries the same guard-rail evidence as CI instead of leaving those
  checks to another workflow.
- `module_layering` and `manifest_fixtures` scan or parse repository
  files without spawning a workload or applying a sandbox; results are
  host-independent. `capability_matrix` additionally asserts the plan's
  `egress_layers` against the catalog row for the *native* host, so the
  CI x86-64 leg and the Linux tests AArch64 leg together cover both
  native Linux rows. PR-17 registered all three in Linux tests for the
  same self-contained-evidence reason, and RF-T05b keeps them on the
  AArch64 leg rather than treating "host-independent" as removable.
- `environment_e2e` and `workload_hash_e2e` spawn real processes (the
  former also applies the real OS sandbox), so they run on every OS —
  including the AArch64 runner, where `workload_hash_e2e` also exercises
  the aarch64 build and `environment_e2e` the aarch64 seccomp name
  mapping.
- `go_runtime_policy` is additionally owned by Go MCP runtime
  compatibility, which runs it next to the Go fixture build and the
  direct-vs-sandboxed probe comparison. The Linux leg also runs the
  `go_runtime_syscalls_are_mapped_but_not_implicitly_allowed` lib test;
  that test lives in the Linux-only seccomp module, so the Windows leg
  does not invoke it.

### Skip gates

A skip helper turns a missing prerequisite into a skip locally and into
a failure wherever the matching variable is set:

| Variable | Helper (`tests/common/mod.rs`) | Set by |
|---|---|---|
| `MCP_WRIT_REQUIRE_E2E_TESTS=1` | `skip_e2e_test` — used by `path_resolution_e2e`, `environment_e2e`, `workload_hash_e2e`, `diagnostics_e2e` (via `compiled_open_path_fixture`), `denial_audit_e2e`, `policy_check_e2e`, `linux_mechanism_e2e`, `dns_gate_policy_authority_e2e`, `policy_provenance_e2e`, `windows_policy_provenance_e2e` | CI, Platform tests, Linux tests |
| `MCP_WRIT_REQUIRE_CONTAINER_TESTS=1` | `skip_container_test` — used by `container_e2e`, `containerize_e2e`, `wrap_image_e2e` | Container tests |
| `MCP_WRIT_REQUIRE_SERVER_TESTS=1` | `skip_server_test` — used by `real_servers_e2e` | MCP server verification |
| `MCP_WRIT_REQUIRE_KATA_TESTS=1` | `skip_kata_test` — used by `kata_vm_e2e` | `scripts/validate-kata.sh` / VM tests `kata` job (`docs/validation/kata.md`) |
| `MCP_WRIT_REQUIRE_APPLE_TESTS=1` | `skip_apple_test` — used by `apple_container_vm_e2e` | `scripts/validate-apple-container.sh` / VM tests `apple-container` job (`docs/validation/apple-container.md`) |
| `MCP_WRIT_REQUIRE_HYPERV_TESTS=1` | `skip_hyperv_test` — used by `hyperv_vm_e2e` | `scripts/validate-hyperv.ps1` / VM tests `hyperv` job (`docs/validation/windows-hyperv.md`) |
| `MCP_WRIT_REQUIRE_WSB_TESTS=1` | `skip_wsb_test` — used by `windows_sandbox_vm_e2e` | `platform-tests` Windows relay step, `scripts/validate-windows-sandbox.ps1 -Vm`, and the VM tests `windows-sandbox` job (`docs/validation/windows-sandbox.md`) |
| `MCP_WRIT_REQUIRE_WSLC_TESTS=1` | `skip_wslc_test` — used by `wslc_container_e2e` | `scripts/validate-wslc.ps1` / VM tests `wslc` job (`docs/validation/wslc.md`) |
| `MCP_WRIT_REQUIRE_WINISO_TESTS=1` | `skip_winiso_test` — used by `windows_isolation_e2e` live legs | `scripts/validate-windows-isolation.ps1` (`docs/validation/windows-isolation.md`) |

These variables only cover tests that call the matching helper — they
cannot detect a target missing from a job. The ownership table above is
the record of what runs where; do not assume the gates make that table
redundant. A new mandatory test with its own prerequisites (for example
the VM verification planned in the PR guide) needs its own
unexecuted-is-failure mechanism. A run under `MCP_WRIT_SKIP_SANDBOX`
never counts as having exercised OS enforcement.

## Registering a new test

When a PR adds a `tests/*.rs` target (or removes one):

1. Pick the owning workflow(s) from what the test exercises: OS sandbox
   or spawned binaries → the native OS/architecture owners that must
   carry the evidence (CI for Linux x86-64, Platform tests for
   Windows/macOS, Linux tests for Linux AArch64); real AArch64 or
   aarch64-specific enforcement paths → Linux tests; Linux x86-64-only
   enforcement paths → CI; host-independent repository/library analysis →
   CI + Platform tests, plus Linux tests when a dispatched AArch64 run
   must remain self-contained or the target asserts the native catalog
   row; Docker image workflows → Container tests; pinned real servers →
   MCP server verification.
2. Add `--test <name>` to the owning workflows in the same PR that adds
   the target.
3. If the test can skip on a missing prerequisite, route the skip
   through a `common::skip_*` helper and make sure an owning mandatory
   job sets the matching `MCP_WRIT_REQUIRE_*` variable. If none fits,
   add a new gate together with the job that sets it — a mandatory test
   must not be able to end silently unexecuted.
4. Update the ownership table in the same PR. If the test intentionally
   runs nowhere yet, record the exclusion reason in the table instead.
5. Record the run evidence in the PR body using the format below; fold
   it into the record table when the PR closes.

This matrix was introduced by PR-01. PRs that proceeded before it must
have their target / workflow / result / not-run rows collected from
their PR bodies into the record table; none existed at creation.

## Windows supplement environment matrix (PR-32)

The Windows supplement's environments and methods stay on separate
rows — the verified cells name their recorded evidence, and
unverified/held rows are never merged into a supported one. "Verified
host" is Windows 11 25H2 `26200.9457` x86-64 retail, interactive
session, non-elevated.

| Environment / method | Contract | Recorded evidence | Kept out of supported rows |
|---|---|---|---|
| Windows + legacy/inbox WSL only, or WSL < 2.9.3, or `wslc` absent | `--engine wslc` refuses at selection/`plan` (`engine.resolve` fail — never a docker substitute, never auto-detected) | `windows_probe_e2e` stub legs (inbox WSL, below-floor 2.4.12, absent `wslc`, disabled feature, unparseable/UTF-16 answers) — CI on every host; `validate-wslc.ps1` environment-unavailable record on WSL 2.4.12.0 (2026-10-06) | not a `wslc` host; no fallback row exists |
| Windows + GA WSL line with `wslc` (WSL ≥ 2.9.3; measured 3.0.1.0) | `container` isolation, `--engine wslc`, `unit=container` — the shared session VM is substrate plumbing, not a VM boundary | `wslc_container_e2e` 16/16 gated suite (2026-10-06) — [wslc.md](validation/wslc.md) | ARM64 Windows, elevated sessions, Windows-container guests, SDK invocation, enterprise-policy/MDE interaction — unverified |
| Windows native, AppContainer (default) | `run`/`plan`, `native_windows_mechanism="appcontainer"` | `windows-latest` hosted CI + `windows_isolation_e2e` live legs + `winiso_live_product_run` AppContainer launch | — |
| Windows native, PSEC (opt-in) | `--windows-mechanism psec`; machine-arch gate (x86-64 only) + capability probe + per-policy expressibility; refusal never falls back to AppContainer | `windows_isolation_e2e` PSEC legs + product legs on the verified host (schema 1.x, flags `0x3`) — [windows-isolation.md](validation/windows-isolation.md) | 24H2/Server editions, Insider builds — unverified; ARM64 and other non-x86-64 arches refuse at `capability-probe` (unverified → refused); Win32 app isolation, IsolationSession, MXC stay on Hold |
| `hyperv` | Windows-mode dockerd (`OSType=windows`) + `vmcompute`/`hns`; guest build ≤ host | `validate-hyperv.ps1` recorded `environment unavailable` (2026-10-04, dockerd not running); job pending | — |
| `windows-sandbox` | `Containers-DisposableClientVM` + Store `wsb` + interactive session | `validate-windows-sandbox.ps1 -Vm` accepted 2026-10-04 (Store 0.8.107.0) — [windows-sandbox-product.md](validation/windows-sandbox-product.md) | non-interactive/session-0 hosts refuse |
| Insider/preview-only surfaces | dedicated lab host via `validate-windows-isolation.ps1 -Lab` | recorded not-run on the verified retail host | never a standard-row claim |

`wslc` diagnostics for the not-installed / below-floor / disabled cases
are covered by `windows_probe_e2e` on every hosted leg (the stub plays
each probed CLI from a scenario file, so the assertions do not depend on
the runner's real WSL state). Resource-shortage handling is the shared
40 GiB disk gate in every `scripts/validate-*` — insufficient space is
`environment unavailable`/`failed`, never a partial pass.

## Execution evidence

A verification record keeps these fields and distinguishes results that
must never be merged:

| Field | Content |
|---|---|
| Date | when the run happened |
| Commit | the tested commit |
| Job | workflow + matrix leg, with the run URL when available |
| Environment | OS/arch plus kernel or runner image where relevant |
| Command | the executed command |
| Result | `pass` / `fail` / `skipped` / `not run` / `environment unavailable` |
| Notes | failure cause, skip reason, or why the environment was missing |

Rules: `pass` means the test actually executed and passed. A prerequisite
`skipped` inside a `MCP_WRIT_REQUIRE_*` job is a job failure, not a pass.
`not run` and `environment unavailable` are recorded as-is — neither
counts as verification.

| Date | Commit | Job | Environment | Command | Result | Notes |
|---|---|---|---|---|---|---|
| 2026-09-22 | `8347f51` + PR-01 working tree | local (PR-01 verification) | WSL2 on Windows 11, kernel 5.15.167.4-microsoft-standard-WSL2, x86_64 | `cargo test --locked --test module_layering --test manifest_fixtures --test environment_e2e --test workload_hash_e2e` | pass | 20 tests; `environment_applies_under_sandbox` ran the real Landlock/seccomp sandbox; `workload_hash_e2e` built the rustc fixture via a `zig cc` linker shim |
| 2026-09-22 | `8347f51` + PR-01 working tree | local (PR-01 verification) | same | `cargo test --locked --test docs_check` (T-DOC) | pass | 12 tests; covers the new/updated docs for links, anchors, UTF-8, BOM, LF |
| 2026-09-22 | `8347f51` + PR-01 working tree | local (PR-01 verification) | same | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --lib --bins` (T-BASE subset) | pass | 1371 lib tests; `tests/common/mod.rs` comment updated |
| 2026-09-22 | `8347f51` + PR-01 working tree | windows-latest, macos-latest, ubuntu-24.04-arm legs | — | — | environment unavailable | WSL2 is not a CI leg; Platform tests and the AArch64 leg must run as dispatched workflows on the PR merge commit |
| 2026-09-23 | `2242ac3` | local (PR-01 verification, macos-latest leg equivalent) | macOS 26.6.2 (25G83), arm64, rustc 1.98.1 | `MCP_WRIT_REQUIRE_E2E_TESTS=1 cargo test --locked` with the platform-tests target list (16 `tests/*.rs` targets) | pass | 190 tests; `environment_applies_under_sandbox` and `sandboxed_os_boundary_and_process_shared_access` exercised the real sandbox-exec path; no prerequisite skips. The dispatched macos-latest leg still has to run on the merge commit — this row is the local equivalent |
| 2026-09-23 | `2242ac3` | local (PR-01 verification) | same | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --lib --bins`, `cargo test --locked --doc` (T-BASE) | pass | 1374 lib tests; the crate has no doc tests |
| 2026-09-23 | working tree (PR-07) | local (PR-07 verification) | Windows 11 x86_64 host, GNU bash | `cargo test --test plan_report_e2e` | pass | 10 tests: `plan` four statuses (`ready` 0 / `blocked` 1 / `invalid` 2 / `error` 1), no-workload-launch marker check, `--report` JSON-to-file vs stdout separation, `run --report` dry-run session (result `exited` 0, launch_id ↔ `server.connected`/`server.error` correlation, stdout JSON-RPC only); the unwritable-`--report`-before-spawn check is `#[cfg(unix)]` and did not run here |
| 2026-09-26 | working tree (PR-07 review fixes) | local (post-review verification) | Windows 11 x86_64 host, GNU bash | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --lib --bins`, `cargo test --locked --test plan_report_e2e --test module_layering --test docs_check` | pass | 1450 lib tests + 16 module_layering + 11 docs_check + 12 `plan_report_e2e` (adds: nonexistent command path → `command_not_found`/`blocked`; default `fail_closed` policy → `audit.config` warn and still `ready`) |
| 2026-09-26 | `f613c17` + PR-08 working tree | local (PR-08 verification) | WSL2 on Windows 11, kernel 5.15.167.4-microsoft-standard-WSL2, x86_64 (user-local gcc toolchain) | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --all-targets` | pass | 1484 lib tests + all integration targets; new coverage: guest-report cap marker scan/parse, `MCP_WRIT_RUNNER_CAPS` env detection, non-Linux image refusal, `image_target_arch`, remote-daemon hint, report size/JSON/schema/launch-id/runner-version validation, report mount + cidfile args, `guest_runner`/`guest` serialization |
| 2026-09-26 | `f613c17` + PR-08 working tree | local (PR-08 verification) | same | `cargo test --locked --test plan_report_e2e` | fail (pre-existing) | 3 failures — `plan_ready_default_fail_closed_warns_audit_config`, `plan_ready_exits_0_with_plan`, `plan_report_goes_to_file_not_stdout` — all fail on the same `syscalls.allowed must include execve` sandbox-plan diagnostic; identical failures reproduced on the `f613c17` baseline checkout, so not a PR-08 regression |
| 2026-09-26 | `f613c17` + PR-08 working tree | local (PR-08 verification) | same | container E2E (`container_e2e`, `containerize_e2e`, `wrap_image_e2e` guest-report legs) | environment unavailable | no Docker daemon reachable from WSL2; the Container tests workflow owns those targets (`MCP_WRIT_REQUIRE_CONTAINER_TESTS=1`) and must run them on the PR merge commit |
| 2026-09-28 | working tree (PR-12) | local (PR-12 verification) | Windows 11 x86_64 host, GNU bash, rustc/cargo 1.98.1 | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --all-targets` | pass | 1535 lib tests + all integration targets; new coverage: `LaunchReport.code_identity` serialization (kind/role/check-point strings), `LaunchIdentity` check-point recording incl. mid-list verification failure, `for_image` digest vs mutable tag, `plan` `hash.identity` fails a docker-manifest-only policy and `guest.hash` marks workload pins guest-verified, `workload_hash_e2e` asserts per-pin check points on success and on a tampered launch |
| 2026-09-28 | working tree (PR-12) | local (PR-12 verification) | same | container E2E (`container_e2e` report legs) | environment unavailable | no Docker daemon on this host; the Container tests workflow owns the guest-report/`code_identity` attachment legs and must run them on the merge commit |
| 2026-09-28 | working tree (PR-12 review fixes) | local (post-review verification) | Windows 11 x86_64 host, GNU bash, rustc/cargo 1.98.1 | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --all-targets` | pass | 1539 lib tests + all integration targets; review fixes: per-pin `image_inspect` (digest + repository match, via `workload` image-ref helpers — verifier cannot reference `container`), bind/pre-spawn checks gated on the re-evaluated binding rule, `mark_server_failed` ignores `UnboundWorkload`, refused-tag `mutable` note, `launch.identity` plural fix; new tests: sibling docker-manifest pin, different-repo pin, refused tag, stray `binary-hash` pin, `UnboundWorkload` |
| 2026-09-29 | `f75660f` + PR-18 working tree | local (PR-18 verification) | macOS 26.6.2 (25G83) arm64, Apple `container` 1.5.0, guest kernel vmlinux-6.18.35-197-debug | `MCP_WRIT_REQUIRE_APPLE_TESTS=1 cargo test --locked --test apple_container_vm_e2e -- --nocapture` | pass | 3 tests: `apple_vm_stdio_session` (init→tools/list→10 legs; Landlock `EACCES` read/write denies, seccomp `EPERM` chmod/socket denies, auditor `-32001` secret/tool/method denies, guest report `exited` 0 + FullyEnforced ABI v7 observations, audit trail, exit after stdin EOF), `apple_vm_sigint_terminates_and_cleans_up` (SIGINT → `interrupted` report, unit + `container-runtime-linux` gone), `apple_vm_platform_refusals` (`--os windows` refused; `linux/amd64` runs rosetta-emulated, recorded not refused) — full evidence in `docs/validation/apple-container.md` |
| 2026-09-29 | `f75660f` + PR-18 working tree | local (PR-18 verification) | same | `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked --lib --bins` (T-BASE subset) | pass | 1637 lib tests; new target compiles clean under clippy -D warnings |
| 2026-09-29 | `f75660f` + PR-18 working tree | local (PR-18 macOS T-NATIVE leg) | same | `cargo test --locked --test environment_e2e --test diagnostics_e2e --test self_test` | pass | 13 tests on the macOS native path — `environment_applies_under_sandbox` exercised real sandbox-exec; `non_linux_marks_warden_skipped` confirmed Linux controls do not claim enforcement off Linux. Kept distinct from the Linux-guest T-VM result per the PR guide |
| 2026-09-30 | `bbc8f77` + PR-19 working tree | local (PR-19 verification) | macOS 26.6.2 (25G83) arm64, Apple `container` 1.5.0, guest kernel vmlinux-6.18.35-197-debug | `cargo test --locked --all-targets` | pass | 1702 lib tests + all integration targets; new coverage: `backends::apple` capability/prereq-probe/arg tests, Apple `image inspect` shape parse, `resolve_launch_engine` `--engine` refusal, plan `apple.system` diagnostics |
| 2026-09-30 | `bbc8f77` + PR-19 working tree | local (PR-19 verification) | same | `MCP_WRIT_REQUIRE_APPLE_TESTS=1 cargo test --locked --test apple_container_vm_e2e -- --nocapture` | pass | 10 tests — PR-18 substrate legs plus the product path: `run_image_apple_stdio_session` (`container build` scratch-wrapped image, init→tools/list→4 legs, live `container-runtime-linux --uuid` evidence, report `verified=apple-container`/`unit=vm`/`unit_id`=ls id, guest report correlated, exit 0 + unit gone), `run_image_apple_sigint_interrupts_and_cleans_up` (SIGINT → `interrupted` report, unit + runtime process gone), `run_image_apple_engine_flag_refuses` (`--engine docker` → `resolve engine` refusal, `verified=null`) |
| 2026-09-30 | `bbc8f77` + PR-19 working tree | local (PR-19 verification) | same | `mcp-writ plan --isolation apple-container --image <pinned> --policy policy.example.kdl` | pass | `apple.system` probe passed against the real apiserver (driver 1.5.0, runtime `container-runtime-linux`, kernel digest recorded); target `substrate=vm`, `engine=apple-container`, `host_os=macos`, `workload_os=linux`, `workload_arch=aarch64`; plan blocked only on the unwrapped image's missing runner — the expected downstream gate |
| 2026-10-02 | `3a5efe1` + PR-20 working tree | local (PR-20 verification) | Windows Pro 25H2 (26200.9457) x86_64, Docker engine 29.7.2 Windows mode (`OSType=windows`, default isolation hyperv), guest kernel 10.0.26100.33438 (servercore ltsc2025, digest-pinned) | `MCP_WRIT_REQUIRE_HYPERV_TESTS=1 cargo test --locked --test hyperv_vm_e2e -- --nocapture` | pass | 4 tests: `hyperv_vm_stdio_session` (init→tools/list→12 legs; AppContainer token + Job + DACL denies on `C:\Windows`/`C:\writ-deny`, capability deny `WSAEACCES` on TCP connect, secret-overlay and auditor denies, restricted env, live `vmwp.exe` + `Isolation=hyperv` inspect record, guest report + audit log correlated, EOF exit), `hyperv_vm_kill_terminates_and_cleans_up` (kill → unit + inspect record gone), `hyperv_vm_child_exit_terminates_session` (child exit unwinds session; exit-code fidelity race recorded), `hyperv_process_isolation_refused_for_mismatched_image` (`--isolation=process` refused) — full evidence in `docs/validation/windows-hyperv.md` |
| 2026-10-03 | `improvement-PR-23` working tree | local (PR-23 verification) | Windows 11 Business (26200) x86_64, `Containers-DisposableClientVM` staged but **disabled** (no `WindowsSandbox.exe`; hns/vmcompute running) | `cargo test --test windows_sandbox_vm_e2e -- --nocapture` | partial | 4 tests: `wsb_relay_loopback_protocol` pass (relay handshake rejections logged, framed MCP session through real runner+warden, stdout pure JSON-RPC, AppContainer/Job/DACL/capability denies, report+audit on the rw dir, stdin-EOF exit 0), `wsb_relay_loopback_child_exit` pass (`{"code":3}` exit frame, relay close), `wsb_relay_stdio_session` + `wsb_relay_sandbox_kill_cleans_up` **skipped — unexecuted** (feature disabled, not a pass) — full record in `docs/validation/windows-sandbox.md` |
| 2026-10-03 | `ed8b3c6` + PR-23 follow-up working tree (source hashes in local result.json) | local; `platform-tests` Windows relay step registered but remote job not dispatched | Windows 11 Business 26200 AMD64, Sandbox still disabled | `scripts/validate-windows-sandbox.ps1 -Repetitions 3`, final single run, T-BASE, T-DOC, T-LAYER | local passed; VM pending | 13 local relay tests passed plus two measured-session repeats; final 13/13 passed; 1,734 lib, 11 docs, 16 layering tests passed. fmt/clippy passed; cargo doc succeeded with two existing warnings; bins/doctests 0 cases. Required VM test failed with exit 101 on the missing feature as intended; three VM tests remain unexecuted. Work cleanup and evidence persistence passed. See `docs/validation/windows-sandbox.md` |
| 2026-10-03 | `ed8b3c6` + PR-23 enabled-host fixes; source/script/fixture hashes in result.json | local interactive session 1; remote CI not dispatched | Windows 11 Business 25H2 26200.9457 AMD64, Sandbox enabled, Store CLI 0.8.107.0 | `scripts/validate-windows-sandbox.ps1 -Vm -Repetitions 3`, T-BASE, KDL/path regression checks | VM acceptance passed; conditional adoption | 16/16 passed plus two measured VM repeats: Warden/RO/RW/audit/report, owned-ID stop and nine adverse guest cases. First contact 7.06–7.60 s, RPC p95 3.18–8.87 ms, stop 0.95–1.01 s; 4096 MiB configuration with guest and host memory snapshots. No owned VM remained; work cleanup passed. Root-glob and Store-client lifecycle fixes verified. 1,735 lib and 18 KDL tests passed, fmt/clippy passed, doc succeeded with two existing warnings; bins/doctests 0 cases. Path checks: five initially passed; after the user enabled Developer Mode, the remaining symlink case passed an exact retry with `MCP_WRIT_REQUIRE_E2E_TESTS=1`, covering all six across both runs. Follow-up evidence: `.local/pr23-symlink-test.txt` and `.local/pr23-symlink-test.json`. VM evidence: `.local/wsb-validation/20261003-135440-90c8e5fe1a7243cfa2f4d46b38a8d4ec/`; details in `docs/validation/windows-sandbox.md` |
| 2026-10-04 | `aecb48c` + PR-24 working tree; source/binary hashes retained | local interactive session 1; remote CI not dispatched | Windows 11 Business 25H2 26200.9457 AMD64, Store Sandbox 0.8.107.0, Rust 1.99.0 | `scripts/validate-windows-sandbox.ps1 -Vm`, final product subset, T-BASE, T-PROTOCOL, Windows T-NATIVE, wire and plan/report checks | product acceptance passed within the interactive single-VM scope | 20/20 relay/VM tests and final 4/4 product tests passed. Final three product sessions: first response 13.84–14.58 s, RPC p95 4.36–4.64 ms, stop 1.75 s, 4096 MiB configuration. 1,742 library, 54 protocol, 18 native, 39 wire and 13 plan/report tests passed; the environment test used an empty dedicated real-server fixture root to avoid unrelated package-tree grants exceeding its startup deadline. fmt/clippy passed; doc succeeded with two existing warnings. Evidence and limits: [Windows Sandbox product validation](validation/windows-sandbox-product.md) |
| 2026-10-04 | `b755a9e` + PR-25 working tree | local (`scripts/validate-kata.sh` — the same job the VM tests `kata` leg runs) | WSL2 on Windows 11 (Ubuntu 24.04.2, kernel 5.15.167.4-microsoft-standard-WSL2) x86_64, docker 29.1.3 + registered `kata` runtime, /dev/kvm + /dev/vhost-vsock, rustc 1.99.0 | `scripts/validate-kata.sh` | pass | `result.json` = `vm-tests-passed`; 5/5 `kata_vm_e2e` executed, none ignored; 2 metrics + 3 lifecycle session records; QEMU RSS 258–260 MiB; guest kernel 6.18.35 vs host 5.15 (kata cmdline/virtiofs markers are the identity evidence); record `.local/kata-validation/20261004-052818-8ee5d130c4d2803d57401486e7a2d970/`; run used `CARGO_TARGET_DIR` on the WSL ext4 because D: was under the 40 GiB gate; an earlier run also proved the disk gate fails closed with a complete host record |
| 2026-10-04 | `b755a9e` + PR-25 working tree | local (`scripts/validate-hyperv.ps1`) | Windows 11 Business 26200.9457 AMD64, session 1, rustc 1.99.0 | `scripts/validate-hyperv.ps1` | environment unavailable | fails closed at the environment gate — `docker engine is not reachable` (the Windows-mode dockerd is not running); `result.json` records commit/host/rustc and `failed`, never a pass |
| 2026-10-04 | `b755a9e` + PR-25 working tree | local (`scripts/validate-windows-sandbox.ps1 -Vm`) | same Windows host | `scripts/validate-windows-sandbox.ps1 -Vm` | environment unavailable | fails closed at the 40 GiB disk gate (`D:\ has less than 40 GiB free after cargo clean`) before any test work; host identity recorded in `result.json` |
| 2026-10-04 | `b755a9e` + PR-25 working tree | local (`scripts/validate-apple-container.sh`) | — | — | environment unavailable | no macOS arm64 host on this machine; `bash -n` clean, evidence contract identical in shape to the verified Kata job |
| 2026-10-05 | `b7f1ff2` + PR-25 working tree | local (`scripts/validate-apple-container.sh`, real run) | macOS 26.6.2 (25G83) arm64, Apple `container` CLI/server 1.5.0, rustc 1.99.0 | `scripts/validate-apple-container.sh` | environment unavailable | fails closed at the 40 GiB disk gate (`…/work has less than 40 GiB free after cargo clean`, ~33 GiB free) before any test work — environment gates (Darwin arm64, CLI, system `running`, rustc) all passed first; `result.json` records commit/host/rustc/CLI+system+builder and `failed` (`.local/apple-validation/20261004-191534-*/`); the run surfaced and this tree fixes two gate defects — exec bit missing on both `validate-*.sh` (`run:` fails on the self-hosted checkout) and a `system status` substring match that accepted the stopped message |
| 2026-10-05 | `b7f1ff2` + PR-25 working tree | local (the job's gated suite, same env vars) | same + guest kernel vmlinux-6.18.35-197-debug, digest-pinned distroless base | `MCP_WRIT_REQUIRE_APPLE_TESTS=1 MCP_WRIT_APPLE_TEST_ROOT=… MCP_WRIT_APPLE_EVIDENCE_DIR=… cargo test --locked --test apple_container_vm_e2e -- --nocapture` | pass | 10/10 executed, 0 ignored (47.2 s cold after a `container build`, 15.6 s warm); evidence verified per the job's own checks — 2 metrics sessions (vm first_response 1.17 s / memory 7.8 MiB; product 1.34 s / 10.2 MiB) with the required reports + audit, 4 lifecycle records; `container inspect`/`stats`/`ls` JSON contracts, `container-runtime-linux --uuid` manager, SIGINT and EOF teardown, and `--engine` refusal all hold on 1.5.0. Environment finding recorded in `docs/validation/apple-container.md`: a fresh app root needs a `system stop`+`start` before `content/blobs` exists. End-to-end `vm-tests-passed` still requires a host over the 40 GiB gate |
| 2026-10-06 | PR-28 working tree | local (`scripts/validate-wslc.ps1` environment gate + gated suite) | Windows 11 Pro 25H2 (26200.9457) x86-64, interactive session 1, WSL product 2.4.12.0, `wslc` absent, distros Ubuntu + docker-desktop | `scripts/validate-wslc.ps1` / `cargo test --locked --test wslc_container_e2e` | environment unavailable | fails closed before any test work — WSL 2.4.12.0 is below the documented 2.9.3 `wslc` floor and no `wslc` CLI is on PATH; `wsl --update` deliberately not run (would interrupt the live session, touch docker-desktop, disturb the pinned Kata kernel). Harness + job ship complete; the suite compiles on Linux (`cargo check --test wslc_container_e2e` clean, fixture probe builds a static musl x86-64 ELF and passes argv-mode smoke tests), skips correctly, and `MCP_WRIT_REQUIRE_WSLC_TESTS=1` turns the absence into a failure — see `docs/validation/wslc.md` |
| 2026-10-06 | PR-29 working tree | local (gated suite, direct cargo run — same host after WSL moved to 3.0.1.0) | Windows 11 25H2 (26200.9457) x86-64, interactive session, WSL product **3.0.1.0**, `wslc` client 3.0.1.0 resolved via `C:\Program Files\WSL\wslc.exe` (not on PATH), kernel 6.18.40.1-1, distros Ubuntu + docker-desktop | `cargo test --test wslc_container_e2e product:: cli::` + manual `plan`/`run-image --engine wslc` | pass | 4/4 product-path legs (`product.rs`) + 2/2 CLI-inventory legs executed on the live CLI through the install-dir resolver; `run-image` MCP round-trip, report identity (`engine=wslc`, `unit=container`, shared-session detail, guest report `received`, Landlock ABI v7 + seccomp verified in-guest), unwrapped-image refusal, external SIGINT teardown + unit reaping, `plan` diagnostics all hold — see `docs/validation/wslc.md` → *Product-path integration (PR-29)* |
| 2026-10-06 | PR-29 working tree + review remediation (bounded CLI probes, `system session run` warm-up, trait-routed `build`, wslc×non-container resolve refusal) | local (full gated suite, direct cargo run) | same host | `MCP_WRIT_REQUIRE_WSLC_TESTS=1 cargo test --locked --test wslc_container_e2e` | pass | **16/16 executed, 0 skipped** (~70 s): product legs, stdio contract/session, MRTR + wire stress, session model, virtiofs share semantics, network semantics, lifecycle (SIGINT teardown, CLI-death, launch-failure), storage layout, perf stats. Harness fix this run surfaced: interactive `Command::new("wslc")` spawns (9 sites) + one `run_cli` used the bare PATH name while the stock install exports no PATH — now routed through `wslc_prog()` like every other helper. Evidence: `target/wslc-evidence/run-pr29/` |
| 2026-10-06 | `a10b7bb` + PR-30 working tree (source hashes in result.json) | local (`scripts/validate-windows-isolation.ps1`) | Windows 11 Business 25H2 (26200.9457) x86-64, session 1, non-elevated, retail (`insider:false`), rustc 1.99.0, node v24.11.1 | `scripts/validate-windows-isolation.ps1` | pass — evaluation only | `winiso-tests-passed`; 10 probe legs recorded (`facts`/`contracts`/`attempts-host`/`ac-run`/`ac-run-net`/`ac-run-lpac`/`psec-spec`/`psec`/`ac-node`/`psec-node`), 12/12 `windows_isolation_e2e` (8 golden + 4 live), zero profile residue, `psec_enforced=true`; Node launch conditions preserved under both AppContainer and PSEC (`node -e` marker over stdio pipe, no grant needed on `Program Files`); verdicts — baseline unchanged, Win32 app isolation hold (API set absent), PSEC conditional (v1.0 enforced incl. egress dest/port deny, env not inherited), IsolationSession hold (activation-only, lab-gated), MXC hold/conditional; evidence `.local/winiso-validation/20261006-125656-48c07f26a0bb46a8a8185b9f3f601977/` — see `docs/validation/windows-isolation.md` |
| 2026-10-06 | PR-31 working tree (uncommitted) | local (manual product legs on the live CLI) | Windows 11 Pro 25H2 (26200.9457) x86-64, interactive session, non-elevated; PSEC probe: schema 1.x supported, minor 0, flags `0x3` | `cargo check` (linux+windows), `cargo clippy`, `mcp-writ run|plan --windows-mechanism psec`, AppContainer-default regression run | pass | live `run --windows-mechanism psec -- whoami.exe` created the child under a generated PSEC v1.0 env (suspended → Job → resumed); report records `native_windows_mechanism:"psec"`, fs/egress controls `verified`; env allow-list policy refused closed at policy-check (no fallback); `plan` `windows.mechanism` probe check passes and reports schema/flags; bogus value is a parse error; `--isolation windows-sandbox`/`--image` combinations refuse; AppContainer default launch unchanged — see `docs/validation/windows-isolation.md` → *PR-31 product integration* |
| 2026-10-06 | PR-31 working tree (uncommitted) | local (full lib suite) | same host | `cargo test` (lib suite incl. 8 `warden::psec_spec` legs) | fail (pre-existing) | all tests passed except one — `container::engine::bounded_cli_output_times_out_a_wedged_cli` — which reproduces independent of this change: the Windows `timeout` stub exits immediately under redirected stdin (WSL/interop environment), not a PR-31 regression |
| 2026-10-09 | improvement-plan PR-07 working tree (uncommitted) | local (PR-07 verification) | WSL2 on Windows 11, kernel 6.18.40.1-microsoft-standard-WSL2, x86-64, rustc/cargo 1.99.0 | `cargo test --locked --test unotify_e2e` + `cargo test --locked --lib` + `plan_report_e2e`/`module_layering`/`docs_check` grouped suites + `cargo clippy --all-targets` + `cargo fmt --check` | pass | 13/13 `unotify_e2e` executed (0 skipped) on the live kernel — notification round-trip, `EACCES` deny + `sandbox.network_denied` audit, deny-all, dynamic grant allow + `sandbox.network_allowed` record, TTL expiry deny, dropped-listener `ENOSYS` fail-close, fail-closed audit gate, SIGTERM teardown, `--report` capability/layers, parse error leg, plus review-follow-up legs: `defaults.environment` restriction on the supervised child, `binary-hash` pin match/mismatch; 1954 lib + 24 plan/report + grouped suites green — see `docs/validation/linux-unotify.md` |
| 2026-10-10 | improvement-plan PR-09 working tree (uncommitted) | local (PR-09 verification) | WSL2 on Windows 11, kernel 6.18.40.1-microsoft-standard-WSL2, x86-64, rustc/cargo 1.99.0 | `cargo test --locked --lib` + `cargo clippy --locked --all-targets -- -D warnings` + `cargo fmt --check` + manual `namespaced-run` legs (`docs/validation/linux-namespaced-proxy.md`) | pass | 1958/1958 lib tests, clippy/fmt clean; manual legs on the live kernel — probe all-true, DNS intercept + TTL grants + resolved audit, TCP 200/reset + `sandbox.network_denied`, UDP per-datagram allow/deny, IPv6/ICMP/fragment drops, workload as pidns pid 1 with private `/proc`, `/run` tmpfs hiding host AF_UNIX sockets (pre-fix connect to dbus *succeeded* — fixed), `setns`/`unshare`/`io_uring_setup` EPERM, SIGKILL-supervisor pdeathsig cascade leaves no leaked processes, host fs/netns untouched; unexercised matrix items recorded as unverified |
| 2026-10-15 | improvement-plan PR-14 working tree (uncommitted) | local (PR-14 verification) | WSL2 on Windows 11, kernel 6.18.40.1-microsoft-standard-WSL2, x86-64, rustc/cargo 1.99.0 | `cargo fmt --all -- --check` + `cargo clippy --locked --all-targets -- -D warnings` + `cargo test --locked --lib --bins` + `cargo test --locked --test policy_check_e2e --test docs_check --test plan_report_e2e --test kdl_policy_e2e --test integration` | pass | 2225 lib + 14 `policy_check_e2e` (clean/drifted/invalid statuses and exit codes, per-pin verified/mismatch/unreadable/unverified, `tools-list-hash` live-fetch match/mismatch via `mcp_2025_11_25.py`, `docker-manifest-hash` unverified-or-unreadable engine states, in-band REVIEW markers under env `refuse`, `--server` binding, `--report` file/stdout split, `MCP_WRIT_REVIEW_MODE` warn-default/refuse→`policy_invalid`/off via `plan`) + 24 `plan_report_e2e` + 12 `docs_check` (incl. new §4.15 anchors) + 19 `kdl_policy_e2e` + 12 `integration` |
| 2026-10-16 | improvement-plan PR-16 working tree (uncommitted) | local (PR-16 verification) | WSL2 on Windows 11, kernel 6.18.40.1-microsoft-standard-WSL2, x86-64, rustc/cargo 1.99.0 | `cargo check --all-targets` + `cargo clippy --all-targets` + `cargo test --lib` + `plan`/`run --linux-mechanism` selection matrix and live legs (`docs/validation/linux-namespaced-proxy.md` → *PR-16 product integration*) | pass | 2241/2241 lib tests (incl. 16 `warden::select` verdict-table legs), clippy/check clean; live legs on the live kernel — `plan` selection matrix all rows correct (auto→namespaced when satisfiable, native refusal on dest-scoped/UDP allows, auto refusal when neither satisfies, explicit `namespaced` refusal on IPv6 policy with no fallback), explicit `namespaced` run `sandbox_applied=true`/`proxy_lost=false`, TCP allow+deny counted at the proxy with `sandbox.network_allowed`/`network_denied` JSONL records, embedded DNS gate answered 3 queries via injected `resolv.conf` (Landlock plumbing grant added), UDP per-datagram allow/deny (`udp_flows=1`/`udp_denied=2`), explicit `native` refusal on `host=1.1.1.1 port=443`, `plan.mechanism` ⇔ `--report` ⇔ `target.*_mechanism` agreement. Incidental fix: `mcp-writ capability-matrix` CLI parse-order regression (bare invocation failed since the `check` subcommand was appended after it); `namespaced-run` switched to the shared `policy_memfd`; proxy quiesce ordered before audit close to stop `channel_closed` commit loss. Restrictive syscall-only policies (execve-only) still fail closed at exec — verified identical on native and namespaced |
| 2026-11-11 | `09b0d7c` (v0.5.2 tag commit) | dispatched release verification (release-preflight equivalent) | GitHub Actions, `workflow_dispatch` on `main` | [CI](https://github.com/strumbyte/mcp-writ/actions/runs/43040656506), [Platform tests](https://github.com/strumbyte/mcp-writ/actions/runs/43040662670), [Container tests](https://github.com/strumbyte/mcp-writ/actions/runs/43040668679), [Go MCP runtime compatibility](https://github.com/strumbyte/mcp-writ/actions/runs/43040674792), [Linux tests](https://github.com/strumbyte/mcp-writ/actions/runs/43040681579), [MCP server verification](https://github.com/strumbyte/mcp-writ/actions/runs/43040688448) | pass | all six required workflows succeeded on the exact tagged commit; the Release run [43042297316](https://github.com/strumbyte/mcp-writ/actions/runs/43042297316) then published — its first `platform-tests` Windows leg hit the 20-minute job timeout once and passed on retry (flaky hang, same suite passed in ~5 min on the dispatch run) |
| 2026-12-28 | `4a9091f` (v0.5.3 tag commit) | dispatched release verification (`scripts/release-preflight.sh`) | GitHub Actions, `workflow_dispatch` on `main` | [CI](https://github.com/strumbyte/mcp-writ/actions/runs/52191326448), [Platform tests](https://github.com/strumbyte/mcp-writ/actions/runs/52191329102), [Container tests](https://github.com/strumbyte/mcp-writ/actions/runs/52191332092), [Go MCP runtime compatibility](https://github.com/strumbyte/mcp-writ/actions/runs/52191334946), [Linux tests](https://github.com/strumbyte/mcp-writ/actions/runs/52191337624), [MCP server verification](https://github.com/strumbyte/mcp-writ/actions/runs/52191340335) | pass | all six required workflows succeeded on the exact tagged commit, after re-runs: Platform tests on attempt 2 (first attempt: no hosted macOS runner was assigned, and on Windows `test_logger_every_event_syncs_info_records` read the log after a fixed 300 ms, before the third fsync'd record landed), MCP server verification on attempt 4 (no hosted macOS runner was assigned on attempts 1–3). The Release run [52198951913](https://github.com/strumbyte/mcp-writ/actions/runs/52198951913) then published on attempt 5; attempts 1–4 also ended without a macOS runner |
## Pre-release checklist (main-plan publication)

The release owner works through this list before publishing the
main-plan scope; it does not wait for the VM-extension PRs.

- [x] Required verification is green on the target commit before the
  tag is pushed: CI, Platform tests, Container tests, Go runtime, Linux
  tests, and MCP server verification, each dispatched manually on the
  same commit — `bash scripts/release-preflight.sh <commit>` checks all
  six and prints their run links. Record the run links in the evidence
  table above.
- [ ] Every `tests/*.rs` target has an owner row or a documented
  exclusion above, and no `MCP_WRIT_REQUIRE_*`-gated job ended with a
  required test left unexecuted.
- [x] Distribution cross-check (pre-publication): the planned tag,
  repository URL, release version, and the asset names defined in
  [release.yml](../.github/workflows/release.yml) match what
  [README.md](../README.md), [README.ja.md](../README.ja.md),
  [Cargo.toml](../Cargo.toml) (`version`, `repository`), and
  [releasing.md](releasing.md) describe. Record the compared values in
  the table below.
- [ ] Distribution verification (post-publication): after the Release
  workflow publishes, confirm the actual release — the URL resolves,
  the tag matches the crate version, and all five archives plus
  `checksums-sha256.txt` exist with the documented contents (CLI,
  matching-arch Linux runner, LICENSE, `policy.example.kdl`, docs).
  Record the confirmation date and result in the table below. If
  anything is unpublished or unconfirmed, record that state — do not
  describe it as published and do not defer this check.

### Distribution confirmation record

One row per item and phase: pre-publication rows compare planned values
against the workflow definitions; post-publication rows compare the
claimed values against the actual release. `Result` records `match`,
`mismatch`, `unconfirmed`, or `unpublished` — never `published` without
post-publication verification.

| Date | Confirmer | Item | Claimed (document, value) | Verified against | Result |
|---|---|---|---|---|---|
| 2026-10-05 | PR-26 alignment | Repository URL | `https://github.com/strumbyte/mcp-writ` ([releasing.md](releasing.md), [migration.md](archive/migration.md), [README.md](../README.md), [Cargo.toml](../Cargo.toml) `repository`) | the URL resolves to a public `strumbyte/mcp-writ` repository | match |
| 2026-10-05 | PR-26 alignment | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.1.0` | [release.yml](../.github/workflows/release.yml) `on.push.tags: v*`; Cargo.toml `version = "0.1.0"` → planned tag `v0.1.0` | match |
| 2026-10-07 | PR-32 working tree | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.2.0` | Cargo.toml `version = "0.2.0"` + Cargo.lock `0.2.0` → planned tag `v0.2.0`; [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-10-10 | v0.3.0 release prep | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.3.0` | working tree Cargo.toml `version = "0.3.0"` + Cargo.lock `0.3.0` → planned tag `v0.3.0` (uncommitted); [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-10-05 | PR-26 alignment | Asset names | six archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` ([releasing.md](releasing.md)) | [release.yml](../.github/workflows/release.yml) release step emits `mcp-writ-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}` plus both checksum files | match |
| 2026-10-05 | PR-26 alignment | Archive contents | CLI + matching-arch Linux runner + LICENSE + `policy.example.kdl` + docs; `windows-amd64` additionally `runners/mcp-secure-runner-windows-amd64.exe`, `mcp-secure-runner.exe`, `mcp-writ-wsb-relay.exe` ([releasing.md](releasing.md)) | `package()` in [release.yml](../.github/workflows/release.yml) copies exactly this set (plus README.md/README.ja.md) | match |
| 2026-10-05 | PR-26 alignment | Published release | releasing.md describes the procedure; nothing claims a published release | `github.com/strumbyte/mcp-writ` shows no releases and no tags | unpublished |
| 2026-10-20 | v0.5.0 release prep | Repository URL | `https://github.com/strumbyte/mcp-writ` ([releasing.md](releasing.md), [README.md](../README.md), [Cargo.toml](../Cargo.toml) `repository`) | `git remote -v` origin = `https://github.com/strumbyte/mcp-writ.git`; consistent across documents | match |
| 2026-10-20 | v0.5.0 release prep | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.5.0` | working tree Cargo.toml `version = "0.5.0"` + Cargo.lock `0.5.0` → planned tag `v0.5.0` (uncommitted); [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-10-20 | v0.5.0 release prep | Asset names | six archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` ([releasing.md](releasing.md)) | [release.yml](../.github/workflows/release.yml) release step emits `mcp-writ-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}` plus both checksum files | match |
| 2026-10-20 | v0.5.0 release prep | Archive contents | CLI + matching-arch Linux runner + LICENSE + `policy.example.kdl` + docs; `windows-amd64` additionally `runners/mcp-secure-runner-windows-amd64.exe`, `mcp-secure-runner.exe`, `mcp-writ-wsb-relay.exe` ([releasing.md](releasing.md)) | `package()` in [release.yml](../.github/workflows/release.yml) copies exactly this set (plus README.md/README.ja.md) | match |
| 2026-11-04 | v0.5.1 release prep | Repository URL | `https://github.com/strumbyte/mcp-writ` ([releasing.md](releasing.md), [README.md](../README.md), [Cargo.toml](../Cargo.toml) `repository`) | `git remote -v` origin = `https://github.com/strumbyte/mcp-writ.git`; consistent across documents | match |
| 2026-11-04 | v0.5.1 release prep | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.5.1` | working tree Cargo.toml `version = "0.5.1"` + Cargo.lock `0.5.1` → planned tag `v0.5.1` (uncommitted); [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-11-04 | v0.5.1 release prep | Asset names | six archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` ([releasing.md](releasing.md)) | [release.yml](../.github/workflows/release.yml) release step emits `mcp-writ-{darwin,linux,windows}-{amd64,arm64}.{tar.gz,zip}` plus both checksum files | match |
| 2026-11-04 | v0.5.1 release prep | Archive contents | CLI + matching-arch Linux runner + LICENSE + `policy.example.kdl` + docs; `windows-amd64` additionally `runners/mcp-secure-runner-windows-amd64.exe`, `mcp-secure-runner.exe`, `mcp-writ-wsb-relay.exe` ([releasing.md](releasing.md)) | `package()` in [release.yml](../.github/workflows/release.yml) copies exactly this set (plus README.md/README.ja.md) | match |
| 2026-11-04 | v0.5.1 post-publication | Published release | six archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` with documented contents; tag `v0.5.1` matches crate `0.5.1` | [release v0.5.1](https://github.com/strumbyte/mcp-writ/releases/tag/v0.5.1) resolves, `draft: false`, `target_commitish: main`, 8 assets; `checksums-sha256.txt` lists all six archives and hashes verify against downloaded `linux-amd64`/`windows-amd64` archives; `windows-amd64.zip` carries `runners/mcp-secure-runner-windows-amd64.exe` + `mcp-secure-runner.exe` + `mcp-writ-wsb-relay.exe`; extracted `mcp-writ.exe --version` → `mcp-writ 0.5.1` | match |
| 2026-11-10 | v0.5.2 release prep | Repository URL | `https://github.com/strumbyte/mcp-writ` ([releasing.md](releasing.md), [README.md](../README.md), [Cargo.toml](../Cargo.toml) `repository`) | `git remote -v` origin = `https://github.com/strumbyte/mcp-writ.git`; consistent across documents | match |
| 2026-11-10 | v0.5.2 release prep | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.5.2` | working tree Cargo.toml `version = "0.5.2"` + Cargo.lock `0.5.2` → planned tag `v0.5.2` (uncommitted); [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-11-11 | v0.5.2 release prep | Asset names | five archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` ([releasing.md](releasing.md)); `darwin-amd64` dropped — GitHub retired the last Intel macOS runner image (`macos-14`, 2026-11-02) | [release.yml](../.github/workflows/release.yml) release step emits `mcp-writ-darwin-arm64.tar.gz` + `mcp-writ-{linux,windows}-{amd64,arm64}.{tar.gz,zip}` plus both checksum files | match |
| 2026-11-10 | v0.5.2 release prep | Archive contents | CLI + matching-arch Linux runner + LICENSE + SECURITY.md + `policy.example.kdl` + docs; `windows-amd64` additionally `runners/mcp-secure-runner-windows-amd64.exe`, `mcp-secure-runner.exe`, `mcp-writ-wsb-relay.exe` ([releasing.md](releasing.md)) | `package()` in [release.yml](../.github/workflows/release.yml) copies exactly this set (plus README.md/README.ja.md) | match |
| 2026-11-11 | v0.5.2 post-publication | Published release | five archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` with documented contents; tag `v0.5.2` matches crate `0.5.2` ([releasing.md](releasing.md)) | [release v0.5.2](https://github.com/strumbyte/mcp-writ/releases/tag/v0.5.2) resolves, `draft: false`, `target_commitish: main`, 7 assets; `checksums-sha256.txt` lists all five archives and hashes verify against downloaded `linux-amd64`/`windows-amd64` archives; `windows-amd64.zip` carries `runners/mcp-secure-runner-windows-amd64.exe` + `mcp-secure-runner.exe` + `mcp-writ-wsb-relay.exe`; extracted `mcp-writ.exe --version` → `mcp-writ 0.5.2`. First release run [43034152235](https://github.com/strumbyte/mcp-writ/actions/runs/43034152235) on `dd2f5b4` was cancelled (`darwin-amd64` queue-cancel on retired `macos-14`); fixed in PR #111, retagged to `09b0d7c`, published by run [43042297316](https://github.com/strumbyte/mcp-writ/actions/runs/43042297316) | match |
| 2026-12-26 | v0.5.3 release prep | Repository URL | `https://github.com/strumbyte/mcp-writ` ([releasing.md](releasing.md), [README.md](../README.md), [Cargo.toml](../Cargo.toml) `repository`) | `git remote -v` origin = `https://github.com/strumbyte/mcp-writ.git`; consistent across documents | match |
| 2026-12-26 | v0.5.3 release prep | Planned tag / version | `v<version>` tag triggers Release ([releasing.md](releasing.md) step 3); crate version `0.5.3` | working tree Cargo.toml `version = "0.5.3"` + Cargo.lock `0.5.3` → planned tag `v0.5.3` (uncommitted); [release.yml](../.github/workflows/release.yml) `version-check` job fails the pipeline when tag and manifest disagree | match |
| 2026-12-26 | v0.5.3 release prep | Asset names | five archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` ([releasing.md](releasing.md)) | [release.yml](../.github/workflows/release.yml) release step emits `mcp-writ-darwin-arm64.tar.gz` + `mcp-writ-{linux,windows}-{amd64,arm64}.{tar.gz,zip}` plus both checksum files | match |
| 2026-12-26 | v0.5.3 release prep | Archive contents | CLI + matching-arch Linux runner + LICENSE + SECURITY.md + `policy.example.kdl` + docs; `windows-amd64` additionally `runners/mcp-secure-runner-windows-amd64.exe`, `mcp-secure-runner.exe`, `mcp-writ-wsb-relay.exe` ([releasing.md](releasing.md)) | `package()` in [release.yml](../.github/workflows/release.yml) copies exactly this set (plus README.md/README.ja.md) | match |
| 2026-12-28 | v0.5.3 post-publication | Published release | five archives + `checksums-sha256.txt` + `runners-checksums-sha256.txt` with documented contents; tag `v0.5.3` matches crate `0.5.3` ([releasing.md](releasing.md)) | @@EVIDENCE@@ | @@RESULT@@ |

### Publication-condition status (2026-10-05)

Recorded state of the publication conditions defined in the
[implementation plan](archive/implementation-plan.ja.md); this is a status summary,
not a release operation. The pre-release checklist above remains unchecked
and belongs to the release owner.

**Main plan** (PR-01–13 deliverables, 3-OS native tests, existing container
tests, MCP both-version migration tests, plus the distribution cross-check):

- PR-01–13: every section is implemented and verified per its own record in
  the [PR guide](archive/implementation-pr-guide.ja.md); the optional PR-14
  (Confused Deputy generalization) is also implemented (`deputy` blocks,
  commit `7532390`) — nothing in PR-01–14 remains deferred.
- Native tests: local pass records exist for all three OS hosts (WSL2,
  macOS 26.6.2 arm64, Windows 11 25H2 x86-64) in the evidence table; the
  dispatched workflow legs on a release commit are the release owner's
  checklist item.
- Container tests: owned by the Container tests workflow; the local legs
  recorded `environment unavailable` (no Docker daemon) — an actual
  dispatched run on the target commit remains to be executed.
- MCP migration tests: `protocol_versions` and the v1/v2 policy
  round-trip coverage pass in the recorded suites.
- Distribution: pre-publication values match (rows above); the actual
  release is **unpublished** as of 2026-10-05 — no release may be described
  as published until the post-publication check records one.

**VM methods** (per the plan: the method's prototype + integration PRs and
the PR-25 per-method verification, with unconfirmed ranges named in the
support matrix):

| Method | Prototype / integration | PR-25 per-method job | Status |
|---|---|---|---|
| `kata` | PR-16 ✓ / PR-17 ✓ | `validate-kata.sh` → `vm-tests-passed` (2026-10-04, WSL2 pinned config) | conditions met on the recorded configuration |
| `apple-container` | PR-18 ✓ / PR-19 ✓ | gated suite 10/10 executed (2026-10-05); `validate-apple-container.sh` script-level run stopped at the 40 GiB disk gate | script-level `vm-tests-passed` pending — environment, not coverage |
| `hyperv` | PR-20 ✓ / PR-21 ✓ / PR-22 ✓ | `validate-hyperv.ps1` → environment unavailable (Windows-mode dockerd not running) | PR-25 job pending on a Windows-mode Docker host |
| `windows-sandbox` | PR-23 ✓ / PR-24 ✓ | `validate-windows-sandbox.ps1 -Vm` → environment unavailable (disk gate) | PR-25 job pending on the Sandbox-enabled host |
| `wslc` | PR-28 harness ✓ / PR-29 product path ✓ (`--engine wslc` wired; explicit selection only) | **full suite 16/16 executed** on the reference host (2026-10-06, WSL 3.0.1.0) — product legs, stdio/stress, session model, shares, network, lifecycle, storage, perf | **adopted, conditional** — explicit `--engine wslc` on Windows x86-64 with WSL ≥ 2.9.3; never auto-detected; `unit=container`, no VM boundary claimed (`docs/validation/wslc.md`) |

A pending PR-25 leg does not block the main-plan release — the VM methods
stage independently, and the support matrix above carries the unconfirmed
ranges.
