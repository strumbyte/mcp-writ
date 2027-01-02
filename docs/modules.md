# Module guide

This guide describes the Rust source layout and key implementation invariants.
See the [user guide](guide.md) for configuration and behavior.

| Module | Responsibility | Main boundaries |
|---|---|---|
| `policy` | Policy types, KDL loading, composition, validation and output | `loader`/`kdl_loader` are entry points; parsing, inheritance and emission are internal. `policy::mcp` owns the pure MCP passage-rule model (method ledger, rule keys, `decide`) and references only leaf types |
| `dnsgate` | Policy-evaluating DNS resolver (name-layer enforcement) and the TTL-scoped dynamic IP allow list | `wire` owns the minimal DNS codec (question decode, canonical re-encode, answer walk, refusal/truncated builds); `name_policy` evaluates a query name through the same `host_matches`/canonicalization the Auditor uses; `upstream` relays to the configured resolver (UDP→TCP on TC); `server` runs the listeners, per-query pipeline and `sandbox.*` audit emission. Serves via `commands::dns_gate` (`mcp-writ dns-gate`) |
| `verifier` | Workload hashes, tools/list baselines and differences, manifest checks, and launch code-identity records | `manifest`, `tools_diff`, `tools_baseline`, `hash`, `identity`, `fail_on` and `ris` expose entry points; canonicalization and detector helpers are internal |
| `auditor` | Request checks, session tracking and the JSON-RPC relay | `proxy` coordinates C2S/S2C; `workers` holds the inputs of the server processes, and `split` starts, compares and routes to those beside the control worker's; tools/list handling owns pagination and revalidation; events go through `audit_log` |
| `legislator` | Discovery, source capabilities and draft policy generation | Language-specific hints, the tools/list client and self-test probes are separated |
| `cli` / `commands` | Argument parsing and command presentation | CLI types are converted to execution options at the application boundary; `inspect` output members that reference Legislator types are appended in `commands::inspect_format` |
| `runtime` | Shared verified launch and process shutdown | `launch::workers` starts, holds and ends the processes beside the control worker's when the Auditor asks for one. Host and container-runner shutdown policies remain distinct |
| `container` | Image wrapping, containerization and execution | Execution options belong to this module; `backends` is the isolation-backend contract `runner` launches through (one backend per `--isolation` kind); `windows_probe` holds the bounded read-only Windows/WSL edition/capability probes `plan` reports through; presenters format outcomes |
| `inspector` | Native ELF/Mach-O analysis and capability profiles | Analysis, scoring and output formatting are separated; section bounds checks are shared; ELF, Mach-O and Darwin syscall-table handling stay in separate modules |
| `warden` | OS sandbox setup and child-process ownership | OS implementations and environment handling are private behind `Warden` and child wrappers. `unotify` is the Linux-only seccomp user-notification supervisor (IP-layer PoC): installs the `connect(2)` notification filter in `pre_exec`, receives the listener fd over a Unix socketpair, reads the child `sockaddr` via `process_vm_readv`, evaluates static CIDRs plus `dnsgate` TTL-scoped grants, and emits `sandbox.network_allowed`/`sandbox.network_denied`. Served via `commands::unotify_run` (`mcp-writ unotify-run`). `namespaced` is the Linux-only userns/netns/mountns/pidns + TUN proxy PoC: the init grandchild builds the isolated network (TUN as sole route), hands the TUN fd to the parent's `stack` userspace proxy (smoltcp TCP DNAT/splice + per-datagram UDP relay + embedded `dnsgate` intercept), and applies the normal Landlock/seccomp sandbox before exec — served via `commands::namespaced_run` (`mcp-writ namespaced-run`). `ebpf` is the Linux-only privileged cgroup-eBPF route (IP-layer, PR-10): generates raw `BPF_CGROUP_INET4_CONNECT`/`INET6_CONNECT` programs in-process (no external eBPF crate), enforces static CIDRs plus `proto`/`port` qualifiers plus TTL-scoped dynamic grants in-kernel (`EPERM` on deny), observes denials through a ring buffer drained into committed `sandbox.network_denied` records, and joins the workload to a private cgroup in `pre_exec` — served via `commands::ebpf_run` (`mcp-writ ebpf-run`). `ebpf::check_support` gates the route on capabilities + cgroup v2 + kernel cgroup-BPF; there is no silent fallback to `unotify`. `destinations` limits the destinations of a version 4 process in a Linux container or virtual machine, where it cannot have a network namespace: a seccomp filter reports `connect`, the `send` calls and receives of names to `calls`, which judges them with `flow_gate`/`ip_eval` and makes them on the process's socket (`pidfd_getfd`) in threads of `pool`, and `dns` is the name server of that process (`dnsgate`). `macos_proxy` is the macOS-only loopback CONNECT-proxy route, for `macos-proxy-run` and for each version 4 process that `run` starts with limited destinations beyond ports of this machine (`library` is loaded into the process there, and takes the connections of programs that know no proxy to it — `build.rs` compiles `library/dialer.rs` with `rustc` alone and mcp-writ carries the result): `sandbox-exec` pins the workload's outbound TCP to the loopback listener of `connect_proxy`, which depends on no system: it evaluates the CONNECT authority (name layer) plus literals/resolved addresses (IP layer) before dialing outward itself, and `connect_proxy::runtime` starts and stops one for each process of `run`; on Windows `windows_profile::listener` opens its listeners under the identity of the process's AppContainer, which has no network capabilities and so reaches nothing else; `flow_gate` and `ip_eval` are the OS-agnostic verdict/audit core shared by `namespaced` and `connect_proxy` (so both proxies judge identically). Served via `commands::macos_proxy_run` (`mcp-writ macos-proxy-run`) |
| `tool_def` | Shared MCP tool representation | Shared by discovery, verification and auditing |
| `protocol` | MCP protocol-version helpers, `tools/list` wire parsing, and leaf traffic-field types | Request builders, response decoding and `fields` extraction (direction, message kind, `_meta`, subscription filters, result scalars) shared by the Auditor proxy, the Legislator client and the Verifier baseline loader; no `policy` dependency |
| `audit_log` | Audit event types and the audit logger | Single-writer JSONL/tracing sink shared by the Auditor, Verifier, runtime and the binaries |
| `execution` | Execution-target context (host/substrate/workload OS and arch, substrate, engine identity) | Leaf value types only; `EngineKind` conversion lives in `container`; policy validation decides against `workload_os`, never the build host |
| `enforcement` | Enforcement plan / observation / launch-report shared model | Leaf value types and `nojson` serialization only; `Policy` → plan conversion lives in `warden`, report assembly in `runtime`. `capability` is the machine-readable mechanism catalog the matrix command, `plan`/`--report` egress layers, and PoC report `capability_id`/`missing` members all draw from |
| `fsoverlap` | Path-overlap checks for filesystem grant spellings | Leaf helpers: reduce a grant spelling (glob suffix, relative, not-yet-existing) to a comparable absolute path and test subtree coverage — fail-closed consumers treat an unresolvable spelling as "cannot be proven disjoint" |
| `schema_spec` | Shared declaration of the `args_schema` JSON Schema subset | Supported-keyword list, local `$ref` resolution, the runtime keyword guard and the static `unsupported_schema_findings` scan — single source consumed by the Auditor evaluator, the policy loader's version check, and `generate-policy`'s draft drop, so the three cannot drift |
| `secret_paths` | Secret-overlay path classification | Deny decisions shared by the Auditor and the Verifier |
| `workload` | Executable/path resolution and interpreter classification | `argv[0]` resolution, PATH search, file identity, payload-argument scanning, interpreter families and image-repository reference matching shared by Warden, Legislator, runtime, container inspect and Verifier |
| `linux_syscalls` | Linux syscall table | Names and numbers for x86-64 and AArch64, and the process, network, file and dangerous classes — single source for `inspector`, `legislator` and the `warden` seccomp filter |
| `pe_magic` / `elf_magic` | Native executable-format probes | Leaf parsers: PE machine architecture, MSVC-redistributable import detection, static import-table and forwarded-export scanning, and the ELF magic-byte test — shared by container image wrapping and the Warden's PSEC launch-spec builder |
| `guest_report` | Guest launch-report channel and runner capability contract | Leaf transport, signing, validation, and audit-snapshot helpers shared by container launchers and the in-guest runtime; backend orchestration and mount construction stay in `container` |
| `stop_signal` | Signals that end a host-side session | Registration, exit codes and names shared by `runtime` and `container`; each of them owns its own teardown. Also what cleans up after a guard that got SIGKILL: the Linux parent-death signal, and on macOS the cleanup owner, which reads its guard's records until the guard's end closes the pipe; `warden` and `container` define what a record names and how it is cleaned up, and `commands` dispatches them |

`main.rs`, `bin/mcp-secure-runner.rs` and `bin/mcp-writ-wsb-relay.rs` are executable entry points.
`container::sandbox` stages command payloads and assembles Windows Sandbox
reports. `container::backends::windows_sandbox` owns its ID-based management,
authenticated relay and `IsolationHandle`; its guest agent and codec are also
used by the PR-23 fixture wrappers. The guest runner calls the existing runtime,
Warden and Auditor. The host backend does not depend on `runtime`, and
`warden::windows_sandbox` remains the AppContainer implementation.
`commands` and `runtime` are public so these binaries can call into the same
library crate; they are hidden from generated API documentation and are
application wiring rather than a stable embedding API. The same applies to
the rest of the public module surface — the crate ships binaries, and module
paths may move between releases.

## Dependency direction

Modules are arranged in layers; a module may only reference modules at a
strictly lower layer, and modules on the same layer must not reference one
another — with one exception. Layer 0 holds the shared leaves: they depend
on no module above Layer 0, every module may reference them, and one leaf
may reference another.

| Layer | Modules |
|---|---|
| 8 | `lib.rs`, `main.rs`, `bin/mcp-secure-runner.rs`, `bin/mcp-writ-wsb-relay.rs`, `fuzz` (boundary-fuzzing adapter — `#[doc(hidden)]` façade over the attacker-input parsers for the sibling `fuzz/` crate) |
| 7 | `commands` |
| 6 | `cli` |
| 5 | `runtime`, `container` |
| 4 | `legislator` |
| 3 | `auditor`, `warden` |
| 2 | `dnsgate`, `verifier`, `inspector` |
| 1 | `policy` |
| 0 | `error`, `termutil`, `pathutil`, `fspriv`, `tool_def`, `framing`, `protocol`, `audit_log`, `secret_paths`, `workload`, `execution`, `enforcement`, `fsoverlap`, `schema_spec`, `linux_syscalls`, `elf_magic`, `pe_magic`, `guest_report`, `stop_signal`, `measure` (internal-counter façade — `#[cfg(feature = "measure")]`, compiled only for the sibling `bench/` package; every instrumented site is feature-gated so the default build is unaffected) |

`tests/module_layering.rs` enforces the rule: it scans `src/` for
`crate::<module>` and `mcp_writ::<module>` references (including grouped and
nested `use` trees and `pub use` re-exports) and fails when a module names a
module at its own or a higher layer, except for layer-0 targets. `#[path]`
attributes, `include!`, and `extern crate` are rejected outright — they would
hide a dependency from the scan. Its owning workflows are listed in the
[test matrix](test-matrix.md).

## Invariants to preserve

- Policy inheritance keeps deny precedence and server binding. Serialization
  preserves the policy contract when loaded again.
- Manifest checks run before a tools/list result is released. Hash matches do
  not override blocking manifest findings.
- A tools/list response is assembled across pages before verification.
  Internally generated request IDs are never exposed as client request IDs.
- The manifest scan, `tools-list-hash` verification, and the recorded digest
  all cover the full advertised tool set; the policy allowlist filter applies
  only to the verified output sent to the client. `--dry-run` does not filter
  — it forwards the full list and records a `tools_list.filtered` `observed`
  audit event for the tools a normal run would hide.
- `notifications/tools/list_changed` is held during revalidation; calls remain
  denied until verification succeeds. Revalidation errors abort the session.
- Audit failures remain fail-closed when configured. Request state does not
  replace process-local trajectory or confused-deputy tracking.
- Workload verification precedes spawn. Linux restrictions run in the child,
  and Windows handles, Job objects and ACL restoration retain clear ownership.
- `defaults.environment` restriction is part of the launch contract, not the
  OS sandbox: `runtime/launch.rs` copies `policy.environment.restrict` and
  `policy.environment.allowed` into `SpawnOptions.restrict_environment` and
  `allowed_names` and passes them through every spawn variant, so the
  restriction applies identically under `--dry-run` and
  `MCP_WRIT_SKIP_SANDBOX`. `EnvironmentPolicy::default()` is `restrict:
  true`, so `spawn_env_pairs` returns the restricted base set — `PATH` and
  the Windows system vars, plus each `allow`ed name copied from the parent;
  `TMPDIR`/`TMP`/`TEMP` are not in the base set — they reach the child only
  when the launch supplies a `tmpdir` override or the policy `allow`s them
  — even when the policy has no `environment` node at all. It returns
  `None` only when `restrict` is false and no `tmpdir` override is
  pending: inside a launch that means `inherit-parent #true` was declared,
  so ambient inheritance is always an explicit downgrade opt-in, never the
  absent-node default.
- The enforcement report keeps intent and observation separate. An
  `EnforcementPlan` entry states what a launch intends to enforce (and
  why anything was skipped or cannot be expressed); an
  `EnforcementObservation` states what applying it observably did. A
  control with no observation channel reports `Unknown` — never a guessed
  success. `plan.grants` entries are process-wide permissions; `origin`
  records which policy element contributed them, which is provenance, not
  per-tool kernel isolation.
- Diagnostics name only established facts. `WardenError::SandboxSetup`
  carries the provably failing `SandboxStage`; undetermined spawn failures
  stay `ProcessSpawn` and are never rendered as sandbox-apply failures. A
  child-side `EPERM`/`EACCES` or stderr text is not re-classified as a Warden
  denial. Denied requests keep the client's raw request id in the audit
  event, and tools/list verification aborts are `VerificationFailed`, not
  per-request policy violations. stdout carries JSON-RPC frames only.
- `plan`'s Windows/WSL probes (`container::windows_probe`) keep three
  evidence tiers distinct: PATH/registry *presence*, reported *version
  facts*, and the *runtime contract* a launch would prove. None may be
  promoted into another — a resolved `wslc.exe` is not a version, a
  version string is not a usable session, and a WSL product version is
  never a distro's WSL-1/2 mode. Probes are bounded and read-only: no
  `wsl --update`, no feature enablement, no VM/distro/session start, no
  image pull, no elevation. `resolve_engine` serves WSLC only on an
  explicit `--engine wslc` (auto-detect never selects it); the launch
  records `substrate=container`/`unit=container` — the shared session
  VM is substrate plumbing and is never reported as `unit=vm`.
- Inspector findings are only meaningful under an `Analyzed` state. An empty
  `syscalls` list with a `Partial`/`Unsupported`/`NotApplicable`/`Failed`
  state means "not analyzed" and must never be rendered as a clean zero or
  used to lower risk or broaden a policy. Backend-specific decoder types
  (iced-x86, yaxpeax-arm) stay inside `inspector::decoder`.
- Mach-O containers are analyzed per slice: only the selected `arm64` slice
  is decoded and every other slice keeps its own `Unsupported` state, so a
  fat binary never looks fully validated from one slice. Darwin syscall
  numbers (`x16`, `svc #0x80`) resolve against XNU BSD/Mach-trap tables in
  separate namespaces and must never reach a Linux seccomp allowlist.

## Adding an MCP protocol revision

Supported revisions are a closed ledger: an advertised revision this
build does not implement is refused (`unsupported-version`), never
inferred as compatible. Adopting a new revision is therefore a
deliberate decision — per the D-4 rule, "a version is added as an
addition to the closed method ledger, judged separately", not drift
cleanup. The update points, in order:

1. `src/protocol/mod.rs` — add the `MCP_VERSION_*` constant; extend
   `SUPPORTED_PROTOCOL_VERSIONS`; add the `SupportedProtocolVersion`
   variant (`as_str`/`parse`); extend `SUPPORTED_INITIALIZE_VERSIONS`
   only when the revision negotiates through `initialize` (the
   `2026-07-28` revision declares itself per request through `_meta`
   and stays out of it — `server/discover` is an optional discovery
   call, not a required preamble: a client may send `tools/list`
   declaring the revision without discovering first); extend
   `ProbeClassification`, `VersionProbeOutcome`, `ProtocolStep`, the
   request builders, and `protocol::fields` extraction for any new
   frame shapes; update the module doc-comment.
2. `src/policy/mcp.rs` — add a `MethodSlot` version constant and
   `METHOD_LEDGER` entries covering every method the revision defines,
   in revision × direction × kind form — rules may only target ledger
   methods; anything else is a load error in the parser and
   `unknown-method` fail-closed on the wire — plus `decide()`'s
   default passage profile for the new revision (the `decide`
   submodule lives in `src/policy/mcp/decide.rs`).
3. Negotiation paths — the Legislator probe in
   `src/legislator/tools_list.rs` (`server/discover` on a disposable
   sibling process, `initialize` on a fresh child) and the Auditor's
   negotiated-version gate (`src/auditor/proxy_rpc/wire.rs` checks the
   `initialize` result against `SUPPORTED_INITIALIZE_VERSIONS`;
   `src/auditor/proxy_wire.rs` renders the `unsupported-version`
   refusal and `src/auditor/proxy_s2c.rs` stamps the
   `server_protocol_version=` / `supported=` audit detail). For a
   revision declared per request through `params._meta` rather than
   negotiated through `initialize`, the Auditor path is instead
   `WireState::request_version` (same file — selects the judging
   revision for each C2S request and denies a mid-session switch on an
   established wire) plus `meta_check` in `src/policy/mcp/decide.rs`,
   which validates the request's `_meta` for that revision.
4. `tests/protocol_versions.rs` plus a fixture server under
   `tests/fixtures/mcp_servers/` — positive fetch legs for the new
   revision and refusal legs for advertised-but-unimplemented
   revisions — and the Auditor wire legs in `tests/mcp_wire_e2e/`:
   `protocol_version.rs` covers the negotiated-version refusals, and a
   per-request `_meta` revision gets a round-trip leg alongside them
   (`v26.rs`'s `v26_request_with_meta_round_trips` is the existing leg
   for 2026-07-28).
5. Capability matrix — review `src/enforcement/capability.rs` and the
   committed `docs/capability-matrix.json`. The catalog carries no
   protocol-version rows today, but if the revision changes what a
   mechanism can express, regenerate with `mcp-writ capability-matrix`
   (`tests/capability_matrix.rs` diffs the committed file against the
   implementation).
6. User docs — README/README.ja "Supported MCP versions" lists and
   guide.md/guide.ja.md's version statements (the Legislator component
   row, the `generate-policy` discovery paragraph, the
   "MCP …(Auditor)" section heading, the `unsupported-version`
   troubleshooting row). The `protocol=` property's parser error names
   the supported list literally (`src/policy/kdl_parse/mcp_rules.rs`)
   — grep the tree for the current date strings so no stale list
   survives.

See [Development](development.md) for checks and workflow responsibilities.
