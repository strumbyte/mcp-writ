# Windows isolation mechanisms — comparison & real-machine evidence (PR-30)

Real-machine verification for the PR-30 question: can **Win32 app
isolation**, **PSEC** (ProcessSecurityEnvironment), **IsolationSession**,
or **MXC** improve on the shipping AppContainer + LPAC + Job Object +
DACL path — measured against mcp-writ's actual policy surface.

Scope discipline: **this PR compares and verifies only.** Nothing here
connects a new mechanism to the product launch path — `mcp-writ run`'s
Windows engine decision is unchanged (PR-31's job, gated on this doc's
adoption conditions), no preview/Insider feature was enabled on the
validation host, and no candidate is presented as "supported" from
PR-30 evidence alone.

Status: **measured on the reference host — `winiso-tests-passed`** —
recorded 2026-10-06 · commit `a10b7bb` · Windows 11 Business
26200.9457 (25H2, retail — `insider:false`) x86-64, session 1,
non-elevated (integrity 8192), rustc 1.99.0. Evidence bundle:
`.local/winiso-validation/20261006-125656-48c07f26a0bb46a8a8185b9f3f601977/`
(probe leg JSONs under `evidence/`, e2e output under `evidence/e2e/`,
hashes in `result.json`); prior battery under `.local/winiso/`.
See [Verdicts](#verdicts-pr-30).

## The probe fixture

`tests/fixtures/windows_isolation/winiso_probe.rs` — a single std-only
Windows binary (`rustc --edition 2021 -O`, no crates, no import libs;
`raw-dylib` + runtime `LoadLibraryExW`/`GetProcAddress` only) with
bounded waits and one JSON line per mode:

| mode | what it does | evidence tier |
|---|---|---|
| `facts` | OS build/display version/edition/arch, token facts (session, elevation type, IL), presence + version of the candidate binaries/services/API sets | presence |
| `contracts` | PSEC: API-set impl flags, `processmodel.dll` export resolution, `QueryProcessSecurityEnvironmentSupport`, `IsProcessSecurityEnvironmentVersionSupported` 1.x/2.x, malformed-spec HRESULTs. IsolationSession: per-DLL exports + WinRT activation (`IsoSessionOps`, `Preview.IsoSessionOps`, `IsoStationOps`, plus a `NotARealClass` negative control). Win32 app isolation: service presence only. | contract answers |
| `attempts` | the attempt battery *in whatever context runs it*: fs read/write/enumerate on granted/denied/ungranted dirs, `WSAStartup` + raw Winsock connects to an allow-listed listener port vs denied ports/destinations, HKLM/HKCU writes, named mutex, (grand)child spawn, env-var visibility, token facts | measured attempts |
| `ac-run` | full shipping path — `CreateAppContainerProfile`, DACL grant/restore on RO+RW dirs, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (+LPAC on `--lpac`, internetClient SID on `--net`), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, Job `KILL_ON_JOB_CLOSE`, `DeleteAppContainerProfile`. `--image <exe> <argv>` spawns an external binary instead of the self-`attempts` child — the interpreter launch legs | enforcement + cleanup |
| `psec-run --ro D --rw D --deny D` | hand-built FlatBuffers `PSEC` spec (schema v1.0) → `CreateProcessSecurityEnvironment` → child spawned with `PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT` → same battery → `CloseProcessSecurityEnvironment`; egress policy pinned to the wrapper's listener port. `--image` swaps the child as above | enforcement + cleanup |
| `psec-spec-test` | create/close ladder over spec variants (minimal v1.0/v1.1, no-identifier, each field alone, nested deny, `C:\` deny, allow-rule, full) | schema acceptance |
| `sleep <ms>`, `spec-file`, `attempts` flags | plumbing for the grandchild leg and spec inspection | — |

Context reaches the child on **argv** (`--ro/--rw/--deny/…`), not env —
that choice is itself evidence (see PSEC below).

## Baseline: AppContainer + LPAC + Job + DACL (shipping path)

`src/warden/windows_sandbox.rs` + `windows_profile.rs` +
`windows_proc.rs`: named profile → per-path DACL ACEs
(read/write/deny) → `SECURITY_CAPABILITIES` (LPAC adds
`PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY`; capabilities
SIDs on request) → `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` for stdio
pipes → Job `KILL_ON_JOB_CLOSE` → `DeleteAppContainerProfile` + ACL
restore on exit.

Measured on the reference host (`evidence/ac-run.json`, `-net`, `-lpac`
variants):

- `is_appcontainer=true`, IL 4096, per-run package SID; host IL 8192.
- fs: RO-read ok / RO-write `err:5` / RW-write ok / deny-dir read+write
  `err:5` / ungranted read `err:5` / enumerate ok.
- net: `WSAStartup` ok; closed-port connect `WSAECONNREFUSED(10061)` —
  the AC child *reaches* the loopback stack; a host-owned listening
  port times out (loopback isolation is orthogonal to capabilities —
  `ac-run --net` with `internetClient` still times out; the
  `CheckNetIsolation LoopbackExempt` path is the documented escape and
  was not touched — it mutates host state).
- LPAC: `WSAStartup` → **10107 (WSASYSCALLFAILURE — provider init is
  denied, so all sockets are dead, not just denied connects)** and
  `spawn_grandchild` → `err:5` (LPAC blocks child-process creation
  outright).
- tree: `spawn_grandchild` ok → `gc_killed=true` on job close.
- **unpackaged interpreter launch** (`ac-node.json`): `node.exe` v24
  spawned under the token straight from `C:\Program Files\nodejs`
  (no DACL grant on it — the AC default read set covers Program
  Files) and a marker reached stdout through the same inherited-pipe
  plumbing MCP stdio uses; a staged copy inside the RW grant works
  equally. The shipping path keeps supporting Node/Python-class
  servers — the precondition every candidate is compared against.
- cleanup: every grant `applied+restored`, `profile_deleted=true`,
  `cleanup_error=false`; the run's SIDs absent from
  `…\AppContainer\Mappings` afterwards.

## Win32 app isolation — verdict: 保留 (feature absent on this host)

Facts (`facts.json`, `contracts.json`): `api-win-app-isolation-l1-1-0`
**not implemented**, `appisolation.dll` absent, `appisolation` service
unregistered on the 25H2 retail host. The packaging/capability/consent
contract (MSIX manifest + `runFullTrust`-adjacent capabilities + consent
prompts) is documented Microsoft surface, but:

- it requires a **packaged** identity — unpackaged Node/Python MCP
  servers are outside the model;
- consent UX is aimed at interactive use — a non-interactive stdio
  launch path needs its own verification on a host that has the feature;
- capability names are not evidence of coverage of the current policy
  rows (per-path deny granularity, destination/port egress rules are
  not expressed by the documented capability set).

Nothing enforceable was measurable here → **hold**, with the unblock
condition "a shipping build with `api-win-app-isolation` implemented
plus a packaged-server and consent evaluation". Not "rejected": absence
of the feature on one build is not proof the mechanism can't work.

## PSEC — verdict: 条件付き (conditional)

The discovery that shaped this leg: the 25H2 **retail** host ships
`processmodel.dll` + the full export set + the
`api-win-appmodel-processmodel~securityenvironment` API set, and the
contract answers `v1.0 available` — the presence table MXC publishes
("no processmodel.dll before Insider") is not accurate for this build,
which is exactly why the probe measures rather than trusts.

Measured (`contracts.json`, `psec-spec.json`, `psec.json`):

- exports: all 12 resolved (`CreateProcessSecurityEnvironment`,
  `QueryProcessSecurityEnvironmentSupport`,
  `IsProcessSecurityEnvironmentVersionSupported`,
  `CloseProcessSecurityEnvironment`, the `LearningModeTrace` trio,
  `CancelProcessSecurityEnvironmentTerminateOnClose`,
  `SbeGetSecurityEnvironmentAppContainerSid`, the `Experimental_*`
  sandbox trio).
- `QueryProcessSecurityEnvironmentSupport` → `hr=0x0`,
  `flags=0x0000000000000003` (bit 0 = FileSystemDeny present; the v1.1
  `fs_enumerate`/`network ingress` bits are clear — consistent with the
  version answer).
- versions: `1.x` → `available=true` (minor 0); `2.x` → not available.
- spec ladder: `minimal-ident-v1.0` ok; `minimal-ident-v1.1` →
  **`0x80070032` (not supported)**; missing `PSEC` identifier →
  `0x8007000d`; every v1.0 field shape — fs ro/rw/deny alone, nested +
  `C:\` deny, deny-all egress, pinned allow rule, full spec — created
  and closed cleanly.
- `psec-run` (RO+RW+deny dirs + egress `default deny` + one pinned
  `127.0.0.1:<listener>` allow rule):
  - child gets an **AppContainer-derived token** (fresh package SID per
    run, IL 4096) — PSEC layers on app-container machinery;
  - fs: RO-read ok / RO-write `err:5` / RW-write ok / deny r+w `err:5` /
    ungranted `err:5` (default-deny) / enumerate ok;
  - egress: same-host other-port and different-destination both
    `WSAEACCES(10013)` — **the policy layer refuses, distinguishable
    from AC's `10061` answer**; the pinned allow connect passed the
    policy filter and then timed out on the loopback-isolation layer
    (same behavior AC shows — PSEC's egress allow does not confer the
    NetworkIsolation loopback exemption);
  - `WSAStartup` ok (PSEC is *not* LPAC — sockets exist; policy decides
    per-connect);
  - grandchild spawn from a granted-path exe → ok, `gc_killed=true` on
    the parent Job — **process-tree termination works with the
    mechanism, not around it**;
  - **env block is not inherited** (`env_seen` all false) — a PSEC
    child starts with a fresh environment. This is a real compatibility
    constraint: env-var-configured MCP servers (API keys, paths) break
    unless the runner passes config by argv/file. Recorded, not worked
    around;
  - **unpackaged interpreter launch** (`psec-node.json`): `node.exe`
    spawned through the security environment and printed its marker —
    with the install dir in `fs_read_only` *and* with no grant on it at
    all (the PSEC fs lists are deltas on the AppContainer-derived base,
    which already covers Program Files). So `node -e` survives PSEC;
    env-dependent configuration still does not (row above);
  - **launch-image file entries**: the executable's parent directory is
    not needed for traversal. Exact file entries for the image and each
    statically imported app-local DLL are sufficient (`dep-value=42` in
    the DLL probe); without the DLL entry the image starts but the
    dependency does not load. Verbatim `\\?\…` spellings behave the
    same, an exact image grant permits reading that file itself, and a
    sibling file outside the list stays `err:5`. The product regression
    leg is `winiso_live_psec_launch_image_sibling_stays_ungranted`;
  - **export forwarders**: a `server.exe -> facade.dll!Foo -> backend.Foo`
    chain starts when only `server.exe` and `facade.dll` are granted, but
    forward resolution fails; adding the exact `backend.dll` entry makes
    the same enforced launch print `forwarded=42`. The product path now
    discovers that transitive backend itself — the empty-filesystem-policy
    launch exited 0 with exact verified entries for the image, facade,
    and backend;
  - **loader resolution order**: with same-directory decoy copies of
    `kernel32.dll`, `ntdll.dll`, `kernelbase.dll`, and an
    `api-ms-win-core-*` contract DLL beside the workload, the enforced
    product launch exited 0 and the report carried grants for only the
    image, facade, and backend — the decoys were never granted, because
    KnownDLL/API-set resolution happens before the application directory
    (evidence in `.local/psec-loader-order-probe/`). Automatic runtime
    entries are re-pinned against their scan-time file identity before
    the environment is created, so a replaced dependency fails the launch
    at policy-check rather than receiving the grant;
  - stdio pipes work (the child's JSON arrived over the inherited
    pipe);
  - cleanup: `env_closed=true`, and the run's SIDs leave **no**
    `AppContainer\Mappings` residue — the environment is its own
    lifetime, no named-profile lifecycle to leak.

Remaining gaps (why Conditional, not Adoptable):

- the wire contract is public only through the **MXC preview SDK's
  `ProcessSecurityEnvironment.fbs`** — no documented Microsoft header/
  IDL guarantees stability; `0x80070032` on v1.1 shows the contract
  *does* move;
- one host build verified (26200.9457); 24H2, earlier 25H2, Server,
  ARM64, Insider deltas unverified;
- `network ingress`, `fs_enumerate`, `capabilities` string,
  `ui_restrictions`, `disallow_win32k` are v1.1-or-unprobed surface;
- registry/named-object/atomic-rename semantics under PSEC inherit the
  AC layer's behavior — measured only for the legs above;
- the audit surface (LearningModeTrace) is export-present but unexercised.

Adoption conditions for PR-31: multi-build runtime probe pass (the
fixture's `contracts`+`psec-run` legs are the acceptance shape), a
supported-contract statement from Microsoft for v1.0, an env-passing
design (argv/config file), and fallback policy that refuses when a
required policy row can't be expressed.

## IsolationSession — verdict: 保留 (Insider/preview, lifecycle unverified)

Measured (`contracts.json`, `facts.json`): `IsoSession{App,Cli,Client,
Server,ProxyStub}` binaries present; `IsoEnvBroker` + `IsolationSession`
services registered (manual, stopped — the probe never starts them);
all three WinRT factories **activate** on retail — `IsoSessionOps`
(18 IIDs), `Preview.IsoSessionOps` (3), `IsoStationOps` (1) — with the
`NotARealClass` control failing `0x80040154`, so activation is real.

But activation ≠ contract: the session-lifecycle surface (create under
another user, folder sharing, non-TTY stdio, termination, registration/
unregistration, cleanup) lives behind a **private WinMD** in MXC's
Insider builds; none of it was measurable without reverse-engineering a
preview API on a retail host — out of scope, and the lab leg is gated
(`-Lab`) rather than half-run. **Hold** until a dedicated Insider
environment exercises the full lifecycle; "user-session separation" is
never relabeled VM separation.

## MXC — verdict: 保留 / 条件付き, split in two

- **MXC-SDK route**: the SDK is explicitly early-preview, its profile
  vocabulary (`--profile` configs) is a convenience layer, **not** a
  security boundary to adopt, and `bfscfg.exe`/`bfssvc` (the BFS path
  MXC disables in favor of SBE/PSEC) are registered-but-absent on this
  host (`bfscfg.exe` present in System32, `bfssvc` unregistered — never
  started). Depending on the SDK moves Microsoft's preview support
  window into our dependency graph → **hold**.
- **OS-direct route** (what the fixture already proves is possible):
  `LoadLibrary` + PSEC + security-environment attribute needs no MXC
  runtime at all — it inherits the PSEC verdict above (**conditional**),
  with the same unversioned-contract caveat. The MXC source remains the
  best public documentation of the schema — reference material, not a
  dependency.

## Comparison table (vs the AppContainer baseline)

`measured` = asserted on the reference host; `contract` = documented
surface only; `—` = not applicable / not evidenced.

| row | AppContainer+Job+DACL (baseline) | Win32 app isolation | PSEC | IsolationSession | MXC (SDK) |
|---|---|---|---|---|---|
| file read / write / deny per path | **measured** (DACL) | contract (capability-broad) | **measured** (ro/rw/deny lists, default-deny) | unverified | inherits PSEC |
| file enumerate | measured (RO) | contract | deny-by-default measured; explicit list is v1.1 (`0x80070032`) | unverified | inherits |
| network direction/port/destination | no egress control measured; loopback isolated; `internetClient` capability gates WNF-class traffic | contract (capabilities, no port/dest rules) | **measured**: egress deny = 10013, dest+port allow-rule evaluated; ingress = v1.1 | unverified | inherits |
| process tree stop | measured (Job kill-on-close, grandchild dead) | packaged-model only | measured (Job composes) | session terminate unverified | inherits |
| stdio pipes | measured | non-interactive path unverified | measured (inherited pipe) | non-TTY unverified | inherits |
| registry | HKLM/HKCU write denied (measured) | virtualized (contract) | denied — same AC layer (measured) | unverified | inherits |
| named objects | `Local\` mutex ok (measured) | contract | ok (measured) | unverified | inherits |
| child spawn inside boundary | measured | n/a (LPAC-like limits possible) | measured ok from granted path | unverified | inherits |
| unpackaged interpreter launch (Node) | **measured** (`node -e` marker over stdio pipe, direct + staged copy) | unpackaged servers are outside the model | **measured** (image grant optional — fs lists are deltas on the AC base; env config still absent) | unverified | inherits |
| env inheritance | **yes** (measured) | packaged env rules | **no** (measured — config must ride argv/files) | unverified | inherits |
| required privileges | none (non-elevated works) | packaging + consent | none measured | broker service (manual) untested | broker/services |
| packaging/distribution | none | MSIX package required | none | Insider/private WinMD | preview SDK |
| update/servicing | in-box, stable API | ships in-box (feature-gated) | unversioned — `0x80070032` proves it moves | Insider-channel | preview SDK |
| cleanup/rollback | profile delete + ACL restore measured | package unregister | env close, no residue (measured) | unverified | inherits |
| ownership (user/session/package/ACL) | per-user profile, caller-owned ACLs | package/user | per-env anonymous SID | per-user session, other-user create untested | profiles ≠ boundary |
| audit/observability | none native (audit is ours) | contract (audit events) | LearningModeTrace exports present, unexercised | unverified | SDK events |
| policy expressiveness | fs rw/ro/deny + caps + LPAC | capability names only | fs rw/ro/deny + egress dest/port (v1.0) | unknown | whatever PSEC does |

## Reproduction

```powershell
# Full validation run (writes .local\winiso-validation\<run>\result.json):
powershell -File scripts\validate-windows-isolation.ps1
# Insider lab legs (not implemented — lifecycle needs the private WinMD):
powershell -File scripts\validate-windows-isolation.ps1 -Lab
# Legs by hand:
rustc --edition 2021 -O -o winiso_probe.exe tests\fixtures\windows_isolation\winiso_probe.rs
.\winiso_probe.exe facts; .\winiso_probe.exe contracts; .\winiso_probe.exe psec-spec-test
# (set WINISO_*_DIR then) .\winiso_probe.exe ac-run / psec-run --ro D --rw D --deny D
# External-image legs (unpackaged interpreter under the same token):
.\winiso_probe.exe ac-run --image "C:\Program Files\nodejs\node.exe" -e "console.log('node-ac-ok')"
.\winiso_probe.exe psec-run --ro D --rw D --deny D --image "C:\Program Files\nodejs\node.exe" -e "console.log('node-psec-ok')"
```

The e2e (`cargo test --locked --test windows_isolation_e2e`) runs the
golden contract layer anywhere; the live legs run on Windows when rustc
is available and turn prerequisite skips into failures under
`MCP_WRIT_REQUIRE_WINISO_TESTS=1` (the validate script sets it). The
script also runs `workers_e2e`: a `policy version=4` server with several
processes, under AppContainer and PSEC. The GitHub Actions image
`windows-latest` has no `processmodel.dll`, so PSEC needs a real machine. On
2027-01-01 `workers_e2e` and `windows_isolation_e2e` ran directly, not through
the script, on Windows 11 Pro 26H2 (26300.10251, x86-64, non-elevated). All
PSEC cases passed after one fix: a worker that PSEC could not start is now
refused before the first worker starts, not at its first call. Later that day
the script itself ran on the same machine, with uncommitted changes: 29 of 29
tests passed. It now also sets `MCP_WRIT_REQUIRE_E2E_TESTS=1`, without which a
skipped worker test would have counted as passed.

The script also needs two IPv4 peers outside the computer, for
`an_allowed_connection_carries_data`. A container reaches none of the
computer's own addresses, allowed or not. By default it takes two that answer
of `github.com:22`, `ssh.github.com:443` and `altssh.gitlab.com:443`, which
send a line first. It reads one byte and sends nothing. Others can be named
with `MCP_WRIT_TEST_PEERS=<IPv4:port>,<IPv4:port>`: two different addresses,
each of which sends at least one byte before it receives any. With fewer than
two the result is `environment-unavailable`; `result.json` records the `peers`. On
2027-01-01 the script ran this way on the same machine: 34 of 34 tests passed,
and each process connected only to where its own tool may.

On the same machine an allowed IPv4 destination was tried with a peer outside
the machine for the first time. Every connection was refused (`10013`): the
spec had no `capabilities`, and the runs above had only used the loopback
address, where a connection that passes the rules times out anyway. With
`internetClient` the allowed address was reached over TCP, another one was
still refused, and UDP got no answer. Names could then be looked up without
limit. The capability is now passed when there is an allowed destination. The
separator of several capabilities is a comma; with `;` or a space none of
them took effect.

## Unverified axes (recorded, not claimed)

- OS: only 26200.9457 (25H2 retail) x86-64 Professional/Business-class
  measured. 24H2, LTSC, Server, ARM64, any Insider build: unverified.
- Privilege: non-elevated only. Session 0 / service context: unverified
  (script gates on interactive session).
- PSEC: `capabilities` string, `ui_restrictions`, `disallow_win32k`,
  ingress policy, `fs_enumerate`, and LearningModeTrace audit records
  remain unprobed. Exact-file launch-image behavior is now measured as
  above; delay-loaded/plugin DLL selection and data-resource behavior
  remain workload-dependent rather than platform-unknown.
- AC: external (non-loopback) egress policy — the `internetClient` leg of
  the probe was loopback-only. `workers_e2e` covers it for `mcp-writ run`
  since 2027-01-01 (26300.10251): all destinations or none.
- IsolationSession: everything past activation is unverified by design
  (lab-gated).
- The `detail` strings in leg JSON are OS-localized (JP host) —
  classification keys on `result` codes, never on `detail` text.
  Evidence files are UTF-8 *without* a BOM; on a JP-locale
  PowerShell 5.1 `Get-Content`/`Select-String` decode them as ANSI and
  show mojibake — read with `-Encoding utf8` (the fixture itself emits
  correct UTF-8 and `Write-WiJson` keeps the raw bytes).

## Cleanup & rollback contract

The fixture creates only: `mcp-writ-pr30-*` AppContainer profiles
(deleted in-leg; the validate script diffs the `Mappings` hive before/
after and fails on residue), DACL ACEs it records and restores, dirs
under the run's `work/` (removed in `finally`, path-guarded), PSEC envs
(closed in-leg), and the Job/child processes (kill-on-close verified).
The validate script additionally restores every `WINISO_*`/`TEMP` env
var it set and leaves only `evidence/` + `result.json`. Nothing was
installed, enabled, or registered on the host: `insider:false`,
`bfssvc`/`appisolation` unregistered before and after.

## Verdicts (PR-30)

| candidate | verdict | improvement over baseline | binding constraint |
|---|---|---|---|
| AppContainer+Job+DACL | **baseline** (unchanged shipping path) | — | — |
| Win32 app isolation | **hold** | none measurable | feature absent on retail 26200; packaging+consent model unverified for stdio servers |
| PSEC (OS-direct) | **conditional** | real egress dest/port policy; fs deny without DACL bookkeeping; self-cleaning env | v1.0-only wire contract is preview-documented; env not inherited; multi-build unverified |
| IsolationSession | **hold** | distinct-user session model | private WinMD / Insider lifecycle unexercised |
| MXC SDK | **hold** | schema documentation value | early preview; profiles are not a boundary; SDK support window |

PR-31 entry condition: a candidate reaching *adoptable* needs (a) a
supported public contract or a stability commitment, (b) the fixture's
contract+run legs green on the support floor builds, (c) the
env-inheritance gap designed around, (d) deny-fallback refusal wired.
On this evidence set, **no candidate is adoptable; PSEC is the
conditional front-runner**; PR-30 therefore ends as "evaluated — none
adopted", which is a complete result, not an implementation claim.

## PR-31 product integration — PSEC

PSEC was wired into the product launch path as an **opt-in** mechanism;
AppContainer remains the default and there is no automatic conversion
either way. Record items per the PR-guide template:

| item | record |
|---|---|
| scope | PR-31 implementation working tree (uncommitted). `--windows-mechanism {appcontainer\|psec}` on `run`/`plan`; `src/execution.rs` (`WindowsNativeMechanism`), `src/warden/psec_spec.rs` (policy → FlatBuffers v1.0 `PSEC` encoder + expressibility refusal), `src/warden/windows_psec.rs` (probe + `CreateProcessSecurityEnvironment` + spawn), `src/warden/windows_proc.rs` (`PROC_THREAD_ATTRIBUTE_SECURITY_ENVIRONMENT`, `lpEnvironment=NULL`), `src/warden/windows_sandbox.rs` (`capability-probe`/`policy-check`/`environment-create` stages), `src/policy/validator.rs` (mechanism-aware network validation), `src/commands/plan.rs` (`windows.mechanism` probe check), launch-report `target.native_windows_mechanism` |
| environment | Windows 11 Pro 25H2 (26200.9457) x86-64, interactive session, non-elevated; probe reports schema 1.x supported, minor 0, support flags `0x3` |
| ran | `cargo check` both targets (linux+windows), `cargo test` (1809 lib tests incl. 8 psec_spec unit legs), `cargo clippy`, live `run --windows-mechanism psec -- whoami.exe /all`, live refusal leg (env allow-list policy → explicit refuse, no fallback), `plan --windows-mechanism psec` (probe check pass), invalid value parse error, AppContainer default regression launch |
| result | live PSEC launch succeeded: child created suspended under the security environment, Job assigned, resumed; report recorded `native_windows_mechanism: "psec"`, fs grants `verified`, egress default-deny `verified`; refusal leg failed closed with the expressibility reason; AppContainer default unchanged |
| controls | PSEC spec carries fs ro/rw/deny lists + egress (default-deny + IPv4 allow rules); Job kill-on-close, stdio pipes, hash/identity verification, Auditor relay, and audit log are shared with the baseline. RPC-layer controls are unchanged (Auditor sits in front regardless of mechanism) |
| compatibility | opt-in only; no policy or report migration. `psec` + `--isolation windows-sandbox` and `psec` + `plan --image` refuse (VM/substrate boundary, not a native mechanism). Inexpressible policy surface refuses at load/policy-check: named env allow-lists, `tmpdir` overrides, fs globs/relative paths, non-IPv4 or port-qualified egress destinations, unrestricted egress, inbound/listen, HTTP transports |
| resources | PSEC env handle is owned by the spawn (closed once, after the child); the measured `STATUS_OBJECT_PATH_NOT_FOUND` cold-path is retried once after a re-probe. No new persistent host resources (unlike AppContainer there is no profile hive entry) |
| cleanup | suspended process terminated on any post-create failure; Job kill-on-close reaps the tree; `CloseProcessSecurityEnvironment` + `FreeLibrary` run under RAII; DACL restore path untouched (psec does not write DACLs) |
| next decision | **conditional** stands. Acceptance for general availability still needs recorded legs on additional builds/editions and the wire contract leaving preview documentation; until then `appcontainer` remains the default and `psec` stays opt-in with its own plan probe |

## PR-32 evidence integration

The comparison/evaluation job gained an owned workflow leg and product
legs, closing the "the suite exercises the fixture but not the product
path" gap:

| item | record |
|---|---|
| workflow | `windows-isolation` leg of [vm-tests.yml](../../.github/workflows/vm-tests.yml) — `[self-hosted, windows, winiso]`, manual dispatch only, evidence uploaded on failure; it is not a VM method and claims no VM boundary |
| product legs | `winiso_live_product_run` in `tests/windows_isolation_e2e.rs`: `mcp-writ run --windows-mechanism appcontainer` and `… psec` each spawn the compiled probe fixture as the workload; the launch report must record `target.native_windows_mechanism` equal to the request, `os.process` `verified`, and `result.status "exited"` — a silent AppContainer substitute under `psec` cannot satisfy that triple |
| refusal leg | under PSEC, a `defaults.environment` named allow-list policy refuses at policy load (`PSEC children receive a mechanism-managed environment`), exit 1 — inexpressible policy is refused through the product path, never downgraded |
| recorded run | 2026-10-07, `1bb8e06` + PR-32 tree, Windows 11 25H2 (26200.9457) x86-64 session 1 non-elevated, rustc 1.99.0: `MCP_WRIT_REQUIRE_WINISO_TESTS=1 cargo test --locked --test windows_isolation_e2e` — 13/13 executed, 0 ignored; product reports + audit logs in `.local/winiso-validation/20261007-141901-pr32/evidence/` (`product-*.json`, `product-*-audit.jsonl`) |
| environment-unavailable evidence | same date, `scripts/validate-windows-isolation.ps1` on the same host with C: under the 40 GiB gate → `environment-unavailable` + `environment_failure` + zero test counts in `result.json` (`.local/winiso-validation/20261007-052929-*/`), and the script exits non-zero — a resource shortage is never a pass |

The per-candidate verdicts above are unchanged: the new legs verify the
*adopted* mechanism's product contract; they do not promote any Hold
candidate.

## PR-12 hardening record — arch gate, defaulting decision, FQDN limit

| item | record |
|---|---|
| ARM64 | No ARM64 hardware is available to this effort, so support cannot be *verified* — and per the PR-12 contract an unverified arch is refused, not claimed. `capability_probe` now gates on `GetNativeSystemInfo`'s native processor architecture (the **machine** arch: an x86-64 binary under ARM64 emulation still sees ARM64 — the XP-era API was chosen over `IsWow64Process2` so the static import never raises the binary's OS floor to Windows 10 1709) and refuses anything but `PROCESSOR_ARCHITECTURE_AMD64` at the `capability-probe` stage — before `processmodel.dll` even loads. ARM64 and every other arch therefore read as **unsupported**, which is a recorded answer, not an absence of one. Revisit when an ARM64 leg can run the fixture's `contracts`/`psec-run` probes. |
| defaulting | Evaluated per the PR-12 axes — probe reliability, expressibility-refusal coverage, AppContainer delta — and **rejected**: `appcontainer` stays the default. The evidence does not clear a default bar: one host build measured (26200.9457), a preview-documented wire contract that already moved once (`0x80070032` on v1.1), a real compatibility break (env not inherited), and no loopback exemption (name-layer policies cannot be serviced even through a local relay). Revisit when additional builds/editions/arches pass the probe legs and the v1.0 contract carries a stability commitment. |
| FQDN limit | Stated in the user docs and in `plan` diagnostics: PSEC v1.0 has no name rules **and** no loopback exemption, so a loopback DNS gate or CONNECT proxy is unreachable from the child — the macOS `macos-proxy-run` shape cannot be transplanted. A workload whose policy names hostnames needs a network broker *in front of* the sandbox or a guest-network route (`--isolation windows-sandbox`, `--engine wslc`); the load-time refusal message names those routes. |
| WFP | Hold recorded (improvement-plan §): WFP needs admin privileges and a resident caller — it does not fit the CLI launch model. Kept as an auxiliary frame only; not implemented, and not a fallback the PSEC path can silently take. |
| expressibility | Refusal coverage is now provenance-complete: a `host:port` or `proto`-qualified allow rule is refused *as qualified* rather than folded to its host (a widened `10.0.0.1` would grant ports the policy never allowed). Validator (load-time) and spec-build (policy-check stage) share the same expressibility helpers, and unit legs pin port-qualified `host=`/`cidr=` entries, structured `proto`/`port` qualifiers, IPv6, non-`/32` CIDRs, wildcards, unrestricted egress, inbound, and HTTP transport as refusals. |
