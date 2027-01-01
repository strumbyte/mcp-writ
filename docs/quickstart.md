# Quick Start Walkthrough

An end-to-end run of the README Quick Start against the pinned
`@modelcontextprotocol/server-filesystem` `1.0.0` server, including the
sandboxed check that the short version omits. Replace `/srv/mcp-data` with the
directory the server may reach, and run from a
[source checkout](https://github.com/strumbyte/mcp-writ) with Rust and Node.js
installed.

## 1. Install

```sh
cargo install --locked --path . --bin mcp-writ
npm install -g @modelcontextprotocol/server-filesystem@1.0.0
```

## 2. Write a host policy

The [reviewed example](../examples/policies/filesystem.kdl) pins the server's
tool surface (`tools-list-hash`) and per-tool rules but deliberately carries no
host paths. Extend it in `policy.kdl` at the checkout root and add this host's
`defaults` — the interpreter's read paths, the data root, and the syscall list
(the example already inherits the observed Node list via `runtime/node.kdl`):

```sh
# Resolve this host's node install and global package tree — `command -v
# node` may be a shim/symlink, so resolve it to the real binary.
node_dir="$(dirname "$(readlink -f "$(command -v node)")")"  # real node bin dir
node_prefix="$(dirname "$node_dir")"                          # install prefix
npm_root="$(npm root -g)"                                     # global package tree
# `readlink -f` is GNU; on macOS/BSD follow the link chain portably:
#   node_bin="$(command -v node)"
#   while [ -L "$node_bin" ]; do
#       link="$(readlink "$node_bin")"
#       case "$link" in
#           /*) node_bin="$link" ;;
#           *)  node_bin="$(dirname "$node_bin")/$link" ;;
#       esac
#   done
#   node_dir="$(dirname "$node_bin")"

cat > policy.kdl <<EOF
policy version=1
extends "examples/policies/filesystem.kdl"
defaults {
    filesystem {
        allow "$node_dir" mode="read"                    // resolved node bin dir
        allow "$node_prefix" mode="read"               // resolved node prefix
        allow "$npm_root" mode="read"                  // global npm package tree
        allow "/usr/lib" mode="read"                   // shared libraries
        allow "/usr/bin" mode="read"                   // env, exec'd via the shim's shebang
        allow "/lib" mode="read"
        allow "/lib64" mode="read"
        allow "/proc" mode="read"                      // V8/libuv read /proc/self/*; `self` is a per-process symlink Landlock cannot scope below — it also exposes other processes' procfs info, so grant it only for a dedicated OS user in a validation example
        allow "/dev/null" mode="write"                 // interpreters open it O_RDWR
        allow "/srv/mcp-data" mode="read"              // data root passed to the server
        secret-overlay #true
    }
    // Restrict the child's environment to the launch contract's base
    // set (PATH, temp dirs, Windows system vars) — already the default
    // without this node; declaring it makes the restriction explicit.
    // `inherit-parent #true` would hand the server your whole shell
    // environment — ambient credentials included — as a recorded
    // downgrade opt-in. List `allow "NAME"` entries only for variables
    // the server demonstrably needs.
    environment {
    }
}
server "filesystem" {
    tool "read_file" { filesystem { allow "/srv/mcp-data/**" } }
}
EOF
```

The example gives the path-taking tools an empty allow-list
(`allow none=#true`), so a path-taking tool without a matching override
stays fail-closed until you add `allow` entries for your own data root
(`list_allowed_directories` takes no path and already works). Use
`--server <name>` when the policy declares multiple servers.

### Approve the launch policy

A project-local `policy.kdl` is not trusted merely because it is owned by
the launching user: on Linux and macOS a sandboxed workload runs under
that same uid, and on Windows an AppContainer workload still carries that
user's SID, so a workload could have planted a replacement in a writable
project tree. After reviewing the exact policy, pin its effective digest
in the launcher environment. The digest covers `policy.kdl` and the
content it incorporates through `extends`/`include` and `@file` schemas:

```sh
# Resolve once into an operator-private file outside every workload write grant.
review_dir="${XDG_RUNTIME_DIR:-$HOME}/mcp-writ-review"
mkdir -p "$review_dir" && chmod 700 "$review_dir"
review_json="$review_dir/policy-review.json"
if ! mcp-writ policy resolve --policy policy.kdl --server filesystem --format json >"$review_json"; then
    echo "policy resolution failed; not approving it" >&2
else
    chmod 600 "$review_json" 2>/dev/null || true

    # Check the effective KDL, working directory, resolved targets and provenance.
    jq -r '.kdl, (.policy | {trusted_root, filesystem, approval_error}), .provenance' "$review_json" | less

    # Approve only when that file reports a successful resolution and a valid digest.
    if approval="$(jq -er '
        select(.status == "resolved")
        | .policy.hash
        | select(type == "string")
        | select(test("^sha256:[0-9a-f]{64}$"))
    ' "$review_json")"; then
        export MCP_WRIT_POLICY_APPROVAL_SHA256="$approval"
    else
        echo "no valid approval digest in the reviewed resolution" >&2
    fi
fi
```

Resolve and launch with the same `--server` and `MCP_WRIT_ENV` — and, only
when the policy carries a relative filesystem rule, from the same working
directory. Review a new snapshot and reapprove if the policy or a resolved
target changes — or, with relative rules, if the working directory changes.
Relative filesystem rules
and mutable links require a digest even with an operator-controlled store.
Store the digest only in launcher or client configuration outside every
workload-writable tree — the approval channel is itself policy authority.
The alternative deployment shape is an operator-controlled policy store
whose files and replacement-chain directories are root-controlled on Unix
or administrator-controlled on Windows — though a native Unix launch can
rely on the store alone only when the workload does not run as uid 0,
because a root workload shares the identity ownership relies on; approve
by digest or demote the workload instead. When using the store
alternative, run
`unset MCP_WRIT_POLICY_APPROVAL_SHA256` first so a stale digest cannot
take precedence. Container/VM export (`run-image`, `wrap-image`,
`containerize`) and `dns-gate` check `.policy.document_hash` or the
policy store on the host.
`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` preserves the old user-owned-source
behavior only as an audited compatibility downgrade.

## 3. Discover the tool surface

`generate-policy --live-discovery` launches the server inside the Warden
sandbox — restricted environment, deny-all egress, private TMPDIR,
command-tree filesystem grants, secret overlay — queries `tools/list`,
and writes a standalone draft policy carrying the discovered
`tools-list-hash` — it does not read `policy.kdl`. Three explicit
downgrades exist: `--unsafe-unsandboxed-discovery` runs the server with
the ambient environment (keep unreviewed servers inside a throwaway VM
or container there), `--unsafe-discovery-best-effort-lifetime` keeps
the sandbox but waives only the kernel descendant-lifetime boundary —
descendants may outlive the discovery run and their cleanup is only
best-effort — the narrower opt-out for macOS / Linux without writable
cgroup v2 — and `MCP_WRIT_SKIP_SANDBOX` drops the OS sandbox
and the Warden's descendant teardown while keeping the restricted
environment and private TMPDIR — surviving descendant processes are
not cleaned up, so do not rely on this downgrade to reap them:

```sh
mcp-writ generate-policy --live-discovery --output policy.draft.kdl -- "$(command -v mcp-server-filesystem)" /srv/mcp-data
```

Compare the draft's `tools-list-hash` and `tool` blocks against the pinned
values in `examples/policies/filesystem.kdl`; a difference means the server's
tool surface changed and the policy needs re-review. The authoritative check
is step 6, where `run` records `hash.verified` in the audit log.

`generate-policy` and `run` both resolve a bare `mcp-server-filesystem`
name through `PATH`, following the npm shim to its `dist/index.js` target —
that file is what the launch binds. Launching the shim directly leaves the
`#!/usr/bin/env node`-selected `node` unpinned, which `generate-policy`
marks with a `// REVIEW:` comment; invoking the JavaScript file with `node`
— `node <prefix>/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js`
— pins the interpreter. Either way, the shim's shebang needs `node` on
`PATH` at launch.

## 4. Preflight diagnostics

`plan` computes the enforcement plan and checks launch prerequisites
**without starting the server** — no spawn, no live discovery, no image
pull, no daemon or host configuration change:

```sh
mcp-writ plan --policy policy.kdl -- mcp-server-filesystem /srv/mcp-data
```

Exit `0`/`ready` means the plan computed and every checked prerequisite
passed (command resolves, policy binds, sandbox rulesets build); checks a
later `run` must satisfy — like the `--audit-log` flag that the default
`fail_closed` logging policy requires — come back `warn` with remediation
rather than blocking `ready`. Exit `1`/`blocked` names the missing prerequisite,
`2`/`invalid` means the invocation or policy is malformed, and
`1`/`error` means the diagnostics or `--report` write failed — each with
machine-readable `reason.code` and human remediation steps on stderr.
Add `--report ./plan.json` to save the JSON result; without it the JSON
goes to stdout (nothing else does — there is no MCP session).

## 5. Dry-run the guard

Dry-run disables the OS sandbox — including the network deny — and forwards
policy violations while logging them as `observed`. With the sandbox off,
the restricted child environment is not a credential boundary: it limits
inherited variables, but the server can still read any file the running
user can —
SSH keys, cloud credentials, browser sessions — and send them anywhere.
Run dry-run only inside an isolated environment that contains no
credentials (a throwaway VM, container, or dedicated account), with test
data:

```sh
mcp-writ run --dry-run --policy policy.kdl --audit-log ./audit.jsonl -- mcp-server-filesystem /srv/mcp-data
```

On Linux, when the policy carries `binary-hash`, `entrypoint-hash`, or
`lockfile-hash` — which generated drafts do — a dry-run on the host runs the
server in a private PID namespace, so that none of its processes outlives the
session, even when `mcp-writ` itself is killed. Files, network, and user ID
stay the host's, but privilege elevation such as `sudo` does not work inside
it. A host that does not allow unprivileged user namespaces refuses the launch
with `pinned workload: …`; use `plan` and a sandboxed `run` there.

Point a client (or a JSON-RPC script) at this command: `read_file` under the
allowed root succeeds and is logged `tool_call.allowed`; a path outside it —
e.g. a test file like `/tmp/hello-denied.txt` — is forwarded but logged
`tool_call.denied` with `action="observed"`.

## 6. Sandboxed check

`check-server` probes the server's protocol generation (`server/discover`),
then replays the matching handshake + `tools/list` through the guard with the
OS sandbox on; `--call` adds one `tools/call` to the run:

```sh
scripts/check-server.sh --policy policy.kdl -- mcp-server-filesystem /srv/mcp-data

# create a marker file under the data root, then exercise an allowed call
scripts/check-server.sh --policy policy.kdl \
  --call '{"name":"read_file","arguments":{"path":"/srv/mcp-data/marker.txt"}}' \
  -- mcp-server-filesystem /srv/mcp-data
```

To keep the session's enforcement evidence, add `--report` to `run`: it
writes the launch report — plan, per-control observations (`verified` /
`partially_applied` / `skipped` / `unknown` / `failed`), and the final
`result` — to a JSON file. The file is overwritten on each launch, the
destination is validated before the server starts, and the report JSON
never reaches stdout (stdout stays JSON-RPC only). Its `launch_id` matches
the `correlation_id` of that launch's audit events:

```sh
mcp-writ run --policy policy.kdl --audit-log ./audit.jsonl --report ./launch.json -- mcp-server-filesystem /srv/mcp-data
```

Expect every stage to pass and the audit log to show `hash.verified` with
details `tools-list-hash verified` — the `tools/list` pin check — plus
`tool_call.allowed` when `--call` is given. This policy carries no
launch-target hash (`binary-hash`/`entrypoint-hash`), so no launch-target
`hash.verified` entry appears. On a kernel exposing only Landlock
ABI V1 the sandboxed stage refuses to launch fail-closed unless the policy
sets `sandbox allow_degraded=#true` (see [Caveats](#caveats)). A denied call
comes back as a JSON-RPC error, which `check-server` counts as a stage
failure, so exercise denials in a dry-run or client session instead.

## 7. Windows

On Windows the npm shim is not a valid analysis input, and AppContainer breaks
Node's `fs.realpath` under this package's symlinked layout, so this
verification flow launches the server through `node` with the shipped
realpath stub preloaded. The stub is a test aid, not a deployment recipe:
replacing `fs.realpath` disables the server's own symlink-escape check, and
the policy below still grants OS-level reads beyond the data root (the node
prefix, the package tree, the checkout). Keep the stub to verification
environments. Whether a sandboxed deployment can run without the stub is
unverified: a package path without symlinks (e.g. a `dist/` tree copied to
a real directory) would let the server's own check inspect link targets
where `fs.realpath` resolves, but under AppContainer it returns EPERM for
every path — sandboxed startup without the stub has not been exercised
end-to-end, so it is not presented as a deployment shape yet.

The `policy.kdl` from step 2 grants Linux paths only — write a Windows
variant first. Forward slashes avoid KDL backslash escapes; `nodeDir`
resolves to the installed prefix (e.g. `C:/Program Files/nodejs`):

```powershell
$nodeDir = (Get-Command node).Source | Split-Path -Parent
$pkgDir = "$env:APPDATA\npm\node_modules" -replace '\\','/'
$workDir = $PWD.Path -replace '\\','/'
$policy = @"
policy version=1
extends "examples/policies/filesystem.kdl"
defaults {
    filesystem {
        allow "$($nodeDir -replace '\\','/')" mode="read"  // node install dir
        allow "$pkgDir" mode="read"                        // server package tree
        allow "$workDir" mode="read"                       // checkout root: child cwd + realpath stub — reads the whole checkout
        allow "C:/mcp/data" mode="read"                    // data root
        secret-overlay #true
    }
    // Same as step 2: restrict the child's environment to the base set
    // (PATH, temp dirs, Windows system vars — AppContainer supplies
    // LOCALAPPDATA itself) so ambient credentials are not forwarded.
    environment {
    }
}
server "filesystem" {
    tool "read_file" { filesystem { allow "C:/mcp/data/**" } }
}
"@
[IO.File]::WriteAllText("$PWD\policy.kdl", $policy)
```

The `$workDir` grant is deliberately broad: the spawned child's working
directory is the checkout (AppContainer refuses an ungranted cwd) and the
realpath stub lives under `tests/fixtures/real_servers/node`, so this
exposes the entire checkout to OS-level reads. To narrow it, copy
`win-realpath-stub.cjs` into a dedicated directory, run
`check-server.ps1` from that directory, and grant only it instead of
`$workDir`. Outside the checkout, invoke the script by its absolute
checkout path (`C:\path\to\mcp-writ\scripts\check-server.ps1`) and point
`--require` at the stub copy's absolute path. Keep `policy.kdl` in the
checkout and pass its absolute path via `-Policy` — `extends` resolves
relative to the policy file, so a policy moved into the dedicated
directory would also need the `examples/policies/` tree (including
`runtime/`) copied alongside it.

Then plan, discover, dry-run, and check with the Windows launch form
(`plan` reports the AppContainer grant intents the sandbox layer would
build, without spawning anything):

```powershell
mcp-writ plan --policy policy.kdl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
mcp-writ generate-policy --live-discovery --output policy.draft.kdl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
mcp-writ run --dry-run --policy policy.kdl --audit-log .\audit.jsonl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
scripts\check-server.ps1 -Policy policy.kdl node --preserve-symlinks-main --preserve-symlinks --require (Resolve-Path tests\fixtures\real_servers\node\win-realpath-stub.cjs).Path "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
```

## 8. VM isolation backends (opt-in)

Each adopted backend is selected explicitly and only supports the
prerequisites it was verified on — see the
[support matrix](guide.md#execution-methods-and-support-status) for the
bounds. The flow is the same everywhere: `plan` first (it launches
nothing), then the launch with `--report` to capture the result.

### Kata (Linux host)

Requires docker with a `kata` runtime registered plus `/dev/kvm` and
`/dev/vhost-vsock`. The workload image must already be wrapped
(`wrap-image`) and digest-pinned.

```sh
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation kata --policy policy.kdl
mcp-writ run-image --isolation kata --log-dir ./logs --report ./launch-report.json my-server-secured@sha256:<digest>
```

The report's `isolation` record must read `configured="kata"`,
`verified="kata"`, `unit="vm"`; a missing runtime or device makes `plan`
`blocked` instead of falling back to a normal container.

### Apple `container` (macOS 26+ Apple Silicon)

Requires `container system` running and a linux/arm64 image built by
`container build` — `wrap-image` is not the build step on this backend.

```sh
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation apple-container --policy policy.kdl
mcp-writ run-image --isolation apple-container --log-dir ./logs --report ./launch-report.json my-server-secured@sha256:<digest>
```

Same `isolation` record (`verified="apple-container"`, `unit="vm"`).
Non-Apple-Silicon hosts and non-Linux guests are refused, not emulated.

### Hyper-V (Windows x86-64)

Requires a docker engine in Windows-containers mode (`OSType=windows`)
with the Hyper-V stack, and a digest-pinned windows/amd64 image whose
recorded OS build does not exceed the host's. `wrap-image` produces the
Windows guest variant automatically from a Windows base image.

```powershell
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation hyperv --policy policy.kdl
mcp-writ run-image --isolation hyperv --log-dir .\logs --report .\launch-report.json my-server-secured@sha256:<digest>
```

The daemon's applied isolation is re-read before the workload is trusted,
so a silent process-isolation substitute is refused and torn down instead
of started.

### Windows Sandbox (Windows x86-64, interactive session)

`windows-sandbox` is a `run` method for a command payload — `run-image`
refuses it. Requires the ID-based Store `wsb` CLI, an interactive logon,
and no existing Sandbox.

```powershell
mcp-writ plan --isolation windows-sandbox --sandbox-payload .\payload --sandbox-state .\state --policy policy.kdl -- server.exe
mcp-writ run --isolation windows-sandbox --sandbox-payload .\payload --sandbox-state .\state --policy policy.kdl --report .\state\launch.json -- server.exe
```

Audit and reports stay under `--sandbox-state` (no `--audit-log`). Install
the matching `mcp-secure-runner.exe` and `mcp-writ-wsb-relay.exe` beside
the CLI, or point `--sandbox-runtime` at their directory.

## 9. Windows conditional mechanisms (opt-in)

These are adopted *conditionally*: verified on Windows 11 25H2
(26200.9457) x86-64 only — see the
[support matrix](guide.md#execution-methods-and-support-status) for what
that does and does not cover.

### WSL Containers engine (`--engine wslc`)

The default `container` isolation can run on WSL Containers instead of
Docker — a Linux container inside the per-user WSL session VM. Requires
WSL ≥ 2.9.3 with `wslc` resolvable (`C:\Program Files\WSL\wslc.exe` or
`MCP_WRIT_WSLC_EXE` — PATH is never trusted for the driver) and an
interactive logon; a linux/
amd64 digest-pinned image. Selection is explicit only — it is never
auto-detected and never substituted for docker/podman:

```powershell
mcp-writ wrap-image --engine wslc --policy policy.kdl my-mcp-server:latest
mcp-writ run-image --engine wslc --allow-mutable-tag --policy policy.kdl --log-dir .\logs --report .\launch-report.json my-mcp-server-secured:latest
```

The report records `engine="wslc"`, `substrate="container"`,
`unit="container"` — the session VM is plumbing, not a VM boundary.
WSL below the floor or a missing `wslc` refuses at `plan`/`run-image`
rather than falling back to another engine.

### PSEC (`--windows-mechanism psec`)

A native `run` mechanism that replaces the AppContainer layer with a
ProcessSecurityEnvironment v1.0 security environment (fs allow/deny +
IPv4 egress rules). It stays opt-in while the wire contract is
preview-documented:

```powershell
mcp-writ plan --windows-mechanism psec --policy policy.kdl -- C:\path\server.exe
mcp-writ run --windows-mechanism psec --policy policy.kdl --report .\launch.json -- C:\path\server.exe
```

Every launch first probes the host contract and refuses on any
unsupported build — no fallback to AppContainer. The expressible policy
surface is narrower (no named environment allow-lists, no globs, IPv4
destinations only, no inbound/HTTP) — an inexpressible policy refuses at
load rather than degrading. Details and constraints:
[Windows isolation evaluation](validation/windows-isolation.md).

## 10. Linux egress mechanism (`--linux-mechanism`)

On a native Linux `run`/`plan`, `--linux-mechanism` selects how the OS
enforces egress. `auto` (the default) prefers the **namespaced** route —
a userns+netns+mountns+pidns sandbox whose only egress is a TUN-fed
userspace proxy enforcing TCP/UDP destination IP+port plus an embedded
DNS gate — whenever the launch-time capability probe passes and the
policy is fully satisfiable. Otherwise `auto` picks `native`
(Landlock+seccomp) only when *it* satisfies the policy, and refuses the
launch when neither does. `namespaced` and `native` pin the route; an
unavailable or unsatisfiable request refuses and never silently
substitutes:

```bash
# Check what this host+policy would select
mcp-writ plan --linux-mechanism auto --policy policy.kdl -- node server.js

# Pin the namespaced route (refuses if the host cannot provide it)
mcp-writ run --linux-mechanism namespaced --policy policy.kdl \
    --audit-log ./audit.jsonl --report ./launch.json -- node server.js
```

The selection verdict — `requested`, `selected`, `reason`, failed probe
stages, and per-requirement violations — is in `plan.mechanism` of
`plan`/`--report` output. A policy that needs destination-scoped egress
(e.g. `allow host="1.1.1.1" port=443`) or UDP datagrams is a hard
requirement only the namespaced route satisfies; on `native` such a
policy refuses rather than narrowing silently. Known limits
(uninspectable IPv6 elements dropped, no fragments/non-TCP-UDP,
shared-IP ambiguity, DoH/DoT bypass) are in
the [guide](guide.md#411-namespaced-run--namespace--tun-tcpudp-proxy-poc).

> **Migration note:** before the mechanism selection landed, a Linux
> `run` was always the native Landlock+seccomp route — `auto` is the
> new default, so an unchanged policy may now launch namespaced (proxy
> enforcement of TCP/UDP destination+port and DNS) or refuse where it
> previously ran partially enforced. A UDP `allow` that was dead policy
> on native is the visible case: `auto` enforces it, `native` refuses
> it. `--linux-mechanism native` restores the old route. The mechanism
> is deliberately a launch flag, not policy — the policy says what must
> hold; the host decides how it can be delivered.

## Separating the tools

The policies above give one process all permissions of the server. To run the
tools that write in another process than those that only read, use
`policy version=4`: extend `examples/policies/v4/filesystem.kdl`, which shows
the policy to write at its top, or follow
[Moving a policy to version 4](policy-v4-migration.md).

## Caveats

- Landlock/seccomp is a Linux-only requirement — sandboxed launch on Linux
  needs a Landlock/seccomp-capable kernel. The Windows sandbox path is
  separate: §7's AppContainer launch form and `check-server.ps1` cover it.
  On kernels exposing only Landlock ABI V1 (e.g. WSL2 on kernel 5.15) the
  sandbox applies partially; `sandbox allow_degraded=#true` permits startup
  in that state, but it is not proof of full protection.
- Review the generated draft's tool permissions, paths, network access, and
  syscalls before use — static analysis does not prove a policy is complete or
  safe. See the [policy authoring guide](policy-authoring.md).
- For containers, keep the Linux `mcp-secure-runner` binary beside the CLI in
  its `runners/` directory. See the [container guide](guide.md#6-container-wrapping-deep-dive).
