# Agent Guide: Operating `mcp-writ` Safely

This guide defines the workflow and hard boundaries for AI coding agents (Claude Code, Cursor, Codex, and similar CLI/IDE agents) assisting users with authoring, diagnosing, and maintaining `mcp-writ` policies.

`mcp-writ` is designed to be operated through machine-readable JSON outputs (`inspect`, `policy resolve`, `plan`, `check`, `capability-matrix`), while keeping **security authority strictly with the user**. An agent's job is to draft, diagnose, and summarize — never to weaken enforcement to make an error disappear.

---

## 1. Hard Rules (Never Violate Without Explicit User Instruction)

An agent optimizing for "make the command succeed" will naturally reach for downgrade switches. The following actions are **prohibited** unless the user explicitly requests them in the current conversation and acknowledges the risk:

* **Never add enforcement downgrades:**
  * `--fail-on critical` or `--fail-on none` (or `MCP_WRIT_FAIL_ON=...`)
  * `MCP_WRIT_SKIP_SANDBOX=1`
  * `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1`
  * `MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS=1`
  * `--unsafe-unsandboxed-discovery` or `--unsafe-discovery-best-effort-lifetime`
  * `inherit-parent #true` in `defaults.environment`
  * `secret-overlay #false` in `defaults.filesystem`
  * `sandbox allow_degraded=#true`
  * `sandbox require_lifetime_boundary=#false`
  * Disabling `logging.fail_closed`
  * `--allow-external-schema`
  * `MCP_WRIT_REVIEW_MODE=off`
  * `ebpf-run --privileged-workload`
  * `--allow-mutable-tag` in production or shared deployment configs
* **Never resolve `// REVIEW` markers silently.** Do not delete `// REVIEW:` comments or remove `deny=#true` on Case C / `unbound` tools on your own authority. Collect them and present them to the user.
* **Never widen grants as a shortcut.** Do not replace a denied path with `/` or `/**`, do not add `allow host="*"` to bypass a network error, and do not add broad syscalls without explaining why the workload needs them.
* **Never use `run --dry-run` as a prerequisite check.** `--dry-run` spawns the real server **without** the OS sandbox (side effects and ambient file access are possible). Always use `mcp-writ plan` for launch-free diagnostics.
* **Never execute an unreviewed server without asking.** `generate-policy --live-discovery` / `--self-test` and `check ... -- <command>` on a policy with a `tools-list-hash` start the real server (inside the sandbox). Get the user's go-ahead first. An inherited `MCP_WRIT_SKIP_SANDBOX=1` removes that sandbox from live discovery and `check`: inspect the environment and unset the variable before running them, or get explicit approval for an unsandboxed run.
* **Never self-approve production provenance.** File-backed policies in a user-writable workspace are untrusted for native launches by design. Do not silently wire `MCP_WRIT_POLICY_APPROVAL_SHA256` into automated launch configs without user review of the resolved policy.

---

## 2. Responsibility Split

| Task | Agent | User |
| --- | --- | --- |
| Static inspection (`inspect`) and draft generation (`generate-policy`) | **Yes** | Reviews summary |
| Resolving composition, checking warnings and version diffs (`policy resolve`) | **Yes** | Reviews effective policy |
| Pre-launch diagnostics (`plan`) and drift inspection (`check`) | **Yes** | Reviews `blocked` / `drifted` items |
| Fixing structural KDL errors (syntax, additive path layout) | **Yes** | Reviews diff |
| Lifting `deny=#true`, setting `side_effect`, trimming runtime seeds, removing `// REVIEW` markers | **No** (propose only) | **Yes** |
| Executing the server (`--live-discovery`, `--self-test`, `check ... -- <command>`, `run`) | After go-ahead | **Approves** |
| Registering `mcp-writ run` in an MCP client | Drafts the entry | **Approves** the entry and its digest |
| Approving `MCP_WRIT_POLICY_APPROVAL_SHA256` or installing into a root/admin store | **No** (print hash/steps only) | **Yes** |
| Approving any security downgrade or opt-out | **No** | **Yes** |

---

## 3. Standard Agent Workflow

Always consume the JSON interfaces and check exit codes rather than scraping human-readable stderr text.

### Step 1: Discover host and mechanism capabilities

```sh
mcp-writ capability-matrix
```

Read this once when targeting an unfamiliar OS or isolation route so you do not author rules the target mechanism cannot express (for example, hostname allowlists on native Windows AppContainer or syscalls on macOS/Windows).

### Step 2: Inspect the target statically

```sh
mcp-writ inspect --format json -- <command> [args...]
```

* Check the per-layer states `analysis.symbols.status`, `analysis.strings.status`, and `analysis.syscalls.status` (`analyzed` / `partial` / `unsupported` / `not_applicable` / `failed`). **An empty syscall list is meaningful only when `analysis.syscalls.status` is `analyzed`.** Never treat `unsupported` or `partial` as "no syscalls".
* For Python / JS / TS servers, rely on `source_tools[]` (`bound`: `true` / `false`). Native analysis is intentionally skipped for interpreters.
* Inline eval (`python -c`, `node -e`) and delegating launchers (`npx`, `uvx`, `python -m`) cannot pin their payload. If the user wants pinned execution, propose rewriting the launch command to invoke the resolved interpreter and script path directly so `binary-hash` and `entrypoint-hash` can be paired.

### Step 3: Draft the policy

Start static-only by default (does not execute the server):

```sh
mcp-writ generate-policy --policy-version 3 --output draft.kdl -- <command> [args...]
```

Only add `--live-discovery` (which runs `tools/list` inside Warden) when the user asks to capture `tools-list-hash` and advertised tool schemas.

* If `--output` is refused because another principal can replace the directory, omit `--output` and capture stdout, or choose a directory only the operator can write. Do not set `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1`.
* Keep every `// REVIEW:` comment intact until the user decides.
* Each `// seeded from ...` grant carries a `// REVIEW: runtime-seed:` marker. List the grants the server does not appear to need and propose their removal; delete them only after the user agrees. Never invent data/workspace paths not requested by the user.
* Use `--policy-version 4` instead when the tools need different permissions and the server runs without a container. Each group of tools then runs in a process that can use only its own permissions. Follow the notes in the draft, and read the processes and their permissions in `worker_plan` of `check`. To rewrite an existing policy, follow [Moving a policy to version 4](policy-v4-migration.md).
* Otherwise use `policy version=3` for new drafts, unless extending an existing v1/v2 policy (in which case check composition differences with `policy resolve --version-diff`).

### Step 4: Inspect composition and warnings

```sh
mcp-writ policy resolve --policy policy.kdl --format json
```

Exit codes: `0` (`resolved`), `1` (`error`), `2` (`invalid`).

Inspect:

* `warnings[]` (`replaced`, `schema`, posture weakenings)
* `provenance[]` (which file contributed or replaced each field)
* `review_markers[]` (unresolved user tasks)
* The approval digest for the intended route — the two are not interchangeable, and the wrong one refuses the launch:
  * `policy.hash` for native launches (`run`)
  * `policy.document_hash` for `wrap-image`, `containerize`, `run-image`, VM / Windows Sandbox launches, and `dns-gate`
* `policy.approval_error` when only `policy.hash` is `null` (a filesystem rule could not be resolved). If both digests are `null`, the document does not round-trip cleanly. Fix either before handoff.

Resolve on the launch host with the same `--server` and `MCP_WRIT_ENV` as the launch and, when the policy has any relative filesystem rule, from the same working directory. A changed policy or a changed target of a granted path needs a new review and digest.

### Step 5: Run pre-launch diagnostics (`plan`)

Native workload:

```sh
mcp-writ plan --policy policy.kdl -- <command> [args...]
```

Container / VM workload (local inspect only — never pulls):

```sh
mcp-writ plan --image <ref> --policy policy.kdl [--engine <kind>] [--isolation <kind>]
```

Windows Sandbox takes a command payload, never `--image` (the state directory must be outside the payload directory):

```sh
mcp-writ plan --isolation windows-sandbox --sandbox-payload <dir> --sandbox-state <dir> --policy policy.kdl -- <command> [args...]
```

Exit codes: `0` (`ready`), `1` (`blocked` or `error`), `2` (`invalid`).

When `status` is `blocked` or `invalid`:

1. Read `reason.code`, `reason.detail`, failing entries in `checks[]`, and `remediation[]`.
2. Fix only legitimate configuration mismatches (missing server selection, wrong path spelling, missing `execve` in Linux `defaults.syscalls`, denied child path under an allowed parent).
3. If the block is an **OS sandbox limitation** (Section 4), do not weaken the policy — recommend switching to an isolation backend instead.
4. Note that `plan` reports `audit-log` as a `warn` (since `--audit-log` / `--log-dir` are runtime flags under `logging.fail_closed`); include the required flag in the launch command you hand to the user.
5. Read `warn` checks even when `status` is `ready`. `policy.placement` warns that a native launch will refuse the policy until it is approved.

### Step 6: Verify pins and collect review tasks (`check`)

```sh
mcp-writ check --policy policy.kdl
```

This form does not start the server. A `tools-list-hash` pin therefore reports `unverified`, which counts as `drifted`. To verify it, and to check that the hash targets still match the launch command, append the launch command **after the user agrees to execute the server**:

```sh
mcp-writ check --policy policy.kdl -- <command> [args...]
```

With a `tools-list-hash` pin this starts the real server inside the sandbox to fetch `tools/list`. On macOS, or Linux without writable cgroup v2, it is refused unless the user approves `--unsafe-discovery-best-effort-lifetime`.

Exit codes: `0` (`clean`), `1` (`drifted` or `error`), `2` (`invalid`).

Use `pins[]` (`verified` / `mismatch` / `unreadable` / `unverified`) and `review_markers[]` (`kind`, `file`, `line`, `why`, `how`) plus `remediation[]` to build the user handoff checklist. Never "fix" a pin `mismatch` by deleting the pin; regenerate into a separate file, diff the change, and surface it for user review.

Hand off the packet in Section 5 now. Continue only after the user has resolved the markers and approved the policy.

### Step 7: Register the approved policy in the MCP client

Draft the client entry for the user to approve. Replace the direct server command with `mcp-writ run`, keeping the original command after `--`:

```json
{
  "mcpServers": {
    "<name>": {
      "command": "mcp-writ",
      "args": ["run", "--policy", "<absolute policy path>", "--audit-log", "<absolute log path>", "--", "<command>", "<args...>"],
      "env": {
        "MCP_WRIT_REVIEW_MODE": "refuse",
        "MCP_WRIT_POLICY_APPROVAL_SHA256": "<digest approved by the user>"
      }
    }
  }
}
```

* Omit `MCP_WRIT_POLICY_APPROVAL_SHA256` when the policy is in a root/admin-controlled store. A stale digest refuses the launch even there.
* Add `--server <name>` when the policy declares several servers.
* The client configuration, policy, and audit log must be outside every path the server can write.
* A variable in `env` reaches the server only when `defaults.environment` allows its name. Never copy secret values into the policy or the review packet.
* VS Code uses a top-level `servers` key and `"type": "stdio"`. See [Client configuration](../README.md#client-configuration).

### Step 8: Exercise the server and diagnose denials

With the user's go-ahead, restart the client and use harmless test data. Confirm that `tools/list` shows only the allowed tools, that each intended operation succeeds, and that an operation outside the policy is denied. Do not use `--dry-run` for this unless the user accepts an unsandboxed run.

Read the JSONL audit log (`event_type`, `action`, `target_tool`, `details`) to find the layer that refused:

| Evidence | Meaning | Agent action |
| --- | --- | --- |
| `tool_call.denied` with `action: "denied"` | The Auditor refused the call under the policy. | Map `details` to one tool, path, or host rule. |
| Tool result with `isError` or `EACCES` / `EPERM`, and no `tool_call.denied` | The call passed the Auditor and failed in the server. The OS sandbox is one possible cause, not a proven one. | Compare the path or syscall with `defaults`, and read the server's stderr. |
| `Sandbox setup failed during '<stage>'` | The sandbox could not be applied. | Re-run `plan`; see Section 4. |
| `hash.mismatch`, or a `CC-...` manifest finding | The server or its tool definitions changed, or look unsafe. | Stop and report. Do not widen grants, remove the pin, or lower `--fail-on`. |

For each denial that blocks an operation the user wants, propose the single narrowest clause together with the log line that justifies it. A denial of an operation nobody asked for is the policy working: report it and leave it denied. Batch the proposals, because every policy edit changes the digest and needs Steps 4–6, a new approval, and a client restart.

After a server update, regenerate into a separate file and hand over the diff before changing any pin. Run `check` periodically or in CI to detect drift.

---

## 4. Handling Common Structural & Platform Constraints

When `plan` or `policy resolve` rejects a policy, prefer structural fixes or stronger isolation over weakening rules:

| Error / Block | Why it happens | Correct agent action |
| --- | --- | --- |
| Denied child path under an allowed parent (`defaults.filesystem`) | OS sandboxes (Landlock, SBPL, ACLs) are additive and cannot carve out sub-path denies. | Replace the broad parent `allow` with sibling directory `allow` entries that exclude the sensitive directory. |
| Per-tool `syscalls` or `environment` rejected | Both apply at process spawn only (`defaults`), never per RPC call. | Move rules to `defaults.syscalls` / `defaults.environment` (or split tools into separate guarded servers). |
| `mode="exec"` overlaps `mode="write"` | Writable + executable directories create a drop-and-run channel. | Separate code directories (`mode="exec"`) from writable data directories (`mode="write"`). |
| Linux `defaults.syscalls` missing `execve` | Native spawn invokes `execve` (`execveat` cannot carry it). | Include `"execve"` in `defaults.syscalls` (do not set `allow_degraded=#true`). |
| `workload_masked:/run` or `workload_masked:/tmp` on Linux `namespaced` | Namespaced init mounts private tmpfs over `/run` (and `/tmp` when redirecting `resolv.conf`). | Relocate the workload binary/script outside `/run` and `/tmp`, or ask the user whether `--linux-mechanism native` is acceptable. |
| macOS native blocked by remote `defaults.network` host or `require_lifetime_boundary` | `sandbox-exec` (SBPL) cannot express remote destinations or a kernel descendant-lifetime boundary. | Recommend container/VM execution (`wrap-image` + `run-image --isolation apple-container` or `--engine docker`; see the hostname note below). Native macOS launches, including `macos-proxy-run` (TCP-only, opt-in), are refused by default: they need `require_lifetime_boundary=#false`, a downgrade only the user can approve. With it, `run` limits TCP destinations for a `policy version=4` worker through a proxy; see [policy authoring](policy-authoring.md). |
| Windows `appcontainer` rejects `allow host=` + `deny host="*"` | AppContainer capabilities are all-or-none (no per-destination OS filter). | For bare IPv4 destinations, propose `--windows-mechanism psec` (x86-64, no ports, no env allowlist/globs). For hostnames, propose a Linux guest route (`--engine docker` or `--engine wslc`; see the note below). `--isolation hyperv` and `windows-sandbox` do **not** help: their Windows guests reject the same policy. |
| Container driver rejected (e.g., Homebrew `/opt/homebrew/bin/docker`) | Isolation drivers require administrator provenance by default. | Recommend installing the engine in an admin-controlled root. Pinning a binary via `MCP_WRIT_DOCKER_EXE` (or `PODMAN`/`BUILDAH`/`CONTAINER`) is **not** equivalent: it lowers that driver's trust class from Admin to Caller, so a caller-owned binary is accepted. Explain this downgrade and get the user's approval before recommending it. Do not set `MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS=1`. |
| Policy provenance rejected on native `run` | User-owned files can be rewritten by same-UID workloads across sessions. | Do not set `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1`. Instruct the user to install the reviewed policy in a root/admin-controlled store or pin `.policy.hash` in `MCP_WRIT_POLICY_APPROVAL_SHA256`. |
| Unpinned `npx` / `python -m` payload | Launcher argv does not bind a file path. | Propose launching `<interpreter> <resolved-script>` directly with paired `binary-hash` + `entrypoint-hash` (on Unix the script and all its parent directories must be root-controlled, and the workload must not run as root), or wrapping the server in a digest-pinned container image (`wrap-image` / `containerize`). |

**Hostname rules in a Linux guest:** the policy loads there, but the guest sandbox does not enforce hostnames. The Auditor checks them only in tool-call arguments, and under `deny host="*"` the OS layer still blocks the connection unless a port is allowed (for example `allow host="443"`, which opens that port to **any** host). Report this limit to the user; never describe the route as OS-level hostname filtering. On a Linux x86-64 host, `--linux-mechanism namespaced` does enforce destinations.

---

## 5. Required User Handoff Format

Before finishing any policy authoring or update task, present this structured summary to the user:

```markdown
### `mcp-writ` Policy Review Packet

- **Target:** `<command or image@sha256:...>`
- **Execution route:** `<native linux-namespaced | container (docker/apple-container/wslc) | ...>`
- **`plan` status:** `<ready | blocked | invalid | error>` (`reason.code` unless ready)
- **`check` status:** `<clean | drifted | invalid | error>` (`reason.code` unless clean; state whether the server was executed)

#### 1. Unresolved `// REVIEW` Markers (User Decision Required)
- `<file>:<line>` [`<kind>`] — `<why>` → Proposed option: `<how>`

#### 2. Effective Grants Summary
- **Allowed tools & `side_effect`:** `read_file (read_only)`, ... (Denied/hidden: ...)
- **Filesystem:** read `[...]`, write `[...]`, exec `[...]`
- **Network:** name layer `[...]`, IP/CIDR layer `[...]`, posture `deny host="*"`
- **Environment pass-through:** `[...]` (restricted base set otherwise)
- **Integrity pins:** `binary-hash`, `entrypoint-hash`, `tools-list-hash`, `docker-manifest-hash`

#### 3. Warnings & Structural Limitations
- `warnings[]` from `policy resolve` / `plan`
- `plan.limitations` and OS enforcement notes relevant to this target

#### 4. User Approval Steps
1. Review and resolve the `// REVIEW` items above, then re-run:
   `mcp-writ check --policy policy.kdl`
   For a native launch, once you approve executing the server (Step 6), also
   verify the launch binding and any `tools-list-hash` pin:
   `mcp-writ check --policy policy.kdl -- <command> [args...]`
2. Obtain the approval digest on the launch host, with the same `--server`,
   `MCP_WRIT_ENV`, and (for relative filesystem rules) working directory:
   `mcp-writ policy resolve --policy policy.kdl --format json`
   - Native `run`: `.policy.hash`
   - Container / VM / Windows Sandbox / `dns-gate`: `.policy.document_hash`
3. Deploy the policy into a root/administrator-controlled store, **or** set
   `MCP_WRIT_POLICY_APPROVAL_SHA256="<digest from step 2>"` in operator-controlled
   config outside workload-writable trees.
4. Enforce reviewed policies in CI / launch with `MCP_WRIT_REVIEW_MODE=refuse`
   and provide `--audit-log <path>` (or `--log-dir <dir>` for `run-image`).
```

---

## 6. References

Read the relevant section before writing KDL; do not guess syntax.

* [Writing a policy](policy-authoring.md) — recipes, [argument classification](policy-authoring.md#argument-classification), and [denial troubleshooting](policy-authoring.md#troubleshooting)
* [User guide](guide.md) — [commands](guide.md#4-subcommands), [policy reference](guide.md#5-policy-reference), [per-OS enforcement matrix](guide.md#per-os-enforcement-matrix), and [residual risks](guide.md#8-structural-limits-and-residual-risks)
* [policy.example.kdl](../policy.example.kdl) and [reviewed policies for common servers](../examples/policies/)
* [Quick start walkthrough](quickstart.md) — installation and a complete first run
