# Writing a policy

[日本語](policy-authoring.ja.md) / [Command and policy reference](guide.md#5-policy-reference)

This guide builds an MCP server policy the way deployments converge on one:
launch from a narrow default-deny base, exercise the server, read the denials
in the audit log, add only the clauses those denials confirm, and re-pin the
difference. `generate-policy` is one way to obtain a starting draft — its
output can leave tool definitions and required runtime permissions
incomplete, so saving it does not mean the policy is ready to use.

If you already have a draft, start with [editing permissions](#editing). You can also jump to [recipes](#recipes), [verification](#verification), or [troubleshooting](#troubleshooting).

## How the Auditor reads tool arguments

Before writing clauses it helps to know how the Auditor classifies
`params.arguments` at `tools/call` time — every string value is
classified, not just the well-known keys, and on a restricted tool an
unrecognized field is refused only when its value could name a
resource — a bare word that names nothing forwards as data.

<a id="argument-classification"></a>

### What is classified, and what is refused

- **Path targets**: a value that looks like a path (`/abs`, `../rel`,
  `file:///x`), or any value under a path field name — the well-known
  `path`, `paths`, `file`, `filename`, `filepath`, `directory`, `dir`,
  `dest`, `destination`, `source`, `output`, `target`, `root`, `cwd`,
  plus `*_path`/`*_paths` snake-case and `*Path`/`*Paths` camel-case
  keys. A `*Path` key whose stem spells `xpath` (`XPath`, `xPath`,
  `nodeXPath`, …) carries an XPath expression and is excluded by name;
  every other suffix-style key — including the `json` stem (`jsonPath`,
  `JSONPath`, `json_path`, …) — is decided by its value: a JSONPath
  expression with no `/` or `\` (`$`, `$.items[0]`, `$[0]`) is a query
  argument and exempt, while any other value is still checked.
- **Network targets**: `scheme://` URLs, IP literals, `host:port`,
  `[v6]:port`, and bare hosts under network field names (`url`, `host`,
  `uri`, `endpoint`, `origin`, and the aliases `addr`, `peer`, `server`,
  `socket`, `proxy`, …). A URL-shaped value counts as a network target
  even on a path-named key.
- **Reserved secrets**: a value spelling a reserved secret path
  (`.env`, `.ssh`, `.gnupg`, `.aws/credentials`) under any key stays
  classified as a secret path that no allow glob can open.
- **Known payload fields**: `content`, `text`, `data`, `note`,
  `prompt`, `value`, … carry data, not selectors.
- **Everything else is unclassified**: on a tool carrying a restricted
  contract — an fs `allow`/`deny`/`require` rule, a tool `network`
  block (including `allow none`), `side_effect="read_only"`, or a
  global outbound rule — an unclassified value that could still name a
  resource (separators, `~`/`$`/`%`/`@` sigils, or a dot) is refused.
  Identity- and credential-shaped keys (`id`, `user`, `username`,
  `token`, `secret`, `password`, `auth`) are not payload; their values
  classify like any unrecognized field.

That last refusal is what rejects a legitimate free-form string such as
`"Acme Corp."` or `"contact alice@example.com"` on a memory or
issue-tracking server.

<a id="declaring-opaque-argument-fields"></a>

### Declaring opaque argument fields

When a field is documented to carry prose — a display name, a note, a
free-form list — declare it opaque so the unrecognized-field refusal no
longer applies to its values:

```kdl
policy version=2
server "memory" {
    tool "create_entities" {
        arguments {
            opaque "name" "observations"
        }
        filesystem {
            allow none=#true
            require-path #false
        }
    }
}
```

- A bare name covers a top-level key of `params.arguments` — when its
  value is an object or array, the whole subtree below it is opaque, so
  `opaque "entities"` covers `entities[*].name` and every other member
  inside the elements. The JSON Pointer form
  `/params/arguments/entities/name` reaches a single member inside
  objects and array elements instead (`~0`/`~1` escapes decode; `*`
  wildcards are not accepted). A tool may declare up to 64 fields.
- `arguments` requires `policy version=2` and merges as a union through
  `extends`, `include`, and matching `when` blocks — declarations only
  ever add coverage.
- The declaration exempts **only** the unrecognized-field refusal.
  Secret-path spellings and resource-shaped values (`scheme://` URLs,
  IP literals, `host:port`, path-like values) are still classified and
  checked on a declared field, and `read_only` still refuses hosts and
  URLs. Declare a field opaque only when it never carries a path, host,
  or URL. `check` and `plan` list the declared fields per tool, and the
  audit `tool_call.allowed` record notes how many declared fields a
  call exercised — never the values.

### `arguments { opaque }` vs `deputy extract`

The two mechanisms answer different questions. `deputy role="use"`
`extract` *binds* resource arguments: every path the pointer pulls from
the request must already sit in `known_paths` — it narrows which
resource values a field may carry. `arguments { opaque }` asserts the
opposite — the field never carries a resource, so nothing is bound.
Use `deputy` for fields that carry paths the policy must check; use
`opaque` for fields that carry free-form text.

## 1. Identify the server and the operations to allow

Start with one policy file per server so that its permissions are easy to follow. Record the following information.

| Item | What to identify |
|---|---|
| Launch command | Executable, script, arguments, and working directory. Use the same command as normal operation |
| Actual tool names and arguments | Check the server documentation or `tools/list` in an MCP client; do not guess names such as `read_file` |
| Runtime files | Executable, Python/Node runtime, libraries, certificates, and configuration files |
| Tool input directories | For example, `/srv/mcp-data/public/`. Consider these separately from runtime files |
| Write destinations | Create a dedicated output directory only when writes are needed |
| Network destinations | Whether outbound access is needed, the URL/host arguments tools accept, and their actual destinations |

Prefer absolute paths for filesystem permissions. On Windows use verifiable local drive paths. Writing `C:/mcp/data/**` with forward slashes avoids backslash escaping in KDL.
On Windows, `/workspace` starts at the root of the working directory's drive and requires digest approval.
Permissions inside a container use paths inside that container. The file passed to `--policy` is a path on the side launching the guard.
Create directories that need OS grants, including output directories, before review.
A missing target never grants access to its parent.

**Policy-source provenance.** Treat the policy as launch authority,
not as just another project file. A native Unix workload runs under the
launcher's uid, and a Windows AppContainer workload still carries the
launching user's SID, so a policy that user owns could have been planted
by a prior workload inside a granted write tree. For a production native
launch, either keep the root document and every `extends`/`include`/`@file`
source in an operator-controlled store — root-controlled on Unix,
administrator-controlled on Windows, including the replacement chain — or
review the composed policy in a saved
`mcp-writ policy resolve --format json` snapshot and pin the `.policy.hash`
extracted from that same snapshot in `MCP_WRIT_POLICY_APPROVAL_SHA256`
(using the launch host, `--server` and `MCP_WRIT_ENV` — and, only when the
policy carries a relative filesystem rule, the launch working directory).

Relative filesystem rules and mutable links require this digest even with
an operator-controlled store or `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1`.
Check `.policy.trusted_root`, the working directory at review. A relative
grant such as `workspace-data/**` may follow links within that root.
Declare outside targets separately with absolute paths. Compare
`declared`, `resolved`, `identity` and `exists` in `.policy.filesystem[]`.
If path resolution fails, `.policy.hash` is `null`. Check
`.policy.approval_error` and resolve again after correcting the rule.

For policies with filesystem allows or denies, replace old native digests
after review. The digest includes the OS and each resolved fixed prefix and
its identity, even for absolute paths; the working directory's own identity
is included only when at least one relative filesystem rule exists, since a
relative spelling resolves against the cwd object at launch.
For a missing prefix, it covers the nearest existing ancestor and the remaining
components. Reapprove if a bound target changes — or, with relative rules,
if the working directory changes.

The root-controlled Unix store is not sufficient by itself when the native
workload runs as root: a uid-0 workload shares the same root identity, so
ownership cannot separate operator bytes from planted ones — approve by
digest or run the workload as a non-root user instead. On Linux and macOS
the store check is filesystem-aware: a policy leaf or replacement-chain
component on a FUSE-family filesystem is refused because the userspace server authors the
ownership, inode identity, and bytes being trusted. That negative check does
not prove every remote filesystem trustworthy — when storage provenance is
uncertain, approve the effective digest instead.
For `wrap-image`, `containerize`, `run-image`, VM exports and `dns-gate`,
use an operator-controlled store or pin `.policy.document_hash` on the
host. The guest receives no approval variable. Guest relative paths must
refer directly to locations inside the fixed `app_dir`, which must also
be the guest working directory.
Keep approval configuration outside every workload-writable tree, and
recompute the digest after every reviewed edit.
`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` preserves the legacy
user-owned-source decision only as an audited downgrade. Project-local
policies are convenient drafting artifacts; they are not production
provenance by themselves when any sandboxed workload can write their tree.

## 2. Start from a narrow default-deny policy

The starting file should grant little more than launching the server:
runtime read paths, the tools you intend to use, and deny-by-default
everywhere else. There are three ways to get there; work on the result as
`policy.kdl` whichever you choose, but how it gets there differs — only the
generated-draft path copies an existing file, while the reviewed example and
the minimal skeleton are saved as `policy.kdl` from the KDL shown in their
sections:

```sh
cp policy.draft.kdl policy.kdl    # only when starting from a generated draft
```

In PowerShell, use `Copy-Item -LiteralPath policy.draft.kdl -Destination policy.kdl` (draft path only).
Regenerate into a separate file later so that you do not overwrite the reviewed `policy.kdl`.

### Extending a reviewed example

`examples/policies/` carries reviewed policies for four pinned real MCP
servers — `filesystem.kdl`, `memory.kdl` (Node), `time.kdl`, and `git.kdl`
(Python) — each pinned to the observed tool surface with a
`tools-list-hash`. They contain no host paths on purpose. A deployment
policy extends one of them and adds the host's `defaults` (interpreter read
paths, data roots) plus its `server`-scoped tool rules:

```kdl
policy version=1
extends "examples/policies/filesystem.kdl"
defaults {
    filesystem {
        allow "/usr/lib/node" mode="read"          // resolved node prefix
        allow "/srv/mcp/node_modules" mode="read"  // server package tree
        allow "/srv/data" mode="read"
        secret-overlay #true
    }
}
server "filesystem" {
    tool "read_file" {
        filesystem { allow "/srv/data/**" }
    }
}
```

`extends` paths resolve relative to the file that contains them, and chains
work: each example extends `runtime/node.kdl` or `runtime/python.kdl`.
Saving this policy as `/opt/mcp-config/policy.kdl` therefore requires
`examples/policies/filesystem.kdl` — plus the `examples/policies/runtime/`
files it chains to — under `/opt/mcp-config/`. These runtime files carry
two things: the interpreter's observed syscall
allowlist (`defaults.syscalls` — a Linux seccomp list; it is not applied on
macOS/Windows, where enforcement comes from the sandbox-exec profile and
AppContainer grants instead) and comments listing the read paths a host
must add. Runtime policies are meant to be shared as-is; server policies
pin the tool surface; host policies supply the paths.

These servers and `fetch` also have an example for `policy version=4` in
`examples/policies/v4/`. There the tools that write run in another process
than those that only read, so a tool cannot use what only another one may.
Version 4 policies cannot extend older ones, which is why these files stand
apart. Each shows at its top the host policy to write:

```kdl
policy version=4
extends "examples/policies/v4/filesystem.kdl"
runtime {
    filesystem {
        allow "/usr/lib/node" mode="exec"          // resolved node prefix
        allow "/srv/mcp/node_modules" mode="exec"  // server package tree
    }
}
server "filesystem" {
    server-defaults { filesystem { allow "/srv/data/**" } }
    tool "read_text_file"
    tool "write_file" { filesystem { allow "/srv/data/**" mode="write" } }
}
```

Merging is field by field: `extends` lays the child's document over the
parent's effective policy, `include` lays the included file's whole
subtree over it (values its ancestors and matching `when` blocks set
included), and a matching `when` block applies last. When a merge
leaves a fail-secure setting weaker than the posture already
established — `confused_deputy_protection`, `trajectory`, a
non-default `logging level` or `fail_closed`, `sandbox allow_degraded`,
`sandbox require_lifetime_boundary` dropped back off,
`secret-overlay`, the `deny host="*"` outbound posture, an `inbound`
listener grant, a `system-certificate-check` grant, or the `environment` restriction — the loader prints a
`Warning:` line naming the file whose declarations weakened it, so an
included subtree cannot downgrade a posture silently.

`scripts/check-server.sh` / `scripts/check-server.ps1` sanity-check the
result without Cargo: they run a dry-run handshake and `tools/list`, the
same exchange sandboxed, and optionally one `tools/call`, exiting non-zero
if any stage fails. See [Development](development.md#real-mcp-server-verification).

### Writing a minimal skeleton

When no reviewed example matches the server, start from a skeleton that
declares the tools you identified in step 1 — before launch-time read
permissions are added:

```kdl
policy version=1
defaults {
    filesystem {
        secret-overlay #true
    }
}
server "my-server" {
    tool "read_file" side_effect="read_only"
}
```

This skeleton is a starting point for editing, not a runnable policy — its
`defaults.filesystem` carries only `secret-overlay` with no read grants, and
there is no `defaults.syscalls` at all. Before `run`, add read grants for the
interpreter and shared libraries to `defaults.filesystem` and a syscall list
to `defaults.syscalls` — for an interpreted server the shortest path is
`extends "examples/policies/runtime/node.kdl"` (or
`examples/policies/runtime/python.kdl`) from a repository-root `policy.kdl`,
which brings the syscall list plus comments naming the read paths a host
must add.

### Generating a draft

`generate-policy` is another starting point, not a finished policy. Begin
with static inspection, which does not execute the server. Replace the
command and paths below with your actual server.

```sh
mcp-writ generate-policy --output policy.draft.kdl -- python /opt/mcp-server/server.py
```

For a native ELF or Mach-O binary, use `-- /opt/mcp-server/my-mcp-server`; for JavaScript, use `-- node /opt/mcp-server/server.js`.
Native inspection handles ELF (x86-64 / AArch64 Linux) and Mach-O (arm64 Darwin) files, not Windows `.exe` (PE) files.
Source inspection also depends on supported registration and handler patterns. If dynamic registration or a command such as `python -m` prevents source identification, fill in tools from their actual definitions.
`--project <dir>` adds hints from dependencies and project files; it does not guarantee complete tool detection or permissions.

To execute the server and retrieve tool definitions and schemas, write a separate draft:

```sh
mcp-writ generate-policy --live-discovery --output policy.discovered.kdl -- python /opt/mcp-server/server.py
```

`--live-discovery` runs `tools/list` inside the Warden sandbox by default: the discovery spawn gets a restricted environment, deny-all egress, a private TMPDIR, read grants covering the resolved command tree and interpreter runtime, a secret overlay, and descendant-process tracking — a failure to build the sandbox fails the discovery (fail-closed) rather than falling back to an unsandboxed run. Those read grants include the parent directory of each path argument, not just the file. An absolute path to a directory that a server works on, such as the one given to a filesystem server, opens that directory alone; one that names the program itself or goes to a launcher such as `uv` still opens the parent. Neither rule opens a directory directly under `/`, such as `/srv` — the reserved-name carve removes known secret spellings, but sibling files beside the entrypoint stay readable inside the sandbox, and deny-all egress closes only the network: the server authors the `tools/list` it returns and can embed whatever it read in tool descriptions. Point `--live-discovery` at an unreviewed server only against isolated data — a scratch launch directory or a throwaway VM/container, not beside real credentials or documents. Two explicit downgrades exist: `--unsafe-unsandboxed-discovery` runs the server directly with the ambient parent environment — everything the parent can see reaches the server, so keep an unreviewed server inside a throwaway VM or container — and `MCP_WRIT_SKIP_SANDBOX` drops the OS sandbox and descendant-process lifetime management while keeping the restricted environment and private TMPDIR.
If discovery fails because credentials or other environment variables are absent, you can also write the policy manually. `run` restricts the child's environment by default — ambient parent variables reach the server only when `defaults.environment` declares `inherit-parent #true` or lists them under `allow`.

The draft declares `policy version=2` unless you pass `--policy-version 3`. A v3 draft composes under the additive-by-default rules (`policy version=3` — additive by default, replace is explicit, below), so the draft writes `replace=#true` beside the `allow none=#true` that closes its tools, which v3 requires and v2 does not accept. `check` then reports `migration: null` for the v3 draft (no simulation to run). For a v2 draft with a tool that takes no path, the preview is `simulation_failed`: under v3 rules the bare `allow none=#true` no longer clears the grants in `defaults`. This is information only and changes neither the status nor the exit code; to move to version 3, generate the draft again with `--policy-version 3`.

`--policy-version 4` writes a draft that runs tools with different permissions in separate processes (`policy version=4`, below). It differs from a v2 or v3 draft as follows.

- The paths that the server needs to start are in `runtime`, not in `defaults`. The interpreter, libraries and packages such as `node_modules` get `mode="exec"`; the folder of the server itself gets `mode="read"`.
- The `server` block has `workers "split"`. Give tools that share data in memory the same `worker="name"`. If loading the policy asks for `control`, name a tool there, as in `workers "split" control="read_file"`: its process then answers everything but tool calls. Take the one with the fewest permissions.
- The only permission that the draft gives to a tool is `process { allow }`, where the tool was seen to start programs. Files and destinations are not guessed: a `// REVIEW:` note above each tool that needs them shows what to write. The example has `argument="name"` for a tool whose caller passes the path, and `argument=#false` for one that uses files its caller does not name.
- For a command that starts the server as another process, such as `npx`, the draft has `runtime { process { allow } }`. That applies to every tool, so if you can, launch the server itself, as in `node server.js`, and remove that line.

Check a generated draft for the following before adopting it as the base:

- If `server` / `tool` entries are absent, add the actual tools you intend to use. Tools absent from the policy are denied.
- If `defaults.filesystem` has no allowed paths, add the runtime files. In a version 4 draft they belong in `runtime { filesystem }`; version 4 refuses `defaults.filesystem`.
- Give each tool marked `// REVIEW: tool-paths:` the data it may use, inside the tool: `filesystem { allow "/data/**" mode="read" }`. In a version 4 draft that is all, but write `argument=#false` on the `allow` for a file that the caller does not name, as the example in the draft does: without it, calls that name no path are denied. A version 2 or 3 draft closes every tool with `server-defaults { filesystem { allow none=#true } }`, so a path added only to `defaults.filesystem` does not reach a tool. On macOS and Windows add it in both places. A tool that you allow or add yourself, and that takes no path, needs `filesystem { require-path #false }`; the draft already writes this where the schema shows it.
- Review the reasons in `REVIEW` / `WARNING` comments. Unbound handlers or tools without sufficient evidence may have no `side_effect`.
- Review and retain `args_schema` and `tools-list-hash` obtained from live discovery. Do not invent a hash value.
- A `// REVIEW: schema-unsupported: inputSchema uses unsupported schema features` comment means the discovered schema was **not** copied — write a reviewed `args_schema` yourself before relying on argument validation for that tool.
- A `// NOTE: N/N tools in this draft carry no capability grounding` header means every discovered tool was emitted `deny=#true`. This is not a generation bug: the handlers reach code the analysis cannot follow, or tool names are not bound to handlers as string literals (a dispatcher). Each tool's `// REVIEW:` marker names its reason. Allow decisions are yours, per tool — lift `deny=#true` only on entries you have reviewed; integrity rests on the `tools-list-hash` pin — or, when the draft carries none, the note says so and calls for `--live-discovery` or another reviewed measure — and a server update calls for a fresh diff-review (see guide §4.3/§8.2). A `K/N` count means only *some* tools lack grounding.
- For an interpreted server (`-- node server.js`, `-- python server.py`, `python -m <module>` — any argv naming a modeled interpreter), the draft's `syscalls` block is pre-seeded with the interpreter's shared Linux baseline — the same allowlist as `examples/policies/runtime/node.kdl` / `python.kdl`, inlined so the draft needs no `extends`. The `// REVIEW` note under it still applies: workload-specific syscalls can be missing, and `unknown syscall` or EPERM in stderr or the audit log names what to add.
- The same launches seed `defaults.filesystem` with read grants derived from the resolved argv — the resolved interpreter's directory and install prefix, the `argv[0]`-spelled prefix (a venv `bin/python` names the tree holding `site-packages`, and `pyvenv.cfg`'s `home=` names the base prefix a copied `python.exe` hides), the package tree the payload's imports resolve from, and the host paths the shared runtime file lists. Each carries a `// seeded from …` provenance comment plus a `// REVIEW: runtime-seed:` marker — keep the grants the server reads under and delete the rest. The filesystem root, home directories, and directories that unrelated programs share (`/tmp`, `/etc`, `/opt`, `~/.local`, `~/Downloads`, …) are never granted; a script saved directly in one gets a grant for that file alone, so keep a server that has modules beside it in a directory of its own. Data/work directories are never inferred: grant them by hand.
- A commented-out `// environment { allow "…" }` line lists fixed per-runtime variable candidates. The draft enables none — the child's restricted environment is unchanged until you uncomment the names the server actually reads.
- The draft also pins the launch target inside `server "auto-generated"`: `binary-hash` covers the resolved `argv[0]` (the native binary, or the interpreter for `python server.py` / `node index.js`), and `entrypoint-hash` covers a script payload's first argument. These digests cover **this host's** files — the REVIEW comments beside them tell you to recompute the hashes on the deployment host (`generate-policy` there again, or hash the same targets) and to regenerate the draft whenever the server or its interpreter is updated. When the launch target cannot be bound — `python -m <module>`, `npx <pkg>`, or inline eval (`-c` / `-e` / `--eval` / `--command`; `-p` / `--print` on node, `-E` on perl — incl. attached and `=` spellings) — no hash is emitted for the payload; a `// REVIEW:` comment records the reason instead. Never fill in a guessed hash: when the policy declares launch-target hash entries, `run` fails closed when a `binary-hash` target does not canonicalize to the launched executable, when an `entrypoint-hash` target is neither the executable nor its first payload argument, when a digest mismatches, and when the only entries are `lockfile-hash` / `docker-manifest-hash` or the argv is inline eval. A policy with no hash entries performs no launch-target binding check. Both pins are re-verified — path correspondence and content — immediately before spawn. The executable then execs the pinned object itself (a `/proc/self/fd` descriptor on Linux, a staged copy elsewhere on Unix, the real path under the share-mode pin held for the session on Windows) rather than the pathname, so a swap after the last check cannot substitute unverified bytes; a payload-bound entrypoint script launches through its real path — the interpreter resolves its module and imports relative to it, which a snapshot spelling cannot carry — behind that same pre-spawn re-check (on Windows the share-mode pin stays held for the session, so the pinned files cannot be modified, renamed, or replaced while it runs; on the Linux namespaced route init re-hashes the pinned object and mounts a verified copy read-only over the script's path inside the mount namespace). On Unix that real-path open additionally requires proof that no admitted workload can replace the script: the leaf and every component of both its spelled and canonical replacement chains must be root-controlled, and the workload must not run as uid 0. User ownership is not sufficient there because admitted workloads normally share the launcher's uid; a launch that cannot prove root control fails closed, so keep Unix-pinned entrypoints in a root-controlled store on every Unix route (`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` is the explicit, audited opt-out for intentionally shared trees). The Linux namespaced route may mount a verified copy as defense in depth, but host-side renames can move the dentry a bind mount follows, so it does not relax the root-control proof. Code loaded at run time (imports, plugins, downloads) is outside the pinned scope — `run --report` records the per-pin check points and the residual scope under `code_identity`, and `server.connected` records the exec method (`exe_exec=fd|staged|path`, `entrypoint_exec=path` — `path` names a pinned real-path launch, Windows' share-mode-held exe).

Two gates keep that review honest once the draft is adopted. At load time, `MCP_WRIT_REVIEW_MODE=refuse` (alias `strict`) makes any policy that still carries `// REVIEW` markers — the root file and every `extends`/`include` ancestor — fail as a policy-validation error; the default `warn` prints each marker's file and line and continues, and `off` silences the reminder for an intentionally kept draft. After deployment, [`mcp-writ check --policy policy.kdl [-- <command>]`](guide.md#415-check--policy-drift-re-verification) re-verifies every declared pin (`binary`/`entrypoint`/`lockfile`/`docker-manifest`/`tools-list` hashes) against the current artifacts — and, when `-- <command>` names the launch argv, re-checks that the `binary-hash`/`entrypoint-hash` targets still bind the launch — and reports leftover markers in-band as drift, with CI-ready exit codes (0 clean / 1 drifted / 2 invalid).

**Launcher commands need a launch-shape change before a payload can be pinned.** `npx <pkg>`, `npm exec`, `uvx` / `uv run`, `python -m <module>`, `docker run …` and friends resolve their payload at run time — argv names a package or module token, never a bindable file — so only the resolved `argv[0]` launcher image can carry a `binary-hash`, and an `entrypoint-hash` aimed at the resolved package file fails the launch (an entrypoint target must be the executable or its first payload argument). To pin the payload, launch the resolved entrypoint directly — `node /abs/path/node_modules/<pkg>/<entry>.js` instead of `npx <pkg>` — and declare **both** pins: `binary-hash` on the resolved interpreter and `entrypoint-hash` on the script. The pairing is enforced: a payload-bound `entrypoint-hash` refuses to launch without a `binary-hash` on the interpreter and without a modeled option grammar for it, so a pinned script can never run under an unpinned interpreter. Keep `lockfile-hash` on the package manifest as the reviewed dependency record — it verifies the manifest but binds no process. What still stays unpinned is code loaded at run time (imports, Node `--require`/`--import` payloads, plugins, downloads) and the interpreter a `#!` line selects for a directly launched script — both are listed per launch under `code_identity.mutable`, and [the guide](guide.md#82-pinning-launcher-based-workloads-npx-python--m-) covers the boundary in detail.

`--self-test` is an optional diagnostic of a newly generated draft. It does not load an edited policy file for verification. Verify your edited policy in [step 3](#verification).

<a id="verification"></a>

## 3. Exercise the server and read the denials

Create test data: `hello.txt` inside the allowed directory and a harmless file outside that scope. Testing with real secret files is unnecessary.
The following starts the Linux read example. Create the audit log's parent directory somewhere writable by the user running the guard.

```sh
mcp-writ run --dry-run --policy /opt/mcp-config/policy.kdl --audit-log /opt/mcp-logs/dry-run.jsonl -- /opt/mcp-server/my-mcp-server
```

On Linux, when the policy carries `binary-hash`, `entrypoint-hash`, or
`lockfile-hash` — which generated drafts do — a dry-run on the host runs the
server in a private PID namespace, so that none of its processes outlives the
session, even when `mcp-writ` itself is killed. Files, network, and user ID
stay the host's, but privilege elevation such as `sudo` does not work inside
it. A host that does not allow unprivileged user namespaces refuses the launch
with `pinned workload: …`; use `plan` and a sandboxed `run` there.

For the Windows example, use PowerShell:

```powershell
mcp-writ run --dry-run --policy C:/mcp/config/policy.windows.kdl --audit-log C:/mcp/logs/dry-run.jsonl -- C:/mcp/server/my-mcp-server.exe
```

Starting these commands in a terminal alone does not exercise tool checks. Configure an MCP client to launch the guard over stdio, obtain `tools/list`, and call the tools through that client — see
[Client configuration](../README.md#client-configuration) for the
`command` / `args` / `env` shape each client expects (VS Code uses a
top-level `servers` key instead of `mcpServers`).
If the client cannot find `mcp-writ` on PATH, use its absolute executable path in `command`.
For policies containing multiple `server` blocks, add a selection such as `--server files`. This selects the name in KDL, not the client's display name.

### What to check in dry-run mode

Dry-run runs the server without OS sandboxing and forwards calls that the policy would normally deny, so execution may have side effects such as file changes or network communication. Use test data.
Manifest checks at the configured `--fail-on` threshold and hash mismatches can still stop the session.

Exercise these operations on a server implementing the relevant tools. A server's own error for an unimplemented tool does not count as a guard denial.

| Call | Expected result in a normal run |
|---|---|
| `read_file` with `/srv/mcp-data/public/hello.txt` | Success |
| `read_file` with `/srv/mcp-data/outside.txt` | Guard denial |
| `read_file` without a path | Guard denial |
| A denied `write_file` / `exec_shell` | Guard denial |
| Write recipe: `write_file` with the absolute path of `output/result.txt` | Success; writes under `public` are denied by the guard |
| API recipe: `fetch_url` with the allowed host / another host | Allowed host passes RPC checks; another host is denied by the guard |
| `tools/list` | Only policy-allowed tools are listed; denied and unlisted tools are hidden |

On Windows, substitute the corresponding `C:/mcp/data/...` file paths. Passing API RPC checks and completing an authenticated network request are separate results to verify.

`tools/list` itself is also filtered in a normal run — the client sees only policy-allowed tools. Dry-run forwards the full advertised set instead and records a `tools_list.filtered` event with `action: "observed"`. When you widen the allowlist later, the client must fetch `tools/list` again: a previously fetched list does not gain the newly allowed tools on its own.

### Reading the audit log

Inspect `event_type`, `action`, `target_tool`, and `details` in the audit log. This illustrative excerpt contains only the fields needed for diagnosis:

```json
{"event_type":"tool_call.denied","action":"observed","target_tool":"read_file","details":"path '...' not in tool fs allowed paths"}
```

`action="observed"` records a violation forwarded during dry-run. A returned tool result does not necessarily mean the policy allowed the call.
Use `details` to adjust the relevant tool, path, or host so that only intended operations pass.

<a id="troubleshooting"></a>

### Finding the setting behind a denial

| Symptom or message | What to check |
|---|---|
| `tool not found in policy` / `tool is not allowed` | Actual tool name, selected `server`, `deny=#true`, and whether the draft had any tools |
| `filesystem-restricted tool is missing a path target` | Argument names and structure. For path-free tools, use the dedicated `allow none=#true` + `require-path #false` configuration |
| `not in tool fs allowed paths` | Effective tool allowlist, absolute paths, and symlink targets. Adding global permissions alone may not change this result |
| `network-restricted tool is missing a url/host target` / `not in tool network allowed hosts` | Actual arguments and `tool.network`, including tools whose fixed destination is absent from arguments |
| `Error loading policy` / `side_effect` consistency error | KDL types, duplicate tools, inherited write grants, and explicit network settings. Booleans are `#true` / `#false` |
| `--audit-log <path> is required` / log cannot be opened | `logging.fail_closed` defaults to true. Check the log path, parent directory, and write permissions |
| Linux: `syscalls.allowed must include execve` | Explicit startup syscall allowance, separately from the `exec_shell` RPC tool |
| Only normal startup fails, or the server reports `EACCES` / `EPERM` | Executable, libraries, data, output paths, and syscalls. Dry-run success does not verify OS restrictions |
| Windows rejects a host allowlist | Separate OS network access and `tool.network`; see the [API recipe](#api-access) |
| macOS: `macOS SBPL cannot pin remote host` | Only loopback TCP ports are expressible in deny-all mode; move host checks to `tool.network` and open OS access, or use deny-all |
| `declares per-tool syscalls, which are not enforced` | Move the syscall rules to `defaults.syscalls`; they are process-wide and Linux-only |
| Manifest finding `CC-...` / tool definition hash mismatch | Changes in server descriptions, schemas, or versions. Broader filesystem grants do not fix these |

<a id="editing"></a>

## 4. Add only the confirmed clauses

Each denial read in the audit log maps to one setting. Add only the clauses
the exercised operations actually need — for example, this kind of draft does not yet establish allowed read locations or the OS permissions needed to start the server:

```kdl
policy version=1
defaults {
    filesystem {
        secret-overlay #true
    }
}
server "auto-generated" {
    tool "read_file" side_effect="read_only"
}
```

Edit each setting according to its role:

| Location | Purpose |
|---|---|
| `defaults.filesystem` | Files the server process actually opens: runtime and data paths, with read or read/write access |
| `defaults.syscalls` | Linux seccomp allowlist for the whole process; not applied on macOS/Windows |
| `defaults.network` | Shared network configuration; OS enforcement differs by platform — see the [per-OS enforcement matrix](guide.md#per-os-enforcement-matrix) |
| `tool` inside `server` | Allowed tools and the paths, hosts, and schemas accepted in their RPC arguments |

Windows and macOS grant OS file access from global settings only. Linux also adds allowed tools' file permissions to Landlock.
All of these are process-wide grants. The OS sandbox does not switch for each tool call. Declare shared runtime permissions explicitly, then narrow each tool's arguments to its intended scope.

### Inheritance and replacement

Tool settings are merged in the order `defaults → profile → server-defaults → tool`.
An explicit allowlist in a later `filesystem` or `network` layer replaces the earlier allowlist; it does not simply append to it.
Omitted allows inherit earlier settings, while explicit denials accumulate. A later `allow` cannot undo an existing `deny`.

For example, even if startup needs `/opt/mcp-server/**`, putting only `/srv/mcp-data/public/**` in `read_file`'s `filesystem` narrows that tool's RPC paths to the latter directory.
Use `allow none=#true` to clear inherited path grants. An empty `filesystem {}` does not clear the allowlist.

The same order applies when whole documents compose. `extends` merges a base file under the current file, `include` merges additional files, and matching `when` blocks apply last; in each step the later declaration wins per the rules below — with one deliberate exception: a matching `when` block *replaces* an allow list outright (it is an environment-specific decision, not another layer to accumulate), even where `extends`/`include` would union.

#### Merge rules per field

| Field | Rule on a later declaration |
|---|---|
| `defaults.filesystem` allow | **Union** across `extends`/`include` merges — a matching `when` block **replaces** the whole allow side |
| `defaults.filesystem` deny | Union; a deny covering an allow path prunes that allow |
| `defaults.filesystem` `secret-overlay` | Set (only when `filesystem` itself is declared) |
| `defaults.syscalls` allow | **Replace** — a later allow list discards the entire earlier list (`deny` is not valid inside `defaults.syscalls` under v1/v2) |
| `defaults.environment` | Replace — `restrict`, `inherit-parent`, and the allow list move together |
| `defaults.network` allow (`host=`/`cidr=`/rules) | **Replace** — any declared allow replaces the whole earlier allow side |
| `defaults.network` deny | Union; deny precedence prunes covering allows |
| `defaults.network` `nat64` | Replace when declared; an empty `nat64` node clears the inherited set, while omission leaves it unchanged |
| `defaults.network` posture (`deny-all-others`), `inbound`, `system-certificate-check` (from version 3) | Set only when that property is declared |
| `logging`, `sandbox`, `confused_deputy_protection`, `trajectory` | Set — the whole block is replaced when declared |
| `transport` | Set when declared |
| tool `deny` | Sticky — once a tool is denied it stays denied |
| tool `filesystem` allow | **Replace** when declared; `allow none=#true` clears the list |
| tool `filesystem` deny | Union; deny prunes covering allows |
| tool `filesystem` `require-path` | Set when declared |
| tool `syscalls` allow | **Replace** when non-empty; deny unions (per-tool `syscalls` is rejected at load in every version) |
| tool `network` allow | **Replace** when declared; deny unions |
| tool `side_effect` / `args_schema` / `input_responses` / `deputy` / `process` | Set when declared |

Two consequences surprise people most: `defaults.syscalls` allow and `defaults.network` allow are *replaced*, not appended — a child file that adds three syscalls silently drops everything the parent allowed, including the `execve`/`execveat` startup allowance. The loader warns whenever a later file replaces inherited entries ("Warning: child.kdl:4: replaced 3 'defaults.syscalls' entries declared by 'base.kdl'"); `MCP_WRIT_REPLACE_MODE=refuse` (alias `strict`) turns the warning into a load error and `off` silences it. Use [`mcp-writ policy resolve`](guide.md#416-policy--composed-policy-inspection) to print the effective policy plus the file and line that set each field before adopting a change.

#### `policy version=3` — additive by default, replace is explicit

Version 3 changes the *rules* of composition, not the grammar of the individual blocks. Every allow list above that reads **Replace** becomes **Union** under `policy version=3`; a later declaration that wants replacement writes `replace=#true` on its block:

```kdl
policy version=3

defaults {
    syscalls {
        allow "read" "execve"
        deny "io_uring_setup"          // v3: the only way to narrow a unioned allow list
    }
    network replace=#true {           // opt back into v2-style replacement
        allow host="api.example.com"
    }
}
```

| Field | v3 rule on a later declaration |
|---|---|
| any allow side — `defaults.syscalls`, `defaults.network`, tool `filesystem`/`network`/`syscalls`, profile and `server-defaults` layers, `extends`/`include`/`when` merges | **Union**; `replace=#true` on the block replaces the accumulated allow side (including with an empty list) |
| every deny side | Union in every version; deny-wins prunes covering allows |
| `defaults.syscalls` `deny` | **New in v3** — the only way to remove a syscall an ancestor allowed; entries accumulate and are pruned from the allow side wherever the two merge, and the seccomp filter never grants a denied name |
| `allow none=#true` | Under v3 it must pair with `replace=#true` on the same block — a bare `none` would union into the inherited grants instead of clearing them, so the load refuses it |
| `defaults.network` `nat64` | Unchanged — a declared set replaces the inherited set, an empty declaration clears it, and omission inherits it |
| `defaults.environment`, `defaults.network` posture/`inbound`/`system-certificate-check`, `secret-overlay`, `logging`, `sandbox`, `transport`, tool `side_effect`/`args_schema`/`input_responses`/`deputy`/`process`, tool `deny` | Unchanged — Set/sticky semantics as in the table above |

`replace=#false` or omitting the property keeps the additive behavior. The property is a v3 declaration: a v2 document that writes it is rejected, and a v3 document fed to a v1/v2-only binary is rejected by the version check — never silently read under v2 rules.

Under v3 a tool's layers compose additively in order: `defaults → profile(s) → server-defaults → tool`. Each layer's allow side adds to the accumulated set unless that layer's block carries `replace=#true`, which clears what came before it.

Migrating a v2 document: bump `policy version` to `3`, then run `mcp-writ policy resolve --policy <file> --version-diff` — it resolves the same documents under both rules versions and lists every effective field that moves, so the allowances v2's implicit replacement used to drop are visible before they change behavior. Add `replace=#true` where the diff shows a narrowing you meant to keep, and add `deny` entries where an inherited syscall must be removed.

#### `policy version=4` — per-worker permissions (early)

Up to version 3 all tools of a server run in one process, so the OS grants every tool the sum of all tools' permissions. A load now warns (`tool-union`) with the tool and path whenever such a grant reaches a tool that does not declare it (on Linux; the other systems do not pass tool paths to the OS), or when `defaults.filesystem` may write where a tool only reads. The warning changes no decision.

To rewrite an existing policy, follow [Moving a policy to version 4](policy-v4-migration.md).

Version 4 declares which tools may share a process (a *worker*). **This build starts a version 4 policy only when all of the following hold;** otherwise `run` and the container commands stop with an explanation, and `check` and `plan` still show the layout:

- one worker is enough (every tool has the same permissions, or `workers "shared"` accepts the sum), or the workers can be kept apart (below); and
- the mechanism can enforce each tool's `network` rules (see the table below).

`dns-gate` and the proof-of-concept launchers accept versions 1–3 only. `generate-policy --self-test` accepts a version 4 draft: its Auditor probes use the draft as it is, and its Warden probe runs the server as one process, without separating the tools. On Linux, `defaults.syscalls` must include `execve`, as before. The example below needs two workers. On Linux it starts once `defaults` has the syscalls of your server.

```kdl
policy version=4

runtime {
    filesystem { allow "/usr/**" mode="exec" }
    network { deny host="*" }
}

server "files" {
    workers "split"

    tool "read_file" side_effect="read_only" {
        filesystem { allow "/work/in/**" }
    }
    tool "copy_file" side_effect="write" {
        filesystem {
            allow "/work/in/**" argument="source"
            allow "/work/out/**" mode="write" argument="destination"
        }
    }
}
```

| Declaration | Meaning |
|---|---|
| `runtime { filesystem; network; process }` | What every worker needs to start, at the top level or in a `server`. It replaces `defaults.filesystem`/`defaults.network`, which version 4 refuses, and never permits a tool argument |
| `filesystem replace=#true` / `network replace=#true` in a server's `runtime` | The server's workers get only that block's allows: those of the top-level `runtime` and of earlier layers are dropped. Denies stay |
| `workers "split"` / `workers "shared"` | One worker per distinct set of permissions, or one worker for all tools. Required as soon as tools differ in file, network or child-process permissions. `control="tool"` chooses the worker for requests other than tool calls |
| `tool "x" worker="name"` | With `"split"`: tools with the same name share a worker |
| `argument="source"` on a tool's `allow`/`deny` | The rule applies to that argument only. An argument with its own `allow` uses no unnamed `allow` |
| `argument=#false` on a tool's `allow` | The process needs it, no argument may name it |
| tool `network { inbound allow=#true }`, `process { allow }` | Accepting connections and starting child processes, both refused unless declared |
| `network { system-certificate-check allow=#true }` on a tool or in `runtime` | On macOS, lets programs have the system check certificates although their destinations are limited. Programs in Go and `pip` need it. It opens a way around the limit (see below). On other systems it changes no check, but tools with and without it can still get different workers |

Without `process { allow }` in `runtime` or in a tool of the same worker, the server cannot start child processes. Threads work. Where they are allowed, child processes have the same limits as the server. Keep in mind:

- `npx`, `uvx`, `uv run`, `npm` and the like start the server as another process. Launch the server itself, as in `node server.js`, or declare `runtime { process { allow } }`. The `python.exe` of a venv on Windows starts the Python it was made from as another process. Launching that Python directly needs no permission, but it does not find packages installed only in the venv; declare the permission in that case. `run` and `plan` say so when the name shows it.
- On Linux the server can still replace itself with another program (`execve`). That adds no process and lifts no limit.
- The ban has been tested on Linux and with AppContainer on Windows. With PSEC it has been tested on one Windows 11 machine, and on macOS on one Mac (macOS 27.3.1, arm64).

With several workers, the client still sees one server. The control worker starts first and answers everything but tool calls. Each other worker starts with the first call of one of its tools, so that call takes longer. mcp-writ checks before the session that all of them can be started, and compares the tools of a new worker with the control worker's before it gets a call. Keep in mind:

- **Each worker is a process of its own.** What a server keeps in memory is not shared; files are. If tools depend on such a state, give them the same `worker` name or use `"shared"`.
- **When a worker ends unexpectedly, the whole session ends.** One that cannot be started only fails the calls of its tools.
- **On the native Linux route, the workers need Landlock ABI 6** (Linux 6.12), which keeps them from signalling each other. A `network` rule `unix "*"` is refused, because the workers could connect to each other. When mcp-writ runs as root, the workers lose the capabilities that reach into other processes, such as `CAP_SYS_PTRACE` and `CAP_SYS_ADMIN`; without `CAP_SETPCAP` the launch is refused. The namespaced route gives each worker a process namespace instead.
- **On Windows, each worker gets an AppContainer of its own.** The launch is refused if a path that only some workers may use is open to every AppContainer by its own permissions, as folders under `C:\Windows` and `C:\Program Files` are. Those let every AppContainer read and run files, so it is also refused if one worker has `exec` there and another only reads. With `MCP_WRIT_WINDOWS_LPAC=1`, entries for `ALL APPLICATION PACKAGES` do not count, because they do not reach such a container; those for `ALL RESTRICTED APPLICATION PACKAGES` do. A file that a worker moves from another folder, such as its temporary one, keeps the permissions of that folder, so other workers cannot read it. Copy such a file instead, or put the tools in one worker.
- **On macOS, each worker gets a sandbox profile of its own.** Every worker can read the folder the server's code lies in. A place inside it that only other workers may use is taken out. The launch is refused if such a place holds the code itself: allow the code in `runtime` with `mode="exec"`, or keep the data elsewhere. The same holds for `/bin/bash`, which starts a server that is given by name (`node`) or pinned by a hash. For a script in `dist` or the like, that folder is enough; add what else the server loads from the project, such as `node_modules` and `package.json`.
- **On macOS, the separation has been confirmed on one Mac (macOS 27.3.1, arm64).** No other version has been tried. A worker cannot read the arguments and environment of other processes, nor copy a whole folder at once with `clonefile`; single files can be cloned.
- **macOS does not keep programs in places allowed with `read` or `write` from being started.** It warns at launch. Without the permission for child processes, none can start as a new process.
- **With PSEC, the separation has been confirmed on one Windows 11 machine (build 26300).** No other build has been tried.
- **In a container, `mcp-secure-runner` keeps the workers apart,** on the same conditions as Linux native: Landlock ABI 6 (Linux 6.12) in the kernel of the container. All processes of the server share the PID namespace of the container, and what a worker leaves running ends with the session at the latest. `run-image`, `wrap-image` and `containerize` refuse a runner that cannot do this (it lacks the `workers-1` capability, or `destinations-1` where a tool may reach only some destinations). This has been tested with Docker on Linux, not with Windows containers, Kata, WSL containers, Apple `container` or Windows Sandbox.

**Only the worker of a tool with a `network` `allow` can connect.** Here `fetch` reaches port 443 of `api.example.com`, and `read_file` reaches nothing:

```kdl
server "files" {
    workers "split"
    tool "read_file" { filesystem { allow "/work/in/**" } }
    tool "fetch" { network { allow host="api.example.com" port=443 } }
}
```

How narrow the limit can be depends on the mechanism:

| Mechanism | Destinations a worker can be limited to | `inbound allow=#true` on a tool |
|---|---|---|
| Linux namespaced | host names, IP addresses, CIDR ranges and ports, TCP and UDP | refused |
| Linux native | TCP ports only (`allow host="*" port=443`), with no `deny` beside them | refused |
| Linux container, `run-image` | host names, IP addresses, CIDR ranges and ports, TCP and UDP (see below) | refused |
| macOS | host names, IP addresses, CIDR ranges and ports, TCP only (see below) | only with every destination allowed and no `deny` |
| Windows AppContainer | host names, IP addresses, CIDR ranges and ports, TCP only (see below) | only with every destination allowed and no `deny` |
| Windows PSEC | IPv4 addresses, on every TCP port | refused |

- If one worker cannot have its rules, none is started, and the message names the worker and what to write instead. `plan` gives the same reason, and `mechanisms` in its `worker_plan` gives one for each of the four mechanisms.
- Where a mechanism cannot limit the kind of destination you need, write `allow host="*"` on the one tool that needs the network. The destination is then not limited, but the other workers still cannot connect.
- Linux and PSEC refuse `inbound allow=#true`. Use `when environment="…"` to write it for other systems only.
- In a Linux container, `mcp-secure-runner` makes the calls. The kernel reports each `connect` and each UDP message of a worker with limited destinations to the runner, which judges the destination and makes the call itself. Programs need nothing for this. Where TCP ports of `host="*"` are the only limit, Landlock keeps them without the runner.
  - The container needs `--cap-add SYS_PTRACE`. `run-image` adds it with Docker and Podman when the policy needs it, and no worker keeps it. Add it yourself if you start the image in another way. Without it, the runner refuses to start the server and says so.
  - If a rule of a worker names a host, or the worker may reach every destination, what it sends to port 53 goes to a name server of its own in the runner, whichever server it asked. For other workers, port 53 is like any other. The name server passes on only names that the rules allow. A name then opens the addresses in the answer, for this worker and until the answer expires. Other names on the same address become reachable too. An IPv6 socket that takes no IPv4 (`IPV6_V6ONLY`) cannot look names up.
  - Encrypted lookups (DoT, DoH) are ordinary connections to the server that answers them: they work only if that server is allowed.
  - Refused at launch: a rule for a Unix socket, a rule for port 53 beside a rule with a host name, and io_uring system calls.
  - A UDP socket that is not connected receives from everyone who knows its port. Only what the worker sends is limited.
  - If neither the image nor the container runs as root, a program that hides its memory from others (`PR_SET_DUMPABLE`) cannot connect.
  - Tested with Docker on Linux (x86-64), as root and as another user, with Python on Debian and Alpine. Not tested: Podman, Kata, WSL containers, Apple `container`. In Windows containers, a tool with a `network` `allow` is refused.
- On macOS, mcp-writ runs a proxy of its own for each worker with limited destinations, unless it may reach nothing or only ports of this machine. The proxy judges the destination and connects in the worker's place, and `sandbox-exec` stops the worker from connecting by itself. This has limits:
  - Programs need not know about the proxy. Those that follow the proxy settings in the environment (`HTTPS_PROXY` and the like) use it by themselves. For all others, mcp-writ loads a small library into the program that takes its connections to the proxy.
  - Some programs load no library: those that come with macOS, those signed with the hardened runtime that do not allow it, and those built for arm64e. They can connect only if they follow the proxy settings, as `/usr/bin/curl` does; otherwise their connections fail. mcp-writ warns at launch if the server itself is such a program. Use one of Homebrew instead, for example. For `/usr/bin/python3`, mcp-writ starts the Python of the Command Line Tools that is behind it, if that one can load the library.
  - The library stays with what the server starts, also through the programs and shells of macOS, as when `npx` starts a server. For this, a server that may start child processes finds a folder of mcp-writ first on its `PATH`. It has a small script for each program on the `PATH`, which starts the program with the library, and `which node` shows that script. The library is lost only where a program of macOS starts another by its full path (`/usr/bin/xargs /opt/homebrew/bin/node …`), or finds it in a folder that was put before the others later, as by the `activate` of a Python environment. A shell passes the library on in both cases, unless it runs another shell, a shell script or a script that begins with `#!/usr/bin/env`.
  - A program that connects without waiting, as Node.js does, sees a refused destination as a connection that is cut off at once. Others get "operation not permitted".
  - It carries only TCP, for `https://` and plain `http://` alike. UDP does not work, and an `allow` with `proto="udp"` or `proto="any"` is refused at launch.
  - The proxy looks up host names. The worker itself cannot: a program that looks one up gets an address from `198.18.0.0/15` that stands for the name in that program only. This works for programs that use the usual function of the system, `getaddrinfo`. Bun uses another one, so its `net.connect` fails for a name, while its `fetch()` follows the proxy settings.
  - Programs that have macOS check certificates, such as those in Go, and `pip`, make no HTTPS connection, not even to an allowed host. Go reports `x509: OSStatus -26276`. Write `system-certificate-check allow=#true` in the `network` of the tool that needs it:

    ```kdl
    tool "fetch" {
        network {
            allow host="api.example.com" port=443
            system-certificate-check allow=#true
        }
    }
    ```

    This opens a way around the proxy, so give it only to a server you trust. To verify a certificate, macOS fetches what the URLs in it name, from any web server, and it does so for any program that asks. A malicious server could send data out that way, hidden in a URL. Node.js, Python's `ssl`, `/usr/bin/curl` and git do not need it.
  - This machine can be reached only at a port that the policy names, as in `allow host="localhost" port=8080`, and then without the proxy. The port is open on all loopback addresses, so a `deny` for one of them or for `localhost` beside it is refused at launch.
  - Node.js sends a `fetch` of `http://[::1]:8080` to the proxy, which refuses it. Write `localhost` or `127.0.0.1` in the URL.
  - A private address (such as `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`) can be reached only if the policy names it or its range, as in `allow cidr="192.168.1.0/24"`. An `allow` for a host name or `*` does not open it, not even if the name leads there. Link-local addresses are never reached.
  - A worker with `allow host="*"` and a `deny` uses the proxy too, with the same limits. It cannot reach the loopback addresses of this machine, not even at a port that the policy names, nor private addresses, not even named ones. To name some, limit the ports: `allow host="*" port=443` beside `allow cidr="192.168.1.0/24"`.
- With AppContainer on Windows, mcp-writ runs such a proxy too, for each worker that may connect, unless it may both reach every destination and accept connections. The AppContainer of the worker gets no network permission at all, so the worker can neither connect by itself nor reach the proxy of another worker. This needs no administrator rights. It has been tested on one Windows 11 machine (build 26300). It has limits:
  - Only programs that follow the proxy settings in the environment (`HTTPS_PROXY` and the like) can connect, such as `fetch` and `http` of Node.js (22.21, or 24.5 and later), `httpx` in Python, curl and Go. The connections of all others fail.
  - It carries only TCP, for `https://` and plain `http://` alike. UDP does not work, and an `allow` with `proto="udp"` or `proto="any"` is refused at launch. `allow host="*"` opens TCP only too, and mcp-writ warns about that when it loads the policy.
  - The proxy looks up host names. The worker itself cannot.
  - This machine can be reached only at a port that the policy names, as in `allow host="localhost" port=8080`, and through the proxy. Unlike on macOS, a `deny` for `127.0.0.1` or the like may stand beside it, and closes that address.
  - The standard HTTP client of Go uses no proxy for `localhost`, `127.0.0.1` and `[::1]`, so it cannot reach this machine even at a port that is allowed. If you can change the program, set `Proxy` of its `http.Transport` to `http.ProxyURL` with the value of `HTTP_PROXY`.
  - Private addresses work as on macOS: only an address or a range that the policy names is open. `allow host="*"` with neither a `deny` nor a port opens private addresses too, but no port of this machine, not even one that is named beside it. Link-local addresses are never reached.
  - With `MCP_WRIT_WINDOWS_LPAC=1`, programs cannot use sockets, so the launch is refused.
- Tools put together by `"shared"` or by the same `worker` name can all reach what one of them may.
- With PSEC, a worker that may reach any address can also send DNS queries, whatever its destinations are.

A `deny` may take a part out of a wider `allow`:

```kdl
runtime {
    filesystem {
        allow "/srv/**"
        deny "/srv/secret"
        deny "/**/.env"
        deny "/srv/**/*.pem"
    }
}
```

In a `deny`, `*` as a whole name stands for one name and `**` for any number of folders. Inside a name, `*` stands for any characters and `?` for one (on macOS, `?` also takes characters outside ASCII that follow it): `/srv/*.pem` covers the files directly in `/srv`, `/srv/**/*.pem` those at any depth. What fits is denied with everything below it. A renamed file no longer fits. On Windows, `/**/.env` covers only the drive of the working directory; write `C:/**/.env` for each drive you allow something on.

The OS then refuses to open the denied places. Their names can remain visible. A `deny` always wins over an `allow`, whatever their order or width, so there is no way to allow a part of a denied range. Keep in mind:

- **Linux and AppContainer grant such a range entry by entry.** This concerns the folders from the start of the `allow` down to the one that holds the denied place (`/srv` and, for `/srv/app/.env`, `/srv/app`). A file that appears directly in one of them after the start is not reachable, nor is one saved by replacing it, as most editors do. With `mode="write"`, existing files can be overwritten but none created or renamed there. Keep secrets outside the allowed range, or write to a separate folder, to avoid this.
- **A place that appears after the start** is covered on Linux when the `deny` names it literally. For a wildcard such as `/**/.env` or `*.pem` the server may open it, and `check` and `plan` mark the `deny` as conditional. The Auditor refuses it as an argument in every case.
- **A second name (hard link) of a denied file** inside the allowed range stops the launch. So does an allowed folder that cannot be listed, if a denied file has a second name that may be in it. On macOS with `workers "split"`, the same holds for a file that only other tools are allowed and that lies in the folder of the server's code.
- **`/proc` and `/sys`** cannot be divided. A `deny` inside them that reaches an `allow` is refused at load; for a general wildcard, `check` and `plan` say that it is not kept there.
- **A large range costs start time.** Beyond 100,000 entries granted one by one on Linux, or 262,144 entries or 10 seconds of searching, the launch is refused with the largest folders named. `plan` shows the numbers for all four mechanisms.
- **AppContainer cannot take away access that a file's own permissions give to every AppContainer** (ALL APPLICATION PACKAGES). If a denied place, or anything below a denied folder, is open that way, the launch is refused. It is also refused if mcp-writ cannot look into a denied folder, or one below it, inside an allowed range, such as a folder for administrators only; outside the allowed ranges this is only a warning. Where a link inside a denied folder leads is not covered by the `deny` and not checked; deny that place itself.
- **Linux, Windows and macOS have been tested**, PSEC on one Windows 11 machine and macOS on one Mac (macOS 27.3.1, arm64).
- **With PSEC, a file that a `deny` names cannot be replaced by another while the server runs.** An editor that saves by renaming a temporary file fails to save it.
- **On Windows, a tool that writes but may only read may never answer.** The write is refused, but some servers keep retrying (`git_reset` of git, `create_relations` of memory), and other tools in the same process wait too. Do not allow a tool that should not be used.

The load refuses what no worker layout can keep: a tool's `deny` that overlaps an `allow` of `runtime` or of another tool while a tool in the same worker does not declare that `deny`, a `deny` with `**` inside a longer name (`**.pem`; write `**/*.pem`) or `..` after a wildcard, a `runtime` write over a path a tool only reads, `exec` over `write`, an `allow` wildcard other than a trailing `/**`, and mixing version 4 with older files through `extends`/`include`. It warns when a read-only argument can name a place its worker may write (`write-overlap`), when an allowed path does not exist (`missing-path`), when a worker with every destination allowed gets only TCP on Windows (`tcp-only`), and when a `deny` leaves an `allow` without any effect (`cancelled-allow`, in every version, with the file and line of both).

Versions 1 to 3 know `*` and `**` only as whole names. There, `deny "/srv/*.pem"` names one file called `*.pem` and leaves every other one open. The load does not change this, but warns about it (`literal-wildcard`).

`check` and `plan` report the layout as `worker_plan`: the tools and permissions of each worker with the declaration behind each permission, the places and destinations it must not reach (`denies`, with the mechanisms on which a rule is `conditional` or not kept), and, for Linux, macOS, AppContainer and PSEC, why the mechanism would refuse the policy and which protections it cannot promise. `launch_refusal` says why this build would not start it. For a policy that can start, `plan` also searches the files once and fills `counts`: what each mechanism would have to write, its limit, and whether the number is `within`, `over` or `unknown`. `check` does not search the files.

#### Trusted NAT64 translation prefixes

On a network that routes site-specific NAT64, declare each trusted translation prefix under `defaults.network` so policy is applied to the IPv4 endpoint a synthesized IPv6 spelling actually reaches:

```kdl
policy version=3

defaults {
    network {
        nat64 "2001:db8:1234:5678::/64"
    }
}
```

This is a routing fact, not an allow rule, and the declaration requires `policy version=3`. Once declared, denies bind both the written IPv6 spelling and its embedded IPv4 endpoint, protected-endpoint classification unwraps the spelling, and DNS-derived grants are minted for the endpoint downstream enforcement looks up. A `deny host=` written on a translation spelling itself binds the endpoint that spelling *names* — the exact spelling, every suffix variant of it (RFC 6052 suffix bits carry no endpoint identity), and the plain IPv4 endpoint are the same destination to a deny — so the robust way to forbid a translated destination is still the IPv4 endpoint or the translation CIDR, but an exact literal on the spelling is not a weaker form of either. Allows and grants are endpoint authority: a rule covering only the pre-translation IPv6 spelling does not authorize the embedded IPv4 endpoint — an `allow host=` on a translation spelling can never match — allows judge only the endpoint the flow reaches, and a flow to the spelling reaches the embedded endpoint, never the written spelling — so write the embedded IPv4 endpoint as the literal/CIDR allow instead (the evaluator warns when it sees one). Without the declaration the same bits are only the visible IPv6 address. Valid RFC 6052 lengths are `/32`, `/40`, `/48`, `/56`, `/64`, and `/96`; the zero `u` octet (bits 64–71) is reserved in every layout, layouts that cross it split the embedded IPv4 around it, and a `/96` prefix whose `u` octet is nonzero is rejected. Prefixes in space that is never synthesized translation — unspecified/loopback (`::` with zero significant bits), multicast (`ff00::/8`), link-local (`fe80::/10`), and the v4-mapped form (`::ffff:0.0.0.0/96`, which the kernel fold already owns) — are rejected at load.

The well-known `64:ff9b::/96` spelling is always unwrapped for CONNECT-proxy dials and protected-endpoint classification. Supervised-connect, namespaced-packet, and cgroup-eBPF paths treat it as routed translation space only when the operator declares it, because they cannot infer that deployment fact. Only the identical `/96` declaration may overlap that well-known embedding; a broader overlapping prefix is rejected as ambiguous. A later document or matching `when` block that declares `nat64` replaces the inherited set; a network block with no `nat64` declaration leaves it unchanged. To deploy one branch without NAT64 recognition, write the empty declaration `nat64` (with no prefix arguments) as the only `nat64` node in that network block — it replaces the inherited set with the empty set.

A `profile` is a named, reusable tool layer declared at top level:

```kdl
profile "net-reader" {
    network {
        allow host="api.example.com"
    }
}

server "files" {
    tool "fetch" profile="net-reader"        // property form
    tool "get" { profile "net-reader" }      // child form (`profiles` is an accepted alias)
}
```

Each reference takes exactly one profile name under v1/v2 — `profile "a" "b"` or extra arguments/properties on the child are ambiguous: schema v2 rejects them at load, v1 warns. Under `policy version=3` the child form takes several names and their layers compose as a union in declaration order (`profile "a" "b"` applies `a`, then `b`). Mixing the property and child forms, or declaring both `profile` and `profiles` siblings, is always an error. An unknown profile name fails the load.

<a id="linux-read-only"></a>

### Edited example: reading files on Linux

This example installs the server under `/opt/mcp-server/` and lets `read_file` read only `/srv/mcp-data/public/`. Save it as `policy.kdl`.
Check library locations and required syscalls for your server, CPU, and runtime. The syscall list is a starting point, not a list that starts every Python/Node/Go server.

```kdl
policy version=1

defaults {
    filesystem {
        allow "/opt/mcp-server/**" mode="read"
        allow "/usr/lib/**" mode="read"
        allow "/lib/**" mode="read"
        allow "/srv/mcp-data/public/**" mode="read"
        secret-overlay #true
    }
    syscalls {
        allow "read" "write" "openat" "close" "fstat" "newfstatat"
        allow "mmap" "munmap" "mprotect" "brk" "pread64" "lseek"
        allow "rt_sigaction" "rt_sigprocmask" "rt_sigreturn" "futex" "restart_syscall"
        allow "set_tid_address" "set_robust_list" "rseq" "arch_prctl"
        allow "getrandom" "prlimit64" "execve" "exit" "exit_group"
    }
    network {
        deny host="*"
    }
}

server "files" {
    tool "read_file" side_effect="read_only" {
        filesystem {
            allow "/srv/mcp-data/public/**" mode="read"
        }
    }
    tool "write_file" deny=#true
    tool "exec_shell" deny=#true
}

logging level="info" fail_closed=#true
```

`mode="write"` means read/write; the default `mode="read"` is for reading.
`side_effect="read_only"` checks configuration consistency and rejects host/URL arguments. It does not prove that the server's implementation only reads data.

Normal Linux startup requires an explicit `execve` allowance — the spawn entrypoint issues `execve` and `execveat` cannot carry it. That permission remains in the child process, so distinguish it from denying the `exec_shell` RPC tool.
An interpreter also needs read access to its executable, standard library, and dependencies. Allowing `/opt/mcp-server/**` alone does not grant access to a Python or Node installation elsewhere.
For a native ELF or Mach-O binary, inspect syscall candidates with `mcp-writ inspect --format json /opt/mcp-server/my-mcp-server`. Static inspection cannot cover every execution path or dynamic library, so verify with a normal run.

A policy that allows an entire parent directory and tries to exclude a secret subdirectory with `deny` is rejected at load time because Landlock cannot express that restriction. List separate directories that may be accessed instead.

<a id="recipes"></a>

## 5. Adapt the policy to the workload

<a id="write-output"></a>

### Writing to a dedicated output directory

Add this line to `defaults.filesystem` in the Linux example, keeping the existing read grants:

```kdl
allow "/srv/mcp-data/output/**" mode="write"
```

Replace `tool "write_file" deny=#true` with this block. Do not add a duplicate tool with the same name.

```kdl
tool "write_file" side_effect="write" {
    filesystem {
        allow "/srv/mcp-data/output/**" mode="write"
    }
}
```

`side_effect="write"` alone does not grant write access. Check `mode="write"` and the actual write-related syscalls required.
The `read_file` RPC still accepts paths only under `public`, but the whole server process can now write to `output`.

<a id="windows-files"></a>

### Reading and writing files on Windows

This is a standalone policy for an executable and dependencies under `C:/mcp/server/`, with data under `C:/mcp/data/`. Save it as `policy.windows.kdl`.
If the runtime is installed elsewhere, also add its actual location to the global read grants. Linux syscall lists do not configure AppContainer.

```kdl
policy version=1
defaults {
    filesystem {
        allow "C:/mcp/server/**" mode="read"
        allow "C:/mcp/data/public/**" mode="read"
        allow "C:/mcp/data/output/**" mode="write"
        secret-overlay #true
    }
    network {
        deny host="*"
    }
}
server "files" {
    tool "read_file" side_effect="read_only" {
        filesystem {
            allow "C:/mcp/data/public/**" mode="read"
        }
    }
    tool "write_file" side_effect="write" {
        filesystem {
            allow "C:/mcp/data/output/**" mode="write"
        }
    }
    tool "exec_shell" deny=#true
}
logging level="info" fail_closed=#true
```

Path matching is case-insensitive. Linux paths such as `/srv/...` are not automatically converted to `C:/...`.
Use directories managed by the running user where AppContainer ACL grants can be applied.

<a id="api-access"></a>

### Calling an external API

The following standalone example is for Windows. It assumes that `fetch_url` accepts arguments such as `{"url":"https://api.example.com/status"}`. Replace the host and tool names, then save it as `policy.api.kdl`.

```kdl
policy version=1
defaults {
    filesystem {
        allow "C:/mcp/server/**" mode="read"
        secret-overlay #true
    }
    network {
        allow host="*"
    }
}
server "api" {
    tool "fetch_url" side_effect="network" {
        filesystem {
            allow none=#true
            require-path #false
        }
        network {
            allow host="api.example.com"
        }
    }
    tool "exec_shell" deny=#true
}
logging level="info" fail_closed=#true
```

Windows AppContainer cannot filter connections by hostname. This example opens OS network access and uses the Auditor to restrict hosts in RPC arguments.
A hostname allowlist combined with `deny host="*"` in `defaults.network` is a load error on Windows.
This example does not restrict arbitrary internal connections or redirect destinations inside the server. Host checks also do not restrict URL schemes or ports.

A tool `network` block holds only ordinary `allow`/`deny` rules — `host="*"` there is a wildcard rule, not a posture: a `deny host="*"` inside `tool.network` is evaluated before the block's `allow` entries and covers them all. A closed destination allow-list is therefore written with `allow` entries alone — a target the list does not name is already denied — while `deny` entries carve exceptions out of wildcard allows (for example `allow host="*.example.com"` with `deny host="bad.example.com"`). Declaring `deny host="*"` beside `allow` entries loads with a warning naming the shadowed list, and `check` reports it in `warnings[]` — remove the deny.

On Linux, adapt the filesystem paths and startup syscalls, and check required network syscalls such as `socket` / `connect`. TLS access may also need read access to certificates and DNS configuration.
A bare port entry such as `allow host="443"` becomes a Landlock rule for that port to any host; hostname entries are skipped with a warning and stay Auditor-only.
On macOS, only loopback TCP ports can be pinned in deny-all mode and a remote hostname fails the spawn.

To match literal IP destinations instead of names, use the IP-layer attribute `allow cidr="ADDR/PREFIX"` (and `deny cidr=`): `cidr` rules are kept distinct from `host=` name rules, canonicalized by masking host bits, and evaluated by the Auditor against IP-literal arguments. `deny cidr=` never matches a hostname — the Auditor does not resolve names — so it constrains `allow cidr=` and `allow host=` literal entries, not `allow host=` name entries. An IP literal in `allow host=` also reaches the IP layer as a `/32`/`/128` rule. No current native spawn enforces remote destinations at the OS layer except `--windows-mechanism psec` (IPv4 `/32` only) — `mcp-writ plan` reports under `plan.egress_layers` which layer each rule reaches.

Schema v2 also adds `allow unix=`: an AF_UNIX opt-in for the restricted Linux native route. Under `deny host="*"` the seccomp family pin closes AF_UNIX entirely — a server that legitimately needs a unix socket (docker.sock, PostgreSQL) opts back in here. `"*"` opens the whole family on any kernel; an absolute socket path reopens connection-oriented unix sockets scoped by Landlock `ResolveUnix` (ABI v9, kernel 7.1 — an older kernel refuses the launch at selection rather than silently opening the family). For server sockets created outside the sandboxed Landlock domain, the path form pins the socket inode present at launch: sibling and descendant sockets stay denied, a socket that did not exist or was not a socket is skipped fail-closed, and a replacement socket later created at the same path is not covered. Server sockets created in the same or a more deeply nested domain remain reachable without this path check — Landlock does not isolate intra-domain IPC. `unix=` is allow-only and takes no `proto=`/`port=`; it refuses at load on non-Linux targets and at selection on the namespaced route, whose family pin is absolute.

`host=` rules are also the name policy of the `mcp-writ dns-gate` resolver (see the [guide](guide.md#49-dns-gate--policy-evaluating-dns-resolver)): a workload pointed at a running gate resolves only allowed names — same wildcard and deny-precedence semantics as the Auditor — and denials answer `NXDOMAIN`/`REFUSED` plus a `sandbox.network_denied` record. Answer addresses enter a TTL-scoped dynamic allow list for an IP-layer consumer. The gate is opt-in — nothing rewires a workload's resolver — so name-layer coverage exists only where the resolver is actually pointed at it; a workload bypassing it (DoH, hardcoded resolver, literal IPs) sees no name-layer enforcement.
See the [per-OS enforcement matrix](guide.md#per-os-enforcement-matrix) and the [reference](guide.md#field-reference) for OS and RPC network constraints.

Do not apply this `tool.network` example unchanged to a tool that calls a fixed API without receiving a URL/host argument: calls with no host are also denied. The Auditor cannot verify a destination absent from the arguments; consider the server implementation and network controls in its execution environment.

### Restricting environment variables passed to the server

By default the child server runs on a restricted environment: it does not inherit variables a client sets through its `env` configuration (for example API keys) or anything ambient in the shell. To pass a chosen set of variables, declare an allowlist under `defaults.environment`:

```kdl
defaults {
    environment {
        allow "MEMORY_FILE_PATH"
    }
}
```

Whether the `environment` node is present or not — unless `inherit-parent` is declared — the child receives only:

- `PATH`, when the parent has it
- the Windows system variables (`SYSTEMROOT`, `WINDIR`, `PATHEXT`, `COMSPEC`, `SYSTEMDRIVE`, `LOCALAPPDATA`) on Windows
- `TMPDIR` / `TMP` / `TEMP`, overridden to the private temp directory only when the launch path assigns one — macOS sandboxed spawns, self-test, and live discovery. (On Windows, AppContainer remaps the temp variables to the container-private `AC\Temp`.) Other runs inject no temp-dir variable at all
- each listed `allow` name, copied from the parent environment — a listed name that is not set on the parent stays unset in the child

Every other variable is dropped, so client-supplied `env` entries (API keys, tokens) reach the server only when explicitly listed. Full parent-environment inheritance is a deliberate downgrade and must be declared: `environment { inherit-parent #true }` passes the parent environment through unchanged — any secret reachable in the parent environment reaches the workload — and the opt-in is recorded on the `server.connected` audit record and the launch report. `inherit-parent` cannot be combined with `allow` entries.

Under `extends`, an `environment` node declared in the extending file is authoritative for the restriction posture as well as the names: its `allow` list replaces the inherited one wholesale — an empty `environment {}` revokes every inherited name — and an `inherit-parent #true` declaration relaxes the inherited restriction (a deliberate, recorded downgrade the extending file must choose). The same rule applies to an `environment` node inside a matching `when` block. Omitting the node keeps the inherited posture and list.

There is no `sandbox tmpdir=` knob, and the temp variables' values depend on the launch path. On regular Linux/Windows runs a restricted child receives no `TMPDIR`/`TMP`/`TEMP`, so runtimes fall back to their built-in defaults (for example `/tmp`, or the profile's `AppData\Local\Temp` on Windows — writable only if `defaults.filesystem` grants it). To give the server the parent's temp directory instead, list `TMPDIR`/`TMP`/`TEMP` in the allowlist so the child inherits those values, together with a filesystem write grant for that path. Under the Windows AppContainer launch the launch path always supplies temp variables: `CreateProcessW` remaps them to the container-private `Packages\<name>\AC\Temp`, which the container token can write without any policy grant.

Listed names are matched case-insensitively on Windows (`allow "path"` passes `PATH`); on Linux and macOS the lookup is exact.

The example above is what `@modelcontextprotocol/server-memory` needs: the server reads `MEMORY_FILE_PATH` to locate its data file and falls back to `memory.jsonl` inside its own package directory when the variable is missing — which typically fails because the package directory is not writable inside the sandbox. Listing `MEMORY_FILE_PATH` in `defaults.environment` (and setting it in the client `env` block or the parent shell) makes the configured location reachable.

Environment restriction is part of the launch contract, not the OS sandbox: it applies identically on Linux, macOS, and Windows, including `--dry-run` runs and `MCP_WRIT_SKIP_SANDBOX=1` runs. `environment` is a process-wide `defaults` setting — declaring it under `tool`, `profile`, or `server-defaults` is rejected at load time.

<a id="pathless"></a>

### Tools with no path argument

A calculation or echo tool can inherit runtime filesystem grants and unexpectedly require a path argument.
A draft from `generate-policy` already handles this; a policy you write yourself needs the block below.
Add a tool like this inside the file policy's `server` block:

```kdl
tool "echo" side_effect="read_only" {
    filesystem {
        allow none=#true
        require-path #false
    }
}
```

This allows path-free arguments such as `{"message":"hello"}` while rejecting supplied paths. `require-path #false` is valid only with an empty allowlist.

An argument counts as a path target when its value looks like a path (`/abs`, `../rel`, `file:///x`) or when its key names a path field — the full classification rules, including the `xpath`/`jsonPath` edge cases, are in [What is classified, and what is refused](#argument-classification). Check the tool's argument names when a call is denied for a path you did not intend to send; if a field that carries only free-form text keeps tripping the unrecognized-field refusal, see [Declaring opaque argument fields](#declaring-opaque-argument-fields).
Network grants are inherited too, so review `tool.network` if moving this example into a policy with open network access.

### Constraining argument structure

To check argument types and required fields as well as paths, set `args_schema` on the tool.
Replace the existing `read_file` inside `server "files"` in the Linux example with this block. On Windows, substitute the corresponding `C:/mcp/data/...` path.

```kdl
tool "read_file" side_effect="read_only" args_schema="@schemas/read-file.json" {
    filesystem {
        allow "/srv/mcp-data/public/**" mode="read"
    }
}
```

Save the following as `schemas/read-file.json` in the policy's directory. Relative `@` paths are resolved against the directory of the policy file that writes the reference (including an `include`d file or a matching `when` block). `policy resolve` and `check` confine those reads to the root policy document's directory by default: absolute references and `..` are refused, and a symlink whose canonical target leaves that directory is refused. Keep schemas beside the policy tree they belong to; if a controlled deployment intentionally shares one elsewhere, pass `--allow-external-schema` to the inspection command as an explicit opt-in.

```json
{
  "type": "object",
  "properties": {"path": {"type": "string"}},
  "required": ["path"],
  "additionalProperties": false
}
```

`args_schema` checks `params.arguments`. MRTR `inputResponses` is a separate input: the default `auto` mode denies it on tools with a schema, `side_effect`, or effective permission constraints. See the [protocol reference](guide.md#mcp-2026-07-28--2025-11-25--mrtr-auditor) if your server needs MRTR.

The Auditor enforces a subset of JSON Schema: `type` (a single name or an array of names), `properties`, `required`, `additionalProperties`, `items`, `enum`, `const`, `minimum`/`maximum`, `exclusiveMinimum`/`exclusiveMaximum`, `multipleOf`, `minLength`/`maxLength`, `pattern`, `minItems`/`maxItems`, `uniqueItems`, `anyOf`/`oneOf`/`allOf`, boolean schemas, and same-document `$ref` (`#` or `#/…`) resolved through `$defs`/`definitions` — external references are rejected. `format`, `description`, `title`, `default`, `examples`, `$schema`, `$id`, and `$comment` are accepted as annotations: per the draft-2020-12 default, `format` is not asserted. Schema depth and combinator evaluation are bounded so a hostile or runaway schema cannot stall the proxy.

Every `args_schema` is scanned when the policy loads. Under `policy version=2`, a schema carrying anything outside that subset — including nested inside `properties`, `items`, or the combinators — is a load error naming the tool and keyword. `version=1` policies still load with a warning instead, and the call-time guard fails closed if a request ever reaches the construct. `tools/call` requests that omit `params.arguments` are validated against the schema as `{}`, so a `required` list still applies while an all-optional schema accepts the omission.

When `generate-policy --live-discovery` copies a server `inputSchema`, a schema using constructs outside this subset is **not** copied into the draft: the `args_schema` property is omitted and a `// REVIEW` comment marks the spot for a hand-written schema — under `MCP_WRIT_REVIEW_MODE=refuse` such a draft cannot load until the marker is resolved.

### MCP passage rules (schema v2)

The `mcp` block inside `server` holds MCP passage rules independent of tool
authorization. `allow` / `deny` take a method name; `protocol=`
(`"2025-11-25"` / `"2026-07-28"`) and `direction=` (`"c2s"` / `"s2c"`)
narrow the scope. `uri` children of an `allow` are only valid on
`resources/read`, `resources/subscribe`, `resources/unsubscribe`, and
`subscriptions/listen` (where `filter "resourceSubscriptions"` is required
alongside), and `filter` children are only valid on `subscriptions/listen`.

```kdl
policy version=2
server "docs" {
    tool "search"
    mcp {
        // `uri` children are exact-match literals, not globs
        allow "resources/read" {
            uri "file:///srv/docs/guide.txt"
        }
        deny "sampling/createMessage"
    }
}
```

Rules may only target methods registered in the method ledger, and two
rules covering the same (version, direction, kind) atom are rejected at
load time. `deny` wins over `allow`, including across merges via
inheritance, `include`, and `when`.

Two caveats. An `mcp` block is only accepted under `policy version=2`;
writing one in a v1 policy is a load error. Placement is strict too: an
`mcp` block anywhere other than directly under `server` — document root,
`defaults`, `profile`, `server-defaults`, `tool`, or `when` itself — is a
load error rather than silently ignored. Under v2, `tool` entries are a
closed schema: unknown properties and unknown child nodes are rejected
where v1 tolerated them. See the [migration guide](archive/migration.md#kdl-schema-v2-migration)
for migration examples.

Under MRTR (2026-07-28), each additional request inside an
`input_required` interim result's `inputRequests` map —
`elicitation/create`, `sampling/createMessage`, `roots/list` — is
controlled by these rules too. An entry passes only when the original
request is an allowed `tools/call`, `resources/read`, or `prompts/get`,
the original request's `_meta.clientCapabilities` declared the entry's
capability (`elicitation` / `sampling` / `roots`), and an `allow` rule
names it here. One failing entry rejects the whole response — the client
gets a JSON-RPC error, never a partially-rewritten interim result.
`requestState` is an opaque value: never inspected, never used for
authorization.

### Confused Deputy roles and extraction rules (schema v2)

`confused_deputy_protection` (default off) is driven by explicit roles on
tools, not tool names. A `deputy` block inside `tool` binds a role and the
path-extraction rules that drive it:

```kdl
policy version=2
confused_deputy_protection #true
server "files" {
    tool "list_workspace" {
        deputy role="discover" {
            shape "mcp_list_result"
            extract "/result/files/*/path" split="lines"
        }
    }
    tool "read_workspace" {
        deputy role="use" {
            shape "fs_targets"
            extract "/params/arguments/path"
        }
    }
}
```

- `role="discover"`: a successful, correlated response to the call seeds
  `known_paths` (one process-local set per child — not a session, never
  `requestState`). JSON-RPC errors, `isError` results, and `input_required`
  interim results never seed. Pointer rules must start `/result/`.
  Recorded values run through the same normalization as use-side
  arguments (`file:` URIs become filesystem paths, percent-escapes
  decode, NFKC), so URI-typed fields such as `roots[].uri` match a
  plain-path use call.
- `role="use"`: every path the rules extract from the request must already
  be in `known_paths`. Pointers must start `/params/`. Extraction failure,
  a truncated match set (over 256 values), or no resolvable target denies
  the call — a use call can never pass unchecked. Path-classified values
  under `params.inputResponses` are always included regardless of the
  configured rules.
- `role="none"`: drops the compatibility mapping for that tool name; rules
  are not allowed on it.

`extract` is a restricted JSON Pointer — member names, `*` wildcards,
decimal indices, `~0`/`~1` escapes, optional `split="lines"`. `shape`
names a built-in structure: `fs_targets` reads the well-known path
argument keys and path-classified values (the only `use` shape);
`mcp_list_result` reads `result.content[].text` lines,
`content[].resource.uri`, `resources[].uri`, `roots[].uri`, and
`files[].path` (the only `discover` shape). Neither form can express code
or arbitrary evaluation. Bounds are fixed: 16 rules per block, a
256-byte / 16-segment pointer, 256 resolved values per pointer.

Without a `deputy` block the fixed names keep their binding:
`list_files` / `list_directory` behave as `role="discover"` with
`shape "mcp_list_result"`, and `read_file` as `role="use"` with
`shape "fs_targets"`. An explicit `deputy` block always wins over the
mapping — including `role="none"`, which switches it off. A tool with an
explicit `deputy role="use"` block counts as a security contract (the
compatibility `read_file` binding does not), so `inputResponses` is
denied by the `auto` default unless the tool opts in.

Placement is strict: `deputy` is a load error under `policy version=1`,
without `confused_deputy_protection #true`, or anywhere other than
directly under `tool` (the v2 closed tool schema means older v2 binaries
reject the block rather than ignoring it). Blocks merge through
`extends`, `include`, and matching `when` overrides like other tool
settings — a child policy's block replaces the parent's wholesale. A
`profile` cannot hold `deputy` (the same strict placement rejects it
there); a tool that references a profile simply keeps the `deputy`
block declared on the tool itself.

## 6. Re-verify in a normal run and re-pin the difference

Remove `--dry-run` from the client's launch configuration, choose a separate log such as `enforced.jsonl`, and restart it. Policy edits take effect when the guard restarts.
Repeat the table in [step 3](#verification), checking successful execution of allowed operations and the JSON-RPC errors and `action="denied"` records for denied operations.

The OS can still reject startup or access after RPC checks pass. Inspect server stderr alongside the audit log; not every OS denial is recorded in JSONL.
Do not count runs with `MCP_WRIT_SKIP_SANDBOX` or the fallback `sandbox allow_degraded=#true` as verification of normal protection.

After changing a policy, restart the guard and repeat both successful and denied cases.
When updating a server, regenerate into a separate file and review changes to tools, schemas, hashes, and permissions before adopting them — re-pin `tools-list-hash` and the workload hashes (`binary-hash` / `entrypoint-hash`) from that reviewed difference. Do not resolve a hash mismatch merely by removing the pin: a `binary-hash` / `entrypoint-hash` / `tools-list-hash` mismatch means the file or advertised tool set on this host is no longer the one you reviewed.

For additional syntax such as inheritance and file splitting, see [policy.example.kdl](../policy.example.kdl) and the [policy reference](guide.md#5-policy-reference).
