# Moving to mcp-writ

The project is published at [strumbyte/mcp-writ](https://github.com/strumbyte/mcp-writ).
It starts with a new Git history; the previous repository remains separate.

1. Install the new CLI from a source checkout with
   `cargo install --locked --path . --bin mcp-writ`.
2. Update MCP client configuration and scripts to launch `mcp-writ` instead of
   `mcp-guard`. Rust consumers use the crate name `mcp_writ`.
3. Rename the environment variables below. The old names are not aliases and
   are no longer read by mcp-writ.
4. Rebuild wrapped/containerized images with the new CLI and the
   `mcp-secure-runner` from the same version. The runner filename and the
   `/etc/mcp-secure/` and `/var/log/mcp-secure/` container paths are unchanged.
5. Verify the selected policy environment, server selection, audit output,
   and allowed/denied operations before switching the MCP client configuration.

| Previous variable | New variable |
|---|---|
| `MCP_GUARD_ENV` | `MCP_WRIT_ENV` |
| `MCP_GUARD_SERVER` | `MCP_WRIT_SERVER` |
| `MCP_GUARD_FAIL_ON` | `MCP_WRIT_FAIL_ON` |
| `MCP_GUARD_SKIP_SANDBOX` | `MCP_WRIT_SKIP_SANDBOX` |
| `MCP_GUARD_REQUIRE_CONTAINER_TESTS` | `MCP_WRIT_REQUIRE_CONTAINER_TESTS` |

KDL syntax and the tools-list hash v4 algorithm are unchanged. The internal
`mcp-guard-tools-list-v4:` hash prefix remains part of that format, so renaming
the project alone does not require re-pinning tool hashes. Changes to the
server or its tool definitions still require the normal verification process.

## KDL schema v2 migration

MCP passage rules (the `mcp` block inside `server`) are only accepted under
`policy version=2`. A v1 policy keeps working with no extra rules — its
default profile stays closed through the tool allowlist and the existing
checks alone. That default is fail-closed, though: without `mcp` rules the
explicit-rule methods — `resources/list`, `resources/read`, `prompts/*`,
`completion/complete`, `logging/setLevel`, and their siblings — are rejected
as no-rule. A server that uses them must move to v2 and add matching `allow`
rules in an `mcp` block. Current binaries accept `version` 1 or 2 and reject anything
else during validation (older v1-only binaries reject v2 the same way, as
`unsupported policy version`). v2 went live together with MRTR
additional-request control. Configurable Confused Deputy roles — the
`deputy` block inside `tool` — are likewise v2-only and additionally
require `confused_deputy_protection #true`; both conditions fail closed
at load. Binaries predating the `deputy` block already reject it as an
unknown `tool` child under v2's closed schema, so a policy using it never
silently degrades on an older v2 binary either.

When migrating a v1 policy to v2, traffic that the default profile rejected
as no-rule needs an explicit `allow`. `uri` children are exact-match literals,
not globs. Example:

```kdl
policy version=2
server "docs" {
    tool "search"
    mcp {
        // Read-side methods that passed implicitly in 2025
        allow "resources/list"
        allow "resources/templates/list"
        allow "resources/read" {
            uri "file:///srv/docs/guide.txt"
        }
        allow "resources/subscribe" {
            uri "file:///srv/docs/guide.txt"
        }
        allow "resources/unsubscribe" {
            uri "file:///srv/docs/guide.txt"
        }
        allow "prompts/list"
        allow "prompts/get"
        allow "completion/complete"
        allow "logging/setLevel"
        // MRTR additional requests (each `inputRequests` entry under
        // 2026-07-28) need explicit rules too, and are also checked
        // against the original request's clientCapabilities
        allow "elicitation/create"
    }
}
```

Under `2026-07-28`, URI subscriptions and `logging/setLevel` are removed;
subscriptions move to `subscriptions/listen` filters. The per-request
`logLevel` replaces only the removed `logging/setLevel` RPC — it is not
the recommended migration target for the Logging feature itself. The
Logging feature as a whole is deprecated but remains in the
specification for at least 12 months; the recommended migration is
stderr for stdio transports and OpenTelemetry for structured logs.

```kdl
server "docs" {
    mcp {
        // toolsListChanged alone is allowed by default; other
        // notification kinds and URI ranges need explicit rules.
        allow "subscriptions/listen" {
            filter "toolsListChanged"
            filter "resourceSubscriptions"
            uri "file:///srv/docs/guide.txt"
        }
    }
}
```

Requests or extensions not registered in the method ledger — experimental
`tasks`, extension `resultType` values, and the like — are denied until the
ledger grows an entry for them; there is no rule that silently lets them
through. A denied request surfaces to the client as a `-32001` JSON-RPC
error (`request '<method>' denied by MCP policy`) and to the audit log as
an `mcp_message.denied` event whose `details` carries the reason code
(`no-rule`, `shape`, …); the audit schema in the
[user guide](../guide.md#audit-log-schema) lists every emitted event type.
Also note that `2026-07-28` log notifications are correlated
against the originating request's `progressToken`/`logLevel` — on stdio the
HTTP response stream is not a correlation source, and a notification whose
origin request cannot be identified is dropped and audited on its own. No
custom required fields are added on top of the official spec's requirements.

## Audit `details` key rename: `version=` → `revision=`

`mcp_message.*` decision lines open their `details` with
`dir=<c2s|s2c> kind=<request|response|notification> revision=<wire revision>`.
The key was spelled `version=` before; the rename to `revision=` marks that
it is the wire revision the frame was judged under, never a peer-claimed
`protocolVersion`. It is a value-spelling break inside `details`:
consumers extracting `version=` from `mcp_message.*` records must switch
to `revision=`. The version a server actually negotiated travels
separately in the `server_protocol_version=` extra, recorded on every
`initialize` result — allowed or denied — and paired with
`supported=<list>` on the `unsupported-version` denial.

## Audit `outcome` value change: `tools_list.filtered` is `success`

`tools_list.filtered` now records `outcome: "success"` — the requested
operation, filtering the advertised `tools/list` down to the allowed
set, completed. It was
`"failure"` before, by the same convention as `tool_call.denied`. The
change touches one event type only: consumers that counted
`tools_list.filtered` events via `outcome=failure` must switch to
`action=denied` (`action=observed` under `--dry-run`) — the audit schema
in the [user guide](../guide.md#audit-log-schema) fixes the outcome
vocabulary per event and warns against using `outcome=failure` as an
anomaly indicator.

A blocked listing also commits its `tools_list.verified` record now —
`outcome: "failure"` / `action: "observed"` with `blocked=true` in
`details`, before the refusal is emitted — where previously only the
mismatch record (`tools_list.changed`, `hash.mismatch`) covered the
failure. Unblocked `tools_list.verified` records are unchanged
(`action: "allowed"` / `outcome: "success"`).

## Audit `details` value respelling: `policy.loaded` `source=` is percent-encoded (schema `"2.0"`)

`policy.loaded` records the operator-supplied policy path in `details`
as `source=<value>`. Schema `"1.0"` lines carried the literal spelling —
`source=/etc/mcp-secure/policy.kdl` — where a path containing whitespace
or `k=v` text could read as extra `details` tokens. Schema `"2.0"` lines
percent-encode the value — `source=%2Fetc%2Fmcp-secure%2Fpolicy.kdl` —
so a path spelling can never forge `k=v` members. Already-unreserved
spellings such as `default` pass through unchanged, and the token now
trails `session_id`: the encoded path is the expandable tail of
`details`, so the field's byte bound cannot cut the session identifier
off an expanded value.

Consumers that only anchor on the `source=` token's presence are
unaffected. Consumers that compare or display the path itself —
dashboards and SIEM rules matching a literal directory or filename —
must percent-decode the value first: decode a `source=` value that
contains `%`; values without `%` are unchanged by the encoding. The
top-level `policy_id` / `policy_version` / `policy_hash` members are
untouched — only the `source=` token inside `details` respelled.

## Launch reports: schema `"2"` adds `workers`

The report of a launch (`run --report`, `run-image --report`) has
`schema_version` `"2"`. It adds `workers`, which is empty for policies of
version 1 to 3. For version 4 it has one entry for each process that runs
tools of the server, and `workers "split"` can start several. `plan` and
`observations` describe the control worker only, so a reader that judges a
launch by them must also read `workers[].enforcement`. In the host's report of
`run-image`, `workers` is empty and both describe the host; look at
`guest.report` instead. No other field changed. Plan reports stay at `"1"`,
and audit events at `"2.0"`.

`run-image` also accepts a report of schema `"1"`, in case the runner it finds
on the host (`runners/` or `--runner-binary`) is an older one. It mounts that
runner over the one in the image and does not start without it. With `--report`
the runner must also have both the `guest-report-1` and `guest-report-auth-1`
capabilities; otherwise `run-image` refuses to start.

The original MIT license and copyright notice are retained.
