# Moving a policy to version 4

[日本語](policy-v4-migration.ja.md)

Up to version 3, all tools of a server run in one process, and the OS gives that process the sum of all tools' permissions. Version 4 runs tools with different permissions in separate processes, so that each tool can use only what the policy gives to it. This guide shows how to rewrite an existing policy. [Writing a policy](policy-authoring.md#policy-version4--per-worker-permissions-early) describes all rules of version 4.

Versions 1 to 3 keep working as they are. Nothing has to be moved at once.

## When to move

Version 4 is worth the work when the tools of a server need different things: one only reads and another writes, or only one needs the network. This also works in a container, with two exceptions: in a Windows container, a tool cannot be allowed to use the network, and in no container can a tool be allowed to accept connections (`inbound allow=#true`). Stay with the older version for now if one needs that.

## The same policy before and after

The example is shortened: a real server needs more paths and syscalls to start. It has a tool that reads, one that copies from one folder to another, and one that fetches from a host.

Before:

```kdl
policy version=1

defaults {
    filesystem {
        allow "/usr/lib/**" mode="read"
        allow "/opt/node/**" mode="read"
        allow "/opt/mcp-server/**" mode="read"
        allow "/dev/null" mode="write"
        allow "/srv/in/**" mode="read"
        allow "/srv/out/**" mode="write"
        secret-overlay #true
    }
    network {
        deny host="*"
        allow host="api.example.com"
    }
    syscalls {
        allow "read" "write" "execve" "exit_group"
    }
}

server "files" {
    tool "read_file" side_effect="read_only" {
        filesystem { allow "/srv/in/**" }
    }
    tool "export" side_effect="write" {
        filesystem {
            allow "/srv/in/**"
            allow "/srv/out/**" mode="write"
        }
    }
    tool "fetch" side_effect="network" {
        network { allow host="api.example.com" }
    }
    tool "delete_file" deny=#true
}
```

Here the process of `read_file` may write to `/srv/out` and connect to `api.example.com`. Only the check of the call's arguments keeps it from that, and that check does not see what the server does by itself.

After:

```kdl
policy version=4

runtime {
    filesystem {
        allow "/usr/lib/**" mode="exec"
        allow "/opt/node/**" mode="exec"
        allow "/opt/mcp-server/**" mode="read"
        allow "/dev/null" mode="write"
        secret-overlay #true
    }
}

defaults {
    syscalls {
        allow "read" "write" "execve" "exit_group"
    }
}

server "files" {
    workers "split" control="read_file"

    tool "read_file" side_effect="read_only" {
        filesystem { allow "/srv/in/**" }
    }
    tool "export" side_effect="write" {
        filesystem {
            allow "/srv/in/**" argument="source"
            allow "/srv/out/**" mode="write" argument="destination"
        }
    }
    tool "fetch" side_effect="network" {
        network { allow host="api.example.com" port=443 }
    }
    tool "delete_file" deny=#true
}
```

Now `read_file`, `export` and `fetch` run in a process each. That of `read_file` can neither write to `/srv/out` nor connect to anything. Not every system can limit `fetch` to one host: Linux can with its namespaced mechanism, which `run` chooses by itself where it is available, and macOS can. Windows cannot.

## Steps

1. **Keep the old file.** Write the new policy beside it. Going back is then a matter of naming the old file in `--policy`.
2. **Move the version.** Write `policy version=4` in the file and in every file that it names with `extends` or `include`. Older files cannot be mixed in. For the bundled examples, use those in `examples/policies/v4/`.
3. **Move `defaults.filesystem` and `defaults.network`.** Sort each path by who needs it:
   - The server needs it to start: put it in `runtime { filesystem }`. Give what is run or loaded as code (the interpreter, libraries, `node_modules`, a venv) `mode="exec"`, and the rest `mode="read"`.
   - Tools use it: put it in those tools. What all tools of the server share can go into the server's `server-defaults { filesystem }`.
   - `secret-overlay` moves to the top-level `runtime { filesystem }`, and `nat64` to its `network`.
   - A destination goes into the tool that connects to it. Without an `allow`, nothing can connect, so `deny host="*"` is no longer needed.
   - `defaults.syscalls` and `defaults.environment` stay where they are.
4. **Choose `workers`.** `"split"` runs tools with different permissions in separate processes. `"shared"` keeps one process with the sum, as before. If mcp-writ asks for `control`, name the tool whose process should answer everything but tool calls. Take the one with the fewest permissions.
5. **Name the arguments.** With `argument="source"`, a path is allowed for that argument only. Write `argument=#false` for a path that the server uses although no call names it, such as one given in an environment variable or on the command line.
6. **Allow child processes where they are needed.** Write `process { allow }` in the tools that start programs, or in `runtime` if the server does so when it starts.
7. **Check it.** `check` shows the processes and the permissions of each under `worker_plan`, and `plan` shows whether the server can be started here:

```sh
mcp-writ check --policy policy-v4.kdl
```

```sh
mcp-writ plan --policy policy-v4.kdl -- node /opt/mcp-server/server.js
```

Then call each tool once with harmless data. If you launch with `MCP_WRIT_POLICY_APPROVAL_SHA256`, compute it anew with `mcp-writ policy resolve`.

Instead of steps 2 to 4, you can have a draft written and copy your tools' rules into it:

```sh
mcp-writ generate-policy --policy-version 4 --output policy-v4.draft.kdl -- node /opt/mcp-server/server.js
```

## What behaves differently

| Up to version 3 | Version 4 |
|---|---|
| A path in `defaults.filesystem` may also be named in a tool call, unless the tool closes that | A path in `runtime` is never accepted as an argument |
| `allow none=#true` closes a tool that takes no path | Not needed. A tool without `filesystem` accepts no path, and calls that name none pass. Remove it |
| `mode="read"` on Linux also lets programs be run | On Linux only `mode="exec"` does. On every system it may not overlap a place that a tool may write |
| Child processes can be started | Refused without `process { allow }` |
| Under `deny host="*"`, a host that a tool allows must also be in `defaults.network` | The tool's own `allow` is enough, and it reaches the OS |
| A tool's paths reach the OS only on Linux | They do on Linux, macOS and Windows |
| A place inside an allowed folder cannot be denied | It can: `deny "/srv/data/secret"`, also with wildcards such as `deny "/srv/**/*.pem"` |
| An `allow` may have wildcards anywhere | Only a trailing `/**`. Write the folder itself |
| Versions 1 and 2: a later `allow` list replaces an earlier one | It adds to it, as in version 3. Write `replace=#true` to replace |
| Version 1: unknown entries in a tool are only warned about | Refused, as in versions 2 and 3 |

## When it is refused or does not work

| What you see | What to do |
|---|---|
| `'defaults.filesystem' is not part of policy version 4` | Step 3 |
| `its tools need different permissions, but 'workers' is not declared` | Step 4. The message lists the processes that `"split"` would give |
| `no single worker has only permissions that all others have too` | Add `control="tool name"` to `workers` |
| `(mode="exec") overlaps writable path` | Keep code and data in separate folders, or allow the code with `mode="read"` if it is only read |
| The server does not start, or ends at its first call | It may need a path when it starts. Allow it in `runtime`, or with `argument=#false` in the tools that use it |
| A tool no longer finds what another one left in memory | Each process has its own memory. Give both tools the same `worker="name"` |
| A tool cannot start a program | Step 6. `npx`, `uvx` and `uv run` start the server itself as a child; launch the server directly if you can |
| The destination of a tool cannot be limited | Not every system can do so. `plan` names what to write instead; see the table under [version 4](policy-authoring.md#policy-version4--per-worker-permissions-early) |
