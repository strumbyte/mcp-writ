# Publishing and releasing

This procedure covers source publication and binary releases. It does not
require publishing the crate to crates.io.

The source repository is [strumbyte/mcp-writ](https://github.com/strumbyte/mcp-writ).
Publish binary releases under this repository.

## Preparing a new repository

1. Copy the reviewed source tree, including dotfiles and `.github/`. Exclude
   `.git/`, `target/`, `.local/`, local environment files, and runtime audit logs.
   Start a fresh Git repository if the development history is not intended for
   publication. Copying the old `.git/` directory would also copy that history.
2. Set the final repository name and URL. Add `repository` and, if applicable,
   `homepage` to Cargo.toml. Use the destination repository for badges and
   releases; documentation inside the tree uses relative links.
3. Review the staged file list and diff. Keep the MIT license text and copyright
   notice. Review third-party license notices for the actual artifacts being
   distributed, including bundled binaries and container images.
4. Enable Actions and run CI, Platform tests, Container tests, Go MCP runtime
   compatibility, Linux tests, and MCP server verification on the intended
   commit. Set branch protection or rulesets for the checks required by the
   project; workflow files alone do not require them before merging.
5. Keep `SECURITY.md` in the published tree and confirm private
   vulnerability reporting is enabled on the destination repository
   (repository Settings → Advanced Security →
   Private vulnerability reporting),
   so the reporting channel it names actually exists.

`.local/` is for private backups and working notes and is ignored by Git and
excluded from Cargo packages. Do not upload a complete workspace ZIP without
checking its contents.

## Verification

Run the checks in [Development](development.md), then verify the package:

```sh
cargo package --locked --list
```

Review the package list for source, fixtures, user documentation, and LICENSE.
Private notes, audit logs, and build outputs must not appear. A cross-target
Clippy run checks compilation; it does not replace execution on Linux,
Windows, or macOS.

## Creating a binary release

1. Choose the release version and update Cargo.toml and Cargo.lock together.
   Write release notes describing user-visible changes and known limitations.
2. Commit the reviewed source and confirm all four verification workflows pass
   for that commit, including Docker and actual Go runtime execution. CI owns
   the hosted x86-64 Linux leg, including the namespaced mechanism e2e.
   Dispatch the Linux tests workflow on the same commit — it is the only check
   running on real AArch64 hardware — and the MCP server verification workflow,
   which exercises the pinned real MCP servers under the sandbox on all three
   OSes.
   Both are intentionally manual-only rather than Release workflow
   dependencies, so they must pass before the tag is pushed. The four
   verification workflows also run on branches only when dispatched, so
   dispatch them on this commit too rather than leaving them to the
   Release run — a failure found there arrives after the tag is public.
   Then run `bash scripts/release-preflight.sh` on the commit: it exits
   non-zero unless all six workflows have a successful run on that exact
   commit, and prints the run links to record. CI, Linux tests, and MCP
   server verification also run weekly on the default branch (PR-07):
   confirm the latest `schedule`-triggered run of each succeeded. Where
   it landed decides which evidence it stands for: on this commit it
   doubles as the workflow's exact-commit run — a green scheduled run
   on the `main` tip already satisfies the preflight when the tag is
   pushed there — while a green run on an ancestor or a descendant
   leaves the commit-level evidence to the dispatch verification above
   and does not block releasing an earlier default-branch commit. A
   failed latest scheduled run is superseded only once its cause has
   been investigated and found not to affect this release — the
   successful dispatch verification on this exact commit then stands
   in for it; an uninvestigated scheduled failure is not superseded.
   Per-test ownership of these workflows is listed in the
   [test matrix](test-matrix.md).
3. Push a matching `v<version>` tag when ready to publish. The tag commit must
   be reachable from the default branch, and the pusher must hold admin/maintain
   permission — the Release workflow's `release-gate` job checks both through
   the GitHub API and fails closed, so a tag on unmerged history or pushed by
   a non-maintainer cannot publish. The publish job also runs under the
   `release` environment: configure that environment with required reviewers
   so publication additionally waits for a recorded human approval. The
   Release workflow then runs verification before building the platform
   binaries and publishing archives. Pushing this tag triggers publication;
   an ordinary branch push does not.
4. Inspect the resulting archives and SHA-256 checksum files
   (`checksums-sha256.txt` for the archives, `runners-checksums-sha256.txt`
   for the embedded runners). Each archive must contain the CLI, a Linux
   runner for the matching architecture, LICENSE, SECURITY.md,
   policy.example.kdl, and the public documentation. The `windows-amd64` archive additionally
   carries `runners/mcp-secure-runner-windows-amd64.exe` — the Windows
   guest runner for Hyper-V-isolated Windows containers (a `crt-static`
   build, so it needs no MSVC redistributable on Server Core).
   It also carries `mcp-secure-runner.exe` and `mcp-writ-wsb-relay.exe` beside
   the CLI for the command-based Windows Sandbox backend. Build and update all
   three together; the host checks the runner version/capability and relay
   version/protocol markers. The Windows build job checks both guest binaries
   for redistributable imports, and the runner checksum file includes the relay.
5. Exercise the extracted CLI's `--version` and `--help` on the target OS. Test
   the packaged Linux runner with the intended container base image; build
   environment compatibility alone does not establish runtime compatibility.
   For the Windows runner, `cargo run --example pe_imports -- <path>` must
   report no redistributable imports.

The repository URL and remote workflow results depend on the destination
repository. Local source checks cannot confirm them.

## Distribution description check

Work through the pre-release checklist in the
[test matrix](test-matrix.md), which splits this check into two steps:

- Before the tag is pushed, compare the planned tag, repository URL,
  release version, and the asset names defined in the Release workflow
  against what README.md, README.ja.md, Cargo.toml, and this document
  describe.
- After the Release workflow publishes, verify the actual release and
  its published assets, and record the confirmation date and result in
  the checklist's record table. If anything is unpublished or
  unconfirmed, record that state rather than describing it as
  published.
