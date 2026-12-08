# RF-T00 棚卸し・保証対応表・M8 基準 (run-20261207-01)

## 1. 実施環境と差分

- 実装開始時HEAD: `186dc18062e1b650366125aa512a0cfa46999c08` (`git status --short --branch`: `## refactor-202611-RF-T00...origin/refactor-202611-RF-T00`)。開始時の未コミット差分はなし（`git-diff*.stdout` は空）。このrunの `.local` 証跡はgitignore対象であり、測定対象の製品・テストコードは変更していない。
- OS/architecture: Windows-11-10.0.26300-SP0 / AMD64。target triple/host toolchain: `x86_64-pc-windows-msvc`、rustc/cargo 1.99.0 (`rust-toolchain.toml`)。runner: ローカルWindows host、`CI`/`GITHUB_ACTIONS` は未設定。
- features: 登録一覧は default と `fuzzing` を別取得。M8 clean compileも同じ2系統。warm実行は default feature。`MCP_WRIT_REQUIRE_*` はwarm測定プロセスでは全て未設定（skipを失敗へ変えないローカル基準）。
- fixture依存: `py` 3.12.10、node v24.11.1、npm 11.6.2、git 2.52.0、docker CLI 29.7.2、rustc 1.99.0、wslc 3.0.5.0を検出。`python` コマンドはWindowsApps aliasが先に来て版数を正しく返さないが、テストのWindows fixtureは `py` / staged runtimeを使う。詳細は `environment.json`。
- 測定用 `CARGO_TARGET_DIR`: compileは専用の空dir `target/rf-t00-m8-default-clean2-20261207-01` / `target/rf-t00-m8-fuzzing-clean2-20261207-01`。warm実行は事前build済みの `target/rf-t00-m8-default-20261207-01`。既存のユーザー用 `target` は削除していない。

## 2. target・登録名の棚卸し (`--list`; 実行成功数ではない)

| features | total | unit | integration | target sections | 0件target | 生データ |
|---|---:|---:|---:|---:|---|---|
| default | 3533 | 2774 | 759 | 44 | `bin:mcp-secure-runner`, `bin:mcp-writ-wsb-relay`, `audit_reopen_e2e`, `ebpf_e2e`, `linux_mechanism_e2e`, `macos_proxy_e2e`, `unotify_e2e` | `raw/list-default.stdout` |
| fuzzing | 3537 | 2778 | 759 | 44 | `bin:mcp-secure-runner`, `bin:mcp-writ-wsb-relay`, `audit_reopen_e2e`, `ebpf_e2e`, `linux_mechanism_e2e`, `macos_proxy_e2e`, `unotify_e2e` | `raw/list-fuzzing.stdout` |

`fuzzing` で増える4件: `fuzz::tests::dns_round_trip_smoke`, `fuzz::tests::drain_frames_recovers_oversize`, `fuzz::tests::drain_lines_fails_fast`, `fuzz::tests::jsonrpc_line_handles_garbage_and_valid`。target別一覧は `target-inventory.md`、機械データは `inventory-analysis.json`。

- common KDL 9ケースは **26 target × 9 = 234 登録**。対象target: `apple_container_vm_e2e`, `container_e2e`, `containerize_e2e`, `denial_audit_e2e`, `denial_classification`, `diagnostics_e2e`, `dns_gate_e2e`, `environment_e2e`, `hyperv_vm_e2e`, `integration`, `kata_vm_e2e`, `kdl_policy_e2e`, `manifest_fixtures`, `mcp_wire_e2e`, `path_resolution_e2e`, `plan_report_e2e`, `policy_check_e2e`, `protocol_versions`, `real_servers_e2e`, `tool_enforcement_e2e`, `windows_isolation_e2e`, `windows_probe_e2e`, `windows_sandbox_vm_e2e`, `workload_hash_e2e`, `wrap_image_e2e`, `wslc_container_e2e`。
- Windowsで0件になるOS-gated integration targetは `audit_reopen_e2e` (unix), `ebpf_e2e`/`linux_mechanism_e2e`/`unotify_e2e` (linux), `macos_proxy_e2e` (macos)。unit binの `mcp-secure-runner`/`mcp-writ-wsb-relay` も0件登録。これらはskipではなくcfgまたはtest無しによる登録0件。
- `cargo metadata` の integration targetとworkflowの明示 `--test` 突合せでは、workflow直接列挙に無いtargetは `apple_container_vm_e2e`, `denial_classification`, `ebpf_e2e`, `hyperv_vm_e2e`, `kata_vm_e2e`, `windows_isolation_e2e`, `wslc_container_e2e`。このうちVM系は `scripts/validate-*` 経由、 `ebpf_e2e` はmanual privileged Linuxの説明がtest matrixにある。**`denial_classification` だけは現行workflow列挙にもtest matrix ownership行にも見つからない**。このtargetの10登録のうち9件はRF-T01で削除/移動予定のcommon KDL重複なので、削除候補を含むtargetのCI ownerが未特定であり、RF-T00完了条件はこの点で未充足である。詳細は `denial-classification-owner-review.md`。
- skip/ignore/early return条件の生grep: `raw/skip-conditions.stdout`。workflow selectorの生grep: `raw/workflow-selectors.stdout`。

## 3. 保証対応表

本文: `guarantee-map.md`。72件のInspector移動候補、common KDL 9件、trajectory/no-op完全重複、schema修正済み保証、self-test固有入力、elf fixture builderを旧target・テスト名単位で対応付けた。`deny_tool_probe_does_not_need_a_child` はchecker label/detail差があるため保留、schemaは修正済みで保持、Inspector移行直後は削除なしとした。

## 4. 影響targetのwarm実行 (default features, Windows local, require gates unset)

| 目的 | command record | 結果 | wall | fixture rustc | raw |
|---|---|---|---:|---:|---|
| KDL重複登録の実行 | `warm-kdl-filter` | rc=0; pass=234; fail=0; ignored=0; SKIP診断=0; sections=44 | wall 11.588s | open_path rustc dirs=0 | `raw/warm-kdl-filter.stdout` |
| RF-T01確認target群 | `warm-t01-targets` | rc=101; pass=105; fail=1; ignored=0; SKIP診断=0; sections=3 | wall 9.589s | open_path rustc dirs=0 | `raw/warm-t01-targets.stdout` |
| policy_check単独 | `warm-policy-check-single` | rc=101; pass=42; fail=1; ignored=0; SKIP診断=0; sections=1 | wall 1.398s | open_path rustc dirs=0 | `raw/warm-policy-check-single.stdout` |
| 失敗test単独・project temp | `warm-policy-check-tools-list-rerun` | rc=101; pass=0; fail=1; ignored=0; SKIP診断=0; sections=1 | wall 3.056s | open_path rustc dirs=0 | `raw/warm-policy-check-tools-list-rerun.stdout` |
| 失敗test単独・system temp | `warm-policy-check-tools-list-systemtemp` | rc=101; pass=0; fail=1; ignored=0; SKIP診断=0; sections=1 | wall 1.027s | open_path rustc dirs=0 | `raw/warm-policy-check-tools-list-systemtemp.stdout` |
| trajectory lib filter | `warm-lib-trajectory` | rc=0; pass=38; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.282s | open_path rustc dirs=0 | `raw/warm-lib-trajectory.stdout` |
| apply_sandbox lib filter | `warm-lib-apply-sandbox` | rc=0; pass=2; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.246s | open_path rustc dirs=0 | `raw/warm-lib-apply-sandbox.stdout` |
| additionalProperties lib filter | `warm-lib-additional-properties` | rc=0; pass=12; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.238s | open_path rustc dirs=0 | `raw/warm-lib-additional-properties.stdout` |
| Inspector 72件 | `warm-inspector` | rc=0; pass=72; fail=0; ignored=0; SKIP診断=0; sections=3 | wall 0.47s | open_path rustc dirs=0 | `raw/warm-inspector.stdout` |
| self_test integration | `warm-self-integration` | rc=0; pass=5; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.465s | open_path rustc dirs=0 | `raw/warm-self-integration.stdout` |
| self_test lib filter | `warm-lib-self` | rc=0; pass=22; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.311s | open_path rustc dirs=0 | `raw/warm-lib-self.stdout` |
| open_path consumers combined | `warm-openpath-combined` | rc=0; pass=47; fail=0; ignored=0; SKIP診断=0; sections=4 | wall 6.163s | open_path rustc dirs=3 | `raw/warm-openpath-combined.stdout` |
| diagnostics単独 | `warm-diagnostics-single` | rc=0; pass=12; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 1.113s | open_path rustc dirs=1 | `raw/warm-diagnostics-single.stdout` |
| path_resolution単独 | `warm-path-resolution-single` | rc=0; pass=15; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 1.124s | open_path rustc dirs=1 | `raw/warm-path-resolution-single.stdout` |
| workload_hash単独 | `warm-workload-hash-single` | rc=0; pass=15; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 3.978s | open_path rustc dirs=1 | `raw/warm-workload-hash-single.stdout` |
| self_test単独 | `warm-self-single` | rc=0; pass=5; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.44s | open_path rustc dirs=0 | `raw/warm-self-single.stdout` |
| go_runtime_policy | `warm-go-runtime-policy` | rc=0; pass=7; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.281s | open_path rustc dirs=0 | `raw/warm-go-runtime-policy.stdout` |
| Linux専用go runtime lib filterをWindowsで実行 | `warm-go-runtime-linux-filter-windows` | rc=0; pass=0; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.256s | open_path rustc dirs=0 | `raw/warm-go-runtime-linux-filter-windows.stdout` |
| Windows sandbox lib tests | `warm-lib-windows-sandbox` | rc=0; pass=19; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 1.234s | open_path rustc dirs=0 | `raw/warm-lib-windows-sandbox.stdout` |
| tools-list carve lib filter | `warm-lib-carve` | rc=0; pass=10; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.336s | open_path rustc dirs=0 | `raw/warm-lib-carve.stdout` |
| container runner symlink lib filter | `warm-lib-runner-symlink` | rc=0; pass=1; fail=0; ignored=0; SKIP診断=0; sections=1 | wall 0.269s | open_path rustc dirs=0 | `raw/warm-lib-runner-symlink.stdout` |

注: `warm-go-runtime-linux-filter-windows` はpass=0/fail=0で、0件が成功ではないことを示す現状のWindows 0件呼出し。このfilterはRF-T05aの影響testなので、別途WSL2 Ubuntu上で同一filterを実行し、compile rc=0/55.271s、実行 rc=0/0.514s、1 passed/0 failed/3009 filtered outを取得した。Windows 0件結果は誤呼出しの証拠として保持するが成功数へ加えない。詳細は `linux-go-runtime-baseline.md`。`warm-policy-check-tools-list-*` はfilterが1件だけなのでpass=0/fail=1。

### warm実行で観測した失敗

`policy_check_e2e::check_tools_list_match_and_mismatch` は combined (42 pass/1 fail)、target単独、test単独、project temp/system tempのいずれでも `server closed stdout without responding` で失敗した。staged Python runtimeとfixture script自体は手動のinitialize応答を確認したが、sandboxed fetch経路はローカル環境で失敗している。RF-T00は製品修正を行わないため、原因未確定の baseline failure として raw logを残す。他の影響targetは rc=0。

## 5. M8 基準値

| 項目 | 値 | 条件 | 証跡 |
|---|---:|---|---|
| test compile/link default | 94.926s (rc=0) | 空の専用CARGO_TARGET_DIR、`cargo test --locked --tests --no-run`、dependency registryはhost既存cache | `raw/m8-clean-test-compile-default.stdout` |
| test compile/link fuzzing | 94.405s (rc=0) | 同上 + `--features fuzzing` | `raw/m8-clean-test-compile-fuzzing.stdout` |
| list default/fuzzing | 11.633s / 6.782s | build済みtargetで `--list`。実行ではない | `raw/list-default.stdout`, `raw/list-fuzzing.stdout` |
| warm実行 | 上表のselector別wall時間 | build済みtarget、default features、通常並列。一部単独targetあり | `raw/warm-*.stdout`, `raw/warm-*.summary.json` |
| fixture rustc起動 | combined open_path=3、diagnostics/path/workload単独は各1、self_test Windows=0 | `mcp_writ_open_path_build_*` kept dir数で計数。Linux専用builderはWindows未実行 | 各summary JSON |
| CI時間 | 下表 | GitHub Actionsの取得できた直近run。head SHAが測定HEADと一致しないものは一致しないと明記 | `ci-baseline.json`, `raw/ci-*.json` |

clean default測定の第1回は rustc ICE/STATUS_STACK_BUFFER_OVERRUN で rc=101、70.932s。失敗logは `raw/m8-clean-test-compile-default.attempt1-ice.stdout` に preserveし、第2回の空dir測定を採用した。失敗を成功へ読み替えない。

### CI baseline（直近取得分）

| workflow | run/event/SHA | conclusion | queue s | execution s | end-to-end s | job合計 s | jobs |
|---|---|---|---:|---:|---:|---:|---|
| ci.yml | 46785080849 / workflow_dispatch / `50f03896` | success | 0.0 | 242.0 | 242.0 | 238.0 | Test (Linux)=238.0s/success |
| linux-tests.yml | 47056638034 / workflow_dispatch / `43edfa55` | success | 769.0 | 270.0 | 1039.0 | 549.0 | Test (ubuntu-latest)=264.0s/success; Test (ubuntu-24.04-arm)=285.0s/success |
| platform-tests.yml | 46785090551 / workflow_dispatch / `50f03896` | failure | 0.0 | 311.0 | 311.0 | 466.0 | Test (macos-latest)=160.0s/failure; Test (windows-latest)=306.0s/failure |
| pr-checks.yml | 47795391759 / pull_request / `045f75e8` | success | 0.0 | 160.0 | 160.0 | 157.0 | Test (Linux)=157.0s/success |
| go-runtime.yml | 46785100326 / workflow_dispatch / `50f03896` | success | 0.0 | 334.0 | 334.0 | 451.0 | Go 1.25.4 (ubuntu-24.04)=126.0s/success; Go 1.25.4 (windows-latest)=325.0s/success |

CIはqueue・runner上execution・job合計を分けた。最新runはRF-T00測定HEAD `186dc180` ではなく、主に `50f03896` やPR headである。対象SHA一致の新規CIはtriggerしていない。週次scheduleの前回failureやrunner差を改善と読み替えない。

## 5b. Linux x86_64 container baseline

Docker `linux/amd64` / `rust:1.99.0-bookworm`（Docker Desktop/WSL2 kernel `6.18.58.1-microsoft-standard-WSL2`、rustc/cargo 1.99.0）で、HEAD `186dc180` の `git archive` を使って測定した。`MCP_WRIT_REQUIRE_*` は未設定。詳細は `linux-container/linux-container-baseline.md` と `linux-container/environment.json`。

- 登録inventory: default **3,844件**（unit 3,011 / integration 833）、`fuzzing` **3,848件**（unit 3,015 / integration 833）。0件targetは `bin:mcp-secure-runner`, `bin:mcp-writ-wsb-relay`, `macos_proxy_e2e`。common KDLは **29 target × 9 = 261登録**。target別は `linux-container/linux-target-inventory.md`。
- clean compile/link: default **98.541s**、`fuzzing` **107.202s**。list: **0.734s / 0.827s**。rawは `linux-container/raw/`。
- privileged container warm: KDL filter 261 pass、denial_classification 10 pass、RF-T01 target群 106 pass、Inspector 72 pass、self_test integration 6 pass、lib self_test 22 pass、go_runtime_policy 7 pass、Linux専用go runtime filter 1 pass。
- open_path fixture compile: combinedで4 entries（3 consumer fixture dirs + self_test Linux binary）、該当singleは各1。Node v22.23.5を入れたroot privileged runでは `workload_hash_e2e` 16/16 pass・skip診断0、combined 49 pass・skip診断1・openpath=4だった。combinedのskip診断1はrootがchmod-000を bypassする `child_eperm` の既知skipである。
- 同じchmod-000経路は、uid/gid 1000へdelegated cgroupを持つprivileged containerで `diagnostics_e2e` 14/14 pass・skip診断0、`path_resolution_e2e` 13/13 passを確認した。root用とnon-root用の実行identityを混ぜたまま1環境の成功とみなさない。
- 非privileged containerでは `/sys/fs/cgroup` がread-onlyで `self_test::v3_policy_self_test_still_spawns` が失敗した。このfailed attemptは環境制限の証拠として保持し、製品回帰とみなさない。root/non-root mixed ownershipの初回combined失敗も測定手順上のartifactとして破棄し、root-owned tempで再測定した値を採用した。

## 6. 未測定・制限

- Linux x86_64の全target登録一覧と影響selectorはDocker `linux/amd64` で取得済み。macOSとLinux aarch64の結果はなく、今回は別途作業として補完していない。0件表記は各実測OSでのcfg結果であり、他OS結果を補完していない。
- `MCP_WRIT_REQUIRE_*` を立てた必須ゲート実行はRF-T00 baselineでは実施していない。skipを失敗化するCI責任はworkflow/test matrixで記録済み。
- 全integration targetの総当たりwarm実行はVM/container/real-serverなどの外部依存があり、RF-T01〜T05aの影響selectorへ限定した。全体CI時間はGitHub Actionsの実runで補う。
- compile測定は依存crateのregistry cacheが既に温まったhost状態。dependency download時間は含まれない。並列度はcargo既定（12 logical processors）で、変更していない。
- `denial_classification` のCI owner不在は確定事実として記録済み。targetには削除/移動候補のcommon KDL 9件が含まれる。Actions利用枠が無いため、意図的な非CI判断と根拠を `denial-classification-owner-review.md` に記録してこの論点を解決済みとした。CI未実行は意図的状態であり、owner登録の最終判断はRF-T01の移行作業に帰属する。workflowへの追加は行わない。
- ローカル証跡は `.local/refactoring/RF-T00/run-20261207-01/` にあるが、`refactor-202611-RF-T00` headのPRは未作成（`gh pr list` 結果 `[]`）であり、レビューアーが参照できるPR artifact添付は未確認である。evidence項目は添付確認まで未完了。詳細は `pr-artifact-status.md`。
- 基準取得だけで製品保証が証明された扱いにしない。特に上記policy_check失敗は未解決のbaseline failureである。
