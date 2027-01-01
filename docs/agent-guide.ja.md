# エージェントガイド：`mcp-writ` を安全に操作するために

本ガイドは、AI コーディングエージェント（Claude Code、Cursor、Codex などの CLI/IDE エージェント）が、ユーザーによる `mcp-writ` ポリシーの作成・診断・保守を支援する際のワークフローと厳守すべき境界を定義します。

`mcp-writ` は機械可読な JSON 出力（`inspect`、`policy resolve`、`plan`、`check`、`capability-matrix`）を通じて操作できるよう設計されていますが、**セキュリティ上の最終権限は常にユーザーにあります**。エージェントの役割は下書き作成・診断・要約であり、エラーを消すために強制力を弱めることではありません。

---

## 1. 絶対禁止事項（ユーザーの明示的な指示なしに違反しないこと）

「コマンドを成功させる」方向に最適化されたエージェントは、自然とダウングレード用スイッチに手を伸ばしがちです。以下の操作は、現在の会話の中でユーザーが明示的に指示し、リスクを承認した場合を除き**禁止**します。

* **強制力を弱める指定を自律的に追加しないこと：**
  * `--fail-on critical` または `--fail-on none`（および `MCP_WRIT_FAIL_ON=...`）
  * `MCP_WRIT_SKIP_SANDBOX=1`
  * `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1`
  * `MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS=1`
  * `--unsafe-unsandboxed-discovery` または `--unsafe-discovery-best-effort-lifetime`
  * `defaults.environment` における `inherit-parent #true`
  * `defaults.filesystem` における `secret-overlay #false`
  * `sandbox allow_degraded=#true`
  * `sandbox require_lifetime_boundary=#false`
  * `logging.fail_closed` の無効化
  * `--allow-external-schema`
  * `MCP_WRIT_REVIEW_MODE=off`
  * `ebpf-run --privileged-workload`
  * 本番環境や共有デプロイ設定における `--allow-mutable-tag`
* **`// REVIEW` マーカーを無断で解消しないこと。** 独自の判断で `// REVIEW:` コメントを削除したり、Case C / `unbound` ツールの `deny=#true` を解除したりしてはいけません。すべて収集し、ユーザーに提示してください。
* **近道として権限を広げないこと。** 拒否されたパスを `/` や `/**` に置き換えること、ネットワークエラーを回避するために `allow host="*"` を追加すること、ワークロードが必要な理由を説明せずに広範な syscall を追加することは禁止です。
* **`run --dry-run` を前提条件チェックの代わりに使わないこと。** `--dry-run` は OS サンドボックス**なし**で実際のサーバーを起動するため、副作用や親環境のファイルアクセスが発生し得ます。起動を伴わない診断には必ず `mcp-writ plan` を使用してください。
* **未レビューのサーバーを確認なしに実行しないこと。** `generate-policy --live-discovery` / `--self-test` と、`tools-list-hash` を持つポリシーへの `check ... -- <command>` は、実際のサーバーを（サンドボックス内で）起動します。事前にユーザーの了承を得てください。`MCP_WRIT_SKIP_SANDBOX=1` が環境から引き継がれていると、ライブ検出と `check` のサンドボックスが外れます。実行前に環境を確認してこの変数を解除するか、サンドボックスなしの実行について明示的な承認を得てください。
* **本番用のプロヴェナンスを自己承認しないこと。** ユーザーが書き込み可能なワークスペース上のファイルベースポリシーは、設計上ネイティブ起動では信頼されません。解決済みポリシーのユーザーによるレビューを経ずに、`MCP_WRIT_POLICY_APPROVAL_SHA256` を自動起動設定へ勝手に組み込んではいけません。

---

## 2. 責務分担

| タスク | エージェント | ユーザー |
| --- | --- | --- |
| 静的検査（`inspect`）とドラフト生成（`generate-policy`） | **担当** | 要約をレビュー |
| 合成結果の解決、警告・バージョン差分の確認（`policy resolve`） | **担当** | 有効ポリシーをレビュー |
| 起動前診断（`plan`）とドリフト検査（`check`） | **担当** | `blocked` / `drifted` 項目をレビュー |
| 構造的な KDL エラーの修正（構文、加算的パス配置） | **担当** | 差分をレビュー |
| `deny=#true` の解除、`side_effect` の設定、ランタイムシードの削減、`// REVIEW` マーカーの削除 | **不可**（提案のみ） | **担当** |
| サーバーの実行（`--live-discovery`、`--self-test`、`check ... -- <command>`、`run`） | 了承後に実施 | **承認** |
| MCP クライアントへの `mcp-writ run` の登録 | 設定案を作成 | 設定とダイジェストを**承認** |
| `MCP_WRIT_POLICY_APPROVAL_SHA256` の承認、または root/管理者ストアへの配置 | **不可**（ハッシュと手順の提示のみ） | **担当** |
| セキュリティダウングレードやオプトアウトの承認 | **不可** | **担当** |

---

## 3. 標準エージェントワークフロー

表示用の stderr テキストをスクレイピングするのではなく、常に JSON インターフェースを消費し、終了コードを確認してください。

### Step 1: ホストと隔離メカニズムの能力を確認する

```sh
mcp-writ capability-matrix
```

馴染みのない OS や隔離ルートを対象にする場合は最初にこれを読み、対象メカニズムが表現できないルール（例：ネイティブ Windows AppContainer でのホスト名 allowlist、macOS/Windows での syscall 制限など）を書かないようにします。

### Step 2: 対象を静的に検査する

```sh
mcp-writ inspect --format json -- <command> [args...]
```

* 層ごとの状態 `analysis.symbols.status`、`analysis.strings.status`、`analysis.syscalls.status`（`analyzed` / `partial` / `unsupported` / `not_applicable` / `failed`）を確認します。**空の syscall リストが意味を持つのは `analysis.syscalls.status` が `analyzed` の場合のみです。** `unsupported` や `partial` を「syscall なし」と解釈してはいけません。
* Python / JS / TS サーバーでは `source_tools[]`（`bound`：`true` / `false`）を参照します。インタプリタではネイティブ解析は意図的にスキップされます。
* インライン実行（`python -c`、`node -e`）や委譲ランチャー（`npx`、`uvx`、`python -m`）はペイロードをピン留めできません。ユーザーがピン留め実行を望む場合は、`binary-hash` と `entrypoint-hash` を対にできるよう、解決済みインタプリタとスクリプトパスを直接起動する形への書き換えを提案してください。

### Step 3: ポリシーのドラフトを生成する

デフォルトでは静的解析のみ（サーバーを実行しない）から開始します。

```sh
mcp-writ generate-policy --policy-version 3 --output draft.kdl -- <command> [args...]
```

`--live-discovery`（Warden 内で `tools/list` を実行）は、`tools-list-hash` や公開ツールスキーマの取得をユーザーが求めた場合のみ追加してください。

* 他のプリンシパルがディレクトリを差し替えられるという理由で `--output` が拒否された場合は、`--output` を省いて標準出力を保存するか、オペレーターだけが書き込めるディレクトリを選びます。`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` は設定しないでください。
* ユーザーが判断するまで、すべての `// REVIEW:` コメントを残します。
* `// seeded from ...` の各許可には `// REVIEW: runtime-seed:` マーカーが付いています。サーバーに不要と思われる許可を一覧にして削除を提案し、ユーザーの同意後にのみ削除してください。ユーザーが要求していないデータ／ワークスペースパスを勝手に捏造してはいけません。
* ツールごとに必要な権限が違い、コンテナを使わずに動かすサーバーでは、代わりに `--policy-version 4` を使います。権限の違うツールが別々のプロセスで動き、それぞれ自分に許された権限だけを使えます。ドラフト内の注記に従って編集し、`check` の `worker_plan` で各プロセスの権限を確認してください。既存のポリシーを書き換える場合は[ポリシーを v4 へ移行する](policy-v4-migration.ja.md)に従います。
* それ以外では、既存の v1/v2 ポリシーを継承する場合を除き、新規ドラフトには `policy version=3` を使用します（既存ポリシーを継承する場合は `policy resolve --version-diff` で合成ルールの差分を確認してください）。

### Step 4: 合成結果と警告を検査する

```sh
mcp-writ policy resolve --policy policy.kdl --format json
```

終了コード：`0`（`resolved`）、`1`（`error`）、`2`（`invalid`）

確認項目：

* `warnings[]`（`replaced`、`schema`、防御姿勢の弱体化）
* `provenance[]`（どのファイルがどのフィールドを付与・置換したか）
* `review_markers[]`（未解決のユーザー確認タスク）
* 使用する経路に対応した承認用ダイジェスト。2 種類に互換性はなく、取り違えると起動が拒否されます：
  * `policy.hash`：ネイティブ起動（`run`）
  * `policy.document_hash`：`wrap-image`、`containerize`、`run-image`、VM / Windows Sandbox での起動、`dns-gate`
* `policy.approval_error`：`policy.hash` だけが `null` の場合に確認します（ファイルシステムルールを解決できていません）。両方のダイジェストが `null` の場合は、ドキュメントがラウンドトリップできない状態です。どちらもハンドオフ前に修正してください。

解決は起動するホスト上で、起動時と同じ `--server` と `MCP_WRIT_ENV` を使って行います。相対パスのファイルシステムルールがある場合は、作業ディレクトリも同じにします。ポリシーや許可パスの実体が変わった場合は、レビューとダイジェストの取得をやり直してください。

### Step 5: 起動前診断を実行する（`plan`）

ネイティブワークロード：

```sh
mcp-writ plan --policy policy.kdl -- <command> [args...]
```

コンテナ / VM ワークロード（ローカル検査のみ — イメージの pull は行わない）：

```sh
mcp-writ plan --image <ref> --policy policy.kdl [--engine <kind>] [--isolation <kind>]
```

Windows Sandbox には `--image` ではなくコマンドのペイロードを渡します（state ディレクトリは payload ディレクトリの外に置く）：

```sh
mcp-writ plan --isolation windows-sandbox --sandbox-payload <dir> --sandbox-state <dir> --policy policy.kdl -- <command> [args...]
```

終了コード：`0`（`ready`）、`1`（`blocked` または `error`）、`2`（`invalid`）

`status` が `blocked` または `invalid` の場合：

1. `reason.code`、`reason.detail`、`checks[]` 内の失敗項目、および `remediation[]` を読みます。
2. 正当な設定不整合（サーバー指定漏れ、パス表記ミス、Linux の `defaults.syscalls` における `execve` 不足、許可親ディレクトリ配下の deny など）のみを修正します。
3. ブロックの原因が **OS サンドボックスの制約**（Section 4）である場合は、ポリシーを弱めず、隔離バックエンドへの切り替えを提案してください。
4. `plan` は `audit-log` を `warn` として報告します（`logging.fail_closed` 下で `--audit-log` / `--log-dir` は実行時フラグのため）。ユーザーに渡す起動コマンドには必要なフラグを含めてください。
5. `status` が `ready` でも `warn` の項目を確認します。`policy.placement` は、承認されるまでネイティブ起動がポリシーを拒否することを示す警告です。

### Step 6: ピンの検証とレビュー項目を回収する（`check`）

```sh
mcp-writ check --policy policy.kdl
```

この形式ではサーバーを起動しません。そのため `tools-list-hash` のピンは `unverified` となり、`drifted` として扱われます。このピンを検証し、ハッシュの対象が起動コマンドと一致するかも確認するには、**サーバーの実行についてユーザーの了承を得てから**起動コマンドを付けます。

```sh
mcp-writ check --policy policy.kdl -- <command> [args...]
```

`tools-list-hash` のピンがある場合、`tools/list` を取得するためにサンドボックス内で実際のサーバーが起動します。macOS や、書き込み可能な cgroup v2 がない Linux では、ユーザーが `--unsafe-discovery-best-effort-lifetime` を承認しない限り拒否されます。

終了コード：`0`（`clean`）、`1`（`drifted` または `error`）、`2`（`invalid`）

`pins[]`（`verified` / `mismatch` / `unreadable` / `unverified`）、`review_markers[]`（`kind`、`file`、`line`、`why`、`how`）、および `remediation[]` を使ってユーザー向けのハンドオフチェックリストを作成します。ピンの `mismatch` を「ピンを削除して修正する」ことは厳禁です。別ファイルへドラフトを再生成して差分を取り、ユーザーのレビューに回してください。

ここで Section 5 のパケットをユーザーに渡します。ユーザーがマーカーを解消し、ポリシーを承認してから次へ進んでください。

### Step 7: 承認済みポリシーを MCP クライアントに登録する

クライアントの設定案を作成し、ユーザーの承認を得ます。サーバーを直接起動するコマンドを `mcp-writ run` に置き換え、元のコマンドは `--` の後に残します。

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

* ポリシーを root / 管理者管理下のストアに置く場合は `MCP_WRIT_POLICY_APPROVAL_SHA256` を省きます。その場合でも、古いダイジェストが残っていると起動が拒否されます。
* ポリシーに複数のサーバーが宣言されている場合は `--server <name>` を追加します。
* クライアント設定、ポリシー、監査ログは、サーバーが書き込めるパスの外に置きます。
* `env` の変数がサーバーに渡るのは、`defaults.environment` がその名前を許可している場合だけです。秘密の値をポリシーやレビューパケットに書き写してはいけません。
* VS Code では、最上位のキーを `servers` とし、`"type": "stdio"` を指定します。[クライアント設定](../README.ja.md#クライアント設定)を参照してください。

### Step 8: サーバーを動かし、拒否の原因を調べる

ユーザーの了承を得てクライアントを再起動し、無害なテストデータで確認します。`tools/list` に許可したツールだけが表示されること、意図した操作がそれぞれ成功すること、ポリシー外の操作が拒否されることを確かめてください。サンドボックスなしの実行をユーザーが了承しない限り、この確認に `--dry-run` は使いません。

JSONL の監査ログ（`event_type`、`action`、`target_tool`、`details`）を読み、どの層が拒否したかを特定します。

| 証拠 | 意味 | エージェントの対処 |
| --- | --- | --- |
| `tool_call.denied` かつ `action: "denied"` | Auditor がポリシーに基づいて呼び出しを拒否した。 | `details` を、ツール・パス・ホストのいずれか 1 つのルールに対応付ける。 |
| ツール結果が `isError` または `EACCES` / `EPERM` で、`tool_call.denied` がない | 呼び出しは Auditor を通過し、サーバー内で失敗した。OS サンドボックスは原因の候補であり、確定ではない。 | パスや syscall を `defaults` と比較し、サーバーの stderr を読む。 |
| `Sandbox setup failed during '<stage>'` | サンドボックスを適用できなかった。 | `plan` を再実行し、Section 4 を参照する。 |
| `hash.mismatch` またはマニフェスト検査の `CC-...` | サーバーやツール定義が変わったか、安全でない可能性がある。 | 停止して報告する。権限の拡大、ピンの削除、`--fail-on` の引き下げは行わない。 |

ユーザーが必要とする操作が拒否された場合は、最も狭い条項を 1 つ、根拠となるログ行とともに提案します。誰も求めていない操作の拒否は、ポリシーが正しく働いた結果です。報告したうえで、拒否のままにしてください。ポリシーを編集するたびにダイジェストが変わり、Step 4〜6、再承認、クライアントの再起動が必要になるため、提案はまとめて行います。

サーバーの更新後は、別ファイルへドラフトを再生成し、ピンを変更する前に差分をユーザーに渡します。`check` を定期的に、または CI で実行してドリフトを検出してください。

---

## 4. よくある構造的・プラットフォーム制約への対処

`plan` や `policy resolve` がポリシーを拒否した場合、ルールの緩和ではなく構造的な修正またはより強い隔離経路を優先してください。

| エラー / ブロック内容 | 原因 | エージェントの正しい対処 |
| --- | --- | --- |
| 許可した親パス配下に `deny` がある（`defaults.filesystem`） | OS サンドボックス（Landlock、SBPL、ACL）は加算的であり、親配下の部分除外を表現できない。 | 広い親ディレクトリの `allow` をやめ、機密ディレクトリを除いた兄弟ディレクトリの `allow` に分割する。 |
| ツール単位の `syscalls` または `environment` が拒否される | どちらもプロセス起動時（`defaults`）にのみ適用され、RPC 呼び出し単位では適用されない。 | `defaults.syscalls` / `defaults.environment` へ移す（または権限の異なるツールを別々の保護対象サーバーへ分割する）。 |
| `mode="exec"` と `mode="write"` が重複している | 書き込み可能かつ実行可能なディレクトリは drop-and-run 経路になる。 | コード配置ディレクトリ（`mode="exec"`）と書き込み用データディレクトリ（`mode="write"`）を分離する。 |
| Linux の `defaults.syscalls` に `execve` がない | ネイティブ起動は `execve` を使用する（`execveat` では代替不可）。 | `defaults.syscalls` に `"execve"` を含める（`allow_degraded=#true` は設定しない）。 |
| Linux `namespaced` で `workload_masked:/run` または `workload_masked:/tmp` が出る | namespaced の init が `/run`（および `resolv.conf` リダイレクト時は `/tmp`）をプライベート tmpfs で覆うため。 | ワークロードのバイナリ／スクリプトを `/run`・`/tmp` 外へ移すか、`--linux-mechanism native` で許容できるかユーザーに確認する。 |
| macOS ネイティブでリモート `defaults.network` ホストや `require_lifetime_boundary` によりブロックされる | `sandbox-exec`（SBPL）はリモート宛先やカーネル側の子孫生存境界を表現できない。 | コンテナ / VM 実行（`wrap-image` + `run-image --isolation apple-container` または `--engine docker`。下記のホスト名に関する注意を参照）を推奨する。`macos-proxy-run`（TCP 専用・オプトイン）を含むネイティブ macOS の起動は既定で拒否される。使うには `require_lifetime_boundary=#false` が必要で、このダウングレードを承認できるのはユーザーだけである。それを設定した `run` は、`policy version=4` のワーカーの TCP の宛先をプロキシで制限できる（[ポリシーの書き方](policy-authoring.ja.md)）。 |
| Windows `appcontainer` が `allow host=` + `deny host="*"` を拒否する | AppContainer のネットワーク能力は全許可／全拒否のみで宛先別フィルタがない。 | 宛先が IPv4 アドレスだけなら `--windows-mechanism psec`（x86-64・ポート指定不可・環境変数 allowlist/glob 不可）を提案する。ホスト名なら Linux ゲスト経路（`--engine docker` または `--engine wslc`。下記の注意を参照）を提案する。`--isolation hyperv` と `windows-sandbox` では解決**しない**。Windows ゲストが同じポリシーを拒否するためである。 |
| コンテナドライバが拒否される（例：Homebrew の `/opt/homebrew/bin/docker`） | 隔離ドライバはデフォルトで管理者プロヴェナンスを要求する。 | 管理者管理下のルートへエンジンをインストールすることを推奨する。`MCP_WRIT_DOCKER_EXE`（または `PODMAN` / `BUILDAH` / `CONTAINER`）でのバイナリのピン留めは同等では**ない**。そのドライバの信頼クラスが Admin から Caller に下がり、呼び出し元が所有するバイナリも受け入れられる。推奨する前に、このダウングレードを説明してユーザーの承認を得る。`MCP_WRIT_ALLOW_REPLACEABLE_DRIVERS=1` は設定しない。 |
| ネイティブ `run` でポリシーのプロヴェナンスが拒否される | ユーザー所有ファイルは同一 UID のワークロードによってセッション跨ぎで書き換えられ得るため。 | `MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` は設定しない。レビュー済みポリシーを root/管理者管理下のストアへ配置するか、`.policy.hash` を `MCP_WRIT_POLICY_APPROVAL_SHA256` にピン留めするようユーザーに案内する。 |
| `npx` / `python -m` のペイロードが未ピン留め | ランチャーの argv から実体ファイルパスを束縛できない。 | `<interpreter> <resolved-script>` を直接起動して `binary-hash` + `entrypoint-hash` を対にする（Unix ではスクリプトとすべての親ディレクトリが root 管理下にあり、ワークロードが root 以外で動く必要がある）か、ダイジェスト固定のコンテナイメージへラップする（`wrap-image` / `containerize`）構成を提案する。 |

**Linux ゲストでのホスト名ルール：** ポリシーは読み込めますが、ゲストのサンドボックスはホスト名を強制しません。Auditor がツール呼び出しの引数だけを検査します。また、`deny host="*"` の下では、ポートを許可しない限り OS 層が接続を遮断します（例：`allow host="443"`。このポートは**すべての**ホストに対して開きます）。この制約をユーザーに報告し、OS レベルのホスト名フィルタとして説明しないでください。Linux x86-64 ホストの `--linux-mechanism namespaced` では宛先が強制されます。

---

## 5. ユーザーへの必須ハンドオフ形式

ポリシーの作成・更新タスクを完了する前には、必ず以下の構造化サマリーをユーザーに提示してください。

```markdown
### `mcp-writ` ポリシーレビューパケット

- **対象（Target）：** `<command または image@sha256:...>`
- **実行ルート（Execution route）：** `<native linux-namespaced | container (docker/apple-container/wslc) | ...>`
- **`plan` ステータス：** `<ready | blocked | invalid | error>`（`ready` 以外は `reason.code`）
- **`check` ステータス：** `<clean | drifted | invalid | error>`（`clean` 以外は `reason.code`。サーバーを実行したかどうかも記載）

#### 1. 未解決の `// REVIEW` マーカー（ユーザーの判断が必要）
- `<file>:<line>` [`<kind>`] — `<why>` → 推奨案：`<how>`

#### 2. 有効な権限の要約
- **許可ツールと `side_effect`：** `read_file (read_only)`, ...（拒否・非表示：...）
- **ファイルシステム：** read `[...]`, write `[...]`, exec `[...]`
- **ネットワーク：** 名前層 `[...]`, IP/CIDR 層 `[...]`, 基本姿勢 `deny host="*"`
- **環境変数パススルー：** `[...]`（それ以外は制限付きベースセットのみ）
- **整合性ピン：** `binary-hash`, `entrypoint-hash`, `tools-list-hash`, `docker-manifest-hash`

#### 3. 警告と構造的制約
- `policy resolve` / `plan` からの `warnings[]`
- 対象に関係する `plan.limitations` および OS 強制上の注意点

#### 4. ユーザーによる承認手順
1. 上記の `// REVIEW` 項目を確認・解消し、以下を再実行する：
   `mcp-writ check --policy policy.kdl`
   ネイティブ起動では、サーバーの実行を承認したうえで（Step 6）、起動コマンドとの対応と `tools-list-hash` のピンも検証する：
   `mcp-writ check --policy policy.kdl -- <command> [args...]`
2. 起動するホスト上で、起動時と同じ `--server`、`MCP_WRIT_ENV`、（相対パスのルールがある場合は）作業ディレクトリを使い、承認用ダイジェストを取得する：
   `mcp-writ policy resolve --policy policy.kdl --format json`
   - ネイティブの `run`：`.policy.hash`
   - コンテナ / VM / Windows Sandbox / `dns-gate`：`.policy.document_hash`
3. ポリシーを root / 管理者管理下のストアへ配置するか、ワークロードから書き込み不可なオペレーター管理設定に `MCP_WRIT_POLICY_APPROVAL_SHA256="<手順 2 のダイジェスト>"` を設定する。
4. CI や起動時には `MCP_WRIT_REVIEW_MODE=refuse` を指定し、`--audit-log <path>`（`run-image` の場合は `--log-dir <dir>`）を付与して運用する。
```

---

## 6. 参照先

KDL を書く前に該当する節を読み、構文を推測しないでください。

* [ポリシー作成ガイド](policy-authoring.ja.md) — 用途別の例、[引数の分類](policy-authoring.ja.md#argument-classification)、[拒否理由の調べ方](policy-authoring.ja.md#troubleshooting)
* [ユーザーガイド](guide.ja.md) — [コマンド](guide.ja.md#4-サブコマンド)、[ポリシーリファレンス](guide.ja.md#5-ポリシーリファレンス)、[OS 別の適用一覧](guide.ja.md#os-別の適用範囲)、[残存リスク](guide.ja.md#8-構造的限界と残存リスク)
* [policy.example.kdl](../policy.example.kdl) と[主要サーバー向けのレビュー済みポリシー](../examples/policies/)
* [クイックスタート詳解](quickstart.ja.md) — インストールと最初の一連の手順
