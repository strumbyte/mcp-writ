# クイックスタート詳解

README のクイックスタートを、版を固定した
`@modelcontextprotocol/server-filesystem` `1.0.0` で端から端まで実行する
手順です。簡略版では省いたサンドボックス有りの検査も含みます。
`/srv/mcp-data` はサーバーにアクセスさせるディレクトリに置き換え、Rust と
Node.js をインストールした環境の
[ソースチェックアウト](https://github.com/strumbyte/mcp-writ)で実行します。

## 1. インストール

```sh
cargo install --locked --path . --bin mcp-writ
npm install -g @modelcontextprotocol/server-filesystem@1.0.0
```

## 2. ホスト用ポリシーを書く

[レビュー済みの例](../examples/policies/filesystem.kdl)はサーバーのツール
一覧（`tools-list-hash`）とツールごとの規則をピンしていますが、ホスト固有の
パスは意図的に含んでいません。チェックアウト直下に `policy.kdl` を作成して
例を継承し、このホストの `defaults` — インタプリタの読み取りパス、データ
ルート、syscall 一覧（Node については実測値を `runtime/node.kdl` 経由で
例が継承済み）— を足します。

```sh
# このホストの node インストールとグローバルパッケージツリーを解決する —
# command -v node は shim/symlink を返すことがあるので、実体のバイナリへ
# 解決する
node_dir="$(dirname "$(readlink -f "$(command -v node)")")"  # 実 node bin ディレクトリ
node_prefix="$(dirname "$node_dir")"                          # インストールプレフィックス
npm_root="$(npm root -g)"                                     # グローバル npm パッケージツリー
# `readlink -f` は GNU です。macOS/BSD ではリンクを可搬的にたどってください:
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
        allow "$node_dir" mode="read"                    // 解決済みの node bin ディレクトリ
        allow "$node_prefix" mode="read"               // 解決済みの node プレフィックス
        allow "$npm_root" mode="read"                  // グローバル npm パッケージツリー
        allow "/usr/lib" mode="read"                   // 共有ライブラリ
        allow "/usr/bin" mode="read"                   // shim の shebang から exec される env
        allow "/lib" mode="read"
        allow "/lib64" mode="read"
        allow "/proc" mode="read"                      // V8/libuv が /proc/self/* を読む。`self` は自己解決 symlink のため Landlock では /proc 以下へ絞れない — 他プロセスの procfs 情報も読めるため、専用 OS ユーザーで隔離した検証用の例としてのみ許可すること
        allow "/dev/null" mode="write"                 // インタプリタが O_RDWR で開く
        allow "/srv/mcp-data" mode="read"              // サーバーに渡すデータルート
        secret-overlay #true
    }
    // 子プロセスの環境は起動規約の基本セット（PATH・一時ディレクトリ・
    // Windows システム変数）に制限されます — このノードが無くても既定で
    // そうです。宣言は制限を明示するためです。`inherit-parent #true` を
    // 宣言すると、シェルの環境すべて（認証情報を含む）がそのまま
    // サーバーへ渡され、その緩和は起動時に記録されます。`allow "NAME"` は
    // サーバーが実際に必要とする変数だけを列挙してください。
    environment {
    }
}
server "filesystem" {
    tool "read_file" { filesystem { allow "/srv/mcp-data/**" } }
}
EOF
```

例はパスを取るツールに空の許可リスト（`allow none=#true`）を設定して
います。`read_file` は上記の `allow "/srv/mcp-data/**"` 上書きでデータ
ルートを使えますが、上書きのないパスを取るツールは自分のデータ
ルートへの `allow` を追加するまで fail-closed のままです
（`list_allowed_directories` はパスを取らず、そのまま呼べます）。複数の
サーバーを定義したポリシーでは `--server <名前>` を指定してください。

### 起動用ポリシーを承認する

プロジェクト内の `policy.kdl` は起動ユーザー所有であるだけでは信頼
されません。Linux と macOS ではサンドボックス内ワークロードも同じ uid
で実行され、Windows では AppContainer ワークロードもそのユーザーの
SID を引き継ぐため、書込み可能なプロジェクトツリーへ以前のワーク
ロードが代替ファイルを置いた可能性を区別できないためです。レビュー
した exact policy に対し、effective digest をランチャー環境へ固定
します。このダイジェストは `policy.kdl` 本体と、`extends`/`include`・
`@file` スキーマ経由で取り込まれた内容を覆います。

```sh
# ワークロードの書込み許可の外にある、オペレーター専用ファイルへ1回だけ resolve します。
review_dir="${XDG_RUNTIME_DIR:-$HOME}/mcp-writ-review"
mkdir -p "$review_dir" && chmod 700 "$review_dir"
review_json="$review_dir/policy-review.json"
if ! mcp-writ policy resolve --policy policy.kdl --server filesystem --format json >"$review_json"; then
    echo "policy resolution failed; not approving it" >&2
else
    chmod 600 "$review_json" 2>/dev/null || true

    # 合成済み KDL、作業ディレクトリ、各パスの解決先、出所を確認します。
    jq -r '.kdl, (.policy | {trusted_root, filesystem, approval_error}), .provenance' "$review_json" | less

    # そのファイルが正常な resolve と有効なダイジェストを示す場合だけ承認します。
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

resolve と起動には同じ `--server`、`MCP_WRIT_ENV` を使います — ポリシーに相対
ファイルシステムルールがある場合に限り、同じ作業ディレクトリも必要です。
ポリシーやパスの解決先が変わったら — 相対ルールを持つポリシーでは作業
ディレクトリが変わったときも — 新しいスナップショットで
再承認してください。相対パスや差し替え可能なリンクを使うファイルシステムルールには、
オペレーター制御下のストアを使う場合もダイジェストが必要です。
ダイジェストを保存するランチャー/クライアント設定は、ワークロードが
書き込めるどのツリーにも置かないでください — 承認チャネル自体が
ポリシー権限です。代替となる配置はオペレーター制御下のポリシーストアで、
ファイルと置換チェーン上のディレクトリが Unix では root 制御下、Windows では
管理者制御下にあるものです。ただし Unix ネイティブ起動でストア単体に依存
できるのはワークロードが uid 0 で実行されない場合だけです — root ワーク
ロードは所有権の前提となる身分を共有するためです。その場合はダイジェストで
承認するか、ワークロードを非 root へ降格してください。この代替策を使う場合は、
古いダイジェストが優先されないよう先に `unset MCP_WRIT_POLICY_APPROVAL_SHA256` を実行してください。
コンテナ/VM エクスポート（`run-image`、`wrap-image`、`containerize`）と
`dns-gate` では、ホスト側で `.policy.document_hash` またはストアを検証します。
`MCP_WRIT_ALLOW_REPLACEABLE_PATHS=1` は、従来の user-owned source の
挙動を残す監査済み互換ダウングレードにすぎません。

## 3. ツール一覧の検出

`generate-policy --live-discovery` は Warden サンドボックス内でサーバー
を起動して（制限環境・deny-all の外向き通信・private TMPDIR・
コマンドツリーへの fs 許可・secret overlay）`tools/list` を
問い合わせ、検出した `tools-list-hash` を含む独立した草案ポリシーを
書き出します（`policy.kdl` は読み込みません）。
明示的なダウングレードは3通りあり、`--unsafe-unsandboxed-discovery`
は周囲の環境のまま実行します（未レビューのサーバーは使い捨ての
VM かコンテナの中に限定してください）。
`--unsafe-discovery-best-effort-lifetime` はサンドボックスを維持
したままカーネルの子孫プロセス寿命境界だけを外します — 子孫は
検出終了後も残り得て回収は best-effort に留まる、macOS /
writable cgroup v2 の無い Linux 向けのより狭い opt-out です。
`MCP_WRIT_SKIP_SANDBOX` は
OS サンドボックスと子孫プロセスの寿命管理を外し、制限環境と専用
TMPDIR は維持します — 残存する子孫プロセスは回収されないため、
後始末には当てにしないでください。

```sh
mcp-writ generate-policy --live-discovery --output policy.draft.kdl -- "$(command -v mcp-server-filesystem)" /srv/mcp-data
```

草案の `tools-list-hash` と `tool` ブロックを
`examples/policies/filesystem.kdl` のピン済みの値と比較してください。差が
あればサーバーのツール面が変わっているため、ポリシーの再レビューが必要
です。正式な照合は手順 6 で行われ、`run` が監査ログに `hash.verified`
を記録します。

`generate-policy` と `run` のどちらも、`mcp-server-filesystem` の裸名を
`PATH` 経由で解決し、npm の shim が指す `dist/index.js` がバインド
対象になります。shim を直接起動する場合、shebang の
`#!/usr/bin/env node` が選ぶ `node` はピンされず、`generate-policy` は
そのギャップを `// REVIEW:` コメントで記録します。インタプリタを
ピンするには JavaScript ファイルを `node` で起動してください —
`node <prefix>/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js`。
どちらの場合も、shim の shebang が起動時に `node` を `PATH` から
見つけられる必要があります。

## 4. 起動前診断

`plan` は制御計画と起動の前提条件を**サーバーを起動せずに**検査します —
spawn も live discovery もイメージ pull も、デーモンやホスト設定の
変更も行いません。

```sh
mcp-writ plan --policy policy.kdl -- mcp-server-filesystem /srv/mcp-data
```

終了 `0`/`ready` は計画を算出でき検査した必須前提をすべて満たすこと
（コマンド解決・ポリシーバインド・サンドボックスルールセット構築）
を意味します — 後続の `run` でしか満たせない要件（デフォルトの
`fail_closed` ログポリシーが要求する `--audit-log` など）は `warn` と
修復手順で示され、`ready` は阻害しません。`1`/`blocked` は不足している前提を示し、
`2`/`invalid` は入力またはポリシーの不正、`1`/`error` は診断または
`--report` 書き込みの失敗を意味します。いずれも機械可読な
`reason.code` と stderr の修復手順を伴います。`--report ./plan.json`
を付けると JSON 結果をファイルに保存できます（付けなければ JSON は
stdout へ — MCP セッションが無いので他の出力は混じりません）。

## 5. ガードをドライランする

dry-run は OS サンドボックスを無効にし、ポリシー違反を `observed` として
記録しつつ転送するため、検証用データを使ってください。

```sh
mcp-writ run --dry-run --policy policy.kdl --audit-log ./audit.jsonl -- mcp-server-filesystem /srv/mcp-data
```

Linux では、ポリシーに `binary-hash`・`entrypoint-hash`・`lockfile-hash` の
いずれかがあると（生成された草案には付きます）、ホスト上の dry-run はサーバーを
専用の PID 名前空間で動かし、セッション終了後にプロセスが残らないようにします。
`mcp-writ` 自体が強制終了された場合も同じです。
ファイル・ネットワーク・ユーザー ID はホストのままですが、その中では `sudo` などの
権限昇格は使えません。非特権のユーザー名前空間を許可していないホストでは、起動を
`pinned workload: …` で拒否します。その場合は `plan` と、サンドボックスありの
`run` で確認してください。

クライアント（または JSON-RPC スクリプト）をこのコマンドに向けると、許可
ルート配下の `read_file` は成功して `tool_call.allowed` と記録され、
`/tmp/hello-denied.txt` のような範囲外のテストファイルは転送されますが
`tool_call.denied`（`action="observed"`）として記録されます。

## 6. サンドボックス有りの検査

`check-server` はまず `server/discover` でサーバーのプロトコル世代を
確認し、交渉した世代のハンドシェイク + `tools/list` を OS
サンドボックスを有効にした状態でガード越しに再生します。`--call` を
付けると `tools/call` を 1 件追加します。

```sh
scripts/check-server.sh --policy policy.kdl -- mcp-server-filesystem /srv/mcp-data

# データルート配下にマーカーファイルを作り、許可される呼び出しを試す
scripts/check-server.sh --policy policy.kdl \
  --call '{"name":"read_file","arguments":{"path":"/srv/mcp-data/marker.txt"}}' \
  -- mcp-server-filesystem /srv/mcp-data
```

セッションの制御実績を残すには `run` に `--report` を付けます — 計画・
コントロール単位の観測（`verified`/`partially_applied`/`skipped`/
`unknown`/`failed`）・最終 `result` を 1 つの JSON ファイルに書き出し
ます。ファイルは起動ごとに上書きされ、出力先はサーバー起動前に検証
され、レポート JSON が stdout に混入することはありません（stdout は
JSON-RPC のみ）。レポートの `launch_id` はその起動の監査イベントの
`correlation_id` と一致します。

```sh
mcp-writ run --policy policy.kdl --audit-log ./audit.jsonl --report ./launch.json -- mcp-server-filesystem /srv/mcp-data
```

各段が PASS し、監査ログに `hash.verified`（details は
`tools-list-hash verified` — `tools/list` のピン照合）が記録されることを
確認してください。このポリシーは起動対象のハッシュ
（`binary-hash`/`entrypoint-hash`）を持たないため、起動対象の
`hash.verified` は記録されません。`--call` を付けた場合は
`tool_call.allowed` も記録されます。
Landlock ABI V1 のみのカーネルでは、ポリシーに
`sandbox allow_degraded=#true` がないとサンドボックス有りの段が
fail-closed で起動を拒否します（「[注意点](#注意点)」参照）。拒否された
呼び出しは JSON-RPC エラーとして返り、`check-server` はそれを段の失敗と
して数えるため、拒否の観察は dry-run またはクライアントセッションで
行ってください。

## 7. Windows

Windows では npm の shim は解析入力として使えず、AppContainer 下ではこの
パッケージの symlink 構造で Node の `fs.realpath` が失敗するため、この
検証手順は `node` 経由で起動し、同梱の realpath スタブを preload します。
このスタブは検証用の補助であり、デプロイ手順ではありません —
`fs.realpath` の置き換えはサーバー自身の symlink エスケープ検査を
無効にし、下のポリシーもデータルート以外（node のプレフィックス、
パッケージツリー、チェックアウト）への OS レベルの読み取りを許可して
います。スタブの使用は検証環境に限定してください。スタブ無しで
サンドボックス付きデプロイができるかは未検証です — symlink を含まない
パッケージ配置（例: 実ディレクトリにコピーした `dist/` ツリー）なら
サーバー自身の検査が `fs.realpath` の解決先を調べられる可能性は
ありますが、AppContainer 下では全パスで EPERM を返すため、スタブ無しの
サンドボックス起動はエンドツーエンドで確認されておらず、現時点では
デプロイ形として案内しません。

手順 2 の `policy.kdl` は Linux パスのみを許可するため、先に Windows 用の
`policy.kdl` を作成します。`/` を使うと KDL のバックスラッシュのエスケープを
避けられます。`nodeDir` はインストール済みのプレフィックス（例:
`C:/Program Files/nodejs`）に解決されます。

```powershell
$nodeDir = (Get-Command node).Source | Split-Path -Parent
$pkgDir = "$env:APPDATA\npm\node_modules" -replace '\\','/'
$workDir = $PWD.Path -replace '\\','/'
$policy = @"
policy version=1
extends "examples/policies/filesystem.kdl"
defaults {
    filesystem {
        allow "$($nodeDir -replace '\\','/')" mode="read"  // node のインストールディレクトリ
        allow "$pkgDir" mode="read"                        // サーバーのパッケージツリー
        allow "$workDir" mode="read"                       // チェックアウト直下: 子プロセスの cwd と realpath スタブ — チェックアウト全体が読み取り対象
        allow "C:/mcp/data" mode="read"                    // データルート
        secret-overlay #true
    }
}
server "filesystem" {
    tool "read_file" { filesystem { allow "C:/mcp/data/**" } }
}
"@
[IO.File]::WriteAllText("$PWD\policy.kdl", $policy)
```

`$workDir` の許可は意図的に広く取っています — 子プロセスの作業
ディレクトリがチェックアウトであり（AppContainer は許可のない cwd での
起動を拒否します）、realpath スタブが `tests/fixtures/real_servers/node`
配下にあるため、チェックアウト全体が OS レベルで読み取り可能になります。
絞り込む場合は `win-realpath-stub.cjs` を専用ディレクトリにコピーし、
`check-server.ps1` をそのディレクトリから実行して、`$workDir` の
代わりにそのディレクトリだけを許可してください。チェックアウト外から
実行するため、スクリプトはチェックアウト基準の絶対パス
（`C:\path\to\mcp-writ\scripts\check-server.ps1`）で呼び出し、
`--require` にはスタブコピーの絶対パスを指定します。`policy.kdl` は
チェックアウトに置いたまま `-Policy` に絶対パスを渡してください —
`extends` はポリシーファイル基準で解決されるため、ポリシーを専用
ディレクトリに移す場合は `examples/policies/` ツリー（`runtime/` を
含む）のコピーも必要です。

その後、Windows の起動形で診断・検出・ドライラン・検査を実行します
（`plan` は何も spawn せずに、サンドボックス層が構築する
AppContainer 許可 intent を報告します）。

```powershell
mcp-writ plan --policy policy.kdl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
mcp-writ generate-policy --live-discovery --output policy.draft.kdl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
mcp-writ run --dry-run --policy policy.kdl --audit-log .\audit.jsonl -- node "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
scripts\check-server.ps1 -Policy policy.kdl node --preserve-symlinks-main --preserve-symlinks --require (Resolve-Path tests\fixtures\real_servers\node\win-realpath-stub.cjs).Path "$env:APPDATA\npm\node_modules\@modelcontextprotocol\server-filesystem\dist\index.js" C:\mcp\data
```

## 8. VM 隔離バックエンド（任意）

採用された各バックエンドは明示的に選択し、検証済みの前提条件を持つ環境でのみ動作します — 範囲の限定は[対応表](guide.ja.md#実行方式と対応状況)を参照してください。流れはどの方式でも同じです: まず `plan`（何も起動しません）、次に `--report` 付きで起動して結果を記録します。

### Kata（Linux ホスト）

dockerd に `kata` runtime が登録され、`/dev/kvm` と `/dev/vhost-vsock` が存在することが前提です。ワークロードイメージは事前に `wrap-image` でラップし、digest 固定しておきます。

```sh
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation kata --policy policy.kdl
mcp-writ run-image --isolation kata --log-dir ./logs --report ./launch-report.json my-server-secured@sha256:<digest>
```

レポートの `isolation` レコードは `configured="kata"`、`verified="kata"`、`unit="vm"` になるはずです。runtime 未登録やデバイス不足の場合、通常コンテナへのフォールバックではなく `plan` が `blocked` を返します。

### Apple `container`（macOS 26+ Apple Silicon）

`container system` が稼働していることと、`container build` でビルドした linux/arm64 イメージが前提です — このバックエンドでは `wrap-image` はビルド手順ではありません。

```sh
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation apple-container --policy policy.kdl
mcp-writ run-image --isolation apple-container --log-dir ./logs --report ./launch-report.json my-server-secured@sha256:<digest>
```

`isolation` レコードは同様です（`verified="apple-container"`、`unit="vm"`）。Apple Silicon 以外のホストや Linux 以外のゲストはエミュレートせず拒否します。

### Hyper-V（Windows x86-64）

Windows コンテナモード（`OSType=windows`）の docker エンジンと Hyper-V スタックが前提で、記録された OS ビルドがホストを超えない digest 固定の windows/amd64 イメージが必要です。Windows ベースイメージを使うと `wrap-image` は自動的に Windows ゲスト用のバリアントを生成します。

```powershell
mcp-writ plan --image my-server-secured@sha256:<digest> --isolation hyperv --policy policy.kdl
mcp-writ run-image --isolation hyperv --log-dir .\logs --report .\launch-report.json my-server-secured@sha256:<digest>
```

デーモンが適用した隔離はワークロードを信用する前に読み戻されるため、process isolation への暗黙の代替は拒否されユニットが破棄されます。

### Windows Sandbox（Windows x86-64、対話セッション）

`windows-sandbox` はコマンドペイロードを対象とする `run` の方式で、`run-image` では拒否されます。ID ベースの Store `wsb` CLI、対話ログオン、既存 Sandbox が無いことが前提です。

```powershell
mcp-writ plan --isolation windows-sandbox --sandbox-payload .\payload --sandbox-state .\state --policy policy.kdl -- server.exe
mcp-writ run --isolation windows-sandbox --sandbox-payload .\payload --sandbox-state .\state --policy policy.kdl --report .\state\launch.json -- server.exe
```

監査とレポートは `--sandbox-state` 配下に残ります（`--audit-log` は使いません）。対応する `mcp-secure-runner.exe` と `mcp-writ-wsb-relay.exe` を CLI と同じ場所に置くか、`--sandbox-runtime` でディレクトリを指定してください。

## 9. Windows の条件付き機構（任意）

いずれも*条件付き*で採用された機構で、Windows 11 25H2
（26200.9457）x86-64 でのみ検証済みです — 範囲の意味は
[対応状況](guide.ja.md#実行方式と対応状況)を参照してください。

### WSL Containers エンジン（`--engine wslc`）

既定の `container` 隔離は Docker の代わりに WSL Containers 上でも動かせ
ます — ユーザーごとの WSL セッション VM 内の Linux コンテナです。WSL
≥ 2.9.3 と `wslc` の解決（`C:\Program Files\WSL\wslc.exe` または
`MCP_WRIT_WSLC_EXE` — ドライバー解決に PATH は使われない）、対話ログオン、linux/amd64 の digest
固定イメージが前提です。選択は常に明示的です — 自動検出では選ばれず、
docker/podman の暗黙の代替にもなりません:

```powershell
mcp-writ wrap-image --engine wslc --policy policy.kdl my-mcp-server:latest
mcp-writ run-image --engine wslc --allow-mutable-tag --policy policy.kdl --log-dir .\logs --report .\launch-report.json my-mcp-server-secured:latest
```

レポートは `engine="wslc"`、`substrate="container"`、`unit="container"`
を記録します — セッション VM は配管であり、隔離境界ではありません。
下限未満の WSL や `wslc` 不在では、別エンジンへのフォールバックでは
なく `plan`/`run-image` が拒否します。

### PSEC（`--windows-mechanism psec`）

AppContainer 層を ProcessSecurityEnvironment v1.0 のセキュリティ環境
（ファイルシステム許可/拒否 + IPv4 egress 規則）へ置き換えるネイティブ
`run` 機構です。ワイヤ契約が preview 文書段階の間は opt-in のままです:

```powershell
mcp-writ plan --windows-mechanism psec --policy policy.kdl -- C:\path\server.exe
mcp-writ run --windows-mechanism psec --policy policy.kdl --report .\launch.json -- C:\path\server.exe
```

起動ごとにホスト契約の probe を実行し、非対応ビルドでは拒否します —
AppContainer へのフォールバックはありません。表現できるポリシー範囲は
狭くなります（環境変数の名前指定許可不可、グロブ不可、宛先は IPv4 の
み、inbound/HTTP 不可）。表現不能なポリシーは劣化せず読み込み時に拒否
されます。詳細と制約: [Windows 隔離評価](validation/windows-isolation.md)。

## 10. Linux の egress 機構（`--linux-mechanism`）

Linux ネイティブの `run`/`plan` では `--linux-mechanism` が OS の egress
強制方式を選びます。`auto`（既定）は、起動時の capability probe が通り
ポリシーを完全に満たせるとき **namespaced** 経路 — userns+netns+mountns
+pidns のサンドボックスで、唯一の egress が TCP/UDP の宛先 IP・ポートを
強制する TUN 供給ユーザ空間プロキシと内蔵 DNS ゲート — を優先します。
それが不可能な場合、`auto` は native（Landlock+seccomp）が要求を満たす
ときだけそれを選び、どちらも満たせなければ起動を拒否します。
`namespaced`・`native` は経路を固定し、利用不可・要求未充足は暗黙の
代替なしに拒否されます:

```bash
# このホスト+ポリシーが何を選択するか確認
mcp-writ plan --linux-mechanism auto --policy policy.kdl -- node server.js

# namespaced 経路を固定（ホストが提供できなければ拒否）
mcp-writ run --linux-mechanism namespaced --policy policy.kdl \
    --audit-log ./audit.jsonl --report ./launch.json -- node server.js
```

選択結果 — `requested`・`selected`・`reason`・失敗した probe 段階・
要求ごとの違反 — は `plan`/`--report` の `plan.mechanism` に記録され
ます。宛先指定の egress（例: `allow host="1.1.1.1" port=443`）や UDP
データグラム許可を必要とするポリシーは namespaced 経路だけが満たせる
必須要求であり、`native` では黙って縮小せず拒否します。既知の限界
（IPv4 のみ、断片・非 TCP/UDP 不可、共有 IP の曖昧性、DoH/DoT 迂回）は
[ガイド](guide.ja.md#411-namespaced-run--名前空間--tun-tcpudp-プロキシ-poc)
を参照してください。

> **移行注記:** 機構選択が入る以前、Linux の `run` は常に native の
> Landlock+seccomp 経路でした — `auto` が新しい既定であり、同一ポリシー
> でも namespaced で起動する（TCP/UDP の宛先+ポートと DNS がプロキシで
> 強制される）か、以前は部分強制で走った箇所が拒否されるようになります。
> native で死んだ規則だった UDP `allow` が代表的な例: `auto` では実際に
> 強制され、`native` では拒否されます。`--linux-mechanism native` が旧来
> 経路の復元です。機構は意図的にポリシーではなく起動フラグです —
> ポリシーは成立すべき内容を宣言し、機構はホストがそれをどう届けられる
> かを決めます。

## ツールごとに権限を分ける

ここまでのポリシーでは、1つのプロセスがサーバーの全権限を持ちます。書き込む
ツールと読み取るだけのツールを別々のプロセスで動かすには、`policy version=4`
を使います。書き方は `examples/policies/v4/filesystem.kdl` の冒頭に示して
います。今のポリシーを書き換える場合は
[ポリシーを v4 へ移行する](policy-v4-migration.ja.md)を参照してください。

## 注意点

- Landlock/seccomp は Linux のみの要件です — Linux のサンドボックス起動に
  は Landlock/seccomp 対応カーネルが必要です。Windows のサンドボックス
  経路は別で、§7 の AppContainer 起動形と `check-server.ps1` が対応します。
  Landlock ABI V1 のみのカーネル（WSL2 の kernel 5.15 など）では
  サンドボックスは部分適用になります。`sandbox allow_degraded=#true` で
  その状態の起動を許可できますが、完全な保護の証明にはなりません。
- 生成された草案のツール権限、パス、ネットワーク、システムコールは使用
  前に確認してください。静的解析だけでポリシーの完全性や安全性が保証
  されるわけではありません。[ポリシー作成ガイド](policy-authoring.ja.md)
  を参照してください。
- コンテナを使う場合は、CLI と同じ場所の `runners/` に Linux 用
  `mcp-secure-runner` を配置します。詳細は
  [コンテナガイド](guide.ja.md#6-コンテナラッピング詳解)を参照して
  ください。
